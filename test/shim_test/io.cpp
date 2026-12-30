// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2024-2026, Advanced Micro Devices, Inc. All rights reserved.

#include "io.h"
#include "dev_filter.h"
#include "io_config.h"
#include "pm.h"
#include "core/common/aiebu/src/cpp/include/aiebu/aiebu_assembler.h"
#include "xrt/detail/xrt_error_code.h"
#include "core/common/query_requests.h"

#include <algorithm>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <string>
#include <sstream>
#include <regex>
#include <thread>
#include <system_error>
#include <cstdlib>
#include <unistd.h>
#include <sys/mman.h>

using namespace xrt_core;

namespace {

// Returns 0 when the resource is unavailable so the caller can degrade gracefully.
uint64_t
gemm_query_clock_mhz(const device* dev, query::xrt_resource_raw::resource_type which)
{
  uint64_t clk_mhz = 0;

  auto res_info = device_query_default<query::xrt_resource_raw>(dev, {});
  for (const auto& res : res_info) {
    if (res.type == which)
      clk_mhz = res.data_uint64;
  }
  return clk_mhz;
}

// An aie4 fault surfaces as a driver-synthesized AIE-class async error, so
// assert one arrived with the expected code and a fresh timestamp.
void
verify_aie_async_error(const device* dev, uint64_t expect_err_code,
                       uint64_t& last_err_timestamp)
{
  auto buf = device_query<query::xocl_errors>(dev);
  if (buf.empty())
    throw std::runtime_error("failed to get async errors, return empty information.");

  auto ect = query::xocl_errors::to_value(buf, XRT_ERROR_CLASS_AIE);
  xrtErrorCode err_code;
  xrtErrorTime err_timestamp;
  std::tie(err_code, err_timestamp) = ect;

  if (err_code != expect_err_code) {
    std::stringstream ss;
    ss << "failed to get async errors, unexpected error code, 0x" << std::hex << err_code
       << ", expected 0x" << expect_err_code << ".";
    throw std::runtime_error(ss.str());
  }

  if (err_timestamp == last_err_timestamp) {
    std::stringstream ss;
    ss << "failed to get async errors, return old timestamp: " << last_err_timestamp << ".";
    throw std::runtime_error(ss.str());
  }
  last_err_timestamp = err_timestamp;
}

// ert_uc_health_info::misc_status bit 1, see xrt/detail/ert.h.
const uint32_t uc_misc_status_ctrl_code_hang = 0x2;

// Size of the uc_info array the driver fills, AMDXDNA_CTX_HEALTH_MAX_UC.
const uint32_t aie4_ctx_health_max_uc = 6;

// Validate the aie4 report at the start of a command payload of @payload_size
// bytes and return a uC count that is safe to index uc_info with.
uint32_t
aie4_ctx_health_num_uc(const ert_ctx_health_data_v1* cdata, size_t payload_size)
{
  const size_t hdr_size = offsetof(ert_ctx_health_data_v1, aie4.uc_info);

  if (payload_size < hdr_size) {
    throw std::runtime_error(std::string("Command payload of ") + std::to_string(payload_size) +
      " bytes is too small for a context health report");
  }
  if (cdata->version != ERT_CTX_HEALTH_DATA_V1 || cdata->npu_gen != NPU_GEN_AIE4) {
    throw std::runtime_error(std::string("Not an aie4 context health report: version=") +
      std::to_string(cdata->version) + ", npu_gen=" + std::to_string(cdata->npu_gen));
  }

  const size_t max_uc = std::min<size_t>(aie4_ctx_health_max_uc,
    (payload_size - hdr_size) / sizeof(ert_uc_health_info));
  if (cdata->aie4.num_uc > max_uc) {
    throw std::runtime_error(std::string("Context health report uC count=") +
      std::to_string(cdata->aie4.num_uc) + ", max=" + std::to_string(max_uc));
  }
  return cdata->aie4.num_uc;
}

void
dump_aie4_ctx_health(const ert_ctx_health_data_v1* cdata, size_t payload_size)
{
  const uint32_t num_uc = aie4_ctx_health_num_uc(cdata, payload_size);

  std::cerr << "aie4 context health report:\n";
  std::cerr << "\tContext state: " << cdata->aie4.ctx_state << "\n";
  std::cerr << "\tActive uC count: " << num_uc << "\n";
  std::cerr << "\tContext error type: " << cdata->aie4.ctx_error_type << "\n";
  for (uint32_t i = 0; i < num_uc; i++) {
    const auto& uc = cdata->aie4.uc_info[i];
    std::cerr << "\tuC[" << i << "]: idx: " << uc.uc_idx
              << " fw_state: " << uc.fw_state
              << " idle_status: 0x" << std::hex << uc.uc_idle_status
              << " misc_status: 0x" << uc.misc_status << std::dec << "\n";
  }
}

// Unlike an AIE failure, a CERT context timeout carries an app health report,
// so both the context error type and the uC hang flag are worth asserting.
void
verify_aie4_timeout_ctx_health(const ert_ctx_health_data_v1* cdata, size_t payload_size,
                               uint32_t expect_err_type)
{
  const uint32_t num_uc = aie4_ctx_health_num_uc(cdata, payload_size);

  if (cdata->aie4.ctx_error_type != expect_err_type) {
    dump_aie4_ctx_health(cdata, payload_size);
    throw std::runtime_error(std::string("Context error type=") +
      std::to_string(cdata->aie4.ctx_error_type) +
      ", expect=" + std::to_string(expect_err_type));
  }

  // Firmware reports the hang against the uC that was running the control
  // code, so scan rather than assuming a fixed index or uC count.
  for (uint32_t i = 0; i < num_uc; i++) {
    if (cdata->aie4.uc_info[i].misc_status & uc_misc_status_ctrl_code_hang)
      return;
  }

  dump_aie4_ctx_health(cdata, payload_size);
  throw std::runtime_error("No uC reported a control code hang in the app health report");
}

std::array io_test_bo_type_names {
  "IO_TEST_BO_CMD",
  "IO_TEST_BO_INSTRUCTION",
  "IO_TEST_BO_INPUT",
  "IO_TEST_BO_PARAMETERS",
  "IO_TEST_BO_OUTPUT",
  "IO_TEST_BO_INTERMEDIATE",
  "IO_TEST_BO_MC_CODE",
  "IO_TEST_BO_CTRL_PKT_PM",
  "IO_TEST_BO_SCRATCH_PAD",
  "IO_TEST_BO_SAVE_INSTRUCTION",
  "IO_TEST_BO_RESTORE_INSTRUCTION",
  "IO_TEST_BO_2ND_PARAMETERS",
  "IO_TEST_BO_PDI",
  "IO_TEST_BO_DTRACE",
};

char *
aligned(const char *ptr, uintptr_t align)
{
  uintptr_t p = reinterpret_cast<uintptr_t>(ptr);
  uintptr_t aligned = (p + align - 1) & ~(align - 1);
  return reinterpret_cast<char *>(aligned);
}

void
alloc_cmd_bo(io_test_bo& ibo, device* dev)
{
  ibo.tbo = std::make_shared<bo>(dev, 0x1000l, XCL_BO_FLAGS_EXECBUF);
}

void
alloc_ctrl_bo(io_test_bo& ibo, device* dev, size_t size)
{
  ibo.tbo = std::make_shared<bo>(dev, size, XCL_BO_FLAGS_CACHEABLE);
}

ubuf_backing ubuf_mem_backing = ubuf_backing::heap;

void
alloc_data_bo(io_test_bo& ibo, device* dev, size_t size, bool is_ubuf)
{
  if (is_ubuf) {
    static long page_size = 0;
    if (!page_size)
      page_size = sysconf(_SC_PAGESIZE);

    // Allocate large enough buffer to pass page algned user pointer for
    // BO creation. Buffer is initially filled with 0xaa.
    ibo.ubuf = std::vector<char>(size + page_size - 1, 0xaa);
    ibo.tbo = std::make_shared<bo>(dev, aligned(ibo.ubuf.data(), page_size), size);
  } else {
    ibo.tbo = std::make_shared<bo>(dev, size);
  }
}

/*
 * A ubuf BO on a mapping of its own, of the kind set_ubuf_backing() selected,
 * so a test can madvise(), mprotect() or munmap() exactly this buffer without
 * touching other memory. It is initially filled with 0xaa.
 */
void
alloc_mapped_ubuf_bo(io_test_bo& ibo, device* dev, size_t size)
{
  static long page_size = sysconf(_SC_PAGESIZE);
  size_t usize = (size + page_size - 1) & ~(page_size - 1);

  ibo.umem = map_ubuf_memory(usize);
  ibo.uptr = ibo.umem.get();
  ibo.usize = usize;
  std::memset(ibo.uptr, 0xaa, usize);
  ibo.tbo = std::make_shared<bo>(dev, ibo.uptr, size);
}

// alloc_data_bo(), except that a ubuf goes on its own mapping when a test
// selected one with set_ubuf_backing().
void
alloc_io_data_bo(io_test_bo& ibo, device* dev, size_t size, bool is_ubuf)
{
  if (is_ubuf && ubuf_mem_backing != ubuf_backing::heap)
    alloc_mapped_ubuf_bo(ibo, dev, size);
  else
    alloc_data_bo(ibo, dev, size, is_ubuf);
}

void
init_bo(io_test_bo& ibo, const std::string& bin)
{
  read_data_from_bin(bin, ibo.init_offset, ibo.tbo->size() - ibo.init_offset, ibo.tbo->map());
}

size_t
get_bin_size(const std::string& filename)
{
  std::ifstream ifs(filename, std::ifstream::ate | std::ifstream::binary);
  if (!ifs.is_open())
    return 0;
  return ifs.tellg();
}

std::tuple<uint32_t, uint32_t, uint32_t>
get_ofm_format(const std::string& config_file)
{
    std::ifstream config(config_file);
    if (!config)
      return { 0, 0, 0 };

    std::map<std::string, uint32_t> conf;
    std::string line;
    while (std::getline(config, line)) {
        std::istringstream iss(line);
        std::string key, value;
        if (std::getline(iss, key, '=') && std::getline(iss, value))
            conf[key] = std::stoul(value);
    }
    return { conf["valid_bytes_per_section"], conf["section_size"], conf["total_size"] };
}

// Bytes of @ofm_p differing from @golden_p, counting only the valid bytes per
// section described by @config_file, or all @sz bytes if there is none.
size_t
ofm_mismatch_count(const char* ofm_p, const char* golden_p, size_t sz, const std::string& config_file)
{
  auto [ valid_per_sec, sec_size, total_size ] = get_ofm_format(config_file);
  if (total_size == 0)
    valid_per_sec = sec_size = total_size = sz;
  if (sec_size == 0)
    throw std::runtime_error("ofm_format.ini: section_size cannot be zero");
  size_t count = 0;
  for (size_t i = 0; i < total_size; i += sec_size) {
    for (size_t j = i; j < i + valid_per_sec && j < total_size; j++) {
      if (ofm_p[j] != golden_p[j])
        count++;
    }
  }
  return count;
}

std::tuple<size_t, std::vector<char>>
read_binary_file(const std::string& filename)
{
  size_t size = get_bin_size(filename);
  std::vector<char> bin_buf(size);

  if (size)
    read_data_from_bin(filename, 0, size, reinterpret_cast<int*>(bin_buf.data()));
  return { size, bin_buf };
}

const xrt::elf
txn_file2elf(const std::string& ml_txn, const std::string& pm_ctrlpkt)
{
  auto [ instr_size, txn_buf ] = read_binary_file(ml_txn);
  auto [ pm_ctrlpkt_size, pm_ctrlpkt_buf ] = read_binary_file(pm_ctrlpkt);

  if (!instr_size)
    throw std::runtime_error("Can't open TXN bin file: " + ml_txn);

  std::unique_ptr<aiebu::aiebu_assembler> asp = nullptr;
  if (pm_ctrlpkt_buf.size()) {
    std::vector<char> buffer2 = {};
    std::vector<char> patch_json = {};
    std::vector<std::string> libs = {};
    std::vector<std::string> libpaths = {};
    std::map< uint32_t, std::vector<char> > m_ctrlpkt = {};
    m_ctrlpkt[0] = pm_ctrlpkt_buf;
    m_ctrlpkt[1] = std::move(pm_ctrlpkt_buf);
    asp = std::make_unique<aiebu::aiebu_assembler>(
      aiebu::aiebu_assembler::buffer_type::blob_instr_transaction, txn_buf,
      buffer2, patch_json, libs, libpaths, m_ctrlpkt);
  } else {
    asp = std::make_unique<aiebu::aiebu_assembler>(
      aiebu::aiebu_assembler::buffer_type::blob_instr_transaction, txn_buf);
  }
  auto elf_buf = asp->get_elf();
  std::istringstream elf_stream;
  elf_stream.rdbuf()->pubsetbuf(elf_buf.data(), elf_buf.size());
  //dump_buf_to_file((int8_t*)elf_buf.data(), elf_buf.size(), "/tmp/elf");
  xrt::elf elf{elf_stream};
  return elf;

}

unsigned long
get_fine_preemption_checkpoints(const std::string& ml_txn)
{
  unsigned long count = 0;
  std::ostringstream out;
  size_t pos = 0;

  auto [ instr_size, txn_buf ] = read_binary_file(ml_txn);
  if (!instr_size)
    throw std::runtime_error("Can't open TXN bin file?");

  auto asp = std::make_unique<aiebu::aiebu_assembler>(
    aiebu::aiebu_assembler::buffer_type::blob_instr_transaction, txn_buf);
  asp->get_report(out);
  std::string report = out.str();

  // Find occurrences of XAIE_IO_PREEMPT in the string
  while ((pos = report.find("XAIE_IO_PREEMPT", pos)) != std::string::npos) {
      pos += std::string("XAIE_IO_PREEMPT").length();
      std::istringstream stream(report.substr(pos));
      unsigned long value;

      // Validate the extraction
      if (!(stream >> value)) {
          std::cerr << "Unable to parse preemption value at position " << pos << "\n";
          continue;
      }

      if (count > ULONG_MAX - value)
          throw std::overflow_error("Overflow detected while calculating preemption checkpoints");

      count += value;
  }

  if (!count)
    throw std::runtime_error("Preemptible kernel must have atleast 1 preemption checkpoint");

  return count;
}

// Raw ISA opcode value, OPCODE_PREEMPT in the aiebu ISA specification
// (specification/aie2ps/isa.h), which aie4 control code shares.
const uint8_t aie4_opcode_preempt = 25;

// The aie4 data set ships a full ELF and no transaction blob, so the checkpoint
// count comes from the control code itself: one aie4 'preempt' instruction is
// one fine preemption checkpoint. The assembler records every occurrence in the
// ELF .dump debug section, grouped by kernel instance and AIE column.
//
// A checkpoint is a partition wide rendezvous and firmware acknowledges one
// preemption per context, so the number of checkpoints is the count seen by a
// single column, not the sum over columns. Every column and instance must
// therefore agree; disagreement means this derivation no longer models the
// control code and is worth failing on rather than papering over.
unsigned long
get_aie4_fine_preemption_checkpoints(const std::string& elf, const std::string& kernel_name)
{
  unsigned long count = 0;
  bool seen = false;

  // dev_info spells the kernel as "kernel:instance", the query takes the kernel.
  auto kernel = kernel_name.substr(0, kernel_name.find(':'));

  aiebu::aiebu_assembler asp(elf);
  for (const auto& loc : asp.get_op_locations(aie4_opcode_preempt, kernel).get_line_info()) {
    for (const auto& per_col : loc.line_info) {
      auto checkpoints = static_cast<unsigned long>(per_col.entries.size());

      if (seen && checkpoints != count) {
        throw std::runtime_error("Preemption checkpoints are not uniform across the "
          "control code of " + elf);
      }
      count = checkpoints;
      seen = true;
    }
  }

  if (!count)
    throw std::runtime_error("Preemptible kernel must have atleast 1 preemption checkpoint");

  return count;
}

uint32_t
get_column_size(const xrt::xclbin& xclbin)
{
  auto axlf = xclbin.get_axlf();
  auto aie_partition = xrt_core::xclbin::get_aie_partition(axlf);
  return aie_partition.ncol;
}

uint32_t
get_column_size(const xrt::elf& elf)
{
  return elf.get_partition_size();
}

void
elf_init_no_arg_cmd(xrt::elf& elf, cuidx_type idx, bool dump, bo& cmd, bo& inst)
{
  exec_buf ebuf(cmd, ERT_START_NPU);

  ebuf.set_cu_idx(idx);
  ebuf.add_arg_64(3);
  ebuf.add_arg_64(0);
  ebuf.add_arg_32(0);
  ebuf.add_arg_64(0);
  ebuf.add_arg_64(0);
  ebuf.add_arg_64(0);
  ebuf.add_arg_64(0);
  ebuf.add_arg_64(0);

  if (dump)
    ebuf.dump();

  ebuf.add_ctrl_bo(inst);
  ebuf.patch_ctrl_code(inst, elf_patcher::buf_type::ctrltext, elf, elf_int::no_ctrl_code_id);
}

} // namespace

void
set_ubuf_backing(ubuf_backing backing)
{
  ubuf_mem_backing = backing;
}

std::string
ubuf_file_dir()
{
  const char *dir = std::getenv("XDNA_SHIM_UBUF_DIR");
  return (dir && *dir) ? dir : "/var/tmp";
}

void
io_test_init_runlist_cmd(bo* cmd_bo, std::vector<bo*>& cmd_bos)
{
  auto cmd_packet = reinterpret_cast<ert_packet *>(cmd_bo->map());

  cmd_packet->state = ERT_CMD_STATE_NEW;
  cmd_packet->count = (cmd_bos.size() * sizeof(uint64_t) +
    sizeof(struct ert_cmd_chain_data)) / sizeof(uint32_t);
  cmd_packet->opcode = ERT_CMD_CHAIN;
  cmd_packet->type = ERT_SCU; /* Don't care? */

  auto payload = get_ert_cmd_chain_data(cmd_packet);
  payload->command_count = cmd_bos.size();
  payload->submit_index = 0;
  payload->error_index = 0;

  cmd_bo->get()->reset();
  for (size_t i = 0; i < cmd_bos.size(); i++) {
    auto run_bo = cmd_bos[i];
    payload->data[i] = run_bo->get()->get_properties().kmhdl;
    cmd_bo->get()->bind_at(i, run_bo->get(), 0, run_bo->size());
  }
}

std::shared_ptr<void>
map_ubuf_memory(size_t size)
{
  int fd = -1;
  int flags = MAP_PRIVATE | MAP_ANONYMOUS;    // heap and private_anon

  if (ubuf_mem_backing == ubuf_backing::shared_anon) {
    flags = MAP_SHARED | MAP_ANONYMOUS;
  } else if (ubuf_mem_backing == ubuf_backing::shared_file) {
    std::string tmpl = ubuf_file_dir() + "/xdna_ubuf_XXXXXX";
    fd = ::mkstemp(tmpl.data());
    if (fd < 0)
      throw std::system_error(errno, std::generic_category(), "mkstemp " + tmpl);
    ::unlink(tmpl.c_str());
    if (::ftruncate(fd, static_cast<off_t>(size))) {
      int err = errno;
      ::close(fd);
      throw std::system_error(err, std::generic_category(), "ftruncate ubuf file");
    }
    flags = MAP_SHARED;
  }

  // Put the buffer between two PROT_NONE guard pages, so it is a VMA of its
  // own: adjacent mappings with the same flags would merge into one VMA,
  // and munmap() of part of a VMA splits it, which also invalidates the
  // 2 MB-aligned ranges around the split points as MMU_NOTIFY_CLEAR. The
  // driver waits for the device on that event, so munmap() would wait for
  // the commands on a neighbour, and madvise() and mprotect() would act on
  // more than the buffer.
  const size_t guard = sysconf(_SC_PAGESIZE);
  void *r = ::mmap(nullptr, size + 2 * guard, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (r == MAP_FAILED) {
    int err = errno;
    if (fd >= 0)
      ::close(fd);
    throw std::system_error(err, std::generic_category(), "mmap ubuf guard");
  }
  auto *base = static_cast<char *>(r) + guard;
  void *p = ::mmap(base, size, PROT_READ | PROT_WRITE, flags | MAP_FIXED, fd, 0);
  int err = errno;
  if (fd >= 0)
    ::close(fd);    // the mapping keeps the file
  if (p == MAP_FAILED) {
    ::munmap(r, size + 2 * guard);
    throw std::system_error(err, std::generic_category(), "mmap ubuf");
  }
  // A guard page may have merged with a neighbour's, but a VMA of a few
  // pages is never split around a 2 MB-aligned range.
  return std::shared_ptr<void>(p, [size, guard](void *q) {
    ::munmap(static_cast<char *>(q) - guard, size + 2 * guard);
  });
}

namespace {

// Whether the driver tracks user pointer BOs on @dev with HMM: it reports
// the device address of one as its user address only then, with PASID.
bool
ubuf_tracked_with_hmm(device* dev)
{
  const size_t size = sysconf(_SC_PAGESIZE);
  void *p = ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED)
    throw std::system_error(errno, std::generic_category(), "mmap probe ubuf");
  std::shared_ptr<void> mem(p, [size](void *q) { ::munmap(q, size); });
  bo probe{dev, p, size};
  return probe.paddr() == reinterpret_cast<uint64_t>(p);
}

}

void
require_ubuf_hmm(device* dev)
{
  if (!ubuf_tracked_with_hmm(dev))
    throw test_skip("user pointer BOs are pinned without PASID, not tracked with HMM");
}

void
require_ubuf_pinned(device* dev)
{
  if (ubuf_tracked_with_hmm(dev))
    throw test_skip("user pointer BOs are tracked with HMM (PASID), not pinned (force_iova)");
}

std::unique_ptr<io_test_bo_set_base>
create_bo_set_for_device(device* dev, bool use_ubuf, const char* tag, const flow_type* flow)
{
  const char* effective_tag = (tag && tag[0]) ? tag : "good";
  const auto& info = get_binary_info(dev, effective_tag, flow);
  const std::string tag_str(effective_tag);

  if (info.flow == LEGACY) {
    return std::make_unique<io_test_bo_set>(dev, use_ubuf);
  }
  if (info.flow == PARTIAL_ELF) {
    if (use_ubuf) {
      throw std::runtime_error("Ubuf not supported for PARTIAL_ELF flow");
    }
    return std::make_unique<elf_io_test_bo_set>(dev, tag_str, &info.flow);
  }
  if (info.flow == FULL_ELF)
    return std::make_unique<elf_full_io_test_bo_set>(dev, tag_str, &info.flow, use_ubuf);
  throw std::runtime_error("create_bo_set_for_device: unsupported flow for tag " + tag_str);
}

void
io_test_bo_set_base::
cache_cmd_header()
{
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  if (cbo)
    m_cached_header = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map())->header;
}

void
io_test_bo_set_base::
reset_cmd_header()
{
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  if (cbo && m_cached_header != 0) {
    auto cmd = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
    cmd->header = m_cached_header;
  }
}

void
io_test_bo_set_base::
init_cmd(hw_ctx& hwctx, bool dump)
{
  cache_cmd_header();
}

void
io_test_bo_set_base::
clear_output()
{
  auto& ibo = m_bo_array[IO_TEST_BO_OUTPUT];
  if (!ibo.tbo)
    return;
  std::memset(ibo.tbo->map(), 0, ibo.tbo->size());
  // The device is not cache coherent on every part (aie2): write the zeros
  // back now, or a later cache flush could write them over its result.
  ibo.tbo->get()->sync(buffer_handle::direction::host2device, ibo.tbo->size(), 0);
}

io_test_bo_set_base::
io_test_bo_set_base(device* dev, const std::string& tag, const flow_type* flow) :
  m_bo_array{}
  , m_tag(tag)
  , m_local_data_path(get_binary_data(dev, tag.empty() ? nullptr : tag.c_str(), flow))
  , m_dev(dev)
  , m_flow(flow)
  , m_kernel_index(elf_int::no_ctrl_code_id)
{
}

void
io_test_bo_set_base::
create_data_bo_from_file(io_test_bo& ibo, const std::string filename, int flags)
{
  auto file = m_local_data_path + filename;
  auto size = get_bin_size(file);
  bool ubuf = !!(flags & m_FLAG_USR_BUF);
  bool dbuf = !!(flags & m_FLAG_DEV_BUF);
  bool opt = !!(flags & m_FLAG_OPT);
  bool nofill = !!(flags & m_FLAG_NO_FILL);

  if (size) {
    if (dbuf)
      alloc_ctrl_bo(ibo, m_dev, size);
    else
      alloc_io_data_bo(ibo, m_dev, size, ubuf);
    if (!nofill)
      init_bo(ibo, file);
  } else if (!opt) {
    std::string err = "Missing file: " + filename;
    throw std::runtime_error(err);
  }
}

void
io_test_bo_set_base::
create_ctrl_bo_from_elf(io_test_bo& ibo, xrt_core::elf_patcher::buf_type type)
{
  auto size = exec_buf::get_ctrl_code_size(m_elf, type, m_kernel_index);
  if (size == 0)
    throw std::runtime_error("instruction size cannot be 0");
  alloc_ctrl_bo(ibo, m_dev, size);
}

xrt_core::cuidx_type
io_test_bo_set_base::
get_cu_idx(hw_ctx& hwctx)
{
  auto kernel = get_kernel_name(m_dev, m_tag.empty() ? nullptr : m_tag.c_str(), m_flow);
  if (kernel.empty())
    throw std::runtime_error("No kernel found");
  auto cu_idx = hwctx.get()->open_cu_context(kernel);
  //std::cout << "Found kernel: " << kernel << " with cu index " << cu_idx.index << std::endl;
  return cu_idx;
}

io_test_bo_set::
io_test_bo_set(device* dev, const std::string& tag, bool use_ubuf, const flow_type* flow) :
  io_test_bo_set_base(dev, tag, flow)
{
  std::string file;
  auto tp = parse_config_file(m_local_data_path + config_file);

  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);
    size_t size;

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION:
      file = m_local_data_path + instr_file;
      size = get_instr_size(file) * sizeof(int32_t);
      if (size == 0)
        throw std::runtime_error("instruction size cannot be 0");
      alloc_ctrl_bo(ibo, m_dev, size);
      read_instructions_from_txt(file, ibo.tbo->map());
      break;
    case IO_TEST_BO_INPUT:
      ibo.init_offset = IFM_DIRTY_BYTES(tp);
      alloc_io_data_bo(ibo, m_dev, IFM_SIZE(tp), use_ubuf);
      init_bo(ibo, m_local_data_path + ifm_file);
      break;
    case IO_TEST_BO_PARAMETERS:
      alloc_io_data_bo(ibo, m_dev, PARAM_SIZE(tp), use_ubuf);
      init_bo(ibo, m_local_data_path + param_file);
      break;
    case IO_TEST_BO_OUTPUT:
      alloc_io_data_bo(ibo, m_dev, OFM_SIZE(tp), use_ubuf);
      break;
    case IO_TEST_BO_INTERMEDIATE:
      alloc_io_data_bo(ibo, m_dev, OFM_SIZE(tp), use_ubuf);
      break;
    case IO_TEST_BO_MC_CODE:
      // Do not support patching MC_CODE. */
      if (MC_CODE_SIZE(tp))
        throw std::runtime_error("MC_CODE_SIZE is non zero!!!");
      alloc_io_data_bo(ibo, m_dev, DUMMY_MC_CODE_BUFFER_SIZE, use_ubuf);
      break;
    default:
      break;
    }
  }
}

io_test_bo_set::
io_test_bo_set(device* dev, const std::string& tag, const flow_type* flow) : io_test_bo_set(dev, tag, false, flow)
{
}

io_test_bo_set::
io_test_bo_set(device* dev, bool use_ubuf) : io_test_bo_set(dev, "", use_ubuf, nullptr)
{
}

elf_io_test_bo_set::
elf_io_test_bo_set(device* dev, const std::string& tag, const flow_type* flow) :
  io_test_bo_set_base(dev, tag, flow)
{
  // Find elf with the same name as xclbin file
  std::filesystem::path elf_path(get_binary_path(dev, tag.empty() ? nullptr : tag.c_str(), m_flow));
  elf_path.replace_extension(".elf");

  if (std::filesystem::exists(elf_path))
    m_elf = xrt::elf(elf_path);
  else
    m_elf = txn_file2elf(m_local_data_path + "ml_txn.bin", m_local_data_path + "pm_ctrlpkt.bin");

  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);
    size_t size;

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION:
      create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::ctrltext);
      break;
    case IO_TEST_BO_INPUT:
      create_data_bo_from_file(ibo, "ifm.bin", m_FLAG_OPT);
      break;
    case IO_TEST_BO_PARAMETERS:
      create_data_bo_from_file(ibo, "wts.bin", m_FLAG_OPT);
      break;
    case IO_TEST_BO_OUTPUT:
      create_data_bo_from_file(ibo, "ofm.bin", m_FLAG_NO_FILL|m_FLAG_OPT);
      break;
    case IO_TEST_BO_CTRL_PKT_PM:
      create_data_bo_from_file(ibo, "pm_ctrlpkt.bin", m_FLAG_OPT);
      break;
    default:
      break;
    }
  }
}

elf_full_io_test_bo_set::
elf_full_io_test_bo_set(device* dev, const std::string& tag, const flow_type* flow, bool use_ubuf)
  : io_test_bo_set_base(dev, tag, flow)
{
  auto elf_path = get_binary_path(dev, tag.empty() ? nullptr : tag.c_str(), m_flow);
  m_elf = xrt::elf(elf_path);
  auto kernel_name = get_kernel_name(dev, tag.empty() ? nullptr : tag.c_str(), m_flow);

  try {
    m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(kernel_name);
  } catch (const std::exception&) {
    m_kernel_index = elf_int::no_ctrl_code_id;
  }

  const int ubuf_flag = use_ubuf ? m_FLAG_USR_BUF : 0;

  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION:
      create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::ctrltext);
      break;
    case IO_TEST_BO_INPUT:
      create_data_bo_from_file(ibo, "ifm.bin", m_FLAG_OPT | ubuf_flag);
      break;
    case IO_TEST_BO_PARAMETERS:
      create_data_bo_from_file(ibo, "wts.bin", m_FLAG_OPT | ubuf_flag);
      break;
    case IO_TEST_BO_OUTPUT:
      create_data_bo_from_file(ibo, "ofm.bin", m_FLAG_NO_FILL | m_FLAG_OPT | ubuf_flag);
      break;
    case IO_TEST_BO_DTRACE: {
      // A <name>.dtrace next to <name>.elf is a CERT dtrace control block to
      // run with the control code, e.g. one that keeps the command running.
      std::filesystem::path dtrace(elf_path);
      dtrace.replace_extension(".dtrace");
      auto size = get_bin_size(dtrace.string());
      if (size) {
        std::cout << "  using dtrace " << dtrace.string() << std::endl;
        alloc_ctrl_bo(ibo, m_dev, size);
        init_bo(ibo, dtrace.string());
      }
      break;
    }
    default:
      break;
    }
  }
}

elf_full_multi_uc_io_test_bo_set::
elf_full_multi_uc_io_test_bo_set(device* dev, const std::string& tag, const flow_type* flow)
  : io_test_bo_set_base(dev, tag, flow)
{
  m_elf = xrt::elf(get_binary_path(dev, tag.c_str(), m_flow));
  m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(get_kernel_name(dev, tag.c_str(), m_flow));

  m_ctrl_cols = exec_buf::get_ctrl_code_cols(m_elf, m_kernel_index);
  if (m_ctrl_cols.size() < 2)
    throw std::runtime_error("Expecting control code for multiple CERTs, got " +
      std::to_string(m_ctrl_cols.size()));

  alloc_cmd_bo(m_bo_array[IO_TEST_BO_CMD], m_dev);
  alloc_ctrl_bo(m_bo_array[IO_TEST_BO_INSTRUCTION], m_dev,
    exec_buf::get_ctrl_code_cols_size(m_ctrl_cols));

  m_uc_bos.resize(m_ctrl_cols.size());
  for (auto& ucbo : m_uc_bos) {
    create_data_bo_from_file(ucbo.ifm, "ifm.bin", 0);
    create_data_bo_from_file(ucbo.wts, "wts.bin", 0);
    create_data_bo_from_file(ucbo.ofm, "ofm.bin", m_FLAG_NO_FILL);
  }
}

elf_preempt_io_test_bo_set::
elf_preempt_io_test_bo_set(device* dev, const std::string& tag, const flow_type* flow, bool use_ubuf)
  : io_test_bo_set_base(dev, tag, flow)
  , m_is_full_elf(get_flow_type(dev, tag.empty() ? nullptr : tag.c_str(), m_flow) == PREEMPT_FULL_ELF)
  , m_is_aie4(false)
  , m_total_fine_preemption_checkpoints(0)
{
  const char* tag_c = tag.empty() ? nullptr : tag.c_str();
  m_is_aie4 = dev_filter_is_aie4(0, dev);

  if (m_is_full_elf) {
    m_elf = xrt::elf(get_binary_path(dev, tag_c, m_flow));
    try {
      m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(get_kernel_name(dev, tag_c, m_flow));
    } catch (const std::exception&) {
      m_kernel_index = elf_int::no_ctrl_code_id;
    }
  } else {
    m_elf = txn_file2elf(m_local_data_path + "ml_txn.bin", m_local_data_path + "pm_ctrlpkt.bin");
    m_kernel_index = elf_int::no_ctrl_code_id;
  }

  if (m_is_aie4) {
    m_total_fine_preemption_checkpoints =
      get_aie4_fine_preemption_checkpoints(get_binary_path(dev, tag_c, m_flow),
                                           get_kernel_name(dev, tag_c, m_flow));
  } else {
    m_total_fine_preemption_checkpoints =
      get_fine_preemption_checkpoints(m_local_data_path + "ml_txn.bin");
  }

  const int ubuf_flag = use_ubuf ? m_FLAG_USR_BUF : 0;

  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);
    size_t size;

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION:
      create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::ctrltext);
      break;
    case IO_TEST_BO_SAVE_INSTRUCTION:
      if (m_is_aie4)
        break;
      create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::preempt_save);
      break;
    case IO_TEST_BO_RESTORE_INSTRUCTION:
      if (m_is_aie4)
        break;
      create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::preempt_restore);
      break;
    case IO_TEST_BO_INPUT:
      create_data_bo_from_file(ibo, "ifm.bin", ubuf_flag);
      break;
    case IO_TEST_BO_PARAMETERS:
      create_data_bo_from_file(ibo, "wts.bin", m_FLAG_OPT | ubuf_flag);
      break;
    case IO_TEST_BO_2ND_PARAMETERS:
      create_data_bo_from_file(ibo, "wts_2nd.bin", m_FLAG_OPT | ubuf_flag);
      break;
    case IO_TEST_BO_OUTPUT:
      create_data_bo_from_file(ibo, "ofm.bin", m_FLAG_NO_FILL | ubuf_flag);
      break;
    case IO_TEST_BO_CTRL_PKT_PM:
      create_data_bo_from_file(ibo, "pm_ctrlpkt.bin", m_FLAG_OPT);
      break;
    case IO_TEST_BO_PDI:
      create_data_bo_from_file(ibo, "pdi.bin", m_FLAG_OPT | m_FLAG_DEV_BUF);
      break;
    case IO_TEST_BO_SCRATCH_PAD:
      if (m_is_aie4)
        break;
      {
        const size_t mem_tile_sz = 512 * 1024;
        if (get_flow_type(dev, tag_c, m_flow) == PREEMPT_FULL_ELF)
          size = mem_tile_sz * get_column_size(m_elf);
        else
          size = mem_tile_sz * get_column_size(xrt::xclbin(get_binary_path(dev, tag_c, m_flow)));
        alloc_data_bo(ibo, m_dev, size, false);
      }
      break;
    default:
      break;
    }
  }
}

elf_io_negative_test_bo_set::
elf_io_negative_test_bo_set(device* dev, const std::string& tag)
  : io_test_bo_set_base(dev, tag, nullptr)
  , m_expect_cmd_status(0)
  , m_expect_ctx_health_val(~0u)
{
  const auto& info = get_binary_info(dev, tag.empty() ? nullptr : tag.c_str(), nullptr);
  m_expect_cmd_status = static_cast<uint32_t>(std::stoul(info.extra.at("exp_status"), nullptr, 0));
  if (info.extra.count("exp_val"))
    m_expect_ctx_health_val = static_cast<uint32_t>(std::stoul(info.extra.at("exp_val"), nullptr, 0));
  if (info.extra.count("exp_ctx_error_type")) {
    m_expect_ctx_error_type =
      static_cast<uint32_t>(std::stoul(info.extra.at("exp_ctx_error_type"), nullptr, 0));
  }

  m_is_aie4 = dev_filter_is_aie4(0, dev);
  m_is_vf = dev_filter_is_npu3vf(0, dev);
  m_is_full_elf = (info.flow == FULL_ELF);

  // Expected code for the driver-synthesized AIE async error on an aie4 fault.
  uint64_t err_num = XRT_ERROR_NUM_KDS_EXEC;
  uint64_t err_drv = XRT_ERROR_DRIVER_AIE;
  uint64_t err_severity = XRT_ERROR_SEVERITY_CRITICAL;
  uint64_t err_module = XRT_ERROR_MODULE_AIE_CORE;
  uint64_t err_class = XRT_ERROR_CLASS_AIE;
  m_expect_err_code = XRT_ERROR_CODE_BUILD(err_num, err_drv, err_severity, err_module, err_class);

  if (m_is_full_elf) {
    m_elf = xrt::elf(get_binary_path(dev, tag.empty() ? nullptr : tag.c_str(), nullptr));
    auto kernel_name = get_kernel_name(dev, tag.empty() ? nullptr : tag.c_str(), nullptr);
    try {
      m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(kernel_name);
    } catch (const std::exception&) {
      m_kernel_index = elf_int::no_ctrl_code_id;
    }

    for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
      auto& ibo = m_bo_array[i];
      auto type = static_cast<io_test_bo_type>(i);
      switch (type) {
      case IO_TEST_BO_CMD:
        alloc_cmd_bo(ibo, m_dev);
        break;
      case IO_TEST_BO_INSTRUCTION:
        create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::ctrltext);
        break;
      default:
        break;
      }
    }
    return;
  }

  const std::string elf_name = info.extra.at("elf_name");
  m_elf = xrt::elf(m_local_data_path + elf_name);

  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION:
      create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::ctrltext);
      break;
    default:
      break;
    }
  }
}

elf_io_gemm_test_bo_set::
elf_io_gemm_test_bo_set(device* dev, const std::string& tag, unsigned int idle_ms)
  : io_test_bo_set_base(dev, tag, nullptr)
  , m_idle_ms(idle_ms)
{
  const char* tag_c = tag.empty() ? nullptr : tag.c_str();
  const auto& info = get_binary_info(dev, tag_c, nullptr);
  m_is_full_elf = (info.flow == FULL_ELF);
  m_is_aie4 = dev_filter_is_aie4(0, dev);
  std::string elf_path;
  if (m_is_full_elf)
    elf_path = get_binary_path(dev, tag_c, nullptr);
  else
    elf_path = m_local_data_path + info.extra.at("elf_name");
  m_elf = xrt::elf(elf_path);

  try {
    auto kernel_name = get_kernel_name(dev, tag_c, nullptr);
    m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(kernel_name);
  } catch (const std::exception&) {
    m_kernel_index = elf_int::no_ctrl_code_id;
  }

  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION:
      if (m_is_full_elf && m_kernel_index == elf_int::no_ctrl_code_id) {
        auto size = exec_buf::get_ctrl_code_size(m_elf, elf_patcher::buf_type::ctrltext, 0);
        if (size == 0)
          throw std::runtime_error("instruction size cannot be 0");
        alloc_ctrl_bo(ibo, m_dev, size);
      } else {
        create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::ctrltext);
      }
      break;
    default:
      break;
    }
  }
}

void
io_test_bo_set_base::
sync_before_run()
{
  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    io_test_bo *ibo = &m_bo_array[i];

    if (ibo->tbo == nullptr)
      continue;

    switch(i) {
    case IO_TEST_BO_INPUT:
    case IO_TEST_BO_PARAMETERS:
    case IO_TEST_BO_MC_CODE:
      if (m_sync_inputs)
        ibo->tbo->get()->sync(buffer_handle::direction::host2device, ibo->tbo->size(), 0);
      break;
    case IO_TEST_BO_INSTRUCTION:
    case IO_TEST_BO_SAVE_INSTRUCTION:
    case IO_TEST_BO_RESTORE_INSTRUCTION:
    case IO_TEST_BO_CTRL_PKT_PM:
    case IO_TEST_BO_SCRATCH_PAD:
    case IO_TEST_BO_2ND_PARAMETERS:
    case IO_TEST_BO_PDI:
    case IO_TEST_BO_DTRACE:
      ibo->tbo->get()->sync(buffer_handle::direction::host2device, ibo->tbo->size(), 0);
      break;
    default:
      break;
    }
  }
}

void
io_test_bo_set_base::
set_sync_inputs(bool sync)
{
  m_sync_inputs = sync;
}

void
io_test_bo_set_base::
sync_after_run()
{
  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    io_test_bo *ibo = &m_bo_array[i];

    if (ibo->tbo == nullptr)
      continue;

    switch(i) {
    case IO_TEST_BO_OUTPUT:
    case IO_TEST_BO_INTERMEDIATE:
      ibo->tbo->get()->sync(buffer_handle::direction::device2host, ibo->tbo->size(), 0);
      break;
    default:
      break;
    }
  }
}

void
io_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_CU);

  ebuf.set_cu_idx(get_cu_idx(hwctx));

  ebuf.add_arg_64(1);
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get());
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_PARAMETERS].tbo.get());
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get());
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INTERMEDIATE].tbo.get());
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  ebuf.add_arg_32(m_bo_array[IO_TEST_BO_INSTRUCTION].tbo->size() / sizeof(int32_t));
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_MC_CODE].tbo.get());

  if (dump)
    ebuf.dump();

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
elf_io_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_NPU);

  ebuf.set_cu_idx(get_cu_idx(hwctx));

  ebuf.add_arg_64(3);
  ebuf.add_arg_64(0);
  ebuf.add_arg_32(0);
  if (m_bo_array[IO_TEST_BO_INPUT].tbo.get()) {
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get());
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_PARAMETERS].tbo.get());
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get());
  } else {
    ebuf.add_arg_64(0);
    ebuf.add_arg_64(0);
    ebuf.add_arg_64(0);
  }
  ebuf.add_arg_64(0);
  ebuf.add_arg_64(0);

  if (dump)
    ebuf.dump();

  ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
    elf_patcher::buf_type::ctrltext, m_elf, elf_int::no_ctrl_code_id);

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
elf_full_io_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_DPU);

  xrt_core::cuidx_type cu_idx{0};
  ebuf.set_cu_idx(cu_idx);

  if (m_bo_array[IO_TEST_BO_INPUT].tbo.get()) {
    ebuf.add_arg_64(3);
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get(), "0");
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_PARAMETERS].tbo.get(), "1");
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get(), "2");
  }

  if (dump)
    ebuf.dump();

  ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  if (m_bo_array[IO_TEST_BO_DTRACE].tbo.get())
    ebuf.add_dtrace_bo(*m_bo_array[IO_TEST_BO_DTRACE].tbo.get());
  ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
    elf_patcher::buf_type::ctrltext, m_elf, m_kernel_index);

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
elf_full_multi_uc_io_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  auto& instr = *m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get();
  exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_DPU);

  xrt_core::cuidx_type cu_idx{0};
  ebuf.set_cu_idx(cu_idx);

  ebuf.add_ctrl_bo(instr, m_ctrl_cols);

  ebuf.add_arg_64(3);
  // Named add_arg_bo() binds every BO at the same slot, so bind each at its own.
  const auto bind_arg = [&](io_test_bo& ibo, size_t arg_idx) {
    auto& arg_bo = *ibo.tbo;
    ebuf.add_ctrl_arg(std::to_string(arg_idx), arg_bo.paddr());
    m_bo_array[IO_TEST_BO_CMD].tbo->get()->bind_at(arg_idx + 1, arg_bo.get(), 0, arg_bo.size());
  };
  for (size_t i = 0; i < m_uc_bos.size(); i++) {
    auto& ucbo = m_uc_bos[i];
    bind_arg(ucbo.ifm, 3 * i);
    bind_arg(ucbo.ofm, 3 * i + 1);
    bind_arg(ucbo.wts, 3 * i + 2);
  }

  if (dump)
    ebuf.dump();

  ebuf.patch_ctrl_code_cols(instr, m_elf, m_kernel_index);

  for (auto& ucbo : m_uc_bos) {
    for (auto ibo : { &ucbo.ifm, &ucbo.wts })
      ibo->tbo->get()->sync(buffer_handle::direction::host2device, ibo->tbo->size(), 0);
  }

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
elf_preempt_io_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(),
    m_is_full_elf ? (m_is_aie4 ? ERT_START_DPU : ERT_START_NPU_PREEMPT_ELF) : ERT_START_NPU_PREEMPT);

  if (m_is_aie4) {
    std::vector<uint32_t> wts_offsets;

    xrt_core::cuidx_type cu_idx{0};
    ebuf.set_cu_idx(cu_idx);

    std::string wts_offset_file = m_local_data_path + "wts_offsets.txt";
    std::ifstream ifs(wts_offset_file);
    if (!ifs.is_open())
      throw std::runtime_error("cannot open weight offsets file: " + wts_offset_file);

    for (uint32_t offset; ifs >> offset;)
      wts_offsets.push_back(offset);
    ifs.close();

    if (wts_offsets.empty())
      throw std::runtime_error("no weight offsets found in: " + wts_offset_file);

    ebuf.add_arg_64(57);
    auto wts_bo = m_bo_array[IO_TEST_BO_PARAMETERS].tbo;
    auto wts_paddr = wts_bo->paddr();
    for (size_t i = 0; i < wts_offsets.size(); i++)
      ebuf.add_arg_64_patched(wts_paddr + (wts_offsets[i] * sizeof(uint32_t)), std::to_string(i));
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get(), "54");
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get(), "55");
    ebuf.add_ctrl_arg("control-code-0", m_bo_array[IO_TEST_BO_INSTRUCTION].tbo->paddr());

    ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  } else {
    if (m_is_full_elf) {
      ebuf.add_arg_64(3);
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_PARAMETERS].tbo.get(), "0");
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_2ND_PARAMETERS].tbo.get(), "1");
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get(), "2");
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get(), "3");
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_PDI].tbo.get(), ".pdi.0");
      ebuf.add_scratchpad_bo(*m_bo_array[IO_TEST_BO_SCRATCH_PAD].tbo.get());
    } else {
      ebuf.set_cu_idx(get_cu_idx(hwctx));

      ebuf.add_arg_64(3);
      ebuf.add_arg_64(0);
      ebuf.add_arg_32(0);
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get());
      ebuf.add_arg_64(0);
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get());
      ebuf.add_arg_64(0);
      ebuf.add_arg_64(0);
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_CTRL_PKT_PM].tbo.get(), "ctrlpkt-pm-0");
      ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_CTRL_PKT_PM].tbo.get(), "ctrlpkt-pm-1");
      ebuf.add_scratchpad_bo(*m_bo_array[IO_TEST_BO_SCRATCH_PAD].tbo.get());
    }

    ebuf.add_ctrl_bo(
      *m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
      *m_bo_array[IO_TEST_BO_SAVE_INSTRUCTION].tbo.get(),
      *m_bo_array[IO_TEST_BO_RESTORE_INSTRUCTION].tbo.get()
    );
  }

  if (dump)
    ebuf.dump();

  ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
    elf_patcher::buf_type::ctrltext, m_elf, m_kernel_index);
  if (!m_is_aie4) {
    ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_SAVE_INSTRUCTION].tbo.get(),
      elf_patcher::buf_type::preempt_save, m_elf, m_kernel_index);
    ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_RESTORE_INSTRUCTION].tbo.get(),
      elf_patcher::buf_type::preempt_restore, m_elf, m_kernel_index);
  }

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
elf_io_negative_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  if (m_is_full_elf) {
    exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_DPU);
    xrt_core::cuidx_type cu_idx{0};
    ebuf.set_cu_idx(cu_idx);
    if (dump)
      ebuf.dump();
    ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
    uint32_t patch_id = (m_kernel_index != elf_int::no_ctrl_code_id) ? m_kernel_index : 0;
    ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
      elf_patcher::buf_type::ctrltext, m_elf, patch_id);
  } else {
    elf_init_no_arg_cmd(m_elf, get_cu_idx(hwctx), dump,
      *m_bo_array[IO_TEST_BO_CMD].tbo.get(),
      *m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  }
  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
elf_io_gemm_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  if (!m_is_full_elf) {
    elf_init_no_arg_cmd(m_elf, get_cu_idx(hwctx), dump,
      *m_bo_array[IO_TEST_BO_CMD].tbo.get(),
      *m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  } else {
    exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_DPU);

    xrt_core::cuidx_type cu_idx{0};
    ebuf.set_cu_idx(cu_idx);

    if (dump)
      ebuf.dump();

    ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
    uint32_t patch_id = (m_kernel_index != elf_int::no_ctrl_code_id) ? m_kernel_index : 0;
    ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
      elf_patcher::buf_type::ctrltext, m_elf, patch_id);
  }

  // Get a debug BO (AIE4: uc_debug with fixed layout; else legacy size)
  const size_t dbo_size = m_is_aie4 ? m_gemm_uc_debug_size : 4096;
  auto boflags = XRT_BO_FLAGS_CACHEABLE;
  auto ext_boflags = m_is_aie4 ? (XRT_BO_USE_UC_DEBUG << 4) : (XRT_BO_USE_DEBUG << 4);
  m_dbo = hwctx.get()->alloc_bo(dbo_size, get_bo_flags(boflags, ext_boflags));
  auto dbo_p = static_cast<int32_t *>(m_dbo->map(buffer_handle::map_type::write));
  std::memset(dbo_p, 0xff, dbo_size);
  m_dbo->sync(buffer_handle::direction::host2device, dbo_size, 0);

  if (m_is_aie4) {
    std::map<uint32_t, size_t> buf_map{{0, m_gemm_uc_debug_size}};
    m_dbo->config(hwctx.get(), buf_map);
  }

  if (m_idle_ms)
    std::this_thread::sleep_for(std::chrono::milliseconds(m_idle_ms));

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

// For debug only
void
io_test_bo_set_base::
dump_content()
{
  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto ibo = m_bo_array[i].tbo.get();

    if (ibo == nullptr)
      continue;

    auto ibo_p = reinterpret_cast<int8_t *>(ibo->map());
    std::string p("/tmp/");
    p += bo_type2name(i) + std::to_string(getpid());
    dump_buf_to_file(ibo_p, ibo->size(), p);
    printf("Dumped BO (va: %p, xdna: %ld) to %s\n", ibo_p, ibo->paddr(), p.c_str());
  }
}

void
io_test_bo_set_base::
verify_result()
{
  // Verify command completion status
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  auto cpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
  if (cpkt->state != ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error(std::string("Command failed, state=") + std::to_string(cpkt->state));

  // If no ofm, skip the rest of validation
  auto bo_ofm = m_bo_array[IO_TEST_BO_OUTPUT].tbo;
  if (!bo_ofm)
    return;

  // Compare result with data in ofm.bin
  auto ofm_p = reinterpret_cast<char*>(bo_ofm->map());
  auto sz = bo_ofm->size();

  std::vector<char> buf_ofm_golden(sz);
  auto ofm_golden_p = reinterpret_cast<char*>(buf_ofm_golden.data());
  read_data_from_bin(m_local_data_path + "ofm.bin", 0, sz, reinterpret_cast<int*>(ofm_golden_p));

  auto count = ofm_mismatch_count(ofm_p, ofm_golden_p, sz, m_local_data_path + "ofm_format.ini");
  if (count)
    throw std::runtime_error(std::to_string(count) + " bytes result mismatch!!!");
}

void
elf_full_multi_uc_io_test_bo_set::
verify_result()
{
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  auto cpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
  if (cpkt->state != ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error(std::string("Command failed, state=") + std::to_string(cpkt->state));

  auto sz = m_uc_bos[0].ofm.tbo->size();
  std::vector<char> ofm_golden(sz);
  read_data_from_bin(m_local_data_path + "ofm.bin", 0, sz, reinterpret_cast<int*>(ofm_golden.data()));

  std::string err;
  for (size_t i = 0; i < m_uc_bos.size(); i++) {
    auto ofm = m_uc_bos[i].ofm.tbo;
    ofm->get()->sync(buffer_handle::direction::device2host, sz, 0);
    auto count = ofm_mismatch_count(reinterpret_cast<char*>(ofm->map()), ofm_golden.data(), sz,
      m_local_data_path + "ofm_format.ini");
    if (count)
      err += " CERT " + std::to_string(m_ctrl_cols[i].uc_index) + ": " + std::to_string(count) + " bytes";
  }
  if (!err.empty())
    throw std::runtime_error("Result mismatch," + err);
}

void
io_test_bo_set::
verify_result()
{
  // Verify command completion status
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  auto cpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
  if (cpkt->state != ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error(std::string("Command failed, state=") + std::to_string(cpkt->state));

  auto ofm_bo = m_bo_array[IO_TEST_BO_OUTPUT].tbo.get();
  auto ofm_p = reinterpret_cast<int8_t *>(ofm_bo->map());

  if (verify_output(ofm_p, m_local_data_path)) {
    dump_content();
    throw std::runtime_error("Test failed!!!");
  }
}

void
elf_io_negative_test_bo_set::
verify_result()
{
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  auto cpkt = reinterpret_cast<ert_packet *>(cbo->map());
  if (cpkt->state != m_expect_cmd_status) {
    throw std::runtime_error(std::string("Command status=") + std::to_string(cpkt->state) +
      ", expect=" + std::to_string(m_expect_cmd_status));
  }

  if (m_expect_cmd_status != ERT_CMD_STATE_TIMEOUT)
    return;

  if (m_is_aie4) {
    // An AIE failure arrives as a context-id-only firmware event with no
    // error_type and no app-health report, so the driver zero-fills the
    // cached context error and the async error is all there is to assert.
    verify_aie_async_error(m_dev, m_expect_err_code, m_last_err_timestamp);

    // A CERT context timeout does come with a report, except on a VF: a VF
    // registers no async report buffers by design, so a context error
    // reaches it without a health report.
    if (m_expect_ctx_error_type != no_ctx_error_type && !m_is_vf) {
      auto cdata = reinterpret_cast<ert_ctx_health_data_v1 *>(cpkt->data);
      verify_aie4_timeout_ctx_health(cdata, cbo->size() - sizeof(cpkt->header),
                                     m_expect_ctx_error_type);
    }
    return;
  }

  // In case of timeout, further check context health data
  auto cdata = reinterpret_cast<ert_ctx_health_data_v1 *>(cpkt->data);
  if (cdata->aie2.txn_op_idx != m_expect_ctx_health_val) {
    std::cerr << "Incorrect app health data:\n";
    std::cerr << "\tTXN OP ID: 0x" << std::hex << cdata->aie2.txn_op_idx << "\n";
    std::cerr << "\tContext PC: 0x" << std::hex << cdata->aie2.ctx_pc << "\n";
    std::cerr << "\tFatal Error Type: 0x" << std::hex << cdata->aie2.fatal_error_type << "\n";
    std::cerr << "\tFatal error exception type: 0x" << std::hex << cdata->aie2.fatal_error_exception_type << "\n";
    std::cerr << "\tFatal error exception PC: 0x" << std::hex << cdata->aie2.fatal_error_exception_pc << "\n";
    std::cerr << "\tFatal error app module: 0x" << std::hex << cdata->aie2.fatal_error_app_module << "\n";
    throw std::runtime_error(std::string("TXN op index=") + std::to_string(cdata->aie2.txn_op_idx) +
      ", expect=" + std::to_string(m_expect_ctx_health_val));
  }
}

void
elf_io_gemm_test_bo_set::
verify_result()
{
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  auto cpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
  if (cpkt->state != ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error(std::string("Command failed, state=") + std::to_string(cpkt->state));

  // Updating debug BO content after execution
  m_dbo.get()->sync(buffer_handle::direction::device2host, m_dbo->get_properties().size, 0);
  auto dbo_p = static_cast<int32_t *>(m_dbo->map(buffer_handle::map_type::write));

  if (m_is_aie4) {
    const uint32_t* words = reinterpret_cast<const uint32_t*>(dbo_p);

    // The debug BO holds one (core_idx, cycle_count) pair per SAVE_REGISTER in
    // the control code (gemm.elf has 12), and unwritten slots keep the
    // 0xffffffff host fill. Count the leading run of populated slots.
    size_t active_cores = 0;
    while (active_cores < m_npu3_num_cores &&
           words[active_cores * 2] == static_cast<uint32_t>(active_cores))
      ++active_cores;
    if (active_cores == 0)
      throw std::runtime_error(std::string("gemm debug BO has no populated cores, core_idx at slot 0 is ")
        + std::to_string(words[0]) + ", expected 0");

    // Otherwise the leading-run scan above would silently accept a wrong core_idx.
    constexpr uint32_t unwritten_core_idx = 0xffffffff;
    for (size_t i = active_cores; i < m_npu3_num_cores; i++) {
      if (words[i * 2] != unwritten_core_idx)
        throw std::runtime_error(std::string("bad debug BO core_idx at slot ") + std::to_string(i)
          + ", expected either " + std::to_string(i) + " or an unwritten slot, got "
          + std::to_string(words[i * 2]));
    }

    // Instrumentation only, never pass/fail. Each core computes 524288000
    // INT8 GEMM ops.
    constexpr uint64_t total_ops_per_core = 524288000;
    double total_cycles = 0.0;
    uint32_t min_cc = UINT32_MAX;
    uint32_t max_cc = 0;
    std::ostringstream percore;
    for (size_t i = 0; i < active_cores; i++) {
      const uint32_t cc = words[i * 2 + 1];

      total_cycles += cc;
      if (cc < min_cc)
        min_cc = cc;
      if (cc > max_cc)
        max_cc = cc;
      percore << (i ? ", " : "") << "c" << i << "=" << cc;
    }
    const double avg_cc = total_cycles / active_cores;
    std::cout << "gemm: populated cores=" << active_cores << " of " << m_npu3_num_cores
              << " [" << percore.str() << "]" << std::endl;

    // npu_curr_clk_max is the H-clock the run saw, npu_clk_max the top DPM level.
    const uint64_t clock_mhz =
      gemm_query_clock_mhz(m_dev, query::xrt_resource_raw::resource_type::npu_curr_clk_max);
    const uint64_t clock_max_mhz =
      gemm_query_clock_mhz(m_dev, query::xrt_resource_raw::resource_type::npu_clk_max);
    auto tops_at = [&](uint64_t mhz) -> double {
      if (!mhz || avg_cc <= 0.0)
        return 0.0;

      // ops * MHz * 1e6 / cycles gives ops per second, and 1e12 of those per TOPS.
      const double ops_per_sec_per_core =
        (static_cast<double>(total_ops_per_core) * mhz * 1e6) / avg_cc;
      return (ops_per_sec_per_core * active_cores) / 1e12;
    };

    std::ostringstream cyc;
    if (min_cc == max_cc)
      cyc << min_cc << " cycles/core";
    else
      cyc << "avg " << std::fixed << std::setprecision(1) << avg_cc
          << " cycles/core (min " << min_cc << ", max " << max_cc << ")";

    if (clock_mhz) {
      std::cout << "gemm: " << cyc.str()
                << " @ " << clock_mhz << "MHz = "
                << std::fixed << std::setprecision(2) << tops_at(clock_mhz) << " TOPS"
                << " (peak @" << clock_max_mhz << "MHz = "
                << std::fixed << std::setprecision(2) << tops_at(clock_max_mhz) << " TOPS)"
                << std::endl;
    } else {
      std::cout << "gemm: " << cyc.str() << " (clock unavailable)" << std::endl;
    }

    // Each core should take 64005 cycles. Real hardware can report higher
    // counts on some cores; keep a wide enough band that jitter is logged in
    // the TOPS summary above rather than failing.
    constexpr uint32_t expected_cycle_count = 64005;
    constexpr uint32_t cycle_count_tolerance_pct = 25;
    constexpr uint32_t cycle_count_slack =
      (expected_cycle_count * cycle_count_tolerance_pct + 99) / 100;
    for (size_t i = 0; i < active_cores; i++) {
      const uint32_t cc = words[i * 2 + 1];

      if (cc < expected_cycle_count - cycle_count_slack ||
          cc > expected_cycle_count + cycle_count_slack)
        throw std::runtime_error(std::string("bad debug BO cycle_count at core ") + std::to_string(i)
          + ", expected " + std::to_string(expected_cycle_count) + " +/-"
          + std::to_string(cycle_count_tolerance_pct) + "% ("
          + std::to_string(expected_cycle_count - cycle_count_slack) + ".."
          + std::to_string(expected_cycle_count + cycle_count_slack) + "), got " + std::to_string(cc));
    }
    return;
  }

  // Validating debug BO content (AIE2 / non-full-ELF).
  // The first 32 Dwords should be 0xde, the rest should be initial values
  int i = 0;
  while (i < 32) {
    if (dbo_p[i] != 0xde)
      throw std::runtime_error(std::string("bad debug bo content, expecting 222, got ")
        + std::to_string(dbo_p[i]) + "@" + std::to_string(i));
    ++i;
  }
  while (i < 1024) {
    if (dbo_p[i] != -1)
      throw std::runtime_error(std::string("bad debug bo content, expecting -1, got ")
        + std::to_string(dbo_p[i]) + "@" + std::to_string(i));
    ++i;
  }
}

void
elf_io_gemm_test_bo_set::
teardown(hw_ctx& hwctx)
{
  if (m_is_aie4 && m_dbo)
    m_dbo->unconfig(hwctx.get());
}

void
elf_io_gemm_test_bo_set::
run_across_suspend()
{
  hw_ctx hwctx{m_dev, m_tag.empty() ? nullptr : m_tag.c_str(), m_flow};

  // Configures the debug BO once; it is not configured again below.
  init_cmd(hwctx, false);
  sync_before_run();

  try {
    std::cout << "Run gemm before suspend" << std::endl;
    run_on_ctx(hwctx);

    // Clear the debug BO, so only the run after resume can fill it.
    auto size = m_dbo->get_properties().size;
    std::memset(m_dbo->map(buffer_handle::map_type::write), 0xff, size);
    m_dbo->sync(buffer_handle::direction::host2device, size, 0);

    std::cout << "Wait for auto-suspend" << std::endl;
    require_runtime_suspend(m_dev);

    std::cout << "Run gemm after resume" << std::endl;
    run_on_ctx(hwctx);
  } catch (...) {
    teardown(hwctx);
    throw;
  }
  teardown(hwctx);
}

void
io_test_bo_set_base::
teardown(hw_ctx&)
{
}

const char *
io_test_bo_set_base::
bo_type2name(int type)
{
  if (IO_TEST_BO_MAX_TYPES > io_test_bo_type_names.size())
    throw std::runtime_error("Missing BO type names in io_test_bo_type_names[]");
  return io_test_bo_type_names[type];
}

void
io_test_bo_set_base::
run(const std::vector<fence_handle*>& wait_fences,
  const std::vector<fence_handle*>& signal_fences, bool no_check_result)
{
  hw_ctx hwctx{m_dev, m_tag.empty() ? nullptr : m_tag.c_str(), m_flow};
  auto hwq = hwctx.get()->get_hw_queue();

  init_cmd(hwctx, false);
  sync_before_run();

  reset_cmd_header();

  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  for (const auto& fence : wait_fences)
    hwq->submit_wait(fence);
  hwq->submit_command(cbo->get());
  for (const auto& fence : signal_fences)
    hwq->submit_signal(fence);
  hwq->wait_command(cbo->get(), 0);

  sync_after_run();
  try {
    if (!no_check_result)
      verify_result();
  } catch (...) {
    teardown(hwctx);
    throw;
  }
  teardown(hwctx);
}

void
io_test_bo_set_base::
run()
{
  const std::vector<fence_handle*> sfences{};
  const std::vector<fence_handle*> wfences{};
  run(wfences, sfences, false);
}

void
io_test_bo_set_base::
run_no_check_result()
{
  const std::vector<fence_handle*> sfences{};
  const std::vector<fence_handle*> wfences{};
  run(wfences, sfences, true);
}

void
io_test_bo_set_base::
run_on_ctx(hw_ctx& hwctx, uint32_t timeout_ms)
{
  auto hwq = hwctx.get()->get_hw_queue();
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();

  reset_cmd_header();
  hwq->submit_command(cbo->get());
  if (!hwq->wait_command(cbo->get(), timeout_ms))
    throw std::runtime_error("command did not complete within " +
      std::to_string(timeout_ms) + " ms");

  sync_after_run();
  verify_result();
}

void
dpm_test_bo_set::
run_with_ctx(hw_ctx& hwctx)
{
  auto hwq = hwctx.get()->get_hw_queue();

  init_cmd(hwctx, false);
  sync_before_run();

  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  reset_cmd_header();

  hwq->submit_command(cbo->get());
  hwq->wait_command(cbo->get(), 0);

  sync_after_run();
  verify_result();
}

std::array<io_test_bo, IO_TEST_BO_MAX_TYPES>&
io_test_bo_set_base::
get_bos()
{
  return m_bo_array;
}

unsigned long
io_test_bo_set_base::
get_preemption_checkpoints()
{
  return 0;
}

unsigned long
elf_preempt_io_test_bo_set::
get_preemption_checkpoints()
{
  return m_total_fine_preemption_checkpoints;
}

const std::map<uint32_t, enum xrtErrorNum>
async_error_io_test_bo_set::
m_shim_event_err_num_map = {
  {64, XRT_ERROR_NUM_AIE_BUS},
  {65, XRT_ERROR_NUM_AIE_STREAM},
  {66, XRT_ERROR_NUM_AIE_STREAM},
  {67, XRT_ERROR_NUM_AIE_BUS},
  {68, XRT_ERROR_NUM_AIE_BUS},
  {69, XRT_ERROR_NUM_AIE_BUS},
  {70, XRT_ERROR_NUM_AIE_BUS},
  {71, XRT_ERROR_NUM_AIE_BUS},
  {72, XRT_ERROR_NUM_AIE_DMA},
  {73, XRT_ERROR_NUM_AIE_DMA},
  {74, XRT_ERROR_NUM_AIE_LOCK},
};

async_error_io_test_bo_set::
async_error_io_test_bo_set(device* dev)
  : m_last_err_timestamp(0), io_test_bo_set_base(dev, "", nullptr)
{
  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);
    size_t size;

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION: {
      auto size = 3 * sizeof(uint32_t);
      alloc_ctrl_bo(ibo, m_dev, size);

      auto instruction_p = ibo.tbo->map();
      // Error Event ID: 64
      // Expect "Row: 0, Col: 1, module 2, event ID 64, category 4" in dmesg
      uint32_t event_id = 0x00000040;
      instruction_p[0] = 0x02000000;
      instruction_p[1] = 0x00034008;
      instruction_p[2] = event_id;

      uint64_t err_num = m_shim_event_err_num_map.at(event_id);
      uint64_t err_drv = XRT_ERROR_DRIVER_AIE;
      uint64_t err_severity = XRT_ERROR_SEVERITY_CRITICAL;
      uint64_t err_module = XRT_ERROR_MODULE_AIE_PL;
      uint64_t err_class = XRT_ERROR_CLASS_AIE;
      m_expect_err_code = XRT_ERROR_CODE_BUILD(err_num, err_drv, err_severity, err_module, err_class);
      break;
    }
    default:
      break;
    }
  }
}

void
async_error_io_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_CU);
  ebuf.set_cu_idx(get_cu_idx(hwctx));
  ebuf.add_arg_64(1);
  ebuf.add_arg_64(0);
  ebuf.add_arg_64(0);
  ebuf.add_arg_64(0);
  ebuf.add_arg_64(0);
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  ebuf.add_arg_32(m_bo_array[IO_TEST_BO_INSTRUCTION].tbo->size() / sizeof(int32_t));

  if (dump)
    ebuf.dump();

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
async_error_io_test_bo_set::
verify_result()
{
  // Don't care about command completion status, it may succeed or timeout

  auto buf = device_query<query::xocl_errors>(m_dev);
  if (buf.empty())
    throw std::runtime_error("failed to get async errors, return empty information.");

  auto ect = query::xocl_errors::to_value(buf, XRT_ERROR_CLASS_AIE);
  xrtErrorCode err_code;
  xrtErrorTime err_timestamp;
  std::tie(err_code, err_timestamp) = ect;
  if (err_code != m_expect_err_code) {
    std::stringstream ss;
    ss << "failed to get async errors, unexpected error code, 0x" << std::hex << err_code
       << ", 0x" << std::hex << m_expect_err_code << ".";
    throw std::runtime_error(ss.str());
  }
  if (err_timestamp == m_last_err_timestamp) {
    std::stringstream ss;
    ss << "failed to get async errors, return old timestamp: " << m_last_err_timestamp << ".";
    throw std::runtime_error(ss.str());
  }
  m_last_err_timestamp = err_timestamp;
}

async_error_aie4_io_test_bo_set::
async_error_aie4_io_test_bo_set(device* dev, const std::string& tag)
  : m_expect_err_code(0), m_last_err_timestamp(0), io_test_bo_set_base(dev, tag, nullptr)
{
  auto elf_path = get_binary_path(dev, tag.empty() ? nullptr : tag.c_str(), m_flow);
  m_elf = xrt::elf(elf_path);
  auto mod = xrt::module{m_elf};
  auto kernel_name = get_kernel_name(dev, tag.empty() ? nullptr : tag.c_str(), m_flow);

  try {
    m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(kernel_name);
  } catch (const std::exception&) {
    m_kernel_index = elf_int::no_ctrl_code_id;
  }

  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION:
      create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::ctrltext);
      break;
    default:
      break;
    }
  }

  // bad_timeout.elf triggers AIE4 context error (UC firmware exception)
  // error_type = UC_CRITICAL_ERROR (5) or UC_COMPLETION_TIMEOUT (6)
  // Both map to KDS_EXEC error number
  uint64_t err_num = XRT_ERROR_NUM_KDS_EXEC;
  uint64_t err_drv = XRT_ERROR_DRIVER_AIE;
  uint64_t err_severity = XRT_ERROR_SEVERITY_CRITICAL;
  uint64_t err_module = XRT_ERROR_MODULE_AIE_CORE;
  uint64_t err_class = XRT_ERROR_CLASS_AIE;
  m_expect_err_code = XRT_ERROR_CODE_BUILD(err_num, err_drv, err_severity, err_module, err_class);
}

void
async_error_aie4_io_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_DPU);

  xrt_core::cuidx_type cu_idx{0};
  ebuf.set_cu_idx(cu_idx);

  if (dump)
    ebuf.dump();

  ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
    elf_patcher::buf_type::ctrltext, m_elf, m_kernel_index);

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
async_error_aie4_io_test_bo_set::
verify_result()
{
  auto buf = device_query<query::xocl_errors>(m_dev);
  if (buf.empty())
    throw std::runtime_error("failed to get async errors, return empty information.");

  auto ect = query::xocl_errors::to_value(buf, XRT_ERROR_CLASS_AIE);
  xrtErrorCode err_code;
  xrtErrorTime err_timestamp;
  std::tie(err_code, err_timestamp) = ect;

  if (err_code != m_expect_err_code) {
    std::stringstream ss;
    ss << "failed to get async errors, unexpected error code, 0x" << std::hex << err_code
       << ", expected 0x" << m_expect_err_code << ".";
    throw std::runtime_error(ss.str());
  }

  if (err_timestamp == m_last_err_timestamp) {
    std::stringstream ss;
    ss << "failed to get async errors, return old timestamp: " << m_last_err_timestamp << ".";
    throw std::runtime_error(ss.str());
  }
  m_last_err_timestamp = err_timestamp;

  // The health report is checked by elf_io_negative_test_bo_set, not here.
}

elf_io_aie_debug_test_bo_set::
elf_io_aie_debug_test_bo_set(device* dev, const std::string& tag, const flow_type* flow)
  : io_test_bo_set_base(dev, tag, flow)
{
  constexpr size_t COREDUMP_IFM_SIZE = 512 * 1024 * 4;
  constexpr size_t COREDUMP_WTS_SIZE = 20;
  const char* tag_c = tag.empty() ? nullptr : tag.c_str();
  m_is_full_elf = (get_flow_type(dev, tag_c, m_flow) == FULL_ELF);

  if (m_is_full_elf) {
    m_elf = xrt::elf(get_binary_path(dev, tag_c, m_flow));
    try {
      auto kernel_name = get_kernel_name(dev, tag_c, m_flow);
      m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(kernel_name);
    } catch (const std::exception&) {
      m_kernel_index = elf_int::no_ctrl_code_id;
    }
  } else {
    std::filesystem::path elf_path(get_binary_path(dev, tag_c, m_flow));
    elf_path.replace_extension(".elf");
    m_elf = xrt::elf(elf_path.string());
    try {
      auto kernel_name = get_kernel_name(dev, tag_c, m_flow);
      m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(kernel_name);
    } catch (const std::exception&) {
      m_kernel_index = elf_int::no_ctrl_code_id;
    }
  }

  for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
    auto& ibo = m_bo_array[i];
    auto type = static_cast<io_test_bo_type>(i);

    switch(type) {
    case IO_TEST_BO_CMD:
      alloc_cmd_bo(ibo, m_dev);
      break;
    case IO_TEST_BO_INSTRUCTION:
      create_ctrl_bo_from_elf(ibo, elf_patcher::buf_type::ctrltext);
      break;
    case IO_TEST_BO_INPUT:
      alloc_data_bo(ibo, m_dev, COREDUMP_IFM_SIZE, false);
      {
        uint32_t* in = reinterpret_cast<uint32_t*>(ibo.tbo->map());
        for (int j = 0; j < static_cast<int>(COREDUMP_IFM_SIZE / sizeof(uint32_t)); ++j)
          in[j] = 0xdeadface;
      }
      break;
    case IO_TEST_BO_OUTPUT:
      alloc_data_bo(ibo, m_dev, COREDUMP_IFM_SIZE, false);
      break;
    case IO_TEST_BO_PARAMETERS:
      alloc_data_bo(ibo, m_dev, COREDUMP_WTS_SIZE, false);
      break;
    case IO_TEST_BO_2ND_PARAMETERS:
      alloc_data_bo(ibo, m_dev, COREDUMP_WTS_SIZE, false);
      break;
    default:
      break;
    }
  }
}

void
elf_io_aie_debug_test_bo_set::
init_cmd(hw_ctx& hwctx, bool dump)
{
  exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_NPU);

  ebuf.set_cu_idx(get_cu_idx(hwctx));

  ebuf.add_arg_64(3);
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get(), "3");
  ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get(), "4");

  if (dump)
    ebuf.dump();

  ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
  ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
    elf_patcher::buf_type::ctrltext, m_elf, m_kernel_index);

  io_test_bo_set_base::init_cmd(hwctx, dump);
}

void
elf_io_aie_debug_test_bo_set::
verify_result()
{
  auto cbo = m_bo_array[IO_TEST_BO_CMD].tbo.get();
  auto cpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
  if (cpkt->state != ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error(std::string("Coredump test command failed, state=") + std::to_string(cpkt->state));

  auto bo_ofm = m_bo_array[IO_TEST_BO_OUTPUT].tbo;
  if (!bo_ofm)
    return;
  bo_ofm->get()->sync(buffer_handle::direction::device2host, bo_ofm->size(), 0);
  auto out = reinterpret_cast<uint32_t *>(bo_ofm->map());
  auto size = bo_ofm->size();
  for (auto i = 0; i < static_cast<int>(size / 4); i++) {
    if (out[i] != 0xdeadface)
      throw std::runtime_error("Test Failed\n");
  }
}
