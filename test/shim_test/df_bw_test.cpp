// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026, Advanced Micro Devices, Inc. All rights reserved.

#include "io.h"
#include "dev_info.h"
#include "dev_filter.h"
#include "exec_buf.h"

#include "core/common/device.h"
#include "core/include/ert.h"
#include "core/include/xrt/detail/xrt_mem.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <fcntl.h>
#include <linux/magic.h>
#include <spawn.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>


constexpr const char* df_bw_tag = "df_bw";

namespace {

// Size of each df_bw buffer: 1 GB for the partial ELF, else the binary's own.
size_t
df_bw_buf_size(const binary_info& info)
{
  if (info.flow == PARTIAL_ELF)
    return 1UL * 1024 * 1024 * 1024;
  return std::stoul(info.extra.at("buf_size"), nullptr, 0);
}

// A host BO, or a ubuf BO over @uptr when it is set.
std::shared_ptr<bo>
df_bw_data_bo(device *dev, void *uptr, size_t size)
{
  if (uptr)
    return std::make_shared<bo>(dev, uptr, size);
  return std::make_shared<bo>(dev, size);
}

/*
 * df_bw loopback verify: output must equal input word-for-word.
 * Uses output BO size so both npu4 and npu3 classes share this implementation.
 */
void
df_bw_verify(std::array<io_test_bo, IO_TEST_BO_MAX_TYPES>& bos)
{
  auto* cpkt = reinterpret_cast<ert_start_kernel_cmd*>(bos[IO_TEST_BO_CMD].tbo->map());
  if (cpkt->state != ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error("df_bw: command did not complete, state=" +
                             std::to_string(cpkt->state));

  auto* in_p  = reinterpret_cast<uint32_t*>(bos[IO_TEST_BO_INPUT].tbo->map());
  auto* out_p = reinterpret_cast<uint32_t*>(bos[IO_TEST_BO_OUTPUT].tbo->map());
  auto nwords = bos[IO_TEST_BO_OUTPUT].tbo->size() / sizeof(uint32_t);

  for (size_t i = 0; i < nwords; i++) {
    if (out_p[i] != in_p[i])
      throw std::runtime_error("df_bw: output mismatch at word " + std::to_string(i));
  }
}

/*
 * df_bw_io_test_bo_set - shim DMA loopback for npu4 (PARTIAL_ELF flow)
 *
 * Uses df_bw.xclbin + df_bw.elf (same binaries as xrt-smi validate).
 * ELF relocations: arg "3" = ifm, arg "5" = ofm (no reloc for arg "4").
 */
class df_bw_io_test_bo_set : public elf_io_test_bo_set
{
  static constexpr flow_type s_flow = PARTIAL_ELF;
public:
  // in_bo/out_bo, when given, are used as they are instead of new BOs.
  df_bw_io_test_bo_set(device *dev, void *in_uptr = nullptr, void *out_uptr = nullptr,
                       std::shared_ptr<bo> in_bo = nullptr, std::shared_ptr<bo> out_bo = nullptr)
    : elf_io_test_bo_set(dev, df_bw_tag, &s_flow)
  {
    const size_t buf_size = df_bw_buf_size(get_binary_info(dev, df_bw_tag, &s_flow));
    m_bo_array[IO_TEST_BO_INPUT].tbo  = in_bo ? in_bo : df_bw_data_bo(dev, in_uptr, buf_size);
    m_bo_array[IO_TEST_BO_OUTPUT].tbo = out_bo ? out_bo : df_bw_data_bo(dev, out_uptr, buf_size);
  }

  void
  init_cmd(hw_ctx& hwctx, bool dump) override
  {
    exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_NPU);
    ebuf.set_cu_idx(get_cu_idx(hwctx));

    ebuf.add_arg_64(3);                                          // arg 0: host_app
    ebuf.add_arg_64(0);                                          // arg 1: unused
    ebuf.add_arg_32(0);                                          // arg 2: unused
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get());   // arg 3: ifm (patched)
    ebuf.add_arg_64(0);                                          // arg 4: wts (no reloc)
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get());  // arg 5: ofm (patched)
    ebuf.add_arg_64(0);                                          // arg 6: unused
    ebuf.add_arg_64(0);                                          // arg 7: unused

    if (dump)
      ebuf.dump();

    ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
    ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
                         elf_patcher::buf_type::ctrltext, m_elf,
                         elf_int::no_ctrl_code_id);

    io_test_bo_set_base::init_cmd(hwctx, dump);
  }

  void
  verify_result() override
  {
    df_bw_verify(m_bo_array);
  }
};

/*
 * df_bw_elf_io_test_bo_set - shim DMA loopback for npu3/aie4 (FULL_ELF flow)
 *
 * ELF argument layout (ERT_START_DPU, patched via .rela.dyn):
 *   arg "0": ifm, arg "1": ofm
 */
class df_bw_elf_io_test_bo_set : public io_test_bo_set_base
{
  static constexpr flow_type s_flow = FULL_ELF;
public:
  // in_bo/out_bo, when given, are used as they are instead of new BOs.
  df_bw_elf_io_test_bo_set(device *dev, void *in_uptr = nullptr, void *out_uptr = nullptr,
                           std::shared_ptr<bo> in_bo = nullptr, std::shared_ptr<bo> out_bo = nullptr)
    : io_test_bo_set_base(dev, df_bw_tag, &s_flow)
  {
    const size_t buf_size = df_bw_buf_size(get_binary_info(dev, df_bw_tag, &s_flow));
    m_elf = xrt::elf(get_binary_path(dev, df_bw_tag, &s_flow));
    try {
      auto kname = get_kernel_name(dev, df_bw_tag, &s_flow);
      m_kernel_index = m_elf.get_handle()->get_ctrlcode_id(kname);
    } catch (...) {
      m_kernel_index = elf_int::no_ctrl_code_id;
    }

    m_bo_array[IO_TEST_BO_CMD].tbo = std::make_shared<bo>(dev, 0x1000ul, XCL_BO_FLAGS_EXECBUF);
    create_ctrl_bo_from_elf(m_bo_array[IO_TEST_BO_INSTRUCTION], elf_patcher::buf_type::ctrltext);
    m_bo_array[IO_TEST_BO_INPUT].tbo  = in_bo ? in_bo : df_bw_data_bo(dev, in_uptr, buf_size);
    m_bo_array[IO_TEST_BO_OUTPUT].tbo = out_bo ? out_bo : df_bw_data_bo(dev, out_uptr, buf_size);
  }

  void
  init_cmd(hw_ctx& hwctx, bool dump) override
  {
    exec_buf ebuf(*m_bo_array[IO_TEST_BO_CMD].tbo.get(), ERT_START_DPU);
    xrt_core::cuidx_type cu_idx{0};
    ebuf.set_cu_idx(cu_idx);

    ebuf.add_arg_64(2);
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_INPUT].tbo.get(),  "0");  // ifm
    ebuf.add_arg_bo(*m_bo_array[IO_TEST_BO_OUTPUT].tbo.get(), "1");  // ofm

    ebuf.add_ctrl_bo(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get());
    ebuf.patch_ctrl_code(*m_bo_array[IO_TEST_BO_INSTRUCTION].tbo.get(),
                         elf_patcher::buf_type::ctrltext, m_elf, m_kernel_index);

    if (dump)
      ebuf.dump();

    io_test_bo_set_base::init_cmd(hwctx, dump);
  }

  void
  verify_result() override
  {
    df_bw_verify(m_bo_array);
  }
};

} // namespace

void
TEST_df_bw(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();

  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);

  std::unique_ptr<io_test_bo_set_base> bo_set;
  if (info.flow == PARTIAL_ELF)
    bo_set = std::make_unique<df_bw_io_test_bo_set>(dev);
  else
    bo_set = std::make_unique<df_bw_elf_io_test_bo_set>(dev);

  auto& bos   = bo_set->get_bos();
  auto* in_p  = reinterpret_cast<uint32_t*>(bos[IO_TEST_BO_INPUT].tbo->map());
  auto* out_p = reinterpret_cast<uint32_t*>(bos[IO_TEST_BO_OUTPUT].tbo->map());
  auto nwords = bos[IO_TEST_BO_INPUT].tbo->size() / sizeof(uint32_t);

  for (size_t i = 0; i < nwords; i++) in_p[i]  = static_cast<uint32_t>(i);
  for (size_t i = 0; i < nwords; i++) out_p[i]  = 0xdeadbeef;

  constexpr int iterations = 10;
  /* Run loop — create hwctx and iterate iterations times */
  hw_ctx hwctx{dev, df_bw_tag, &info.flow};
  auto hwq = hwctx.get()->get_hw_queue();
  auto cbo = bos[IO_TEST_BO_CMD].tbo.get();

  bo_set->init_cmd(hwctx, false);
  bo_set->sync_before_run();

  unsigned long long total_ns = 0;
  for (int i = 0; i < iterations; i++) {
    bo_set->reset_cmd_header();
    auto start = std::chrono::high_resolution_clock::now();
    hwq->submit_command(cbo->get());
    hwq->wait_command(cbo->get(), WAIT_CMD_NO_TIMEOUT);
    auto end = std::chrono::high_resolution_clock::now();
    total_ns += std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
  }

  bo_set->sync_after_run();
  bo_set->verify_result();

  auto buf_size = bos[IO_TEST_BO_INPUT].tbo->size();
  auto avg_us   = total_ns / iterations / 1000;
  double bw     = (buf_size * 2.0 * iterations * 1e9) /
                  (total_ns * 1024.0 * 1024 * 1024);
  std::cout << "df_bw: " << iterations << " iterations"
            << ", avg latency: " << avg_us << " us"
            << ", bandwidth: " << bw << " GB/s" << std::endl;
}

namespace {

// Size of a PMD-mapped transparent huge page (2 MiB on x86-64), or 0 when the
// kernel has no THP support.
size_t
thp_pmd_size()
{
  std::ifstream f("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size");
  size_t size = 0;
  if (!(f >> size))
    return 0;
  return size;
}

// A private anonymous mapping of @size bytes starting on a @thp_size boundary.
std::shared_ptr<void>
map_thp_aligned(size_t size, size_t thp_size)
{
  size_t len = (size + thp_size - 1) & ~(thp_size - 1);
  void *raw = ::mmap(nullptr, len + thp_size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (raw == MAP_FAILED)
    throw std::system_error(errno, std::generic_category(), "mmap");

  auto start = reinterpret_cast<uintptr_t>(raw);
  auto aligned = (start + thp_size - 1) & ~(thp_size - 1);
  if (aligned > start)
    ::munmap(raw, aligned - start);
  if (auto tail = start + len + thp_size - (aligned + len))
    ::munmap(reinterpret_cast<void *>(aligned + len), tail);

  return std::shared_ptr<void>(reinterpret_cast<void *>(aligned),
                               [len](void *p) { ::munmap(p, len); });
}

std::unique_ptr<io_test_bo_set_base>
make_df_bw_ubuf_set(device *dev, flow_type flow, void *in, void *out,
                    std::shared_ptr<bo> in_bo = nullptr, std::shared_ptr<bo> out_bo = nullptr)
{
  if (flow == PARTIAL_ELF)
    return std::make_unique<df_bw_io_test_bo_set>(dev, in, out, in_bo, out_bo);
  return std::make_unique<df_bw_elf_io_test_bo_set>(dev, in, out, in_bo, out_bo);
}

void
fill_words(void *p, size_t size, bool pattern)
{
  auto *w = static_cast<uint32_t *>(p);
  for (size_t i = 0; i < size / sizeof(uint32_t); i++)
    w[i] = pattern ? static_cast<uint32_t>(i) : 0xdeadbeef;
}

} // namespace

/*
 * Cost of creating 1 GB user pointer BOs, for the page states an application
 * can hand over. Without PASID the driver pins the pages at creation, faulting
 * them in for write; with PASID it only registers the range, and the first
 * submit faults it in. Faulting the pages in costs, per state:
 *
 *  - fresh:     mmap() only; every page is allocated and zeroed.
 *  - written:   filled by the CPU; the pages are present, nothing to fault.
 *  - zero page: read by the CPU, which maps every page to the shared zero page
 *               read-only; faulting in for write breaks copy-on-write on each.
 *  - forked:    written, then shared with a child that stays alive; faulting
 *               in for write copies every page.
 *  - huge:      fresh, 2 MiB aligned, with MADV_HUGEPAGE.
 *
 * Each scenario is repeated, with new buffers every time, creating the input
 * BO first in even repetitions and the output BO first in odd ones. A BO
 * creation is the create ioctl, and without PASID on aie2 the shim's flush of
 * the new BO; with PASID the driver flushes the pages at the first submit.
 * Prints every creation, one more flush of the first BO, and per scenario
 * the median of the first and second creation and of the input and output
 * BO, which tells an order effect from a buffer effect. The first repetition
 * also runs two df_bw loopbacks on its two BOs; the first is verified.
 */
void
TEST_ubuf_create_cost(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  enum class state { fresh, written, zero_page, forked, huge };
  static const std::pair<state, const char *> scenarios[] = {
    { state::fresh, "fresh" },
    { state::written, "written" },
    { state::zero_page, "zero page" },
    { state::forked, "forked" },
    { state::huge, "huge" },
  };
  constexpr int reps = 4;
  const uint32_t timeout_ms = 60000;
  auto dev = sdev.get();
  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);
  const size_t size = df_bw_buf_size(info);
  const size_t page = sysconf(_SC_PAGESIZE);
  const size_t thp_size = thp_pmd_size();
  using clock = std::chrono::steady_clock;
  auto ms = [](clock::time_point a, clock::time_point b) {
    return std::chrono::duration<double, std::milli>(b - a).count();
  };
  auto median = [](std::vector<double> v) {
    std::sort(v.begin(), v.end());
    size_t n = v.size();
    return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
  };

  std::cout << "buffer size " << size << " bytes, " << reps << " repetitions per scenario"
            << std::endl;
  for (const auto& sc : scenarios) {
    if (sc.first == state::huge && !thp_size) {
      std::cout << sc.second << ": skipped, no transparent huge pages" << std::endl;
      continue;
    }

    std::vector<double> first_ms, second_ms, in_ms, out_ms;
    for (int rep = 0; rep < reps; rep++) {
      const bool in_first = rep % 2 == 0;

      std::shared_ptr<void> in, out;
      if (sc.first == state::huge) {
        in = map_thp_aligned(size, thp_size);
        out = map_thp_aligned(size, thp_size);
        for (auto *m : {in.get(), out.get()})
          ::madvise(m, size, MADV_HUGEPAGE);
      } else {
        in = map_ubuf_memory(size);
        out = map_ubuf_memory(size);
      }

      // Bring both buffers into the scenario's page state.
      int to_child[2] = { -1, -1 };
      pid_t child = -1;
      if (sc.first == state::written || sc.first == state::forked) {
        fill_words(in.get(), size, true);
        fill_words(out.get(), size, false);
      } else if (sc.first == state::zero_page) {
        volatile uint64_t sum = 0;
        for (auto *m : {static_cast<const char *>(in.get()), static_cast<const char *>(out.get())})
          for (size_t off = 0; off < size; off += page)
            sum += m[off];
      }
      if (sc.first == state::forked) {
        if (::pipe(to_child))
          throw std::system_error(errno, std::generic_category(), "pipe");
        child = ::fork();
        if (child < 0)
          throw std::system_error(errno, std::generic_category(), "fork");
        if (child == 0) {
          // Keep the pages shared until the parent has created its BOs.
          char c;
          ::close(to_child[1]);
          while (::read(to_child[0], &c, 1) < 0 && errno == EINTR)
            ;
          ::_exit(0);
        }
        ::close(to_child[0]);
      }

      std::shared_ptr<bo> in_bo, out_bo;
      void *first_buf = in_first ? in.get() : out.get();
      void *second_buf = in_first ? out.get() : in.get();
      auto t0 = clock::now();
      auto first_bo = std::make_shared<bo>(dev, first_buf, size);
      auto t1 = clock::now();
      auto second_bo = std::make_shared<bo>(dev, second_buf, size);
      auto t2 = clock::now();
      in_bo = in_first ? first_bo : second_bo;
      out_bo = in_first ? second_bo : first_bo;

      if (child > 0) {
        ::close(to_child[1]);
        ::waitpid(child, nullptr, 0);
      }

      first_ms.push_back(ms(t0, t1));
      second_ms.push_back(ms(t1, t2));
      in_ms.push_back(in_first ? ms(t0, t1) : ms(t1, t2));
      out_ms.push_back(in_first ? ms(t1, t2) : ms(t0, t1));
      std::cout << sc.second << " rep " << rep << ": " << (in_first ? "input" : "output")
                << " first " << ms(t0, t1) << " ms, " << (in_first ? "output" : "input")
                << " second " << ms(t1, t2) << " ms" << std::endl;

      // One more flush of the first BO, after the run: a sync from user space
      // between the creation and the run would hide a missing flush at
      // creation.
      auto time_flush = [&] {
        auto f0 = clock::now();
        first_bo->get()->sync(buffer_handle::direction::host2device, size, 0);
        std::cout << sc.second << " rep " << rep << ": one more flush "
                  << ms(f0, clock::now()) << " ms" << std::endl;
      };
      if (rep) {
        time_flush();
        continue;
      }

      // Run df_bw on the two BOs. Give the scenarios without data some, so the
      // run can be verified; the pages are populated now, so no fault. The
      // CPU writes the output buffer here, after its BO was created: write it
      // back too, not only the input, or the device-to-host sync after the run
      // writes the dirty lines still cached over what the device wrote (x86
      // CLFLUSH writes a line back before it invalidates it).
      //
      // Written and forked buffers got their data before their BOs existed,
      // the forked ones as copies the kernel made at creation: sync neither
      // of them, so that on aie2 only the shim's flush at creation (without
      // PASID), or the driver's at the first submit (with PASID), can make it
      // reach the device.
      const bool cpu_writes_input =
        sc.first == state::fresh || sc.first == state::huge || sc.first == state::zero_page;
      if (cpu_writes_input) {
        fill_words(in.get(), size, true);
        fill_words(out.get(), size, false);
        out_bo->get()->sync(buffer_handle::direction::host2device, size, 0);
      }
      auto set = make_df_bw_ubuf_set(dev, info.flow, in.get(), out.get(), in_bo, out_bo);
      hw_ctx hwctx{dev, df_bw_tag, &info.flow};
      auto hwq = hwctx.get()->get_hw_queue();
      set->init_cmd(hwctx, false);
      set->set_sync_inputs(cpu_writes_input);
      set->sync_before_run();
      auto cbo = set->get_bos()[IO_TEST_BO_CMD].tbo.get();
      double run_ms[2];
      for (int i = 0; i < 2; i++) {
        set->reset_cmd_header();
        auto r0 = clock::now();
        hwq->submit_command(cbo->get());
        if (!hwq->wait_command(cbo->get(), timeout_ms))
          throw std::runtime_error(std::string(sc.second) + ": loopback did not finish in " +
                                   std::to_string(timeout_ms) + " ms");
        run_ms[i] = ms(r0, clock::now());
        if (i == 0) {
          set->sync_after_run();
          set->verify_result();
        }
      }
      std::cout << sc.second << " rep 0: first run " << run_ms[0] << " ms, second run "
                << run_ms[1] << " ms" << std::endl;
      time_flush();
    }

    std::cout << sc.second << " median: first creation " << median(first_ms)
              << " ms, second " << median(second_ms) << " ms; input " << median(in_ms)
              << " ms, output " << median(out_ms) << " ms" << std::endl;
  }
}

namespace {

// /proc/self/pagemap entries of the @size bytes at @p, one per page.
std::vector<uint64_t>
read_pagemap(const void *p, size_t size)
{
  const size_t psz = sysconf(_SC_PAGESIZE);
  std::vector<uint64_t> ent(size / psz);
  int fd = ::open("/proc/self/pagemap", O_RDONLY);
  if (fd < 0)
    throw std::system_error(errno, std::generic_category(), "open /proc/self/pagemap");
  off_t off = reinterpret_cast<uintptr_t>(p) / psz * sizeof(uint64_t);
  ssize_t n = ::pread(fd, ent.data(), ent.size() * sizeof(uint64_t), off);
  int err = errno;
  ::close(fd);
  if (n != static_cast<ssize_t>(ent.size() * sizeof(uint64_t)))
    throw std::system_error(err, std::generic_category(), "read /proc/self/pagemap");
  return ent;
}

constexpr uint64_t pagemap_present = 1ULL << 63;
constexpr uint64_t pagemap_pfn = (1ULL << 55) - 1;

bool
swap_configured()
{
  std::ifstream swaps("/proc/swaps");
  std::string line;
  int lines = 0;
  while (std::getline(swaps, line))
    lines++;
  return lines > 1;     // a header, then one line per swap area
}

} // namespace

/*
 * In IOVA mode (force_iova) the driver pins the pages of a user pointer BO
 * and maps them for the device; reclaim must leave them where they are.
 * MADV_PAGEOUT runs the page reclaim of memory pressure on just the pages of
 * a range. With a pin, it keeps private anonymous pages mapped (it skips
 * pinned ones before it allocates swap), and it unmaps shmem pages, those of
 * MAP_SHARED | MAP_ANONYMOUS memory, but keeps them (pinned, they are not
 * freed), so that the CPU maps the same ones again when it touches them.
 *
 * For both kinds of memory: run a df_bw loopback, MADV_PAGEOUT the input and
 * the output, check that every page has the same PFN as before (present
 * already for private memory, after the CPU touched it for shmem), then write
 * a new pattern into the input with the CPU and run again: the device must
 * read what the CPU wrote, from the same pages. Needs swap, without which
 * MADV_PAGEOUT reclaims no anonymous or shmem page, pinned or not; PFNs are
 * only compared when readable (CAP_SYS_ADMIN).
 */
void
TEST_df_bw_ubuf_pinned_pageout(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  const uint32_t timeout_ms = 60000;
  auto dev = sdev.get();
  require_ubuf_pinned(dev);
  if (!swap_configured())
    throw test_skip("no swap: MADV_PAGEOUT reclaims no anonymous or shmem page");

  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);
  const size_t size = df_bw_buf_size(info);
  static const std::pair<ubuf_backing, const char *> backings[] = {
    { ubuf_backing::private_anon, "private anonymous" },
    { ubuf_backing::shared_anon, "shared anonymous (shmem)" },
  };

  for (const auto& b : backings) {
    set_ubuf_backing(b.first);
    std::shared_ptr<void> in, out;
    try {
      in = map_ubuf_memory(size);
      out = map_ubuf_memory(size);
    } catch (...) {
      set_ubuf_backing(ubuf_backing::heap);
      throw;
    }
    set_ubuf_backing(ubuf_backing::heap);
    fill_words(in.get(), size, true);
    fill_words(out.get(), size, false);

    // Pinned by the driver and flushed by the shim at creation.
    auto set = make_df_bw_ubuf_set(dev, info.flow, in.get(), out.get());
    hw_ctx hwctx{dev, df_bw_tag, &info.flow};
    auto hwq = hwctx.get()->get_hw_queue();
    auto cbo = set->get_bos()[IO_TEST_BO_CMD].tbo.get();
    auto& ibo = set->get_bos()[IO_TEST_BO_INPUT].tbo;
    auto& obo = set->get_bos()[IO_TEST_BO_OUTPUT].tbo;
    set->init_cmd(hwctx, false);
    set->set_sync_inputs(false);
    set->sync_before_run();

    auto run = [&](const char *what) {
      set->reset_cmd_header();
      hwq->submit_command(cbo->get());
      if (!hwq->wait_command(cbo->get(), timeout_ms))
        throw std::runtime_error(std::string(b.second) + ", " + what +
                                 ": loopback did not finish in " +
                                 std::to_string(timeout_ms) + " ms");
      set->sync_after_run();
      set->verify_result();
      std::cout << b.second << ", " << what << ": verified" << std::endl;
    };

    run("before MADV_PAGEOUT");

    auto in_before = read_pagemap(in.get(), size);
    auto out_before = read_pagemap(out.get(), size);
    for (auto *m : {in.get(), out.get()}) {
      if (::madvise(m, size, MADV_PAGEOUT)) {
        if (errno == EINVAL)
          throw test_skip("MADV_PAGEOUT is not supported");
        throw std::system_error(errno, std::generic_category(), "madvise MADV_PAGEOUT");
      }
    }

    // Compare with @before; @all_present requires every page to be mapped.
    auto check = [&](const char *name, const std::vector<uint64_t>& before,
                     const std::vector<uint64_t>& now, bool all_present) {
      size_t present = 0, moved = 0;
      for (size_t i = 0; i < now.size(); i++) {
        if (!(now[i] & pagemap_present))
          continue;
        present++;
        if ((now[i] & pagemap_pfn) != (before[i] & pagemap_pfn))
          moved++;
      }
      std::cout << b.second << ", " << name << ": " << present << "/" << now.size()
                << " pages mapped, " << moved << " on another page" << std::endl;
      if (moved)
        throw std::runtime_error(std::string(b.second) + ", " + name + ": " +
                                 std::to_string(moved) + " pinned pages were replaced");
      if (all_present && present != now.size())
        throw std::runtime_error(std::string(b.second) + ", " + name + ": " +
                                 std::to_string(now.size() - present) +
                                 " pinned pages were unmapped");
    };

    const bool private_mem = b.first == ubuf_backing::private_anon;
    check("input after MADV_PAGEOUT", in_before, read_pagemap(in.get(), size), private_mem);
    check("output after MADV_PAGEOUT", out_before, read_pagemap(out.get(), size), private_mem);

    // New data from the CPU, which maps the shmem pages again: they must be
    // the pinned ones, which the device then reads.
    auto *w = static_cast<uint32_t *>(in.get());
    for (size_t i = 0; i < size / sizeof(uint32_t); i++)
      w[i] = static_cast<uint32_t>(i) ^ 0xa5a5a5a5u;
    fill_words(out.get(), size, false);
    check("input after the CPU wrote it", in_before, read_pagemap(in.get(), size), true);
    check("output after the CPU wrote it", out_before, read_pagemap(out.get(), size), true);
    ibo->get()->sync(buffer_handle::direction::host2device, size, 0);
    obo->get()->sync(buffer_handle::direction::host2device, size, 0);

    run("after MADV_PAGEOUT, with new input");
  }
}

/*
 * With PASID, page out both buffers of a df_bw loopback between two runs, the
 * second with no sync of the input from user space: only its submit can fault
 * the data back in, from the file or from swap, into pages the device has not
 * seen, and on aie2 the driver must flush them. Before paging out, the CPU
 * zeroes the output and writes it back, so the second run verifies only if
 * the device wrote the pages faulted in for it.
 *
 * MADV_PAGEOUT takes a page out of memory only where it can go:
 *  - a MAP_SHARED file on a disk filesystem, always; msync() first, so its
 *    pages are clean and are dropped rather than only queued for writeback;
 *  - private anonymous and shared anonymous (shmem) memory, to swap, so only
 *    when swap is configured.
 * A backing none of whose pages left the mappings (pagemap shows them still
 * present, as a cgroup without swap leaves them) is reported and not counted;
 * the test is skipped if no backing had a page paged out.
 */
void
TEST_df_bw_ubuf_refault_pageout(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  const uint32_t timeout_ms = 60000;
  auto dev = sdev.get();
  require_ubuf_hmm(dev);

  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);
  const size_t size = df_bw_buf_size(info);
  std::vector<std::pair<ubuf_backing, const char *>> backings;
  std::string not_run;

  struct statfs sfs;
  const auto dir = ubuf_file_dir();
  if (::statfs(dir.c_str(), &sfs))
    not_run += "cannot stat " + dir + "; ";
  else if (sfs.f_type == TMPFS_MAGIC)
    not_run += dir + " is tmpfs, set XDNA_SHIM_UBUF_DIR to a disk filesystem; ";
  else
    backings.push_back({ ubuf_backing::shared_file, "file on disk" });
  if (swap_configured()) {
    backings.push_back({ ubuf_backing::private_anon, "private anonymous" });
    backings.push_back({ ubuf_backing::shared_anon, "shared anonymous (shmem)" });
  } else {
    not_run += "no swap for anonymous or shmem memory; ";
  }

  int tested = 0;
  for (const auto& b : backings) {
    set_ubuf_backing(b.first);
    std::shared_ptr<void> in, out;
    try {
      in = map_ubuf_memory(size);
      out = map_ubuf_memory(size);
    } catch (...) {
      set_ubuf_backing(ubuf_backing::heap);
      throw;
    }
    set_ubuf_backing(ubuf_backing::heap);
    fill_words(in.get(), size, true);
    fill_words(out.get(), size, false);

    auto set = make_df_bw_ubuf_set(dev, info.flow, in.get(), out.get());
    hw_ctx hwctx{dev, df_bw_tag, &info.flow};
    auto hwq = hwctx.get()->get_hw_queue();
    auto cbo = set->get_bos()[IO_TEST_BO_CMD].tbo.get();
    auto& obo = set->get_bos()[IO_TEST_BO_OUTPUT].tbo;
    set->init_cmd(hwctx, false);

    auto run = [&](const char *what) {
      set->sync_before_run();
      set->reset_cmd_header();
      hwq->submit_command(cbo->get());
      if (!hwq->wait_command(cbo->get(), timeout_ms))
        throw std::runtime_error(std::string(b.second) + ", " + what +
                                 ": loopback did not finish in " +
                                 std::to_string(timeout_ms) + " ms");
      set->sync_after_run();
      set->verify_result();
      std::cout << b.second << ", " << what << ": verified" << std::endl;
    };

    run("before MADV_PAGEOUT");

    // Zero the output from the CPU and write it back: the second run must
    // write the pattern again, into the pages faulted in for it.
    fill_words(out.get(), size, false);
    obo->get()->sync(buffer_handle::direction::host2device, size, 0);

    size_t left = 0, total = 0;
    for (auto *m : {in.get(), out.get()}) {
      if (b.first == ubuf_backing::shared_file && ::msync(m, size, MS_SYNC))
        throw std::system_error(errno, std::generic_category(), "msync");
      if (::madvise(m, size, MADV_PAGEOUT)) {
        if (errno == EINVAL)
          throw test_skip("MADV_PAGEOUT is not supported");
        throw std::system_error(errno, std::generic_category(), "madvise MADV_PAGEOUT");
      }
      for (auto e : read_pagemap(m, size))
        left += !(e & pagemap_present);
      total += size / sysconf(_SC_PAGESIZE);
    }
    std::cout << b.second << ": " << left << " of " << total
              << " pages paged out by MADV_PAGEOUT" << std::endl;
    if (!left) {
      std::cout << b.second << ": nothing paged out, not counted" << std::endl;
      continue;
    }

    // Leave the input to the submit: a sync from user space would fault it
    // back in through the CPU first.
    set->set_sync_inputs(false);
    run("after MADV_PAGEOUT");
    tested++;
  }

  if (!tested)
    throw test_skip("MADV_PAGEOUT paged out no page: " + not_run);
}

/*
 * A process that exits with a command still running on its ubufs: the mm goes
 * away (MMU_NOTIFY_RELEASE) while the device uses it. The child is this binary
 * again, run with XDNA_SHIM_UBUF_EXIT_CHILD=<device id>; it skips every other
 * device, queues 8 df_bw loopbacks on 1 GB ubufs and _exit()s without waiting:
 * with code 3 if one is still running, 2 if all have finished (the test is
 * then skipped). The parent requires code 3, the child gone within 30 s and
 * the same device to still run a ubuf IO afterwards.
 */
const char *ubuf_exit_test_name = "ubuf BO owner exits with a command in flight";

void
TEST_ubuf_exit_inflight(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);

  if (const char *target = std::getenv("XDNA_SHIM_UBUF_EXIT_CHILD")) {
    // The child runs this test for every device; act only on the parent's.
    if (std::strtoul(target, nullptr, 10) != id)
      throw test_skip("not the device under test");

    // Queue several loopbacks so the device is still busy when the exit tears
    // the address space down; they share the two user buffers.
    constexpr int queued = 8;
    const size_t size = df_bw_buf_size(info);
    auto in = map_ubuf_memory(size);
    auto out = map_ubuf_memory(size);
    fill_words(in.get(), size, true);
    fill_words(out.get(), size, false);

    hw_ctx hwctx{dev, df_bw_tag, &info.flow};
    auto hwq = hwctx.get()->get_hw_queue();
    std::vector<std::unique_ptr<io_test_bo_set_base>> sets;
    for (int i = 0; i < queued; i++) {
      sets.push_back(make_df_bw_ubuf_set(dev, info.flow, in.get(), out.get()));
      sets.back()->init_cmd(hwctx, false);
    }
    sets.front()->sync_before_run();
    for (auto& set : sets) {
      set->reset_cmd_header();
      hwq->submit_command(set->get_bos()[IO_TEST_BO_CMD].tbo->get());
    }

    // Exit only while a command is still running, or the test proves nothing.
    int unfinished = 0;
    for (auto& set : sets) {
      auto *cmd = reinterpret_cast<ert_start_kernel_cmd *>(
        set->get_bos()[IO_TEST_BO_CMD].tbo->map());
      if (cmd->state != ERT_CMD_STATE_COMPLETED)
        unfinished++;
    }
    std::cout << "child: " << unfinished << " of " << queued
              << " commands still running, exiting" << std::endl << std::flush;
    ::_exit(unfinished ? 3 : 2);
  }

  char exe[PATH_MAX];
  ssize_t n = ::readlink("/proc/self/exe", exe, sizeof(exe) - 1);
  if (n <= 0)
    throw std::system_error(errno, std::generic_category(), "readlink /proc/self/exe");
  exe[n] = '\0';

  std::vector<std::string> env_s;
  for (char **e = environ; *e; e++)
    env_s.emplace_back(*e);
  env_s.emplace_back("XDNA_SHIM_UBUF_EXIT_CHILD=" + std::to_string(id));
  std::vector<char *> envp;
  for (auto& e : env_s)
    envp.push_back(e.data());
  envp.push_back(nullptr);
  std::string name = ubuf_exit_test_name;
  char *argv[] = { exe, name.data(), nullptr };

  pid_t child;
  int err = ::posix_spawn(&child, exe, nullptr, nullptr, argv, envp.data());
  if (err)
    throw std::system_error(err, std::generic_category(), "posix_spawn");

  int status = 0;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
  while (::waitpid(child, &status, WNOHANG) == 0) {
    if (std::chrono::steady_clock::now() > deadline) {
      ::kill(child, SIGKILL);
      // A child stuck in an uninterruptible wait, such as the MMU notifier's
      // wait for the device, does not act on SIGKILL: do not wait for it
      // forever, or this test would hang on the very teardown hang it checks.
      auto kill_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
      bool reaped = false;
      while (!reaped && std::chrono::steady_clock::now() < kill_deadline) {
        reaped = ::waitpid(child, &status, WNOHANG) == child;
        if (!reaped)
          std::this_thread::sleep_for(std::chrono::milliseconds(100));
      }
      if (!reaped) {
        std::string wchan;
        std::ifstream("/proc/" + std::to_string(child) + "/wchan") >> wchan;
        throw std::runtime_error("process with a command in flight did not exit in 30 s, "
                                 "nor 10 s after SIGKILL, blocked in " +
                                 (wchan.empty() ? std::string("?") : wchan) +
                                 "; left unreaped");
      }
      throw std::runtime_error("process with a command in flight did not exit in 30 s");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  if (code == 2)
    throw test_skip("all commands finished before the process exited; nothing was in flight");
  if (code != 3)
    throw std::runtime_error("child did not exit with commands in flight on device " +
                             std::to_string(id) + ", status " + std::to_string(status));

  // The device must still work after the owner of a running ubuf went away.
  create_bo_set_for_device(dev, true)->run();
}

/*
 * MADV_DONTNEED on the input of a df_bw loopback, with nothing written to the
 * input since and no sync of it from user space: the submit must fault in new
 * pages, which the kernel zeroed through the CPU cache, and on aie2 the driver
 * must flush them, so the output must be all zeros. The old pages held a
 * pattern: a device still reading them, or reading the new pages before the
 * zeros reached memory, fails the check. The first run likewise needs the
 * input flushed by the driver at the first submit, as it is never synced from
 * user space.
 */
void
TEST_io_ubuf_refault_input(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  const uint32_t timeout_ms = 60000;
  auto dev = sdev.get();
  require_ubuf_hmm(dev);
  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);
  const size_t size = df_bw_buf_size(info);

  auto in = map_ubuf_memory(size);
  auto out = map_ubuf_memory(size);
  fill_words(in.get(), size, true);
  fill_words(out.get(), size, false);

  auto set = make_df_bw_ubuf_set(dev, info.flow, in.get(), out.get());
  hw_ctx hwctx{dev, df_bw_tag, &info.flow};
  auto hwq = hwctx.get()->get_hw_queue();
  auto cbo = set->get_bos()[IO_TEST_BO_CMD].tbo.get();
  set->init_cmd(hwctx, false);
  // The instructions only: the input is never synced from user space.
  set->set_sync_inputs(false);
  set->sync_before_run();

  auto run = [&](const char *what) {
    set->reset_cmd_header();
    hwq->submit_command(cbo->get());
    if (!hwq->wait_command(cbo->get(), timeout_ms))
      throw std::runtime_error(std::string(what) + ": loopback did not finish in " +
                               std::to_string(timeout_ms) + " ms");
    set->sync_after_run();
    set->verify_result();
    std::cout << what << ": verified" << std::endl;
  };

  run("after creation");

  if (::madvise(in.get(), size, MADV_DONTNEED))
    throw std::system_error(errno, std::generic_category(), "madvise MADV_DONTNEED");
  // No CPU write and no sync from user space until the run. The output still
  // holds the pattern, so a run that does not write it fails too.
  run("after MADV_DONTNEED on the input");
}

/*
 * MADV_DONTNEED on ubufs that a submitted command uses. A runlist of two df_bw
 * loopbacks, each on its own input and output ubufs: right after submitting
 * it, MADV_DONTNEED the second command's input and output, then wait. The
 * notifier must wait for the device before the pages leave the mappings, and
 * the mappings are shared, so MADV_DONTNEED drops only the PTEs and the data
 * stays: both commands must complete and write the right output.
 */
void
TEST_io_ubuf_invalidate_while_running(device::id_type id, std::shared_ptr<device>& sdev,
                                      arg_type& arg)
{
  constexpr int cmds_per_list = 2;
  const uint32_t timeout_ms = 60000;
  using clock = std::chrono::steady_clock;
  auto ms = [](clock::time_point a, clock::time_point b) {
    return std::chrono::duration<double, std::milli>(b - a).count();
  };
  auto dev = sdev.get();
  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);
  const size_t size = df_bw_buf_size(info);

  // Shared mappings keep their data across MADV_DONTNEED.
  struct shared_backing {
    shared_backing() { set_ubuf_backing(ubuf_backing::shared_anon); }
    ~shared_backing() { set_ubuf_backing(ubuf_backing::heap); }
  } shared;

  hw_ctx hwctx{dev, df_bw_tag, &info.flow};
  auto hwq = hwctx.get()->get_hw_queue();
  std::vector<std::shared_ptr<void>> in, out;    // outlive the BOs in sets
  std::vector<std::unique_ptr<io_test_bo_set_base>> sets;
  std::vector<bo*> cmds;
  for (int i = 0; i < cmds_per_list; i++) {
    in.push_back(map_ubuf_memory(size));
    out.push_back(map_ubuf_memory(size));
    // A different input per command, so a mixed-up buffer fails verification.
    auto *w = static_cast<uint32_t *>(in.back().get());
    for (size_t k = 0; k < size / sizeof(uint32_t); k++)
      w[k] = static_cast<uint32_t>(k) ^ (0x5a5a0000u * (i + 1));
    fill_words(out.back().get(), size, false);

    sets.push_back(make_df_bw_ubuf_set(dev, info.flow, in.back().get(), out.back().get()));
    auto& set = sets.back();
    set->init_cmd(hwctx, false);
    set->sync_before_run();
    // The CPU filled the output too: write it back before the device writes it.
    auto& obo = set->get_bos()[IO_TEST_BO_OUTPUT].tbo;
    obo->get()->sync(buffer_handle::direction::host2device, obo->size(), 0);
    set->reset_cmd_header();
    cmds.push_back(set->get_bos()[IO_TEST_BO_CMD].tbo.get());
  }

  auto cbo = std::make_unique<bo>(dev, 0x1000ul, XCL_BO_FLAGS_EXECBUF);
  io_test_init_runlist_cmd(cbo.get(), cmds);
  auto *pkt = reinterpret_cast<ert_packet *>(cbo->map());

  auto t_submit = clock::now();
  hwq->submit_command(cbo->get());
  auto t_madvise = clock::now();
  for (auto *p : {in[1].get(), out[1].get()}) {
    if (::madvise(p, size, MADV_DONTNEED))
      throw std::system_error(errno, std::generic_category(), "madvise MADV_DONTNEED");
  }
  auto t_madvised = clock::now();
  auto state_after_madvise = pkt->state;
  std::cout << "MADV_DONTNEED started " << ms(t_submit, t_madvise) << " ms after submit and took "
            << ms(t_madvise, t_madvised) << " ms; runlist state when it returned "
            << state_after_madvise << std::endl;

  if (!hwq->wait_command(cbo->get(), timeout_ms))
    throw std::runtime_error("runlist did not finish in " + std::to_string(timeout_ms) + " ms");
  std::cout << "runlist state " << pkt->state << ", wait returned "
            << ms(t_submit, clock::now()) << " ms after submit" << std::endl;
  if (pkt->state != ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error("runlist failed, state=" + std::to_string(pkt->state) +
                             ", error index " +
                             std::to_string(get_ert_cmd_chain_data(pkt)->error_index));

  for (int i = 0; i < cmds_per_list; i++) {
    // The commands of a completed runlist keep their submitted state.
    reinterpret_cast<ert_start_kernel_cmd *>(cmds[i]->map())->state = ERT_CMD_STATE_COMPLETED;
    sets[i]->sync_after_run();
    try {
      sets[i]->verify_result();
    } catch (const std::exception& e) {
      throw std::runtime_error("command " + std::to_string(i) + ": " + e.what());
    }
  }
  std::cout << cmds_per_list << " commands verified" << std::endl;
}

/*
 * munmap() a user pointer BO's range while a runlist that writes and reads it
 * runs. A runlist of two df_bw loopbacks chained through a middle buffer,
 * in -> mid -> out: the only way for the input's pattern to reach the output
 * is through mid. Right after submitting the runlist, munmap() mid, which the
 * first loopback is still writing (it copies 1 GB) and the second reads.
 *
 * MMU_NOTIFY_UNMAP does not wait for the device: munmap() must return at
 * once. With PASID the device reaches mid through the process page tables,
 * so once the range is unmapped its writes and reads of it fault in the
 * IOMMU, and the driver never faults the range in again. The runlist may then
 * time out or complete, depending on the part, but out must not hold the
 * input's pattern, which would mean the device used mid's pages after they
 * were freed. The device must still run a ubuf IO afterwards.
 *
 * Nothing reads mid through the CPU once it is unmapped: neither its BO nor
 * the BO sets that use it are synced from the device or verified, and only
 * out is checked, directly against the pattern.
 */
void
TEST_df_bw_ubuf_munmap_chain(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  const uint32_t timeout_ms = 60000;
  using clock = std::chrono::steady_clock;
  auto ms = [](clock::time_point a, clock::time_point b) {
    return std::chrono::duration<double, std::milli>(b - a).count();
  };
  auto dev = sdev.get();
  require_ubuf_hmm(dev);
  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);
  const size_t size = df_bw_buf_size(info);

  auto in = map_ubuf_memory(size);
  auto mid = map_ubuf_memory(size);
  auto out = map_ubuf_memory(size);
  fill_words(in.get(), size, true);
  fill_words(mid.get(), size, false);
  fill_words(out.get(), size, false);

  // One BO over mid, the output of the first loopback and the input of the
  // second.
  auto mid_bo = df_bw_data_bo(dev, mid.get(), size);
  std::unique_ptr<io_test_bo_set_base> sets[2] = {
    make_df_bw_ubuf_set(dev, info.flow, in.get(), nullptr, nullptr, mid_bo),
    make_df_bw_ubuf_set(dev, info.flow, nullptr, out.get(), mid_bo, nullptr),
  };
  auto& out_bo = sets[1]->get_bos()[IO_TEST_BO_OUTPUT].tbo;

  hw_ctx hwctx{dev, df_bw_tag, &info.flow};
  auto hwq = hwctx.get()->get_hw_queue();
  std::vector<bo*> cmds;
  for (auto& set : sets) {
    set->init_cmd(hwctx, false);
    set->sync_before_run();
    // The CPU filled the outputs too: write them back before the device
    // writes them.
    auto& obo = set->get_bos()[IO_TEST_BO_OUTPUT].tbo;
    obo->get()->sync(buffer_handle::direction::host2device, obo->size(), 0);
    set->reset_cmd_header();
    cmds.push_back(set->get_bos()[IO_TEST_BO_CMD].tbo.get());
  }

  auto cbo = std::make_unique<bo>(dev, 0x1000ul, XCL_BO_FLAGS_EXECBUF);
  io_test_init_runlist_cmd(cbo.get(), cmds);
  auto *pkt = reinterpret_cast<ert_packet *>(cbo->map());

  auto t_submit = clock::now();
  hwq->submit_command(cbo->get());
  auto t_unmap = clock::now();
  mid.reset();                          // munmap() mid
  auto t_unmapped = clock::now();
  auto state_after_unmap = pkt->state;
  std::cout << "munmap() started " << ms(t_submit, t_unmap) << " ms after submit and took "
            << ms(t_unmap, t_unmapped) << " ms; runlist state when it returned "
            << state_after_unmap << std::endl;

  if (!hwq->wait_command(cbo->get(), timeout_ms))
    throw std::runtime_error("runlist did not finish in " + std::to_string(timeout_ms) +
                             " ms after munmap()");
  std::cout << "runlist state " << pkt->state << ", error index "
            << get_ert_cmd_chain_data(pkt)->error_index << ", "
            << "wait returned " << ms(t_submit, clock::now()) << " ms after submit" << std::endl;

  // out only: mid is gone.
  out_bo->get()->sync(buffer_handle::direction::device2host, size, 0);
  const auto *o = static_cast<const uint32_t *>(out.get());
  const size_t nwords = size / sizeof(uint32_t);
  size_t same = 0;
  for (size_t i = 0; i < nwords; i++)
    same += o[i] == static_cast<uint32_t>(i);
  std::cout << same << " of " << nwords << " output words hold the input's pattern"
            << std::endl;
  if (same == nwords)
    throw std::runtime_error("the output holds the whole input, which only mid could carry "
                             "after it was unmapped");

  // The device must still work after the faults.
  create_bo_set_for_device(dev, true)->run();
}
