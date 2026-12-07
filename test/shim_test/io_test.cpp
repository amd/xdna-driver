// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2024-2026, Advanced Micro Devices, Inc. All rights reserved.

#include "io.h"
#include "hwctx.h"
#include "multi_threads.h"
#include "pm.h"
#include "speed.h"
#include "dev_info.h"
#include "dev_filter.h"
#include "io_param.h"
#include "thr_log.h"

#include "core/common/device.h"
#include "core/common/system.h"
#include "core/common/query_requests.h"
#include "core/include/ert.h"
#include "xrt/detail/xclbin.h"
#include "hwq.h"
#include <atomic>
#include <fstream>
#include <sstream>
#include <string>
#include <regex>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <system_error>
#include <thread>
#include <vector>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <csignal>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <signal.h>
#include <sys/wait.h>
#include <linux/magic.h>
#include <sys/statfs.h>
#include <sys/types.h>

// FIXME
#include "drm_local/amdxdna_accel.h"
// end of FIXME

using namespace xrt_core;

extern int open_accel_fd(device* dev);
extern std::string get_device_sysfs(device* dev);

namespace {

io_test_parameter io_test_parameters;

void
io_test_parameter_init(int perf, int type, int wait, bool debug = false)
{
  io_test_parameters.perf = perf;
  io_test_parameters.type = type;
  io_test_parameters.wait = wait;
  io_test_parameters.debug = debug;
}

std::unique_ptr<io_test_bo_set_base>
alloc_and_init_bo_set(device* dev, const char *tag, const flow_type* flow = nullptr)
{
  const auto& info = get_binary_info(dev, tag, flow);
  const std::string tag_str(tag ? tag : "");

  std::unique_ptr<io_test_bo_set_base> base;
  switch (info.flow) {
  case LEGACY:
    base = std::make_unique<io_test_bo_set>(dev);
    break;
  case PARTIAL_ELF:
    base = std::make_unique<elf_io_test_bo_set>(dev, tag_str, flow);
    break;
  case FULL_ELF:
    base = std::make_unique<elf_full_io_test_bo_set>(dev, tag_str, flow);
    break;
  case PREEMPT_PARTIAL_ELF:
  case PREEMPT_FULL_ELF:
    base = std::make_unique<elf_preempt_io_test_bo_set>(dev, tag_str, flow);
    break;
  default:
    throw std::runtime_error("Unknown flow type");
  }

  auto& bos = base->get_bos();

  if (io_test_parameters.type == IO_TEST_BAD_RUN) {
    if (info.flow != LEGACY)
      throw std::runtime_error("ELF flow can't support bad run");

    auto instruction_p = bos[IO_TEST_BO_INSTRUCTION].tbo->map();
    auto sz = bos[IO_TEST_BO_INSTRUCTION].tbo->size();
    std::memset(instruction_p, 0, sz);
    // Error Event ID: 64
    // Expect "Row: 0, Col: 1, module 2, event ID 64, category 4" in dmesg
    instruction_p[0] = 0x02000000;
    instruction_p[1] = 0x00034008;
    instruction_p[2] = 0x00000040;
  }

  if (io_test_parameters.debug) {
    for (int i = 0; i < IO_TEST_BO_MAX_TYPES; i++) {
      std::cout << io_test_bo_set::bo_type2name(i) << "'s size and init_offset: "
                << bos[i].tbo->size() << ", " << bos[i].init_offset << std::endl;
    }
  }

  return base;
}

void io_test_cmd_wait(hwqueue_handle *hwq, std::shared_ptr<bo> bo)
{
    if (io_test_parameters.wait == IO_TEST_POLL_WAIT) {
      auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
      bool printed = false;
      while (!hwq->poll_command(bo->get())) {
        if (!printed && std::chrono::steady_clock::now() > deadline) {
          printed = true;
          auto seq = static_cast<shim_xdna::cmd_buffer *>(bo->get())->wait_for_submitted();
          std::cout << "poll_command stuck for more than 2 seconds, seq=" << seq << std::endl;
          static_cast<shim_xdna::hwq *>(hwq)->dump();
          auto ret = hwq->wait_command(bo->get(), 1000 /* ms */);
          std::cout << "driver wait_command returned: " << ret
                    << (ret > 0 ? " (completed)" : " (timed out)") << std::endl;
        }
      }
    } else {
      hwq->wait_command(bo->get(), 0);
    }
}

void
reset_cmd_headers_before_submit(
  std::vector<std::unique_ptr<io_test_bo_set_base>>& bo_set,
  size_t list_idx, int cmds_per_list, ert_start_kernel_cmd* cmd_pkt)
{
  if (cmd_pkt->opcode == ERT_CMD_CHAIN) {
    size_t start_idx = list_idx * cmds_per_list;
    size_t end_idx = std::min(start_idx + static_cast<size_t>(cmds_per_list), bo_set.size());
    for (size_t i = start_idx; i < end_idx; i++)
      bo_set[i]->reset_cmd_header();
  } else {
    bo_set[list_idx]->reset_cmd_header();
  }
}

void
io_test_cmd_submit_and_wait_latency(
  hwqueue_handle *hwq,
  int total_cmd_submission,
  std::vector< std::pair<std::shared_ptr<bo>, ert_start_kernel_cmd *> >& cmdlist_bos,
  std::vector< std::unique_ptr<io_test_bo_set_base> >& bo_set,
  int cmds_per_list
  )
{
  int completed = 0;

  while (completed < total_cmd_submission) {
    size_t cmd_idx = 0;
    for (auto& cmd : cmdlist_bos) {
      auto cmd_hdl = std::get<0>(cmd).get()->get();
      auto cmd_pkt = std::get<1>(cmd);

      reset_cmd_headers_before_submit(bo_set, cmd_idx, cmds_per_list, cmd_pkt);

      hwq->submit_command(cmd_hdl);
      io_test_cmd_wait(hwq, std::get<0>(cmd));

      if (cmd_pkt->state != ERT_CMD_STATE_COMPLETED)
        throw std::runtime_error("Command " + std::to_string(completed) +
                                 " failed, state=" + std::to_string(cmd_pkt->state));

      completed++;
      cmd_idx++;
      if (completed >= total_cmd_submission)
        break;
      cmd_pkt->state = ERT_CMD_STATE_NEW;
    }
  }
}

void
io_test_cmd_submit_and_wait_thruput(
  hwqueue_handle *hwq,
  int total_cmd_submission,
  std::vector< std::pair<std::shared_ptr<bo>, ert_start_kernel_cmd *> >& cmdlist_bos,
  std::vector< std::unique_ptr<io_test_bo_set_base> >& bo_set,
  int cmds_per_list
  )
{
  int issued = 0;
  int completed = 0;
  size_t wait_idx = 0;

  for (size_t i = 0; i < cmdlist_bos.size(); i++) {
    auto cmd_hdl = std::get<0>(cmdlist_bos[i]).get()->get();
    auto cmd_pkt = std::get<1>(cmdlist_bos[i]);

    cmd_pkt->state = ERT_CMD_STATE_NEW;
    hwq->submit_command(cmd_hdl);
    if (++issued >= total_cmd_submission)
      break;
  }

  while (completed < issued) {
    io_test_cmd_wait(hwq, std::get<0>(cmdlist_bos[wait_idx]));
    auto cmd_pkt = std::get<1>(cmdlist_bos[wait_idx]);
    if (cmd_pkt->state != ERT_CMD_STATE_COMPLETED)
      throw std::runtime_error("Command failed, state=" + std::to_string(cmd_pkt->state));
    completed++;

    if (issued < total_cmd_submission) {
      auto cmd_hdl = std::get<0>(cmdlist_bos[wait_idx]).get()->get();

      reset_cmd_headers_before_submit(bo_set, wait_idx, cmds_per_list, cmd_pkt);

      cmd_pkt->state = ERT_CMD_STATE_NEW;
      hwq->submit_command(cmd_hdl);
      issued++;
    }

    if (++wait_idx == cmdlist_bos.size())
      wait_idx = 0;
  }
}

std::vector<std::pair<uint32_t, uint64_t>>
get_fine_preemption_counters(device *dev)
{
  std::vector<std::pair<uint32_t, uint64_t>> counters;

  // Per hardware context preemption layer (checkpoint) counters are now
  // exported through the aie-partitions report, so query aie_partition_info
  // instead of the raw RTOS telemetry. The counters are keyed by context id,
  // which matches hw_ctx::get_slotidx(). The context id is an unsigned 32-bit
  // uAPI value, so parse it as such to avoid signed narrowing/overflow.
  const auto partitions = device_query<query::aie_partition_info>(dev);
  for (const auto& partition : partitions) {
    auto ctx_id = static_cast<uint32_t>(std::stoul(partition.metadata.id));
    auto value = partition.preemption_layer_event;

    counters.emplace_back(ctx_id, value);
  }
  return counters;
}

int
force_fine_preemption(device *dev, bool control)
{
  try {
    device_update<query::preemption>(dev, static_cast<uint32_t>(control));
  }
  catch (const std::runtime_error& e) {
    if (errno == EACCES) {
      std::cerr << "User doesn't have admin privilege. Skipping force preemption.\n";
      return -1;
    }
  }
  catch (...) {
    throw std::runtime_error("Caught an unknown exception.");
  }

  return 0;
}

uint64_t
get_fine_preemption_counter_delta(device *dev, hw_ctx& ctx, std::vector<std::pair<uint32_t, uint64_t>>& pre)
{
  auto ctx_id = ctx.get()->get_slotidx();
  auto cur = get_fine_preemption_counters(dev);

  // Look up the layer preemption counter for a context by its id. The
  // aie-partitions report only lists active hardware contexts, so unlike the
  // old fixed-slot telemetry the counters must be matched by context id rather
  // than vector index. Both snapshots are taken while the context is alive, so
  // the entry must exist in each.
  auto counter_for = [](const std::vector<std::pair<uint32_t, uint64_t>>& counters,
                        uint32_t id) -> uint64_t {
    for (const auto& counter : counters) {
      if (counter.first == id)
        return counter.second;
    }
    throw std::runtime_error("Can't determine preemption counter for ctx!");
  };

  auto cur_count = counter_for(cur, ctx_id);
  auto pre_count = counter_for(pre, ctx_id);
  if (cur_count < pre_count)
    throw std::runtime_error("Fine preemption counter is smaller after the run!");

  return cur_count - pre_count;
}

uint64_t
get_npu_busy_time_ns()
{
  std::ostringstream dir_path;
  dir_path << "/proc/" << getpid() << "/fdinfo";

  DIR *dir = ::opendir(dir_path.str().c_str());
  if (!dir)
    throw std::runtime_error("Failed to open fdinfo directory!");

  struct dirent *de;
  static const std::regex re(R"(drm-engine-[^:]+:\s*([0-9]+)\s+ns)");

  while ((de = ::readdir(dir)) != nullptr) {
    if (de->d_name[0] == '.')
      continue;

    std::ostringstream fdinfo_path;
    fdinfo_path << dir_path.str() << "/" << de->d_name;

    std::ifstream ifs(fdinfo_path.str());
    if (!ifs)
      continue;

    std::string line;
    std::smatch match;
    while (std::getline(ifs, line)) {
      if (std::regex_search(line, match, re)) {
        ::closedir(dir);
        return std::stoull(match[1].str());
      }
    }
  }

  ::closedir(dir);
  throw std::runtime_error("Failed to find drm-engine entry!");
  return 0;
}

void
io_test(device::id_type id, device* dev, int total_hwq_submit, int num_cmdlist,
  int cmds_per_list, const char *tag, const flow_type* flow = nullptr)
{
  // Allocate set of BOs for command submission based on num_cmdlist and cmds_per_list
  // Intentionally this is done before context creation to make sure BO and context
  // are totally decoupled.
  std::vector< std::unique_ptr<io_test_bo_set_base> > bo_set;
  for (int i = 0; i < num_cmdlist * cmds_per_list; i++)
    bo_set.push_back(std::move(alloc_and_init_bo_set(dev, tag, flow)));

  bool preemption_enabled = false;
  if (io_test_parameters.type == IO_TEST_FORCE_PREEMPTION)
    preemption_enabled = !force_fine_preemption(dev, true);

  // Force preemption is a device-global, sticky setting. If anything between
  // here and the explicit disable below throws (e.g. hw context creation), the
  // flag would stay enabled and break context creation for every subsequent
  // test. This guard turns it back off on any early/exception exit; the success
  // path disarms it so the disable is not issued twice.
  struct preempt_guard {
    device* dev;
    bool armed;
    ~preempt_guard() {
      if (!armed)
        return;
      // Runs on the exception path too, possibly during stack unwinding, so a
      // throw here would call std::terminate. Best-effort disable, swallow all.
      try { force_fine_preemption(dev, false); } catch (...) {}
    }
  } preempt_off{dev, preemption_enabled};

  // Creating HW context for cmd submission
  hw_ctx hwctx{dev, tag, flow};
  auto hwq = hwctx.get()->get_hw_queue();

  // Snapshot the preemption counters after the context exists but before any
  // command runs. The counters are now sourced from the aie-partitions report,
  // which only lists active hardware contexts, so the baseline must be read
  // once this context is present. The firmware counter is cumulative per slot,
  // so this captures the correct starting value for the delta below.
  std::vector<std::pair<uint32_t, uint64_t>> pre_cntrs;
  if (preemption_enabled)
    pre_cntrs = get_fine_preemption_counters(dev);

  // Initialize cmd before submission
  for (auto& boset : bo_set) {
    boset->init_cmd(hwctx, io_test_parameters.debug);
    boset->sync_before_run();
  }

  // Creating list of commands to be submitted
  std::vector< std::pair<std::shared_ptr<bo>, ert_start_kernel_cmd *> > cmdlist_bos;
  if (cmds_per_list == 1) {
    // Single command per list, just send the command BO itself
    for (auto& boset : bo_set) {
      auto cbo = boset->get_bos()[IO_TEST_BO_CMD].tbo;
      auto cmdpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
      cmdlist_bos.push_back( {cbo, cmdpkt} );
    }
  } else {
    // Multiple commands per list, create and send the chained command
    std::vector<bo*> tmp_cmd_bos;
    for (auto& boset : bo_set) {
      auto subcmd_bo = boset->get_bos()[IO_TEST_BO_CMD].tbo.get();
      tmp_cmd_bos.push_back(subcmd_bo);
      if ((tmp_cmd_bos.size() % cmds_per_list) == 0) {
        auto cbo = std::make_unique<bo>(dev, 0x1000ul, XCL_BO_FLAGS_EXECBUF);
        auto cmdpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
        io_test_init_runlist_cmd(cbo.get(), tmp_cmd_bos);
        tmp_cmd_bos.clear();
        cmdlist_bos.push_back( {std::move(cbo), cmdpkt} );
      }
    }
  }

  // Submit commands and wait for results
  auto start = clk::now();
  auto start_busy = get_npu_busy_time_ns();
  if (io_test_parameters.perf == IO_TEST_THRUPUT_PERF)
    io_test_cmd_submit_and_wait_thruput(hwq, total_hwq_submit, cmdlist_bos, bo_set, cmds_per_list);
  else
    io_test_cmd_submit_and_wait_latency(hwq, total_hwq_submit, cmdlist_bos, bo_set, cmds_per_list);
  auto end_busy = get_npu_busy_time_ns();
  auto end = clk::now();

  // Verify preemption counters
  if (preemption_enabled) {
    force_fine_preemption(dev, false);
    preempt_off.armed = false;
    auto delta = get_fine_preemption_counter_delta(dev, hwctx, pre_cntrs);
    auto total_cmds = total_hwq_submit * num_cmdlist * cmds_per_list;
    auto expected_preemption_count = total_cmds * bo_set[0]->get_preemption_checkpoints();
    if (delta != expected_preemption_count)
      throw std::runtime_error("Preemption counter does not match expectation!");
  }

  // Verify result
  for (auto& boset : bo_set) {
    // In case of runlist submission, status of original cmd BO won't be updated.
    // Let's update them here to indicate success. If any cmd processing has failed,
    // we'll throw before we get here.
    auto cbo = boset->get_bos()[IO_TEST_BO_CMD].tbo;
    auto cmdpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
    cmdpkt->state = ERT_CMD_STATE_COMPLETED;
    boset->sync_after_run();
    //boset->dump_content();
    boset->verify_result();
  }

  // Report the performance numbers
  if (io_test_parameters.perf != IO_TEST_NO_PERF) {
    auto duration_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
    auto busy_ns = end_busy - start_busy;
    auto cps = (total_hwq_submit * cmds_per_list * 1e9) / duration_ns;
    auto latency_us = 1e6 / cps;
    std::cout << total_hwq_submit * cmds_per_list << " commands finished in "
              << duration_ns / 1000 << " us, " << cmds_per_list << " commands per list, "
              << cps << " Command/sec,"
              << " Average latency " << latency_us << " us,"
              << " Device was " << busy_ns * 100.0 / duration_ns << "% busy"
              << std::endl;
  }
}

struct dpm_clk_entry {
  uint32_t npuclk;
  uint32_t hclk;
};

const dpm_clk_entry npu4_dpm_table[] = {
  {396, 792},
  {600, 1056},
  {792, 1152},
  {975, 1267},
  {975, 1267},
  {1056, 1408},
  {1152, 1584},
  {1267, 1800},
};

constexpr int DPM_NUM_LEVELS = 8;
// The level POWER_MODE_MEDIUM selects.
constexpr int DPM_MID_LEVEL = (DPM_NUM_LEVELS - 1) / 2;
constexpr uint32_t DPM_COL_OPC = 4096;
constexpr uint32_t DPM_NOP_NUM_COL = 4;
constexpr uint32_t DPM_MAX_OPC = DPM_COL_OPC * DPM_NOP_NUM_COL;

constexpr uint32_t SYS_EFF_FACTOR = 2;

// Settled measured H-clocks of the same DPM level match within this, and those
// of different levels differ by more.
constexpr uint32_t HCLK_MATCH_PCT = 2;
// The measured H-clock has settled once it stays within this over the window.
constexpr uint32_t HCLK_SETTLE_PERMILLE = 5;
constexpr int HCLK_SETTLE_WINDOW_MS = 1000;
// The telemetry starts to follow a DPM level change a few hundred ms after it,
// so readings taken within this long of the change do not count toward
// settling.
constexpr int HCLK_SETTLE_WARMUP_MS = 1000;
constexpr int HCLK_SETTLE_TIMEOUT_MS = 20000;
constexpr int HCLK_POLL_MS = 100;

// The measured H-clock comes from the same platform firmware telemetry as the
// NPU sensors. Without it the driver reports the nominal H-clock of the
// programmed level instead, so the DPM tests cannot see the clock change and
// are skipped.
void
require_hclk_telemetry(device* dev)
{
  query::sdm_sensor_info::result_type sensors;

  try {
    sensors = device_query<query::sdm_sensor_info>(dev, query::sdm_sensor_info::sdr_req_type::power);
  } catch (const std::exception& e) {
    throw test_skip(std::string("NPU clock telemetry is not available: ") + e.what());
  }
  if (sensors.empty())
    throw test_skip("NPU clock telemetry is not available: no power sensor reported");
}

// H-clock measured by the platform firmware.
uint32_t
query_hclk(device* dev)
{
  // Use the in-process shim device query (no second open of the node).
  auto raw = device_query<query::clock_freq_topology_raw>(dev);

  // Validate the raw payload before trusting m_count and indexing the
  // flexible m_clock_freq[] array. sizeof(clock_freq_topology) already
  // accounts for one clock_freq entry.
  if (raw.size() < sizeof(clock_freq_topology))
    throw std::runtime_error("clock_freq_topology payload too small: " +
      std::to_string(raw.size()) + " bytes");
  auto topology = reinterpret_cast<const clock_freq_topology*>(raw.data());
  const int count = topology->m_count;
  const size_t needed = (count <= 0) ? sizeof(clock_freq_topology) :
    sizeof(clock_freq_topology) + static_cast<size_t>(count - 1) * sizeof(clock_freq);
  if (count < 0 || raw.size() < needed)
    throw std::runtime_error("clock_freq_topology payload truncated for " +
      std::to_string(count) + " entries");

  for (int i = 0; i < count; i++) {
    if (std::string(topology->m_clock_freq[i].m_name) == "H Clock")
      return topology->m_clock_freq[i].m_freq_Mhz;
  }
  throw std::runtime_error("H Clock not found in clock frequency topology");
}

void
set_power_mode(device* dev, int mode)
{
  // POWER_MODE_* values map 1:1 to query::performance_mode::power_type.
  device_update<query::performance_mode>(dev,
    static_cast<query::performance_mode::power_type>(mode));
}

// Wait for the measured H-clock to settle and return it. The firmware averages
// the measurement, so it takes seconds to follow a DPM level change. Device
// revisions run their own clock tables, so callers compare measurements with
// each other rather than with the nominal table.
uint32_t
settle_hclk(device* dev, const std::string& ctx)
{
  const auto window = std::chrono::milliseconds(HCLK_SETTLE_WINDOW_MS);
  const auto start = std::chrono::steady_clock::now();
  const auto warmup_end = start + std::chrono::milliseconds(HCLK_SETTLE_WARMUP_MS);
  const auto deadline = start + std::chrono::milliseconds(HCLK_SETTLE_TIMEOUT_MS);
  std::vector<std::pair<std::chrono::steady_clock::time_point, uint32_t>> samples;

  while (true) {
    uint32_t hclk = query_hclk(dev);
    auto now = std::chrono::steady_clock::now();
    if (now >= warmup_end)
      samples.emplace_back(now, hclk);

    // Compare every reading back to the newest one at or before the window
    // start, so a late poll cannot leave a single reading in the window.
    if (!samples.empty() && now - samples.front().first >= window) {
      uint32_t lo = hclk;
      uint32_t hi = hclk;
      for (auto it = samples.rbegin(); it != samples.rend(); ++it) {
        lo = std::min(lo, it->second);
        hi = std::max(hi, it->second);
        if (now - it->first >= window)
          break;
      }
      if ((hi - lo) * 1000 <= hclk * HCLK_SETTLE_PERMILLE) {
        std::cout << "  " << ctx << ": measured H-clock " << hclk << " MHz" << std::endl;
        return hclk;
      }
    }
    if (now >= deadline)
      throw std::runtime_error(ctx + ": measured H-clock did not settle within " +
                               std::to_string(HCLK_SETTLE_TIMEOUT_MS) + " ms, last " +
                               std::to_string(hclk) + " MHz");
    std::this_thread::sleep_for(std::chrono::milliseconds(HCLK_POLL_MS));
  }
}

bool
hclk_above(uint32_t lower, uint32_t higher)
{
  return higher * 100 > lower * (100 + HCLK_MATCH_PCT);
}

// Verify the measured H-clock is above one measured at a lower DPM level.
void
verify_hclk_above(uint32_t lower, uint32_t cur, const std::string& lower_ctx,
                  const std::string& ctx)
{
  if (!hclk_above(lower, cur))
    throw std::runtime_error(ctx + ": measured H-clock " + std::to_string(cur) +
                             " MHz is not above " + std::to_string(lower) + " MHz " +
                             lower_ctx);
}

// Verify the measured H-clock of a middle DPM level lies inside the range
// measured at the lowest and the highest level.
void
verify_hclk_between(uint32_t low, uint32_t cur, uint32_t high, const std::string& ctx)
{
  if (!hclk_above(low, cur) || !hclk_above(cur, high))
    throw std::runtime_error(ctx + ": measured H-clock " + std::to_string(cur) +
                             " MHz is not between " + std::to_string(low) + " and " +
                             std::to_string(high) +
                             " MHz measured at the lowest and highest DPM levels");
}

// QoS GOPs that make the driver pick @level. The driver computes
// req_gops = gops * fps * SYS_EFF_FACTOR and picks the lowest level whose
// capacity, DPM_MAX_OPC * hclk / 1000, covers it.
uint32_t
dpm_level_gops(int level)
{
  if (level == 0)
    return 1;

  uint32_t capacity = DPM_MAX_OPC * npu4_dpm_table[level].hclk / 1000 / SYS_EFF_FACTOR;
  uint32_t prev_capacity = DPM_MAX_OPC * npu4_dpm_table[level - 1].hclk / 1000 / SYS_EFF_FACTOR;
  return std::min(prev_capacity + 1, capacity);
}

// Create a context whose QoS makes the driver pick @level, and run a nop on it.
std::unique_ptr<hw_ctx>
create_dpm_level_ctx(device* dev, int level)
{
  xrt::hw_context::qos_type qos{
    {"gops", dpm_level_gops(level)},
    {"fps", 1},
    {"priority", 0x180},
  };

  std::cout << "  Creating context for level " << level << ": qos{gops=" << qos["gops"]
            << ", fps=1, priority=0x180}" << std::endl;
  auto ctx = std::make_unique<hw_ctx>(dev, qos, "nop");
  dpm_test_bo_set nop{dev, "nop"};
  nop.run_with_ctx(*ctx);
  return ctx;
}

// Verify a DPM level reached again measures the same as before.
void
verify_hclk_match(uint32_t ref, uint32_t cur, const std::string& ref_ctx, const std::string& ctx)
{
  uint32_t diff = (cur > ref) ? cur - ref : ref - cur;

  if (diff * 100 > ref * HCLK_MATCH_PCT)
    throw std::runtime_error(ctx + ": measured H-clock " + std::to_string(cur) +
                             " MHz differs from " + std::to_string(ref) + " MHz " + ref_ctx +
                             " by more than " + std::to_string(HCLK_MATCH_PCT) + "%");
}

/*
 * Runtime app-health query test (npu4/AIE2 and npu3/AIE4), single process.
 *
 * The test process creates APP_HEALTH_NUM_CTX preemptible "good run" contexts
 * (sharing its own pid, each with a distinct context_id), runs the workload
 * many times on each to accumulate runtime so firmware reports app-health,
 * then queries the firmware-reported health for every context via the XRT
 * core context_health_info query (the same path xrt-smi uses) both without a
 * filter (all contexts) and per (ctx_id, pid) pair.
 */
constexpr int APP_HEALTH_NUM_CTX = 2;          /* contexts created in this process */
constexpr int APP_HEALTH_WARMUP_ITERS = 1000;  /* workload replays per context */
constexpr int APP_HEALTH_QUERY_RETRIES = 10;   /* bounded query retries if health == 0 */

/*
 * Non-zero means firmware populated a live health report for this context.
 * AIE2 reports that as ctx_pc; AIE4 reports a uC count (ctx_pc is unused).
 */
uint32_t
app_health_marker(const xrt_core::query::context_health_info::smi_context_health& e)
{
  ert_ctx_health_data_v1 health{};

  if (e.health_data_raw.size() < sizeof(health))
    return 0;

  /* Copy into a properly-aligned local; health_data_raw is a byte buffer that
   * is not guaranteed to be aligned for ert_ctx_health_data_v1, so a direct
   * reinterpret_cast would be unaligned access / strict-aliasing UB. */
  std::memcpy(&health, e.health_data_raw.data(), sizeof(health));
  if (health.npu_gen == NPU_GEN_AIE4)
    return health.aie4.num_uc;
  return health.aie2.ctx_pc;
}

/* One persistent context plus its "good run" workload BO set. */
struct app_health_ctx_unit {
  std::unique_ptr<hw_ctx> ctx;
  std::unique_ptr<io_test_bo_set_base> boset;
};

}

void
TEST_io(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  unsigned int run_type = static_cast<unsigned int>(arg[0]);

  io_test_parameter_init(IO_TEST_NO_PERF, run_type, IO_TEST_IOCTL_WAIT);
  io_test(id, sdev.get(), 1, 1, arg[1], nullptr);
}

void
TEST_io_latency(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  unsigned int run_type = static_cast<unsigned int>(arg[0]);
  unsigned int wait_type = static_cast<unsigned int>(arg[1]);
  unsigned int total = static_cast<unsigned int>(arg[2]);

  io_test_parameter_init(IO_TEST_LATENCY_PERF, run_type, wait_type);
  io_test(id, sdev.get(), total, 1, 1, run_type == IO_TEST_NOOP_RUN ? "nop" : nullptr);
}

void
TEST_io_throughput(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  unsigned int run_type = static_cast<unsigned int>(arg[0]);
  unsigned int wait_type = static_cast<unsigned int>(arg[1]);
  unsigned int total = static_cast<unsigned int>(arg[2]);

  io_test_parameter_init(IO_TEST_THRUPUT_PERF, run_type, wait_type);
  io_test(id, sdev.get(), total, 8, 1, run_type == IO_TEST_NOOP_RUN ? "nop" : nullptr);
}

void
TEST_io_runlist_latency(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  unsigned int run_type = static_cast<unsigned int>(arg[0]);
  unsigned int wait_type = static_cast<unsigned int>(arg[1]);
  unsigned int total = static_cast<unsigned int>(arg[2]);
  const size_t max_cmd_per_list = 24;

  io_test_parameter_init(IO_TEST_LATENCY_PERF, run_type, wait_type);
  for (int cmds_per_list = 1; cmds_per_list <=32; cmds_per_list *=2) {
    if (cmds_per_list > max_cmd_per_list)
      cmds_per_list = max_cmd_per_list;
    int total_hwq_submit = total / cmds_per_list;
    io_test(id, sdev.get(), total_hwq_submit, 1, cmds_per_list,
      run_type == IO_TEST_NOOP_RUN ? "nop" : nullptr);
  }
}

void
TEST_io_runlist_throughput(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  unsigned int run_type = static_cast<unsigned int>(arg[0]);
  unsigned int wait_type = static_cast<unsigned int>(arg[1]);
  unsigned int total_commands = static_cast<unsigned int>(arg[2]);
  int num_bo_set = 256;
  const size_t max_cmd_per_list = 24;

  io_test_parameter_init(IO_TEST_THRUPUT_PERF, run_type, wait_type);
  for (int cmds_per_list = 1; cmds_per_list <= 32; cmds_per_list *= 2) {
    if (cmds_per_list > max_cmd_per_list)
      cmds_per_list = max_cmd_per_list;
    int num_cmdlist = num_bo_set / cmds_per_list;
    int total_hwq_submit = total_commands / cmds_per_list;
    io_test(id, sdev.get(), total_hwq_submit, num_cmdlist, cmds_per_list,
      run_type == IO_TEST_NOOP_RUN ? "nop" : nullptr);
  }
}

void
TEST_noop_io_with_dup_bo(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto boset = create_bo_set_for_device(sdev.get(), false, "nop");

  // Use same BO for both input and output
  boset->get_bos()[IO_TEST_BO_OUTPUT].tbo = boset->get_bos()[IO_TEST_BO_INPUT].tbo;
  auto ibo = boset->get_bos()[IO_TEST_BO_INSTRUCTION].tbo;
  std::memset(ibo->map(), 0, ibo->size());
  boset->run_no_check_result();
}

void
elf_io(device::id_type id, std::shared_ptr<device>& sdev,
  const std::vector<uint64_t>& arg, const char *tag, const flow_type* flow = nullptr)
{
  unsigned int run_type = static_cast<unsigned int>(arg[0]);

  io_test_parameter_init(IO_TEST_NO_PERF, run_type, IO_TEST_IOCTL_WAIT);
  io_test(id, sdev.get(), 1, 1, arg[1], tag, flow);
}

void
TEST_elf_io(device::id_type id, std::shared_ptr<device>& sdev, const std::vector<uint64_t>& arg)
{
  static const flow_type flow = PARTIAL_ELF;
  elf_io(id, sdev, arg, "good", &flow);
}

/*
 * Full-column full-ELF nop — one submission.  Looks up the "nop_full_col" tag
 * Distinct from the default "nop" ELF and from TEST_elf_io (PARTIAL_ELF "good" on
 * NPU1/NPU4).
 */
void
TEST_elf_nop_full_col_io(device::id_type id, std::shared_ptr<device>& sdev, const std::vector<uint64_t>& arg)
{
  static const flow_type flow = FULL_ELF;
  elf_io(id, sdev, arg, "nop_full_col", &flow);
}

void
TEST_preempt_elf_io(device::id_type id, std::shared_ptr<device>& sdev, const std::vector<uint64_t>& arg)
{
  static const flow_type flow = PREEMPT_PARTIAL_ELF;
  elf_io(id, sdev, arg, "good", &flow);
}

void
TEST_io_with_ubuf_bo(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto boset = create_bo_set_for_device(sdev.get(), true);
  boset->run();
}

/*
 * HMM tracking of ubuf BOs. Without PASID the driver pins a ubuf instead and
 * these invalidations never reach it, so they only run where PASID is on.
 */
namespace {

void
ubuf_madvise(io_test_bo& ibo, int advice, const char *what)
{
  if (!ibo.uptr)
    throw std::runtime_error(std::string(what) + " is not a ubuf BO");
  if (::madvise(ibo.uptr, ibo.usize, advice))
    throw std::system_error(errno, std::generic_category(), std::string("madvise ") + what);
}

// Back new ubufs with @backing for the lifetime of this object.
struct ubuf_backing_scope {
  explicit ubuf_backing_scope(ubuf_backing backing) { set_ubuf_backing(backing); }
  ~ubuf_backing_scope() { set_ubuf_backing(ubuf_backing::heap); }
};

}

/*
 * MADV_DONTNEED on the input ubufs: the driver marks them invalid and the next
 * submit faults in the new zero pages, which the CPU has refilled. If the
 * device kept using the old pages it would compute from stale data.
 */
void
TEST_io_ubuf_refault_input(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  ubuf_backing_scope mapped(ubuf_backing::private_anon);
  auto boset = create_bo_set_for_device(sdev.get(), true);
  boset->run();

  auto& bos = boset->get_bos();
  ubuf_madvise(bos[IO_TEST_BO_INPUT], MADV_DONTNEED, "input");
  if (bos[IO_TEST_BO_PARAMETERS].uptr)
    ubuf_madvise(bos[IO_TEST_BO_PARAMETERS], MADV_DONTNEED, "parameters");
  boset->reload_inputs();
  boset->clear_output();
  boset->run();
}

/*
 * MADV_DONTNEED on the output ubuf: the device must write the result into the
 * new pages the CPU now sees, not into the pages that were dropped.
 */
void
TEST_io_ubuf_refault_output(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  ubuf_backing_scope mapped(ubuf_backing::private_anon);
  auto boset = create_bo_set_for_device(sdev.get(), true);
  boset->run();

  ubuf_madvise(boset->get_bos()[IO_TEST_BO_OUTPUT], MADV_DONTNEED, "output");
  boset->run();
}

/*
 * Reclaim: back the ubufs with a file on a disk filesystem and MADV_PAGEOUT
 * them, which writes them back and evicts them. The data stays in the file, so
 * the next run must fault it back in and still verify without a reload.
 */
void
TEST_io_ubuf_refault_pageout(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  struct statfs sfs;
  auto dir = ubuf_file_dir();
  if (::statfs(dir.c_str(), &sfs))
    throw test_skip("cannot stat " + dir);
  if (sfs.f_type == TMPFS_MAGIC)
    throw test_skip(dir + " is tmpfs, its pages can only be paged out to swap; "
                    "set XDNA_SHIM_UBUF_DIR to a disk filesystem");

  ubuf_backing_scope file_backed(ubuf_backing::shared_file);
  auto boset = create_bo_set_for_device(sdev.get(), true);
  boset->run();

  auto& bos = boset->get_bos();
  size_t resident = 0, total = 0;
  for (auto type : {IO_TEST_BO_INPUT, IO_TEST_BO_PARAMETERS, IO_TEST_BO_OUTPUT}) {
    auto& ibo = bos[type];
    if (!ibo.uptr)
      continue;
    if (::madvise(ibo.uptr, ibo.usize, MADV_PAGEOUT)) {
      if (errno == EINVAL)
        throw test_skip("MADV_PAGEOUT is not supported");
      throw std::system_error(errno, std::generic_category(), "madvise MADV_PAGEOUT");
    }
    std::vector<unsigned char> vec(ibo.usize / sysconf(_SC_PAGESIZE));
    if (!::mincore(ibo.uptr, ibo.usize, vec.data())) {
      for (auto v : vec)
        resident += v & 1;
      total += vec.size();
    }
  }
  std::cout << resident << " of " << total << " pages still resident after MADV_PAGEOUT"
            << std::endl;

  boset->run();
}

namespace {

// One byte over a pipe; returns false if the other end went away.
bool
pipe_send(int fd)
{
  char c = 'x';
  return ::write(fd, &c, 1) == 1;
}

bool
pipe_wait(int fd)
{
  char c;
  return ::read(fd, &c, 1) == 1;
}

/*
 * A forked child that shares the parent's ubuf pages copy-on-write. Between
 * the parent's steps it can scribble over its own copy of some buffers, and at
 * the end it checks that its copy of the output still equals @snap, i.e. that
 * the device never wrote into the child's memory. It only uses async-signal-safe
 * calls plus memset/memcmp, never XRT.
 */
class cow_child {
public:
  cow_child(std::vector<io_test_bo *> scribble, io_test_bo& out, const std::vector<char>& snap)
  {
    if (::pipe(m_to_child) || ::pipe(m_to_parent))
      throw std::system_error(errno, std::generic_category(), "pipe");
    m_pid = ::fork();
    if (m_pid < 0)
      throw std::system_error(errno, std::generic_category(), "fork");
    if (m_pid == 0) {
      ::close(m_to_child[1]);
      ::close(m_to_parent[0]);
      if (!scribble.empty()) {
        if (!pipe_wait(m_to_child[0]))          // the parent has its own copy now
          ::_exit(3);
        for (auto *ibo : scribble)
          std::memset(ibo->uptr, 0x5a, ibo->usize);
        pipe_send(m_to_parent[1]);
      }
      if (!pipe_wait(m_to_child[0]))            // the parent's run is over
        ::_exit(3);
      ::_exit(std::memcmp(out.uptr, snap.data(), out.usize) ? 1 : 0);
    }
    ::close(m_to_child[0]);
    ::close(m_to_parent[1]);
  }

  ~cow_child()
  {
    if (m_pid > 0) {
      ::kill(m_pid, SIGKILL);
      ::waitpid(m_pid, nullptr, 0);
    }
    ::close(m_to_child[1]);
    ::close(m_to_parent[0]);
  }

  // Let the child scribble over its copy and wait until it has.
  void
  scribble()
  {
    if (!pipe_send(m_to_child[1]) || !pipe_wait(m_to_parent[0]))
      throw std::runtime_error("fork child went away");
  }

  // Let the child check its output and collect the verdict.
  void
  check_output_untouched()
  {
    int status = 0;
    pipe_send(m_to_child[1]);
    ::waitpid(m_pid, &status, 0);
    m_pid = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) == 3)
      throw std::runtime_error("fork child failed, status " + std::to_string(status));
    if (WEXITSTATUS(status))
      throw std::runtime_error("the device wrote into the fork child's copy of the output");
  }

private:
  pid_t m_pid = -1;
  int m_to_child[2] = { -1, -1 };
  int m_to_parent[2] = { -1, -1 };
};

std::vector<char>
ubuf_snapshot(io_test_bo& ibo)
{
  auto *p = static_cast<char *>(ibo.uptr);
  return std::vector<char>(p, p + ibo.usize);
}

// Page state of a ubuf from /proc/self/pagemap. Present and exclusively-mapped
// bits need no privilege; the PFN reads as 0 unless the caller has
// CAP_SYS_ADMIN.
struct ubuf_pages {
  size_t total = 0;
  size_t present = 0;
  size_t exclusive = 0;         // mapped by this process only, not shared CoW
  uint64_t first_pfn = 0;
};

ubuf_pages
ubuf_page_state(const io_test_bo& ibo)
{
  const uint64_t pm_present = 1ULL << 63;
  const uint64_t pm_exclusive = 1ULL << 56;
  const uint64_t pm_pfn = (1ULL << 55) - 1;
  const size_t psz = sysconf(_SC_PAGESIZE);
  ubuf_pages st;

  st.total = (ibo.usize + psz - 1) / psz;
  std::vector<uint64_t> ent(st.total);
  int fd = ::open("/proc/self/pagemap", O_RDONLY);
  if (fd < 0)
    throw std::system_error(errno, std::generic_category(), "open /proc/self/pagemap");
  off_t off = reinterpret_cast<uintptr_t>(ibo.uptr) / psz * sizeof(uint64_t);
  ssize_t n = ::pread(fd, ent.data(), ent.size() * sizeof(uint64_t), off);
  int err = errno;
  ::close(fd);
  if (n != static_cast<ssize_t>(ent.size() * sizeof(uint64_t)))
    throw std::system_error(err, std::generic_category(), "read /proc/self/pagemap");

  for (auto e : ent) {
    if (!(e & pm_present))
      continue;
    st.present++;
    if (e & pm_exclusive)
      st.exclusive++;
  }
  st.first_pfn = ent[0] & pm_pfn;
  return st;
}

void
print_ubuf_pages(const char *step, std::array<io_test_bo, IO_TEST_BO_MAX_TYPES>& bos)
{
  static const std::pair<int, const char *> names[] = {
    { IO_TEST_BO_INPUT, "input" },
    { IO_TEST_BO_PARAMETERS, "parameters" },
    { IO_TEST_BO_OUTPUT, "output" },
    { IO_TEST_BO_INTERMEDIATE, "intermediate" },
    { IO_TEST_BO_MC_CODE, "mc_code" },
  };

  std::cout << step << ":" << std::endl;
  for (const auto& n : names) {
    auto& ibo = bos[n.first];
    if (!ibo.uptr)
      continue;
    auto st = ubuf_page_state(ibo);
    std::cout << "  " << n.second << " @" << ibo.uptr << ": " << st.present << "/" << st.total
              << " pages present, " << st.exclusive << " exclusive, first pfn ";
    if (st.first_pfn)
      std::cout << "0x" << std::hex << st.first_pfn << std::dec;
    else
      std::cout << "n/a";
    std::cout << std::endl;
  }
}

}

/*
 * fork(), then the parent's CPU writes break copy-on-write: the parent gets new
 * input and output pages, and the child keeps the original ones, into which it
 * writes garbage. The device must read the parent's new input (or the result
 * is wrong), write the parent's new output, and leave the child's copy alone.
 */
void
TEST_io_ubuf_fork_cow(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  ubuf_backing_scope mapped(ubuf_backing::private_anon);
  auto boset = create_bo_set_for_device(sdev.get(), true);
  boset->run();

  auto& bos = boset->get_bos();
  std::vector<io_test_bo *> inputs = { &bos[IO_TEST_BO_INPUT] };
  if (bos[IO_TEST_BO_PARAMETERS].uptr)
    inputs.push_back(&bos[IO_TEST_BO_PARAMETERS]);
  auto snap = ubuf_snapshot(bos[IO_TEST_BO_OUTPUT]);

  cow_child child(inputs, bos[IO_TEST_BO_OUTPUT], snap);
  boset->reload_inputs();       // the parent writes first, so it gets new input pages
  child.scribble();             // the child's original pages now hold garbage
  boset->clear_output();        // new output pages for the parent
  boset->run();
  child.check_output_untouched();
}

/*
 * fork() with the output already zeroed, and no CPU write to any ubuf
 * afterwards: the first write to the shared, write-protected pages is the
 * driver's write fault at submit (HMM_PFN_REQ_WRITE). It has to break
 * copy-on-write, so the parent gets new pages, the result lands in the
 * parent's output, and the child's copy stays zero.
 *
 * Every step prints which ubuf pages the parent still shares with the child.
 *
 *  1. run once, so every ubuf page is present and holds valid data
 *  2. zero the output and flush it (clear_output)
 *  3. fork: the kernel write-protects the parent's private pages and shares
 *     them with the child (MMU_NOTIFY_PROTECTION_PAGE invalidates the ranges)
 *  4. run again in the parent: the submit faults the ranges in for write, and
 *     the kernel copies every shared page into a new page of the parent's
 *  5. the child compares its own copy of the output with the zero snapshot
 */
void
TEST_io_ubuf_fork_device_cow(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  ubuf_backing_scope mapped(ubuf_backing::private_anon);
  auto boset = create_bo_set_for_device(sdev.get(), true);
  auto& bos = boset->get_bos();
  auto& out = bos[IO_TEST_BO_OUTPUT];

  // 1 + 2
  boset->run();
  boset->clear_output();
  auto snap = ubuf_snapshot(out);
  print_ubuf_pages("before fork", bos);

  // 3. One pipe, parent to child: "my run is over, check your output now".
  int to_child[2];
  if (::pipe(to_child))
    throw std::system_error(errno, std::generic_category(), "pipe");

  pid_t pid = ::fork();
  if (pid < 0) {
    int err = errno;
    ::close(to_child[0]);
    ::close(to_child[1]);
    throw std::system_error(err, std::generic_category(), "fork");
  }

  if (pid == 0) {
    // Child: no XRT, no driver calls, only reads of its own copy, then _exit().
    char c;
    ssize_t n;
    ::close(to_child[1]);
    do {
      n = ::read(to_child[0], &c, 1);           // blocks until the parent writes
    } while (n < 0 && errno == EINTR);
    if (n != 1)
      ::_exit(3);                               // the parent went away
    ::_exit(std::memcmp(out.uptr, snap.data(), out.usize) ? 1 : 0);
  }

  // Parent
  ::close(to_child[0]);
  std::cout << "forked child " << pid << std::endl;
  print_ubuf_pages("after fork (expect 0 exclusive: shared with the child)", bos);

  std::string run_error;
  try {
    boset->run();
  } catch (const std::exception& e) {
    run_error = e.what();
    std::cout << "run after fork failed: " << run_error << std::endl;
  }
  print_ubuf_pages("after run (expect all exclusive: the driver broke copy-on-write)", bos);

  // 5
  int status = 0;
  char c = 'x';
  ssize_t n;
  do {
    n = ::write(to_child[1], &c, 1);
  } while (n < 0 && errno == EINTR);
  if (n != 1)
    std::cout << "could not wake the child: " << std::strerror(errno) << std::endl;
  ::close(to_child[1]);
  if (::waitpid(pid, &status, 0) != pid)
    throw std::system_error(errno, std::generic_category(), "waitpid");

  if (!WIFEXITED(status) || WEXITSTATUS(status) == 3)
    throw std::runtime_error("fork child failed, status " + std::to_string(status));
  bool child_touched = WEXITSTATUS(status) != 0;
  std::cout << "child's copy of the output: " << (child_touched ? "CHANGED" : "still zero")
            << std::endl;

  if (!run_error.empty())
    throw std::runtime_error("run after fork failed: " + run_error);
  if (child_touched)
    throw std::runtime_error("the device wrote into the fork child's copy of the output");
}

/*
 * mprotect() the output read-only and back: the permission change invalidates
 * the range, and the next run faults it in again with write access.
 */
void
TEST_io_ubuf_mprotect_roundtrip(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  ubuf_backing_scope mapped(ubuf_backing::private_anon);
  auto boset = create_bo_set_for_device(sdev.get(), true);
  boset->run();

  auto& out = boset->get_bos()[IO_TEST_BO_OUTPUT];
  if (::mprotect(out.uptr, out.usize, PROT_READ))
    throw std::system_error(errno, std::generic_category(), "mprotect read-only");
  if (::mprotect(out.uptr, out.usize, PROT_READ | PROT_WRITE))
    throw std::system_error(errno, std::generic_category(), "mprotect read-write");
  boset->clear_output();
  boset->run();
}

/*
 * Leave the output read-only after creating it writable: the driver keeps
 * asking for write access, so faulting the range in fails and so must the run.
 * The device must never write into the read-only pages.
 */
void
TEST_io_ubuf_mprotect_readonly(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  ubuf_backing_scope mapped(ubuf_backing::private_anon);
  auto boset = create_bo_set_for_device(sdev.get(), true);
  boset->run();

  auto& out = boset->get_bos()[IO_TEST_BO_OUTPUT];
  boset->clear_output();
  if (::mprotect(out.uptr, out.usize, PROT_READ))
    throw std::system_error(errno, std::generic_category(), "mprotect read-only");

  bool failed = false;
  try {
    boset->run();
  } catch (const std::exception& e) {
    std::cout << "run on a read-only output failed as expected: " << e.what() << std::endl;
    failed = true;
  }
  ::mprotect(out.uptr, out.usize, PROT_READ | PROT_WRITE);
  if (!failed)
    throw std::runtime_error("run on a read-only output ubuf succeeded");
}

/*
 * munmap() an input ubuf, then submit: the driver marks the range unmapped and
 * never faults it in again, so the device access fails and the command must
 * end in an error, not complete or hang.
 */
void
TEST_io_ubuf_munmap_submit(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  const uint32_t timeout_ms = 30000;
  ubuf_backing_scope mapped(ubuf_backing::private_anon);
  auto boset = create_bo_set_for_device(sdev.get(), true);
  auto& bos = boset->get_bos();
  auto& in = bos[IO_TEST_BO_INPUT];

  if (!in.umem)
    throw std::runtime_error("input is not a ubuf BO");

  hw_ctx hwctx{sdev.get(), "good"};
  auto hwq = hwctx.get()->get_hw_queue();
  boset->init_cmd(hwctx, false);
  boset->sync_before_run();          // the CPU cache flush still needs the mapping
  boset->reset_cmd_header();

  in.umem.reset();                   // munmap(): MMU_NOTIFY_UNMAP for the input range
  in.uptr = nullptr;

  auto cbo = bos[IO_TEST_BO_CMD].tbo.get();
  hwq->submit_command(cbo->get());
  if (!hwq->wait_command(cbo->get(), timeout_ms))
    throw std::runtime_error("command on an unmapped ubuf did not finish in " +
                             std::to_string(timeout_ms) + " ms");

  auto state = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map())->state;
  std::cout << "command state " << state << std::endl;
  if (state == ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error("command completed on an unmapped ubuf");
}

/*
 * A runlist of two commands, each with its own BOs: the two commands use
 * different input and output ubufs. munmap() the second command's input right
 * after submitting the runlist. munmap() does not wait for the device, so the
 * second command reads an input whose pages are gone: it must not produce a
 * correct result. The first command's BOs are untouched, so it must complete
 * with the right output, and the device must still work afterwards.
 */
void
TEST_io_ubuf_munmap_runlist(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  constexpr int cmds_per_list = 2;
  const uint32_t timeout_ms = 30000;
  using clock = std::chrono::steady_clock;
  auto ms = [](clock::time_point a, clock::time_point b) {
    return std::chrono::duration<double, std::milli>(b - a).count();
  };
  auto dev = sdev.get();
  ubuf_backing_scope mapped(ubuf_backing::private_anon);

  hw_ctx hwctx{dev, "good"};
  auto hwq = hwctx.get()->get_hw_queue();
  std::vector<std::unique_ptr<io_test_bo_set_base>> sets;
  std::vector<bo*> cmds;
  for (int i = 0; i < cmds_per_list; i++) {
    sets.push_back(create_bo_set_for_device(dev, true));
    sets.back()->init_cmd(hwctx, false);
    sets.back()->clear_output();
    sets.back()->sync_before_run();
    sets.back()->reset_cmd_header();
    cmds.push_back(sets.back()->get_bos()[IO_TEST_BO_CMD].tbo.get());
  }

  auto& bos0 = sets[0]->get_bos();
  auto& bos1 = sets[1]->get_bos();
  auto& in1 = bos1[IO_TEST_BO_INPUT];
  if (!bos0[IO_TEST_BO_INPUT].umem || !in1.umem ||
      !bos0[IO_TEST_BO_OUTPUT].umem || !bos1[IO_TEST_BO_OUTPUT].umem)
    throw std::runtime_error("input or output is not a ubuf BO");
  if (bos0[IO_TEST_BO_INPUT].uptr == in1.uptr ||
      bos0[IO_TEST_BO_OUTPUT].uptr == bos1[IO_TEST_BO_OUTPUT].uptr)
    throw std::runtime_error("the two commands share an input or output ubuf");

  auto cbo = std::make_unique<bo>(dev, 0x1000ul, XCL_BO_FLAGS_EXECBUF);
  io_test_init_runlist_cmd(cbo.get(), cmds);
  auto *pkt = reinterpret_cast<ert_packet *>(cbo->map());
  auto *chain = get_ert_cmd_chain_data(pkt);

  auto t_submit = clock::now();
  hwq->submit_command(cbo->get());
  auto t_unmap = clock::now();
  in1.umem.reset();                   // munmap() the second command's input
  in1.uptr = nullptr;
  auto t_unmapped = clock::now();
  std::cout << "munmap() started " << ms(t_submit, t_unmap) << " ms after submit and took "
            << ms(t_unmap, t_unmapped) << " ms" << std::endl;

  if (!hwq->wait_command(cbo->get(), timeout_ms))
    throw std::runtime_error("runlist did not finish in " + std::to_string(timeout_ms) +
                             " ms after munmap()");
  std::cout << "runlist state " << pkt->state << ", error index " << chain->error_index
            << ", " << ms(t_submit, clock::now()) << " ms from submit to completion"
            << std::endl;

  // The commands of a runlist keep their submitted state; mark the ones that
  // ran to completion before checking their output.
  auto verify = [&](int i) {
    reinterpret_cast<ert_start_kernel_cmd *>(cmds[i]->map())->state = ERT_CMD_STATE_COMPLETED;
    sets[i]->sync_after_run();
    sets[i]->verify_result();
  };

  // Whether the first command ran shows in its output, which was cleared
  // before the run: error_index does not tell, a runlist that times out
  // without a firmware health report has it at 0.
  try {
    verify(0);
  } catch (const std::exception& e) {
    throw std::runtime_error("first command (runlist state " + std::to_string(pkt->state) +
                             ", error index " + std::to_string(chain->error_index) + "): " +
                             e.what());
  }
  std::cout << "first command: output verified" << std::endl;

  if (pkt->state == ERT_CMD_STATE_COMPLETED) {
    bool correct = true;
    try {
      verify(1);
    } catch (const std::exception&) {
      correct = false;
    }
    if (correct)
      throw std::runtime_error("second command produced the right output although its "
                               "input was unmapped before it ran");
    std::cout << "second command: completed with a wrong output" << std::endl;
  } else {
    std::cout << "second command: failed" << std::endl;
  }

  // The device must still work after a command hit an unmapped ubuf.
  create_bo_set_for_device(dev, true)->run();
}

/*
 * munmap() a ubuf right after submitting a runlist whose job uses it and then
 * hangs: a good command on ubufs (index 0) followed by long_run (index 1), which
 * keeps the context busy until the firmware times it out. Both are one job, so
 * the job that holds the ubuf is still in flight, stuck, while munmap() runs.
 * A driver that waits for a BO's jobs before letting its memory go would make
 * munmap() wait for the hang to be recovered.
 *
 * Nothing may hang: munmap() must return, the runlist must finish (it times
 * out), and the device must still run a ubuf IO afterwards. The test prints
 * how long munmap() took and whether the runlist was still running by then.
 */
void
TEST_io_ubuf_munmap_behind_timeout(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  static const flow_type flow_full = FULL_ELF;
  const uint32_t timeout_ms = 60000;
  using clock = std::chrono::steady_clock;
  auto ms = [](clock::time_point a, clock::time_point b) {
    return std::chrono::duration<double, std::milli>(b - a).count();
  };
  auto dev = sdev.get();

  ubuf_backing_scope mapped(ubuf_backing::private_anon);
  hw_ctx hwctx{dev, "good", &flow_full};
  auto hwq = hwctx.get()->get_hw_queue();

  auto good = create_bo_set_for_device(dev, true, "good", &flow_full);
  auto& in = good->get_bos()[IO_TEST_BO_INPUT];
  if (!in.umem)
    throw std::runtime_error("input is not a ubuf BO");
  good->init_cmd(hwctx, false);
  good->sync_before_run();

  auto longrun = create_bo_set_for_device(dev, false, "long_run");
  longrun->init_cmd(hwctx, false);
  longrun->sync_before_run();

  // Runlist: good on ubufs (index 0), then long_run (index 1).
  std::vector<bo*> cmds = {
    good->get_bos()[IO_TEST_BO_CMD].tbo.get(),
    longrun->get_bos()[IO_TEST_BO_CMD].tbo.get(),
  };
  auto cbo = std::make_unique<bo>(dev, 0x1000ul, XCL_BO_FLAGS_EXECBUF);
  io_test_init_runlist_cmd(cbo.get(), cmds);
  auto *pkt = reinterpret_cast<ert_packet *>(cbo->map());

  auto t_submit = clock::now();
  hwq->submit_command(cbo->get());
  auto t_unmap = clock::now();
  in.umem.reset();                    // munmap() the input of the runlist's job
  auto t_unmapped = clock::now();
  bool running = pkt->state < ERT_CMD_STATE_COMPLETED;
  std::cout << "munmap() took " << ms(t_unmap, t_unmapped) << " ms, "
            << ms(t_submit, t_unmapped) << " ms after submit; the runlist "
            << (running ? "was still running" : "had already finished") << std::endl;

  if (!hwq->wait_command(cbo->get(), timeout_ms))
    throw std::runtime_error("runlist did not finish in " + std::to_string(timeout_ms) +
                             " ms after munmap()");
  std::cout << "runlist state " << pkt->state << ", finished " << ms(t_submit, clock::now())
            << " ms after submit" << std::endl;

  // The device must still work after the hang and the unmapped ubuf.
  create_bo_set_for_device(dev, true)->run();
}

void
TEST_write_to_readonly_uptr_bo(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto boset = create_bo_set_for_device(sdev.get());
  auto& ofm_bo = boset->get_bos()[IO_TEST_BO_OUTPUT];
  auto saved_tbo = ofm_bo.tbo;
  size_t ofm_size = saved_tbo->size();

  // Back the output BO with a file-backed read-only MAP_SHARED mmap. The
  // kernel will mark the resulting ubuf BO as read-only (no VM_WRITE on the
  // VMA) and map it to the device with IOMMU_READ only. Any NPU write into
  // this BO will fault; the command must fail rather than silently corrupting
  // memory it has no write permission for.
  //
  // saved_tbo is restored on both the normal and exception paths so that the
  // ubuf-backed BO (which holds a pointer into f's mmap) is always dropped
  // before f goes out of scope, regardless of declaration order.
  mmapped_file f(ofm_size, true);
  ofm_bo.tbo = std::make_shared<bo>(sdev.get(), f.get(), ofm_size, XCL_BO_FLAGS_HOST_ONLY, 0);
  try {
    boset->run();
  } catch (...) {
    ofm_bo.tbo = std::move(saved_tbo);
    throw;
  }
  ofm_bo.tbo = std::move(saved_tbo);
}

/* Longer than the driver's 5 s runtime autosuspend delay. */
static constexpr int pm_idle_seconds = 8;

/*
 * An AIE4 VF does not runtime suspend: firmware powers the AIE down by itself
 * once no context has work. Stay idle past the autosuspend delay, check that
 * the VF is still active, and submit again on the same BO set.
 */
void
TEST_vf_no_runtime_suspend(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  const std::string sysfs = get_device_sysfs(dev);
  auto boset = create_bo_set_for_device(dev);

  boset->run();
  std::cout << "Idle " << pm_idle_seconds << " seconds" << std::endl;
  sleep(pm_idle_seconds);
  require_runtime_active(sysfs, "VF");
  boset->run();
}

/*
 * The PF stays awake while any VF exists: every VF depends on the PF firmware,
 * and the PF cannot tell whether a VF is busy. Check this VF's PF after the VF
 * has been idle past the autosuspend delay.
 */
void
TEST_pf_awake_with_vfs(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  const std::string sysfs = get_device_sysfs(dev);

  /* A VF passed through to a VM has no PF in the guest. */
  if (access((sysfs + "/physfn").c_str(), F_OK))
    throw test_skip("PF is not visible: the VF is passed through to a VM");

  auto boset = create_bo_set_for_device(dev);

  boset->run();
  std::cout << "Idle " << pm_idle_seconds << " seconds" << std::endl;
  sleep(pm_idle_seconds);
  require_runtime_active(sysfs + "/physfn", "PF");
}

void
TEST_io_suspend_resume(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  /*
   * For this code path, we expecte 2 times of suspend and resume
   * in dmesg log if dyndbg=+pf is set.
   */

  const int seconds = 8;
  auto boset = create_bo_set_for_device(sdev.get());

  std::cout << "Wait " << seconds << " seconds for auto-suspend" << std::endl;
  sleep(seconds);

  std::cout << "Submit command to resume" << std::endl;
  boset->run();

  std::cout << "Wait " << seconds << " seconds for auto-suspend" << std::endl;
  sleep(seconds);

  std::cout << "Submit command to resume" << std::endl;
  boset->run();
}

/*
 * Suspend destroys every live context in firmware and resume creates it again.
 * Hold one context idle across two auto-suspend windows and submit through it
 * after each one.
 */
void
TEST_ctx_across_suspend(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  constexpr int cycles = 2;

  // A no-op kernel keeps each cycle to a bare context round trip.
  hw_ctx hwctx{dev, "nop"};
  auto hwq = hwctx.get()->get_hw_queue();

  for (int i = 0; i < cycles; i++) {
    std::cout << "Wait for auto-suspend, cycle " << i << std::endl;
    require_runtime_suspend(dev);

    // A fresh BO set per cycle, so no command header has to be reset.
    auto boset = create_bo_set_for_device(dev, false, "nop");
    boset->init_cmd(hwctx, false);
    boset->sync_before_run();

    std::cout << "Submit command on the recreated context" << std::endl;
    auto cbo = boset->get_bos()[IO_TEST_BO_CMD].tbo.get();
    hwq->submit_command(cbo->get());
    hwq->wait_command(cbo->get(), WAIT_CMD_NO_TIMEOUT);

    auto cpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
    if (cpkt->state != ERT_CMD_STATE_COMPLETED) {
      throw std::runtime_error("command failed on the recreated context in cycle "
        + std::to_string(i) + ", state=" + std::to_string(cpkt->state));
    }
  }
}

/*
 * Hold several contexts idle across one auto-suspend window and submit through
 * each after the resume, so every one of them is recreated.
 */
void
TEST_multi_ctx_across_suspend(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  constexpr int num_ctx = 4;
  std::vector<std::unique_ptr<hw_ctx>> ctxs;

  for (int i = 0; i < num_ctx; i++)
    ctxs.push_back(std::make_unique<hw_ctx>(dev, "nop"));

  std::cout << "Wait for auto-suspend holding " << num_ctx << " contexts" << std::endl;
  require_runtime_suspend(dev);

  for (int i = 0; i < num_ctx; i++) {
    auto boset = create_bo_set_for_device(dev, false, "nop");
    boset->init_cmd(*ctxs[i], false);
    boset->sync_before_run();

    std::cout << "Submit command on recreated context " << i << std::endl;
    auto cbo = boset->get_bos()[IO_TEST_BO_CMD].tbo.get();
    auto hwq = ctxs[i]->get()->get_hw_queue();
    hwq->submit_command(cbo->get());
    hwq->wait_command(cbo->get(), WAIT_CMD_NO_TIMEOUT);

    auto cpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
    if (cpkt->state != ERT_CMD_STATE_COMPLETED) {
      throw std::runtime_error("command failed on recreated context "
        + std::to_string(i) + ", state=" + std::to_string(cpkt->state));
    }
  }
}

/*
 * Suspend already destroyed the context in firmware, so destroying it while the
 * device is suspended only releases the driver's side. Let a context be
 * suspended, destroy it from there, and then make sure the device still works.
 */
void
TEST_ctx_destroy_while_suspended(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();

  {
    hw_ctx hwctx{dev, "nop"};

    std::cout << "Wait for auto-suspend before destroying the context" << std::endl;
    require_runtime_suspend(dev);
    std::cout << "Destroy the suspended context" << std::endl;
  }

  // A fresh context must still run after the destroy above.
  hw_ctx hwctx{dev, "nop"};
  auto boset = create_bo_set_for_device(dev, false, "nop");
  boset->init_cmd(hwctx, false);
  boset->sync_before_run();

  std::cout << "Submit command after destroying a suspended context" << std::endl;
  auto cbo = boset->get_bos()[IO_TEST_BO_CMD].tbo.get();
  auto hwq = hwctx.get()->get_hw_queue();
  hwq->submit_command(cbo->get());
  hwq->wait_command(cbo->get(), WAIT_CMD_NO_TIMEOUT);

  auto cpkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());
  if (cpkt->state != ERT_CMD_STATE_COMPLETED) {
    throw std::runtime_error("command failed after destroying a suspended context, state="
      + std::to_string(cpkt->state));
  }
}

void
TEST_preempt_full_elf_io(device::id_type id, std::shared_ptr<device>& sdev, const std::vector<uint64_t>& arg)
{
  static const flow_type flow = PREEMPT_FULL_ELF;
  elf_io(id, sdev, arg, "good", &flow);
}

void
TEST_io_timeout(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  elf_io_negative_test_bo_set boset{sdev.get(), "bad_timeout"};
  boset.run();
}

namespace {

/*
 * Shared state of TEST_io_destroy_ctx_with_blocked_submit(). owner_thr owns the
 * hwctx and every command and starts submitter_thr, submitter_thr submits the
 * commands, main is the watchdog.
 */
enum class blocked_destroy_state {
  init,
  resources_ready,  // hwctx and commands ready, submitter_thr started
  destroying_ctx,   // submitter_thr is blocked, owner_thr is destroying the hwctx
  done_no_repro,    // submitter_thr never blocked, nothing to destroy under it
  done,             // hwctx destroyed and all resources freed
  failed,           // owner_thr failed to set up, error holds the reason
};

struct blocked_destroy_shared {
  std::atomic<blocked_destroy_state> state{blocked_destroy_state::init};
  std::atomic<bool> destroying{false};
  std::atomic<int> submitted{0};
  std::atomic<bool> submitter_done{false};
  // Published by owner_thr before it starts submitter_thr.
  hwqueue_handle *hwq = nullptr;
  std::vector<bo*> cmds;    // longrun cmd first, then the good ones
  const char *longrun_tag = nullptr;
  // submitter_thr's handle for main to signal; valid while submitter_alive.
  std::mutex submitter_lock;
  pthread_t submitter_handle{};
  bool submitter_alive = false;
  std::string error;        // set by owner_thr before state becomes failed
};

/* Interrupts submitter_thr's blocked submit without killing the process. */
void
blocked_destroy_noop_handler(int)
{
}

bool
blocked_destroy_is_final(blocked_destroy_state s)
{
  return s == blocked_destroy_state::done ||
         s == blocked_destroy_state::done_no_repro ||
         s == blocked_destroy_state::failed;
}

/*
 * submitter_thr: submit the longrun cmd, which keeps the hwctx from draining,
 * then good commands until one blocks because the queue is full. Stop once the
 * hwctx is being destroyed or a submit fails.
 */
void
blocked_destroy_submitter_thr(blocked_destroy_shared& s)
{
  const char *thr = "submitter_thr";

  thr_log(thr, "submitting " + std::to_string(s.cmds.size()) +
    " cmds, " + s.longrun_tag + " first");
  try {
    for (auto *cmd : s.cmds) {
      s.hwq->submit_command(cmd->get());
      s.submitted++;
      if (s.destroying) {
        thr_log(thr, "quitting, ctx is being destroyed, " +
          std::to_string(s.submitted) + " cmds submitted");
        break;
      }
    }
    if (!s.destroying)
      thr_log(thr, "all " + std::to_string(s.submitted) + " cmds submitted");
  } catch (const std::exception& e) {
    thr_log(thr, "quitting on submission error after " +
      std::to_string(s.submitted) + " cmds: " + e.what());
  }
  s.submitter_done = true;
}

/*
 * owner_thr: create the hwctx and all commands, start submitter_thr, wait for
 * it to block in a submit, then destroy the hwctx by resetting its pointer.
 * Commands are freed only after submitter_thr has exited.
 */
void
blocked_destroy_owner_thr(device* dev, blocked_destroy_shared& s)
{
  const char *thr = "owner_thr";
  const char *good_tag = "good";
  // More than any queue can hold, so submitter_thr always ends up blocked.
  constexpr int num_good = 64;
  /*
   * Heuristic: a submit count that does not move for this long means
   * submitter_thr is blocked in the driver. It only makes destroying the
   * hwctx between two submits unlikely, while staying well below the 2s
   * job timeout that would recover the hang first.
   */
  constexpr auto stall_time = std::chrono::milliseconds(500);

  std::unique_ptr<io_test_bo_set_base> longrun;
  std::vector<std::unique_ptr<io_test_bo_set_base>> goods;
  std::unique_ptr<hw_ctx> hwctx;

  try {
    // Prefer partial-ELF when the catalog has it; else FULL_ELF.
    static const flow_type flow_partial = PARTIAL_ELF;
    static const flow_type flow_full = FULL_ELF;
    const binary_info& good_info = [&]() -> const binary_info& {
      try {
        return get_binary_info(dev, good_tag, &flow_partial);
      } catch (const std::runtime_error&) {
        return get_binary_info(dev, good_tag, &flow_full);
      }
    }();
    flow_type good_flow = good_info.flow;

    hwctx = std::make_unique<hw_ctx>(dev, good_tag, &good_flow);

    /*
     * The longrun cmd keeps the hwctx from draining while the queue fills:
     * bad_timeout on npu4, long_run on AIE4, where CERT times bad_timeout.elf
     * out after 200ms, too soon.
     */
    if (dev_filter_is_aie4(0, dev)) {
      s.longrun_tag = "long_run";
      longrun = create_bo_set_for_device(dev, false, s.longrun_tag);
    } else {
      s.longrun_tag = "bad_timeout";
      longrun = std::make_unique<elf_io_negative_test_bo_set>(dev, s.longrun_tag);
    }
    longrun->init_cmd(*hwctx, false);
    longrun->sync_before_run();
    s.cmds.push_back(longrun->get_bos()[IO_TEST_BO_CMD].tbo.get());

    // Built up front so submitter_thr fills the queue before the hang is recovered.
    for (int i = 0; i < num_good; i++) {
      auto g = create_bo_set_for_device(dev, false, good_tag, &good_flow);
      g->init_cmd(*hwctx, false);
      g->sync_before_run();
      s.cmds.push_back(g->get_bos()[IO_TEST_BO_CMD].tbo.get());
      goods.push_back(std::move(g));
    }

    s.hwq = hwctx->get()->get_hw_queue();
  } catch (const std::exception& e) {
    thr_log(thr, std::string("setup failed: ") + e.what());
    s.error = e.what();
    s.state = blocked_destroy_state::failed;
    return;
  }

  std::thread submitter_thr(blocked_destroy_submitter_thr, std::ref(s));
  {
    std::lock_guard<std::mutex> lg(s.submitter_lock);
    s.submitter_handle = submitter_thr.native_handle();
    s.submitter_alive = true;
  }
  thr_log(thr, "submitter_thr started");
  s.state = blocked_destroy_state::resources_ready;

  // submitter_thr is blocked once its submit count stops moving.
  int last = -1;
  auto since = std::chrono::steady_clock::now();
  while (!s.submitter_done) {
    int cur = s.submitted;
    auto now = std::chrono::steady_clock::now();
    if (cur != last) {
      last = cur;
      since = now;
    } else if (cur > 0 && now - since >= stall_time) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  auto final_state = blocked_destroy_state::done;
  if (s.submitter_done) {
    // The hang was recovered before submitter_thr blocked.
    thr_log(thr, "submitter_thr never blocked, destroying ctx anyway");
    final_state = blocked_destroy_state::done_no_repro;
  } else {
    thr_log(thr, "submitter_thr blocked after " + std::to_string(last) +
      " submits, start destroying ctx");
    s.destroying = true;
    s.state = blocked_destroy_state::destroying_ctx;
  }
  // Hangs here if destroy deadlocks with submitter_thr's blocked submit.
  hwctx.reset();
  thr_log(thr, "ctx destroyed");

  {
    std::lock_guard<std::mutex> lg(s.submitter_lock);
    s.submitter_alive = false;
  }
  submitter_thr.join();
  thr_log(thr, "submitter_thr exited, freeing cmds");
  goods.clear();
  longrun.reset();
  s.state = final_state;
}

}

/*
 * Destroy a hwctx while a submit is blocked on it. A longrun cmd that runs
 * until it times out (bad_timeout on npu4, long_run on AIE4) keeps the hwctx
 * from draining, so the queue fills and the next submit blocks in the driver.
 * Destroy must fail the longrun job so the blocked submit returns. Otherwise
 * destroy waits for the submitter while holding the lock that job recovery
 * needs, and never returns. In that case main interrupts the blocked submit
 * with a signal so the test fails instead of hanging.
 */
void
TEST_io_destroy_ctx_with_blocked_submit(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  const char *thr = "main";
  constexpr auto setup_timeout = std::chrono::seconds(120);
  // A fixed destroy waits at most for one fw message timeout (5s).
  constexpr auto destroy_timeout = std::chrono::seconds(10);
  blocked_destroy_shared s;

  // No SA_RESTART: the signal must fail submitter_thr's blocked submit with EINTR.
  struct sigaction sa = {};
  struct sigaction old_sa = {};
  sa.sa_handler = blocked_destroy_noop_handler;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGUSR1, &sa, &old_sa))
    throw std::runtime_error(std::string("sigaction failed: ") + std::strerror(errno));

  std::thread owner_thr(blocked_destroy_owner_thr, sdev.get(), std::ref(s));
  thr_log(thr, "owner_thr started");

  auto wait_state = [&s](auto pred, auto timeout) {
    auto end = std::chrono::steady_clock::now() + timeout;
    while (!pred(s.state.load())) {
      if (std::chrono::steady_clock::now() >= end)
        return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return true;
  };
  auto past_setup = [](blocked_destroy_state st) {
    return st != blocked_destroy_state::init && st != blocked_destroy_state::resources_ready;
  };

  bool hang = !wait_state(past_setup, setup_timeout) ||
              !wait_state(blocked_destroy_is_final, destroy_timeout);
  if (hang) {
    thr_log(thr, "hang detected, interrupting submitter_thr");
    {
      std::lock_guard<std::mutex> lg(s.submitter_lock);
      if (s.submitter_alive)
        pthread_kill(s.submitter_handle, SIGUSR1);
    }
    if (!wait_state(blocked_destroy_is_final, destroy_timeout)) {
      thr_log(thr, "still hung after interrupting submitter_thr, exiting");
      _exit(EXIT_FAILURE);
    }
  }

  owner_thr.join();
  sigaction(SIGUSR1, &old_sa, nullptr);
  thr_log(thr, "done");

  switch (s.state.load()) {
  case blocked_destroy_state::failed:
    throw std::runtime_error("setup failed: " + s.error);
  case blocked_destroy_state::done_no_repro:
    throw std::runtime_error("submitter never blocked, the hang was recovered too early");
  default:
    break;
  }
  if (hang)
    throw std::runtime_error("hwctx destroy deadlocked with a blocked submit");
}

/*
 * Verify runtime app-health querying for multiple live contexts in a single
 * process via the XRT core context_health_info query (the same path xrt-smi
 * uses), both unfiltered (all contexts) and per (ctx_id, pid) pair.
 *
 * Design: the test process creates APP_HEALTH_NUM_CTX "good run" contexts
 * (npu4: PREEMPT_PARTIAL_ELF, npu3: PREEMPT_FULL_ELF, npu12: FULL_ELF). All contexts share the
 * test's own pid and get distinct context_ids. The workload is replayed on
 * each context (io_test_bo_set_base::run_on_ctx()) until firmware reports
 * app-health for every context, bounded by APP_HEALTH_WARMUP_ITERS rounds.
 * It then asserts
 * that, for each context, the unfiltered query lists it and the by-(ctx_id,
 * pid) query returns exactly one matching entry, both with a non-zero health
 * marker (AIE2 ctx_pc, or AIE4 num_uc). A small bounded retry replays one more
 * round before re-querying in case the context has gone idle (marker reads 0).
 * The contexts stay alive (RAII) until after the queries.
 */
void
TEST_app_health_query_multi_ctx(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  const int64_t pid = static_cast<int64_t>(::getpid());
  static const flow_type flow_preempt_partial = PREEMPT_PARTIAL_ELF;
  static const flow_type flow_preempt_full = PREEMPT_FULL_ELF;
  static const flow_type flow_full = FULL_ELF;
  const flow_type flow = [&]() -> flow_type {
    //  Full ELF fallback for npu's without preemptible ELF
    for (const flow_type* f : {&flow_preempt_partial, &flow_preempt_full, &flow_full}) {
      try {
        return get_binary_info(dev, "good", f).flow;
      } catch (const std::runtime_error&) {
      }
    }
    throw std::runtime_error("no \"good\" binary for app health test");
  }();

  io_test_parameter_init(IO_TEST_NO_PERF, IO_TEST_NORMAL_RUN, IO_TEST_IOCTL_WAIT);

  /* Create the contexts (RAII: torn down when units goes out of scope). */
  std::vector<app_health_ctx_unit> units;
  std::vector<uint32_t> ctx_ids;
  for (int i = 0; i < APP_HEALTH_NUM_CTX; i++) {
    app_health_ctx_unit u;
    u.ctx = std::make_unique<hw_ctx>(dev, "good", &flow);
    u.boset = alloc_and_init_bo_set(dev, "good", &flow);
    u.boset->init_cmd(*u.ctx, false);
    u.boset->sync_before_run();
    ctx_ids.push_back(static_cast<uint32_t>(u.ctx->get()->get_slotidx()));
    std::cout << "  created pid=" << pid << " ctx_id=" << ctx_ids.back() << std::endl;
    units.push_back(std::move(u));
  }

  const uint64_t upid = static_cast<uint64_t>(pid);

  /* Replay the workload once on every context. */
  auto run_round = [&]() {
    for (auto& u : units)
      u.boset->run_on_ctx(*u.ctx);
  };

  /*
   * Warm up so firmware accumulates runtime and starts reporting app-health.
   * Adaptive: stop as soon as every context reports a populated health marker,
   * bounded by APP_HEALTH_WARMUP_ITERS rounds so it never spins indefinitely
   * (and stays fast on quick systems instead of always replaying the full count).
   */
  for (int it = 0; it < APP_HEALTH_WARMUP_ITERS; it++) {
    run_round();

    auto all = xrt_core::device_query<xrt_core::query::context_health_info>(dev);
    bool warm = true;
    for (uint32_t ctx_id : ctx_ids) {
      bool ready = false;
      for (const auto& e : all) {
        if (e.pid == upid && e.ctx_id == ctx_id && app_health_marker(e) != 0) {
          ready = true;
          break;
        }
      }
      if (!ready) {
        warm = false;
        break;
      }
    }
    if (warm)
      break;
  }

  /*
   * (a) No filter: query all contexts (same path as `xrt-smi`); each of our
   * contexts must be present (matching pid) with a populated health report.
   */
  for (uint32_t ctx_id : ctx_ids) {
    bool found = false;
    for (int attempt = 0; attempt < APP_HEALTH_QUERY_RETRIES && !found; attempt++) {
      run_round(); /* keep the context hot right before querying */
      auto all = xrt_core::device_query<xrt_core::query::context_health_info>(dev);
      for (const auto& e : all) {
        if (e.pid != upid || e.ctx_id != ctx_id)
          continue;
        uint32_t marker = app_health_marker(e);
        if (marker != 0) {
          found = true;
          std::cout << "  [ALL]   pid=" << pid << " ctx_id=" << ctx_id
                    << " health=0x" << std::hex << marker << std::dec << " [OK]" << std::endl;
        }
        break;
      }
    }
    if (!found)
      throw std::runtime_error("context_health_info (all): context pid=" + std::to_string(pid)
        + " ctx_id=" + std::to_string(ctx_id)
        + " missing or app-health never became non-zero");
  }

  /*
   * (b) Per (ctx_id, pid): query just that pair; must return exactly that ctx
   * with matching context_id and a populated health report.
   */
  for (uint32_t ctx_id : ctx_ids) {
    bool ok = false;
    for (int attempt = 0; attempt < APP_HEALTH_QUERY_RETRIES && !ok; attempt++) {
      run_round(); /* keep the context hot right before querying */
      std::vector<std::pair<uint64_t, uint64_t>> pairs{ { static_cast<uint64_t>(ctx_id), upid } };
      auto res = xrt_core::device_query<xrt_core::query::context_health_info>(dev, pairs);
      /* by-(ctx_id, pid) is a single-target query: it returns exactly one entry
       * per requested pair (or throws on failure), never an empty vector. */
      if (res.size() != 1)
        throw std::runtime_error("context_health_info (by id) returned "
          + std::to_string(res.size()) + " entries, expected exactly 1 for ctx_id="
          + std::to_string(ctx_id) + " pid=" + std::to_string(pid));
      const auto& e = res.front();
      if (e.ctx_id != ctx_id)
        throw std::runtime_error("context_health_info (by id) returned ctx_id="
          + std::to_string(e.ctx_id) + ", expected " + std::to_string(ctx_id)
          + " (pid=" + std::to_string(pid) + ")");
      uint32_t marker = app_health_marker(e);
      if (marker != 0) {
        ok = true;
        std::cout << "  [BY_ID] pid=" << pid << " ctx_id=" << ctx_id
                  << " health=0x" << std::hex << marker << std::dec << " [OK]" << std::endl;
      }
    }
    if (!ok)
      throw std::runtime_error("context_health_info (by id): context pid=" + std::to_string(pid)
        + " ctx_id=" + std::to_string(ctx_id) + " app-health never became non-zero");
  }
}

void
TEST_async_error_io(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  async_error_io_test_bo_set async_error_io_test_bo_set{sdev.get()};
  // verification is inside run()
  async_error_io_test_bo_set.run();
  // Run again to check if we can catch newly generated async error
  async_error_io_test_bo_set.run();
}

void
TEST_async_error_aie4_io(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  {
    auto good_bo_set = create_bo_set_for_device(sdev.get(), false, "good");
    async_error_aie4_io_test_bo_set bad_bo_set{sdev.get(), "bad_timeout"};

    hw_ctx hwctx{sdev.get(), "good"};

    good_bo_set->init_cmd(hwctx, false);
    good_bo_set->sync_before_run();
    bad_bo_set.init_cmd(hwctx, false);
    bad_bo_set.sync_before_run();

    // Command chain: good (index 0), bad_timeout (index 1)
    std::vector<bo*> tmp_cmd_bos;
    tmp_cmd_bos.push_back(good_bo_set->get_bos()[IO_TEST_BO_CMD].tbo.get());
    tmp_cmd_bos.push_back(bad_bo_set.get_bos()[IO_TEST_BO_CMD].tbo.get());

    auto cbo = std::make_unique<bo>(sdev.get(), 0x1000ul, XCL_BO_FLAGS_EXECBUF);
    io_test_init_runlist_cmd(cbo.get(), tmp_cmd_bos);

    auto hwq = hwctx.get()->get_hw_queue();
    hwq->submit_command(cbo->get());
    hwq->wait_command(cbo->get(), 0);

    // Firmware leaves the runlist read index at 0 when the chain aborts on a
    // timeout, so error_index is not asserted.
    auto cmd_packet = reinterpret_cast<ert_packet *>(cbo->map());
    if (cmd_packet->state != ERT_CMD_STATE_TIMEOUT) {
      throw std::runtime_error(
        std::string("runlist state=") + std::to_string(cmd_packet->state) +
        std::string(", expected state=") + std::to_string(ERT_CMD_STATE_TIMEOUT)
      );
    }

    bad_bo_set.verify_result();
  }
}

/*
 * TDR reap semantics across several separate in-flight jobs. Submit a longrun
 * job (long_run, a single ERT_START_DPU that keeps CERT running until the
 * firmware job timeout) followed by two good jobs, all without waiting, so the
 * good jobs sit behind the longrun head on the kernel-mode running_job_list
 * when the firmware context error fires. The reset must report the longrun
 * head as ERT_CMD_STATE_TIMEOUT (it ran and timed out), and the two jobs
 * queued behind it - which never executed - as ERT_CMD_STATE_ABORT.
 * Kernel-mode submit publishes synchronously (microseconds) while the
 * firmware job timeout takes seconds, so the two good jobs are reliably
 * queued before the reset.
 */
void
TEST_tdr_timeout_and_abort(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  hw_ctx hwctx{dev, "good"};

  auto longrun = create_bo_set_for_device(dev, false, "long_run");
  auto good1 = create_bo_set_for_device(dev, false, "good");
  auto good2 = create_bo_set_for_device(dev, false, "good");

  longrun->init_cmd(hwctx, false);
  longrun->sync_before_run();
  good1->init_cmd(hwctx, false);
  good1->sync_before_run();
  good2->init_cmd(hwctx, false);
  good2->sync_before_run();

  auto *longrun_bo = longrun->get_bos()[IO_TEST_BO_CMD].tbo.get();
  auto *good1_bo = good1->get_bos()[IO_TEST_BO_CMD].tbo.get();
  auto *good2_bo = good2->get_bos()[IO_TEST_BO_CMD].tbo.get();

  auto hwq = hwctx.get()->get_hw_queue();

  // Submit all three without waiting so good1/good2 queue behind the longrun head.
  hwq->submit_command(longrun_bo->get());
  hwq->submit_command(good1_bo->get());
  hwq->submit_command(good2_bo->get());

  hwq->wait_command(longrun_bo->get(), 0);
  hwq->wait_command(good1_bo->get(), 0);
  hwq->wait_command(good2_bo->get(), 0);

  auto state = [](bo *b) { return reinterpret_cast<ert_packet *>(b->map())->state; };

  if (state(longrun_bo) != ERT_CMD_STATE_TIMEOUT) {
    throw std::runtime_error(std::string("longrun head state=") +
      std::to_string(state(longrun_bo)) + ", expected TIMEOUT=" +
      std::to_string(ERT_CMD_STATE_TIMEOUT));
  }
  if (state(good1_bo) != ERT_CMD_STATE_ABORT || state(good2_bo) != ERT_CMD_STATE_ABORT) {
    throw std::runtime_error(std::string("queued jobs not ABORTed: good1=") +
      std::to_string(state(good1_bo)) + " good2=" + std::to_string(state(good2_bo)) +
      ", expected ABORT=" + std::to_string(ERT_CMD_STATE_ABORT));
  }
}

/*
 * Partial-chain TDR reap. long_run keeps CERT running until the firmware job
 * timeout, so the HSA queue cannot drain; a runlist longer than the queue
 * (CTX_MAX_CMDS) then publishes a prefix that fills the queue and blocks
 * mid-chain - a partial chain. When the firmware context error fires, the
 * partial chain (whose prefix may already have run) must be reported
 * ERT_CMD_STATE_ABORT: not resubmitted, not orphaned.
 * Deterministic - the blocked submit is unblocked only by the reset.
 */
void
TEST_tdr_partial_chain_abort(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  hw_ctx hwctx{dev, "good"};

  auto longrun = create_bo_set_for_device(dev, false, "long_run");
  auto good = create_bo_set_for_device(dev, false, "good");
  longrun->init_cmd(hwctx, false);
  longrun->sync_before_run();
  good->init_cmd(hwctx, false);
  good->sync_before_run();

  auto *longrun_bo = longrun->get_bos()[IO_TEST_BO_CMD].tbo.get();
  auto *good_bo = good->get_bos()[IO_TEST_BO_CMD].tbo.get();
  auto hwq = hwctx.get()->get_hw_queue();

  // long_run keeps CERT running so nothing drains from the HSA queue.
  hwq->submit_command(longrun_bo->get());

  // Runlist sized to the queue (CTX_MAX_CMDS). long_run already holds one slot
  // and keeps CERT running, so this chain publishes CTX_MAX_CMDS-1 sub-commands,
  // fills the queue, and blocks on its last sub-command until the reset - a
  // partial chain.
  // A chain longer than the queue is rejected by the driver (it could never free
  // a slot for its own tail), so it must fit. All sub-commands reuse one ctrl code.
  constexpr int chain_len = 32;  // == CTX_MAX_CMDS
  std::vector<bo*> subs(chain_len, good_bo);
  auto cbo = std::make_unique<bo>(dev, 0x1000ul, XCL_BO_FLAGS_EXECBUF);
  io_test_init_runlist_cmd(cbo.get(), subs);

  hwq->submit_command(cbo->get());   // blocks mid-chain; unblocks on the reset
  hwq->wait_command(cbo->get(), 0);
  hwq->wait_command(longrun_bo->get(), 0);

  auto state = [](bo *b) { return reinterpret_cast<ert_packet *>(b->map())->state; };
  if (state(longrun_bo) != ERT_CMD_STATE_TIMEOUT) {
    throw std::runtime_error(std::string("longrun head state=") +
      std::to_string(state(longrun_bo)) + ", expected TIMEOUT");
  }
  if (state(cbo.get()) != ERT_CMD_STATE_ABORT) {
    throw std::runtime_error(std::string("partial chain state=") +
      std::to_string(state(cbo.get())) + ", expected ABORT=" +
      std::to_string(ERT_CMD_STATE_ABORT));
  }
}

/*
 * A not-yet-published submit is transparently retried across a TDR reset.
 * long_run keeps CERT running until the firmware job timeout and further
 * single commands fill the HSA queue; once full the next submit blocks before
 * it publishes anything (nothing reaches CERT). When the reset fires, the
 * driver waits it out inside the submit and republishes onto the recreated
 * context, so NO -EAGAIN reaches the shim and userspace never has to
 * resubmit. Verify no submit throws, and that a command published after the
 * reset completes - proving the ctx recovered.
 * Deterministic - the blocked submit is unblocked only by the reset.
 */
void
TEST_tdr_not_yet_published_retried(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  hw_ctx hwctx{dev, "good"};

  auto longrun = create_bo_set_for_device(dev, false, "long_run");
  longrun->init_cmd(hwctx, false);
  longrun->sync_before_run();
  auto hwq = hwctx.get()->get_hw_queue();

  // Pre-build all good commands up front (before starting the longrun cmd).
  // The submit loop below must be tight: it has to fill the queue and block a
  // submit before the firmware watchdog resets the ctx. If we allocated per
  // iteration the reset would recover CERT before the queue ever fills and
  // nothing would block.
  constexpr int max_submit = 64;  // > CTX_MAX_CMDS (32)
  std::vector<std::unique_ptr<io_test_bo_set_base>> goods;
  for (int i = 0; i < max_submit; i++) {
    auto g = create_bo_set_for_device(dev, false, "good");
    g->init_cmd(hwctx, false);
    g->sync_before_run();
    goods.push_back(std::move(g));
  }

  // long_run keeps CERT running so the queue can't drain.
  hwq->submit_command(longrun->get_bos()[IO_TEST_BO_CMD].tbo.get()->get());

  // Fill the queue; once full a submit blocks before publishing. The TDR reset
  // (triggered when long_run times out) recreates the ctx and the driver
  // republishes the blocked command onto it - no submit should throw -EAGAIN.
  try {
    for (auto& g : goods)
      hwq->submit_command(g->get_bos()[IO_TEST_BO_CMD].tbo.get()->get());
  } catch (const std::system_error& e) {
    int code = e.code().value();
    if (code == EAGAIN || code == -EAGAIN)
      throw std::runtime_error("submit returned -EAGAIN; the driver should wait "
                               "out the reset and republish transparently");
    throw;
  }

  // The last command is published after the reset; it must complete, proving the
  // ctx recovered transparently rather than the submit being rejected.
  auto *last_bo = goods.back()->get_bos()[IO_TEST_BO_CMD].tbo.get();
  hwq->wait_command(last_bo->get(), 0);
  auto state = reinterpret_cast<ert_packet *>(last_bo->map())->state;
  if (state != ERT_CMD_STATE_COMPLETED)
    throw std::runtime_error(std::string("recovered submit state=") +
      std::to_string(state) + ", expected COMPLETED=" +
      std::to_string(ERT_CMD_STATE_COMPLETED));
}

namespace {

/*
 * Ends the process if a test does not finish in time. The wait timeouts in a
 * test do not cover a blocked submit, a join on a stuck thread or a context
 * teardown that never returns; this does. Declare it before the resources it
 * guards so it is destroyed, and the watch ends, after their teardown.
 */
class test_watchdog {
public:
  test_watchdog(const char *name, std::chrono::milliseconds limit)
    : m_thr([this, name, limit] {
        std::unique_lock<std::mutex> lk(m_lock);
        if (m_cv.wait_for(lk, limit, [this] { return m_done; }))
          return;
        std::cerr << name << ": not finished within " << limit.count()
                  << " ms, exiting" << std::endl;
        _exit(EXIT_FAILURE);
      })
  {}

  ~test_watchdog()
  {
    {
      std::lock_guard<std::mutex> lk(m_lock);
      m_done = true;
    }
    m_cv.notify_one();
    m_thr.join();
  }

private:
  std::mutex m_lock;
  std::condition_variable m_cv;
  bool m_done = false;
  std::thread m_thr;  // last: starts after the members it uses
};

} // namespace

/*
 * A context error resets the faulting context while another context keeps
 * the device busy. bad_timeout hangs CERT on one context while a second
 * context keeps completing good jobs. AIE4 has no driver-side TDR, so the
 * faulting context is reset only through the firmware report: an async event
 * buffer on classic, a firmware notification on a VF. The faulting job must be
 * reported ERT_CMD_STATE_TIMEOUT within arg[0] ms, and the busy context must
 * keep completing jobs while the other context is hung.
 */
void
TEST_tdr_ctx_error_while_busy(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  const auto deadline = std::chrono::milliseconds(arg[0]);
  // Covers submit, the busy thread's join and context teardown, which the
  // bounded waits below do not.
  test_watchdog watchdog{__func__, 4 * deadline};
  hw_ctx bad_ctx{dev, "good"};
  hw_ctx busy_ctx{dev, "good"};

  async_error_aie4_io_test_bo_set bad{dev, "bad_timeout"};
  bad.init_cmd(bad_ctx, false);
  bad.sync_before_run();

  auto good = create_bo_set_for_device(dev, false, "good");
  good->init_cmd(busy_ctx, false);
  good->sync_before_run();

  // Bound every wait so a context left stalled by recovery fails the test
  // instead of hanging it.
  const auto wait_ms = static_cast<uint32_t>((2 * deadline).count());
  auto hwq = bad_ctx.get()->get_hw_queue();
  auto *bad_bo = bad.get_bos()[IO_TEST_BO_CMD].tbo.get();
  // The driver writes TIMEOUT here when it resets the faulting context. Read
  // it directly: on AIE4 poll_command() makes a driver round trip and may
  // complete the command, which belongs to the main thread's wait.
  auto *bad_pkt = reinterpret_cast<volatile ert_packet *>(bad_bo->map());

  std::atomic<bool> fault_submitted{false};
  std::atomic<bool> bad_done{false};
  std::atomic<bool> busy_exited{false};
  std::atomic<int> busy_runs{0};
  int busy_runs_in_fault = 0;  // written by the busy thread, read after join
  std::exception_ptr busy_err;

  // Keep the device busy until the fault is handled. A job counts as progress
  // during the fault only if it started after the fault was submitted and
  // finished before the driver marked the faulting command terminal.
  std::thread busy([&] {
    try {
      while (!bad_done) {
        const bool started_in_fault = fault_submitted;
        good->run_on_ctx(busy_ctx, wait_ms);
        busy_runs++;
        if (started_in_fault && !shim_xdna::ert_cmd_state_is_terminal(bad_pkt->state))
          busy_runs_in_fault++;
      }
    } catch (...) {
      busy_err = std::current_exception();
    }
    busy_exited = true;
  });

  // Stop and join the busy thread on every exit, including exceptions, so a
  // joinable std::thread never reaches its destructor and calls std::terminate.
  struct busy_stopper {
    std::atomic<bool>& done;
    std::thread& t;
    ~busy_stopper() { done = true; if (t.joinable()) t.join(); }
  } stopper{bad_done, busy};

  // Submit the fault only once the busy context is completing jobs.
  const auto warmup_end = std::chrono::steady_clock::now() + deadline;
  while (!busy_runs && !busy_exited && std::chrono::steady_clock::now() < warmup_end)
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  if (!busy_runs) {
    bad_done = true;
    busy.join();
    if (busy_err)
      std::rethrow_exception(busy_err);
    throw std::runtime_error("busy context completed no job within " +
      std::to_string(deadline.count()) + " ms, before the fault was submitted");
  }

  const auto submitted = std::chrono::steady_clock::now();
  hwq->submit_command(bad_bo->get());
  fault_submitted = true;
  if (!hwq->wait_command(bad_bo->get(), wait_ms))
    throw std::runtime_error("faulting job not reported within " +
      std::to_string(wait_ms) + " ms: firmware report was not handled");
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
    std::chrono::steady_clock::now() - submitted);
  bad_done = true;
  busy.join();

  if (busy_err)
    std::rethrow_exception(busy_err);
  good->run_on_ctx(busy_ctx, wait_ms);

  if (bad_pkt->state != ERT_CMD_STATE_TIMEOUT)
    throw std::runtime_error("faulting job state=" +
      std::to_string(bad_pkt->state) + ", expected TIMEOUT=" +
      std::to_string(ERT_CMD_STATE_TIMEOUT));

  if (!busy_runs_in_fault)
    throw std::runtime_error("busy context completed no job while the faulting job was pending");

  if (elapsed > deadline)
    throw std::runtime_error("faulting job reported after " +
      std::to_string(elapsed.count()) + " ms, over " +
      std::to_string(deadline.count()) + " ms: firmware report was not handled");

  bad.verify_result();
  std::cout << "  faulting job reported TIMEOUT after " << elapsed.count()
            << " ms, busy context ran " << busy_runs_in_fault
            << " jobs during the fault" << std::endl;
}

/*
 * Prepare / submit a burst of "good" vadds on one hwctx (up to CTX_MAX_CMDS).
 * Submitting more than CTX_MAX_CMDS on one ctx blocks until slots free, which
 * drains the queue — use multiple hwctx for more concurrent in-flight work.
 */
struct flr_workload {
  std::shared_ptr<device> dev;
  std::unique_ptr<hw_ctx> ctx;
  std::vector<std::unique_ptr<io_test_bo_set_base>> cmds;
};

static flr_workload
prepare_flr_workload(std::shared_ptr<device> vf, int num_cmds = 32)
{
  flr_workload w;
  w.dev = std::move(vf);
  w.ctx = std::make_unique<hw_ctx>(w.dev.get(), "good");
  for (int i = 0; i < num_cmds; i++) {
    w.cmds.push_back(create_bo_set_for_device(w.dev.get(), false, "good"));
    w.cmds.back()->init_cmd(*w.ctx, false);
    w.cmds.back()->sync_before_run();
  }
  return w;
}

static void
submit_flr_workload(flr_workload& w)
{
  auto hwq = w.ctx->get()->get_hw_queue();
  for (auto& g : w.cmds)
    hwq->submit_command(g->get_bos()[IO_TEST_BO_CMD].tbo.get()->get());
}

/*
 * Classic/VF FLR with many in-flight vadds. Use several hwctx, prepare all first, 
 * then submit in a tight loop so FLR overlaps a deep in-flight set.
 */
void
TEST_aie4_flr(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  constexpr int num_ctx = 8;
  constexpr int cmds_per_ctx = 32; // CTX_MAX_CMDS

  std::vector<flr_workload> loads;
  loads.reserve(num_ctx);
  for (int i = 0; i < num_ctx; i++)
    loads.push_back(prepare_flr_workload(sdev, cmds_per_ctx));

  for (auto& w : loads)
    submit_flr_workload(w);

  if (!device_query<query::flr_reset>(sdev.get()))
    throw std::runtime_error("PCI FLR reset failed (requires a PCI device and root)");

  int n_abort = 0;
  int n_completed = 0;
  for (auto& w : loads) {
    auto hwq = w.ctx->get()->get_hw_queue();
    for (auto& g : w.cmds) {
      auto *cmd = g->get_bos()[IO_TEST_BO_CMD].tbo.get();
      if (!hwq->wait_command(cmd->get(), 15000))
        throw std::runtime_error("FLR: timed out waiting for in-flight command");
      auto st = reinterpret_cast<ert_packet *>(cmd->map())->state;
      if (st == ERT_CMD_STATE_ABORT)
        n_abort++;
      else if (st == ERT_CMD_STATE_COMPLETED)
        n_completed++;
      else
        throw std::runtime_error("FLR: unexpected cmd state=" + std::to_string(st));
    }
  }
  std::cout << "FLR: " << n_abort << " aborted, " << n_completed
            << " completed (of " << (num_ctx * cmds_per_ctx) << ")" << std::endl;
  if (!n_abort)
    throw std::runtime_error("FLR: expected at least one in-flight command to abort");

  // Re-sync inputs after FLR: device-side buffers may be invalid post-reset.
  // run_on_ctx alone only resets the cmd header and does not host2device sync.
  auto& recover = loads.front().cmds.front();
  recover->sync_before_run();
  recover->run_on_ctx(*loads.front().ctx);
}

// PF FLR does not restore hwctx. Start in-flight vadds on every AIE4 VF so
// reset_prepare is not idle, then time the PF sysfs reset. Caller finds the PF
// and checks sriov_numvfs.
void
TEST_aie4_pf_flr(device::id_type id, std::shared_ptr<device>& sdev,
                 std::shared_ptr<device>& pf)
{
  std::vector<flr_workload> loads;
  auto nuser = get_total_devices(true).first;
  for (device::id_type i = 0; i < nuser; i++) {
    std::shared_ptr<device> vf = (i == id) ? sdev : get_userpf_device(i);
    try {
      if (!dev_filter_is_npu3vf(i, vf.get()))
        continue;
    } catch (const std::exception&) {
      continue;
    }
    std::cout << "starting in-flight VF workload on userpf[" << i << "]" << std::endl;
    loads.push_back(prepare_flr_workload(std::move(vf)));
  }
  for (auto& w : loads)
    submit_flr_workload(w);
  if (loads.empty())
    throw std::runtime_error("PF FLR: no AIE4 VF to run workload on");

  auto t0 = std::chrono::steady_clock::now();
  if (!device_query<query::flr_reset>(pf.get()))
    throw std::runtime_error("PCI FLR reset failed (requires a PCI device and root)");
  auto latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
    std::chrono::steady_clock::now() - t0).count();
  std::cout << "PF FLR latency: " << latency_ms << " ms" << std::endl;

  try {
    loads.clear();
  } catch (const std::exception& ex) {
    std::cout << "VF workload teardown after PF FLR: " << ex.what() << std::endl;
  }
}

/**
 * This test is to test if there is deadlock in reading async error ioctl
 */
static void TEST_async_error_continue_read(device::id_type id, std::shared_ptr<device>& sdev,
                                           arg_type& arg)
{
  auto devptr = sdev.get();
  auto must_error = arg[0];
  xrtErrorTime last_err_timestamp;

  constexpr uint32_t iters = 2;
  for (uint32_t i = 0; i < iters; i++) {
    auto buf = device_query<query::xocl_errors>(devptr);
    if (buf.empty())
      throw std::runtime_error("async error multithread failed, buffer is null.");

    auto ect = query::xocl_errors::to_value(buf, XRT_ERROR_CLASS_AIE);
    xrtErrorTime err_timestamp;
    xrtErrorCode err_code;
    std::tie(err_code, err_timestamp) = ect;
    if (must_error && !err_code)
      throw std::runtime_error("async error multithread failed, expect error, but no error.");

    if (i && (err_timestamp != last_err_timestamp)) {
      std::stringstream ss;
      ss << "async error continuous read failed, timestamp different: " << err_timestamp
         << ", " << last_err_timestamp << ".";
      throw std::runtime_error(ss.str());
    }
    last_err_timestamp = err_timestamp;
  }
}

void TEST_async_error_multi(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  multi_thread threads(10, TEST_async_error_continue_read);
  threads.run_test(id, sdev, arg);
}

void
TEST_instr_invalid_addr_io(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  elf_io_negative_test_bo_set bo_set{sdev.get(), "bad_addr"};
  bo_set.run();

  std::vector<uint64_t> params = {IO_TEST_NORMAL_RUN, 1};
  /* Prefer partial-ELF when the catalog has it; else FULL_ELF. */
  static const flow_type flow_partial = PARTIAL_ELF;
  static const flow_type flow_full = FULL_ELF;
  const flow_type good_flow = [&]() -> flow_type {
    try {
      return get_binary_info(sdev.get(), "good", &flow_partial).flow;
    } catch (const std::runtime_error&) {
      return get_binary_info(sdev.get(), "good", &flow_full).flow;
    }
  }();
  elf_io(id, sdev, params, "good", &good_flow);
}

void
TEST_io_gemm(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  elf_io_gemm_test_bo_set boset{sdev.get(), "gemm"};
  boset.run();
}

void
TEST_io_gemm_after_idle(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  // Longer than the driver's runtime autosuspend delay, so the device can
  // suspend while the debug BO is attached. The driver configures the BO
  // again on resume, so GEMM still reports through it afterwards.
  elf_io_gemm_test_bo_set boset{sdev.get(), "gemm", static_cast<unsigned int>(arg[0])};
  boset.run();
}

void
TEST_io_gemm_debug_bo_across_suspend(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  elf_io_gemm_test_bo_set boset{sdev.get(), "gemm"};
  boset.run_across_suspend();
}

void
TEST_io_runlist_bad_cmd(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  bool is_timeout = static_cast<bool>(arg[0]);
  device* dev = sdev.get();
  const char *good_tag = "good";

  /* Prefer partial-ELF when the catalog has it; else FULL_ELF. */
  static const flow_type flow_partial = PARTIAL_ELF;
  static const flow_type flow_full = FULL_ELF;
  const binary_info& good_info = [&]() -> const binary_info& {
    try {
      return get_binary_info(dev, good_tag, &flow_partial);
    } catch (const std::runtime_error&) {
      return get_binary_info(dev, good_tag, &flow_full);
    }
  }();
  flow_type good_flow = good_info.flow;

  // Two good ones
  auto good_bo_set1 = create_bo_set_for_device(dev, false, good_tag, &good_flow);
  auto good_bo_set2 = create_bo_set_for_device(dev, false, good_tag, &good_flow);
  // A timeout one
  elf_io_negative_test_bo_set timeout_bo_set{dev, "bad_timeout"};
  std::unique_ptr<elf_io_negative_test_bo_set> error_bo_set;
  // An error one
  if (!is_timeout)
    error_bo_set = std::make_unique<elf_io_negative_test_bo_set>(dev, "bad_op");

  // Creating HW context for cmd submission. We use the good xclbin here to
  // make sure good cmd can complete successfully. The bad ones don't really
  // require any specific xclbin to fail.
  hw_ctx hwctx{dev, good_tag, &good_flow};

  // Initialize cmd before submission
  good_bo_set1->init_cmd(hwctx, false);
  good_bo_set1->sync_before_run();
  good_bo_set2->init_cmd(hwctx, false);
  good_bo_set2->sync_before_run();
  timeout_bo_set.init_cmd(hwctx, false);
  timeout_bo_set.sync_before_run();
  if (error_bo_set) {
    error_bo_set->init_cmd(hwctx, false);
    error_bo_set->sync_before_run();
  }

  // When runlist cmd fails (non-timeout), the index returned from FW is accurate (1).
  // For a timeout firmware leaves the runlist read index at 0, so error_index
  // is not asserted and bad_index only locates the command packet.
  const bool is_npu4 = dev_filter_is_npu4(id, dev);
  const uint32_t bad_index = is_timeout ? (is_npu4 ? 0 : 1) : 1;
  const uint32_t bad_state = is_timeout ? ERT_CMD_STATE_TIMEOUT : ERT_CMD_STATE_ERROR;
  io_test_bo_set_base *bad = is_timeout ? &timeout_bo_set : error_bo_set.get();
  std::vector<bo*> tmp_cmd_bos;
  tmp_cmd_bos.push_back(good_bo_set1->get_bos()[IO_TEST_BO_CMD].tbo.get());
  tmp_cmd_bos.push_back((*bad).get_bos()[IO_TEST_BO_CMD].tbo.get());
  tmp_cmd_bos.push_back(good_bo_set2->get_bos()[IO_TEST_BO_CMD].tbo.get());

  auto cbo = std::make_unique<bo>(sdev.get(), 0x1000ul, XCL_BO_FLAGS_EXECBUF);
  io_test_init_runlist_cmd(cbo.get(), tmp_cmd_bos);

  // Submit the chained command and wait for completion/timeout
  auto hwq = hwctx.get()->get_hw_queue();
  auto cmd_hdl = cbo->get();
  auto cmd_pkt = reinterpret_cast<ert_start_kernel_cmd *>(cbo->map());

  hwq->submit_command(cmd_hdl);
  hwq->wait_command(cmd_hdl, 0);

  // Check the result
  auto cmd_packet = reinterpret_cast<ert_packet *>(cbo->map());
  auto payload = get_ert_cmd_chain_data(cmd_packet);
  const bool check_error_index = !is_timeout;
  if (bad_state != cmd_packet->state || (check_error_index && bad_index != payload->error_index)) {
    throw std::runtime_error(
      std::string("runlist state=") + std::to_string(cmd_packet->state) +
      std::string(", error index=") + std::to_string(payload->error_index) +
      std::string(", expected state=") + std::to_string(bad_state) +
      std::string(", expected error index=") + std::to_string(bad_index)
      );
  }
  auto err_cmd_packet_by_index = reinterpret_cast<ert_packet *>(tmp_cmd_bos[bad_index]->map());
  // Setting the error state of the bad one for verify_result call on the bad one later.
  err_cmd_packet_by_index->state = cmd_packet->state;
  // In case of timeout, the returned context health data is in index 0's cmd pkt,
  // copy it to the real bad command for verify_result call on the bad one later.
  if (is_timeout) {
    auto cmdpkt = (*bad).get_bos()[IO_TEST_BO_CMD].tbo.get()->map();
    auto size = (*bad).get_bos()[IO_TEST_BO_CMD].tbo.get()->size();
    std::memcpy(cmdpkt, err_cmd_packet_by_index, size);
  }

  (*bad).verify_result();
}

void
TEST_io_coredump(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  constexpr uint32_t CORE_STATUS_REG_OFFSET = 0x32004;
  constexpr size_t TILE_ADDRESS_SPACE = 0x100000;
  constexpr uint32_t CORE_ENABLE = 0x1;
  constexpr uint32_t CORE_IS_STALL_MASK = 0x1E; // Reset | MemStall_S | MemStall_W | MemStall_N

  auto dev = sdev.get();
  const bool is_aie4 = dev_filter_is_aie4(id, dev);
  // npu4 uses a dedicated timing-out aie_debug xclbin so the MEM/REG tests can
  // keep the completing ELF. npu3 has no equivalent xclbin; reuse bad_timeout.
  const char* tag = is_aie4 ? "bad_timeout" : "aie_debug_coredump";

  // Best-effort disable of auto coredump. This must never throw so it can be
  // safely called from the exception cleanup path without masking the original
  // failure or skipping the rethrow.
  auto disable_auto_coredump = [dev]() noexcept {
    try {
      device_update<query::auto_coredump>(dev, static_cast<uint32_t>(0));
      std::cout << "[coredump] auto coredump state after disable = "
        << device_query<query::auto_coredump>(dev) << std::endl;
    } catch (const std::exception& e) {
      std::cout << "[coredump] failed to disable auto coredump: " << e.what() << std::endl;
    } catch (...) {
      std::cout << "[coredump] failed to disable auto coredump: unknown error" << std::endl;
    }
  };

  // Enable the auto coredump feature via the new shim query before running the
  // workload. With an ELF that times out, the driver is expected to capture an
  // AIE coredump automatically on the timeout. If the enable itself throws,
  // nothing was toggled on and no cleanup is needed.
  std::cout << "[coredump] enabling auto coredump via query::auto_coredump" << std::endl;
  device_update<query::auto_coredump>(dev, static_cast<uint32_t>(1));

  try {
    std::cout << "[coredump] auto coredump state after enable = "
      << device_query<query::auto_coredump>(dev) << std::endl;

    std::cout << "[coredump] loading timing-out ELF workload (" << tag
      << ") and creating hw context" << std::endl;
    std::unique_ptr<io_test_bo_set_base> boset;
    if (is_aie4)
      boset = std::make_unique<async_error_aie4_io_test_bo_set>(dev, tag);
    else
      boset = std::make_unique<elf_io_aie_debug_test_bo_set>(dev, tag);
    hw_ctx hwctx{dev, tag};

    boset->init_cmd(hwctx, false);
    boset->sync_before_run();
    auto hwq = hwctx.get()->get_hw_queue();
    auto cbo = boset->get_bos()[IO_TEST_BO_CMD].tbo.get();
    std::cout << "[coredump] submitting command (context slot "
      << hwctx.get()->get_slotidx() << ")" << std::endl;
    hwq->submit_command(cbo->get());
    std::cout << "[coredump] waiting for command (expected to time out with the new ELF)" << std::endl;
    hwq->wait_command(cbo->get(), 0);
    std::cout << "[coredump] wait_command returned, checking command state" << std::endl;

    // With the timing-out ELF the command is expected to end in the TIMEOUT
    // state (not COMPLETED). Treat any other state as a real failure.
    auto cpkt = reinterpret_cast<ert_start_kernel_cmd*>(cbo->map());
    std::cout << "[coredump] command state after wait = " << cpkt->state
      << " (expecting ERT_CMD_STATE_TIMEOUT=" << ERT_CMD_STATE_TIMEOUT << ")" << std::endl;
    if (cpkt->state != ERT_CMD_STATE_TIMEOUT)
      throw std::runtime_error(std::string("Expected command to time out, got state=")
        + std::to_string(cpkt->state));
    boset->sync_after_run();

    // On timeout the driver should have auto-captured an AIE coredump. The main
    // pass criteria is that a well-formed coredump payload is now available.
    std::cout << "[coredump] querying auto-captured AIE coredump payload" << std::endl;
    xrt_core::query::aie_coredump::args coredump_args{};
    coredump_args.pid = static_cast<uint64_t>(getpid());
    coredump_args.context_id = static_cast<uint32_t>(hwctx.get()->get_slotidx());
    std::vector<char> payload = xrt_core::device_query<xrt_core::query::aie_coredump>(dev, coredump_args);
    std::cout << "[coredump] coredump payload size = " << payload.size() << " bytes" << std::endl;
    if (payload.empty() || (payload.size() % TILE_ADDRESS_SPACE) != 0)
      throw std::runtime_error("Unexpected AIE coredump payload size");

    auto aie_stats = xrt_core::device_query<xrt_core::query::aie_tiles_stats>(dev);
    if (aie_stats.cols == 0)
      throw std::runtime_error("AIE tiles stats reports zero columns");

    size_t num_tiles = payload.size() / TILE_ADDRESS_SPACE;
    uint32_t num_rows = (num_tiles % aie_stats.cols == 0)
        ? static_cast<uint32_t>(num_tiles / aie_stats.cols)
        : (aie_stats.shim_rows + aie_stats.mem_rows + aie_stats.core_rows);
    std::cout << "[coredump] num_tiles = " << num_tiles << ", cols = " << aie_stats.cols
      << ", num_rows = " << num_rows << std::endl;

    const uint8_t* base = reinterpret_cast<const uint8_t*>(payload.data());
    auto load_u32 = [](const uint8_t* p) {
      return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
          (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };

    // The specific core/memtile register values below are workload dependent.
    // With the timing-out ELF they will differ from the original stall test, so
    // print them for inspection rather than asserting on them.
    auto tile_in_dump = [&](uint32_t col, uint32_t row) {
      return (static_cast<size_t>(col) * num_rows + row) < num_tiles;
    };
    if (tile_in_dump(0, 2) && tile_in_dump(2, 2)) {
      uint32_t st = load_u32(base + (0 * num_rows + 2) * TILE_ADDRESS_SPACE + CORE_STATUS_REG_OFFSET);
      uint32_t id_status = load_u32(base + (2 * num_rows + 2) * TILE_ADDRESS_SPACE + CORE_STATUS_REG_OFFSET);
      std::cout << "[coredump] core (0,2) status = 0x" << std::hex << st
        << ", core (2,2) status = 0x" << id_status << std::dec << std::endl;
      std::cout << "[coredump] core (0,2) enabled=" << ((st & CORE_ENABLE) ? 1 : 0)
        << " stalled=" << ((st & CORE_IS_STALL_MASK) ? 1 : 0)
        << ", core (2,2) enabled=" << ((id_status & CORE_ENABLE) ? 1 : 0) << std::endl;
    }

    if (tile_in_dump(0, 1)) {
      const size_t memtile0_offset = (0 * num_rows + 1) * TILE_ADDRESS_SPACE;
      uint32_t memtile0_word1 = load_u32(base + memtile0_offset + 1 * sizeof(uint32_t));
      std::cout << "[coredump] memtile (0,1) word[1] = 0x" << std::hex << memtile0_word1
        << std::dec << std::endl;
    }

    std::cout << "[coredump] auto coredump captured successfully on timeout" << std::endl;
  }
  catch (...) {
    // Always disable auto coredump on the way out, even when the workload
    // times out or a verification check throws. Cleanup is best-effort and
    // never throws, so the original exception is preserved and rethrown.
    std::cout << "[coredump] exception raised, disabling auto coredump before rethrow" << std::endl;
    disable_auto_coredump();
    throw;
  }

  std::cout << "[coredump] disabling auto coredump via query::auto_coredump" << std::endl;
  disable_auto_coredump();
}

void
TEST_io_aie_mem(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  constexpr uint32_t MEM_OFFSET = 0x400;
  constexpr uint32_t MEM_SIZE = 1024;
  constexpr uint32_t WORDS_PER_READ = MEM_SIZE / sizeof(uint32_t);
  constexpr uint32_t EXPECTED_READ_VAL = 0xdeadface;
  constexpr uint32_t WRITE_VAL = 0xdeadbeef;

  auto dev = sdev.get();
  static const char* tag = "aie_debug";
  elf_io_aie_debug_test_bo_set boset{dev, tag};
  hw_ctx hwctx{dev, tag};

  boset.init_cmd(hwctx, false);
  boset.sync_before_run();
  auto hwq = hwctx.get()->get_hw_queue();
  auto cbo = boset.get_bos()[IO_TEST_BO_CMD].tbo.get();
  hwq->submit_command(cbo->get());
  hwq->wait_command(cbo->get(), 0);
  boset.sync_after_run();
  boset.verify_result();

  auto aie_stats = xrt_core::device_query<xrt_core::query::aie_tiles_stats>(dev);
  if (aie_stats.cols == 0)
    throw std::runtime_error("AIE tiles stats reports zero columns");

  const uint16_t num_cols = 4; // 4 cols used for verify_4x4.xclbin

  pid_t pid = getpid();
  uint16_t context_id = static_cast<uint16_t>(hwctx.get()->get_slotidx());

  using aie_read_args = xrt_core::query::aie_read::args;
  using aie_write_args = xrt_core::query::aie_write::args;

  for (uint16_t col = 0; col < num_cols; ++col) {
    for (uint16_t r = 0; r < aie_stats.mem_rows; ++r) {
      uint16_t row = aie_stats.mem_row_start + r;
      aie_read_args read_args = {
        .type = xrt_core::query::aie_read::access_type::mem,
        .pid = static_cast<uint64_t>(pid),
        .context_id = context_id,
        .col = col,
        .row = row,
        .offset = MEM_OFFSET,
        .size = MEM_SIZE
      };
      std::vector<char> buf = xrt_core::device_query<xrt_core::query::aie_read>(dev, read_args);
      if (buf.size() != MEM_SIZE)
        throw std::runtime_error("AIE mem read size mismatch");
      const uint32_t* words = reinterpret_cast<const uint32_t*>(buf.data());
      for (uint32_t i = 0; i < WORDS_PER_READ; ++i) {
        if (words[i] != EXPECTED_READ_VAL)
          throw std::runtime_error("AIE mem read expected 0xdeadface at ("
            + std::to_string(col) + "," + std::to_string(row) + ") word " + std::to_string(i));
      }
    }
  }

  std::vector<char> write_buf(MEM_SIZE);
  uint32_t* write_words = reinterpret_cast<uint32_t*>(write_buf.data());
  for (uint32_t i = 0; i < WORDS_PER_READ; ++i)
    write_words[i] = WRITE_VAL;

  for (uint16_t col = 0; col < num_cols; ++col) {
    for (uint16_t r = 0; r < aie_stats.mem_rows; ++r) {
      uint16_t row = aie_stats.mem_row_start + r;
      aie_write_args write_args = {
        .type = xrt_core::query::aie_write::access_type::mem,
        .pid = static_cast<uint64_t>(pid),
        .context_id = context_id,
        .col = col,
        .row = row,
        .offset = MEM_OFFSET,
        .data = write_buf
      };
      xrt_core::device_query<xrt_core::query::aie_write>(dev, write_args);
    }
  }

  for (uint16_t col = 0; col < num_cols; ++col) {
    for (uint16_t r = 0; r < aie_stats.mem_rows; ++r) {
      uint16_t row = aie_stats.mem_row_start + r;
      aie_read_args read_args = {
        .type = xrt_core::query::aie_read::access_type::mem,
        .pid = static_cast<uint64_t>(pid),
        .context_id = context_id,
        .col = col,
        .row = row,
        .offset = MEM_OFFSET,
        .size = MEM_SIZE
      };
      std::vector<char> read_back = xrt_core::device_query<xrt_core::query::aie_read>(dev, read_args);
      if (read_back.size() != MEM_SIZE)
        throw std::runtime_error("AIE mem read-back size mismatch");
      const uint32_t* back_words = reinterpret_cast<const uint32_t*>(read_back.data());
      for (uint32_t i = 0; i < WORDS_PER_READ; ++i) {
        if (back_words[i] != WRITE_VAL)
          throw std::runtime_error("AIE mem read-back expected 0xdeadbeef");
      }
    }
  }
}

void
TEST_io_aie_reg(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  constexpr uint32_t CORE_STATUS_REG = 0x32004;
  constexpr uint32_t CORE_CONTROL_REG = 0x32000;
  constexpr uint32_t EXPECTED_COL0_STATUS = 0x3;   // reset + enabled
  constexpr uint32_t EXPECTED_OTHER_STATUS = 0x2;  // reset
  constexpr uint32_t EXPECTED_AFTER_WRITE = 0x1;  // enabled

  auto dev = sdev.get();
  static const char* tag = "aie_debug";
  elf_io_aie_debug_test_bo_set boset{dev, tag};
  hw_ctx hwctx{dev, tag};

  boset.init_cmd(hwctx, false);
  boset.sync_before_run();
  auto hwq = hwctx.get()->get_hw_queue();
  auto cbo = boset.get_bos()[IO_TEST_BO_CMD].tbo.get();
  hwq->submit_command(cbo->get());
  hwq->wait_command(cbo->get(), 0);
  boset.sync_after_run();
  boset.verify_result();

  auto aie_stats = xrt_core::device_query<xrt_core::query::aie_tiles_stats>(dev);
  if (aie_stats.cols == 0)
    throw std::runtime_error("AIE tiles stats reports zero columns");

  const uint16_t num_cols = 4; // 4 cols used for verify_4x4.xclbin

  pid_t pid = getpid();
  uint16_t context_id = static_cast<uint16_t>(hwctx.get()->get_slotidx());

  using aie_read_args = xrt_core::query::aie_read::args;
  using aie_write_args = xrt_core::query::aie_write::args;

  auto read_reg = [&](uint16_t col, uint16_t row, uint32_t addr) -> uint32_t {
    aie_read_args read_args = {
      .type = xrt_core::query::aie_read::access_type::reg,
      .pid = static_cast<uint64_t>(pid),
      .context_id = context_id,
      .col = col,
      .row = row,
      .offset = addr,
      .size = sizeof(uint32_t)
    };
    std::vector<char> buf = xrt_core::device_query<xrt_core::query::aie_read>(dev, read_args);
    if (buf.size() != sizeof(uint32_t))
      throw std::runtime_error("AIE reg read size mismatch");
    return *reinterpret_cast<const uint32_t*>(buf.data());
  };

  auto write_reg = [&](uint16_t col, uint16_t row, uint32_t addr, uint32_t val) {
    std::vector<char> data(sizeof(uint32_t));
    *reinterpret_cast<uint32_t*>(data.data()) = val;
    aie_write_args write_args = {
      .type = xrt_core::query::aie_write::access_type::reg,
      .pid = static_cast<uint64_t>(pid),
      .context_id = context_id,
      .col = col,
      .row = row,
      .offset = addr,
      .data = std::move(data)
    };
    xrt_core::device_query<xrt_core::query::aie_write>(dev, write_args);
  };

  for (uint16_t col = 0; col < num_cols; ++col) {
    for (uint16_t r = 0; r < aie_stats.core_rows; ++r) {
      uint16_t row = aie_stats.core_row_start + r;
      uint32_t status = read_reg(col, row, CORE_STATUS_REG);
      uint32_t expected = (col == 0) ? EXPECTED_COL0_STATUS : EXPECTED_OTHER_STATUS;
      if (status != expected)
        throw std::runtime_error("Core (" + std::to_string(col) + "," + std::to_string(row)
          + ") expected status 0x3 or 0x2");
    }
  }

  // WRITE 0x1 to core control for Col 1+ (skip col 0)
  for (uint16_t col = 1; col < num_cols; ++col) {
    for (uint16_t r = 0; r < aie_stats.core_rows; ++r) {
      uint16_t row = aie_stats.core_row_start + r;
      write_reg(col, row, CORE_CONTROL_REG, EXPECTED_AFTER_WRITE);
      uint32_t status = read_reg(col, row, CORE_STATUS_REG);
      if (status != EXPECTED_AFTER_WRITE)
        throw std::runtime_error("Core (" + std::to_string(col) + "," + std::to_string(row)
          + ") expected status 0x1 after write");
    }
  }
}

void
TEST_dpm_noop_no_qos(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();

  require_hclk_telemetry(dev);

  // POWER_MODE_HIGH runs the highest level, the reference for a context
  // without QoS.
  set_power_mode(dev, POWER_MODE_HIGH);
  uint32_t high = settle_hclk(dev, "POWER_MODE_HIGH");
  set_power_mode(dev, POWER_MODE_DEFAULT);
  uint32_t idle = settle_hclk(dev, "no context");
  verify_hclk_above(idle, high, "with no context", "POWER_MODE_HIGH");

  {
    const std::string ctx = "noop context (no fps/latency QoS)";
    hw_ctx hwctx{dev, "nop"};
    dpm_test_bo_set nop{dev, "nop"};
    nop.run_with_ctx(hwctx);
    // With no fps/latency QoS the driver requests the maximum DPM level.
    uint32_t top = settle_hclk(dev, ctx);
    verify_hclk_match(high, top, "in POWER_MODE_HIGH", ctx);
  }
}

void
TEST_dpm_power_modes(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();

  require_hclk_telemetry(dev);

  // A context at the middle level is the reference for POWER_MODE_MEDIUM.
  set_power_mode(dev, POWER_MODE_DEFAULT);
  uint32_t mid = 0;
  {
    auto ctx = create_dpm_level_ctx(dev, DPM_MID_LEVEL);
    mid = settle_hclk(dev, "middle level context");
  }

  // The lowest and the highest level give the clock range of the device.
  set_power_mode(dev, POWER_MODE_LOW);
  uint32_t low = settle_hclk(dev, "POWER_MODE_LOW");

  set_power_mode(dev, POWER_MODE_HIGH);
  uint32_t high = settle_hclk(dev, "POWER_MODE_HIGH");
  verify_hclk_above(low, high, "in POWER_MODE_LOW", "POWER_MODE_HIGH");

  set_power_mode(dev, POWER_MODE_MEDIUM);
  uint32_t med = settle_hclk(dev, "POWER_MODE_MEDIUM");
  verify_hclk_between(low, med, high, "POWER_MODE_MEDIUM");
  verify_hclk_match(mid, med, "with a middle level context", "POWER_MODE_MEDIUM");

  set_power_mode(dev, POWER_MODE_TURBO);
  uint32_t turbo = settle_hclk(dev, "POWER_MODE_TURBO");
  verify_hclk_match(high, turbo, "in POWER_MODE_HIGH", "POWER_MODE_TURBO");

  set_power_mode(dev, POWER_MODE_LOW);
  uint32_t low_again = settle_hclk(dev, "POWER_MODE_LOW");
  verify_hclk_match(low, low_again, "in the first POWER_MODE_LOW", "POWER_MODE_LOW");

  set_power_mode(dev, POWER_MODE_DEFAULT);
}

void
TEST_dpm_refcount_scaling(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  const int high_level = DPM_NUM_LEVELS - 1;

  require_hclk_telemetry(dev);

  // The power modes select the lowest, middle and highest level, and are the
  // references for the contexts that request those levels.
  set_power_mode(dev, POWER_MODE_LOW);
  uint32_t low_ref = settle_hclk(dev, "POWER_MODE_LOW");
  set_power_mode(dev, POWER_MODE_MEDIUM);
  uint32_t mid_ref = settle_hclk(dev, "POWER_MODE_MEDIUM");
  set_power_mode(dev, POWER_MODE_HIGH);
  uint32_t high_ref = settle_hclk(dev, "POWER_MODE_HIGH");
  set_power_mode(dev, POWER_MODE_DEFAULT);

  auto low_ctx = create_dpm_level_ctx(dev, 0);
  uint32_t low = settle_hclk(dev, "lowest level context");
  verify_hclk_match(low_ref, low, "in POWER_MODE_LOW", "lowest level context");

  auto mid_ctx = create_dpm_level_ctx(dev, DPM_MID_LEVEL);
  uint32_t mid = settle_hclk(dev, "middle level context added");
  verify_hclk_above(low, mid, "with the lowest level context", "middle level context added");
  verify_hclk_match(mid_ref, mid, "in POWER_MODE_MEDIUM", "middle level context added");

  auto high_ctx = create_dpm_level_ctx(dev, high_level);
  uint32_t high = settle_hclk(dev, "highest level context added");
  verify_hclk_above(mid, high, "with the middle level context", "highest level context added");
  verify_hclk_match(high_ref, high, "in POWER_MODE_HIGH", "highest level context added");

  // The device runs at the highest level any context requests.
  auto extra_ctx = create_dpm_level_ctx(dev, 0);
  uint32_t still_high = settle_hclk(dev, "second lowest level context added");
  verify_hclk_match(high, still_high, "before it was added", "second lowest level context added");

  high_ctx.reset();
  uint32_t mid_again = settle_hclk(dev, "highest level context destroyed");
  verify_hclk_match(mid, mid_again, "with the middle level context",
                    "highest level context destroyed");

  extra_ctx.reset();
  mid_ctx.reset();
  uint32_t low_again = settle_hclk(dev, "middle level context destroyed");
  verify_hclk_match(low, low_again, "with only the lowest level context",
                    "middle level context destroyed");

  low_ctx.reset();
  uint32_t idle = settle_hclk(dev, "all contexts destroyed");
  verify_hclk_match(low, idle, "with only the lowest level context", "all contexts destroyed");
}

static void
check_npu_load(uint32_t load, const char* label)
{
  std::cout << label << ": " << load << "%" << std::endl;
  if (load > 100)
    throw std::runtime_error(std::string(label) + ": npu_load out of range: "
                             + std::to_string(load));
}

/*
 * Exercise query::npu_load through the shim (device.cpp npu_load_info).
 * Queries once at idle, then submits resnet50 ("good" / PREEMPT_FULL_ELF)
 * without waiting and queries again while the command is in flight.
 */
void
TEST_query_npu_load(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();

  check_npu_load(device_query<query::npu_load>(dev), "npu_load idle");

  static const flow_type flow = PREEMPT_FULL_ELF;
  hw_ctx ctx{dev, "good", &flow};
  elf_preempt_io_test_bo_set boset{dev, "good", &flow};
  boset.init_cmd(ctx, false);
  boset.sync_before_run();
  boset.reset_cmd_header();

  auto hwq = ctx.get()->get_hw_queue();
  auto* cbo = boset.get_bos()[IO_TEST_BO_CMD].tbo.get();
  hwq->submit_command(cbo->get());

  check_npu_load(device_query<query::npu_load>(dev), "npu_load in-flight");

  hwq->wait_command(cbo->get(), WAIT_CMD_NO_TIMEOUT);
  boset.sync_after_run();
  boset.verify_result();
}
