// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2024-2026, Advanced Micro Devices, Inc. All rights reserved.

#ifndef _SHIMTEST_IO_H_
#define _SHIMTEST_IO_H_

#include "bo.h"
#include "hwctx.h"
#include "dev_info.h"
#include "exec_buf.h"

#include "core/common/device.h"
#include <cstdint>
#include <memory>

/* Timeout (ms) for hwqueue_handle::wait_command(); 0 means wait indefinitely. */
constexpr uint32_t WAIT_CMD_NO_TIMEOUT = 0;

enum io_test_bo_type {
  IO_TEST_BO_CMD = 0,
  IO_TEST_BO_INSTRUCTION,
  IO_TEST_BO_INPUT,
  IO_TEST_BO_PARAMETERS,
  IO_TEST_BO_OUTPUT,
  IO_TEST_BO_INTERMEDIATE,
  IO_TEST_BO_MC_CODE,
  IO_TEST_BO_CTRL_PKT_PM,
  IO_TEST_BO_SCRATCH_PAD,
  IO_TEST_BO_SAVE_INSTRUCTION,
  IO_TEST_BO_RESTORE_INSTRUCTION,
  IO_TEST_BO_2ND_PARAMETERS,
  IO_TEST_BO_PDI,
  IO_TEST_BO_DTRACE,
  IO_TEST_BO_MAX_TYPES
};

struct io_test_bo {
  size_t init_offset = 0;
  std::vector<char> ubuf;         // heap memory of a ubuf BO (ubuf_backing::heap)
  void *uptr = nullptr;           // a ubuf's own mapping (other ubuf_backing kinds)
  size_t usize = 0;               // size of that mapping, page aligned
  std::shared_ptr<void> umem;     // unmaps uptr; declared before tbo so the BO goes first
  std::shared_ptr<bo> tbo;
};

/*
 * What new ubuf BOs are backed by:
 *  - heap:         a slice of a std::vector, as an application would pass a
 *                  malloc() buffer; the default.
 *  - private_anon: MAP_PRIVATE anonymous; MADV_DONTNEED gives new zero pages.
 *  - shared_anon:  MAP_SHARED anonymous; MADV_DONTNEED drops only the PTEs.
 *  - shared_file:  MAP_SHARED of an unlinked file in $XDNA_SHIM_UBUF_DIR
 *                  (default /var/tmp); pages can be written back and evicted.
 */
enum class ubuf_backing { heap, private_anon, shared_anon, shared_file };

void
set_ubuf_backing(ubuf_backing backing);

/** Directory that shared_file ubufs are created in. */
std::string
ubuf_file_dir();

/** Map @size bytes (page aligned) the way set_ubuf_backing() selected; heap maps private anonymous memory. */
std::shared_ptr<void>
map_ubuf_memory(size_t size);

/**
 * Skip the test unless the driver tracks user pointer BOs on @dev with HMM,
 * as it does with PASID: the device reaches such a BO at its user address and
 * follows changes to the range. Without PASID (force_iova) the driver pins the
 * pages and maps them at an IOVA instead, and the device keeps those pages
 * whatever the application does with the range.
 */
void
require_ubuf_hmm(device* dev);

/** Skip the test unless the driver pins user pointer BOs on @dev (force_iova). */
void
require_ubuf_pinned(device* dev);

// Fill @cmd_bo with an ERT_CMD_CHAIN runlist of the commands in @cmd_bos.
void
io_test_init_runlist_cmd(bo* cmd_bo, std::vector<bo*>& cmd_bos);

class io_test_bo_set_base
{
public:
  io_test_bo_set_base(device *dev, const std::string& tag = "", const flow_type* flow = nullptr);
  virtual ~io_test_bo_set_base()
  {
    // Do nothing, but allow destructor of inherited class to be called when destruction
    // happens through base
  }

  void
  run_no_check_result();

  void
  run();

  void
  run(const std::vector<xrt_core::fence_handle*>& wait_fences,
    const std::vector<xrt_core::fence_handle*>& signal_fences, bool no_check_result);

  /**
   * Submit the (already initialized) command once on an existing hw context and
   * verify completion. Caller must have called init_cmd()/sync_before_run() on
   * @hwctx beforehand; this lets a persistent context be kept "warm" by calling
   * run_on_ctx() in a loop without re-creating the context each time.
   * A non-zero @timeout_ms bounds the wait; expiry throws.
   */
  void
  run_on_ctx(hw_ctx& hwctx, uint32_t timeout_ms = WAIT_CMD_NO_TIMEOUT);

  void
  sync_before_run();

  /**
   * Whether sync_before_run() writes back the input, parameters and mc_code
   * BOs, the data BOs the device only reads (default true). A test clears it
   * when the kernel, not the CPU, put the data there (pages zeroed, copied on
   * write, read back from a file): on aie2 only a flush by the driver, at
   * submit (PASID), or by the shim, at BO creation (no PASID), may then make
   * it reach the device.
   */
  void
  set_sync_inputs(bool sync);

  void
  sync_after_run();

  virtual void
  init_cmd(hw_ctx& hwctx, bool dump);

  void
  dump_content();

  virtual void
  verify_result();

  /** Called after verify_result() while hw_ctx is still valid; override to unconfig BOs. */
  virtual void
  teardown(hw_ctx& hwctx);

  static const char *
  bo_type2name(int type);

  void
  reset_cmd_header();

  /** Zero the output BO and sync it to the device, so a later run has to rewrite it. */
  void
  clear_output();

  std::array<io_test_bo, IO_TEST_BO_MAX_TYPES>&
  get_bos();

  virtual unsigned long
  get_preemption_checkpoints();

protected:
  std::array<io_test_bo, IO_TEST_BO_MAX_TYPES> m_bo_array;
  const std::string m_tag;
  const std::string m_local_data_path;
  device *m_dev;
  const flow_type* m_flow = nullptr;  /* nullptr = lookup by tag/default only; non-null = lookup by tag + flow */
  xrt::elf m_elf = {};
  uint32_t m_kernel_index;
  uint32_t m_cached_header = 0;
  bool m_sync_inputs = true;
  const int m_FLAG_USR_BUF =  1 << 0;
  const int m_FLAG_OPT =      1 << 1;
  const int m_FLAG_NO_FILL =  1 << 2;
  const int m_FLAG_DEV_BUF =  1 << 3;

  void
  create_data_bo_from_file(io_test_bo& ibo, const std::string filename, int flags);

  void
  create_ctrl_bo_from_elf(io_test_bo& ibo, xrt_core::elf_patcher::buf_type type);

  xrt_core::cuidx_type
  get_cu_idx(hw_ctx& hwctx);

private:
  void
  cache_cmd_header();
};

class io_test_bo_set : public io_test_bo_set_base
{
public:
  io_test_bo_set(device *dev, const std::string& tag = "", bool use_ubuf = false, const flow_type* flow = nullptr);
  io_test_bo_set(device *dev, const std::string& tag, const flow_type* flow);
  io_test_bo_set(device *dev, bool use_ubuf);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;

  void
  verify_result() override;
};

class elf_io_test_bo_set : public io_test_bo_set_base
{
public:
  elf_io_test_bo_set(device *dev, const std::string& tag = "", const flow_type* flow = nullptr);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;
};

class elf_full_io_test_bo_set : public io_test_bo_set_base
{
public:
  elf_full_io_test_bo_set(device *dev, const std::string& tag = "", const flow_type* flow = nullptr,
                          bool use_ubuf = false);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;
};

/*
 * Full ELF with control code for several CERTs, run as one command carrying one
 * ert_dpu_data per CERT. Each CERT gets its own ifm/wts/ofm BOs, loaded from the
 * shared ifm.bin/wts.bin, and must produce ofm.bin.
 */
class elf_full_multi_uc_io_test_bo_set : public io_test_bo_set_base
{
public:
  elf_full_multi_uc_io_test_bo_set(device *dev, const std::string& tag, const flow_type* flow = nullptr);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;

  void
  verify_result() override;

private:
  struct uc_bos {
    io_test_bo ifm;
    io_test_bo wts;
    io_test_bo ofm;
  };
  std::vector<exec_buf::ctrl_code_col> m_ctrl_cols;
  std::vector<uc_bos> m_uc_bos;
};

class elf_preempt_io_test_bo_set : public io_test_bo_set_base
{
public:
  elf_preempt_io_test_bo_set(device *dev, const std::string& tag = "", const flow_type* flow = nullptr,
                             bool use_ubuf = false);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;

  unsigned long
  get_preemption_checkpoints() override;

private:
  bool m_is_full_elf;
  bool m_is_aie4;
  unsigned long m_total_fine_preemption_checkpoints;
};

class elf_io_negative_test_bo_set : public io_test_bo_set_base
{
public:
  elf_io_negative_test_bo_set(device *dev, const std::string& tag = "");

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;

  void
  verify_result() override;

private:
  // No aie4 context error type expected, so the app health report is not checked.
  static const uint32_t no_ctx_error_type = ~0u;

  bool m_is_full_elf = false;
  bool m_is_aie4 = false;
  bool m_is_vf = false;
  uint32_t m_expect_cmd_status;
  uint32_t m_expect_ctx_health_val;
  uint32_t m_expect_ctx_error_type = no_ctx_error_type;
  uint64_t m_expect_err_code = 0;
  uint64_t m_last_err_timestamp = 0;
};

class async_error_io_test_bo_set : public io_test_bo_set_base
{
public:
  async_error_io_test_bo_set(device *dev);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;

  void
  verify_result() override;

private:
  uint64_t m_expect_err_code;
  uint64_t m_last_err_timestamp;
  static const std::map<uint32_t, enum xrtErrorNum> m_shim_event_err_num_map;
};

class async_error_aie4_io_test_bo_set : public io_test_bo_set_base
{
public:
  async_error_aie4_io_test_bo_set(device *dev, const std::string& tag);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;

  void
  verify_result() override;

private:
  uint64_t m_expect_err_code;
  uint64_t m_last_err_timestamp;
};

class elf_io_gemm_test_bo_set : public io_test_bo_set_base
{
public:
  elf_io_gemm_test_bo_set(device *dev, const std::string& tag = "",
                          unsigned int idle_ms = 0);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;

  void
  verify_result() override;

  void
  teardown(hw_ctx& hwctx) override;

  // Run GEMM, wait for auto-suspend, and run it again on the same context
  // without configuring the debug BO again.
  void
  run_across_suspend();

private:
  static constexpr size_t m_npu3_num_cores = 12;
  static constexpr size_t m_gemm_uc_debug_size = m_npu3_num_cores * 2 * sizeof(uint32_t);

  std::unique_ptr<xrt_core::buffer_handle> m_dbo;
  bool m_is_full_elf = false;
  bool m_is_aie4 = false;
  // Idle time after attaching the debug BO, to let the device autosuspend
  unsigned int m_idle_ms = 0;
};

class elf_io_aie_debug_test_bo_set : public io_test_bo_set_base
{
public:
  elf_io_aie_debug_test_bo_set(device *dev, const std::string& tag,
    const flow_type* flow = nullptr);

  void
  init_cmd(hw_ctx& hwctx, bool dump) override;

  void
  verify_result() override;

private:
  bool m_is_full_elf = false;
};

class dpm_test_bo_set : public elf_io_test_bo_set
{
public:
  using elf_io_test_bo_set::elf_io_test_bo_set;

  void run_with_ctx(hw_ctx& hwctx);
};

/** Create a BO set appropriate for the device and tag.
 *  LEGACY -> io_test_bo_set; PARTIAL_ELF -> elf_io_test_bo_set; FULL_ELF -> elf_full_io_test_bo_set.
 */
std::unique_ptr<io_test_bo_set_base> create_bo_set_for_device(device* dev, bool use_ubuf = false,
                                                               const char* tag = nullptr,
                                                               const flow_type* flow = nullptr);

#endif // _SHIMTEST_IO_H_
