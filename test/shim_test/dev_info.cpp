// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2024-2026, Advanced Micro Devices, Inc. All rights reserved.

#include "dev_info.h"
#include "core/include/ert.h"

// Test program location, all paths below are relative to it
extern std::string cur_path;
// Force to use xclbin pointed to by this path
extern std::string xclbin_path;

namespace {

static const std::string exp_status_timeout = std::to_string(ERT_CMD_STATE_TIMEOUT);
static const std::string exp_status_error = std::to_string(ERT_CMD_STATE_ERROR);

static std::string
dirname_of(const std::string& path)
{
  auto pos = path.find_last_of('/');
  if (pos == std::string::npos)
    return ".";
  return path.substr(0, pos);
}

binary_info binary_infos[] = {
  {
    .tag = "good",
    .device = npu1_device_id,
    .revision_id = npu1_revision_id,
    .ip_name2idx = {
      { "DPU_PDI_0:IPUV1CNN",         {0} },
      { "DPU_PDI_1:IPUV1CNN",         {1} },
      { "DPU_PDI_2:IPUV1CNN",         {2} },
      { "DPU_PDI_3:IPUV1CNN",         {3} },
      { "DPU_PDI_4:IPUV1CNN",         {4} },
      { "DPU_PDI_5:IPUV1CNN",         {5} },
      { "DPU_PDI_6:IPUV1CNN",         {6} },
      { "DPU_PDI_7:IPUV1CNN",         {7} },
    },
    .path = "local_shim_test_data/npu1/1x4/1x4.xclbin",
    .data = "data",
    .flow = LEGACY,
  },
  {
    .tag = "good",
    .device = npu1_device_id1,
    .revision_id = npu1_revision_id1,
    .ip_name2idx = {
      { "DPU_PDI_0:IPUV1CNN",         {0} },
      { "DPU_PDI_1:IPUV1CNN",         {1} },
      { "DPU_PDI_2:IPUV1CNN",         {2} },
      { "DPU_PDI_3:IPUV1CNN",         {3} },
      { "DPU_PDI_4:IPUV1CNN",         {4} },
      { "DPU_PDI_5:IPUV1CNN",         {5} },
      { "DPU_PDI_6:IPUV1CNN",         {6} },
      { "DPU_PDI_7:IPUV1CNN",         {7} },
    },
    .path = "local_shim_test_data/npu1/1x4/1x4.xclbin",
    .data = "data",
    .flow = LEGACY,
  },
  {
    .tag = "good",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3/vadd/vadd.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_timeout",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3/bad/bad_timeout.elf",
    // The ELF maskpolls forever without faulting, so CERT hits its context
    // timeout and reports UC_CRITICAL_ERROR (5) with an app health report.
    .extra = { {"exp_status", exp_status_timeout}, {"exp_val", "5"},
               {"exp_ctx_error_type", "5"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_op",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3/bad/bad_op.elf",
    .extra = { {"exp_status", exp_status_error}, {"exp_val", "0"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_addr",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3/bad/bad_addr.elf",
    .extra = { {"exp_status", exp_status_timeout}, {"exp_val", "5"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "nop",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3/nop/nop.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "long_run",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    // nop.elf plus long_run.dtrace, which keeps it running past the fw timeout.
    .path = "local_shim_test_data/npu3/bad/long_run/long_run.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "gemm",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:gemm_tops", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3/gemm/gemm.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "df_bw",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:aie4_ubm", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3/df_bw/df_bw.elf",
    .extra = { {"buf_size", "0x3ffc0000"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "good",
    .device = npu3_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3/resnet50/resnet50.elf",
    .flow = PREEMPT_FULL_ELF,
  },
  {
    .tag = "good",
    .device = npu3a_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3a/vadd/vadd.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_timeout",
    .device = npu3a_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3a/bad/bad_timeout.elf",
    .extra = { {"exp_status", exp_status_timeout}, {"exp_val", "5"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_op",
    .device = npu3a_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3a/bad/bad_op.elf",
    .extra = { {"exp_status", exp_status_error}, {"exp_val", "0"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_addr",
    .device = npu3a_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3a/bad/bad_addr.elf",
    .extra = { {"exp_status", exp_status_timeout}, {"exp_val", "5"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "nop",
    .device = npu3a_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3a/nop/nop.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "long_run",
    .device = npu3a_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    // nop.elf plus long_run.dtrace, which keeps it running past the fw timeout.
    .path = "local_shim_test_data/npu3a/bad/long_run/long_run.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "gemm",
    .device = npu3a_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:gemm_tops", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3a/gemm/gemm.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "good",
    .device = npu3a_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu3a/resnet50/resnet50.elf",
    .flow = PREEMPT_FULL_ELF,
  },
  // npu_ve2 (aie2ps / VE2 edge): FULL_ELF binaries for vadd (good) and nop.
  {
    .tag = "good",
    .device = npu_ve2_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu_ve2/vadd/vadd.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "nop",
    .device = npu_ve2_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu_ve2/nop/nop.elf",
    .flow = FULL_ELF,
  },
  // npu12 (platform aie2ps, UMQ with kernel submission): aie2ps ELFs under its
  // own npu12/ data dir.  good/bad_timeout feed the async-error test; nop is the
  // default full-ELF nop; nop_24col is the T20 24-column nop.  Add more tags as
  // coverage grows.
  {
    .tag = "good",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu12/vadd/vadd.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "nop",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu12/nop/nop.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "long_run",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    // nop.elf plus long_run.dtrace, which keeps it running past the fw timeout.
    .path = "local_shim_test_data/npu12/bad/long_run/long_run.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "nop_full_col",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu12/nop/nop_24col.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "multi_uc",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    // Multi-CERT ELF spanning the whole array. Each CERT takes ifm, ofm, wts as
    // consecutive arguments and the same ifm.bin/wts.bin, so every CERT's output
    // must match ofm.bin.
    .path = "local_shim_test_data/npu12/multi_uc/multi_uc.elf",
    .flow = FULL_ELF,
  },
  {
    .tag = "df_bw",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:test", {0xffffffff} },
    },
    // Each buffer is moved by 48 shim BDs of 0x1560000 bytes, 0x40200000 in all.
    .path = "local_shim_test_data/npu12/df_bw/df_bw.elf",
    .extra = { {"buf_size", "0x40200000"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_timeout",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    // aie2ps ELF that maskpolls forever so CERT hits its context timeout.
    .path = "local_shim_test_data/npu12/bad/bad_timeout.elf",
    .extra = { {"exp_status", exp_status_timeout}, {"exp_val", "5"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_op",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu12/bad/bad_op.elf",
    .extra = { {"exp_status", exp_status_error}, {"exp_val", "0"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "bad_addr",
    .platform = true,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} },
    },
    .path = "local_shim_test_data/npu12/bad/bad_addr.elf",
    .extra = { {"exp_status", exp_status_timeout}, {"exp_val", "5"} },
    .flow = FULL_ELF,
  },
  {
    .tag = "good",
    .device = npu4_device_id,
    .revision_id = npu4_revision_id,
    .ip_name2idx = {
      { "DPU_PDI_0:IPUV1CNN",         {0} },
      { "DPU_PDI_1:IPUV1CNN",         {1} },
      { "DPU_PDI_2:IPUV1CNN",         {2} },
      { "DPU_PDI_3:IPUV1CNN",         {3} },
      { "DPU_PDI_4:IPUV1CNN",         {4} },
      { "DPU_PDI_5:IPUV1CNN",         {5} },
      { "DPU_PDI_6:IPUV1CNN",         {6} },
      { "DPU_PDI_7:IPUV1CNN",         {7} },
      { "DPU_PDI_8:IPUV1CNN",         {8} },
      { "DPU_PDI_9:IPUV1CNN",         {9} },
      { "DPU_PDI_10:IPUV1CNN",        {10} },
      { "DPU_PDI_11:IPUV1CNN",        {11} },
      { "DPU_PDI_12:IPUV1CNN",        {12} },
      { "DPU_PDI_13:IPUV1CNN",        {13} },
    },
    .path = "local_shim_test_data/npu4/1x4/1x4.xclbin",
    .data = "data",
    .flow = LEGACY,
  },
  {
    .tag = "good",
    .device = npu4_device_id,
    .revision_id = npu5_revision_id,
    .ip_name2idx = {
      { "DPU_PDI_0:IPUV1CNN",         {0} },
      { "DPU_PDI_1:IPUV1CNN",         {1} },
      { "DPU_PDI_2:IPUV1CNN",         {2} },
      { "DPU_PDI_3:IPUV1CNN",         {3} },
      { "DPU_PDI_4:IPUV1CNN",         {4} },
      { "DPU_PDI_5:IPUV1CNN",         {5} },
      { "DPU_PDI_6:IPUV1CNN",         {6} },
      { "DPU_PDI_7:IPUV1CNN",         {7} },
      { "DPU_PDI_8:IPUV1CNN",         {8} },
      { "DPU_PDI_9:IPUV1CNN",         {9} },
      { "DPU_PDI_10:IPUV1CNN",        {10} },
      { "DPU_PDI_11:IPUV1CNN",        {11} },
      { "DPU_PDI_12:IPUV1CNN",        {12} },
      { "DPU_PDI_13:IPUV1CNN",        {13} },
    },
    .path = "local_shim_test_data/npu5/1x4/1x4.xclbin",
    .data = "data",
    .flow = LEGACY,
  },
  {
    .tag = "good",
    .device = npu4_device_id,
    .revision_id = npu6_revision_id,
    .ip_name2idx = {
      { "DPU_PDI_0:IPUV1CNN",         {0} },
      { "DPU_PDI_1:IPUV1CNN",         {1} },
      { "DPU_PDI_2:IPUV1CNN",         {2} },
      { "DPU_PDI_3:IPUV1CNN",         {3} },
      { "DPU_PDI_4:IPUV1CNN",         {4} },
      { "DPU_PDI_5:IPUV1CNN",         {5} },
      { "DPU_PDI_6:IPUV1CNN",         {6} },
      { "DPU_PDI_7:IPUV1CNN",         {7} },
      { "DPU_PDI_8:IPUV1CNN",         {8} },
      { "DPU_PDI_9:IPUV1CNN",         {9} },
      { "DPU_PDI_10:IPUV1CNN",         {10} },
      { "DPU_PDI_11:IPUV1CNN",         {11} },
      { "DPU_PDI_12:IPUV1CNN",         {12} },
      { "DPU_PDI_13:IPUV1CNN",         {13} },
    },
    .path = "local_shim_test_data/npu6/1x4/1x4.xclbin",
    .data = "data",
    .flow = LEGACY,
  },
  {
    .tag = "df_bw",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {1} },
    },
    .path = "local_shim_test_data/npu4/df_bw/df_bw.xclbin",
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "good",
    .device = npu1_device_id,
    .revision_id = npu1_revision_id,
    .ip_name2idx = {
      { "DPU_ELF:IPUV1CNN", {9} },
    },
    .path = "local_shim_test_data/npu1/partial_elf/design.xclbin",
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "good",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {1} },
    },
    .path = "local_shim_test_data/npu4/partial_elf/design.xclbin",
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "good",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {1} },
    },
    .path = "local_shim_test_data/npu4/preempt_partial_elf/pm_reload.xclbin",
    .flow = PREEMPT_PARTIAL_ELF,
  },
  {
    .tag = "good",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:dpu", {0xffffffff} }, // CU index is not needed for full ELF
    },
    .path = "local_shim_test_data/npu4/preempt_full_elf/yolo_fullelf_aximm.elf",
    .flow = PREEMPT_FULL_ELF,
  },
  {
    .tag = "bad_timeout",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {0} },
    },
    .path = "local_shim_test_data/npu4/bad/bad_txn.xclbin",
    .extra = { {"elf_name", "ert_crash.elf"}, {"exp_status", exp_status_timeout}, {"exp_val", "0x11800"} },
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "bad_addr",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {0} },
    },
    .path = "local_shim_test_data/npu4/bad/bad_txn.xclbin",
    .extra = { {"elf_name", "instr_invalid_addr.elf"}, {"exp_status", exp_status_timeout}, {"exp_val", "0xFFFFFFFF"} },
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "bad_op",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {0} },
    },
    .path = "local_shim_test_data/npu4/bad/bad_txn.xclbin",
    .extra = { {"elf_name", "instr_invalid_op.elf"}, {"exp_status", exp_status_error}, {"exp_val", "0"} },
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "gemm",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {0} },
    },
    .path = "local_shim_test_data/npu4/gemm/gemm.xclbin",
    .extra = { {"elf_name", "gemm_int8.elf"} },
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "nop",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {1} },
    },
    .path = "local_shim_test_data/npu4/nop/nop.xclbin",
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "nop",
    .device = npu1_device_id,
    .revision_id = npu1_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {1} },
    },
    .path = "local_shim_test_data/npu1/nop/nop.xclbin",
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "aie_debug",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {0} },
    },
    .path = "local_shim_test_data/npu4/aie_debug/verify_4x4.xclbin",
    .flow = PARTIAL_ELF,
  },
  {
    .tag = "aie_debug_coredump",
    .device = npu4_device_id,
    .revision_id = npu_any_revision_id,
    .ip_name2idx = {
      { "DPU:IPUV1CNN", {0} },
    },
    .path = "local_shim_test_data/npu4/aie_debug/verify_4x4_timeout.xclbin",
    .flow = PARTIAL_ELF,
  },
};

}

const binary_info&
get_binary_info(device* dev, const char* tag, const flow_type* flow)
{
  auto pci_dev_id = aie4_binary_device_id(test_device_id(dev));
  const bool npu12 = is_npu12(dev);
  // A platform (non-PCI) part has no PCI revision; its ELF entries use
  // npu_any_revision_id, so leave it 0. For a PCI part, query the revision and let
  // a failure propagate rather than masking it as revision 0.
  uint16_t revision_id = 0;
  if (!is_platform_part(dev))
    revision_id = device_query<query::pcie_id>(dev).revision_id;
  bool match_tag = (tag == nullptr || tag[0] == '\0');
  bool match_flow = (flow == nullptr);
  for (auto& bin : binary_infos) {
    // Platform entries match any npu12-family SKU (shared ELFs); PCI entries match
    // on pcie device id plus revision.
    bool dev_match = bin.platform
        ? npu12
        : ((bin.device == pci_dev_id) &&
           ((bin.revision_id == revision_id) || (bin.revision_id == npu_any_revision_id)));
    if (dev_match &&
        (match_tag || (bin.tag && !strcmp(bin.tag, tag))) &&
        (match_flow || (bin.flow == *flow)))
      return bin;
  }
  throw std::runtime_error("binary info not found");
}

std::string
get_binary_path(device* dev, const char* tag, const flow_type* flow)
{
  if (!xclbin_path.empty())
    return xclbin_path;
  return cur_path + "/../" + get_binary_info(dev, tag, flow).path;
}

std::string
get_kernel_name(device* dev, const char* tag, const flow_type* flow)
{
  return get_binary_info(dev, tag, flow).ip_name2idx.begin()->first;
}

flow_type
get_flow_type(device* dev, const char* tag, const flow_type* flow)
{
  return get_binary_info(dev, tag, flow).flow;
}

static std::string
get_binary_workspace_dir(device* dev, const char* tag, const flow_type* flow)
{
  const auto& info = get_binary_info(dev, tag, flow);
  return cur_path + "/../" + dirname_of(info.path) + "/";
}

std::string
get_binary_data(device* dev, const char* tag, const flow_type* flow)
{
  const auto& info = get_binary_info(dev, tag, flow);
  if (info.data.empty())
    return get_binary_workspace_dir(dev, tag, flow);
  return get_binary_workspace_dir(dev, tag, flow) + info.data + "/";
}

const std::map<const char*, cuidx_type>&
get_binary_ip_name2index(device* dev, const char* tag, const flow_type* flow)
{
  return get_binary_info(dev, tag, flow).ip_name2idx;
}
