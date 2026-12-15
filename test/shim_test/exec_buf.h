// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2024-2026, Advanced Micro Devices, Inc. All rights reserved.

#ifndef _SHIMTEST_EXEC_BUF_H_
#define _SHIMTEST_EXEC_BUF_H_

#include "bo.h"

#include "xrt/experimental/xrt_elf.h"
#include "xrt/experimental/xrt_module.h"
#include "core/common/api/module_int.h"
#include "core/common/api/elf_int.h"

#include "core/include/ert.h"
#include "core/common/cuidx_type.h"
#include <cstring>
#include <iostream>

class exec_buf {
public:
  /*
   * Slots for BOs that are not kernel arguments, above any argument index.
   * bind_at() replaces whatever is already bound at a slot, so each must be
   * unique within a command.
   */
  static constexpr size_t ctrl_bo_slot = 1000;
  static constexpr size_t save_bo_slot = 1001;
  static constexpr size_t restore_bo_slot = 1002;
  static constexpr size_t dtrace_bo_slot = 1003;

  exec_buf(bo& bo_execbuf, uint32_t op) :
    m_exec_buf_bo(bo_execbuf)
    , m_cmd_pkt(reinterpret_cast<ert_start_kernel_cmd *>(bo_execbuf.map()))
    , m_cmd_size(bo_execbuf.size())
    , m_op(op)
    , m_arg_cnt(0)
    , m_reg_idx(0)
  {
    std::memset(m_cmd_pkt, 0, m_cmd_size);
    m_cmd_pkt->state = ERT_CMD_STATE_NEW;
    m_cmd_pkt->opcode = m_op;
    m_cmd_pkt->type = ERT_CU;
    inc_pkt_count(sizeof(int32_t)); // One word for cu mask
    bo_execbuf.get()->reset();
  }

  static void
  set_cu_idx(bo& bo_execbuf, xrt_core::cuidx_type cu_idx)
  {
    auto cmd_pkt = reinterpret_cast<ert_start_kernel_cmd *>(bo_execbuf.map());
    cmd_pkt->cu_mask = 0x1 << cu_idx.index;
  }

  void
  set_cu_idx(xrt_core::cuidx_type cu_idx)
  {
    m_cmd_pkt->cu_mask = 0x1 << cu_idx.index;
  }

  void
  add_ctrl_bo(bo& bo_ctrl, bo& bo_save, bo& bo_restore)
  {
    if (m_op != ERT_START_NPU_PREEMPT && m_op != ERT_START_NPU_PREEMPT_ELF)
      throw std::runtime_error("Expecting ERT_START_NPU_PREEMPT(_ELF) op, got: " + std::to_string(m_op));

    auto cmd_packet = reinterpret_cast<ert_start_kernel_cmd *>(m_exec_buf_bo.map());
    ert_npu_preempt_data *dpu_data = nullptr;
    if (m_op == ERT_START_NPU_PREEMPT)
      dpu_data = get_ert_npu_preempt_data(cmd_packet);
    else
      dpu_data = get_ert_npu_elf_data(cmd_packet);
    dpu_data->instruction_buffer = bo_ctrl.paddr();
    dpu_data->instruction_buffer_size = bo_ctrl.size();
    dpu_data->save_buffer = bo_save.paddr();
    dpu_data->save_buffer_size = bo_save.size();
    dpu_data->restore_buffer = bo_restore.paddr();
    dpu_data->restore_buffer_size = bo_restore.size();
    inc_pkt_count(sizeof(*dpu_data));

    m_exec_buf_bo.get()->bind_at(ctrl_bo_slot, bo_ctrl.get(), 0, bo_ctrl.size());
    m_exec_buf_bo.get()->bind_at(save_bo_slot, bo_save.get(), 0, bo_save.size());
    m_exec_buf_bo.get()->bind_at(restore_bo_slot, bo_restore.get(), 0, bo_restore.size());
  }

  void
  add_ctrl_bo(bo& bo_ctrl)
  {
    auto cmd_packet = reinterpret_cast<ert_start_kernel_cmd *>(m_exec_buf_bo.map());

    switch (m_op) {
    case ERT_START_CU:
      break;
    case ERT_START_NPU: {
      auto npu_data = get_ert_npu_data(cmd_packet);
      npu_data->instruction_buffer = bo_ctrl.paddr();
      npu_data->instruction_buffer_size = bo_ctrl.size();
      npu_data->instruction_prop_count = 0;
      inc_pkt_count(sizeof(*npu_data));
      break;
    }
    case ERT_START_DPU: {
      auto dpu_data = get_ert_dpu_data(cmd_packet);
      dpu_data->instruction_buffer = bo_ctrl.paddr();
      dpu_data->instruction_buffer_size = bo_ctrl.size();
      dpu_data->chained = 0;
      inc_pkt_count(sizeof(*dpu_data));
      break;
    }
    default:
      throw std::runtime_error("Bad exec buf op code: " + std::to_string(m_op));
    }

    m_exec_buf_bo.get()->bind_at(ctrl_bo_slot, bo_ctrl.get(), 0, bo_ctrl.size());
  }

  /* Where one CERT's control code sits in a control BO shared by all CERTs. */
  struct ctrl_code_col {
    uint16_t uc_index;
    size_t offset;
    size_t size;
  };

  /*
   * Layout of control code @ctrl_code_id with every column copied back to back,
   * as patch_ctrl_code_cols() writes it. Columns without control code have no
   * entry. The control BO must be at least get_ctrl_code_cols_size() bytes.
   */
  static std::vector<ctrl_code_col>
  get_ctrl_code_cols(const xrt::elf& elf, uint32_t ctrl_code_id)
  {
    auto impl = elf.get_handle();
    std::vector<ctrl_code_col> cols;
    size_t offset = 0;
    for (uint32_t col = 0; col < impl->get_column_count(ctrl_code_id); col++) {
      auto size = impl->get_ctrlcode_col_size(ctrl_code_id, col);
      if (size)
        cols.push_back({ static_cast<uint16_t>(col), offset, size });
      offset += size;
    }
    return cols;
  }

  static size_t
  get_ctrl_code_cols_size(const std::vector<ctrl_code_col>& cols)
  {
    return cols.empty() ? 0 : cols.back().offset + cols.back().size;
  }

  /*
   * Add one ert_dpu_data per CERT for an ERT_START_DPU command, all pointing
   * into @bo_ctrl. With more than one CERT the driver sends the command as an
   * HSA indirect packet. Must be called before any argument is added, since the
   * arguments start after the last ert_dpu_data.
   */
  void
  add_ctrl_bo(bo& bo_ctrl, const std::vector<ctrl_code_col>& cols)
  {
    if (m_op != ERT_START_DPU)
      throw std::runtime_error("Expecting ERT_START_DPU op, got: " + std::to_string(m_op));
    if (cols.empty())
      throw std::runtime_error("No control code to add");
    if (m_reg_idx)
      throw std::runtime_error("Control code must be added before arguments");

    auto dpu_data = get_ert_dpu_data(m_cmd_pkt);
    auto chained = static_cast<uint16_t>(cols.size());
    for (const auto& col : cols) {
      dpu_data->instruction_buffer = bo_ctrl.paddr() + col.offset;
      dpu_data->instruction_buffer_size = col.size;
      dpu_data->uc_index = col.uc_index;
      dpu_data->chained = --chained;
      inc_pkt_count(sizeof(*dpu_data));
      dpu_data++;
    }

    m_exec_buf_bo.get()->bind_at(ctrl_bo_slot, bo_ctrl.get(), 0, bo_ctrl.size());
  }

  /*
   * Attach a CERT dtrace control block to an ERT_START_DPU command. Call after
   * add_ctrl_bo(), which sets up the ert_dpu_data it goes into.
   */
  void
  add_dtrace_bo(bo& bo_dtrace)
  {
    if (m_op != ERT_START_DPU)
      throw std::runtime_error("Expecting ERT_START_DPU op for dtrace, got: " + std::to_string(m_op));

    auto cmd_packet = reinterpret_cast<ert_start_kernel_cmd *>(m_exec_buf_bo.map());
    get_ert_dpu_data(cmd_packet)->dtrace_buffer = bo_dtrace.paddr();
    m_exec_buf_bo.get()->bind_at(dtrace_bo_slot, bo_dtrace.get(), 0, bo_dtrace.size());
  }

  void
  add_arg_32(uint32_t val)
  {
    inc_pkt_count(sizeof(val));
    auto args = get_ert_regmap_begin(m_cmd_pkt);
    args[m_reg_idx++] = val;
    m_arg_cnt++;
  }

  void
  add_arg_64(uint64_t val)
  {
    inc_pkt_count(sizeof(val));
    auto args = get_ert_regmap_begin(m_cmd_pkt);
    args[m_reg_idx++] = val;
    args[m_reg_idx++] = val >> 32;
    m_arg_cnt++;
  }

  void
  add_arg_64_patched(uint64_t val, const std::string& arg_name)
  {
    // Add to argument list for control code patching
    m_ctrl_text_args.emplace_back(arg_name, val);
    // Add to exec buf
    add_arg_64(val);
  }

  void
  add_arg_bo(bo& bo_arg, const std::string arg_name="")
  {
    // Add to argument list for driver
    m_exec_buf_bo.get()->bind_at(m_arg_cnt, bo_arg.get(), 0, bo_arg.size());
    // Add to argument list for control code patching
    if (arg_name.empty()) {
      m_ctrl_text_args.emplace_back(std::to_string(m_arg_cnt), bo_arg.paddr());
      // Only increase m_arg_cnt now after it's used by code above.
      // Index will be used for patching name, will show in exec_buf.
      add_arg_64(bo_arg.paddr());
    } else {
      // Named arg is for patching only, no need to show in exec_buf.
      m_ctrl_text_args.emplace_back(arg_name, bo_arg.paddr());
    }
  }

  /** Add an argument for control-code patching only (no regmap write, no bind). */
  void
  add_ctrl_arg(const std::string& name, uint64_t addr)
  {
    m_ctrl_text_args.emplace_back(name, addr);
  }

  void
  add_scratchpad_bo(bo& bo_arg)
  {
    // Add to argument list for control code patching
    if (m_save_restore_args.size())
      throw std::runtime_error("Scratchpad BO has already been added");
    m_save_restore_args.emplace_back("scratch-pad-mem", bo_arg.paddr());
  }

  void
  dump()
  {
    std::cout << "Dumping exec buf:";
    auto data = m_exec_buf_bo.map();
    std::cout << std::hex;
    for (int i = 0; i < m_cmd_pkt->count + 1; i++) {
      if (i % 4 == 0)
        std::cout << "\n";
      std::cout << std::setfill('0') << std::setw(8) << data[i] << " ";
    }
    std::cout << std::setfill(' ') << std::setw(0) << std::dec << std::endl;

    std::cout << "Dumping ctrl_text argument list:\n";
    for (auto& [arg_name, arg_addr] : m_ctrl_text_args)
      std::cout << "{ " << arg_name << ", 0x" << std::hex << arg_addr << std::dec << " }\n";
    std::cout << "Dumping save_restore argument list:\n";
    for (auto& [arg_name, arg_addr] : m_save_restore_args)
      std::cout << "{ " << arg_name << ", 0x" << std::hex << arg_addr << std::dec << " }\n";
  }

  static size_t
  get_ctrl_code_size(const std::string& elf_path, xrt_core::elf_patcher::buf_type type)
  {
    auto elf = xrt::elf{elf_path};
    return get_ctrl_code_size(elf, type, xrt_core::elf_int::no_ctrl_code_id);
  }

  void
  patch_ctrl_code(bo& bo_ctrl, xrt_core::elf_patcher::buf_type type, const std::string& elf_path)
  {
    auto elf = xrt::elf{elf_path};
    patch_ctrl_code(bo_ctrl, type, elf, xrt_core::elf_int::no_ctrl_code_id);
  }

  static size_t
  get_ctrl_code_size(const xrt::elf& elf, xrt_core::elf_patcher::buf_type type, uint32_t group_idx)
  {
    auto mod = xrt::module{elf};
    size_t instr_size = xrt_core::module_int::get_patch_buf_size(mod, type, group_idx);
    return instr_size;
  }

  void
  patch_ctrl_code(bo& bo_ctrl, xrt_core::elf_patcher::buf_type type, const xrt::elf& elf, uint32_t group_idx)
  {
    auto mod = xrt::module{elf};
    size_t instr_size = bo_ctrl.size();
    std::vector< std::pair<std::string, uint64_t> > *arglist = nullptr;

    if (type == xrt_core::elf_patcher::buf_type::ctrltext)
      arglist = &m_ctrl_text_args;
    else // for patching save/restore instructions
      arglist = &m_save_restore_args;

    xrt_core::module_int::patch(
      mod, reinterpret_cast<uint8_t*>(bo_ctrl.map()), instr_size, arglist, type, group_idx);
    bo_ctrl.get()->sync(buffer_handle::direction::host2device, instr_size, 0);
  }

  /*
   * Multi-column version of patch_ctrl_code() for ctrltext, which only handles
   * one column: copy every column of @ctrl_code_id into @bo_ctrl back to back
   * and patch each named argument added so far. Patch offsets in the ELF are
   * relative to that combined buffer.
   */
  void
  patch_ctrl_code_cols(bo& bo_ctrl, const xrt::elf& elf, uint32_t ctrl_code_id)
  {
    auto impl = elf.get_handle();
    auto base = reinterpret_cast<uint8_t*>(bo_ctrl.map());
    size_t size = 0;
    for (uint32_t col = 0; col < impl->get_column_count(ctrl_code_id); col++) {
      auto col_size = impl->get_ctrlcode_col_size(ctrl_code_id, col);
      if (size + col_size > bo_ctrl.size())
        throw std::runtime_error("Control BO too small for control code");
      impl->copy_ctrlcode_col(ctrl_code_id, col,
        { reinterpret_cast<std::byte*>(base + size), col_size });
      size += col_size;
    }

    auto configs = impl->get_patcher_configs(ctrl_code_id);
    if (!configs)
      throw std::runtime_error("No patch info for control code " + std::to_string(ctrl_code_id));

    // Columns may locate each other's instruction stream via "control-code-<col>".
    size_t offset = 0;
    for (uint32_t col = 0; col < impl->get_column_count(ctrl_code_id); col++) {
      auto it = configs->find(xrt_core::elf_patcher::generate_key_string(
        "control-code-" + std::to_string(col), xrt_core::elf_patcher::buf_type::ctrltext));
      if (it != configs->end())
        xrt_core::elf_patcher::symbol_patcher::patch_symbol_raw(
          base, size, bo_ctrl.paddr() + offset, it->second);
      offset += impl->get_ctrlcode_col_size(ctrl_code_id, col);
    }

    for (auto& [arg_name, arg_addr] : m_ctrl_text_args) {
      auto it = configs->find(xrt_core::elf_patcher::generate_key_string(
        arg_name, xrt_core::elf_patcher::buf_type::ctrltext));
      if (it == configs->end())
        throw std::runtime_error("No patch site for control code argument " + arg_name);
      xrt_core::elf_patcher::symbol_patcher::patch_symbol_raw(base, size, arg_addr, it->second);
    }
    bo_ctrl.get()->sync(buffer_handle::direction::host2device, size, 0);
  }

private:
  void
  inc_pkt_count(uint32_t n)
  {
    m_cmd_pkt->count += n / sizeof(int32_t);
    if (m_cmd_size < sizeof(m_cmd_pkt->header) + m_cmd_pkt->count * sizeof(int32_t))
      throw std::runtime_error("Size of exec buf too small: " + std::to_string(m_cmd_size));
  }

  bo& m_exec_buf_bo;
  ert_start_kernel_cmd *m_cmd_pkt;
  size_t m_cmd_size;
  uint32_t m_op;
  uint32_t m_arg_cnt;
  uint32_t m_reg_idx;
  std::vector< std::pair<std::string, uint64_t> > m_ctrl_text_args;
  std::vector< std::pair<std::string, uint64_t> > m_save_restore_args;
};

#endif // _SHIMTEST_EXEC_BUF_H_
