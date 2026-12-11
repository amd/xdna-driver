// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026, Advanced Micro Devices, Inc. All rights reserved.

#include "bo.h"
#include "dev_filter.h"
#include "dev_info.h"
#include "hwctx.h"

#include "io.h"
#include "pm.h"

#include "core/include/xrt/detail/xrt_mem.h"

#include <algorithm>
#include <cerrno>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>


namespace {

constexpr size_t   payload_bo_size    = 64 * 1024;
constexpr uint32_t default_slice_size = 4096;

// Most uCs a debug buffer may name: the device's columns (query::total_cols)
// times the uCs per column from dev_filter.h. PCI AIE4 parts report 3 columns,
// so npu3 and npu3vf get 6.
uint32_t
max_num_ucs(device::id_type id, device* dev)
{
  return xrt_core::device_query<xrt_core::query::total_cols>(dev) * uc_per_col_of(id, dev);
}

// Payload BO size that holds @num_slices default slices.
size_t
payload_size_for(uint32_t num_slices)
{
  return std::max<size_t>(payload_bo_size,
                          static_cast<size_t>(num_slices) * default_slice_size);
}

std::unique_ptr<buffer_handle>
alloc_log_bo(hw_ctx& ctx, size_t size)
{
  uint32_t ext_boflags = XRT_BO_USE_LOG << 4;
  return ctx.get()->alloc_bo(size, get_bo_flags(XRT_BO_FLAGS_CARVEOUT, ext_boflags));
}

std::unique_ptr<buffer_handle>
alloc_uc_debug_bo(hw_ctx& ctx, size_t size)
{
  uint32_t ext_boflags = XRT_BO_USE_UC_DEBUG << 4;
  return ctx.get()->alloc_bo(size, get_bo_flags(XRT_BO_FLAGS_CACHEABLE, ext_boflags));
}

void
expect_config_ok(buffer_handle* bo, hwctx_handle* ctx,
                 const std::map<uint32_t, size_t>& sizes, const std::string& tag)
{
  try {
    bo->config(ctx, sizes);
  } catch (const std::system_error& e) {
    // Accept -EOPNOTSUPP when firmware lacks CERT log support.
    if (e.code().value() == EOPNOTSUPP) {
      std::cout << "  " << tag << ": firmware unsupported, accepting as pass" << std::endl;
      return;
    }
    throw std::runtime_error(tag + ": config failed err=" + std::to_string(e.code().value()));
  }
}

void
expect_config_err(buffer_handle* bo, hwctx_handle* ctx,
                  const std::map<uint32_t, size_t>& sizes,
                  int expected, const std::string& tag)
{
  try {
    bo->config(ctx, sizes);
  } catch (const std::system_error& e) {
    if (e.code().value() == expected)
      return;
    throw std::runtime_error(tag + ": got err=" + std::to_string(e.code().value()) +
                             " expected " + std::to_string(expected));
  }
  throw std::runtime_error(tag + ": expected err=" + std::to_string(expected) +
                           " but config succeeded");
}

}

void
TEST_certlog_attach_detach(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  hw_ctx ctx{sdev.get()};
  auto bo = alloc_log_bo(ctx, payload_bo_size);

  expect_config_ok(bo.get(), ctx.get(), {{0, default_slice_size}}, "attach LOG (1 uc)");
  bo->unconfig(ctx.get());
}

void
TEST_certlog_multi_uc(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  hw_ctx ctx{sdev.get()};
  const uint32_t max_ucs = max_num_ucs(id, sdev.get());
  auto bo = alloc_log_bo(ctx, payload_size_for(max_ucs));

  std::map<uint32_t, size_t> sizes;
  for (uint32_t i = 0; i < max_ucs; i++)
    sizes[i] = default_slice_size;

  expect_config_ok(bo.get(), ctx.get(), sizes,
                   "attach LOG (" + std::to_string(max_ucs) + " ucs)");
  bo->unconfig(ctx.get());
}

void
TEST_certlog_num_ucs_overflow(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  hw_ctx ctx{sdev.get()};
  const uint32_t max_ucs = max_num_ucs(id, sdev.get());
  // Big enough for every slice, so only num_ucs can make the driver refuse it.
  auto bo = alloc_log_bo(ctx, payload_size_for(max_ucs + 1));

  std::map<uint32_t, size_t> sizes;
  for (uint32_t i = 0; i <= max_ucs; i++)
    sizes[i] = default_slice_size;

  expect_config_err(bo.get(), ctx.get(), sizes, EINVAL,
                    "num_ucs > " + std::to_string(max_ucs));
}

void
TEST_certlog_invalid_uc_index(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  hw_ctx ctx{sdev.get()};
  auto bo = alloc_log_bo(ctx, payload_bo_size);

  const uint32_t max_ucs = max_num_ucs(id, sdev.get());
  expect_config_err(bo.get(), ctx.get(),
                    {{max_ucs, default_slice_size}},
                    EINVAL, "uc_info index " + std::to_string(max_ucs) + " out of range");
}

void
TEST_certlog_payload_overflow(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  hw_ctx ctx{sdev.get()};
  auto bo = alloc_log_bo(ctx, default_slice_size);

  expect_config_err(bo.get(), ctx.get(),
                    {{0, default_slice_size}, {1, default_slice_size}},
                    EINVAL, "cumulative slice size > payload BO size");
}

void
TEST_dbgbuf_one_per_type(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  hw_ctx ctx{sdev.get()};
  auto bo1 = alloc_uc_debug_bo(ctx, payload_bo_size);
  auto bo2 = alloc_uc_debug_bo(ctx, payload_bo_size);

  bo1->config(ctx.get(), {{0, default_slice_size}});
  expect_config_err(bo2.get(), ctx.get(), {{0, default_slice_size}},
                    EBUSY, "second uC debug BO on the same context");
  bo1->unconfig(ctx.get());

  bo2->config(ctx.get(), {{0, default_slice_size}});
  bo2->unconfig(ctx.get());
}

void
TEST_dbgbuf_empty_slices(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  hw_ctx ctx{sdev.get()};
  auto bo = alloc_uc_debug_bo(ctx, payload_bo_size);

  expect_config_err(bo.get(), ctx.get(), {{0, 0}}, EINVAL, "all uc slices empty");
}

// Attach a log descriptor naming every uC, run vadd, let the device
// auto-suspend, and run vadd again on the same context. The driver sends the
// descriptor again when it recreates the context. On platform parts that
// frame is longer than the PCI one, which the rejection tests do not reach.
void
TEST_certlog_max_uc_across_suspend(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  hw_ctx ctx{dev, "good"};
  const uint32_t max_ucs = max_num_ucs(id, dev);
  auto bo = alloc_log_bo(ctx, payload_size_for(max_ucs));

  std::map<uint32_t, size_t> sizes;
  for (uint32_t i = 0; i < max_ucs; i++)
    sizes[i] = default_slice_size;
  expect_config_ok(bo.get(), ctx.get(), sizes,
                   "attach LOG (" + std::to_string(max_ucs) + " ucs) before suspend");

  auto boset = create_bo_set_for_device(dev, false, "good");
  boset->init_cmd(ctx, false);
  boset->sync_before_run();

  std::cout << "Run vadd before suspend" << std::endl;
  boset->run_on_ctx(ctx);

  std::cout << "Wait for auto-suspend" << std::endl;
  require_runtime_suspend(dev);

  std::cout << "Run vadd after resume" << std::endl;
  boset->run_on_ctx(ctx);

  bo->unconfig(ctx.get());
}
