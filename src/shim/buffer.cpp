// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2025-2026, Advanced Micro Devices, Inc. All rights reserved.

// Disable debug print in this file.
//#undef XDNA_SHIM_DEBUG

#include <cstring>
#include <iostream>

#include "buffer.h"
#include "shim_debug.h"
#include "core/common/config_reader.h"

namespace {

uint8_t
use_to_fw_debug_type(uint8_t use)
{
  switch (use) {
  case XRT_BO_USE_DEBUG: // USE_DEBUG and USE_UC_DEBUG should return same type, 2 different cases for different devices
  case XRT_BO_USE_UC_DEBUG:
    return AMDXDNA_FW_BUF_DEBUG;
  case XRT_BO_USE_DTRACE:
    return AMDXDNA_FW_BUF_TRACE;
  case XRT_BO_USE_DEBUG_QUEUE:
    return AMDXDNA_FW_BUF_DBG_Q;
  case XRT_BO_USE_LOG:
    return AMDXDNA_FW_BUF_LOG;
  }
  throw;
}

const uint64_t page_size = sysconf(_SC_PAGESIZE);

bool
is_power_of_two(size_t x)
{
  return (x > 0) && ((x & (x - 1)) == 0);
}

void *
next_aligned_addr(void *p, size_t align)
{
  if (!is_power_of_two(align))
    shim_err(EINVAL, "Alignment 0x%lx is not power of two", align);
  auto addr = reinterpret_cast<uint64_t>(p);
  return reinterpret_cast<void*>((addr + align - 1) & ~(align - 1));
}

bool
is_page_aligned(void *ptr)
{
  return (ptr == next_aligned_addr(ptr, page_size));
}

size_t
page_size_roundup(size_t size)
{
  return (size + page_size - 1) & ~(page_size - 1);
}


std::string
use_flag_to_name(uint32_t use)
{
  switch (use) {
  case XRT_BO_USE_DEBUG:
    return std::string("AMDXDNA_BO_DEBUG");
  case XRT_BO_USE_KMD:
    return std::string("AMDXDNA_BO_KMD");
  case XRT_BO_USE_DTRACE:
    return std::string("AMDXDNA_BO_DTRACE");
  case XRT_BO_USE_LOG:
    return std::string("AMDXDNA_BO_LOG");
  case XRT_BO_USE_DEBUG_QUEUE:
    return std::string("AMDXDNA_BO_DEBUG_QUEUE");
  case XRT_BO_USE_UC_DEBUG:
    return std::string("AMDXDNA_BO_UC_DEBUG");
  case XRT_BO_USE_PREEMPTION:
    return std::string("AMDXDNA_BO_PREEMPTION");
  case XRT_BO_USE_HOST_ONLY:
    return std::string("AMDXDNA_BO_HOST_ONLY");
  case XRT_BO_USE_INSTRUCTION:
    return std::string("AMDXDNA_BO_INSTRUCTION");
  case XRT_BO_USE_SCRATCH_PAD:
    return std::string("AMDXDNA_BO_SCRATCH_PAD");
  case XRT_BO_USE_PDI:
    return std::string("AMDXDNA_BO_PDI");
  case XRT_BO_USE_CTRLPKT:
    return std::string("AMDXDNA_BO_CTRLPKT");
  default:
    return std::string("AMDXDNA_BO_UNKNOWN_USE");
  }
}

std::string
type_to_name(int type, uint64_t flags)
{
  auto use = xcl_bo_flags{flags}.use;

  if (use != XRT_BO_USE_UNUSED)
    return use_flag_to_name(use);

  switch (type) {
  case AMDXDNA_BO_CMD:
    return std::string("AMDXDNA_BO_CMD");
  case AMDXDNA_BO_DEV_HEAP:
    return std::string("AMDXDNA_BO_DEV_HEAP");
  case AMDXDNA_BO_DEV:
    return std::string("AMDXDNA_BO_DEV");
  case AMDXDNA_BO_SHARE:
    return std::string("AMDXDNA_BO_SHARE");
  default:
    return std::string("AMDXDNA_BO_UNKNOWN_TYPE");
  }
}

std::string
to_hex_string(uint64_t num) {
  std::stringstream ss;
  ss << "0x" << std::hex << num;
  return ss.str();
}
 
bool
is_driver_pin_arg_bo()
{
  static bool drv_pin =
    xrt_core::config::detail::get_bool_value("Debug.driver_pin_arg_bo", true);
  return drv_pin;
}



int
bo_flags_to_type(uint64_t bo_flags, bool has_dev_mem)
{
  auto flags = xcl_bo_flags{bo_flags};
  auto boflags = (static_cast<uint32_t>(flags.boflags) << 24);
  auto bouse = flags.use;

  if (boflags != XCL_BO_FLAGS_HOST_ONLY &&
      boflags != XCL_BO_FLAGS_CACHEABLE &&
      boflags != XCL_BO_FLAGS_EXECBUF   &&
      boflags != XCL_BO_FLAGS_KERNBUF)
    return AMDXDNA_BO_INVALID;

  if (has_dev_mem && boflags == XCL_BO_FLAGS_CACHEABLE)
    return AMDXDNA_BO_DEV;
  if (boflags == XCL_BO_FLAGS_EXECBUF || boflags == XCL_BO_FLAGS_CACHEABLE)
    return AMDXDNA_BO_CMD;
  if (boflags == XCL_BO_FLAGS_KERNBUF)
    return AMDXDNA_BO_SHARE;
  return bouse == XRT_BO_USE_UNUSED ? AMDXDNA_BO_SHARE : AMDXDNA_BO_CMD;
}

}

namespace shim_xdna {

//
// Impl for class mmap_ptr
//

mmap_ptr::
mmap_ptr(size_t size, size_t alignment)
  : m_size(page_size_roundup(size)) // Roundup size to page size
{
  if (!is_power_of_two(alignment))
    shim_err(EINVAL, "Alignment 0x%lx is not power of two", alignment);

  auto total_sz = m_size;
  // Mmap should automatically return at least page aligned address.
  if (alignment > page_size)
    total_sz += alignment;

  auto p = mmap(0, total_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED)
    shim_err(-errno, "mmap_range(len=%ld) failed", size);
  if (!is_page_aligned(p))
    shim_err(EINVAL, "mmap_range is not page aligend");

  m_ptr = next_aligned_addr(p, alignment);
  auto pre_sz = reinterpret_cast<char*>(m_ptr) - reinterpret_cast<char*>(p);
  total_sz -= pre_sz;

  // Unmap prefix part
  if (p != m_ptr)
    munmap(p, pre_sz);
  // Unmap suffix part
  if (total_sz > m_size) {
    // coverity[bad_free]
    munmap(reinterpret_cast<char*>(m_ptr) + m_size, total_sz - m_size);
  }
}

mmap_ptr::
mmap_ptr(const pdev *dev, void *addr, uint64_t dev_offset, size_t size)
  : m_dev(dev), m_size(size)
{
  int flags = addr ? MAP_FIXED : 0;
  m_ptr = dev->mmap(addr, size, PROT_READ | PROT_WRITE,
    MAP_SHARED | MAP_LOCKED | flags, dev_offset);
}

mmap_ptr::
~mmap_ptr()
{
  if (!m_ptr)
    return;

  if (m_dev)
    m_dev->munmap(m_ptr, m_size);
  else
    munmap(m_ptr, m_size);
}

void *
mmap_ptr::
get() const
{
  return m_ptr;
}

std::unique_ptr<mmap_ptr>
mmap_ptr::
alloc(const pdev *dev, uint64_t dev_offset, size_t size)
{
  auto sz = page_size_roundup(size);
  if (sz > m_size)
    shim_err(ENOSPC, "mmap_alloc(len=%ld) failed", size);

  auto new_mmap = std::make_unique<mmap_ptr>(dev, m_ptr, dev_offset, sz);
  m_size -= sz;
  if (m_size == 0)
    m_ptr = nullptr;
  else
    m_ptr = reinterpret_cast<void*>(reinterpret_cast<char*>(m_ptr) + sz);
  return new_mmap;
}

//
// Impl for class drm_bo
//

drm_bo::
drm_bo(const pdev& pdev, size_t size, uint32_t type, size_t alignment)
  : m_size(size), m_pdev(pdev)
{
  bo_info arg = {
    .xdna_addr_align = (alignment == 1 ? 0 : alignment), 
    .size = m_size,
    .type = type,
  };
  m_pdev.create_drm_bo(&arg);
  m_id = arg.bo;
  m_xdna_addr = arg.xdna_addr;
  m_map_offset = arg.map_offset;
}

drm_bo::
drm_bo(const pdev& pdev, size_t size, void *uptr)
  : m_size(size), m_pdev(pdev)
{
  bo_info arg = {
    .size = m_size,
    .vaddr = uptr,
  };
  m_pdev.drv_ioctl(drv_ioctl_cmd::create_uptr_bo, &arg);
  m_id = arg.bo;
  m_xdna_addr = arg.xdna_addr;
  m_map_offset = arg.map_offset;
}

drm_bo::
drm_bo(const pdev& pdev, xrt_core::shared_handle::export_handle ehdl)
  : m_pdev(pdev)
{
  import_bo_arg arg = {
    .fd = ehdl,
  };
  m_pdev.drv_ioctl(drv_ioctl_cmd::import_bo, &arg);
  m_size = arg.boinfo.size;
  m_id = arg.boinfo.bo;
  m_xdna_addr = arg.boinfo.xdna_addr;
  m_map_offset = arg.boinfo.map_offset;
}

drm_bo::
~drm_bo()
{
  m_vaddr.reset();
  destroy_bo_arg arg = {
    .bo = m_id,
  };
  try {
    m_pdev.drv_ioctl(drv_ioctl_cmd::destroy_bo, &arg);
  } catch (const xrt_core::system_error& e) {
    std::cout << "Failed to destroy DRM BO: " << e.what() << std::endl;
  }
}

//
// Impl for class buffer
//

buffer::
buffer(const pdev& dev, size_t size, void *uptr, uint64_t flags)
  : buffer(dev, size, bo_flags_to_type(flags, !!dev.get_heap_vaddr()), uptr)
{
  m_flags = flags;
}

buffer::
buffer(const pdev& dev, size_t size, uint64_t flags)
  : buffer(dev, size, bo_flags_to_type(flags, !!dev.get_heap_vaddr()), nullptr)
{
  m_flags = flags;
}

buffer::
buffer(const pdev& dev, size_t size, int type)
  : buffer(dev, size, type, nullptr)
{
}

buffer::
buffer(const pdev& dev, size_t initial_size, size_t max_size,
       int type, size_t alignment)
  : m_pdev(dev)
  , m_type(type)
  , m_alignment(alignment)
  , m_total_size(max_size)
  , m_cur_size(0)
{
  if (m_type == AMDXDNA_BO_INVALID)
    shim_err(EINVAL, "Bad BO type.");

  m_range_addr = std::make_unique<mmap_ptr>(m_total_size, m_alignment);
  expand(initial_size);
  shim_debug("Created expandable %s", describe().c_str());
}

buffer::
buffer(const pdev& dev, size_t size, int type, void *uptr)
  : m_pdev(dev)
  , m_uptr(uptr)
  , m_type(type)
  , m_total_size(size)
  , m_cur_size(0)
{
  if (m_type == AMDXDNA_BO_INVALID)
    shim_err(EINVAL, "Bad BO type.");
  // CPU and device can't share cacheline, especially when the BO is output and
  // both CPU and device may write to it.
  // In case the BO is exported to other process, it has to be aligned on page
  // boundary so that we don't implicitly share more than we need. Page size
  // alignment is also required on Windows platform.
  // Based on the above reasons, we'll enforce the pointer to be page aligned.
  if (!is_page_aligned(m_uptr))
    shim_err(EINVAL, "User pointer %p must be page aligned.", m_uptr);
  if (m_uptr && dev.is_ptr_mapped_from_dev(m_uptr))
    shim_info("WARNING: Creating a userptr BO from an XDNA BO mmap "
              "(%p) is deprecated and will not be supported "
              "in the next release.", m_uptr);
  if (m_uptr && type != AMDXDNA_BO_SHARE)
    shim_err(EINVAL, "User pointer BO must be AMDXDNA_BO_SHARE type.");

  // User ptr BO does not support mmap any more.
  if (!m_uptr) {
    // Prepare the mmap range for the entire buffer
    m_range_addr = std::make_unique<mmap_ptr>(m_total_size, m_alignment);
  }

  // Obtain the buffer
  expand(m_total_size);
  shim_debug("Created %s", describe().c_str());
}

buffer::
buffer(const pdev& dev, xrt_core::shared_handle::export_handle ehdl)
  : m_pdev(dev)
  , m_type(AMDXDNA_BO_SHARE)
{
  auto bo = std::make_unique<drm_bo>(dev, ehdl);

  m_total_size = m_cur_size = bo->m_size;
  // Prepare the mmap range for the entire buffer
  m_range_addr = std::make_unique<mmap_ptr>(m_total_size, m_alignment);

  mmap_drm_bo(bo.get());
  m_bos.push_back(std::move(bo));

  // The exporter may fill this mapping's PTEs only on a CPU fault (udmabuf,
  // TTM, the CMA heap), and mmap() does not populate a VM_PFNMAP mapping, even
  // MAP_LOCKED. With PASID the device reaches the buffer through this mapping,
  // as paddr() is then its address, and neither it nor the driver faults it
  // in. The sync below faults every page in where it flushes the caches
  // (aie2), but does nothing on the coherent parts (npu3): touch every page
  // for them. With PASID off paddr() is the BO's DMA address, and the device
  // does not use the mapping.
  if (paddr() == reinterpret_cast<uint64_t>(vaddr())) {
    auto p = static_cast<volatile const char *>(vaddr());
    for (size_t off = 0; off < m_total_size; off += page_size)
      (void)p[off];
  }
  // Write back what the CPU may hold dirty, such as the zeroes of new pages,
  // as for a created buffer, see expand().
  sync(direction::host2device, m_total_size, 0);
  shim_debug("Imported %s", describe().c_str());
}

void
buffer::
expand(size_t size)
{
  size = (size + m_alignment - 1) & ~(m_alignment - 1);

  if (m_cur_size >= m_total_size)
    shim_err(ENOSPC, "Heap at max size %zu, can't expand further", m_total_size);

  if (size > m_total_size - m_cur_size)
    size = m_total_size - m_cur_size;

  auto cur_sz = m_cur_size;
  auto new_sz = size + m_cur_size;
  shim_debug("Expanding BO from %zu to %zu", cur_sz, new_sz);

  std::unique_ptr<drm_bo> bo;
  if (m_uptr)
    bo = std::make_unique<drm_bo>(m_pdev, size, m_uptr);
  else
    bo = std::make_unique<drm_bo>(m_pdev, size, m_type, m_alignment);
  mmap_drm_bo(bo.get());

  m_bos.push_back(std::move(bo));
  m_cur_size += size;
  
  // Newly allocated buffer may contain dirty pages. If used as output buffer,
  // the data in cacheline will be flushed onto memory and pollute the output
  // from device. We perform a cache flush right after the BO is allocated to
  // avoid this issue.
  if (m_type == AMDXDNA_BO_SHARE)
    sync(direction::host2device, size, cur_sz);
}

buffer::
~buffer()
{
  shim_debug("Destroying %s", describe().c_str());
}

void
buffer::
mmap_drm_bo(drm_bo *bo)
{
  if (!m_range_addr)
    return;

  if (bo->m_map_offset == AMDXDNA_INVALID_ADDR) {
    if (m_type != AMDXDNA_BO_DEV)
      shim_err(EINVAL, "Non-DEV BO without mmap offset!");
    return;
  }
  bo->m_vaddr = m_range_addr->alloc(&m_pdev, bo->m_map_offset, bo->m_size);
}

void *
buffer::
map(map_type t)
{
  if (t != map_type::write)
    shim_err(EINVAL, "Not support map BO as readonly. Type must be bo::map_type::write");
  return vaddr();
}

void *
buffer::
vaddr() const
{
  if (m_uptr)
    return m_uptr;

  auto& bo = m_bos[0];
  if (bo->m_map_offset != AMDXDNA_INVALID_ADDR)
    return reinterpret_cast<char*>(bo->m_vaddr->get());

  // Must be DEV BO.
  auto base = static_cast<char*>(m_pdev.get_heap_vaddr());
  return base + (paddr() - m_pdev.get_heap_paddr());
}

size_t
buffer::
size() const
{
  return m_cur_size;
}

void
buffer::
unmap(void *addr)
{
  // Nothing to do.
}

buffer::properties
buffer::
get_properties() const 
{
  return { m_flags, size(), paddr(), id().handle };
}

std::unique_ptr<xrt_core::shared_handle>
buffer::
share() const 
{
  export_bo_arg arg = {
    .bo = id(),
    .fd = -1,
  };
  m_pdev.drv_ioctl(drv_ioctl_cmd::export_bo, &arg);

  shim_debug("Exported BO %d to fd %d", id().handle, arg.fd);
  return std::make_unique<shared>(arg.fd);
}

void
buffer::
bind_at(size_t pos, const buffer_handle* bh, size_t offset, size_t size)
{
  // Should only be supported for cmd_buffer.
  shim_not_supported_err(__func__);
}

void
buffer::
reset()
{
  // Should only be supported for cmd_buffer.
  shim_not_supported_err(__func__);
}

bo_id
buffer::
id() const
{
  return id(0);
}

bo_id
buffer::
id(int index) const
{
  return m_bos[index]->m_id;
}

uint64_t
buffer::
paddr() const
{
  auto xdna_addr = m_bos[0]->m_xdna_addr;
  if (xdna_addr != AMDXDNA_INVALID_ADDR)
    return xdna_addr;
  if (m_uptr)
    return reinterpret_cast<uint64_t>(m_uptr);
  return reinterpret_cast<uint64_t>(m_bos[0]->m_vaddr->get());
}

void
buffer::
bind_hwctx(const hwctx& hwctx)
{
  // Nothing to do.
}

void
buffer::
unbind_hwctx()
{
  // Nothing to do.
}

uint64_t
buffer::
get_flags() const
{
  return m_flags;
}

std::string
buffer::
describe() const
{
  std::string desc = type_to_name(m_type, m_flags) + ": ";

  desc += "hdl=";
  for (long unsigned int i = 0; i < m_bos.size(); i++) {
    desc += std::to_string(id(i).handle);
    desc += " ";
  }

  desc += "sz=";
  desc += to_hex_string(size());

  desc += " ";
  desc += "paddr=";
  desc += to_hex_string(paddr());

  desc += " ";
  desc += "vaddr=";
  desc += to_hex_string(reinterpret_cast<uint64_t>(vaddr()));

  desc += " ";
  desc += "uptr=";
  desc += to_hex_string(reinterpret_cast<uint64_t>(m_uptr));
  return desc;
}

void
buffer::
sync(direction dir, size_t sz, size_t offset)
{
  if (offset > size() || sz > size() - offset)
    shim_err(EINVAL, "Invalid BO offset and size for sync'ing: %ld, %ld", offset, sz);
  // The device decides whether cache maintenance is needed (its coherency
  // policy) and, if so, how -- see pdev::sync_bo() / pdev::cache_sync().
  m_pdev.sync_bo(*this, dir, sz, offset);
}

std::set<bo_id>
buffer::
get_arg_bo_ids() const
{
  // For non-cmd BO, arg bo handles contains only its own handle.
  std::set<bo_id> ret = { id() };
  return ret;
}

std::set<const buffer *>
buffer::
get_arg_bos() const
{
  // For non-cmd BO, arg bo handles contains only its own handle.
  std::set<const buffer *> ret = { this };
  return ret;
}

//
// Impl for class cmd_buffer
//
cmd_buffer::
cmd_buffer(const pdev& dev, size_t size, uint64_t flags)
  : buffer(dev, size, flags)
{
  dev.insert_bo_handle(id().handle, this);
}

cmd_buffer::
~cmd_buffer()
{
  m_pdev.remove_bo_handle(id().handle);
}

void
cmd_buffer::
mark_enqueued() const
{
  std::unique_lock<std::mutex> lg(m_submission_lock);
  m_submitted = false;
}

uint64_t
cmd_buffer::
wait_for_submitted() const
{
  std::unique_lock<std::mutex> lg(m_submission_lock);
  m_submission_cv.wait(lg, [this]() { return m_submitted; });
  return m_cmd_seq;
}

void
cmd_buffer::
mark_submitted(uint64_t seq) const
{
  std::unique_lock<std::mutex> lg(m_submission_lock);
  m_cmd_seq = seq;
  m_submitted = true;
  m_submission_cv.notify_all();
}

void
cmd_buffer::
bind_at(size_t pos, const buffer_handle* bh, size_t offset, size_t size)
{
  if (!is_driver_pin_arg_bo())
    return;

  auto boh = reinterpret_cast<const buffer*>(bh);
  std::lock_guard<std::mutex> lg(m_args_map_lock);

  m_args_map[pos] = boh->get_arg_bo_ids();

  // Collecting BO handles for dumping BO content before cmd submission.
  // BO content dumping out is off by default.
  if (m_dump_arg_bos)
    m_arg_bos_map[pos] = boh->get_arg_bos();

#ifdef XDNA_SHIM_DEBUG
  std::string bohs;
  auto s = boh->get_arg_bo_ids();
  for (const auto& bo : s)
    bohs += std::to_string(bo.handle) + " ";
  shim_debug("Added arg BO %s from BO %d to BO %d",
    bohs.empty() ? "<null>" : bohs.c_str(), boh->id().handle, id().handle);
#endif
}

void
cmd_buffer::
reset()
{
  std::lock_guard<std::mutex> lg(m_args_map_lock);
  m_args_map.clear();
  m_arg_bos_map.clear();
}

std::set<bo_id>
cmd_buffer::
get_arg_bo_ids() const
{
  std::set<bo_id> ret;
  std::lock_guard<std::mutex> lg(m_args_map_lock);

  // For cmd BO, arg bo handles contains everything in args_map.
  for (const auto& m : m_args_map)
    ret.insert(m.second.begin(), m.second.end());
  return ret;
}

std::set<const buffer *>
cmd_buffer::
get_arg_bos() const
{
  std::set<const buffer *> ret;
  std::lock_guard<std::mutex> lg(m_args_map_lock);

  // For cmd BO, arg bo handles contains everything in args_map.
  for (const auto& m : m_arg_bos_map)
    ret.insert(m.second.begin(), m.second.end());
  return ret;
}

//
// Impl for class dbg_buffer
//

void
dbg_buffer::
bind_hwctx(const hwctx& hwctx)
{
  m_ctx_id = hwctx.get_slotidx();
  try {
    config_debug_bo(false);
  } catch (...) {
    m_ctx_id = AMDXDNA_INVALID_CTX_HANDLE;
    throw;
  }
  shim_debug("Attached BO %d to hwctx %d", id().handle, m_ctx_id);
}

void
dbg_buffer::
unbind_hwctx()
{
  try {
    config_debug_bo(true);
    m_ctx_id = AMDXDNA_INVALID_CTX_HANDLE;
  } catch (const xrt_core::system_error& e) {
    std::cout << "Failed to detach BO " << std::to_string(id().handle)
      << " from hwctx " << std::to_string(m_ctx_id)
      << ": " << e.what() << std::endl;
  }
}

void
dbg_buffer::
config_debug_bo(bool is_detach)
{
  config_ctx_debug_bo_arg arg = {
    .ctx_handle = m_ctx_id,
    .is_detach = is_detach,
    .bo = id(),
  };
  m_pdev.drv_ioctl(drv_ioctl_cmd::config_ctx_debug_bo, &arg);
}

dbg_buffer::
~dbg_buffer()
{
  if (m_ctx_id == AMDXDNA_INVALID_CTX_HANDLE)
    return;

  try {
    config_debug_bo(true);
  } catch (const xrt_core::system_error& e) {
    std::cout << "Failed to detach BO " << std::to_string(id().handle)
      << " from hwctx " << std::to_string(m_ctx_id)
      << ": " << e.what() << std::endl;
  }
}

void
dbg_buffer::
sync(direction dir, size_t sz, size_t offset)
{
  // A debug BO's device2host reads always go through the driver, regardless of
  // the device's coherency policy; host2device follows the normal path. Both
  // paths validate the range (buffer::sync() / pdev::driver_sync_bo()).
  if (dir == xrt_core::buffer_handle::direction::host2device)
    buffer::sync(dir, sz, offset);
  else
    m_pdev.driver_sync_bo(*this, dir, sz, offset);
}

//
// Impl for class uc_dbg_buffer
//
// The driver gets a copy of struct amdxdna_fw_buffer_metadata describing how
// this BO is sliced between uCs, and keeps the BO referenced while firmware
// writes it.
//
void
uc_dbg_buffer::
config(const xrt_core::hwctx_handle* hwctx, const std::map<uint32_t, size_t>& buf_sizes)
{
  if (m_ctx_id != AMDXDNA_INVALID_CTX_HANDLE)
    shim_err(EBUSY, "BO %d is already configured on hwctx %d", id().handle, m_ctx_id);

  auto meta_buf_size = offsetof(amdxdna_fw_buffer_metadata, uc_info)
     + buf_sizes.size() * sizeof(amdxdna_uc_info_entry);
  std::vector<char> meta_buf(meta_buf_size);
  auto metadata = reinterpret_cast<amdxdna_fw_buffer_metadata *>(meta_buf.data());
  metadata->bo_handle = id().handle;
  metadata->command_id = 0; //support this later
  auto f = xcl_bo_flags{get_flags()};
  metadata->buf_type = use_to_fw_debug_type(f.use);
  metadata->num_ucs = buf_sizes.size();
  int i = 0;
  for (const auto& pair : buf_sizes)
  {
    metadata->uc_info[i].size = pair.second;
    metadata->uc_info[i].index = pair.first;
    i++;
  }

  shim_debug("Config BO %d (%s) for %d uC", id().handle,
    type_to_name(AMDXDNA_BO_SHARE, get_flags()).c_str(), i);

  auto ctx = static_cast<const shim_xdna::hwctx *>(hwctx);
  m_buf_type = metadata->buf_type;
  m_ctx_id = ctx->get_slotidx();
  try {
    config_fw_buf(false, meta_buf);
  } catch (...) {
    m_ctx_id = AMDXDNA_INVALID_CTX_HANDLE;
    throw;
  }
}

void
uc_dbg_buffer::
unconfig(const xrt_core::hwctx_handle* hwctx)
{
  if (m_ctx_id == AMDXDNA_INVALID_CTX_HANDLE)
    return;

  shim_debug("Unconfig BO %d (%s) from hwctx %d", id().handle,
    type_to_name(AMDXDNA_BO_SHARE, get_flags()).c_str(), m_ctx_id);
  detach();
}

void
uc_dbg_buffer::
config_fw_buf(bool is_detach, const std::vector<char>& meta)
{
  config_ctx_fw_buf_arg arg = {
    .ctx_handle = m_ctx_id,
    .is_detach = is_detach,
    .meta = meta,
  };
  m_pdev.drv_ioctl(drv_ioctl_cmd::config_ctx_fw_buf, &arg);
}

void
uc_dbg_buffer::
detach()
{
  // Removing a buffer only needs its type and BO handle
  std::vector<char> meta_buf(sizeof(amdxdna_fw_buffer_metadata));
  auto metadata = reinterpret_cast<amdxdna_fw_buffer_metadata *>(meta_buf.data());
  metadata->buf_type = m_buf_type;
  metadata->bo_handle = id().handle;

  // On failure the driver keeps the BO attached, so keep m_ctx_id to retry
  try {
    config_fw_buf(true, meta_buf);
    m_ctx_id = AMDXDNA_INVALID_CTX_HANDLE;
  } catch (const xrt_core::system_error& e) {
    std::cout << "Failed to detach BO " << std::to_string(id().handle)
      << " from hwctx " << std::to_string(m_ctx_id)
      << ": " << e.what() << std::endl;
  }
}

uc_dbg_buffer::
~uc_dbg_buffer()
{
  if (m_ctx_id != AMDXDNA_INVALID_CTX_HANDLE)
    detach();
}

}
