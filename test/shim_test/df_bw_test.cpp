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
#include <linux/fs.h>
#include <spawn.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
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

// Size of each df_bw buffer for a binary flow.
size_t
df_bw_buf_size(flow_type flow)
{
  return flow == PARTIAL_ELF ? 1UL * 1024 * 1024 * 1024 : 0x3ffc0000UL;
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
    const size_t buf_size = df_bw_buf_size(s_flow);  // 1 GB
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
    const size_t buf_size = df_bw_buf_size(s_flow);  // ~1023.75 MB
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

// AnonHugePages of the VMA that contains @addr, in kB, from /proc/self/smaps.
long
anon_huge_kb(const void *addr)
{
  auto a = reinterpret_cast<uintptr_t>(addr);
  std::ifstream smaps("/proc/self/smaps");
  std::string line;
  bool in_vma = false;

  while (std::getline(smaps, line)) {
    unsigned long start, end;
    if (std::sscanf(line.c_str(), "%lx-%lx ", &start, &end) == 2) {
      in_vma = (a >= start && a < end);
      continue;
    }
    if (in_vma && line.rfind("AnonHugePages:", 0) == 0)
      return std::strtol(line.c_str() + std::strlen("AnonHugePages:"), nullptr, 10);
  }
  return -1;
}

// MADV_COLLAPSE @p; false when the kernel had no huge page to give (EAGAIN / ENOMEM).
bool
thp_collapse(void *p, size_t len, const char *what)
{
  if (!::madvise(p, len, MADV_COLLAPSE))
    return true;
  if (errno == EINVAL)
    throw test_skip("MADV_COLLAPSE is not supported");
  std::cout << "MADV_COLLAPSE " << what << ": " << std::strerror(errno) << std::endl;
  return false;
}

/*
 * Bytes of [@addr, @addr + @len) that are mapped by huge pages (PMD-mapped
 * THP), from the PAGEMAP_SCAN ioctl on /proc/self/pagemap. Returns -1 when the
 * kernel or the headers do not have PAGEMAP_SCAN.
 */
long long
huge_mapped_bytes(const void *addr, size_t len)
{
#ifdef PAGEMAP_SCAN
  int fd = ::open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;

  std::vector<page_region> regs(64);
  uint64_t start = reinterpret_cast<uintptr_t>(addr);
  const uint64_t end = start + len;
  long long total = 0;

  while (start < end) {
    pm_scan_arg arg = {};
    arg.size = sizeof(arg);
    arg.start = start;
    arg.end = end;
    arg.vec = reinterpret_cast<uintptr_t>(regs.data());
    arg.vec_len = regs.size();
    arg.category_mask = PAGE_IS_HUGE;
    arg.return_mask = PAGE_IS_HUGE;

    int n = ::ioctl(fd, PAGEMAP_SCAN, &arg);
    if (n < 0) {
      ::close(fd);
      return -1;
    }
    for (int i = 0; i < n; i++)
      total += regs[i].end - regs[i].start;
    if (n < static_cast<int>(regs.size()) || arg.walk_end >= end)
      break;
    start = arg.walk_end;
  }
  ::close(fd);
  return total;
#else
  return -1;
#endif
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
 * df_bw loopback on ~1 GB ubufs backed by transparent huge pages. MADV_COLLAPSE
 * makes huge pages whatever the THP sysfs settings say, so this needs neither
 * root nor a configuration change. Splitting a huge page (MADV_DONTNEED on 4
 * KiB of it) and collapsing it again both invalidate the range; every run must
 * still copy the whole buffer correctly.
 */
void
TEST_df_bw_ubuf_thp(device::id_type id, std::shared_ptr<device>& sdev, arg_type& arg)
{
  auto dev = sdev.get();
  const auto& info = get_binary_info(dev, df_bw_tag, nullptr);
  const size_t size = df_bw_buf_size(info.flow);
  const long page = sysconf(_SC_PAGESIZE);
  const size_t thp_size = thp_pmd_size();

  if (!thp_size)
    throw test_skip("no transparent huge page support "
                    "(/sys/kernel/mm/transparent_hugepage/hpage_pmd_size)");
  if (size < 2 * thp_size)
    throw test_skip("buffer is smaller than two " + std::to_string(thp_size) +
                    "-byte huge pages");
  std::cout << "huge page size " << thp_size << " bytes" << std::endl;

  auto in = map_thp_aligned(size, thp_size);
  auto out = map_thp_aligned(size, thp_size);
  for (auto *m : {in.get(), out.get()})
    ::madvise(m, size, MADV_HUGEPAGE);
  fill_words(in.get(), size, true);
  fill_words(out.get(), size, false);
  thp_collapse(in.get(), size, "input");
  thp_collapse(out.get(), size, "output");

  // The huge page in the middle of each buffer gets split and collapsed again.
  const size_t off = (size / thp_size / 2) * thp_size;
  auto *in_chunk = static_cast<char *>(in.get()) + off;
  auto *out_chunk = static_cast<char *>(out.get()) + off;

  // AnonHugePages of both buffers, for the log only.
  auto totals = [&](const char *when) {
    std::cout << when << ": AnonHugePages input " << anon_huge_kb(in.get())
              << " kB, output " << anon_huge_kb(out.get()) << " kB" << std::endl;
  };
  // Whether the chunk is entirely huge-page mapped (true) or not at all (false)
  // in both buffers; anything in between counts as neither.
  auto chunk_is = [&](bool huge) {
    long long in_b = huge_mapped_bytes(in_chunk, thp_size);
    long long out_b = huge_mapped_bytes(out_chunk, thp_size);
    long long want = huge ? thp_size : 0;
    return in_b == want && out_b == want;
  };

  // PAGEMAP_SCAN (Linux 6.7) tells exactly which chunk is huge; without it the
  // split and collapse could not be checked on the chunk the test uses.
  if (huge_mapped_bytes(in_chunk, thp_size) < 0)
    throw test_skip("PAGEMAP_SCAN is not available");
  totals("after collapse");
  if (!chunk_is(true))
    throw test_skip("the test chunk did not become a huge page");

  auto bo_set = make_df_bw_ubuf_set(dev, info.flow, in.get(), out.get());
  hw_ctx hwctx{dev, df_bw_tag, &info.flow};
  auto hwq = hwctx.get()->get_hw_queue();
  auto cbo = bo_set->get_bos()[IO_TEST_BO_CMD].tbo.get();
  bo_set->init_cmd(hwctx, false);

  auto run = [&](const char *what) {
    bo_set->sync_before_run();
    bo_set->reset_cmd_header();
    hwq->submit_command(cbo->get());
    hwq->wait_command(cbo->get(), WAIT_CMD_NO_TIMEOUT);
    bo_set->sync_after_run();
    bo_set->verify_result();
    std::cout << what << ": verified" << std::endl;
  };

  run("on huge pages");

  // Split the chunk in each buffer by dropping 4 KiB in the middle of it.
  auto *in_page = in_chunk + page;
  if (::madvise(in_page, page, MADV_DONTNEED) ||
      ::madvise(out_chunk + page, page, MADV_DONTNEED))
    throw std::system_error(errno, std::generic_category(), "madvise MADV_DONTNEED");
  auto *w = reinterpret_cast<uint32_t *>(in_page);
  for (size_t i = 0; i < page / sizeof(uint32_t); i++)
    w[i] = static_cast<uint32_t>((off + page) / sizeof(uint32_t) + i);  // refill the zeroed input

  totals("after split");
  if (!chunk_is(false))
    throw std::runtime_error("MADV_DONTNEED did not split the huge page");
  std::cout << "split confirmed" << std::endl;
  run("after split");

  bool got = thp_collapse(in_chunk, thp_size, "input chunk");
  got = thp_collapse(out_chunk, thp_size, "output chunk") && got;
  totals("after re-collapse");
  if (!chunk_is(true)) {
    if (!got)
      throw test_skip("no huge page was free to collapse the chunk again");
    throw std::runtime_error("MADV_COLLAPSE did not make the chunk a huge page again");
  }
  std::cout << "re-collapse confirmed" << std::endl;
  run("after re-collapse");
}

/*
 * Cost of creating 1 GB user pointer BOs, which faults their pages in for
 * write, for the page states an application can hand over:
 *
 *  - fresh:     mmap() only; every page is allocated and zeroed at creation.
 *  - written:   filled by the CPU; the pages are present, nothing to fault.
 *  - zero page: read by the CPU, which maps every page to the shared zero page
 *               read-only; the creation breaks copy-on-write on each (and
 *               fires the MMU notifier once per page).
 *  - forked:    written, then shared with a child that stays alive; the
 *               creation copies every page.
 *  - huge:      fresh, 2 MiB aligned, with MADV_HUGEPAGE.
 *
 * Each scenario is repeated, with new buffers every time, creating the input
 * BO first in even repetitions and the output BO first in odd ones. A BO
 * creation is the create ioctl plus the shim's cache flush of the new BO.
 * Prints every creation, one more flush of the same size, and per scenario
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
  const size_t size = df_bw_buf_size(info.flow);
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
      first_bo->get()->sync(buffer_handle::direction::host2device, size, 0);
      auto t3 = clock::now();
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
                << " second " << ms(t1, t2) << " ms; one more flush " << ms(t2, t3) << " ms"
                << std::endl;

      if (rep)
        continue;

      // Run df_bw on the two BOs. Give the scenarios without data some, so the
      // run can be verified; the pages are populated now, so no fault.
      if (sc.first == state::fresh || sc.first == state::huge || sc.first == state::zero_page) {
        fill_words(in.get(), size, true);
        fill_words(out.get(), size, false);
      }
      auto set = make_df_bw_ubuf_set(dev, info.flow, in.get(), out.get(), in_bo, out_bo);
      hw_ctx hwctx{dev, df_bw_tag, &info.flow};
      auto hwq = hwctx.get()->get_hw_queue();
      set->init_cmd(hwctx, false);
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
    }

    std::cout << sc.second << " median: first creation " << median(first_ms)
              << " ms, second " << median(second_ms) << " ms; input " << median(in_ms)
              << " ms, output " << median(out_ms) << " ms" << std::endl;
  }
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
    const size_t size = df_bw_buf_size(info.flow);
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
      ::waitpid(child, &status, 0);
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
  const size_t size = df_bw_buf_size(info.flow);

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
  std::cout << "runlist state " << pkt->state << ", " << ms(t_submit, clock::now())
            << " ms from submit to completion" << std::endl;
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
