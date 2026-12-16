// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2025-2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_device.h>
#include <drm/drm_print.h>
#include <linux/iosys-map.h>
#include <linux/magic.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/scatterlist.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/vmalloc.h>

#include "amdxdna_gem.h"
#include "amdxdna_drv.h"
#include "amdxdna_ubuf.h"

/*
 * Whether @vma maps memfd_secret() memory, which cannot be a user pointer BO.
 * Its pages are out of the kernel's direct map, and on the parts that do not
 * snoop the CPU caches (need_flush) the driver flushes the pages a submit
 * faults in through that map, drm_clflush_pages() going through kmap: the
 * flush of such a page faults in the kernel. Nothing refuses the range before
 * that: hmm_range_fault() faults it in as any other range, only
 * pin_user_pages() refused it, when user pointer BOs were pinned. Refuse it
 * when the BO is created instead, with -EFAULT, as the pin did. The upstream
 * driver, which does not flush the pages it faults in, has no such check.
 *
 * vma_is_secretmem() is not exported; the files of memfd_secret() are on
 * their own pseudo filesystem.
 */
static bool amdxdna_vma_is_secretmem(struct vm_area_struct *vma)
{
	return vma->vm_file && vma->vm_file->f_inode->i_sb->s_magic == SECRETMEM_MAGIC;
}

/*
 * Check that the VMAs of @mm cover the range of @va_ent with no hole and map
 * the same memory, see amdxdna_ubuf_hmm_register(), and none is memfd_secret()
 * memory (-EFAULT). Set @writable if all of them are writable, and @pfnmap if
 * one is VM_PFNMAP or VM_IO. The caller holds the mmap lock.
 */
static int amdxdna_ubuf_check_vmas(struct mm_struct *mm,
				   struct amdxdna_drm_va_entry *va_ent,
				   bool *writable, bool *pfnmap)
{
	unsigned long addr, end = va_ent->vaddr + va_ent->len;
	struct vm_area_struct *vma;
	struct file *file = NULL;

	*writable = true;
	*pfnmap = false;
	for (addr = va_ent->vaddr; addr < end; addr = vma->vm_end) {
		vma = vma_lookup(mm, addr);
		if (!vma || (addr != va_ent->vaddr && vma->vm_file != file))
			return -EINVAL;
		if (amdxdna_vma_is_secretmem(vma))
			return -EFAULT;
		file = vma->vm_file;
		if (!(vma->vm_flags & VM_WRITE))
			*writable = false;
		if (vma->vm_flags & (VM_PFNMAP | VM_IO))
			*pfnmap = true;
	}

	return 0;
}

/*
 * Register the range of @va_ent for HMM tracking, and mark it invalid for the
 * submit ioctl to fault it in, and on the parts that do not snoop the CPU
 * caches to flush it, before the device uses it. A range with a VM_PFNMAP or
 * VM_IO VMA, such as an mmap()ed dma-buf, is registered but not marked, as
 * upstream does: hmm_range_fault() cannot fault it in. The driver then
 * neither faults it in nor flushes it: the device uses the PTEs its exporter
 * maps, and user space syncs the BO to the device itself before using it, an
 * output BO it never wrote included.
 *
 * Only the submit ioctl faults a range in. With aie4 user-mode submission
 * (the kernel_mode_submission debugfs knob cleared, a debug mode), user space
 * rings the doorbell itself and nothing makes the range present: user pointer
 * BOs are not supported there.
 *
 * The range may span several VMAs, as long as they cover it with no hole and
 * map the same memory: one file, or anonymous memory. A VMM builds a guest
 * buffer that way, by mremap()ing the guest memory slices that back it next
 * to each other. It is writable only if all of them are.
 */
static int amdxdna_ubuf_hmm_register(struct amdxdna_client *client,
				     struct amdxdna_gem_obj *abo,
				     struct amdxdna_drm_va_entry *va_ent)
{
	bool writable, pfnmap;
	int ret;

	mmap_write_lock(client->mm);
	ret = amdxdna_ubuf_check_vmas(client->mm, va_ent, &writable, &pfnmap);
	if (!ret)
		ret = amdxdna_hmm_register(abo, client->mm, va_ent->vaddr,
					   va_ent->len, writable);
	if (!ret && !pfnmap)
		amdxdna_mark_map_invalid(abo);
	mmap_write_unlock(client->mm);

	return ret;
}

static void amdxdna_gem_ubuf_obj_free(struct drm_gem_object *gobj)
{
	struct amdxdna_dev *xdna = to_xdna_dev(gobj->dev);
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);

	/* No notifier survives this, so no new work can be queued. */
	amdxdna_hmm_unreg_umaps(abo, true);
	cancel_work_sync(&abo->hmm_unreg_work);

	down_write(&xdna->notifier_lock);
	list_del_init(&abo->node);
	up_write(&xdna->notifier_lock);

	/* Without PASID, see amdxdna_ubuf_pin_iova(). */
	amdxdna_dma_unmap_bo(xdna, abo);
	if (abo->mem.sgt) {
		sg_free_table(abo->mem.sgt);
		kfree(abo->mem.sgt);
	}

	/* Pinned pages, see amdxdna_ubuf_pin(). */
	if (abo->mem.kva)
		vunmap(abo->mem.kva);
	/*
	 * Written through the kernel mapping or by the device, not through
	 * any PTE: mark the pages dirty, unless the BO is read-only.
	 */
	if (abo->mem.nr_pages)
		unpin_user_pages_dirty_lock(abo->mem.pages, abo->mem.nr_pages,
					    !abo->readonly);
	kvfree(abo->mem.pages);
	if (abo->mem.mm) {
		atomic64_sub(abo->mem.size >> PAGE_SHIFT, &abo->mem.mm->pinned_vm);
		mmdrop(abo->mem.mm);
	}

	drm_gem_object_release(gobj);
	amdxdna_gem_destroy_obj(abo);
}

/*
 * Only a DEV_HEAP or CMD user pointer BO has a kernel mapping, made when it is
 * created, see amdxdna_ubuf_pin(), and kept until it is freed.
 */
static int amdxdna_gem_ubuf_obj_vmap(struct drm_gem_object *gobj, struct iosys_map *map)
{
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);

	if (!abo->mem.kva)
		return -EOPNOTSUPP;

	iosys_map_set_vaddr(map, abo->mem.kva);
	return 0;
}

static void amdxdna_gem_ubuf_obj_vunmap(struct drm_gem_object *gobj, struct iosys_map *map)
{
	/* The mapping lasts until amdxdna_gem_ubuf_obj_free(). */
}

static struct dma_buf *amdxdna_gem_ubuf_obj_export(struct drm_gem_object *gobj, int flags)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static const struct drm_gem_object_funcs amdxdna_gem_ubuf_obj_funcs = {
	.free = amdxdna_gem_ubuf_obj_free,
	.open = amdxdna_gem_obj_open,
	.close = amdxdna_gem_obj_close,
	.export = amdxdna_gem_ubuf_obj_export,
	.vmap = amdxdna_gem_ubuf_obj_vmap,
	.vunmap = amdxdna_gem_ubuf_obj_vunmap,
};

/*
 * Pin the pages of a user pointer BO, for @write access, and map them in the
 * kernel if @kmap: the driver reads and writes a DEV_HEAP or CMD BO through a
 * kernel virtual address (commands, and the DEV BOs carved out of a heap), as
 * for the shmem BOs of these types. A guest's virtio-gpu driver passes guest
 * memory this way. Without PASID every user pointer BO is pinned, see
 * amdxdna_ubuf_pin_iova().
 *
 * The pin is long-term and lasts until the BO is freed: amdxdna_gem_vmap()
 * keeps the mapping that long too. Pinning in .vmap instead would not pin for
 * any less, and would fault the range in with abo->lock held: faulting can
 * enter reclaim, whose MMU notifiers wait for every running job of the
 * client, all with the lock held. The range's notifier is registered before
 * and, with PASID, the first submit faults the range in over the pinned pages:
 * they are the ones the device reaches through PASID. A long-term pin keeps
 * them from being migrated, freed, merged by KSM or shared with a fork()
 * child. Reclaim may still unmap a shmem page, which invalidates the range;
 * the next submit faults the same page back in. Only the application itself
 * can make its range map other pages, by unmapping or discarding it (munmap(),
 * MADV_DONTNEED, a hole punched in a memfd), which leaves the kernel mapping,
 * and without PASID the device's, on the old pages. Charged to RLIMIT_MEMLOCK.
 */
static int amdxdna_ubuf_pin(struct amdxdna_gem_obj *abo,
			    struct amdxdna_drm_va_entry *va_ent, bool write, bool kmap)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	unsigned long npages = va_ent->len >> PAGE_SHIFT;
	unsigned long lock_limit, new_pinned;
	struct page **pages;
	long pinned;

	if (!can_do_mlock())
		return -EPERM;
	if (npages > INT_MAX)
		return -EINVAL;

	lock_limit = rlimit(RLIMIT_MEMLOCK) >> PAGE_SHIFT;
	new_pinned = atomic64_add_return(npages, &current->mm->pinned_vm);
	if (new_pinned > lock_limit && !capable(CAP_IPC_LOCK)) {
		/* At once, not at free: other pinners of the mm see the count. */
		atomic64_sub(npages, &current->mm->pinned_vm);
		XDNA_DBG(xdna, "New pin %lu, limit %lu", new_pinned, lock_limit);
		return -ENOMEM;
	}
	/* Charged: the BO's free uncharges its pages from this mm. */
	abo->mem.mm = current->mm;
	mmgrab(abo->mem.mm);

	pages = kvmalloc_objs(*pages, npages);
	if (!pages)
		return -ENOMEM;

	pinned = pin_user_pages_fast(va_ent->vaddr, npages,
				     (write ? FOLL_WRITE : 0) | FOLL_LONGTERM, pages);
	if (pinned != npages) {
		if (pinned > 0)
			unpin_user_pages(pages, pinned);
		kvfree(pages);
		return pinned < 0 ? pinned : -EFAULT;
	}
	abo->mem.pages = pages;
	abo->mem.nr_pages = npages;
	if (!kmap)
		return 0;

	/*
	 * Map the pages here too, with no lock held. Mapped on first use, from
	 * amdxdna_gem_vmap() with abo->lock held, vmap() could allocate into
	 * reclaim, which can unmap these pages (a pin does not keep shmem pages
	 * mapped) and so run the MMU notifier of this BO, which waits for every
	 * running job of the client, with the lock held all along.
	 */
	abo->mem.kva = vmap(pages, npages, VM_MAP, PAGE_KERNEL);
	if (!abo->mem.kva)
		return -ENOMEM;

	return 0;
}

/*
 * Without PASID, the device reaches a user pointer BO through the driver's
 * own IOMMU domain (force_iova), which maps the pages it is given, not the
 * range: pin them until the BO is freed, with write access only if every VMA
 * of the range is writable (the device mapping is read-only otherwise), and
 * build the table amdxdna_dma_map_bo() maps when the BO is opened. Nothing
 * faults the pages in or flushes them at submit: on aie2, user space writes
 * them back from the CPU caches after creating the BO, through its mapping or
 * SYNC_BO, as for any BO.
 *
 * No MMU notifier follows the range: if the application makes it map other
 * pages (munmap(), MADV_DONTNEED), the device keeps using the pinned ones, as
 * with any pinned user pointer.
 */
static int amdxdna_ubuf_pin_iova(struct amdxdna_client *client,
				 struct amdxdna_gem_obj *abo,
				 struct amdxdna_drm_va_entry *va_ent, bool kmap)
{
	bool writable, pfnmap;
	struct sg_table *sgt;
	int ret;

	mmap_read_lock(client->mm);
	ret = amdxdna_ubuf_check_vmas(client->mm, va_ent, &writable, &pfnmap);
	mmap_read_unlock(client->mm);
	if (ret)
		return ret;

	/* The driver writes a DEV_HEAP or CMD BO itself. */
	abo->readonly = !writable;
	ret = amdxdna_ubuf_pin(abo, va_ent, writable || kmap, kmap);
	if (ret)
		return ret;

	sgt = kzalloc_obj(*sgt);
	if (!sgt)
		return -ENOMEM;

	ret = sg_alloc_table_from_pages(sgt, abo->mem.pages, abo->mem.nr_pages,
					0, abo->mem.size, GFP_KERNEL);
	if (ret) {
		kfree(sgt);
		return ret;
	}
	abo->mem.sgt = sgt;

	return 0;
}

struct amdxdna_gem_obj *amdxdna_alloc_ubuf_bo(struct amdxdna_client *client,
					      struct amdxdna_drm_create_bo *args,
					      u32 num_entries, void __user *va_entries)
{
	/* The driver maps DEV_HEAP and CMD BOs in the kernel. */
	bool kmap = args->type == AMDXDNA_BO_DEV_HEAP || args->type == AMDXDNA_BO_CMD;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_drm_va_entry *va_ent;
	struct amdxdna_gem_obj *abo;
	size_t bufsize;
	long ret;

	/*
	 * Without PASID, only an IOMMU domain of the driver's own can map the
	 * pages of a user range for the device; the device would need
	 * physically contiguous memory otherwise.
	 */
	if (!amdxdna_pasid_on(client) && !amdxdna_iova_on(xdna))
		return ERR_PTR(-EOPNOTSUPP);

	/*
	 * There is not any valid case to use more than 1 entry.
	 * Hardcode maximum entries to 1.
	 */
	if (num_entries > 1)
		return ERR_PTR(-EINVAL);

	if (current->mm != client->mm)
		return ERR_PTR(-EINVAL);

	va_ent = kvzalloc_obj(*va_ent);
	if (!va_ent)
		return ERR_PTR(-ENOMEM);

	if (copy_from_user(va_ent, va_entries, sizeof(*va_ent))) {
		XDNA_DBG(xdna, "Access va entries failed");
		ret = -EINVAL;
		goto free_ent;
	}

	if (!IS_ALIGNED(va_ent->vaddr, PAGE_SIZE) ||
	    !IS_ALIGNED(va_ent->len, PAGE_SIZE) ||
	    !va_ent->len ||
	    check_add_overflow(va_ent->vaddr, va_ent->len, &bufsize)) {
		XDNA_DBG(xdna, "Invalid address or len %llx, %llx",
			 va_ent->vaddr, va_ent->len);
		ret = -EINVAL;
		goto free_ent;
	}

	/*
	 * The heap checks, alignment and maximum size, are made on the size
	 * requested: the range has to be that size.
	 */
	if (args->type == AMDXDNA_BO_DEV_HEAP && va_ent->len != args->size) {
		XDNA_DBG(xdna, "Heap len 0x%llx is not its size 0x%llx",
			 va_ent->len, args->size);
		ret = -EINVAL;
		goto free_ent;
	}

	bufsize = va_ent->len;
	abo = amdxdna_gem_create_obj(&xdna->ddev, bufsize);
	if (IS_ERR(abo)) {
		ret = PTR_ERR(abo);
		goto free_ent;
	}

	abo->type = AMDXDNA_BO_SHARE;
	abo->mem.uva = va_ent->vaddr;
	to_gobj(abo)->funcs = &amdxdna_gem_ubuf_obj_funcs;
	drm_gem_private_object_init(&xdna->ddev, to_gobj(abo), bufsize);

	if (!amdxdna_pasid_on(client)) {
		ret = amdxdna_ubuf_pin_iova(client, abo, va_ent, kmap);
		if (ret) {
			XDNA_DBG(xdna, "Pin user buffer 0x%llx len 0x%llx failed, ret %ld",
				 va_ent->vaddr, va_ent->len, ret);
			goto put_obj;
		}
		kvfree(va_ent);
		return abo;
	}

	ret = amdxdna_ubuf_hmm_register(client, abo, va_ent);
	if (ret)
		goto put_obj;

	/*
	 * The range is invalid until the first submit faults it in, over the
	 * pages pinned here for the kernel mapping.
	 */
	if (kmap) {
		ret = amdxdna_ubuf_pin(abo, va_ent, true, true);
		if (ret) {
			XDNA_DBG(xdna, "Pin user buffer 0x%llx len 0x%llx failed, ret %ld",
				 va_ent->vaddr, va_ent->len, ret);
			goto put_obj;
		}
	}

	kvfree(va_ent);

	return abo;

put_obj:
	amdxdna_gem_put_obj(abo);
free_ent:
	kvfree(va_ent);
	return ERR_PTR(ret);
}
