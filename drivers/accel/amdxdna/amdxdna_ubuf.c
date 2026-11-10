// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2025-2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_device.h>
#include <drm/drm_print.h>
#include <linux/magic.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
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
 */
static int amdxdna_ubuf_hmm_register(struct amdxdna_client *client,
				     struct amdxdna_gem_obj *abo,
				     struct amdxdna_drm_va_entry *va_ent)
{
	struct vm_area_struct *vma;
	int ret;

	mmap_write_lock(client->mm);
	vma = find_vma(client->mm, va_ent->vaddr);
	if (!vma || vma->vm_start > va_ent->vaddr ||
	    vma->vm_end - va_ent->vaddr < va_ent->len) {
		ret = -EINVAL;
		goto unlock;
	}
	if (amdxdna_vma_is_secretmem(vma)) {
		ret = -EFAULT;
		goto unlock;
	}

	ret = amdxdna_hmm_register(abo, client->mm, va_ent->vaddr, va_ent->len,
				   vma->vm_flags & VM_WRITE);
	if (!ret && !(vma->vm_flags & (VM_PFNMAP | VM_IO)))
		amdxdna_mark_map_invalid(abo);

unlock:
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

	drm_gem_object_release(gobj);
	amdxdna_gem_destroy_obj(abo);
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
};

struct amdxdna_gem_obj *amdxdna_alloc_ubuf_bo(struct amdxdna_client *client,
					      u32 num_entries, void __user *va_entries)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_drm_va_entry *va_ent;
	struct amdxdna_gem_obj *abo;
	size_t bufsize;
	long ret;

	if (!amdxdna_pasid_on(client))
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

	ret = amdxdna_ubuf_hmm_register(client, abo, va_ent);
	if (ret)
		goto put_obj;

	kvfree(va_ent);

	return abo;

put_obj:
	amdxdna_gem_put_obj(abo);
free_ent:
	kvfree(va_ent);
	return ERR_PTR(ret);
}
