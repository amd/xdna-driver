// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2025-2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_device.h>
#include <drm/drm_print.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/vmalloc.h>

#include "amdxdna_gem.h"
#include "amdxdna_drv.h"
#include "amdxdna_ubuf.h"

/*
 * Register the range of @va_ent for HMM tracking. Set @populate if the range
 * has to be faulted in before the device uses it: the NPU cannot fault pages
 * in itself, and a page the application never wrote is either not mapped or
 * mapped to the read-only zero page, which a device write cannot use.
 *
 * A read-only mapping is not populated: the device may only read it, and its
 * pages are the application's to make present. Neither is a VM_PFNMAP/VM_IO
 * mapping, which neither get_user_pages() nor hmm_range_fault() can handle. That is how exporters map a
 * dma-buf (dma-heap system and cma, udmabuf, DRM GEM shmem): its memory has to
 * be imported as a BO from the dma-buf fd, not passed as a user pointer to its
 * mmap(). Pages such an exporter maps lazily stay missing until the CPU
 * touches them, and once the exporter moves or evicts the buffer, the driver
 * cannot fault it in again.
 */
static int amdxdna_ubuf_hmm_register(struct amdxdna_client *client,
				     struct amdxdna_gem_obj *abo,
				     struct amdxdna_drm_va_entry *va_ent,
				     bool *populate)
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

	ret = amdxdna_hmm_register(abo, client->mm, va_ent->vaddr, va_ent->len,
				   vma->vm_flags & VM_WRITE);
	*populate = (vma->vm_flags & VM_WRITE) && !(vma->vm_flags & (VM_PFNMAP | VM_IO));

unlock:
	mmap_write_unlock(client->mm);

	return ret;
}

/*
 * Write fault the range of @va_ent in, so that its pages are present and
 * writable, without changing their contents. get_user_pages() without a page
 * array only faults: it takes no reference and no pin. Unlike
 * hmm_range_fault(), it does not start over when the fault itself
 * invalidates the range (copy-on-write of a zero page, KSM or fork() page
 * fires the notifier), so a large range is faulted in in one pass.
 */
static int amdxdna_ubuf_fault_in(struct amdxdna_drm_va_entry *va_ent)
{
	unsigned long npages = va_ent->len >> PAGE_SHIFT;
	long ret;

	mmap_read_lock(current->mm);
	ret = get_user_pages(va_ent->vaddr, npages, FOLL_WRITE, NULL);
	mmap_read_unlock(current->mm);
	if (ret < 0)
		return ret;

	/* Stopped early: part of the range is gone or no longer writable. */
	return ret == npages ? 0 : -EFAULT;
}

/*
 * Attach @abo to @client once its range is populated. Set during the
 * populate, abo->client would let a copy-on-write fault of the range run the
 * whole notifier path: wait for every job of the client, and queue the BO,
 * which has no handle yet, on the client's invalid list for a concurrent
 * submit to pick up. Without a client the notifier only marks the range
 * invalid; queue the BO here if it did.
 *
 * Fail if the range was unmapped meanwhile: an unmapped range is never
 * faulted in again, so the BO could not be used.
 */
static int amdxdna_ubuf_attach(struct amdxdna_client *client,
			       struct amdxdna_gem_obj *abo)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_umap *mapp;
	bool invalid = false;
	int ret = 0;

	/* The notifier reads abo->client under abo->lock. */
	mutex_lock(&abo->lock);
	abo->client = client;
	mutex_unlock(&abo->lock);

	down_write(&xdna->notifier_lock);
	if (list_empty(&abo->mem.umap_list))
		ret = -EFAULT;
	list_for_each_entry(mapp, &abo->mem.umap_list, node) {
		if (mapp->unmapped) {
			ret = -EFAULT;
			break;
		}
		invalid |= mapp->invalid;
	}
	if (!ret && invalid && list_empty(&abo->node))
		list_add_tail(&abo->node, &client->bo_invalid_list);
	up_write(&xdna->notifier_lock);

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
	bool populate = false;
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

	ret = amdxdna_ubuf_hmm_register(client, abo, va_ent, &populate);
	if (ret)
		goto put_obj;

	/*
	 * Write fault a writable range in, after its notifier is registered so
	 * that any later change is seen. A failure (out of memory, the range
	 * unmapped or made read-only meanwhile, SIGBUS, poisoned page, fatal
	 * signal) means the device cannot use the buffer as registered, so
	 * fail the BO.
	 */
	if (populate) {
		ret = amdxdna_ubuf_fault_in(va_ent);
		if (ret) {
			XDNA_DBG(xdna, "Populate user buffer 0x%llx len 0x%llx failed, ret %ld",
				 va_ent->vaddr, va_ent->len, ret);
			goto put_obj;
		}
	}

	ret = amdxdna_ubuf_attach(client, abo);
	if (ret) {
		XDNA_DBG(xdna, "User buffer 0x%llx unmapped during creation", va_ent->vaddr);
		goto put_obj;
	}

	kvfree(va_ent);

	return abo;

put_obj:
	amdxdna_gem_put_obj(abo);
free_ent:
	kvfree(va_ent);
	return ERR_PTR(ret);
}
