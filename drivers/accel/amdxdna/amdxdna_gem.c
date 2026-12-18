// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2024-2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_cache.h>
#include <drm/drm_device.h>
#include <drm/drm_drv.h>
#include <drm/drm_gem.h>
#include <drm/drm_gem_shmem_helper.h>
#include <drm/drm_print.h>
#include <drm/gpu_scheduler.h>
#include <linux/dma-buf.h>
#include <linux/dma-direct.h>
#include <linux/iosys-map.h>
#include <linux/hmm.h>
#include <linux/pagemap.h>
#include <linux/sched/signal.h>
#include <linux/swap.h>
#include <linux/vmalloc.h>

#include "amdxdna_cbuf.h"
#include "amdxdna_cma_buf.h"
#include "amdxdna_ctx.h"
#include "amdxdna_gem.h"
#include "amdxdna_drv.h"
#include "amdxdna_pm.h"
#include "amdxdna_ubuf.h"

#ifdef HAVE_6_13_MODULE_IMPORT_NS
MODULE_IMPORT_NS("DMA_BUF");
#else
MODULE_IMPORT_NS(DMA_BUF);
#endif

/*
 * The dev BO could be across multiple heap BO chunks. The heap chunks should
 * be mapped to userspace and the userspace virtual address should be
 * contiguous.
 */
static int
amdxdna_init_dev_bo(struct amdxdna_gem_obj *dev_bo)
{
	struct amdxdna_client *client = dev_bo->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_gem_obj *heap;
	u64 heap_addr, exp_heap_uva;
	u32 heap_id;
	int ret;

	if (xa_empty(&client->dev_heap_xa)) {
		XDNA_DBG(xdna, "Empty heap xa");
		return -EAGAIN;
	}

	for (heap_id = 1; heap_id < client->dev_heap_nid; heap_id++) {
		heap = xa_load(&client->dev_heap_xa, heap_id);
		if (!heap) {
			XDNA_ERR(xdna, "Failed to load heap %d", heap_id);
			return -EINVAL;
		}
		heap_addr = amdxdna_gem_dev_addr(heap);
		if (heap_addr > dev_bo->mm_node.start)
			break;
	}

	heap_id--;
	heap = xa_load(&client->dev_heap_xa, heap_id);
	heap_addr = amdxdna_gem_dev_addr(heap);

	if (amdxdna_pasid_on(client)) {
		exp_heap_uva = amdxdna_gem_uva(heap);
		dev_bo->mem.uva = dev_bo->mm_node.start - heap_addr + exp_heap_uva;
	} else {
		dev_bo->mem.uva = AMDXDNA_INVALID_ADDR;
	}

	for (; heap_id < client->dev_heap_nid; heap_id++) {
		heap = xa_load(&client->dev_heap_xa, heap_id);
		if (!heap) {
			XDNA_ERR(xdna, "Failed to load heap %d", heap_id);
			ret = -EINVAL;
			goto cleanup_heap_xa;
		}

		if (amdxdna_pasid_on(client)) {
			heap_addr = amdxdna_gem_uva(heap);
			if (heap_addr == AMDXDNA_INVALID_ADDR) {
				XDNA_ERR(xdna, "Heap %d is not mapped", heap_id);
				ret = -EAGAIN;
				goto cleanup_heap_xa;
			}
			if (heap_addr != exp_heap_uva) {
				XDNA_ERR(xdna, "Heap %d uva is not contiguous", heap_id);
				ret = -EINVAL;
				goto cleanup_heap_xa;
			}
		} else if (amdxdna_iova_on(xdna) &&
			   heap->mem.dma_addr == AMDXDNA_INVALID_ADDR) {
			XDNA_ERR(xdna, "Heap %d is not dma mapped", heap_id);
			ret = -EAGAIN;
			goto cleanup_heap_xa;
		}

		ret = xa_insert(&dev_bo->heap_xa, heap_id, heap, GFP_KERNEL);
		if (ret) {
			ret = -ENOMEM;
			goto cleanup_heap_xa;
		}

		if (heap->dev_addr + heap->mem.size >=
		    dev_bo->mm_node.start + dev_bo->mem.size)
			break;

		if (amdxdna_pasid_on(client))
			exp_heap_uva += heap->mem.size;
	}

	if (heap_id == client->dev_heap_nid) {
		XDNA_DBG(xdna, "Can not find heap end");
		ret = -EAGAIN;
		goto cleanup_heap_xa;
	}

	return 0;

cleanup_heap_xa:
	xa_destroy(&dev_bo->heap_xa);
	return ret;
}

static int
amdxdna_gem_heap_alloc(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_client *client = abo->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_mem *mem = &abo->mem;
	struct amdxdna_gem_obj *heap;
	unsigned long heap_id;
	u32 align;
	int ret;

	mutex_lock(&client->mm_lock);

	if (!mem->size || mem->size > xdna->dev_info->dev_heap_max_size) {
		XDNA_ERR(xdna, "Invalid dev bo size 0x%lx, max heap 0x%lx",
			 mem->size, xdna->dev_info->dev_heap_max_size);
		ret = -EINVAL;
		goto unlock_out;
	}

	align = 1 << max(PAGE_SHIFT, xdna->dev_info->dev_mem_buf_shift);
	ret = drm_mm_insert_node_generic(&client->dev_heap_mm,
					 &abo->mm_node,
					 mem->size, align,
					 0, DRM_MM_INSERT_BEST);
	if (ret) {
		XDNA_ERR(xdna, "Failed to alloc dev bo memory, ret %d", ret);
		goto unlock_out;
	}

	ret = amdxdna_init_dev_bo(abo);
	if (ret) {
		drm_mm_remove_node(&abo->mm_node);
		goto unlock_out;
	}

	client->heap_usage += mem->size;
	xa_for_each(&abo->heap_xa, heap_id, heap)
		drm_gem_object_get(to_gobj(heap));

unlock_out:
	mutex_unlock(&client->mm_lock);

	return ret;
}

void amdxdna_gem_heap_free(struct amdxdna_client *client, struct amdxdna_gem_obj *abo)
{
	mutex_lock(&client->mm_lock);

	drm_mm_remove_node(&abo->mm_node);
	client->heap_usage -= abo->mem.size;

	mutex_unlock(&client->mm_lock);
}

static struct workqueue_struct *amdxdna_bo_free_wq;

/*
 * Module-wide workqueue for deferred BO puts. A module-level queue is
 * required because amdxdna_gem_put_obj_async() can be called after
 * device remove (e.g. from postclose) and the work must not run after
 * the module is unloaded. destroy_workqueue() at module exit drains all
 * pending work before the module text is freed.
 */
int amdxdna_bo_free_wq_init(void)
{
	amdxdna_bo_free_wq = alloc_workqueue("amdxdna_bo_free", WQ_MEM_RECLAIM | WQ_UNBOUND, 0);
	if (!amdxdna_bo_free_wq)
		return -ENOMEM;

	return 0;
}

void amdxdna_bo_free_wq_fini(void)
{
	destroy_workqueue(amdxdna_bo_free_wq);
}

static void amdxdna_gem_free_work(struct work_struct *work)
{
	struct amdxdna_gem_obj *abo = container_of(work, struct amdxdna_gem_obj, free_work);
	struct drm_device *ddev = to_gobj(abo)->dev;
	int cnt;

	/*
	 * Atomically claim all pending puts and reset the counter to allow new
	 * requests to requeue the work. Each claimed put owns a GEM reference,
	 * so the object remains alive until all claimed puts are processed.
	 *
	 * The final put may destroy the object, including this embedded work.
	 * Do not access the object or work after the final put.
	 */
	cnt = atomic_xchg(&abo->pending_free_cnt, 0);
	while (cnt--)
		drm_gem_object_put(to_gobj(abo));

	/*
	 * Release the drm_device reference taken in amdxdna_gem_put_obj_async.
	 * This must happen after all puts so that any drmm teardown triggered
	 * by the final drm_dev_put does not race with BO free callbacks.
	 */
	drm_dev_put(ddev);
}

struct amdxdna_hmm_ctx *amdxdna_hmm_ctx_create(void)
{
	struct amdxdna_hmm_ctx *ctx;

	ctx = kzalloc_obj(*ctx);
	if (!ctx)
		return NULL;

	kref_init(&ctx->refcnt);
	INIT_LIST_HEAD(&ctx->bo_invalid_list);
	dma_resv_init(&ctx->resv);
	return ctx;
}

static void amdxdna_hmm_ctx_release(struct kref *ref)
{
	struct amdxdna_hmm_ctx *ctx = container_of(ref, struct amdxdna_hmm_ctx, refcnt);

	/* A BO leaves the list before it drops its reference. */
	WARN_ON(!list_empty(&ctx->bo_invalid_list));
	dma_resv_fini(&ctx->resv);
	kfree(ctx);
}

void amdxdna_hmm_ctx_put(struct amdxdna_hmm_ctx *ctx)
{
	if (ctx)
		kref_put(&ctx->refcnt, amdxdna_hmm_ctx_release);
}

/*
 * Drop the BO's hmm_ctx reference when the BO is freed, after its notifiers
 * are gone, taking it off the invalid list first.
 */
static void amdxdna_gem_hmm_ctx_detach(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_dev *xdna;

	if (!abo->hmm_ctx)
		return;

	xdna = to_xdna_dev(to_gobj(abo)->dev);
	down_write(&xdna->notifier_lock);
	list_del_init(&abo->node);
	up_write(&xdna->notifier_lock);
	amdxdna_hmm_ctx_put(abo->hmm_ctx);
	abo->hmm_ctx = NULL;
}

void amdxdna_gem_destroy_obj(struct amdxdna_gem_obj *abo)
{
	amdxdna_gem_hmm_ctx_detach(abo);
	mutex_destroy(&abo->lock);
	kfree(abo);
}

/*
 * Returns the error rather than logging it, for a caller that has a fallback:
 * an imported BO whose exporter implements no vmap op fails on every call.
 */
static void *amdxdna_gem_vmap_try(struct amdxdna_gem_obj *abo)
{
	struct iosys_map map = IOSYS_MAP_INIT_VADDR(NULL);
	int ret;

	if (abo->mem.kva)
		return abo->mem.kva;

	/* The first call to get the kva, taking slow path. */
	guard(mutex)(&abo->lock);

	if (!abo->mem.kva) {
		ret = drm_gem_vmap(to_gobj(abo), &map);
		if (ret)
			return ERR_PTR(ret);
		abo->mem.kva = map.vaddr;
	}
	return abo->mem.kva;
}

/*
 * Obtains a kernel virtual address on the BO (usually of small size).
 * The mapping is established on the first call and stays valid until
 * amdxdna_gem_vunmap() is called.
 */
void *amdxdna_gem_vmap(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	void *kva = amdxdna_gem_vmap_try(abo);

	if (IS_ERR(kva)) {
		XDNA_ERR(xdna, "Vmap bo failed, ret %ld", PTR_ERR(kva));
		return NULL;
	}
	return kva;
}

/*
 * Return the kernel mapping of a BO the caller knows was mapped by an earlier
 * amdxdna_gem_vmap() and is kept alive. It never creates one, so it does no
 * memory allocation; a missing mapping is a driver bug and returns NULL.
 */
void *amdxdna_gem_vmap_existing(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	void *kva = READ_ONCE(abo->mem.kva);

	drm_WARN_ON_ONCE(&xdna->ddev, !kva);
	return kva;
}

/*
 * Free mapping established through amdxdna_gem_vmap()
 */
static void amdxdna_gem_vunmap(struct amdxdna_gem_obj *abo)
{
	guard(mutex)(&abo->lock);

	if (abo->mem.kva) {
		struct iosys_map map = IOSYS_MAP_INIT_VADDR(abo->mem.kva);

		drm_gem_vunmap(to_gobj(abo), &map);
		abo->mem.kva = NULL;
	}
}

/*
 * Obtain the address for device to access the BO.
 */
u64 amdxdna_gem_dev_addr(struct amdxdna_gem_obj *abo)
{
	if (abo->type == AMDXDNA_BO_DEV_HEAP)
		return abo->dev_addr;
	if (abo->type == AMDXDNA_BO_DEV)
		return abo->mm_node.start;
	return amdxdna_obj_dma_addr(abo);
}

static bool amdxdna_hmm_invalidate(struct mmu_interval_notifier *mni,
				   const struct mmu_notifier_range *range,
				   unsigned long cur_seq)
{
	struct amdxdna_umap *mapp = container_of(mni, struct amdxdna_umap, notifier);
	struct amdxdna_gem_obj *abo = mapp->abo;
	struct amdxdna_hmm_ctx *ctx;
	struct amdxdna_dev *xdna;

	xdna = to_xdna_dev(to_gobj(abo)->dev);

	if (!mmu_notifier_range_blockable(range))
		return false;

	down_write(&xdna->notifier_lock);
	/*
	 * abo->hmm_ctx is set under notifier_lock when the BO is opened, and
	 * then kept until the BO is freed, which removes this notifier first.
	 * A BO not opened yet has none; open puts it on the list if needed.
	 */
	ctx = abo->hmm_ctx;
	XDNA_DBG(xdna, "Invalidating range 0x%lx, 0x%lx, type %d, evt %d, pending jobs %d",
		 mapp->range.start, mapp->range.end, abo->type, range->event,
		 ctx && !dma_resv_test_signaled(&ctx->resv, DMA_RESV_USAGE_BOOKKEEP));

	if (range->event == MMU_NOTIFY_UNMAP) {
		/*
		 * The application tore down its own mapping (munmap, mremap,
		 * MAP_FIXED). A command still using it is an application bug:
		 * do not drain in-flight jobs and never fault the range back in.
		 */
		if (!mapp->unmapped) {
			mapp->unmapped = true;
			queue_work(xdna->notifier_wq, &abo->hmm_unreg_work);
		}
	} else {
		if (ctx && list_empty(&abo->node))
			list_add_tail(&abo->node, &ctx->bo_invalid_list);
		abo->mem.map_invalid = true;
		mapp->invalid = true;
	}
	mmu_interval_set_seq(&mapp->notifier, cur_seq);
	up_write(&xdna->notifier_lock);

	/*
	 * Pages change under a live mapping (reclaim, migration, CoW) or the mm
	 * is going away (RELEASE at exit, before our file release runs): stop
	 * device access before returning. Every job attempt the owning client
	 * has started so far has its fence in the resv; a later attempt finds
	 * the BO invalid and faults the range back in first.
	 */
	if (ctx && range->event != MMU_NOTIFY_UNMAP)
		dma_resv_wait_timeout(&ctx->resv, DMA_RESV_USAGE_BOOKKEEP, false,
				      MAX_SCHEDULE_TIMEOUT);

	return true;
}

static const struct mmu_interval_notifier_ops amdxdna_hmm_ops = {
	.invalidate = amdxdna_hmm_invalidate,
};

static inline bool compare_range(struct amdxdna_umap *mapp,
				 struct mm_struct *mm,
				 unsigned long start, unsigned long end)
{
	return (!mapp->unmapped && mapp->notifier.mm == mm &&
		mapp->range.start == start && mapp->range.end == end);
}

void amdxdna_hmm_unregister(struct amdxdna_gem_obj *abo,
			    struct mm_struct *mm,
			    unsigned long addr, unsigned long len)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	struct amdxdna_umap *mapp;

	down_write(&xdna->notifier_lock);
	list_for_each_entry(mapp, &abo->mem.umap_list, node) {
		if (!mm || compare_range(mapp, mm, addr, addr + len)) {
			if (!mapp->unmapped) {
				mapp->unmapped = true;
				queue_work(xdna->notifier_wq, &abo->hmm_unreg_work);
			}
			if (mm)
				break;
		}
	}
	up_write(&xdna->notifier_lock);
}

void amdxdna_hmm_unreg_umaps(struct amdxdna_gem_obj *abo, bool force)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	struct amdxdna_umap *mapp, *tmp;
	LIST_HEAD(dead);

	down_write(&xdna->notifier_lock);
	list_for_each_entry_safe(mapp, tmp, &abo->mem.umap_list, node) {
		if (!force && !mapp->unmapped)
			continue;

		mapp->unmapped = true;
		list_move(&mapp->node, &dead);
	}
	if (list_empty(&abo->mem.umap_list))
		abo->mem.uva = AMDXDNA_INVALID_ADDR;
	up_write(&xdna->notifier_lock);

	list_for_each_entry_safe(mapp, tmp, &dead, node)
		amdxdna_umap_put(mapp);
}

static void amdxdna_umap_release(struct kref *ref)
{
	struct amdxdna_umap *mapp = container_of(ref, struct amdxdna_umap, refcnt);

	mmu_interval_notifier_remove(&mapp->notifier);
	mutex_destroy(&mapp->lock);
	kvfree(mapp->range.hmm_pfns);
	kfree(mapp);
}

void amdxdna_umap_put(struct amdxdna_umap *mapp)
{
	kref_put(&mapp->refcnt, amdxdna_umap_release);
}

static void amdxdna_hmm_unreg_work(struct work_struct *work)
{
	struct amdxdna_gem_obj *abo = container_of(work, struct amdxdna_gem_obj,
						   hmm_unreg_work);

	amdxdna_hmm_unreg_umaps(abo, false);
}

int amdxdna_hmm_register(struct amdxdna_gem_obj *abo,
			 struct mm_struct *mm,
			 unsigned long addr, unsigned long len, bool writable)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	struct amdxdna_umap *mapp;
	unsigned long nr_pages;
	int ret;

	/*
	 * When PASID is off, amdxdna_gem_obj_open() called amdxdna_dma_map_bo()
	 * and mem.dma_addr is valid; use the DMA address directly and skip HMM.
	 * Avoid dereferencing abo->client which may be NULL (cleared in close())
	 * while internal kernel references are still held.
	 */
	if (abo->mem.dma_addr != AMDXDNA_INVALID_ADDR)
		return 0;

	down_read(&xdna->notifier_lock);
	list_for_each_entry(mapp, &abo->mem.umap_list, node) {
		if (compare_range(mapp, mm, addr, addr + len)) {
			up_read(&xdna->notifier_lock);
			return 0;
		}
	}
	up_read(&xdna->notifier_lock);

	mapp = kzalloc_obj(*mapp);
	if (!mapp)
		return -ENOMEM;

	nr_pages = (PAGE_ALIGN(addr + len) - (addr & PAGE_MASK)) >> PAGE_SHIFT;
	mapp->range.hmm_pfns = kvzalloc_objs(*mapp->range.hmm_pfns, nr_pages);
	if (!mapp->range.hmm_pfns) {
		ret = -ENOMEM;
		goto free_map;
	}

	mapp->range.notifier = &mapp->notifier;
	mapp->range.start = addr;
	mapp->range.end = addr + len;
	/*
	 * Access permissions are fixed at registration time. Changing them later
	 * with mprotect() is not supported: the range keeps requesting the
	 * original permissions, so the application may see a fault failure
	 * or an IOMMU fault. @writable comes from the caller's VMA: the mmap()
	 * path runs before its VMA is linked into the mm, where vma_lookup()
	 * would not find it.
	 */
	mapp->range.default_flags = HMM_PFN_REQ_FAULT;
	if (writable)
		mapp->range.default_flags |= HMM_PFN_REQ_WRITE;
	mapp->abo = abo;
	kref_init(&mapp->refcnt);
	mutex_init(&mapp->lock);

	ret = mmu_interval_notifier_insert_locked(&mapp->notifier,
						  mm, addr, len,
						  &amdxdna_hmm_ops);
	if (ret) {
		XDNA_ERR(xdna, "Insert mmu notifier failed, ret %d", ret);
		goto free_pfns;
	}

	down_write(&xdna->notifier_lock);
	if (list_empty(&abo->mem.umap_list))
		abo->mem.uva = addr;
	list_add_tail(&mapp->node, &abo->mem.umap_list);
	up_write(&xdna->notifier_lock);

	return 0;

free_pfns:
	kvfree(mapp->range.hmm_pfns);
free_map:
	kfree(mapp);
	return ret;
}

struct amdxdna_gem_obj *
amdxdna_gem_create_obj(struct drm_device *dev, size_t size)
{
	struct amdxdna_gem_obj *abo;

	abo = kzalloc_obj(*abo);
	if (!abo)
		return ERR_PTR(-ENOMEM);

	abo->pinned = false;
	abo->assigned_hwctx = AMDXDNA_INVALID_CTX_HANDLE;
	mutex_init(&abo->lock);

	abo->mem.dma_addr = AMDXDNA_INVALID_ADDR;
	abo->mem.uva = AMDXDNA_INVALID_ADDR;
	abo->mem.size = size;
	abo->opened = false;
	abo->internal = false;
	INIT_LIST_HEAD(&abo->mem.umap_list);
	xa_init_flags(&abo->heap_xa, XA_FLAGS_ALLOC);
	INIT_WORK(&abo->hmm_unreg_work, amdxdna_hmm_unreg_work);
	INIT_LIST_HEAD(&abo->node);
	atomic_set(&abo->pending_free_cnt, 0);
	INIT_WORK(&abo->free_work, amdxdna_gem_free_work);

	return abo;
}

static void amdxdna_gem_dev_obj_free(struct drm_gem_object *gobj)
{
	struct amdxdna_dev *xdna = to_xdna_dev(gobj->dev);
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);
	struct amdxdna_gem_obj *heap;
	unsigned long heap_id;

	/* No notifier survives this, so no new work can be queued. */
	amdxdna_hmm_unreg_umaps(abo, true);
	cancel_work_sync(&abo->hmm_unreg_work);

	down_write(&xdna->notifier_lock);
	list_del_init(&abo->node);
	up_write(&xdna->notifier_lock);

	XDNA_DBG(xdna, "BO type %d xdna_addr 0x%llx", abo->type, amdxdna_gem_dev_addr(abo));
	if (abo->pinned)
		amdxdna_gem_unpin(abo);

	amdxdna_gem_vunmap(abo);
	xa_for_each(&abo->heap_xa, heap_id, heap)
		amdxdna_gem_put_obj(heap);
	xa_destroy(&abo->heap_xa);

	drm_gem_object_release(gobj);
	amdxdna_gem_destroy_obj(abo);
}

static void amdxdna_mark_mapp_invalid(struct amdxdna_gem_obj *abo,
				      struct vm_area_struct *vma)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	struct amdxdna_umap *mapp;

	down_write(&xdna->notifier_lock);
	if (abo->hmm_ctx && list_empty(&abo->node))
		list_add_tail(&abo->node, &abo->hmm_ctx->bo_invalid_list);
	abo->mem.map_invalid = true;
	list_for_each_entry(mapp, &abo->mem.umap_list, node) {
		if (compare_range(mapp, vma->vm_mm, vma->vm_start, vma->vm_end)) {
			mapp->invalid = true;
			break;
		}
	}
	up_write(&xdna->notifier_lock);
}

static int amdxdna_insert_pages(struct amdxdna_gem_obj *abo,
				struct vm_area_struct *vma)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	unsigned long num_pages = vma_pages(vma);
	int ret;

	/*
	 * Until today there is not any use case to mmap with non-zero
	 * offset. Put an explicit check here.
	 */
	if (vma->vm_pgoff - drm_vma_node_start(&to_gobj(abo)->vma_node))
		return -EINVAL;

	if (is_import_bo(abo)) {
		vma->vm_private_data = NULL;
		vma->vm_ops = NULL;
		ret = dma_buf_mmap(abo->dma_buf, vma, 0);
		if (ret) {
			XDNA_ERR(xdna, "Failed to mmap dma buf %d", ret);
			return ret;
		}

		amdxdna_mark_mapp_invalid(abo, vma);

		/* Drop the reference drm_gem_mmap_obj() acquired.*/
		amdxdna_gem_put_obj(abo);
		return 0;
	}

	ret = drm_gem_shmem_mmap(&abo->base, vma);
	if (ret) {
		XDNA_ERR(xdna, "Failed shmem mmap %d", ret);
		return ret;
	}

	vm_flags_mod(vma, VM_MIXEDMAP, VM_PFNMAP);
	ret = vm_insert_pages(vma, vma->vm_start, abo->base.pages, &num_pages);
	if (ret) {
		XDNA_ERR(xdna, "Failed to insert pages %d", ret);
		dma_resv_lock(to_gobj(abo)->resv, NULL);
		drm_gem_shmem_put_pages_locked(&abo->base);
		dma_resv_unlock(to_gobj(abo)->resv);
		return ret;
	}

	return 0;
}

static int amdxdna_gem_obj_mmap(struct drm_gem_object *gobj,
				struct vm_area_struct *vma)
{
	struct amdxdna_dev *xdna = to_xdna_dev(gobj->dev);
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);
	int ret;

	XDNA_DBG(xdna, "BO map_offset 0x%llx type %d userptr 0x%lx size 0x%lx",
		 drm_vma_node_offset_addr(&gobj->vma_node), abo->type,
		 vma->vm_start, gobj->size);

	ret = amdxdna_hmm_register(abo, vma->vm_mm, vma->vm_start, vma->vm_end - vma->vm_start,
				   vma->vm_flags & VM_WRITE);
	if (ret)
		return ret;

	ret = amdxdna_insert_pages(abo, vma);
	if (ret) {
		XDNA_ERR(xdna, "Failed insert pages, ret %d", ret);
		goto hmm_unreg;
	}

	return 0;

hmm_unreg:
	amdxdna_hmm_unregister(abo, vma->vm_mm, vma->vm_start, vma->vm_end - vma->vm_start);
	return ret;
}

/*
 * VM operations for amdxdna shmem VMAs that use VM_MIXEDMAP.
 *
 * drm_gem_shmem_vm_ops cannot be used on VM_MIXEDMAP VMAs because its fault
 * handler calls vmf_insert_pfn() → vmf_insert_pfn_prot() which contains:
 *   BUG_ON((vma->vm_flags & VM_MIXEDMAP) && pfn_valid(pfn))
 * All amdxdna shmem pages are ordinary struct pages so pfn_valid() is always
 * true, making the combination fatal.
 *
 * These ops use vmf_insert_page() (struct-page based) instead, which is the
 * correct API for VM_MIXEDMAP VMAs backed by real struct pages.  The open and
 * close handlers replicate drm_gem_shmem_vm_open/close using only exported
 * symbols.
 */
static vm_fault_t amdxdna_gem_mixedmap_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct drm_gem_object *gobj = vma->vm_private_data;
	struct drm_gem_shmem_object *shmem = to_drm_gem_shmem_obj(gobj);
	loff_t num_pages = gobj->size >> PAGE_SHIFT;
	vm_fault_t ret = VM_FAULT_SIGBUS;
	pgoff_t page_offset;
	struct page *page;

	/*
	 * Partial free of vma is unexpected. Otherwise, the wrong page
	 * will be faulted in and the user application may crash itself.
	 */
	page_offset = (vmf->address - vma->vm_start) >> PAGE_SHIFT;

	dma_resv_lock(gobj->resv, NULL);

	if (!shmem->pages || shmem->madv < 0 || page_offset >= num_pages)
		goto out;

	page = shmem->pages[page_offset];
	if (WARN_ON_ONCE(!page))
		goto out;

	/*
	 * Use vmf_insert_page() (struct-page path) not vmf_insert_pfn()
	 * (PFN path) because this VMA carries VM_MIXEDMAP.
	 */
	ret = vmf_insert_page(vma, vmf->address, page);
	if (ret == VM_FAULT_NOPAGE)
		folio_mark_accessed(page_folio(page));

out:
	dma_resv_unlock(gobj->resv);
	return ret;
}

static void amdxdna_gem_mixedmap_vm_open(struct vm_area_struct *vma)
{
	struct drm_gem_object *gobj = vma->vm_private_data;
	struct drm_gem_shmem_object *shmem = to_drm_gem_shmem_obj(gobj);

	/*
	 * Bump pages_use_count so the page array stays alive for the new
	 * mapping copy created by fork().  Mirrors drm_gem_shmem_vm_open().
	 */
	dma_resv_lock(gobj->resv, NULL);
#ifdef HAVE_6_16_shmem_pages_use_count_refcnt
	drm_WARN_ON_ONCE(gobj->dev, !refcount_inc_not_zero(&shmem->pages_use_count));
#else
	if (!drm_WARN_ON_ONCE(gobj->dev, !shmem->pages_use_count))
		shmem->pages_use_count++;
#endif
	dma_resv_unlock(gobj->resv);

	drm_gem_vm_open(vma);
}

static void amdxdna_gem_mixedmap_vm_close(struct vm_area_struct *vma)
{
	struct drm_gem_object *gobj = vma->vm_private_data;
	struct drm_gem_shmem_object *shmem = to_drm_gem_shmem_obj(gobj);

	dma_resv_lock(gobj->resv, NULL);
	drm_gem_shmem_put_pages_locked(shmem);
	dma_resv_unlock(gobj->resv);

	drm_gem_vm_close(vma);
}

static const struct vm_operations_struct amdxdna_gem_mixedmap_vm_ops = {
	.fault  = amdxdna_gem_mixedmap_fault,
	.open   = amdxdna_gem_mixedmap_vm_open,
	.close  = amdxdna_gem_mixedmap_vm_close,
};

static int amdxdna_gem_dmabuf_mmap(struct dma_buf *dma_buf, struct vm_area_struct *vma)
{
	struct drm_gem_object *gobj = dma_buf->priv;
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);
	int ret;

	vma->vm_ops = &amdxdna_gem_mixedmap_vm_ops;
	vma->vm_private_data = gobj;

	drm_gem_object_get(gobj);
	ret = drm_gem_shmem_mmap(&abo->base, vma);
	if (ret)
		goto put_obj;

	/* The buffer is based on memory pages. Fix the flag. */
	vm_flags_mod(vma, VM_MIXEDMAP, VM_PFNMAP);

	return 0;

put_obj:
	amdxdna_gem_put_obj(abo);
	return ret;
}

static const struct dma_buf_ops amdxdna_dmabuf_ops = {
#ifdef HAVE_6_15_cache_sgt_mapping
	.cache_sgt_mapping = true,
#endif
	.attach = drm_gem_map_attach,
	.detach = drm_gem_map_detach,
	.map_dma_buf = drm_gem_map_dma_buf,
	.unmap_dma_buf = drm_gem_unmap_dma_buf,
	.release = drm_gem_dmabuf_release,
	.mmap = amdxdna_gem_dmabuf_mmap,
	.vmap = drm_gem_dmabuf_vmap,
	.vunmap = drm_gem_dmabuf_vunmap,
};

static struct dma_buf *amdxdna_gem_prime_export(struct drm_gem_object *gobj, int flags)
{
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);
	DEFINE_DMA_BUF_EXPORT_INFO(exp_info);

	if (abo->dma_buf) {
		get_dma_buf(abo->dma_buf);
		return abo->dma_buf;
	}

	exp_info.ops = &amdxdna_dmabuf_ops;
	exp_info.size = gobj->size;
	exp_info.flags = flags;
	exp_info.priv = gobj;
	exp_info.resv = gobj->resv;

	return drm_gem_dmabuf_export(gobj->dev, &exp_info);
}

static void amdxdna_imported_obj_free(struct amdxdna_gem_obj *abo)
{
	dma_buf_unmap_sgt_unlocked(abo->attach, abo->base.sgt, DMA_BIDIRECTIONAL);
	dma_buf_detach(abo->dma_buf, abo->attach);
	dma_buf_put(abo->dma_buf);
	drm_gem_object_release(to_gobj(abo));
	kfree(abo);
}

static inline bool
amdxdna_gem_skip_bo_usage(struct amdxdna_gem_obj *abo)
{
	/* Already counted as part of HEAP BO */
	if (abo->type == AMDXDNA_BO_DEV)
		return true;

	return false;
}

static void
amdxdna_gem_add_bo_usage(struct amdxdna_client *client, struct amdxdna_gem_obj *abo)
{
	if (amdxdna_gem_skip_bo_usage(abo))
		return;

	guard(mutex)(&client->mm_lock);

	client->total_bo_usage += abo->mem.size;
	if (abo->internal)
		client->total_int_bo_usage += abo->mem.size;
}

static void
amdxdna_gem_del_bo_usage(struct amdxdna_client *client, struct amdxdna_gem_obj *abo)
{
	if (amdxdna_gem_skip_bo_usage(abo))
		return;

	guard(mutex)(&client->mm_lock);

	client->total_bo_usage -= abo->mem.size;
	if (abo->internal)
		client->total_int_bo_usage -= abo->mem.size;
}

void amdxdna_gem_put_obj_async(struct amdxdna_gem_obj *abo)
{
	if (!abo)
		return;

	/*
	 * Each deferred put owns a valid GEM reference, keeping the object alive
	 * until the put is processed. Only the transition from 0 to 1 needs to
	 * queue the work; subsequent requests are accumulated in the counter
	 * and handled by the queued worker.
	 *
	 * If the worker has already consumed the previous count, a new request
	 * sees 0 and requeues the work, even if the worker is still running.
	 *
	 * Take a drm_device reference to prevent device teardown (drmm actions,
	 * DMA region release) from completing before the worker finishes. A GEM
	 * object does not pin the drm_device on its own, so without this the
	 * device could be freed while the worker is still running.
	 */
	if (atomic_fetch_inc(&abo->pending_free_cnt) == 0) {
		drm_dev_get(to_gobj(abo)->dev);
		queue_work(amdxdna_bo_free_wq, &abo->free_work);
	}
}

static void amdxdna_gem_obj_free(struct drm_gem_object *gobj)
{
	struct amdxdna_dev *xdna = to_xdna_dev(gobj->dev);
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);

	/* No notifier survives this, so no new work can be queued. */
	amdxdna_hmm_unreg_umaps(abo, true);
	cancel_work_sync(&abo->hmm_unreg_work);
	amdxdna_gem_hmm_ctx_detach(abo);

	if (abo->pinned)
		amdxdna_gem_unpin(abo);

	if (amdxdna_iova_on(xdna))
		amdxdna_dma_unmap_bo(xdna, abo);

	amdxdna_gem_vunmap(abo);
	mutex_destroy(&abo->lock);

	if (is_import_bo(abo))
		amdxdna_imported_obj_free(abo);
	else
		drm_gem_shmem_free(&abo->base);
}

int amdxdna_gem_obj_open(struct drm_gem_object *gobj, struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_dev *xdna = to_xdna_dev(gobj->dev);
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);
	int ret;

	mutex_lock(&abo->lock);
	/*
	 * A BO is opened only once, by the client that owns it. Reopening it,
	 * by this or another client, is rejected even after it was closed.
	 */
	if (abo->opened) {
		mutex_unlock(&abo->lock);
		return -EPERM;
	}

	/* No need to set up dma addr mapping in PASID mode. */
	if (!amdxdna_pasid_on(client)) {
		ret = amdxdna_dma_map_bo(xdna, abo);
		if (ret) {
			mutex_unlock(&abo->lock);
			return ret;
		}
	}
	abo->opened = true;
	abo->client = client;
	mutex_unlock(&abo->lock);

	/*
	 * Attach to the owner's hmm_ctx for the BO's lifetime. A ubuf registers
	 * its notifiers before this, so an invalidation may already have marked
	 * it; put it on the list it missed.
	 */
	down_write(&xdna->notifier_lock);
	kref_get(&client->hmm_ctx->refcnt);
	abo->hmm_ctx = client->hmm_ctx;
	if (abo->mem.map_invalid && list_empty(&abo->node))
		list_add_tail(&abo->node, &abo->hmm_ctx->bo_invalid_list);
	up_write(&xdna->notifier_lock);

	amdxdna_gem_add_bo_usage(client, abo);
	return 0;
}

void amdxdna_gem_obj_close(struct drm_gem_object *gobj, struct drm_file *filp)
{
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);
	struct amdxdna_client *client;

	/* Detach from the client when its only handle is closed. */
	mutex_lock(&abo->lock);
	client = abo->client;
	abo->client = NULL;
	mutex_unlock(&abo->lock);

	amdxdna_gem_del_bo_usage(client, abo);
}

static int amdxdna_gem_obj_vmap(struct drm_gem_object *obj, struct iosys_map *map)
{
	struct amdxdna_gem_obj *abo = to_xdna_obj(obj);
	int ret;

	iosys_map_clear(map);

	dma_resv_assert_held(obj->resv);

	if (is_import_bo(abo))
		ret = dma_buf_vmap(abo->dma_buf, map);
	else
		ret = drm_gem_shmem_object_vmap(obj, map);
	if (ret)
		return ret;
	if (!map->vaddr)
		return -ENOMEM;

	return 0;
}

static void amdxdna_gem_obj_vunmap(struct drm_gem_object *obj, struct iosys_map *map)
{
	struct amdxdna_gem_obj *abo = to_xdna_obj(obj);

	dma_resv_assert_held(obj->resv);

	if (is_import_bo(abo))
		dma_buf_vunmap(abo->dma_buf, map);
	else
		drm_gem_shmem_object_vunmap(obj, map);
}

static int amdxdna_gem_dev_obj_open(struct drm_gem_object *gobj, struct drm_file *filp)
{
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);

	guard(mutex)(&abo->lock);
	/* Only the creating client may open a DEV BO, and only once. */
	if (abo->opened || filp->driver_priv != abo->client)
		return -EPERM;
	abo->opened = true;

	return 0;
}

static void amdxdna_gem_dev_obj_close(struct drm_gem_object *gobj, struct drm_file *filp)
{
	struct amdxdna_gem_obj *abo = to_xdna_obj(gobj);
	struct amdxdna_client *client;

	/*
	 * Freeing the heap allocation here, when the handle is closed, is
	 * intentional.  DEV BOs are carved out of a per-client drm_mm heap;
	 * any subsequent allocation that lands on the same device address will
	 * also belong to the same client.  If the user closes the handle while
	 * a job is still in flight the only consequence is self-inflicted
	 * corruption within their own context -- it cannot affect other
	 * processes.  The GEM reference held by the in-flight job keeps the
	 * amdxdna_gem_obj struct alive until the job completes; it does not
	 * prevent the device address from being reclaimed by the allocator.
	 *
	 * amdxdna_gem_dev_obj_open() allows a single open, by the creating
	 * client, so the only handle is closed here by that client, which is
	 * still alive.  abo->client is nulled out afterwards so that any code
	 * path running on a lingering GEM reference (e.g. an in-flight job)
	 * cannot silently dereference a stale pointer.
	 */
	mutex_lock(&abo->lock);
	client = abo->client;
	abo->client = NULL;
	mutex_unlock(&abo->lock);

	amdxdna_gem_heap_free(client, abo);
}

/*
 * Map a DEV BO for CPU access using the containing chunk's kva.
 * The chunk is lazily vmapped on first access via amdxdna_gem_vmap().
 * The BO must fit entirely within a single chunk.
 */
static int amdxdna_gem_dev_obj_vmap(struct drm_gem_object *obj, struct iosys_map *map)
{
	struct amdxdna_gem_obj *abo = to_xdna_obj(obj);
	struct amdxdna_gem_obj *heap;
	unsigned long index = 0;
	void *base;
	u64 offset;

	heap = xa_find(&abo->heap_xa, &index, ULONG_MAX, XA_PRESENT);
	if (!heap)
		return -ENOMEM;

	/* vmap dev bo which is across more than 1 heap is not allowed */
	if (xa_find_after(&abo->heap_xa, &index, ULONG_MAX, XA_PRESENT))
		return -ENOMEM;

	base = amdxdna_gem_vmap(heap);
	if (!base)
		return -ENOMEM;

	offset = amdxdna_gem_dev_addr(abo) - amdxdna_gem_dev_addr(heap);
	iosys_map_set_vaddr(map, base + offset);
	return 0;
}

static struct dma_buf *amdxdna_gem_dev_obj_export(struct drm_gem_object *gobj, int flags)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static const struct drm_gem_object_funcs amdxdna_gem_dev_obj_funcs = {
	.free = amdxdna_gem_dev_obj_free,
	.open = amdxdna_gem_dev_obj_open,
	.close = amdxdna_gem_dev_obj_close,
	.vmap = amdxdna_gem_dev_obj_vmap,
	.export = amdxdna_gem_dev_obj_export,
};

static const struct drm_gem_object_funcs amdxdna_gem_shmem_funcs = {
	.free = amdxdna_gem_obj_free,
	.open = amdxdna_gem_obj_open,
	.close = amdxdna_gem_obj_close,
	.print_info = drm_gem_shmem_object_print_info,
	.pin = drm_gem_shmem_object_pin,
	.unpin = drm_gem_shmem_object_unpin,
	.get_sg_table = drm_gem_shmem_object_get_sg_table,
	.vmap = amdxdna_gem_obj_vmap,
	.vunmap = amdxdna_gem_obj_vunmap,
	.mmap = amdxdna_gem_obj_mmap,
	.vm_ops = &amdxdna_gem_mixedmap_vm_ops,
	.export = amdxdna_gem_prime_export,
};

/* For drm_driver->gem_create_object callback */
struct drm_gem_object *
amdxdna_gem_create_shmem_object_cb(struct drm_device *dev, size_t size)
{
	struct amdxdna_gem_obj *abo;

	abo = amdxdna_gem_create_obj(dev, size);
	if (IS_ERR(abo))
		return ERR_CAST(abo);

	to_gobj(abo)->funcs = &amdxdna_gem_shmem_funcs;

	return to_gobj(abo);
}

static struct amdxdna_gem_obj *
amdxdna_gem_create_shmem_object(struct drm_device *dev, struct amdxdna_drm_create_bo *args)
{
	size_t size = args->size;
	struct drm_gem_shmem_object *shmem = drm_gem_shmem_create(dev, size);

	if (IS_ERR(shmem))
		return ERR_CAST(shmem);

	shmem->map_wc = false;
	return to_xdna_obj(&shmem->base);
}

static struct amdxdna_gem_obj *
amdxdna_gem_create_ubuf_object(struct drm_device *dev,
			       struct amdxdna_drm_create_bo *args,
			       struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_drm_va_tbl va_tbl;
	struct amdxdna_gem_obj *abo;
	struct drm_gem_object *gobj;
	struct dma_buf *dma_buf;

	if (copy_from_user(&va_tbl, u64_to_user_ptr(args->vaddr), sizeof(va_tbl))) {
		XDNA_DBG(xdna, "Access va table failed");
		return ERR_PTR(-EINVAL);
	}

	if (va_tbl.num_entries) {
		abo = amdxdna_alloc_ubuf_bo(client, va_tbl.num_entries,
					    u64_to_user_ptr(args->vaddr + sizeof(va_tbl)));
		if (!IS_ERR(abo))
			abo->private_buffer = true;

		return abo;
	}

	dma_buf = dma_buf_get(va_tbl.dmabuf_fd);
	if (IS_ERR(dma_buf))
		return ERR_CAST(dma_buf);

	gobj = amdxdna_gem_prime_import(dev, dma_buf);
	if (IS_ERR(gobj)) {
		dma_buf_put(dma_buf);
		return ERR_CAST(gobj);
	}

	dma_buf_put(dma_buf);

	return to_xdna_obj(gobj);
}

struct drm_gem_object *
amdxdna_gem_prime_import(struct drm_device *dev, struct dma_buf *dma_buf)
{
	struct dma_buf_attachment *attach;
	struct amdxdna_gem_obj *abo;
	struct drm_gem_object *gobj;
	struct sg_table *sgt;
	int ret;

	get_dma_buf(dma_buf);

	attach = dma_buf_attach(dma_buf, dev->dev);
	if (IS_ERR(attach)) {
		ret = PTR_ERR(attach);
		goto put_buf;
	}

	sgt = dma_buf_map_sgt_unlocked(attach, DMA_BIDIRECTIONAL);
	if (IS_ERR(sgt)) {
		ret = PTR_ERR(sgt);
		goto fail_detach;
	}

	gobj = drm_gem_shmem_prime_import_sg_table(dev, attach, sgt);
	if (IS_ERR(gobj)) {
		ret = PTR_ERR(gobj);
		goto fail_unmap;
	}

	abo = to_xdna_obj(gobj);
	abo->attach = attach;
	abo->dma_buf = dma_buf;
	abo->type = AMDXDNA_BO_SHARE;
	gobj->resv = dma_buf->resv;

	return gobj;

fail_unmap:
	dma_buf_unmap_sgt_unlocked(attach, sgt, DMA_BIDIRECTIONAL);
fail_detach:
	dma_buf_detach(dma_buf, attach);
put_buf:
	dma_buf_put(dma_buf);

	return ERR_PTR(ret);
}

static struct amdxdna_gem_obj *
amdxdna_drm_create_share_bo(struct drm_device *dev,
			    struct amdxdna_drm_create_bo *args, struct drm_file *filp)
{
	struct amdxdna_gem_obj *abo;

	if (args->vaddr)
		abo = amdxdna_gem_create_ubuf_object(dev, args, filp);
	else if (amdxdna_use_cma(to_xdna_dev(dev)))
		abo = amdxdna_get_cma_buf(dev, args);
	else if (amdxdna_use_carveout(to_xdna_dev(dev)))
		abo = amdxdna_get_cbuf(dev, args);
	else
		abo = amdxdna_gem_create_shmem_object(dev, args);
	if (IS_ERR(abo))
		return ERR_CAST(abo);

	if (args->type == AMDXDNA_BO_DEV_HEAP) {
		abo->type = AMDXDNA_BO_DEV_HEAP;
		abo->internal = true;
	} else {
		abo->type = AMDXDNA_BO_SHARE;
		abo->internal = args->type == AMDXDNA_BO_CMD;
	}

	return abo;
}

static struct amdxdna_gem_obj *
amdxdna_drm_create_dev_heap_bo(struct drm_device *dev,
			       struct amdxdna_drm_create_bo *args, struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_gem_obj *abo;
	int ret;

	if (!xdna->dev_info->dev_mem_size) {
		XDNA_DBG(xdna, "Device heap is not supported");
		return ERR_PTR(-EOPNOTSUPP);
	}

	WARN_ON(!is_power_of_2(xdna->dev_info->dev_mem_size));
	XDNA_DBG(xdna, "Requested dev heap size 0x%llx", args->size);
	if (!args->size || !IS_ALIGNED(args->size, xdna->dev_info->dev_mem_size)) {
		XDNA_ERR(xdna, "The dev heap size 0x%llx is not multiple of 0x%lx",
			 args->size, xdna->dev_info->dev_mem_size);
		return ERR_PTR(-EINVAL);
	}

	/* HEAP BO is a special case of SHARE BO. */
	abo = amdxdna_drm_create_share_bo(dev, args, filp);
	if (IS_ERR(abo))
		return ERR_CAST(abo);

	/* Set up heap for this client. */
	mutex_lock(&client->mm_lock);

	if (!xdna->dev_info->ops->hwctx_heap_expand &&
	    client->dev_heap_nid > 0) {
		XDNA_ERR(xdna, "Heap expansion is not supported");
		ret = -EOPNOTSUPP;
		goto mm_unlock;
	}

	if (client->total_heap_size + abo->mem.size >
	    xdna->dev_info->dev_heap_max_size) {
		XDNA_ERR(xdna, "Heap size 0x%lx + 0x%lx exceeds max 0x%lx",
			 client->total_heap_size, abo->mem.size,
			 xdna->dev_info->dev_heap_max_size);
		ret = -ENOSPC;
		goto mm_unlock;
	}

	ret = xa_insert(&client->dev_heap_xa, client->dev_heap_nid, abo, GFP_KERNEL);
	if (ret) {
		XDNA_ERR(xdna, "Add heap failed %d", ret);
		goto mm_unlock;
	}

	abo->dev_addr = xdna->dev_info->dev_mem_base + client->total_heap_size;
	client->total_heap_size += abo->mem.size;
	client->dev_heap_nid++;
	drm_gem_object_get(to_gobj(abo));

	mutex_unlock(&client->mm_lock);

	return abo;

mm_unlock:
	mutex_unlock(&client->mm_lock);
	amdxdna_gem_put_obj(abo);
	return ERR_PTR(ret);
}

struct amdxdna_gem_obj *
amdxdna_drm_create_dev_bo(struct drm_device *dev,
			  struct amdxdna_drm_create_bo *args, struct drm_file *filp)
{
	size_t aligned_sz = PAGE_ALIGN(args->size);
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_gem_obj *abo;
	struct drm_gem_object *gobj;
	int ret;

	if (!aligned_sz) {
		XDNA_ERR(xdna, "Invalid BO size 0x%llx", args->size);
		return ERR_PTR(-EINVAL);
	}

	abo = amdxdna_gem_create_obj(dev, aligned_sz);
	if (IS_ERR(abo))
		return abo;
	gobj = to_gobj(abo);
	gobj->funcs = &amdxdna_gem_dev_obj_funcs;
	abo->type = AMDXDNA_BO_DEV;
	abo->internal = true;
	/*
	 * DEV BOs cannot be alive when client is gone, it's OK to
	 * always establish the connection.
	 */
	abo->client = client;

	ret = amdxdna_gem_heap_alloc(abo);
	if (ret) {
		amdxdna_gem_destroy_obj(abo);
		return ERR_PTR(ret);
	}

	drm_gem_private_object_init(dev, gobj, aligned_sz);

	return abo;
}

int amdxdna_drm_create_bo_ioctl(struct drm_device *dev, void *data, struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_drm_create_bo *args = data;
	struct amdxdna_gem_obj *abo;
	int ret = 0;

	if (args->flags)
		return -EINVAL;

	XDNA_DBG(xdna, "BO arg type %d vaddr 0x%llx size 0x%llx flags 0x%llx",
		 args->type, args->vaddr, args->size, args->flags);
	switch (args->type) {
	case AMDXDNA_BO_CMD:
	case AMDXDNA_BO_SHARE:
		abo = amdxdna_drm_create_share_bo(dev, args, filp);
		break;
	case AMDXDNA_BO_DEV_HEAP:
		abo = amdxdna_drm_create_dev_heap_bo(dev, args, filp);
		break;
	case AMDXDNA_BO_DEV:
		abo = amdxdna_drm_create_dev_bo(dev, args, filp);
		if (!IS_ERR(abo)) {
			mutex_lock(&xdna->dev_lock);
			ret = amdxdna_update_heap(client, NULL);
			mutex_unlock(&xdna->dev_lock);
			if (ret)
				goto put_obj;
		}
		break;
	default:
		return -EINVAL;
	}
	if (IS_ERR(abo))
		return PTR_ERR(abo);

	/* Ready to publish object to userspace and count for BO usage. */
	ret = drm_gem_handle_create(filp, to_gobj(abo), &args->handle);
	if (ret) {
		XDNA_ERR(xdna, "Create handle failed");
		goto put_obj;
	}

	XDNA_DBG(xdna, "BO hdl %d type %d userptr 0x%llx xdna_addr 0x%llx size 0x%lx",
		 args->handle, args->type, amdxdna_gem_uva(abo),
		 amdxdna_gem_dev_addr(abo), abo->mem.size);
put_obj:
	if (ret && abo->type == AMDXDNA_BO_DEV)
		amdxdna_gem_heap_free(client, abo);
	/* Dereference object reference. Handle holds it now. */
	amdxdna_gem_put_obj(abo);
	return ret;
}

static int amdxdna_bo_pin(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	int ret;

	if (is_import_bo(abo) || is_private_bo(abo))
		return 0;

	ret = drm_gem_shmem_pin(&abo->base);

	XDNA_DBG(xdna, "BO type %d ret %d", abo->type, ret);
	return ret;
}

static void amdxdna_bo_unpin(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);

	if (is_import_bo(abo) || is_private_bo(abo))
		return;

	drm_gem_shmem_unpin(&abo->base);

	XDNA_DBG(xdna, "BO type %d", abo->type);
}

int amdxdna_gem_pin_nolock(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_gem_obj *heap;
	unsigned long heap_id, last = ULONG_MAX;
	int ret = 0;

	if (abo->type != AMDXDNA_BO_DEV)
		return amdxdna_bo_pin(abo);

	xa_for_each(&abo->heap_xa, heap_id, heap) {
		ret = amdxdna_bo_pin(heap);
		if (ret)
			break;
		last = heap_id;
	}

	if (ret && last != ULONG_MAX) {
		xa_for_each_range(&abo->heap_xa, heap_id, heap, 0, last)
			amdxdna_bo_unpin(heap);
	}

	return ret;
}

int amdxdna_gem_pin(struct amdxdna_gem_obj *abo)
{
	int ret;

	mutex_lock(&abo->lock);
	ret = amdxdna_gem_pin_nolock(abo);
	mutex_unlock(&abo->lock);

	return ret;
}

void amdxdna_gem_unpin(struct amdxdna_gem_obj *abo)
{
	mutex_lock(&abo->lock);
	if (abo->type == AMDXDNA_BO_DEV) {
		struct amdxdna_gem_obj *heap;
		unsigned long heap_id;

		xa_for_each(&abo->heap_xa, heap_id, heap)
			amdxdna_bo_unpin(heap);
	} else {
		amdxdna_bo_unpin(abo);
	}

	mutex_unlock(&abo->lock);
}

struct amdxdna_gem_obj *amdxdna_gem_get_obj(struct amdxdna_client *client,
					    u32 bo_hdl, u8 bo_type)
{
	struct amdxdna_gem_obj *abo;
	struct drm_gem_object *gobj;

	gobj = drm_gem_object_lookup(client->filp, bo_hdl);
	if (!gobj) {
		XDNA_DBG(client->xdna, "Can not find bo %d", bo_hdl);
		return NULL;
	}

	abo = to_xdna_obj(gobj);
	if (bo_type == AMDXDNA_BO_INVALID || abo->type == bo_type)
		return abo;

	amdxdna_gem_put_obj_async(abo);
	return NULL;
}

struct sg_table *amdxdna_gem_get_sgt(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	struct sg_table *sg;
	int ret;

	if (!is_private_bo(abo))
		return drm_gem_shmem_get_pages_sgt(&abo->base);

	if (abo->mem.sgt)
		return abo->mem.sgt;

	if (!abo->mem.nr_pages || abo->mem.nr_pages > UINT_MAX)
		return ERR_PTR(-EINVAL);

	sg = kzalloc_obj(*sg);
	if (!sg)
		return ERR_PTR(-ENOMEM);

	ret = sg_alloc_table_from_pages(sg, abo->mem.pages, abo->mem.nr_pages,
					0, abo->mem.size, GFP_KERNEL);
	if (ret)
		goto free_sg;

	ret = dma_map_sgtable(xdna->ddev.dev, sg, DMA_BIDIRECTIONAL, 0);
	if (ret)
		goto free_sgt;

	abo->mem.sgt = sg;
	return sg;

free_sgt:
	sg_free_table(sg);
free_sg:
	kfree(sg);
	return ERR_PTR(ret);
}

int amdxdna_drm_get_bo_info_ioctl(struct drm_device *dev, void *data, struct drm_file *filp)
{
	struct amdxdna_drm_get_bo_info *args = data;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_gem_obj *abo;
	struct drm_gem_object *gobj;
	int ret = 0;

	if (args->ext || args->ext_flags || args->pad)
		return -EINVAL;

	gobj = drm_gem_object_lookup(filp, args->handle);
	if (!gobj) {
		XDNA_DBG(xdna, "Lookup GEM object %d failed", args->handle);
		return -ENOENT;
	}

	abo = to_xdna_obj(gobj);
	args->vaddr = amdxdna_gem_uva(abo);
	args->xdna_addr = amdxdna_gem_dev_addr(abo);

	if (abo->type != AMDXDNA_BO_DEV)
		args->map_offset = drm_vma_node_offset_addr(&gobj->vma_node);
	else
		args->map_offset = AMDXDNA_INVALID_ADDR;

	XDNA_DBG(xdna, "BO hdl %d map_offset 0x%llx vaddr 0x%llx xdna_addr 0x%llx",
		 args->handle, args->map_offset, args->vaddr, args->xdna_addr);

	amdxdna_gem_put_obj(abo);
	return ret;
}

static int amdxdna_flush_bo(struct amdxdna_gem_obj *abo, u64 offset, u64 size)
{
	unsigned long first, nr_pages;
	void *kva;
	u64 end;

	/* CMA create-BOs are coherent (dma_alloc_coherent); no cache maintenance. */
	if (amdxdna_is_cma_bo(abo))
		return 0;

	if (offset >= abo->mem.size)
		return -EINVAL;

	if (check_add_overflow(offset, size, &end))
		return -EINVAL;

	size = min(abo->mem.size, end) - offset;
	if (!size)
		return 0;

	first = offset >> PAGE_SHIFT;
	nr_pages = (PAGE_ALIGN(offset + size) >> PAGE_SHIFT) - first;

	kva = amdxdna_gem_vmap_try(abo);
	if (!IS_ERR(kva))
		drm_clflush_virt_range(kva + offset, size);
	else if (is_import_bo(abo))
		drm_clflush_sg(abo->base.sgt);
	else if (abo->base.pages)
		drm_clflush_pages(&abo->base.pages[first], nr_pages);
	else if (abo->mem.pages)
		drm_clflush_pages(&abo->mem.pages[first], nr_pages);
	else
		return -EINVAL;

	return 0;
}

/*
 * The sync bo ioctl is to make sure the CPU cache is in sync with memory.
 * This is required because NPU is not cache coherent device. CPU cache
 * flushing/invalidation is expensive so it is best to handle this outside
 * of the command submission path. This ioctl allows explicit cache
 * flushing/invalidation outside of the critical path.
 */
int amdxdna_drm_sync_bo_ioctl(struct drm_device *dev,
			      void *data, struct drm_file *filp)
{
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_drm_sync_bo *args = data;
	struct amdxdna_gem_obj *abo;
	struct drm_gem_object *gobj;
	int ret = 0;

	gobj = drm_gem_object_lookup(filp, args->handle);
	if (!gobj) {
		XDNA_ERR(xdna, "Lookup GEM object failed");
		return -ENOENT;
	}
	abo = to_xdna_obj(gobj);

	if (abo->type == AMDXDNA_BO_DEV) {
		struct amdxdna_gem_obj *heap;
		unsigned long heap_id;
		u64 bo_start = amdxdna_gem_dev_addr(abo);
		u64 flush_start = bo_start + args->offset;
		u64 flush_end = flush_start + args->size;

		xa_for_each(&abo->heap_xa, heap_id, heap) {
			u64 heap_start = amdxdna_gem_dev_addr(heap);
			u64 heap_end = heap_start + heap->mem.size;
			u64 start = max(flush_start, heap_start);
			u64 end = min(flush_end, heap_end);

			if (start >= end)
				continue;

			ret = amdxdna_flush_bo(heap, start - heap_start, end - start);
			if (ret) {
				XDNA_ERR(xdna, "Failed to flush heap %ld ret %d",
					 heap_id, ret);
				goto put_obj;
			}
		}
	} else {
		ret = amdxdna_gem_pin(abo);
		if (ret) {
			XDNA_ERR(xdna, "Pin BO %d failed, ret %d", args->handle, ret);
			goto put_obj;
		}

		ret = amdxdna_flush_bo(abo, args->offset, args->size);
		amdxdna_gem_unpin(abo);

		if (ret) {
			drm_WARN(&xdna->ddev, 1, "Can not get flush memory");
			goto put_obj;
		}
	}

	XDNA_DBG(xdna, "Sync bo %d offset 0x%llx, size 0x%llx\n",
		 args->handle, args->offset, args->size);

	/*
	 * A FROM_DEVICE sync also refreshes a debug BO attached to a context,
	 * where the device supports it. Other BOs have no context to look up.
	 * Devices without debug BO sync report -EOPNOTSUPP; that must not fail
	 * the cache-sync the caller actually asked for.
	 */
	if (abo->assigned_hwctx != AMDXDNA_INVALID_CTX_HANDLE &&
	    args->direction == SYNC_DIRECT_FROM_DEVICE) {
		ret = amdxdna_hwctx_sync_debug_bo(filp->driver_priv, args->handle);
		if (ret == -EOPNOTSUPP)
			ret = 0;
	}

put_obj:
	amdxdna_gem_put_obj(abo);
	return ret;
}

int amdxdna_drm_get_bo_usage(struct drm_device *dev, struct amdxdna_drm_get_array *args)
{
	size_t min_sz = min(args->element_size, sizeof(struct amdxdna_drm_bo_usage));
	char __user *buf = u64_to_user_ptr(args->buffer);
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_client *tmp_client;
	struct amdxdna_drm_bo_usage tmp = {};

	drm_WARN_ON(dev, !mutex_is_locked(&xdna->dev_lock));

	if (args->num_element != 1)
		return -EINVAL;

	if (copy_from_user(&tmp, buf, min_sz))
		return -EFAULT;

	if (!tmp.pid)
		return -EINVAL;

	tmp.total_usage = 0;
	tmp.internal_usage = 0;
	tmp.heap_usage = 0;

	list_for_each_entry(tmp_client, &xdna->client_list, node) {
		if (tmp.pid != tmp_client->pid)
			continue;

		mutex_lock(&tmp_client->mm_lock);
		tmp.total_usage += tmp_client->total_bo_usage;
		tmp.internal_usage += tmp_client->total_int_bo_usage;
		tmp.heap_usage += tmp_client->heap_usage;
		mutex_unlock(&tmp_client->mm_lock);
	}

	if (copy_to_user(buf, &tmp, min_sz))
		return -EFAULT;

	return 0;
}

#ifndef HAVE_7_3_hmm_range_fault_unlocked_timeout
/*
 * hmm_range_fault_unlocked_timeout() is in Linux 7.3 and later. Before, do what
 * it does with hmm_range_fault(): take mmap_lock, and retry while the range is
 * invalidated under the fault, refreshing its notifier sequence, until
 * @timeout jiffies have passed (0: no limit) or a fatal signal is pending.
 *
 * The time limit starts once the first fault returns. From 7.3 a fault that
 * has to wait, for I/O or swap-in, drops mmap_lock, which restarts the limit;
 * hmm_range_fault() before never drops it, so the limit would otherwise count
 * a slow first fault and fail its first retry.
 */
static int hmm_range_fault_unlocked_timeout(struct hmm_range *range,
					    unsigned long timeout)
{
	struct mm_struct *mm = range->notifier->mm;
	unsigned long deadline = 0;
	bool started = false;
	int ret;

	do {
		if (started && timeout && time_after(jiffies, deadline))
			return -EBUSY;
		if (fatal_signal_pending(current))
			return -EINTR;

		range->notifier_seq = mmu_interval_read_begin(range->notifier);
		ret = mmap_read_lock_killable(mm);
		if (ret)
			return ret;
		ret = hmm_range_fault(range);
		mmap_read_unlock(mm);
		if (!started) {
			deadline = jiffies + timeout;
			started = true;
		}
	} while (ret == -EBUSY);

	return ret;
}
#endif

/* Whether @page is mapped in the kernel's direct map, which a flush goes through. */
static bool amdxdna_page_in_direct_map(struct page *page)
{
#ifdef CONFIG_X86
	unsigned int level;
	pte_t *pte;

	if (PageHighMem(page))
		return true;	/* drm_clflush_pages() maps it temporarily */
	pte = lookup_address((unsigned long)page_address(page), &level);
	return pte && (pte_val(*pte) & _PAGE_PRESENT);
#else
	return true;
#endif
}

/*
 * Whether the pages of @range have to be written back from the CPU caches
 * before the device uses them. Only the aie2 parts (AMDXDNA_DEV_TYPE_KMQ) need
 * it, as they do not snoop the CPU caches; they are x86 PCI devices, where
 * drm_clflush_pages() works. aie4 parts and the platform parts (npu12, VE2) do
 * not.
 */
static bool amdxdna_hmm_needs_flush(struct hmm_range *range)
{
	struct amdxdna_umap *mapp = container_of(range->notifier, struct amdxdna_umap, notifier);
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(mapp->abo)->dev);

	return IS_ENABLED(CONFIG_X86) &&
	       xdna->dev_info->device_type == AMDXDNA_DEV_TYPE_KMQ;
}

/*
 * Pages gathered for drm_clflush_pages(), which fences before and after, so
 * that it gets many at once. A read fault of untouched memory maps the zero
 * page, or the subpages of the huge zero page in order, for every page of a
 * range: a page of the folio of the previous one that is among the subpages
 * already gathered in order from the first is skipped, so that each is flushed
 * once. Any other page is gathered, even one seen before.
 */
struct amdxdna_flush_batch {
	struct folio	*last;
	unsigned long	done;	/* subpages 0 to done - 1 of last are gathered */
	unsigned int	n;
	struct page	*pages[32];
};

/* Flush the pages gathered in @b. */
static void amdxdna_flush_batch_end(struct amdxdna_flush_batch *b)
{
	if (b->n)
		drm_clflush_pages(b->pages, b->n);
	b->n = 0;
}

static void amdxdna_flush_batch_add(struct amdxdna_flush_batch *b, struct page *page)
{
	struct folio *folio = page_folio(page);
	unsigned long idx;

	if (folio != b->last) {
		b->last = folio;
		b->done = 0;
	}
	idx = folio_page_idx(folio, page);
	if (idx < b->done)
		return;
	if (idx == b->done)
		b->done++;
	b->pages[b->n++] = page;
	if (b->n == ARRAY_SIZE(b->pages))
		amdxdna_flush_batch_end(b);
}

/*
 * The NPU does not snoop the CPU caches (aie2). Pages hmm_range_fault() has just
 * put in the range may have been written by the kernel with the CPU: zeroed for
 * a new anonymous page, copied to break copy-on-write after fork(), migrated,
 * collapsed into a huge page, or decompressed on swap-in. Their data can still
 * sit in dirty cache lines, so the device would read stale memory, and a later
 * flush by user space would write those lines over the device's results. Write
 * them back before the device uses the pages. User space cannot do it: the
 * pages are replaced behind its back, after its last sync.
 *
 * The pages are the ones hmm_range_fault() stored in @range->hmm_pfns, which
 * holds no reference on them. They stay in the range, and so cannot be freed,
 * only as long as no invalidation runs: amdxdna_hmm_invalidate() takes
 * notifier_lock for writing before any of them is unmapped. So they are
 * flushed with notifier_lock held, for reading is enough, once
 * mmu_interval_read_retry() has shown that the range was not invalidated since
 * the fault.
 *
 * Every invalidation of any range takes notifier_lock for writing, so a long
 * flush would hold up the notifiers of every client, and, while one of them
 * waits for the lock, every submit too. Flush in batches, dropping the lock
 * between them, and check the range again after taking it back: -EAGAIN if it
 * was invalidated meanwhile, for the caller to fault it in again; -EINTR on a
 * fatal signal. A page the range maps over and over, the zero page for one,
 * is flushed once, see struct amdxdna_flush_batch.
 *
 * drm_clflush_pages() writes a page back through the kernel's direct map.
 * Memory that is not in it cannot be flushed that way and would fault in the
 * kernel: fail with -EFAULT instead, as the device cannot use the range
 * unflushed, and user space cannot flush it either. Whether a page is in
 * the direct map depends on the memory of the whole mapping, not on the page:
 * memfd_secret() takes all its pages out of it, and other user memory stays in
 * it while it is mapped. The range was registered within one VMA, and the
 * pieces a split leaves keep its memory, so its first page tells for all of
 * them.
 */
#define AMDXDNA_FLUSH_BATCH	512	/* pages flushed per notifier_lock hold */

static int amdxdna_hmm_flush_range(struct amdxdna_umap *mapp)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(mapp->abo)->dev);
	struct hmm_range *range = &mapp->range;
	unsigned long i, npages = (range->end - range->start) >> PAGE_SHIFT;
	struct amdxdna_flush_batch b = {};
	int ret = 0;

	if (!amdxdna_hmm_needs_flush(range))
		return 0;

	down_read(&xdna->notifier_lock);
	for (i = 0; i < npages; i++) {
		struct page *page;

		if (!(i % AMDXDNA_FLUSH_BATCH)) {
			if (i) {
				/* Flush what is gathered while it is still mapped. */
				amdxdna_flush_batch_end(&b);
				up_read(&xdna->notifier_lock);
				cond_resched();
				if (fatal_signal_pending(current))
					return -EINTR;
				down_read(&xdna->notifier_lock);
			}
			if (mmu_interval_read_retry(range->notifier, range->notifier_seq)) {
				ret = -EAGAIN;
				break;
			}
		}

		/* hmm_range_fault() succeeded with HMM_PFN_REQ_FAULT: every entry is a page. */
		page = hmm_pfn_to_page(range->hmm_pfns[i]);
		if (!i && !amdxdna_page_in_direct_map(page)) {
			ret = -EFAULT;
			break;
		}

		amdxdna_flush_batch_add(&b, page);
	}
	amdxdna_flush_batch_end(&b);
	up_read(&xdna->notifier_lock);

	return ret;
}

/*
 * Pages faulted in per hmm_range_fault() call. Breaking copy-on-write on a
 * page (zero page, fork(), KSM) replaces its PTE, which fires this range's own
 * notifier and makes hmm_range_fault() return -EBUSY; it is retried from the
 * start of its range. hmm_range_fault() faults up to the end of the page table
 * (2 MB) before it checks the notifier, so a large range faulted in one call
 * would be walked again from its start for every 2 MB of such pages; in
 * chunks, only the chunk is walked again.
 */
#define AMDXDNA_HMM_FAULT_PAGES	32

/*
 * Fault the range of @mapp in chunk by chunk. A chunk whose fault is undone by
 * an invalidation, which is one anywhere in the range as the chunks share its
 * notifier, is faulted in again, within HMM_RANGE_DEFAULT_TIMEOUT per call, see
 * amdxdna_hmm_fault_chunk(): a chunk is small, and one retried that long makes
 * no progress, whatever the caller's own limit. Check for a fatal signal
 * between chunks: from Linux 7.3,
 * hmm_range_fault_unlocked_timeout() only looks for one when it has to sleep,
 * waiting for mmap_lock or in a fault, and a large range has many chunks.
 * Called with mapp->lock held, which keeps mapp->range and its hmm_pfns to this
 * caller.
 */
/*
 * hmm_range_fault_unlocked_timeout() calls for one chunk, at most, each with
 * its own time limit, before the chunk is given up on.
 */
#define AMDXDNA_HMM_FAULT_TRIES	3

/*
 * Fault @r in with hmm_range_fault_unlocked_timeout(), and call it again when
 * it runs out of time. Its time limit is meant for a range that keeps being
 * invalidated, but it counts the time its first fault takes too, from Linux
 * 7.3 on, unless the fault drops mmap_lock. A fault can take long without
 * dropping it: breaking copy-on-write fires the range's own notifier, which
 * waits for every job of the client, and mmu_interval_read_begin() waits for
 * an invalidation in progress. The retry that the copy-on-write invalidation
 * itself causes then finds no time left, and a submit failed with -ETIME
 * because of jobs that were merely still running. A new call starts a new
 * limit, and finds in place the pages the first one faulted in. A chunk that
 * keeps being invalidated still gives up, after that many limits.
 */
static int amdxdna_hmm_fault_chunk(struct hmm_range *r, unsigned long timeout)
{
	int i, ret;

	for (i = 0; i < AMDXDNA_HMM_FAULT_TRIES; i++) {
		if (i && fatal_signal_pending(current))
			return -EINTR;
		ret = hmm_range_fault_unlocked_timeout(r, timeout);
		if (ret != -EBUSY)
			break;
	}

	return ret;
}

static int amdxdna_hmm_fault_chunks(struct amdxdna_umap *mapp)
{
	unsigned long timeout = msecs_to_jiffies(HMM_RANGE_DEFAULT_TIMEOUT);
	unsigned long start = mapp->range.start, end = mapp->range.end;
	struct hmm_range r = {
		.notifier = &mapp->notifier,
		.default_flags = mapp->range.default_flags,
	};
	unsigned long addr;
	int ret;

	for (addr = start; addr < end; addr = r.end) {
		if (fatal_signal_pending(current))
			return -EINTR;
		r.start = addr;
		r.end = min(addr + (AMDXDNA_HMM_FAULT_PAGES << PAGE_SHIFT), end);
		r.hmm_pfns = mapp->range.hmm_pfns + ((addr - start) >> PAGE_SHIFT);
		ret = amdxdna_hmm_fault_chunk(&r, timeout);
		if (ret)
			return ret;
	}

	return 0;
}

/*
 * Fault the invalid ranges of @abo in, and write back the CPU caches of their
 * pages. @timeout (jiffies, 0 for no limit) bounds the passes over a range that
 * start over because the range changed after its fault: -ETIME once the range
 * has started over AMDXDNA_POPULATE_RETRIES times after the first and @timeout
 * has passed since the first. Not the faulting itself, which may take long for
 * a large range; each chunk of a pass retries within HMM_RANGE_DEFAULT_TIMEOUT,
 * see amdxdna_hmm_fault_chunk(). A fatal signal ends the wait with -EINTR
 * either way.
 */
/*
 * Passes over a range that start over, after the first, before @timeout can
 * end them: a pass over a large range, faulting it in and flushing it, can
 * take longer than @timeout by itself, and must not use it all up.
 */
#define AMDXDNA_POPULATE_RETRIES	4

static int amdxdna_populate_range(struct amdxdna_gem_obj *abo, unsigned long timeout)
{
	struct amdxdna_dev *xdna = to_xdna_dev(to_gobj(abo)->dev);
	unsigned long retry_deadline = 0;
	unsigned int retries = 0;
	struct amdxdna_umap *mapp;
	struct mm_struct *mm;
	bool found;
	int ret;

again:
	found = false;
	down_write(&xdna->notifier_lock);
	list_for_each_entry(mapp, &abo->mem.umap_list, node) {
		if (mapp->invalid && !mapp->unmapped && kref_get_unless_zero(&mapp->refcnt)) {
			found = true;
			break;
		}
	}

	if (!found) {
		abo->mem.map_invalid = false;
		up_write(&xdna->notifier_lock);
		return 0;
	}

	up_write(&xdna->notifier_lock);

	mm = mapp->notifier.mm;
	if (!mmget_not_zero(mm)) {
		amdxdna_umap_put(mapp);
		return -EFAULT;
	}

	ret = mutex_lock_killable(&mapp->lock);
	if (ret)
		goto put_mm;

	/* Another caller may have faulted the range in while we waited. */
	down_read(&xdna->notifier_lock);
	found = mapp->invalid && !mapp->unmapped;
	up_read(&xdna->notifier_lock);
	if (!found) {
		mutex_unlock(&mapp->lock);
		amdxdna_umap_put(mapp);
		mmput(mm);
		goto again;
	}

	/*
	 * Sequence of the whole range, checked under notifier_lock once all
	 * chunks are in, before the range is flushed and marked valid: an
	 * invalidation anywhere in the range during the pass makes the check
	 * fail, and the range is faulted in again. Copy-on-write broken by the
	 * first pass fails the check once; the second pass finds every page
	 * private and writable, so it replaces nothing.
	 */
	mapp->range.notifier_seq = mmu_interval_read_begin(&mapp->notifier);
	ret = amdxdna_hmm_fault_chunks(mapp);
	if (ret) {
		mutex_unlock(&mapp->lock);
		goto put_mm;
	}

	/*
	 * mmu_interval_read_retry() returns true if the notifier sequence
	 * advanced since mmu_interval_read_begin() — i.e. another invalidation
	 * fired while we were faulting pages in. In that case we retry.
	 *
	 * Critically, while amdxdna_hmm_invalidate() is still active (between
	 * mmu_interval_set_seq() and its return), the notifier sequence is
	 * always "open", so mmu_interval_read_retry() always returns true here.
	 * This means any concurrent submit that reaches amdxdna_populate_range()
	 * during an active invalidation cannot complete range population — it
	 * keeps retrying until the notifier returns. New jobs therefore cannot
	 * be pushed to the device while the mapping is being torn down, and the
	 * notifier waits only for the job attempts already in the hmm_ctx resv
	 * at the time of invalidation. An MMU_NOTIFY_UNMAP invalidation does not
	 * drain: the application unmapped the range itself, and such a range is
	 * marked unmapped and never repopulated here.
	 *
	 * amdxdna_hmm_flush_range() flushes the pages in batches, each with
	 * notifier_lock held for reading, which is enough to keep an
	 * invalidation away from them, and checks the range at each. Then
	 * check it again with notifier_lock held for writing before marking it
	 * valid: an invalidation that ran in between changed the pages after
	 * they were flushed.
	 */
	ret = amdxdna_hmm_flush_range(mapp);
	if (ret == -EAGAIN)
		goto retry;
	if (ret) {
		mutex_unlock(&mapp->lock);
		goto put_mm;
	}

	down_write(&xdna->notifier_lock);
	if (mmu_interval_read_retry(&mapp->notifier, mapp->range.notifier_seq)) {
		up_write(&xdna->notifier_lock);
		goto retry;
	}
	mapp->invalid = false;
	up_write(&xdna->notifier_lock);
	mutex_unlock(&mapp->lock);
	amdxdna_umap_put(mapp);
	mmput(mm);
	goto again;

retry:
	mutex_unlock(&mapp->lock);
	amdxdna_umap_put(mapp);
	mmput(mm);
	if (fatal_signal_pending(current))
		return -EINTR;
	if (timeout) {
		if (!retry_deadline)
			retry_deadline = jiffies + timeout;
		else if (++retries >= AMDXDNA_POPULATE_RETRIES &&
			 time_after(jiffies, retry_deadline))
			return -ETIME;
	}
	goto again;

put_mm:
	amdxdna_umap_put(mapp);
	mmput(mm);
	/* hmm_range_fault_unlocked_timeout() gives -EBUSY when out of time. */
	return ret == -EBUSY ? -ETIME : ret;
}

int amdxdna_client_populate_ranges(struct amdxdna_client *client)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_gem_obj *abo;
	int ret = 0;

	while (true) {
		/* Flushing a range can take long: do not keep a dying task. */
		if (fatal_signal_pending(current))
			return -EINTR;

		down_write(&xdna->notifier_lock);
		abo = list_first_entry_or_null(&client->hmm_ctx->bo_invalid_list,
					       struct amdxdna_gem_obj, node);
		if (abo && !kref_get_unless_zero(&to_gobj(abo)->refcount)) {
			/* BO is being freed — remove it and retry. */
			list_del_init(&abo->node);
			up_write(&xdna->notifier_lock);
			continue;
		}
		up_write(&xdna->notifier_lock);

		if (!abo)
			break;

		ret = amdxdna_populate_range(abo, msecs_to_jiffies(HMM_RANGE_DEFAULT_TIMEOUT));
		if (!ret) {
			down_write(&xdna->notifier_lock);
			/* Re-check: notifier may have re-fired and re-added the
			 * BO to the list while the lock was dropped.
			 */
			if (!abo->mem.map_invalid && !list_empty(&abo->node))
				list_del_init(&abo->node);
			up_write(&xdna->notifier_lock);
		}
		amdxdna_gem_put_obj_async(abo);
		if (ret)
			break;
	}

	return ret;
}
