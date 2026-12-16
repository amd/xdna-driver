/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2024-2026, Advanced Micro Devices, Inc.
 */

#ifndef _AMDXDNA_GEM_H_
#define _AMDXDNA_GEM_H_

#include <drm/drm_gem_shmem_helper.h>
#include <linux/dma-resv.h>
#include <linux/hmm.h>
#include <linux/iova.h>
#include "amdxdna_drv.h"

/*
 * Per-client HMM invalidation state that BOs refer to. A BO opened by the
 * client holds a reference until it is freed, so this outlives the client
 * when its BOs do.
 */
struct amdxdna_hmm_ctx {
	struct kref			refcnt;
	struct list_head		bo_invalid_list; /* protected by xdna->notifier_lock */
	/* The fence of every started job attempt of the client, as BOOKKEEP. */
	struct dma_resv			resv;
};

struct amdxdna_umap {
	struct mmu_interval_notifier	notifier;
	struct hmm_range		range;
	struct amdxdna_gem_obj		*abo;
	struct list_head		node;
	struct kref			refcnt;
	bool				invalid;
	bool				unmapped;
	struct mutex			lock; /* protect range */
};

struct amdxdna_mem {
	void				*kva;
	u64				dma_addr;
	size_t				size;
	struct list_head		umap_list;
	bool				map_invalid;
	/*
	 * Cache the first mmap uva as PASID addr, which can be accessed by driver
	 * without taking notifier_lock.
	 */
	u64				uva;
	/* Table of a carveout BO, or of a user pointer BO pinned without PASID */
	struct sg_table			*sgt;
	/*
	 * Pages of a user pointer BO pinned long-term, a DEV_HEAP or CMD one for
	 * its kernel mapping and any one without PASID, and the mm they are
	 * charged to (RLIMIT_MEMLOCK), see amdxdna_ubuf_pin(). Unpinned and
	 * uncharged when the BO is freed.
	 */
	struct page			**pages;
	unsigned long			nr_pages;
	/*
	 * Pages borrowed from a Xen foreign (privcmd) mapping's page array, not
	 * pinned; they must not be unpinned on free. Not set while Xen foreign
	 * mappings are not supported as user pointer BOs.
	 */
	bool				foreign;
	struct mm_struct		*mm;
};

struct amdxdna_gem_obj {
	struct drm_gem_shmem_object	base;
	struct amdxdna_client		*client;
	/* Owner's hmm_ctx, set on open under xdna->notifier_lock, kept until free. */
	struct amdxdna_hmm_ctx		*hmm_ctx;
	u8				type;
	bool				pinned;
	struct mutex			lock; /* Protects: pinned, mem.kva, opened */
	struct amdxdna_mem		mem;
	/* Set by the first successful open and never cleared: no reopen. */
	bool				opened;
	struct work_struct		hmm_unreg_work;

	/* Below members are initialized when needed */
	struct drm_mm_node		mm_node; /* For AMDXDNA_BO_DEV */
	struct xarray			heap_xa;
	u64				dev_addr; /* For heap bo */
	u32				assigned_hwctx;
	struct dma_buf			*dma_buf;
	struct dma_buf_attachment	*attach;
	/* dma_alloc_coherent() cookie for the CMA backing (amdxdna_cma_buf.c). */
	dma_addr_t			cma_dma_addr;

	/* True, if BO is managed by XRT, not application */
	bool				internal;
	/* True, if BO is not shmem bo */
	bool				private_buffer;
	bool				readonly;

	struct list_head		node;

	/* Async BO free support for callers holding dev_lock. */
	atomic_t			pending_free_cnt;
	struct work_struct		free_work;
};

#define to_gobj(obj)    (&(obj)->base.base)
#define is_import_bo(obj) ((obj)->attach)
#define is_private_bo(obj) ((obj)->private_buffer)

static inline struct amdxdna_gem_obj *to_xdna_obj(struct drm_gem_object *gobj)
{
	return container_of(gobj, struct amdxdna_gem_obj, base.base);
}

int amdxdna_bo_free_wq_init(void);
void amdxdna_bo_free_wq_fini(void);

struct amdxdna_gem_obj *amdxdna_gem_get_obj(struct amdxdna_client *client,
					    u32 bo_hdl, u8 bo_type);
/*
 * Must be used instead of amdxdna_gem_put_obj() when dev_lock is held.
 * Using the non-async variant with dev_lock held can deadlock through the
 * HMM notifier removal path.
 */
void amdxdna_gem_put_obj_async(struct amdxdna_gem_obj *abo);
static inline void amdxdna_gem_put_obj(struct amdxdna_gem_obj *abo)
{
	if (!abo)
		return;

	drm_gem_object_put(to_gobj(abo));
}

/*
 * Obtain the user virtual address for accessing the BO.
 * It can be used for device to access the BO when PASID is enabled.
 */
static inline u64 amdxdna_gem_uva(struct amdxdna_gem_obj *abo)
{
	return abo->mem.uva;
}

void *amdxdna_gem_vmap(struct amdxdna_gem_obj *abo);
void *amdxdna_gem_vmap_existing(struct amdxdna_gem_obj *abo);
u64 amdxdna_gem_dev_addr(struct amdxdna_gem_obj *abo);

static inline u64 amdxdna_dev_bo_offset(struct amdxdna_gem_obj *abo)
{
	return amdxdna_gem_dev_addr(abo) - to_xdna_dev(to_gobj(abo)->dev)->dev_info->dev_mem_base;
}

static inline u64 amdxdna_obj_dma_addr(struct amdxdna_gem_obj *abo)
{
	/*
	 * amdxdna_gem_obj_open() calls amdxdna_dma_map_bo() only when PASID is
	 * off, leaving mem.dma_addr at AMDXDNA_INVALID_ADDR when PASID is on.
	 * Avoid dereferencing abo->client, which is cleared to NULL by
	 * amdxdna_gem_obj_close() while internal kernel references remain.
	 */
	return (abo->mem.dma_addr != AMDXDNA_INVALID_ADDR) ?
		abo->mem.dma_addr : amdxdna_gem_uva(abo);
}

void amdxdna_umap_put(struct amdxdna_umap *mapp);
void amdxdna_gem_heap_free(struct amdxdna_client *client, struct amdxdna_gem_obj *abo);

struct drm_gem_object *
amdxdna_gem_create_shmem_object_cb(struct drm_device *dev, size_t size);
struct drm_gem_object *
amdxdna_gem_prime_import(struct drm_device *dev, struct dma_buf *dma_buf);
struct amdxdna_gem_obj *
amdxdna_drm_create_dev_bo(struct drm_device *dev,
			  struct amdxdna_drm_create_bo *args, struct drm_file *filp);
struct amdxdna_gem_obj *
amdxdna_gem_create_obj(struct drm_device *dev, size_t size);
void amdxdna_gem_destroy_obj(struct amdxdna_gem_obj *abo);
void amdxdna_hmm_unreg_umaps(struct amdxdna_gem_obj *abo, bool force);
struct sg_table *amdxdna_gem_get_sgt(struct amdxdna_gem_obj *abo);

int amdxdna_gem_pin_nolock(struct amdxdna_gem_obj *abo);
int amdxdna_gem_pin(struct amdxdna_gem_obj *abo);
void amdxdna_gem_unpin(struct amdxdna_gem_obj *abo);
int amdxdna_gem_obj_open(struct drm_gem_object *gobj, struct drm_file *filp);
void amdxdna_gem_obj_close(struct drm_gem_object *gobj, struct drm_file *filp);
int amdxdna_hmm_register(struct amdxdna_gem_obj *abo,
			 struct mm_struct *mm,
			 unsigned long addr, unsigned long len, bool writable);
void amdxdna_mark_map_invalid(struct amdxdna_gem_obj *abo);
void amdxdna_hmm_unregister(struct amdxdna_gem_obj *abo,
			    struct mm_struct *mm,
			    unsigned long addr, unsigned long len);
int amdxdna_client_populate_ranges(struct amdxdna_client *client);
struct amdxdna_hmm_ctx *amdxdna_hmm_ctx_create(void);
void amdxdna_hmm_ctx_put(struct amdxdna_hmm_ctx *ctx);

int amdxdna_drm_create_bo_ioctl(struct drm_device *dev, void *data, struct drm_file *filp);
int amdxdna_drm_get_bo_info_ioctl(struct drm_device *dev, void *data, struct drm_file *filp);
int amdxdna_drm_sync_bo_ioctl(struct drm_device *dev, void *data, struct drm_file *filp);
int amdxdna_drm_get_bo_usage(struct drm_device *dev, struct amdxdna_drm_get_array *args);

#endif /* _AMDXDNA_GEM_H_ */
