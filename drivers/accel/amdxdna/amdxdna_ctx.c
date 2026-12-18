// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2022-2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_device.h>
#include <drm/drm_drv.h>
#include <drm/drm_file.h>
#include <drm/drm_gem.h>
#include <drm/drm_gem_shmem_helper.h>
#include <drm/drm_print.h>
#include <linux/capability.h>
#include <linux/dma-fence.h>
#include <linux/xarray.h>

#define CREATE_TRACE_POINTS
#include "trace/events/amdxdna.h"

#include "amdxdna_coredump.h"
#include "amdxdna_ctx.h"
#include "amdxdna_gem.h"
#include "amdxdna_drv.h"
#include "amdxdna_pm.h"

static void amdxdna_hwctx_release_expanded_heap(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_gem_obj *heap;
	unsigned long heap_id;

	mutex_lock(&client->mm_lock);
	if (hwctx->last_attached_heap) {
		xa_for_each_range(&client->dev_heap_xa, heap_id, heap, 1,
				  hwctx->last_attached_heap) {
			amdxdna_gem_unpin(heap);
			amdxdna_gem_put_obj_async(heap);
		}
	}
	mutex_unlock(&client->mm_lock);
}

static void amdxdna_hwctx_destroy_rcu(struct amdxdna_hwctx *hwctx,
				      struct srcu_struct *ss)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;

	/*
	 * Caller holds dev_lock and has erased the hwctx, so TDR and the AIE4
	 * context reset can no longer find it. Fail all its jobs before waiting
	 * for SRCU readers, which may be waiting on one of them. dev_lock is
	 * dropped while waiting so recovery of other hwctxs, which a reader may
	 * wait on as well, can still run.
	 */
	if (xdna->dev_info->ops->hwctx_abort)
		xdna->dev_info->ops->hwctx_abort(hwctx);

	mutex_unlock(&xdna->dev_lock);
	synchronize_srcu(ss);
	mutex_lock(&xdna->dev_lock);

	/*
	 * At this point, no new command can be submitted and no submitted one
	 * is still pending.
	 */
	if (xdna->dev_info->ops->hwctx_fini)
		xdna->dev_info->ops->hwctx_fini(hwctx);

	amdxdna_hwctx_release_expanded_heap(hwctx);
	amdxdna_coredump_release(hwctx);
	kfree(hwctx->name);
	mutex_destroy(&hwctx->io_lock);
	kfree(hwctx);
}

/*
 * Walks @client's hwctxs invoking @walk. If @filter is set, @walk runs on
 * every matching hwctx (not just the first); returns -ENOENT if none matched.
 * Otherwise @walk runs on every hwctx. In both modes it halts on the first
 * non-zero @walk return.
 */
int amdxdna_hwctx_walk(struct amdxdna_client *client, void *arg,
		       bool (*filter)(struct amdxdna_hwctx *hwctx, void *arg),
		       int (*walk)(struct amdxdna_hwctx *hwctx, void *arg))
{
	int ret = filter ? -ENOENT : 0;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_id;
	int idx;

	idx = srcu_read_lock(&client->hwctx_srcu);
	amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
		if (filter && !filter(hwctx, arg))
			continue;
		if (walk)
			ret = walk(hwctx, arg);
		else
			ret = 0;
		if (ret)
			break;
	}
	srcu_read_unlock(&client->hwctx_srcu, idx);

	return ret;
}

bool amdxdna_hwctx_match(struct amdxdna_hwctx *hwctx, void *arg)
{
	struct amdxdna_hwctx_key *key = arg;

	return hwctx->client->pid == key->pid && hwctx->id == key->ctx_id;
}

void *amdxdna_cmd_get_payload(struct amdxdna_gem_obj *abo, u32 *size)
{
	struct amdxdna_cmd *cmd = amdxdna_gem_vmap(abo);
	u32 num_masks, count;

	if (!cmd)
		return NULL;

	if (amdxdna_cmd_get_op(abo) == ERT_CMD_CHAIN)
		num_masks = 0;
	else
		num_masks = 1 + FIELD_GET(AMDXDNA_CMD_EXTRA_CU_MASK, cmd->header);

	if (size) {
		count = FIELD_GET(AMDXDNA_CMD_COUNT, cmd->header);
		if (unlikely(count <= num_masks ||
			     count * sizeof(u32) +
			     offsetof(struct amdxdna_cmd, data[0]) >
			     abo->mem.size)) {
			*size = 0;
			return NULL;
		}
		*size = (count - num_masks) * sizeof(u32);
	}
	return &cmd->data[num_masks];
}

u32 amdxdna_cmd_get_cu_idx(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_cmd *cmd = amdxdna_gem_vmap(abo);
	u32 num_masks, i;
	u32 *cu_mask;

	if (!cmd)
		return INVALID_CU_IDX;

	if (amdxdna_cmd_get_op(abo) == ERT_CMD_CHAIN)
		return INVALID_CU_IDX;

	num_masks = 1 + FIELD_GET(AMDXDNA_CMD_EXTRA_CU_MASK, cmd->header);
	cu_mask = cmd->data;
	for (i = 0; i < num_masks; i++) {
		if (cu_mask[i])
			return ffs(cu_mask[i]) - 1;
	}

	return INVALID_CU_IDX;
}

int amdxdna_cmd_set_error(struct amdxdna_gem_obj *abo,
			  struct amdxdna_sched_job *job, u32 cmd_idx,
			  enum ert_cmd_state error_state,
			  void *err_data, size_t size)
{
	struct amdxdna_cmd_chain *cc;
	struct amdxdna_cmd *cmd;

	/*
	 * The command BO and a chain's sub-command BOs are held and mapped since
	 * submission (see amdxdna_cmd_bos_map()), so their mappings exist. Never
	 * create one here: the mailbox response callbacks and recovery calling
	 * this must not do a memory allocation.
	 */
	cmd = amdxdna_gem_vmap_existing(abo);
	if (!cmd)
		return -EINVAL;

	cmd->header &= ~AMDXDNA_CMD_STATE;
	cmd->header |= FIELD_PREP(AMDXDNA_CMD_STATE, error_state);

	if (job->chain_cnt) {
		cc = amdxdna_cmd_get_payload(abo, NULL);
		cc->error_index = (cmd_idx < job->chain_cnt) ? cmd_idx : 0;
		abo = job->chain_bos[0];
		cmd = amdxdna_gem_vmap_existing(abo);
		if (!cmd)
			return -EINVAL;
	}

	memset(cmd->data, 0xff, abo->mem.size - sizeof(*cmd));
	if (err_data)
		memcpy(cmd->data, err_data, min(size, abo->mem.size - sizeof(*cmd)));

	return 0;
}

#define AMDXDNA_MIN_HWCTX_ID	(AMDXDNA_INVALID_CTX_HANDLE + 1)

/*
 * Allocate a device-wide-unique hwctx ID cyclically.
 *
 * The ID must be unique across the whole device (not just per client) so a
 * context is identified unambiguously even when one process opens the device
 * more than once. Allocation is therefore done from a device-wide IDA, while
 * the id->hwctx map stays per-client (amdxdna_client.hwctx_xa) so lookups only
 * ever see the caller's own contexts.
 *
 * The allocation must be cyclic. IDA has no cyclic variant (only xa_alloc_cyclic
 * does), so keep an explicit @next_hwctxid cursor and search [cursor, MAX] then
 * wrap to [MIN, MAX]. Cyclic (rather than IDA's default lowest-free) is required
 * because the virtio-gpu guest shim derives its ring index from this ID by
 * modulo and virtio-gpu exposes only 64 rings: not reusing a just-freed ID keeps
 * a new context off a ring slot whose previous owner may not be fully torn down
 * yet. The IDA has its own internal lock; @next_hwctxid is serialized by
 * dev_lock, which the only caller (create) holds.
 */
static int amdxdna_hwctx_id_alloc(struct amdxdna_dev *xdna)
{
	int id;

	if (xdna->next_hwctxid < AMDXDNA_MIN_HWCTX_ID)
		xdna->next_hwctxid = AMDXDNA_MIN_HWCTX_ID;

	id = ida_alloc_range(&xdna->hwctx_ida, xdna->next_hwctxid,
			     MAX_HWCTX_ID, GFP_KERNEL);
	if (id == -ENOSPC)
		id = ida_alloc_range(&xdna->hwctx_ida, AMDXDNA_MIN_HWCTX_ID,
				     MAX_HWCTX_ID, GFP_KERNEL);
	if (id >= 0)
		xdna->next_hwctxid = (id >= MAX_HWCTX_ID) ?
			AMDXDNA_MIN_HWCTX_ID : id + 1;

	return id;
}

struct amdxdna_fence {
	struct dma_fence	base;
	spinlock_t		lock; /* for base */
	struct device		*dev;
};

static const char *amdxdna_fence_get_driver_name(struct dma_fence *fence)
{
	return KBUILD_MODNAME;
}

static const char *amdxdna_fence_get_timeline_name(struct dma_fence *fence)
{
	struct amdxdna_fence *xdna_fence = container_of(fence, struct amdxdna_fence, base);

	return dev_name(xdna_fence->dev);
}

static const struct dma_fence_ops amdxdna_fence_ops = {
	.get_driver_name = amdxdna_fence_get_driver_name,
	.get_timeline_name = amdxdna_fence_get_timeline_name,
};

static struct dma_fence *amdxdna_fence_create(struct amdxdna_dev *xdna)
{
	struct amdxdna_fence *fence;

	fence = kzalloc_obj(*fence);
	if (!fence)
		return NULL;

	fence->dev = xdna->ddev.dev;
	spin_lock_init(&fence->lock);
	dma_fence_init(&fence->base, &amdxdna_fence_ops, &fence->lock,
		       dma_fence_context_alloc(1), 0, 0);
	return &fence->base;
}

/*
 * Start a submission attempt of @job on its context: fault the ranges of the
 * client's invalidated BOs back in, then count the attempt and add the job's
 * fence to the client's hmm_ctx resv, under notifier_lock, so that an
 * invalidation either is faulted back in here or waits for the fence. Returns
 * with no lock held and the attempt started, or an error with nothing started.
 * The caller then publishes the job under its own lock, or ends the attempt
 * with amdxdna_job_end() or amdxdna_job_restart().
 *
 * The resv is locked before notifier_lock, which reclaim takes, and a fence
 * slot is reserved there, as that allocates memory. It is not held while the
 * ranges are faulted in, which takes mmap_lock. Nothing the notifier waits for
 * takes the resv lock: the notifier waits on the fences without it, and they
 * are signaled without it.
 */
int amdxdna_job_start(struct amdxdna_sched_job *job)
{
	struct amdxdna_client *client = job->hwctx->client;
	struct amdxdna_hmm_ctx *ctx = client->hmm_ctx;
	struct amdxdna_hwctx *hwctx = job->hwctx;
	struct amdxdna_dev *xdna = client->xdna;
	int ret;

	while (true) {
		/* Nothing is started yet: restart the ioctl on a signal. */
		if (dma_resv_lock_interruptible(&ctx->resv, NULL))
			return -ERESTARTSYS;

		ret = dma_resv_reserve_fences(&ctx->resv, 1);
		if (ret) {
			dma_resv_unlock(&ctx->resv);
			return ret;
		}

		down_read(&xdna->notifier_lock);
		if (list_empty(&ctx->bo_invalid_list))
			break;
		up_read(&xdna->notifier_lock);
		dma_resv_unlock(&ctx->resv);

		ret = amdxdna_client_populate_ranges(client);
		if (ret) {
			XDNA_ERR(xdna, "Populate ranges failed, ret %d", ret);
			return ret;
		}
	}
	dma_resv_add_fence(&ctx->resv, job->fence, DMA_RESV_USAGE_BOOKKEEP);
	atomic64_inc(&hwctx->job_submit_cnt);
	atomic_inc(&xdna->job_inflight);
	job->submitted = true;
	up_read(&xdna->notifier_lock);
	dma_resv_unlock(&ctx->resv);

	return 0;
}

/*
 * End the attempt of @job started by amdxdna_job_start(), whether the job
 * completed, failed or never reached the hardware: signal its fence with
 * @error, 0 for success, drop the job's reference to it, and count the end.
 */
void amdxdna_job_end(struct amdxdna_sched_job *job, int error)
{
	struct amdxdna_hwctx *hwctx = job->hwctx;

	if (error)
		dma_fence_set_error(job->fence, error);
	dma_fence_signal(job->fence);
	dma_fence_put(job->fence);
	job->fence = NULL;
	job->submitted = false;
	/* Pairs with the acquire in amdxdna_hwctx_jobs_drained(). */
	smp_mb__before_atomic();
	atomic64_inc(&hwctx->job_end_cnt);
	atomic_dec(&hwctx->client->xdna->job_inflight);
	wake_up(&hwctx->job_end_wq);
}

/*
 * Cancel a started attempt of @job that reached no hardware, so that the job
 * can be started again: end the attempt, which signals its fence with
 * -ECANCELED, and give the job a new fence, as a fence is signaled only once.
 * The new fence is allocated after the old one is signaled, so that reclaim
 * does not wait on it. On failure the job has no fence and its submission
 * must fail.
 */
int amdxdna_job_restart(struct amdxdna_sched_job *job)
{
	amdxdna_job_end(job, -ECANCELED);
	job->fence = amdxdna_fence_create(job->hwctx->client->xdna);
	return job->fence ? 0 : -ENOMEM;
}

/*
 * This should be called in close() and remove(). DO NOT call in other syscalls.
 * This guarantee that when hwctx and resources will be released, if user
 * doesn't call amdxdna_drm_destroy_hwctx_ioctl.
 */
void amdxdna_hwctx_remove_all(struct amdxdna_client *client)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_id;

	amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
		u32 id = hwctx->id;

		XDNA_DBG(xdna, "PID %d close HW context %d", client->pid, id);
		xa_erase(&client->hwctx_xa, id);
		amdxdna_hwctx_destroy_rcu(hwctx, &client->hwctx_srcu);
		ida_free(&xdna->hwctx_ida, id);
	}
}

int amdxdna_drm_create_hwctx_ioctl(struct drm_device *dev, void *data, struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_drm_create_hwctx *args = data;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_hwctx *hwctx;
	int ret, idx;

	if (args->ext || args->ext_flags)
		return -EINVAL;

	if (!xdna->dev_info->ops->hwctx_init)
		return -EOPNOTSUPP;

	hwctx = kzalloc_obj(*hwctx);
	if (!hwctx)
		return -ENOMEM;

	if (copy_from_user(&hwctx->qos, u64_to_user_ptr(args->qos_p), sizeof(hwctx->qos))) {
		XDNA_ERR(xdna, "Access QoS info failed");
		kfree(hwctx);
		return -EFAULT;
	}

	/* Reserve real-time priority for privileged callers */
	if (hwctx->qos.priority == AMDXDNA_QOS_REALTIME_PRIORITY &&
	    !capable(CAP_SYS_NICE)) {
		XDNA_DBG(xdna, "Real-time priority needs CAP_SYS_NICE");
		kfree(hwctx);
		return -EPERM;
	}

	hwctx->client = client;
	hwctx->fw_ctx_id = -1;
	hwctx->num_tiles = args->num_tiles;
	hwctx->umq_bo_hdl = args->umq_bo;
	hwctx->doorbell_offset = AMDXDNA_INVALID_DOORBELL_OFFSET;
	hwctx->mem_size = args->mem_size;
	hwctx->max_opc = args->max_opc;

	mutex_init(&hwctx->io_lock);

	guard(mutex)(&xdna->dev_lock);

	if (!drm_dev_enter(dev, &idx)) {
		ret = -ENODEV;
		goto free_hwctx;
	}

	ret = xdna->dev_info->ops->hwctx_init(hwctx);
	if (ret) {
		XDNA_ERR(xdna, "Init hwctx failed, ret %d", ret);
		goto release_expanded_heap;
	}

	/* While auto coredump is on, recovery needs a buffer to save a dump in. */
	if (xdna->auto_coredump) {
		ret = amdxdna_coredump_prepare(hwctx);
		if (ret) {
			XDNA_ERR(xdna, "Allocate core dump buffer failed, ret %d", ret);
			goto fini_hwctx;
		}
	}

	hwctx->name = kasprintf(GFP_KERNEL, "hwctx.%d.%d", client->pid, hwctx->fw_ctx_id);
	if (!hwctx->name) {
		ret = -ENOMEM;
		goto fini_hwctx;
	}

	ret = amdxdna_hwctx_id_alloc(xdna);
	if (ret < 0) {
		XDNA_ERR(xdna, "Allocate hwctx ID failed, ret %d", ret);
		goto free_name;
	}
	hwctx->id = ret;

	atomic64_set(&hwctx->job_submit_cnt, 0);
	atomic64_set(&hwctx->job_end_cnt, 0);
	init_waitqueue_head(&hwctx->job_end_wq);

	/* Publish into the per-client map; submit/wait/etc. look up here. */
	ret = xa_err(xa_store(&client->hwctx_xa, hwctx->id, hwctx, GFP_KERNEL));
	if (ret) {
		XDNA_ERR(xdna, "Store hwctx %d failed, ret %d", hwctx->id, ret);
		goto free_id;
	}

	args->handle = hwctx->id;
	args->syncobj_handle = hwctx->syncobj_hdl;
	args->umq_doorbell = hwctx->doorbell_offset;
	XDNA_DBG(xdna, "PID %d create HW context %d, ret %d", client->pid, args->handle, ret);
	drm_dev_exit(idx);
	return 0;

free_id:
	ida_free(&xdna->hwctx_ida, hwctx->id);
free_name:
	kfree(hwctx->name);
fini_hwctx:
	amdxdna_coredump_release(hwctx);
	xdna->dev_info->ops->hwctx_fini(hwctx);
release_expanded_heap:
	amdxdna_hwctx_release_expanded_heap(hwctx);
	drm_dev_exit(idx);
free_hwctx:
	mutex_destroy(&hwctx->io_lock);
	kfree(hwctx);
	return ret;
}

int amdxdna_drm_destroy_hwctx_ioctl(struct drm_device *dev, void *data, struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_drm_destroy_hwctx *args = data;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_hwctx *hwctx;
	int ret = 0, idx;

	if (XDNA_MBZ_DBG(xdna, &args->pad, sizeof(args->pad)))
		return -EINVAL;

	if (!drm_dev_enter(dev, &idx))
		return -ENODEV;

	mutex_lock(&xdna->client_lock);
	mutex_lock(&xdna->dev_lock);
	hwctx = xa_erase(&client->hwctx_xa, args->handle);
	if (!hwctx) {
		ret = -EINVAL;
		XDNA_DBG(xdna, "PID %d HW context %d not exist",
			 client->pid, args->handle);
		goto out;
	}

	/*
	 * amdxdna_hwctx_destroy_rcu() fails the remaining jobs and waits for
	 * SRCU readers, such as exec command ioctls, before freeing the hwctx.
	 */
	amdxdna_hwctx_destroy_rcu(hwctx, &client->hwctx_srcu);
	ida_free(&xdna->hwctx_ida, args->handle);

	XDNA_DBG(xdna, "PID %d destroyed HW context %d", client->pid, args->handle);
out:
	mutex_unlock(&xdna->dev_lock);
	mutex_unlock(&xdna->client_lock);
	drm_dev_exit(idx);
	return ret;
}

int amdxdna_drm_config_hwctx_ioctl(struct drm_device *dev, void *data, struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_drm_config_hwctx *args = data;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_hwctx *hwctx;
	u32 buf_size;
	int ret, idx;
	void *buf;
	u64 val;

	if (XDNA_MBZ_DBG(xdna, &args->pad, sizeof(args->pad)))
		return -EINVAL;

	if (!xdna->dev_info->ops->hwctx_config)
		return -EOPNOTSUPP;

	val = args->param_val;
	buf_size = args->param_val_size;

	switch (args->param_type) {
	case DRM_AMDXDNA_HWCTX_CONFIG_CU:
	case DRM_AMDXDNA_HWCTX_ASSIGN_FW_BUF:
	case DRM_AMDXDNA_HWCTX_REMOVE_FW_BUF:
		/* For those types that param_val is pointer */
		if (buf_size > PAGE_SIZE) {
			XDNA_ERR(xdna, "Config param buffer too large");
			return -E2BIG;
		}

		/* Hwctx needs to keep buf */
		buf = kzalloc(PAGE_SIZE, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;

		if (copy_from_user(buf, u64_to_user_ptr(val), buf_size)) {
			kfree(buf);
			return -EFAULT;
		}

		break;
	case DRM_AMDXDNA_HWCTX_ASSIGN_DBG_BUF:
	case DRM_AMDXDNA_HWCTX_REMOVE_DBG_BUF:
		/* For those types that param_val is a value */
		buf = NULL;
		buf_size = 0;
		break;
	default:
		XDNA_DBG(xdna, "Unknown HW context config type %d", args->param_type);
		return -EINVAL;
	}

	if (!drm_dev_enter(dev, &idx)) {
		XDNA_WARN(xdna, "Device is removed, cannot config hwctx %d", args->handle);
		ret = -ENODEV;
		goto free_buf;
	}

	ret = amdxdna_pm_resume_get(xdna);
	if (ret) {
		XDNA_ERR(xdna, "Resume failed, ret %d", ret);
		goto dev_exit;
	}

	mutex_lock(&xdna->client_lock);
	mutex_lock(&xdna->dev_lock);
	hwctx = xa_load(&client->hwctx_xa, args->handle);
	if (!hwctx) {
		XDNA_DBG(xdna, "PID %d failed to get hwctx %d", client->pid, args->handle);
		ret = -EINVAL;
		goto unlock;
	}

	ret = xdna->dev_info->ops->hwctx_config(hwctx, args->param_type, val, buf, buf_size);

unlock:
	mutex_unlock(&xdna->dev_lock);
	mutex_unlock(&xdna->client_lock);
	amdxdna_pm_suspend_put(xdna);
dev_exit:
	drm_dev_exit(idx);
free_buf:
	kfree(buf);
	return ret;
}

int amdxdna_hwctx_sync_debug_bo(struct amdxdna_client *client, u32 debug_bo_hdl)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_hwctx *hwctx;
	struct amdxdna_gem_obj *abo;
	struct drm_gem_object *gobj;
	int ret;

	if (!xdna->dev_info->ops->hwctx_sync_debug_bo)
		return -EOPNOTSUPP;

	gobj = drm_gem_object_lookup(client->filp, debug_bo_hdl);
	if (!gobj)
		return -EINVAL;

	ret = amdxdna_pm_resume_get(xdna);
	if (ret) {
		XDNA_ERR(xdna, "Resume failed, ret %d", ret);
		goto put_obj;
	}

	abo = to_xdna_obj(gobj);
	mutex_lock(&xdna->client_lock);
	mutex_lock(&xdna->dev_lock);
	hwctx = xa_load(&client->hwctx_xa, abo->assigned_hwctx);
	if (!hwctx) {
		ret = -EINVAL;
		goto unlock;
	}

	ret = xdna->dev_info->ops->hwctx_sync_debug_bo(hwctx, debug_bo_hdl);

unlock:
	mutex_unlock(&xdna->dev_lock);
	mutex_unlock(&xdna->client_lock);
	amdxdna_pm_suspend_put(xdna);
put_obj:
	amdxdna_gem_put_obj(to_xdna_obj(gobj));
	return ret;
}

static int amdxdna_hwctx_expand_heap(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_gem_obj *heap;
	unsigned long heap_id, nid;
	int ret = 0;

	nid = hwctx->last_attached_heap + 1;
	if (nid == client->dev_heap_nid)
		goto out;

	xa_for_each_range(&client->dev_heap_xa, heap_id, heap,
			  nid, client->dev_heap_nid) {
		drm_gem_object_get(to_gobj(heap));
		ret = amdxdna_gem_pin(heap);
		if (ret) {
			amdxdna_gem_put_obj_async(heap);
			break;
		}

		mutex_unlock(&client->mm_lock);
		ret = xdna->dev_info->ops->hwctx_heap_expand(hwctx, heap);
		mutex_lock(&client->mm_lock);
		if (ret) {
			amdxdna_gem_unpin(heap);
			amdxdna_gem_put_obj_async(heap);
			break;
		}

		hwctx->last_attached_heap = heap_id;
	}

out:
	return ret;
}

int amdxdna_update_heap(struct amdxdna_client *client, struct amdxdna_hwctx *hwctx)
{
	unsigned long hwctx_id;
	int ret = 0, idx;

	guard(mutex)(&client->mm_lock);

	if (hwctx)
		return amdxdna_hwctx_expand_heap(hwctx);

	/*
	 * Expanding a heap drops mm_lock and dev_lock, so a concurrent destroy
	 * could free a hwctx under the walk. hwctx_srcu makes destroy wait.
	 */
	idx = srcu_read_lock(&client->hwctx_srcu);
	amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
		ret = amdxdna_hwctx_expand_heap(hwctx);
		if (ret)
			break;
	}
	srcu_read_unlock(&client->hwctx_srcu, idx);

	return ret;
}

static void
amdxdna_arg_bos_put(struct amdxdna_sched_job *job)
{
	int i;

	for (i = 0; i < job->bo_cnt; i++) {
		if (!job->bos[i])
			break;
		amdxdna_gem_put_obj_async(to_xdna_obj(job->bos[i]));
	}
}

static int
amdxdna_arg_bos_lookup(struct amdxdna_client *client,
		       struct amdxdna_sched_job *job,
		       u32 *bo_hdls, u32 bo_cnt)
{
	struct drm_gem_object *gobj;
	int i, ret;

	job->bo_cnt = bo_cnt;
	for (i = 0; i < job->bo_cnt; i++) {
		struct amdxdna_gem_obj *abo;

		gobj = drm_gem_object_lookup(client->filp, bo_hdls[i]);
		if (!gobj) {
			ret = -ENOENT;
			goto put_shmem_bo;
		}
		abo = to_xdna_obj(gobj);

		mutex_lock(&abo->lock);
		if (abo->pinned) {
			mutex_unlock(&abo->lock);
			job->bos[i] = gobj;
			continue;
		}

		ret = amdxdna_gem_pin_nolock(abo);
		if (ret) {
			mutex_unlock(&abo->lock);
			amdxdna_gem_put_obj_async(abo);
			goto put_shmem_bo;
		}
		abo->pinned = true;
		mutex_unlock(&abo->lock);

		job->bos[i] = gobj;
	}

	return 0;

put_shmem_bo:
	amdxdna_arg_bos_put(job);
	return ret;
}

static void amdxdna_chain_bos_put(struct amdxdna_sched_job *job)
{
	u32 i;

	for (i = 0; i < job->chain_cnt; i++)
		amdxdna_gem_put_obj_async(job->chain_bos[i]);
	job->chain_cnt = 0;
}

/*
 * Map the command BO and, for a command chain, look up and map each
 * sub-command and hold it in the job. This runs before the backend counts the
 * job or takes its locks because a mapping can allocate memory, which the
 * paths that later build, complete or abort the job must not do: the MMU
 * notifier waits for them. It also reads the chain from the user-writable
 * command BO only once.
 */
static int amdxdna_cmd_bos_map(struct amdxdna_client *client,
			       struct amdxdna_sched_job *job)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_cmd_chain *cc;
	struct amdxdna_gem_obj *abo;
	u32 payload_len, ccnt, i;
	int ret;

	if (!amdxdna_gem_vmap(job->cmd_bo))
		return -ENOMEM;

	if (amdxdna_cmd_get_op(job->cmd_bo) != ERT_CMD_CHAIN)
		return 0;

	cc = amdxdna_cmd_get_payload(job->cmd_bo, &payload_len);
	if (!cc)
		return -EINVAL;

	ccnt = READ_ONCE(cc->command_count);
	if (!ccnt || ccnt > AMDXDNA_MAX_CHAIN_CMDS ||
	    payload_len < struct_size(cc, data, ccnt)) {
		XDNA_DBG(xdna, "Invalid command chain count %u", ccnt);
		return -EINVAL;
	}

	for (i = 0; i < ccnt; i++) {
		u32 boh = (u32)READ_ONCE(cc->data[i]);

		abo = amdxdna_gem_get_obj(client, boh, AMDXDNA_BO_SHARE);
		if (!abo) {
			XDNA_DBG(xdna, "Invalid sub-command BO %u", boh);
			ret = -EINVAL;
			goto put_bos;
		}
		job->chain_bos[job->chain_cnt++] = abo;

		if (!amdxdna_gem_vmap(abo)) {
			ret = -ENOMEM;
			goto put_bos;
		}
	}

	return 0;

put_bos:
	amdxdna_chain_bos_put(job);
	return ret;
}

void amdxdna_job_cleanup(struct amdxdna_sched_job *job)
{
	trace_amdxdna_debug_point(job->hwctx->name, job->seq, "job release");
	amdxdna_pm_suspend_put(job->hwctx->client->xdna);
	amdxdna_arg_bos_put(job);
	amdxdna_chain_bos_put(job);
	amdxdna_gem_put_obj_async(job->cmd_bo);
	/* Drop the address-space reference amdxdna_cmd_submit() took. */
	mmput_async(job->mm);
	mmdrop(job->mm);
	/* A started job is released only after amdxdna_job_end(). */
	WARN_ON(job->submitted);
}

int amdxdna_cmd_submit(struct amdxdna_client *client,
		       struct amdxdna_drv_cmd *drv_cmd,
		       u32 cmd_bo_hdl, u32 *arg_bo_hdls, u32 arg_bo_cnt,
		       u32 hwctx_hdl, u64 *seq)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_sched_job *job;
	struct amdxdna_hwctx *hwctx;
	int ret, idx;

	if (!xdna->dev_info->ops->cmd_submit)
		return -EOPNOTSUPP;

	XDNA_DBG(xdna, "Command BO hdl %d, Arg BO count %d", cmd_bo_hdl, arg_bo_cnt);
	job = kzalloc_flex(*job, bos, arg_bo_cnt);
	if (!job)
		return -ENOMEM;

	job->drv_cmd = drv_cmd;

	job->fence = amdxdna_fence_create(xdna);
	if (!job->fence) {
		ret = -ENOMEM;
		goto free_job;
	}

	if (cmd_bo_hdl != AMDXDNA_INVALID_BO_HANDLE) {
		job->cmd_bo = amdxdna_gem_get_obj(client, cmd_bo_hdl, AMDXDNA_BO_SHARE);
		if (!job->cmd_bo) {
			XDNA_ERR(xdna, "Failed to get cmd bo from %d", cmd_bo_hdl);
			ret = -EINVAL;
			goto put_fence;
		}

		ret = amdxdna_cmd_bos_map(client, job);
		if (ret)
			goto cmd_put;
	} else if (!drv_cmd) {
		/*
		 * Only internal driver commands (drv_cmd != NULL) may omit a
		 * command BO. A user command submission with the invalid handle
		 * would leave job->cmd_bo NULL and later fault when the scheduler
		 * dereferences it in amdxdna_cmd_set_state().
		 */
		XDNA_DBG(xdna, "Command BO handle required for user submission");
		ret = -EINVAL;
		goto put_fence;
	}

	ret = amdxdna_arg_bos_lookup(client, job, arg_bo_hdls, arg_bo_cnt);
	if (ret) {
		XDNA_ERR(xdna, "Argument BOs lookup failed, ret %d", ret);
		goto cmd_put;
	}

	ret = amdxdna_pm_resume_get(xdna);
	if (ret) {
		XDNA_ERR(xdna, "Resume failed, ret %d", ret);
		goto put_bos;
	}

	/*
	 * The lookup is in the caller's own hwctx_xa, so it can only ever return
	 * this client's context; the per-client hwctx_srcu keeps it alive across
	 * the blocking submit (drained by amdxdna_hwctx_destroy_rcu()).
	 */
	idx = srcu_read_lock(&client->hwctx_srcu);
	hwctx = xa_load(&client->hwctx_xa, hwctx_hdl);
	if (!hwctx) {
		XDNA_DBG(xdna, "PID %d failed to get hwctx %d",
			 client->pid, hwctx_hdl);
		ret = -EINVAL;
		goto unlock_srcu;
	}

	job->hwctx = hwctx;
	job->mm = current->mm;
	mmgrab(job->mm);

	/*
	 * Hold a reference on the submitter's address space until the job is
	 * released: the device works on the submitter's memory while the job
	 * runs. Take it before the backend sees the job, so failing to get it
	 * only fails the submission.
	 */
	if (!mmget_not_zero(job->mm)) {
		XDNA_ERR(xdna, "Failed to get mm reference");
		ret = -ESRCH;
		goto unlock_srcu;
	}

	kref_init(&job->refcnt);

	ret = xdna->dev_info->ops->cmd_submit(hwctx, job, seq);
	if (ret)
		goto put_mm;

	/*
	 * The amdxdna_hwctx_destroy_rcu() will release hwctx and associated
	 * resource after synchronize_srcu(). The submitted jobs should be
	 * handled by the device layer. For here we can unlock SRCU.
	 */
	srcu_read_unlock(&client->hwctx_srcu, idx);

	return 0;

put_mm:
	/*
	 * Not the last mm_users reference: job->mm is current->mm, and the
	 * submitting task holds its own until the ioctl returns.
	 */
	mmput(job->mm);
unlock_srcu:
	srcu_read_unlock(&client->hwctx_srcu, idx);
	amdxdna_pm_suspend_put(xdna);
put_bos:
	amdxdna_arg_bos_put(job);
cmd_put:
	amdxdna_chain_bos_put(job);
	amdxdna_gem_put_obj_async(job->cmd_bo);
put_fence:
	dma_fence_put(job->fence);
free_job:
	if (job->mm)
		mmdrop(job->mm);
	kfree(job);
	return ret;
}

/*
 * The submit command ioctl submits a command to firmware. One firmware command
 * may contain multiple command BOs for processing as a whole.
 * The command sequence number is returned which can be used for wait command ioctl.
 */
static int amdxdna_drm_submit_execbuf(struct amdxdna_client *client,
				      struct amdxdna_drm_exec_cmd *args)
{
	struct amdxdna_dev *xdna = client->xdna;
	u32 cmd_bo_hdl;
	int ret;

	/* Only support single command for now. */
	if (args->cmd_count != 1) {
		XDNA_ERR(xdna, "Invalid cmd bo count %d", args->cmd_count);
		return -EINVAL;
	}

	cmd_bo_hdl = (u32)args->cmd_handles;
	ret = amdxdna_cmd_submit(client, NULL, cmd_bo_hdl, NULL, 0,
				 args->hwctx, &args->seq);
	if (ret)
		XDNA_DBG(xdna, "Submit cmds failed, ret %d", ret);
	else
		XDNA_DBG(xdna, "Pushed cmd %lld to scheduler", args->seq);
	return ret;
}

int amdxdna_cmd_wait(struct amdxdna_client *client, u32 ctx_hdl,
		     u64 seq, u32 timeout)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_hwctx *hwctx;
	int ret, idx;

	if (!xdna->dev_info->ops->cmd_wait)
		return -EOPNOTSUPP;

	/*
	 * Per-client lookup + per-client srcu: the wait (possibly unbounded) holds
	 * only this client's srcu, so a parked waiter stalls only its own client's
	 * teardown. See amdxdna_drm_exec_cmd_ioctl for the broader locking rationale.
	 */
	idx = srcu_read_lock(&client->hwctx_srcu);
	hwctx = xa_load(&client->hwctx_xa, ctx_hdl);
	if (!hwctx) {
		XDNA_DBG(xdna, "PID %d failed to get ctx %d", client->pid, ctx_hdl);
		ret = -EINVAL;
		goto unlock_ctx_srcu;
	}

	ret = xdna->dev_info->ops->cmd_wait(hwctx, seq, timeout);

unlock_ctx_srcu:
	srcu_read_unlock(&client->hwctx_srcu, idx);
	return ret;
}

int amdxdna_drm_submit_cmd_ioctl(struct drm_device *dev, void *data, struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_drm_exec_cmd *args = data;

	if (args->ext || args->ext_flags)
		return -EINVAL;

	trace_amdxdna_debug_point(current->comm, args->type, "job received");

	switch (args->type) {
	case AMDXDNA_CMD_SUBMIT_EXEC_BUF:
		return amdxdna_drm_submit_execbuf(client, args);
	}

	XDNA_ERR(client->xdna, "Invalid command type %d", args->type);
	return -EINVAL;
}

int amdxdna_drm_wait_cmd_ioctl(struct drm_device *dev, void *data, struct drm_file *filp)
{
	struct amdxdna_client *client = filp->driver_priv;
	struct amdxdna_dev *xdna = to_xdna_dev(dev);
	struct amdxdna_drm_wait_cmd *args = data;
	int ret;

	XDNA_DBG(xdna, "PID %d ctx %d timeout set %d ms for cmd %llu",
		 client->pid, args->hwctx, args->timeout, args->seq);

	ret = amdxdna_cmd_wait(client, args->hwctx, args->seq, args->timeout);

	XDNA_DBG(xdna, "PID %d ctx %d cmd %lld wait finished, ret %d",
		 client->pid, args->hwctx, args->seq, ret);

	trace_amdxdna_debug_point(current->comm, args->seq, "job returned to user");
	return ret;
}
