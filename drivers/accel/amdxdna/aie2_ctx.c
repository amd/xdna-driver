// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2024-2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_device.h>
#include <drm/drm_gem.h>
#include <drm/drm_gem_shmem_helper.h>
#include <drm/drm_print.h>
#include <drm/drm_syncobj.h>
#include <linux/limits.h>
#include <linux/sched/mm.h>
#include <linux/types.h>
#include <linux/xarray.h>
#include "trace/events/amdxdna.h"

#include "aie2_msg_priv.h"
#include "aie2_pci.h"
#include "amdxdna_coredump.h"
#include "aie2_solver.h"
#include "amdxdna_ctx.h"
#include "amdxdna_gem.h"
#include "amdxdna_mailbox.h"
#include "amdxdna_drv.h"
#include "amdxdna_pm.h"

static bool force_cmdlist = true;
module_param(force_cmdlist, bool, 0600);
MODULE_PARM_DESC(force_cmdlist, "Force use command list (Default true)");

uint tdr_timeout_ms = 2000;
module_param(tdr_timeout_ms, uint, 0400);
MODULE_PARM_DESC(tdr_timeout_ms, "TDR (Timeout Detection and Recovery) timeout in milliseconds (0 = disable)");

struct aie2_ctx_health {
	struct amdxdna_ctx_health header;
	u32 txn_op_idx;
	u32 ctx_pc;
	u32 fatal_error_type;
	u32 fatal_error_exception_type;
	u32 fatal_error_exception_pc;
	u32 fatal_error_app_module;
};

static inline void aie2_tdr_signal(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	WRITE_ONCE(ndev->tdr_status, AIE2_TDR_SIGNALED);
}

struct aie2_fence {
	struct dma_fence	base;
	spinlock_t		lock; /* for base */
	struct device		*dev;
};

static const char *aie2_fence_get_driver_name(struct dma_fence *fence)
{
	return KBUILD_MODNAME;
}

static const char *aie2_fence_get_timeline_name(struct dma_fence *fence)
{
	struct aie2_fence *xdna_fence = container_of(fence, struct aie2_fence, base);

	return dev_name(xdna_fence->dev);
}

static const struct dma_fence_ops aie2_fence_ops = {
	.get_driver_name = aie2_fence_get_driver_name,
	.get_timeline_name = aie2_fence_get_timeline_name,
};

static struct dma_fence *aie2_fence_create(struct amdxdna_hwctx *hwctx)
{
	struct aie2_fence *fence;

	fence = kzalloc_obj(*fence);
	if (!fence)
		return NULL;

	fence->dev = hwctx->client->xdna->ddev.dev;
	spin_lock_init(&fence->lock);
	dma_fence_init(&fence->base, &aie2_fence_ops, &fence->lock,
		       dma_fence_context_alloc(1), 0, 0);
	return &fence->base;
}

static void aie2_cmd_release(struct kref *ref)
{
	struct amdxdna_drv_cmd *drv_cmd = container_of(ref, struct amdxdna_drv_cmd, refcnt);

	kfree(drv_cmd);
}

static void aie2_cmd_put(struct amdxdna_drv_cmd *drv_cmd)
{
	kref_put(&drv_cmd->refcnt, aie2_cmd_release);
}

static void aie2_job_release(struct kref *ref)
{
	struct amdxdna_sched_job *job;

	job = container_of(ref, struct amdxdna_sched_job, refcnt);
	amdxdna_job_cleanup(job);
	dma_fence_put(job->aie2_job_fence);
	if (job->drv_cmd)
		aie2_cmd_put(job->drv_cmd);
	kfree(job);
}

static void aie2_job_put(struct amdxdna_sched_job *job)
{
	kref_put(&job->refcnt, aie2_job_release);
}

void aie2_hwctx_job_pause(struct amdxdna_hwctx *hwctx)
{
	mutex_lock(&hwctx->io_lock);
	WRITE_ONCE(hwctx->priv->job_paused, true);
	mutex_unlock(&hwctx->io_lock);
}

int aie2_hwctx_stop(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;

	aie2_hwctx_job_pause(hwctx);
	return aie2_destroy_context(xdna->dev_handle, hwctx);
}

int aie2_hwctx_restart(struct amdxdna_dev *xdna, struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_gem_obj *heap = hwctx->priv->heap;
	unsigned long heap_id;
	int ret;

	/*
	 * Discard any cached health report that was not consumed during the
	 * preceding channel drain. This happens when the context was idle at
	 * TDR time — no job callback fired to consume it. If left, a future
	 * job on the restarted context would incorrectly report stale timeout
	 * data.
	 */
	kfree(hwctx->priv->cached_health);
	hwctx->priv->cached_health = NULL;

	ret = aie2_create_context(xdna->dev_handle, hwctx);
	if (ret) {
		XDNA_ERR(xdna, "Create hwctx failed, ret %d", ret);
		goto out;
	}

	ret = aie2_map_host_buf(xdna->dev_handle, hwctx->fw_ctx_id,
				amdxdna_obj_dma_addr(heap),
				heap->mem.size);
	if (ret) {
		XDNA_ERR(xdna, "Map host buf failed, ret %d", ret);
		goto destroy;
	}

	xa_for_each_range(&hwctx->client->dev_heap_xa, heap_id, heap, 1,
			  hwctx->last_attached_heap) {
		ret = aie2_add_host_buf(xdna->dev_handle, hwctx->fw_ctx_id,
					amdxdna_obj_dma_addr(heap),
					heap->mem.size);
		if (ret) {
			XDNA_ERR(xdna, "Add heap %ld failed ret %d", heap_id, ret);
			goto destroy;
		}
	}

	/* Messages on the context channel are sent under io_lock. */
	mutex_lock(&hwctx->io_lock);
	ret = aie2_config_cu(hwctx, NULL);
	if (ret) {
		mutex_unlock(&hwctx->io_lock);
		XDNA_ERR(xdna, "Config cu failed, ret %d", ret);
		goto destroy;
	}

	/*
	 * If the user closed the debug BO handle without calling REMOVE_DBG_BUF
	 * first, priv->debug_bo still points to the object but the device heap
	 * range may have been freed and reallocated. This is a user bug; any
	 * resulting firmware corruption is self-inflicted within the client's
	 * own context.
	 */
	aie2_hwctx_resume_debug_bo(hwctx);
	mutex_unlock(&hwctx->io_lock);
	goto out;

destroy:
	aie2_destroy_context(xdna->dev_handle, hwctx);

out:
	XDNA_DBG(xdna, "%s restarted, ret %d", hwctx->name, ret);
	aie2_hwctx_job_unpause(hwctx);
	return ret;
}

static struct dma_fence *aie2_cmd_get_out_fence(struct amdxdna_hwctx *hwctx, u64 seq)
{
	struct dma_fence *fence, *out_fence = NULL;
	int ret;

	fence = drm_syncobj_fence_get(hwctx->priv->syncobj);
	if (!fence)
		return NULL;

	ret = dma_fence_chain_find_seqno(&fence,  seq);
	if (ret)
		goto out;

	out_fence = dma_fence_get(dma_fence_chain_contained(fence));

out:
	dma_fence_put(fence);
	return out_fence;
}

static void aie2_hwctx_wait_for_idle(struct amdxdna_hwctx *hwctx)
{
	struct dma_fence *fence;

	fence = aie2_cmd_get_out_fence(hwctx, hwctx->priv->seq - 1);
	if (!fence)
		return;

	/* Wait up to 2 seconds for fw to finish all pending requests */
	dma_fence_wait_timeout(fence, false, msecs_to_jiffies(2000));
	dma_fence_put(fence);
}

static int aie2_hwctx_suspend_cb(struct amdxdna_hwctx *hwctx, void *arg)
{
	aie2_hwctx_wait_for_idle(hwctx);
	aie2_hwctx_stop(hwctx);

	return 0;
}

void aie2_hwctx_suspend(struct amdxdna_client *client)
{
	struct amdxdna_dev *xdna = client->xdna;

	/*
	 * Command timeout is unlikely. But if it happens, it doesn't
	 * break the system. aie2_hwctx_stop() will destroy mailbox
	 * and abort all commands.
	 */
	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	amdxdna_hwctx_walk(client, NULL, NULL, aie2_hwctx_suspend_cb);
}

static int aie2_hwctx_resume_cb(struct amdxdna_hwctx *hwctx, void *arg)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	int ret;

	if (!aie_mgmt_chann_alive(&xdna->dev_handle->aie))
		return -ENODEV;

	/*
	 * While firmware answers, a failed restart affects this context alone,
	 * for example because its process unmapped the heap on the way out.
	 * The context is left without a firmware context: its commands fail
	 * and the next resume tries it again. aie2_hw_resume() fails the
	 * resume if the restart took the management channel down.
	 */
	ret = aie2_hwctx_restart(xdna, hwctx);
	if (ret)
		XDNA_WARN(xdna, "%s not restarted, ret %d", hwctx->name, ret);

	return 0;
}

int aie2_hwctx_resume(struct amdxdna_client *client)
{
	/*
	 * The resume path cannot guarantee that mailbox channel can be
	 * regenerated. If this happen, when submit message to this
	 * mailbox channel, error will return.
	 */
	return amdxdna_hwctx_walk(client, NULL, NULL, aie2_hwctx_resume_cb);
}

static void aie2_job_free(struct amdxdna_sched_job *job)
{
	struct amdxdna_hwctx *hwctx = job->hwctx;

	/* job->drv_cmd could be freed, so use DEFAULT_IO */
	trace_xdna_job(hwctx->name, "job free", job->seq, DEFAULT_IO);
	/* Drop the address-space reference aie2_cmd_submit() took. */
	mmput_async(job->mm);
	up(&hwctx->priv->job_sem);
	aie2_job_put(job);
}

static void
aie2_sched_notify(struct amdxdna_sched_job *job)
{
	struct dma_fence *fence = job->aie2_job_fence;

	trace_xdna_job_queue(job->hwctx->name, job->seq,
			     atomic64_read(&job->hwctx->job_submit_cnt) -
			     atomic64_read(&job->hwctx->job_end_cnt) - 1, "job complete");

	if (job->cmd_bo) {
		switch (amdxdna_cmd_get_state(job->cmd_bo)) {
		case ERT_CMD_STATE_COMPLETED:
			break;
		case ERT_CMD_STATE_TIMEOUT:
			dma_fence_set_error(fence, -ETIMEDOUT);
			break;
		case ERT_CMD_STATE_ABORT:
			dma_fence_set_error(fence, -ECANCELED);
			break;
		default:
			dma_fence_set_error(fence, -EIO);
			break;
		}
	}

	aie2_tdr_signal(job->hwctx->client->xdna);
	dma_fence_signal(fence);

	aie2_job_free(job);
}

/*
 * The health record lives on the stack: this runs from a mailbox response
 * callback, where an allocation that enters reclaim can invoke the MMU
 * notifier, which waits for jobs that only these callbacks complete.
 */
static void aie2_set_cmd_timeout(struct amdxdna_sched_job *job)
{
	struct app_health_report *report __free(kfree) = job->hwctx->priv->cached_health;
	struct amdxdna_dev *xdna = job->hwctx->client->xdna;
	struct amdxdna_gem_obj *cmd_abo = job->cmd_bo;
	struct aie2_ctx_health aie2_health = {};

	job->hwctx->priv->cached_health = NULL;

	if (!report) {
		amdxdna_cmd_set_error(cmd_abo, job, 0, ERT_CMD_STATE_TIMEOUT, NULL, 0);
		return;
	}

	XDNA_ERR(xdna, "Firmware timeout state capture:");
	XDNA_ERR(xdna, "\tVersion: %d.%d", report->major, report->minor);
	XDNA_ERR(xdna, "\tReport size: 0x%x", report->size);
	XDNA_ERR(xdna, "\tContext ID: %d", report->context_id);
	XDNA_ERR(xdna, "\tDPU PC: 0x%x", report->dpu_pc);
	XDNA_ERR(xdna, "\tTXN OP ID: 0x%x", report->txn_op_id);
	XDNA_ERR(xdna, "\tContext PC: 0x%x", report->ctx_pc);
	XDNA_ERR(xdna, "\tFatal error type: 0x%x", report->fatal_info.fatal_type);
	XDNA_ERR(xdna, "\tFatal error exception type: 0x%x", report->fatal_info.exception_type);
	XDNA_ERR(xdna, "\tFatal error exception PC: 0x%x", report->fatal_info.exception_pc);
	XDNA_ERR(xdna, "\tFatal error app module: 0x%x", report->fatal_info.app_module);
	XDNA_ERR(xdna, "\tFatal error task ID: %d", report->fatal_info.task_index);
	XDNA_ERR(xdna, "\tTimed out sub command ID: %d", report->run_list_id);

	aie2_health.header.version = AMDXDNA_CMD_CTX_HEALTH_V1;
	aie2_health.header.npu_gen = AMDXDNA_CMD_CTX_HEALTH_AIE2;
	aie2_health.txn_op_idx = report->txn_op_id;
	aie2_health.ctx_pc = report->ctx_pc;
	aie2_health.fatal_error_type = report->fatal_info.fatal_type;
	aie2_health.fatal_error_exception_type = report->fatal_info.exception_type;
	aie2_health.fatal_error_exception_pc = report->fatal_info.exception_pc;
	aie2_health.fatal_error_app_module = report->fatal_info.app_module;

	amdxdna_cmd_set_error(cmd_abo, job, report->run_list_id, ERT_CMD_STATE_TIMEOUT,
			      &aie2_health, sizeof(aie2_health));
}

/*
 * Called when the mailbox channel is stopped during context destroy (data == NULL).
 * cached_health is safe to read without a lock: it is set before
 * aie2_destroy_context() drains the channel, so it is always fully written
 * by the time this is called. The first job finds cached_health set and is
 * marked as timeout; subsequent jobs find it NULL and are marked as abort.
 */
static void aie2_job_timeout_or_abort(struct amdxdna_sched_job *job)
{
	if (!job->cmd_bo) {
		/* Driver command job — consume cached health and set error result. */
		kfree(job->hwctx->priv->cached_health);
		job->hwctx->priv->cached_health = NULL;
		job->drv_cmd->result = U32_MAX;
		return;
	}

	if (job->hwctx->priv->cached_health)
		aie2_set_cmd_timeout(job);
	else
		amdxdna_cmd_set_error(job->cmd_bo, job, 0, ERT_CMD_STATE_ABORT, NULL, 0);
}

static int
aie2_sched_resp_handler(void *handle, void __iomem *data, size_t size)
{
	struct amdxdna_sched_job *job = handle;
	struct amdxdna_gem_obj *cmd_abo;
	int ret = 0;
	u32 status;

	amdxdna_io_stats_job_done(job->hwctx->client);
	cmd_abo = job->cmd_bo;

	if (unlikely(!data) || unlikely(size != sizeof(u32))) {
		aie2_job_timeout_or_abort(job);
		ret = -EINVAL;
		goto out;
	}

	status = readl(data);
	XDNA_DBG(job->hwctx->client->xdna, "Resp status 0x%x", status);
	if (status == AIE2_STATUS_SUCCESS)
		amdxdna_cmd_set_state(cmd_abo, ERT_CMD_STATE_COMPLETED);
	else
		amdxdna_cmd_set_error(cmd_abo, job, 0, ERT_CMD_STATE_ERROR, NULL, 0);

out:
	aie2_sched_notify(job);
	return ret;
}

static int
aie2_sched_drvcmd_resp_handler(void *handle, void __iomem *data, size_t size)
{
	struct amdxdna_sched_job *job = handle;
	int ret = 0;

	amdxdna_io_stats_job_done(job->hwctx->client);

	if (unlikely(!data || size != sizeof(u32))) {
		job->drv_cmd->result = U32_MAX;
		ret = -EINVAL;
	} else {
		job->drv_cmd->result = readl(data);
	}

	aie2_sched_notify(job);
	return ret;
}

static int
aie2_sched_cmdlist_resp_handler(void *handle, void __iomem *data, size_t size)
{
	struct amdxdna_sched_job *job = handle;
	struct amdxdna_gem_obj *cmd_abo;
	struct amdxdna_dev *xdna;
	u32 fail_cmd_idx = 0;
	u32 fail_cmd_status;
	u32 cmd_status;
	int ret = 0;

	amdxdna_io_stats_job_done(job->hwctx->client);
	cmd_abo = job->cmd_bo;

	if (unlikely(!data) || unlikely(size != sizeof(u32) * 3)) {
		aie2_job_timeout_or_abort(job);
		ret = -EINVAL;
		goto out;
	}

	cmd_status = readl(data + offsetof(struct cmd_chain_resp, status));
	xdna = job->hwctx->client->xdna;
	XDNA_DBG(xdna, "Status 0x%x", cmd_status);
	if (cmd_status == AIE2_STATUS_SUCCESS) {
		amdxdna_cmd_set_state(cmd_abo, ERT_CMD_STATE_COMPLETED);
		goto out;
	}

	/* Slow path to handle error, read from ringbuf on BAR */
	fail_cmd_idx = readl(data + offsetof(struct cmd_chain_resp, fail_cmd_idx));
	fail_cmd_status = readl(data + offsetof(struct cmd_chain_resp, fail_cmd_status));
	XDNA_DBG(xdna, "Failed cmd idx %d, status 0x%x",
		 fail_cmd_idx, fail_cmd_status);

	if (fail_cmd_status == AIE2_STATUS_SUCCESS) {
		amdxdna_cmd_set_error(cmd_abo, job, fail_cmd_idx, ERT_CMD_STATE_ABORT, NULL, 0);
		ret = -EINVAL;
	} else {
		amdxdna_cmd_set_error(cmd_abo, job, fail_cmd_idx, ERT_CMD_STATE_ERROR, NULL, 0);
	}

out:
	aie2_sched_notify(job);
	return ret;
}

/*
 * Send a job that aie2_cmd_submit() has already counted, under io_lock. Do not
 * add checks here that can reject the job, such as for its mm or the mailbox
 * channel: they belong in aie2_cmd_submit() before the job runs, so that they
 * fail the submission, or cancel the attempt, rather than abort a job that was
 * accepted. Building the firmware request from the command can still fail
 * here, as can the send itself; such a job is aborted.
 */
static void aie2_job_run(struct amdxdna_sched_job *job)
{
	struct amdxdna_gem_obj *cmd_abo = job->cmd_bo;
	struct amdxdna_hwctx *hwctx = job->hwctx;
	u64 seq = job->seq;
	int ret;

	trace_xdna_job(hwctx->name, "job run", seq,
		       job->drv_cmd ? job->drv_cmd->opcode : DEFAULT_IO);

	amdxdna_io_stats_job_start(job->hwctx->client);
	if (job->drv_cmd) {
		switch (job->drv_cmd->opcode) {
		case SYNC_DEBUG_BO:
			ret = aie2_sync_bo(hwctx, job, aie2_sched_drvcmd_resp_handler);
			break;
		case ATTACH_DEBUG_BO:
		case DETACH_DEBUG_BO:
			ret = aie2_config_debug_bo(hwctx, job, aie2_sched_drvcmd_resp_handler);
			break;
		default:
			ret = -EINVAL;
			break;
		}
	} else {
		amdxdna_cmd_set_state(cmd_abo, ERT_CMD_STATE_NEW);

		if (job->chain_cnt)
			ret = aie2_cmdlist_multi_execbuf(hwctx, job,
							 aie2_sched_cmdlist_resp_handler);
		else if (force_cmdlist)
			ret = aie2_cmdlist_single_execbuf(hwctx, job,
							  aie2_sched_cmdlist_resp_handler);
		else
			ret = aie2_execbuf(hwctx, job, aie2_sched_resp_handler);
	}
	if (ret)
		goto fail;
	/* job is submitted to device, do not access it after this point */
	aie2_tdr_signal(hwctx->client->xdna);
	trace_xdna_job_queue(hwctx->name, seq,
			     atomic64_read(&hwctx->job_submit_cnt) -
			     atomic64_read(&hwctx->job_end_cnt) + 1, "sent to device");
	return;

fail:
	amdxdna_io_stats_job_done(job->hwctx->client);
	if (job->drv_cmd)
		job->drv_cmd->result = U32_MAX;
	else
		amdxdna_cmd_set_error(job->cmd_bo, job, 0, ERT_CMD_STATE_ABORT, NULL, 0);
	dma_fence_set_error(job->aie2_job_fence, ret);
	dma_fence_signal(job->aie2_job_fence);
	aie2_job_free(job);
}

void aie2_hwctx_job_unpause(struct amdxdna_hwctx *hwctx)
{
	mutex_lock(&hwctx->io_lock);
	WRITE_ONCE(hwctx->priv->job_paused, false);
	mutex_unlock(&hwctx->io_lock);
	wake_up_all(&hwctx->priv->job_unpause_wq);
}

static int aie2_hwctx_col_list(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_dev_hdl *ndev;
	int start, end, first, last;
	u32 width = 1, entries = 0;
	int i;

	if (!hwctx->num_tiles) {
		XDNA_ERR(xdna, "Number of tiles is zero");
		return -EINVAL;
	}

	ndev = xdna->dev_handle;
	if (unlikely(!ndev->aie.metadata.core.row_count)) {
		XDNA_WARN(xdna, "Core tile row count is zero");
		return -EINVAL;
	}

	hwctx->num_col = hwctx->num_tiles / ndev->aie.metadata.core.row_count;
	if (!hwctx->num_col || hwctx->num_col > ndev->total_col) {
		XDNA_ERR(xdna, "Invalid num_col %d", hwctx->num_col);
		return -EINVAL;
	}

	if (ndev->priv->col_align == COL_ALIGN_NATURE)
		width = hwctx->num_col;

	/*
	 * In range [start, end], find out columns that is multiple of width.
	 *	'first' is the first column,
	 *	'last' is the last column,
	 *	'entries' is the total number of columns.
	 */
	start =  xdna->dev_info->first_col;
	end =  ndev->total_col - hwctx->num_col;
	if (start > 0 && end == 0) {
		XDNA_DBG(xdna, "Force start from col 0");
		start = 0;
	}
	first = start + (width - start % width) % width;
	last = end - end % width;
	if (last >= first)
		entries = (last - first) / width + 1;
	XDNA_DBG(xdna, "start %d end %d first %d last %d",
		 start, end, first, last);

	if (unlikely(!entries)) {
		XDNA_ERR(xdna, "Start %d end %d width %d",
			 start, end, width);
		return -EINVAL;
	}

	hwctx->col_list = kmalloc_objs(*hwctx->col_list, entries);
	if (!hwctx->col_list)
		return -ENOMEM;

	hwctx->col_list_len = entries;
	hwctx->col_list[0] = first;
	for (i = 1; i < entries; i++)
		hwctx->col_list[i] = hwctx->col_list[i - 1] + width;

	print_hex_dump_debug("col_list: ", DUMP_PREFIX_OFFSET, 16, 4, hwctx->col_list,
			     entries * sizeof(*hwctx->col_list), false);
	return 0;
}

static int aie2_alloc_resource(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct alloc_requests *xrs_req;
	u32 temporal_only_col = 0;
	int ret;

	xrs_req = kzalloc_obj(*xrs_req);
	if (!xrs_req)
		return -ENOMEM;

	if (AIE_FEATURE_ON(&xdna->dev_handle->aie, AIE2_TEMPORAL_ONLY)) {
		xrs_req->cdo.start_cols = &temporal_only_col;
		xrs_req->cdo.cols_len = 1;
		xrs_req->cdo.ncols = xdna->dev_handle->total_col;
	} else {
		xrs_req->cdo.start_cols = hwctx->col_list;
		xrs_req->cdo.cols_len = hwctx->col_list_len;
		xrs_req->cdo.ncols = hwctx->num_col;
	}
	/* Use platform opc */
	xrs_req->cdo.qos_cap.opc = xdna->dev_handle->priv->col_opc * hwctx->num_col;

	xrs_req->rqos.gops = hwctx->qos.gops;
	xrs_req->rqos.fps = hwctx->qos.fps;
	xrs_req->rqos.dma_bw = hwctx->qos.dma_bandwidth;
	xrs_req->rqos.latency = hwctx->qos.latency;
	xrs_req->rqos.exec_time = hwctx->qos.frame_exec_time;
	xrs_req->rqos.priority = hwctx->qos.priority;

	xrs_req->rid = (uintptr_t)hwctx;

	ret = xrs_allocate_resource(xdna->xrs_hdl, xrs_req, hwctx);
	if (ret)
		XDNA_ERR(xdna, "Allocate AIE resource failed, ret %d", ret);
	else
		hwctx->priv->xrs_reserved = true;

	kfree(xrs_req);
	return ret;
}

static void aie2_release_resource(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	int ret;

	/* Already released, e.g. by aie2_hwctx_abort() before fini. */
	if (!hwctx->priv->xrs_reserved)
		return;

	ret = xrs_release_resource(xdna->xrs_hdl, (uintptr_t)hwctx);
	/* The solver has freed the columns, even if unload failed. */
	hwctx->priv->xrs_reserved = false;
	if (ret)
		XDNA_ERR(xdna, "Release AIE resource failed, ret %d", ret);
}

void aie2_hwctx_abort(struct amdxdna_hwctx *hwctx)
{
	/* Give outstanding jobs up to 2s to finish before failing them. */
	aie2_hwctx_wait_for_idle(hwctx);
	/*
	 * Free the columns now rather than in fini, after dev_lock is dropped,
	 * so a racing create can use them. Unload pauses the hwctx and destroys
	 * the fw context, which aborts every in-flight job.
	 */
	aie2_release_resource(hwctx);
	/* Waiting and later submitters find no mailbox channel and fail. */
	aie2_hwctx_job_unpause(hwctx);
}

static int aie2_ctx_syncobj_create(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct drm_file *filp = hwctx->client->filp;
	struct drm_syncobj *syncobj;
	u32 hdl;
	int ret;

	hwctx->syncobj_hdl = AMDXDNA_INVALID_FENCE_HANDLE;

	ret = drm_syncobj_create(&syncobj, 0, NULL);
	if (ret) {
		XDNA_ERR(xdna, "Create ctx syncobj failed, ret %d", ret);
		return ret;
	}
	ret = drm_syncobj_get_handle(filp, syncobj, &hdl);
	if (ret) {
		drm_syncobj_put(syncobj);
		XDNA_ERR(xdna, "Create ctx syncobj handle failed, ret %d", ret);
		return ret;
	}
	hwctx->priv->syncobj = syncobj;
	hwctx->syncobj_hdl = hdl;

	return 0;
}

static void aie2_ctx_syncobj_destroy(struct amdxdna_hwctx *hwctx)
{
	/*
	 * The syncobj_hdl is owned by user space and will be cleaned up
	 * separately.
	 */
	drm_syncobj_put(hwctx->priv->syncobj);
}

int aie2_hwctx_init(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_hwctx_priv *priv;
	struct amdxdna_gem_obj *heap;
	int i, ret;

	priv = kzalloc_obj(*hwctx->priv);
	if (!priv)
		return -ENOMEM;
	hwctx->priv = priv;

	mutex_lock(&client->mm_lock);
	heap = xa_load(&client->dev_heap_xa, 0);
	if (!heap) {
		XDNA_ERR(xdna, "The client dev heap object not exist");
		mutex_unlock(&client->mm_lock);
		ret = -ENOENT;
		goto free_priv;
	}
	drm_gem_object_get(to_gobj(heap));
	mutex_unlock(&client->mm_lock);
	priv->heap = heap;
	sema_init(&priv->job_sem, HWCTX_MAX_CMDS);

	ret = amdxdna_gem_pin(heap);
	if (ret) {
		XDNA_ERR(xdna, "Dev heap pin failed, ret %d", ret);
		goto put_heap;
	}

	for (i = 0; i < ARRAY_SIZE(priv->cmd_buf); i++) {
		struct amdxdna_gem_obj *abo;
		struct amdxdna_drm_create_bo args = {
			.flags = 0,
			.type = AMDXDNA_BO_DEV,
			.vaddr = 0,
			.size = MAX_CHAIN_CMDBUF_SIZE,
		};

		abo = amdxdna_drm_create_dev_bo(&xdna->ddev, &args, client->filp);
		if (IS_ERR(abo)) {
			ret = PTR_ERR(abo);
			goto free_cmd_bufs;
		}

		XDNA_DBG(xdna, "Command buf %d addr 0x%llx size 0x%lx",
			 i, amdxdna_gem_dev_addr(abo), abo->mem.size);
		priv->cmd_buf[i] = abo;

		/*
		 * Map it now: the command list is built in it under io_lock, where
		 * creating a mapping could allocate memory and deadlock against
		 * the MMU notifier.
		 */
		if (!amdxdna_gem_vmap(abo)) {
			ret = -ENOMEM;
			goto free_cmd_bufs;
		}
	}

	init_waitqueue_head(&priv->job_unpause_wq);

	fs_reclaim_acquire(GFP_KERNEL);
	might_lock(&hwctx->io_lock);
	fs_reclaim_release(GFP_KERNEL);

	ret = aie2_hwctx_col_list(hwctx);
	if (ret) {
		XDNA_ERR(xdna, "Create col list failed, ret %d", ret);
		goto free_cmd_bufs;
	}

	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		goto free_col_list;

	ret = aie2_alloc_resource(hwctx);
	if (ret) {
		XDNA_ERR(xdna, "Alloc hw resource failed, ret %d", ret);
		goto suspend_put;
	}

	ret = aie2_map_host_buf(xdna->dev_handle, hwctx->fw_ctx_id,
				amdxdna_obj_dma_addr(heap),
				heap->mem.size);
	if (ret) {
		XDNA_ERR(xdna, "Map host buffer failed, ret %d", ret);
		goto release_resource;
	}

	ret = amdxdna_update_heap(client, hwctx);
	if (ret) {
		XDNA_ERR(xdna, "Update heap failed, ret %d", ret);
		goto release_resource;
	}

	ret = aie2_ctx_syncobj_create(hwctx);
	if (ret) {
		XDNA_ERR(xdna, "Create syncobj failed, ret %d", ret);
		goto release_resource;
	}
	amdxdna_pm_suspend_put(xdna);

	XDNA_DBG(xdna, "hwctx %s init completed", hwctx->name);

	return 0;

release_resource:
	aie2_release_resource(hwctx);
suspend_put:
	amdxdna_pm_suspend_put(xdna);
free_col_list:
	kfree(hwctx->col_list);
free_cmd_bufs:
	for (i = 0; i < ARRAY_SIZE(priv->cmd_buf); i++) {
		if (!priv->cmd_buf[i])
			continue;
		amdxdna_gem_heap_free(client, priv->cmd_buf[i]);
		amdxdna_gem_put_obj_async(priv->cmd_buf[i]);
	}
	amdxdna_gem_unpin(heap);
put_heap:
	amdxdna_gem_put_obj_async(heap);
free_priv:
	kfree(priv);
	return ret;
}

static void aie2_hwctx_put_cu_bos(struct amdxdna_hwctx *hwctx)
{
	u32 i;

	if (!hwctx->priv->cu_bos)
		return;

	/* A partially filled array is left zeroed past the failed lookup. */
	for (i = 0; i < hwctx->cus->num_cus; i++) {
		if (!hwctx->priv->cu_bos[i])
			break;
		amdxdna_gem_put_obj_async(hwctx->priv->cu_bos[i]);
	}

	kfree(hwctx->priv->cu_bos);
	hwctx->priv->cu_bos = NULL;
}

void aie2_hwctx_fini(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna;
	int idx;

	xdna = hwctx->client->xdna;

	XDNA_DBG(xdna, "%s sequence number %lld", hwctx->name, hwctx->priv->seq);
	/* No job is left: aborted by aie2_hwctx_abort(), or never submitted. */
	drm_WARN_ON(&xdna->ddev, atomic64_read(&hwctx->job_submit_cnt) !=
		    atomic64_read(&hwctx->job_end_cnt));

	/* Request fw to destroy hwctx, unless aie2_hwctx_abort() already did */
	aie2_release_resource(hwctx);

	aie2_ctx_syncobj_destroy(hwctx);

	for (idx = 0; idx < ARRAY_SIZE(hwctx->priv->cmd_buf); idx++) {
		/*
		 * The open/close will never be called for driver allocated
		 * dev bo. Call amdxdna_gem_heap_free explicitly.
		 */
		amdxdna_gem_heap_free(hwctx->client, hwctx->priv->cmd_buf[idx]);
		amdxdna_gem_put_obj_async(hwctx->priv->cmd_buf[idx]);
	}
	amdxdna_gem_unpin(hwctx->priv->heap);
	amdxdna_gem_put_obj_async(hwctx->priv->heap);

	kfree(hwctx->priv->cached_health);
	if (hwctx->priv->debug_bo) {
		hwctx->priv->debug_bo->assigned_hwctx = AMDXDNA_INVALID_CTX_HANDLE;
		amdxdna_gem_put_obj_async(hwctx->priv->debug_bo);
		hwctx->priv->debug_bo = NULL;
	}
	aie2_hwctx_put_cu_bos(hwctx);
	kfree(hwctx->col_list);
	kfree(hwctx->priv);
	kfree(hwctx->cus);
}

static int aie2_config_cu_resp_handler(void *handle, void __iomem *data, size_t size)
{
	struct amdxdna_hwctx *hwctx = handle;

	amdxdna_pm_suspend_put(hwctx->client->xdna);
	return 0;
}

/*
 * Resolve each configured CU BO once and keep a reference for the life of the
 * context. hwctx->cus holds userspace GEM handles, which stop resolving as soon
 * as the client drops them, while aie2_config_cu() runs again on every resume.
 * A dropped handle would fail the hwctx restart and leave the device unable to
 * resume at all.
 */
static int aie2_hwctx_hold_cu_bos(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	u32 num_cus = hwctx->cus->num_cus;
	struct drm_gem_object *gobj;
	struct amdxdna_gem_obj *abo;
	u32 i;

	/* Bound before the lookup loop, not in aie2_config_cu() afterwards:
	 * num_cus is only limited by the page-sized config buffer, so an
	 * over-limit request would otherwise take a reference per CU before
	 * anything rejected it.
	 */
	if (num_cus > MAX_NUM_CUS) {
		XDNA_DBG(xdna, "Exceed maximum CU %d", MAX_NUM_CUS);
		return -EINVAL;
	}

	hwctx->priv->cu_bos = kzalloc_objs(*hwctx->priv->cu_bos, num_cus);
	if (!hwctx->priv->cu_bos)
		return -ENOMEM;

	for (i = 0; i < num_cus; i++) {
		struct amdxdna_cu_config *cu = &hwctx->cus->cu_configs[i];

		gobj = drm_gem_object_lookup(hwctx->client->filp, cu->cu_bo);
		if (!gobj) {
			XDNA_ERR(xdna, "Lookup GEM object failed");
			goto put_bos;
		}

		abo = to_xdna_obj(gobj);
		if (abo->type != AMDXDNA_BO_DEV) {
			amdxdna_gem_put_obj_async(abo);
			XDNA_ERR(xdna, "Invalid BO type");
			goto put_bos;
		}

		/* Reference retained; released by aie2_hwctx_put_cu_bos(). */
		hwctx->priv->cu_bos[i] = abo;
	}

	return 0;

put_bos:
	aie2_hwctx_put_cu_bos(hwctx);
	return -EINVAL;
}

static int aie2_hwctx_cu_config(struct amdxdna_hwctx *hwctx, void *buf, u32 size)
{
	struct amdxdna_hwctx_param_config_cu *config = buf;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	u32 total_size;
	int ret;

	XDNA_DBG(xdna, "Config %d CU to %s", config->num_cus, hwctx->name);
	if (XDNA_MBZ_DBG(xdna, config->pad, sizeof(config->pad)))
		return -EINVAL;

	if (hwctx->cus) {
		XDNA_ERR(xdna, "Not support re-config CU");
		return -EINVAL;
	}

	if (!config->num_cus) {
		XDNA_ERR(xdna, "Number of CU is zero");
		return -EINVAL;
	}

	total_size = struct_size(config, cu_configs, config->num_cus);
	if (total_size > size) {
		XDNA_ERR(xdna, "CU config larger than size");
		return -EINVAL;
	}

	hwctx->cus = kmemdup(config, total_size, GFP_KERNEL);
	if (!hwctx->cus)
		return -ENOMEM;

	ret = aie2_hwctx_hold_cu_bos(hwctx);
	if (ret)
		goto free_cus;

	ret = amdxdna_pm_resume_get(xdna);
	if (ret)
		goto put_cu_bos;

	mutex_lock(&hwctx->io_lock);
	ret = aie2_config_cu(hwctx, aie2_config_cu_resp_handler);
	mutex_unlock(&hwctx->io_lock);
	if (ret) {
		XDNA_ERR(xdna, "Config CU to firmware failed, ret %d", ret);
		goto pm_suspend_put;
	}

	wmb(); /* To avoid locking in command submit when check status */

	return 0;

pm_suspend_put:
	amdxdna_pm_suspend_put(xdna);
put_cu_bos:
	aie2_hwctx_put_cu_bos(hwctx);
free_cus:
	kfree(hwctx->cus);
	hwctx->cus = NULL;
	return ret;
}

static void aie2_cmd_wait(struct amdxdna_hwctx *hwctx, u64 seq)
{
	struct dma_fence *out_fence = aie2_cmd_get_out_fence(hwctx, seq);
	struct amdxdna_dev *xdna = hwctx->client->xdna;

	if (!out_fence) {
		XDNA_ERR(xdna, "Failed to get fence");
		return;
	}

	mutex_unlock(&xdna->dev_lock);
	dma_fence_wait_timeout(out_fence, false, MAX_SCHEDULE_TIMEOUT);
	mutex_lock(&xdna->dev_lock);
	dma_fence_put(out_fence);
}

static int aie2_hwctx_attach_debug_bo(struct amdxdna_hwctx *hwctx, u32 bo_hdl)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_drv_cmd *cmd;
	struct amdxdna_gem_obj *abo;
	u64 seq;
	int ret;

	abo = amdxdna_gem_get_obj(client, bo_hdl, AMDXDNA_BO_DEV);
	if (!abo) {
		XDNA_ERR(xdna, "Get bo %d failed", bo_hdl);
		return -EINVAL;
	}

	if (hwctx->priv->debug_bo ||
	    abo->assigned_hwctx != AMDXDNA_INVALID_CTX_HANDLE) {
		ret = -EBUSY;
		goto put_obj;
	}

	cmd = kzalloc_obj(*cmd);
	if (!cmd) {
		ret = -ENOMEM;
		goto put_obj;
	}
	kref_init(&cmd->refcnt);
	cmd->opcode = ATTACH_DEBUG_BO;

	abo->assigned_hwctx = hwctx->id;
	hwctx->priv->debug_bo = abo;	/* transfer lookup ref to priv */

	/*
	 * Fire and forget: neither the local submit return nor the firmware
	 * result is checked. If attach fails for any reason the driver still
	 * reflects the BO as attached; the user will see an error on the next
	 * SYNC_DEBUG_BO. Debug BO is optional and best-effort.
	 *
	 * dev_lock is dropped so down_interruptible() on job_sem can block
	 * without preventing TDR from acquiring dev_lock to recover stalled
	 * jobs. client_lock is still held by the ioctl caller, so the hwctx
	 * cannot be destroyed during this window.
	 */
	mutex_unlock(&xdna->dev_lock);
	amdxdna_cmd_submit(client, cmd, AMDXDNA_INVALID_BO_HANDLE,
			   &bo_hdl, 1, hwctx->id, &seq);
	mutex_lock(&xdna->dev_lock);

	aie2_cmd_put(cmd);
	XDNA_DBG(xdna, "Attached debug BO %d to %s", bo_hdl, hwctx->name);
	return 0;

put_obj:
	amdxdna_gem_put_obj_async(abo);
	return ret;
}

static int aie2_hwctx_detach_debug_bo(struct amdxdna_hwctx *hwctx, u32 bo_hdl)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_drv_cmd *cmd;
	struct amdxdna_gem_obj *abo;
	u64 seq;
	int ret;

	abo = amdxdna_gem_get_obj(client, bo_hdl, AMDXDNA_BO_DEV);
	if (!abo) {
		XDNA_ERR(xdna, "Get bo %d failed", bo_hdl);
		return -EINVAL;
	}

	if (abo->assigned_hwctx != hwctx->id) {
		ret = -EINVAL;
		goto put_obj;
	}
	drm_WARN_ON(&xdna->ddev, hwctx->priv->debug_bo != abo);

	cmd = kzalloc_obj(*cmd);
	if (!cmd) {
		ret = -ENOMEM;
		goto put_obj;
	}
	kref_init(&cmd->refcnt);
	cmd->opcode = DETACH_DEBUG_BO;

	hwctx->priv->debug_bo = NULL;

	/*
	 * dev_lock is dropped so down_interruptible() on job_sem can block
	 * without preventing TDR from acquiring dev_lock to recover stalled
	 * jobs. client_lock is still held by the ioctl caller, so the hwctx
	 * cannot be destroyed during this window.
	 *
	 * If submit fails, state is rolled back so the driver still reflects
	 * the BO as attached. The user will see SYNC_DEBUG_BO fail and can
	 * retry REMOVE_DBG_BUF, which succeeds even after a restart of hwctx
	 * because the detach path does not check the firmware result.
	 */
	mutex_unlock(&xdna->dev_lock);
	ret = amdxdna_cmd_submit(client, cmd, AMDXDNA_INVALID_BO_HANDLE,
				 &bo_hdl, 1, hwctx->id, &seq);
	mutex_lock(&xdna->dev_lock);
	if (ret) {
		XDNA_ERR(xdna, "Submit command failed");
		hwctx->priv->debug_bo = abo;
		goto put_cmd;
	}

	/* Wait for the command to complete or be aborted, but ignore the
	 * result: by the time we return the device heap range is safe to
	 * reuse regardless of whether firmware processed DETACH or TDR reset
	 * the context.
	 */
	aie2_cmd_wait(hwctx, seq);

	abo->assigned_hwctx = AMDXDNA_INVALID_CTX_HANDLE;
	amdxdna_gem_put_obj_async(abo);	/* priv ref */
	amdxdna_gem_put_obj_async(abo);	/* lookup ref */
	aie2_cmd_put(cmd);
	XDNA_DBG(xdna, "Detached debug BO %d from %s", bo_hdl, hwctx->name);
	return 0;

put_cmd:
	aie2_cmd_put(cmd);
put_obj:
	amdxdna_gem_put_obj_async(abo);
	return ret;
}

int aie2_hwctx_config(struct amdxdna_hwctx *hwctx, u32 type, u64 value, void *buf, u32 size)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	switch (type) {
	case DRM_AMDXDNA_HWCTX_CONFIG_CU:
		return aie2_hwctx_cu_config(hwctx, buf, size);
	case DRM_AMDXDNA_HWCTX_ASSIGN_DBG_BUF:
		return aie2_hwctx_attach_debug_bo(hwctx, (u32)value);
	case DRM_AMDXDNA_HWCTX_REMOVE_DBG_BUF:
		return aie2_hwctx_detach_debug_bo(hwctx, (u32)value);
	default:
		XDNA_DBG(xdna, "Not supported type %d", type);
		return -EOPNOTSUPP;
	}
}

int aie2_hwctx_sync_debug_bo(struct amdxdna_hwctx *hwctx, u32 debug_bo_hdl)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_drv_cmd *cmd;
	u64 seq;
	int ret;

	cmd = kzalloc_obj(*cmd);
	if (!cmd)
		return -ENOMEM;
	kref_init(&cmd->refcnt);

	cmd->opcode = SYNC_DEBUG_BO;

	/*
	 * dev_lock is dropped so down_interruptible() on job_sem can block
	 * without preventing TDR from acquiring dev_lock to recover stalled
	 * jobs. client_lock is still held by the ioctl caller, so the hwctx
	 * cannot be destroyed during this window.
	 */
	mutex_unlock(&xdna->dev_lock);
	ret = amdxdna_cmd_submit(client, cmd, AMDXDNA_INVALID_BO_HANDLE,
				 &debug_bo_hdl, 1, hwctx->id, &seq);
	mutex_lock(&xdna->dev_lock);
	if (ret) {
		XDNA_ERR(xdna, "Submit command failed");
		goto put_cmd;
	}

	aie2_cmd_wait(hwctx, seq);
	if (cmd->result) {
		XDNA_ERR(xdna, "Response failure 0x%x", cmd->result);
		ret = -EINVAL;
	}

put_cmd:
	aie2_cmd_put(cmd);
	return ret;
}

int aie2_cmd_submit(struct amdxdna_hwctx *hwctx, struct amdxdna_sched_job *job, u64 *seq)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct dma_fence_chain *chain;
	int ret;

	/*
	 * Hold a reference on the submitter's address space until the job
	 * completes: the device works on the submitter's memory while the job
	 * runs. Take it before the job is counted, so failing to get it only
	 * fails the submission.
	 */
	if (!mmget_not_zero(job->mm)) {
		XDNA_ERR(xdna, "Failed to get mm reference");
		return -ESRCH;
	}

	ret = down_interruptible(&hwctx->priv->job_sem);
	if (ret) {
		XDNA_ERR(xdna, "Grab job sem failed, ret %d", ret);
		goto put_mm;
	}

	chain = dma_fence_chain_alloc();
	if (!chain) {
		XDNA_ERR(xdna, "Alloc fence chain failed");
		ret = -ENOMEM;
		goto up_sem;
	}

	job->aie2_job_fence = aie2_fence_create(hwctx);
	if (!job->aie2_job_fence) {
		XDNA_ERR(xdna, "Failed to create fence");
		ret = -ENOMEM;
		goto free_chain;
	}

wait_unpause:
	/*
	 * A paused context has no fw context until it is restarted or aborted.
	 * Wait for that here rather than parking the job, so that the ranges
	 * the job uses are faulted back in, in this context, right before the
	 * job runs. The wait is interruptible, not freezable: the caller holds
	 * hwctx_srcu, so the freezer unwinds the submit and the ioctl restarts
	 * after resume. The job is not counted yet, so nothing waits for it.
	 */
	ret = wait_event_interruptible(hwctx->priv->job_unpause_wq,
				       !READ_ONCE(hwctx->priv->job_paused));
	if (ret)
		goto put_fence;

	/*
	 * Start the attempt: the job is counted from here, and running it takes
	 * io_lock alone, so notifier_lock and io_lock are never nested.
	 *
	 * The counters count submission attempts, by design. An attempt that
	 * runs nothing, after a pause or abort below, is canceled: it ends
	 * rather than being taken back out of the submitted count, so that both
	 * counters only grow. The context status then reports each canceled
	 * attempt as one more submission and completion.
	 */
	ret = amdxdna_hwctx_job_start(hwctx, job);
	if (ret)
		goto put_fence;

	mutex_lock(&hwctx->io_lock);
	if (hwctx->priv->job_paused) {
		/*
		 * Paused since the wait above. The job is counted, so it must not
		 * wait for the restart: cancel this attempt and wait again,
		 * uncounted.
		 */
		mutex_unlock(&hwctx->io_lock);
		amdxdna_hwctx_job_end(hwctx);
		goto wait_unpause;
	}
	/*
	 * An unpaused context without a mailbox channel was aborted or failed
	 * to restart: cancel this attempt and fail the submit. The channel
	 * cannot go away until io_lock is dropped, because stopping a context
	 * pauses it first, so aie2_job_run() below still finds it.
	 */
	if (!hwctx->priv->mbox_chann) {
		mutex_unlock(&hwctx->io_lock);
		amdxdna_hwctx_job_end(hwctx);
		ret = -ENODEV;
		goto put_fence;
	}
	job->seq = hwctx->priv->seq++;
	if (job->drv_cmd)
		kref_get(&job->drv_cmd->refcnt);
	*seq = job->seq;
	drm_syncobj_add_point(hwctx->priv->syncobj, chain, job->aie2_job_fence, *seq);
	aie2_job_run(job);
	/* job may be freed now, do not access it */
	mutex_unlock(&hwctx->io_lock);

	return 0;

put_fence:
	dma_fence_put(job->aie2_job_fence);
free_chain:
	dma_fence_chain_free(chain);
up_sem:
	up(&hwctx->priv->job_sem);
put_mm:
	/*
	 * Not the last mm_users reference: job->mm is current->mm, and the
	 * submitting task holds its own until the ioctl returns.
	 */
	mmput(job->mm);
	return ret;
}

int aie2_hwctx_heap_expand(struct amdxdna_hwctx *hwctx,
			   struct amdxdna_gem_obj *heap)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	u64 addr;
	int ret;

	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		return ret;

	/*
	 * dev_lock was dropped above. A hwctx aborted for destroy meanwhile, or
	 * left stopped by a failed TDR or resume restart, has no fw context.
	 * Skip it: a later restart adds every heap up to last_attached_heap,
	 * this one included.
	 */
	if (hwctx->fw_ctx_id == (u32)-1)
		goto put_pm;

	addr = amdxdna_obj_dma_addr(heap);
	ret = aie2_add_host_buf(xdna->dev_handle, hwctx->fw_ctx_id,
				addr, heap->mem.size);
	if (ret) {
		XDNA_ERR(xdna, "Add heap failed hwctx %s 0x%lx ret %d",
			 hwctx->name, heap->mem.size, ret);
	}

put_pm:
	amdxdna_pm_suspend_put(xdna);

	return ret;
}
