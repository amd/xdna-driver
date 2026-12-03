// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_device.h>
#include <drm/drm_gem.h>
#include <drm/drm_gem_shmem_helper.h>
#include <drm/drm_print.h>
#include <drm/gpu_scheduler.h>
#include <linux/minmax.h>
#include <linux/overflow.h>
#include <linux/sched/mm.h>
#include <linux/timekeeping.h>
#include <linux/types.h>

#include "aie.h"
#include "aie4.h"
#include "aie4_host_queue.h"
#include "aie4_msg_priv.h"
#include "amdxdna_ctx.h"
#include "amdxdna_gem.h"
#include "amdxdna_mailbox.h"
#include "amdxdna_mailbox_helper.h"
#include "amdxdna_drv.h"
#include "amdxdna_pm.h"
#include "trace/events/amdxdna.h"

#define CTX_INVALID_ID			(~0U)
#define CTX_INVALID_DOORBELL		AMDXDNA_INVALID_DOORBELL_OFFSET

static void job_worker(struct work_struct *work);

static struct cert_comp *aie4_lookup_cert_comp(struct amdxdna_dev_hdl *ndev, u32 msix_idx)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct cert_comp *cert_comp;
	int ret;

	guard(mutex)(&ndev->cert_comp_lock);

	cert_comp = xa_load(&ndev->cert_comp_xa, msix_idx);
	if (cert_comp) {
		kref_get(&cert_comp->kref);
		return cert_comp;
	}

	cert_comp = kzalloc_obj(*cert_comp);
	if (!cert_comp)
		return ERR_PTR(-ENOMEM);

	cert_comp->ndev = ndev;
	cert_comp->msix_idx = msix_idx;
	cert_comp->irq = -ENOENT;
	init_waitqueue_head(&cert_comp->waitq);
	kref_init(&cert_comp->kref);

	/* Transport-specific: PCI wires an MSI-X irq, platform an IPI callback. */
	ret = aie4_request_notification(cert_comp);
	if (ret) {
		XDNA_ERR(xdna, "request notification for msix idx %u failed %d", msix_idx, ret);
		goto free_cert_comp;
	}

	ret = xa_err(xa_store(&ndev->cert_comp_xa, msix_idx, cert_comp, GFP_KERNEL));
	if (ret) {
		XDNA_ERR(xdna, "store cert_comp for msix idx %u failed %d", msix_idx, ret);
		goto free_irq;
	}

	return cert_comp;

free_irq:
	aie4_free_notification(cert_comp);
free_cert_comp:
	kfree(cert_comp);
	return ERR_PTR(ret);
}

static void cert_comp_release(struct kref *kref)
{
	struct cert_comp *cert_comp = container_of(kref, struct cert_comp, kref);
	struct amdxdna_dev_hdl *ndev = cert_comp->ndev;

	xa_erase(&ndev->cert_comp_xa, cert_comp->msix_idx);
	aie4_free_notification(cert_comp);
	kfree(cert_comp);
}

static void aie4_put_cert_comp(struct cert_comp *cert_comp)
{
	struct amdxdna_dev_hdl *ndev = cert_comp->ndev;

	guard(mutex)(&ndev->cert_comp_lock);

	kref_put(&cert_comp->kref, cert_comp_release);
}

static struct cert_comp *aie4_get_cert_comp(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct cert_comp *cert_comp;

	/*
	 * priv->cert_comp is the per-hwctx field, guarded by io_lock.  A non-NULL
	 * value means this ctx still holds its link-ref, so the object is alive and
	 * the kref_get here cannot race the free (which only happens once the field
	 * is cleared under io_lock in aie4_hwctx_destroy()).
	 */
	guard(mutex)(&priv->io_lock);

	cert_comp = priv->cert_comp;
	if (cert_comp)
		kref_get(&cert_comp->kref);

	return cert_comp;
}

/*
 * Returns the restore id firmware handed back - non-zero once the state has
 * been parked for a later replay, 0 when the context is gone but nothing was
 * preserved - or a negative errno if firmware did not confirm the destroy.
 *
 * A negative errno does not mean the context survived.  Firmware keeps tearing
 * a context down even when it reports an error, and resets the AIE4 if that is
 * what it takes, so the caller treats the ctx as gone on every reply.  Most
 * errors are parameter checks - an id that does not exist or belongs to another
 * VF - which leave nothing behind to retry.
 *
 * NO_RESTORE is a non-zero status but not a failed message: the ctx is torn
 * down and its resources released, so it maps to an id of 0.  A ctx that
 * failed to preempt is reported separately, as an async error event.  See
 * aie4_hwctx_destroy() for what the caller does with each reply.
 */
static int aie4_msg_destroy_context(struct amdxdna_dev_hdl *ndev, u32 hw_context_id,
				    bool graceful)
{
	DECLARE_AIE_MSG(aie4_msg_destroy_hw_context, AIE4_MSG_OP_DESTROY_HW_CONTEXT);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	req.hw_context_id = hw_context_id;
	req.graceful_flag = FIELD_PREP(AIE4_MSG_GRACEFUL_FLAG, graceful);
	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		if (graceful && resp.status == AIE4_MSG_STATUS_NO_RESTORE) {
			XDNA_DBG(xdna, "ctx id %d destroyed, nothing to restore",
				 hw_context_id);
			return 0;
		}

		XDNA_WARN(xdna, "destroy ctx id %d failed %d, status 0x%x",
			  hw_context_id, ret, resp.status);
		return ret;
	}

	return graceful ? resp.restore_id : 0;
}

/* Release the debug buffer of @type, taken on attach. */
static void aie4_hwctx_put_fw_buf(struct amdxdna_hwctx *hwctx, u32 type)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	priv->fw_buf_bo[type]->assigned_hwctx = AMDXDNA_INVALID_CTX_HANDLE;
	/* Drop the reference taken when the buffer was attached. */
	amdxdna_gem_put_obj_async(priv->fw_buf_bo[type]);
	priv->fw_buf_bo[type] = NULL;
}

static int aie4_fw_buf_property(u32 type)
{
	switch (type) {
	case AMDXDNA_FW_BUF_LOG:
		return AIE4_CONFIGURE_HW_CONTEXT_PROPERTY_CERT_LOG_BUFFER;
	case AMDXDNA_FW_BUF_DEBUG:
		return AIE4_CONFIGURE_HW_CONTEXT_PROPERTY_CERT_DEBUG_BUFFER;
	case AMDXDNA_FW_BUF_TRACE:
		return AIE4_CONFIGURE_HW_CONTEXT_PROPERTY_CERT_TRACE_BUFFER;
	case AMDXDNA_FW_BUF_DBG_Q:
		return AIE4_CONFIGURE_HW_CONTEXT_PROPERTY_CERT_DEBUG_QUEUE;
	default:
		return -EOPNOTSUPP;
	}
}

/* Release all attached debug buffers. */
static void aie4_hwctx_put_fw_bufs(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	u32 type;

	for (type = 0; type < ARRAY_SIZE(priv->fw_buf_bo); type++) {
		if (priv->fw_buf_bo[type])
			aie4_hwctx_put_fw_buf(hwctx, type);
	}
}

/*
 * Configure the attached debug buffers on the firmware context, or remove
 * them from it. Suspend and resume recreate the firmware context, so the
 * buffers are removed first and configured again afterwards.
 */
static void aie4_hwctx_cfg_fw_bufs(struct amdxdna_hwctx *hwctx, bool attach)
{
	struct aie4_msg_context_config_cert_logging none = { };
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	u32 type;
	int ret;

	for (type = 0; type < ARRAY_SIZE(priv->fw_buf_bo); type++) {
		if (!priv->fw_buf_bo[type])
			continue;
		ret = aie4_configure_hw_context_cert_log(xdna->dev_handle, priv->hw_ctx_id,
							 aie4_fw_buf_property(type),
							 attach ? &priv->fw_buf_cl[type] : &none);
		if (ret)
			XDNA_WARN(xdna, "%s debug buffer type %u on %s failed, ret %d",
				  attach ? "Configure" : "Remove", type, hwctx->name, ret);
	}
}

/*
 * Resolve the partition this context runs in. Parts that partition per hwctx
 * create one sized to the context's own tile request, at the column userspace
 * asked for or wherever firmware chooses when it asked for none; the rest
 * adopt the device-wide partition made at probe.
 */
static int aie4_hwctx_partition_get(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	u32 core_rows = ndev->aie.metadata.core.row_count;
	u32 col_start = hwctx->qos.user_start_col;
	u32 col_count;

	/*
	 * The device-wide partition really does start at column 0, and an
	 * auto-placed one has no start to report, so 0 serves both; only an
	 * explicit request overrides it below. Assigned rather than left at
	 * the initial value, because a reset or resume calls
	 * aie4_hwctx_create() again on a context that already ran.
	 */
	hwctx->start_col = 0;

	if (!AIE4_PART_PER_HWCTX(xdna)) {
		hwctx->priv->partition_id = ndev->partition_id;
		hwctx->num_col = ndev->total_col;
		return 0;
	}

	if (!core_rows) {
		XDNA_ERR(xdna, "core tile row count is zero");
		return -EINVAL;
	}

	/*
	 * Firmware takes column counts in multiples of AIE4_PART_COL_ALIGN,
	 * which is also the smallest partition it will create. Reject a width
	 * that does not already satisfy both rather than widening it here, so
	 * the sizing policy stays in firmware alone.
	 */
	col_count = DIV_ROUND_UP(hwctx->num_tiles, core_rows);
	if (!IS_ALIGNED(col_count, AIE4_PART_COL_ALIGN)) {
		XDNA_ERR(xdna, "ctx needs %u columns, not a multiple of %u",
			 col_count, AIE4_PART_COL_ALIGN);
		return -EINVAL;
	}

	if (col_count > ndev->total_col) {
		XDNA_ERR(xdna, "ctx needs %u columns, device has %u",
			 col_count, ndev->total_col);
		return -EINVAL;
	}

	/*
	 * A start column asked for by userspace is a hard requirement, not a
	 * hint: firmware places the partition there or fails the request. The
	 * bound is checked in two steps so the sum cannot wrap. Firmware has
	 * no alignment requirement on the start column, unlike the width, so
	 * none is imposed here either.
	 */
	if (col_start == USER_START_COL_NOT_REQUESTED) {
		col_start = AIE4_PART_AUTO_COL;
	} else {
		if (col_start >= ndev->total_col ||
		    col_count > ndev->total_col - col_start) {
			XDNA_ERR(xdna, "ctx wants columns %u..%u, device has %u",
				 col_start, col_start + col_count - 1,
				 ndev->total_col);
			return -ERANGE;
		}
		hwctx->start_col = col_start;
	}

	/* Feeds the aie-partitions view and bounds the tile read/write ioctls. */
	hwctx->num_col = col_count;

	return aie4_partition_create(ndev, col_start, col_count,
				     &hwctx->priv->partition_id);
}

/*
 * Release the partition taken by aie4_hwctx_partition_get(). Only a per-hwctx
 * partition is destroyed; a device-wide one outlives every context. Pass
 * @notify_fw false when firmware state is being discarded anyway (a reset),
 * so the id is cleared without a message.
 */
static void aie4_hwctx_partition_put(struct amdxdna_hwctx *hwctx, bool notify_fw)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	if (notify_fw && AIE4_PART_PER_HWCTX(xdna) && priv->partition_id)
		aie4_partition_destroy(xdna->dev_handle, priv->partition_id);

	priv->partition_id = 0;
}

int aie4_hwctx_create(struct amdxdna_hwctx *hwctx)
{
	DECLARE_AIE_MSG(aie4_msg_create_hw_context, AIE4_MSG_OP_CREATE_HW_CONTEXT);
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct cert_comp *cert_comp;
	dma_addr_t hsa_addr;
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	if (!hwctx->num_tiles) {
		XDNA_ERR(xdna, "invalid request, num_tiles %d", hwctx->num_tiles);
		return -EINVAL;
	}

	ret = aie4_hwctx_partition_get(hwctx);
	if (ret)
		return ret;

	if (!priv->partition_id) {
		XDNA_ERR(xdna, "invalid request partition_id %u", priv->partition_id);
		return -EINVAL;
	}

	req.partition_id = priv->partition_id;
	req.request_num_tiles = hwctx->num_tiles;
	req.pasid = aie4_msg_pasid(client);
	req.priority_band = aie4_qos2dev_priority_band(hwctx->qos.priority);
	req.priority_level = aie4_band_to_priority_level(req.priority_band);
	req.restore_id = priv->restore_id;
	hsa_addr = priv->drv_umq_buf ? priv->drv_umq_buf->dma_addr :
				       amdxdna_gem_dev_addr(priv->umq_bo);
	req.hsa_addr_high = upper_32_bits(hsa_addr);
	req.hsa_addr_low = lower_32_bits(hsa_addr);

	XDNA_DBG(xdna, "pasid 0x%x, num_tiles %d, hsa[0x%x 0x%x]",
		 req.pasid, req.request_num_tiles, req.hsa_addr_high, req.hsa_addr_low);

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	/*
	 * Clear the id and state even on failure: the reply does not say whether
	 * firmware consumed the id, and a create with a consumed id is rejected.
	 */
	priv->restore_id = 0;
	priv->restore_state = AIE4_CTX_RESTORE_NONE;
	if (ret) {
		XDNA_ERR(xdna, "create ctx failed: %d", ret);
		goto err_partition;
	}

	XDNA_DBG(xdna, "resp msix: %d, ctx id: %d, doorbell: %d",
		 resp.job_complete_msix_idx, resp.hw_context_id,
		 resp.doorbell_offset);

	/* Send per-context DPM QoS parameters to firmware before publishing the ctx. */
	aie4_configure_hw_context_dpm(ndev, resp.hw_context_id, &hwctx->qos);

	/* setup interrupt completion per msix index */
	cert_comp = aie4_lookup_cert_comp(ndev, resp.job_complete_msix_idx);
	if (IS_ERR(cert_comp)) {
		aie4_msg_destroy_context(ndev, resp.hw_context_id, false);
		ret = PTR_ERR(cert_comp);
		goto err_partition;
	}

	priv->hw_ctx_id = resp.hw_context_id;

	/*
	 * Mirror the firmware hardware context id onto the common hwctx so the
	 * shared status/telemetry paths can key on it, which gives
	 * amdxdna_drm_hwctx_entry a real hwctx_id. The column span that goes
	 * with it was set alongside the partition in aie4_hwctx_partition_get(),
	 * which owns start_col too, so do not touch it here.
	 */
	hwctx->fw_ctx_id = resp.hw_context_id;

	/* Pairs with aie4_hwctx_destroy(): re-attach debug buffers after resume or reset. */
	aie4_hwctx_cfg_fw_bufs(hwctx, true);

	if (priv->kernel_submit) {
		/*
		 * Kernel-mode submission: set up this context's doorbell kick target
		 * (transport-specific, via aie4_doorbell_setup) so the driver can ring
		 * it, and keep it out of user space (hand back an invalid offset so the
		 * doorbell cannot be mmap'd/rung by the user).
		 *
		 * Publish under io_lock so a concurrent submitter - which reads the
		 * connected sentinel and rings the doorbell under io_lock - cannot, on a
		 * TDR recreate of a live ctx, observe a torn or stale kick target.
		 * priv->cert_comp is the connected sentinel; publish it last, after the
		 * doorbell is set up, so a submitter that observes the ctx connected also
		 * sees a valid doorbell.
		 */
		mutex_lock(&priv->io_lock);
		ret = aie4_doorbell_setup(hwctx, &resp);
		if (ret) {
			mutex_unlock(&priv->io_lock);
			aie4_put_cert_comp(cert_comp);
			aie4_msg_destroy_context(ndev, resp.hw_context_id, false);
			/* Match a clean teardown so a later fini does not re-destroy. */
			priv->hw_ctx_id = CTX_INVALID_ID;
			hwctx->fw_ctx_id = -1;
			goto err_partition;
		}
		WRITE_ONCE(priv->has_reset, false);
		/*
		 * Consume the cached ctx-error report on (re)connect. The faulting
		 * job (if any) already read it during the reset drain; clearing here
		 * also covers a reset that timed out nothing (empty running list), so
		 * a later unrelated reset cannot observe a stale report. It also
		 * doubles as the "faulting job already timed out" marker for the drain
		 * (see job_worker), so the next reset starts from a clean slate.
		 */
		priv->cached_ctx_error_valid = false;
		/* Publish the connected sentinel last (see comment above). */
		WRITE_ONCE(priv->cert_comp, cert_comp);
		mutex_unlock(&priv->io_lock);
		hwctx->doorbell_offset = CTX_INVALID_DOORBELL;
		wake_up_all(&priv->job_list_wq);
	} else {
		/* User-mode submission: hand the doorbell to user space to ring. */
		mutex_lock(&priv->io_lock);
		WRITE_ONCE(priv->cert_comp, cert_comp);
		mutex_unlock(&priv->io_lock);
		hwctx->doorbell_offset = resp.doorbell_offset;
	}

	return 0;

err_partition:
	aie4_hwctx_partition_put(hwctx, true);
	return ret;
}

/*
 * The connected sentinel for the submit wait gate: a linked cert_comp means the
 * ctx is created and (for kernel submission) its doorbell is set up.  Read
 * locklessly (a pointer null-check, never a dereference); create publishes it as
 * the last store under io_lock and destroy clears it first, so "connected"
 * implies a valid doorbell.
 */
static bool aie4_hwctx_connected(struct amdxdna_hwctx *hwctx)
{
	return !!READ_ONCE(hwctx->priv->cert_comp);
}

static bool aie4_hwctx_has_reset(struct amdxdna_hwctx *hwctx)
{
	return READ_ONCE(hwctx->priv->has_reset);
}

/*
 * Driver suspend gracefully destroys the in-flight hwctx so that the
 * subsequent resume can bring those hwctx back properly.
 *
 * The graceful flag asks firmware to clean up an in-flight hwctx gracefully:
 * stop it at a preemption point rather than mid-job, and save its state so a
 * later create can pick it up. It handles the following scenarios:
 *
 * No | firmware reply           | destroy returns | suspend        | resume
 * ---|--------------------------|-----------------|----------------|---------------------------
 * 1  | SUCCESS, restore_id != 0 | restore id      | save ctx state | restore ctx, resume jobs
 * 2  | NO_RESTORE (status 0x4)  | 0               | abort jobs     | new ctx, jobs were aborted
 * 3  | ERROR (status 0x1)       | -EINVAL         | log error      | new ctx, restart jobs
 * 4  | no reply (timeout)       | -ETIME          | log error      | new ctx, restart jobs
 *
 * Row 1: firmware returns SUCCESS with a nonzero restore id when it has
 * preempted the ctx and saved the ctx state. The state goes into the firmware
 * context restore pool. A firmware suspend wipes that pool, so the driver
 * copies the pool into a buffer of its own before the power transition
 * happens. On resume the driver writes back the restore pool to firmware
 * before creating any ctx. The create ctx request from the driver passes the
 * restore id to firmware, which then restores the state from the pool, and
 * the in-flight job carries on from where it was preempted.
 *
 * Row 2: firmware returns NO_RESTORE when it cannot preempt the ctx, so it
 * never reaches a point where the state can be saved. NO_RESTORE means
 * firmware destroyed the ctx without preserving it, so its parked jobs can no
 * longer be re-driven and hence suspend aborts them. The resume then builds an
 * empty ctx. Aborting sets each command to ERT_CMD_STATE_ABORT, so user space
 * gets its commands back instead of waiting on them, and has to resubmit.
 *
 * Rows 3 and 4: firmware returns ERROR, or does not reply in time. Neither
 * saves any state, but the ctx is still gone: firmware keeps destroying a ctx
 * even when it reports an error. Nothing can stop the suspend here anyway -
 * aie4_hwctx_destroy() returns void, so the failure never reaches it - and the
 * power transition wipes firmware state regardless. The jobs stay queued, and
 * resume builds a new ctx and runs them again from the start. This is what the
 * driver did before graceful destroy and is kept unchanged; escalating
 * repeated destroy errors to a device reset is left to a later change.
 *
 * All four rows are graceful destroys; a non-graceful destroy never asks for a
 * restore id and never reports NO_RESTORE.
 *
 * On resume, a create ctx request that firmware fails with a restore id is
 * retried once from scratch, as in row 3. The create already cleared the
 * restore id, so it is not used again. A create that fails before it sends
 * the request keeps the id and is not retried. Any other failed create is
 * handled the same way on every row. aie4_hwctx_resume_all() stops at that
 * ctx and returns the error, so some ctx are created and some are not. The
 * resume callback, aie4_vf_resume() or aie4_classic_resume(), then destroys
 * every ctx as AIE4_HWCTX_ERROR, drains their jobs so user space gets its
 * commands back, stops the hardware and fails the resume. A failed reset does
 * the same.
 */
void aie4_hwctx_destroy(struct amdxdna_hwctx *hwctx, enum aie4_hwctx_flags flags)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	bool graceful = (flags == AIE4_HWCTX_GRACEFUL);
	struct cert_comp *cert_comp;
	bool no_restore = false;
	bool has_reset = false;
	u16 restore_id = 0;
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	if (flags == AIE4_HWCTX_DISCONNECT || flags == AIE4_HWCTX_ERROR)
		has_reset = true;

	/*
	 * Disconnect: latch the reset reason and clear priv->cert_comp (the
	 * connected sentinel) together under io_lock - the field's lock - then wake
	 * completion waiters and drop the ref.  Clearing the field first (before
	 * tearing down the firmware context) makes a waiter on cert_comp->waitq
	 * observe the disconnect and retry (-EAGAIN) rather than mistaking it for
	 * completion, and the submit gate reads the ctx as disconnected.  has_reset
	 * is set before the wake so a worker parked in wait_till_seq_completed()
	 * takes the drain path rather than re-parking its in-flight job.  The
	 * kref_put runs under cert_comp_lock (aie4_put_cert_comp).
	 */
	mutex_lock(&priv->io_lock);
	if (has_reset)
		WRITE_ONCE(priv->has_reset, true);
	cert_comp = priv->cert_comp;
	WRITE_ONCE(priv->cert_comp, NULL);
	mutex_unlock(&priv->io_lock);

	if (cert_comp) {
		wake_up_all(&cert_comp->waitq);
		aie4_put_cert_comp(cert_comp);
	}

	/*
	 * On a reset, wake any submitter parked in
	 * wait_till_connected_hsa_not_full(). One that has already published a
	 * prefix observes has_reset and unwinds with -ECONNRESET rather than
	 * waiting for the recreate (which runs after aie4_hwctx_wait_for_running()),
	 * so it releases pending_head. A first-command submitter (nothing
	 * published) instead re-checks and keeps waiting for the recreate; it is
	 * PENDING, so wait_for_running() does not block on it.
	 */
	if (priv->kernel_submit && has_reset)
		wake_up_all(&priv->job_list_wq);

	if (flags != AIE4_HWCTX_DISCONNECT && priv->hw_ctx_id != CTX_INVALID_ID) {
		/*
		 * Pairs with aie4_hwctx_create(): detach debug buffers.
		 * On error, skip it; firmware drops them with the context.
		 */
		if (flags != AIE4_HWCTX_ERROR)
			aie4_hwctx_cfg_fw_bufs(hwctx, false);
		ret = aie4_msg_destroy_context(ndev, priv->hw_ctx_id, graceful);
		if (ret > 0)
			restore_id = ret;
		else if (graceful && !ret)
			no_restore = true;
	}

	/* Report the outcome to the caller; see the table above. */
	priv->restore_id = restore_id;
	priv->restore_state = no_restore ? AIE4_CTX_RESTORE_LOST :
					   AIE4_CTX_RESTORE_NONE;
	if (graceful) {
		if (no_restore)
			XDNA_WARN(xdna, "ctx %s state not preserved by graceful destroy",
				  hwctx->name);
		XDNA_DBG(xdna, "ctx %s graceful destroy, restore id %u", hwctx->name,
			 priv->restore_id);
	}

	priv->hw_ctx_id = CTX_INVALID_ID;
	hwctx->fw_ctx_id = -1;
	hwctx->doorbell_offset = CTX_INVALID_DOORBELL;

	/*
	 * Firmware refuses to destroy a partition that still has contexts, so
	 * this has to follow the context destroy above. A disconnect never sent
	 * that destroy because the reset discards firmware state anyway, so it
	 * clears the id without a message.
	 */
	aie4_hwctx_partition_put(hwctx, flags != AIE4_HWCTX_DISCONNECT);

	/*
	 * On a non-reset teardown (NORMAL suspend / fini), quiesce the worker so
	 * running_job_list is stable for aie4_hwctx_resume_jobs() (suspend) or the
	 * fini abort loop. The worker observes the disconnect (cert_comp unlinked
	 * and its waitq woken above), re-parks its in-flight job at the head of
	 * running_job_list, and returns, so cancel_work_sync() completes rather
	 * than blocking.
	 *
	 * On a reset (ERROR/DISCONNECT, has_reset set) do NOT cancel the worker:
	 * it must stay live to drain the list (timeout head, abort rest), which
	 * aie4_hwctx_wait_for_running() waits out before the ctx is recreated.
	 */
	if (priv->kernel_submit && !has_reset)
		cancel_work_sync(&priv->job_work);
}

/*
 * Fill @cmd_abo's data region with the cached aie4 context health report as a
 * struct amdxdna_ctx_health_data (version 1) so user space can read it after
 * the command is marked timed out. If no report was cached for this context,
 * the per-generation fields are zeroed. The cached report is not consumed here:
 * the job worker's reset path (aie4_hwctx_has_reset) attaches it to the faulting
 * head job and clears it exactly once after that job is timed out, so a later
 * unrelated reset cannot observe a stale report. Caller must hold
 * io_lock, which serializes this multi-word read against the async error worker
 * overwriting the cache concurrently.
 */
static void aie4_fill_health_data_locked(struct amdxdna_gem_obj *cmd_abo,
					 struct amdxdna_hwctx *hwctx)
{
	const size_t min_size = offsetof(struct amdxdna_ctx_health_data, aie4.uc_info);
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct aie4_msg_app_health_report *report;
	struct amdxdna_ctx_health_data *health;
	u32 data_total;

	health = amdxdna_cmd_get_data(cmd_abo, &data_total);
	if (!health || data_total < min_size) {
		XDNA_WARN(xdna, "Health data buffer too small: %u min %zu",
			  data_total, min_size);
		return;
	}

	health->version = AMDXDNA_CTX_HEALTH_DATA_V1;
	health->npu_gen = AMDXDNA_NPU_GEN_AIE4;
	health->aie4.ctx_state = 0;
	health->aie4.num_uc = 0;
	health->aie4.ctx_error_type = 0;
	/*
	 * Zero the uc_info tail up front so an empty (no cached report) or
	 * partial (num_uc < capacity) result never exposes stale bytes from the
	 * caller's command BO. Bounded by both the BO's available room and the
	 * field size.
	 */
	memset(health->aie4.uc_info, 0,
	       min_t(u32, data_total - min_size, sizeof(health->aie4.uc_info)));

	if (!priv->cached_ctx_error_valid)
		return;

	report = &priv->cached_ctx_error.app_health_report;
	health->aie4.ctx_state = FIELD_GET(AIE4_APP_HEALTH_CTX_STATUS, report->ctx_num_uc);
	health->aie4.ctx_error_type = priv->cached_ctx_error.error_type;

	if (data_total > min_size) {
		u32 max_uc = (data_total - min_size) / sizeof(struct uc_health_info);
		u32 num_uc = FIELD_GET(AIE4_APP_HEALTH_NUM_UC, report->ctx_num_uc);

		/*
		 * Bound by the fixed firmware source array (report->uc_info has
		 * AIE4_MPNPUFW_MAX_UC_COUNT entries) as well as the user buffer
		 * capacity, so a firmware-reported count cannot drive an
		 * out-of-bounds read of the source or write of the destination.
		 */
		num_uc = min_t(u32, num_uc, AIE4_MPNPUFW_MAX_UC_COUNT);
		num_uc = min_t(u32, num_uc, max_uc);
		if (num_uc)
			memcpy(health->aie4.uc_info, report->uc_info,
			       num_uc * sizeof(struct uc_health_info));
		health->aie4.num_uc = num_uc;
	}
}

/*
 * Fill a command's data region with this context's cached health report. Helper
 * for the kernel-mode timeout/recovery (TDR) path to call on a failing command;
 * the TDR detection and recovery mechanism itself is not implemented here.
 */
void aie4_fill_health_data(struct amdxdna_gem_obj *cmd_abo, struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	mutex_lock(&priv->io_lock);
	aie4_fill_health_data_locked(cmd_abo, hwctx);
	mutex_unlock(&priv->io_lock);
}

static void aie4_hwctx_umq_fini(struct amdxdna_hwctx *hwctx)
{
	if (!hwctx->priv)
		return;

	if (hwctx->priv->drv_umq_buf) {
		amdxdna_free_msg_buff(hwctx->priv->drv_umq_buf);
		hwctx->priv->drv_umq_buf = NULL;
	}
	if (hwctx->priv->umq_bo) {
		amdxdna_gem_put_obj_async(hwctx->priv->umq_bo);
		hwctx->priv->umq_bo = NULL;
	}
}

static int aie4_hwctx_umq_init(struct amdxdna_hwctx *hwctx)
{
	const size_t pkts_sz = CTX_MAX_CMDS * sizeof(struct host_queue_packet);
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	bool level2 = AIE4_HSA_LEVEL2_INDIRECT(xdna);
	u32 indir_entries = level2 ? HSA_MAX_LEVEL2_INDIRECT_ENTRIES :
				    HSA_MAX_LEVEL1_INDIRECT_ENTRIES;
	size_t indir_hdrs_sz = level2 ?
		CTX_MAX_CMDS * sizeof(struct host_queue_indirect_hdr) : 0;
	size_t indir_pkts_sz = CTX_MAX_CMDS * indir_entries *
		sizeof(struct host_indirect_packet_data);
	struct amdxdna_gem_obj *umq_bo;
	struct host_queue_header *qhdr;
	u64 data_dev_addr;
	void *umq_va;
	int ret;
	int i;

	/*
	 * The HSA queue lives in a user-allocated BO (umq_bo_hdl) for user-mode
	 * submission, where the user fully owns the queue content and doorbell.
	 * For kernel-mode submission, the driver fills the queue and rings the
	 * doorbell.
	 *
	 * Under PASID/SVA the device reaches memory through the submitting
	 * process's own page tables, so using the user-allocated umq_bo for
	 * kernel-mode submission is safe: a forged read_index can only make the
	 * owning process complete its own command early, never harming another.
	 *
	 * Without PASID (IOVA/physical mode) the device walks a shared IOMMU
	 * domain.  For kernel-mode submission the driver allocates its own
	 * private queue buffer so that user space cannot directly manipulate
	 * the queue headers or indices via CPU access to umq_bo.  Payload
	 * addresses remain user-supplied and unvalidated; device DMA via those
	 * addresses can still reach any mapping in the shared domain.
	 */
	umq_bo = amdxdna_gem_get_obj(hwctx->client, hwctx->umq_bo_hdl, AMDXDNA_BO_SHARE);
	if (!umq_bo) {
		XDNA_ERR(xdna, "cannot find umq_bo handle %d", hwctx->umq_bo_hdl);
		return -ENOENT;
	}
	priv->umq_bo = umq_bo;

	/* User-mode submission: user owns the queue content, header and doorbell. */
	if (!priv->kernel_submit) {
		if (umq_bo->mem.size < sizeof(*qhdr)) {
			XDNA_ERR(xdna, "umq_bo size %zu is too small",
				 (size_t)umq_bo->mem.size);
			ret = -EINVAL;
			goto err_fini;
		}
		umq_va = amdxdna_gem_vmap(umq_bo);
		if (!umq_va) {
			ret = -ENOMEM;
			goto err_fini;
		}
		qhdr = umq_va;
		priv->umq_read_index = &qhdr->read_index;
		priv->umq_write_index = &qhdr->write_index;
		return 0;
	}

	/*
	 * Kernel-mode submission: driver fills the queue.  When PASID is off,
	 * use a private driver buffer for the full queue so that a malicious
	 * user cannot manipulate the queue structure (headers, read/write
	 * indices) via the shared umq_bo.  Note: packet payload addresses
	 * (instruction_buffer, dtrace_buffer) still originate from the user's
	 * cmd_abo and are not validated here; NO_PASID/IOVA mode remains a
	 * single-trust environment with no full inter-process isolation.
	 */
	if (!amdxdna_pasid_on(hwctx->client)) {
		size_t drv_buf_sz = sizeof(*qhdr) + pkts_sz + indir_hdrs_sz + indir_pkts_sz;

		priv->drv_umq_buf = amdxdna_alloc_msg_buff(xdna, (u32)drv_buf_sz);
		if (IS_ERR(priv->drv_umq_buf)) {
			ret = PTR_ERR(priv->drv_umq_buf);
			priv->drv_umq_buf = NULL;
			goto err_fini;
		}
		umq_va = priv->drv_umq_buf->vaddr;
		data_dev_addr = priv->drv_umq_buf->dma_addr + sizeof(*qhdr);
		/*
		 * The user umq_bo is not used for queue content.  Its
		 * read_index and write_index remain 0 (from the shim's
		 * memset), which user-space poll_command() uses to detect
		 * that the driver is not updating this BO.
		 */
	} else {
		if (umq_bo->mem.size < sizeof(*qhdr) + pkts_sz + indir_hdrs_sz + indir_pkts_sz) {
			XDNA_ERR(xdna, "umq_bo size %zu is too small",
				 (size_t)umq_bo->mem.size);
			ret = -EINVAL;
			goto err_fini;
		}
		umq_va = amdxdna_gem_vmap(umq_bo);
		if (!umq_va) {
			ret = -ENOMEM;
			goto err_fini;
		}
		data_dev_addr = amdxdna_gem_dev_addr(umq_bo) + sizeof(*qhdr);
	}

	qhdr = umq_va;
	priv->umq_read_index = &qhdr->read_index;
	priv->umq_write_index = &qhdr->write_index;
	priv->umq_pkts = umq_va + sizeof(*qhdr);
	if (level2) {
		priv->umq_indirect_hdrs = umq_va + sizeof(*qhdr) + pkts_sz;
		priv->umq_indirect_hdrs_dev_addr = data_dev_addr + pkts_sz;
	}
	priv->umq_indirect_pkts = umq_va + sizeof(*qhdr) + pkts_sz + indir_hdrs_sz;
	priv->umq_indirect_pkts_dev_addr = data_dev_addr + pkts_sz + indir_hdrs_sz;

	/*
	 * For drv_umq_buf, clear the full allocation to avoid leaking stale
	 * kernel data to the device.  For umq_bo, clear only the queue
	 * sub-range (header + packets + indirect pool); umq_bo may be
	 * oversized by the user and a full memset under dev_lock could be
	 * huge.
	 */
	memset(umq_va, 0, priv->drv_umq_buf ? priv->drv_umq_buf->size :
	       sizeof(*qhdr) + pkts_sz + indir_hdrs_sz + indir_pkts_sz);
	priv->write_index = QUEUE_INDEX_START;
	qhdr->read_index = QUEUE_INDEX_START;
	qhdr->write_index = QUEUE_INDEX_START;
	qhdr->version.major = HOST_QUEUE_MAJOR_VERSION;
	qhdr->version.minor = HOST_QUEUE_MINOR_VERSION;
	qhdr->capacity = CTX_MAX_CMDS;
	qhdr->data_address = data_dev_addr;
	for (i = 0; i < CTX_MAX_CMDS; i++)
		priv->umq_pkts[i].pkt_header.common_header.opcode = OPCODE_EXEC_BUF;
	if (level2) {
		for (i = 0; i < CTX_MAX_CMDS; i++) {
			priv->umq_indirect_hdrs[i].header.opcode = OPCODE_EXEC_BUF;
			priv->umq_indirect_hdrs[i].header.distribute = 1;
			priv->umq_indirect_hdrs[i].header.indirect = 1;
		}
	}
	for (i = 0; i < CTX_MAX_CMDS * indir_entries; i++) {
		priv->umq_indirect_pkts[i].header.opcode = OPCODE_EXEC_BUF;
		priv->umq_indirect_pkts[i].header.count = sizeof(struct exec_buf);
		priv->umq_indirect_pkts[i].header.distribute = 1;
	}

	return 0;

err_fini:
	aie4_hwctx_umq_fini(hwctx);
	return ret;
}

int aie4_hwctx_init(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct amdxdna_hwctx_priv *priv;
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_HSA_COMMAND))
		return -EOPNOTSUPP;

	priv = kzalloc_obj(*priv);
	if (!priv)
		return -ENOMEM;
	hwctx->priv = priv;
	priv->hwctx = hwctx;
	/*
	 * Snapshot the device's kernel-mode submission setting (debugfs-tunable)
	 * so it is stable for this ctx's lifetime.
	 */
	priv->kernel_submit = ndev->kernel_submit;

	/*
	 * io_lock guards the per-hwctx cert_comp binding (the connected sentinel)
	 * for every ctx, so initialize it unconditionally.  kzalloc left cert_comp
	 * NULL: disconnected until create links it.
	 */
	mutex_init(&priv->io_lock);

	/*
	 * Kernel-mode submission: the driver fills the queue and rings the
	 * doorbell, so it needs the job machinery.  User-mode submission leaves
	 * the queue and doorbell to user space (no job machinery here).
	 */
	if (priv->kernel_submit) {
		INIT_LIST_HEAD(&priv->pending_job_list);
		INIT_LIST_HEAD(&priv->running_job_list);
		init_waitqueue_head(&priv->job_list_wq);
		INIT_WORK(&priv->job_work, job_worker);
		priv->job_work_q = alloc_ordered_workqueue("%s", 0, hwctx->name);
		if (!priv->job_work_q) {
			XDNA_ERR(xdna, "Create job_work_q failed");
			ret = -ENOMEM;
			goto destroy_lock;
		}
	}

	ret = aie4_hwctx_umq_init(hwctx);
	if (ret)
		goto destroy_wq;

	/*
	 * Resume the device so aie4_hwctx_create() can reach firmware; the create
	 * ioctl holds dev_lock, so use the _locked variant. Drop the ref right
	 * after: the context does not need the device resumed for its lifetime.
	 */
	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		goto umq_fini;

	ret = aie4_hwctx_create(hwctx);
	amdxdna_pm_suspend_put(xdna);
	if (ret)
		goto umq_fini;

	XDNA_DBG(xdna, "hwctx %s init completed (%s submission)", hwctx->name,
		 priv->kernel_submit ? "kernel" : "user");
	return 0;

umq_fini:
	aie4_hwctx_umq_fini(hwctx);
destroy_wq:
	if (priv->kernel_submit)
		destroy_workqueue(priv->job_work_q);
destroy_lock:
	mutex_destroy(&priv->io_lock);
	kfree(priv);
	hwctx->priv = NULL;
	return ret;
}

void aie4_hwctx_fini(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = hwctx->client->xdna;

	/* No job is left: aborted by aie4_hwctx_abort(), or never submitted. */
	drm_WARN_ON(&xdna->ddev, atomic64_read(&hwctx->job_submit_cnt) !=
		    atomic64_read(&hwctx->job_free_cnt));

	/*
	 * Destroy the fw context and partition unless aie4_hwctx_abort() already
	 * did. destroy_workqueue() waits out a job worker pass that may still be
	 * running.
	 */
	aie4_hwctx_destroy(hwctx, AIE4_HWCTX_ERROR);
	if (priv->kernel_submit)
		destroy_workqueue(priv->job_work_q);
	/* The context is gone, so release its debug buffers. */
	aie4_hwctx_put_fw_bufs(hwctx);
	aie4_hwctx_umq_fini(hwctx);
	mutex_destroy(&priv->io_lock);
	kfree(priv);
}

void aie4_hwctx_abort(struct amdxdna_hwctx *hwctx)
{
	/*
	 * The ctx is never recreated, so fail submitters waiting for it to
	 * reconnect. Set before aie4_hwctx_destroy() wakes them up.
	 */
	WRITE_ONCE(hwctx->priv->dead, true);
	/* Like a TDR reset: disconnect, then let the worker reap running jobs. */
	aie4_hwctx_destroy(hwctx, AIE4_HWCTX_ERROR);
	aie4_hwctx_wait_for_running(hwctx);
}

static inline bool valid_queue_index(u64 read, u64 write, u32 capacity)
{
	return (write >= read) && ((write - read) <= capacity);
}

static u64 get_read_index(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	u64 ri, wi;

	/*
	 * Sample read_index (written by CERT) before write_index. CERT can
	 * never complete more than has been published, so a write_index sampled
	 * after read_index always satisfies wi >= ri; sampling write_index
	 * first races the submit path / CERT and yields a bogus ri > wi.
	 *
	 * In kernel-mode submission write_index is the driver's host-owned copy
	 * in coherent kernel memory (always >= the value mirrored into the UMQ,
	 * and the device never writes it).  In user-mode submission the user
	 * owns the queue, so fall back to the shared UMQ copy.
	 *
	 * Security: under PASID/SVA, read_index lives in the umq_bo which the
	 * owning process can map.  The device reaches the queue through that
	 * process's own page tables, so a forged read_index only completes the
	 * process's own command early and corrupts or hangs itself - it cannot
	 * reach another context.  Without PASID (KMQ), read_index lives in the
	 * driver-private drv_umq_buf and is not CPU-accessible from user space.
	 */
	ri = READ_ONCE(*priv->umq_read_index);
	/* Order the read_index sample before the write_index sample. */
	smp_rmb();
	wi = priv->kernel_submit ? READ_ONCE(priv->write_index)
				 : READ_ONCE(*priv->umq_write_index);

	/*
	 * CERT cannot update read index as uint64 atomically. Driver may read
	 * a half-updated read index when it has bits in the high 32 bits. If it
	 * looks invalid, re-sample once -- WITHOUT sleeping, since this can run as
	 * a wait_event() condition. If still invalid, report not-advanced; the
	 * waiter re-checks on the next completion wake or timeout.
	 */
	if (!valid_queue_index(ri, wi, CTX_MAX_CMDS)) {
		ri = READ_ONCE(*priv->umq_read_index);
		/* Order the read_index sample before the write_index sample. */
		smp_rmb();
		wi = priv->kernel_submit ? READ_ONCE(priv->write_index)
					 : READ_ONCE(*priv->umq_write_index);
		if (!valid_queue_index(ri, wi, CTX_MAX_CMDS)) {
			/*
			 * Still invalid (torn 64-bit read, or a transient
			 * accounting skew).  Return the last valid read_index
			 * instead of 0: read_index only advances, so the cached
			 * value is a safe lower bound -- it never reports a
			 * command complete that isn't, and never regresses the
			 * worker into falsely timing out a finished job.
			 */
			XDNA_DBG(xdna, "Invalid index, ri %llu, wi %llu", ri, wi);
			return READ_ONCE(priv->last_read_index);
		}
	}

	WRITE_ONCE(priv->last_read_index, ri);
	return ri;
}

/*
 * The ctx is "connected" as long as @comp is still the cert_comp linked to it.
 * A disconnect (teardown/reset) unlinks (and may re-link a fresh) cert_comp, so
 * a changed pointer means the caller must retry (-EAGAIN).  This runs as a
 * wait_event() condition on the completion hot path (cert_comp->waitq is shared
 * per MSI-X), so keep it lockless: the caller pins @comp with a kref, making
 * this a pure pointer-identity compare - never a dereference, ABA-safe - and
 * READ_ONCE pairs with the WRITE_ONCE in aie4_hwctx_create()/
 * aie4_hwctx_destroy().
 */
static bool check_cert_comp_linked(struct amdxdna_hwctx *hwctx, struct cert_comp *comp)
{
	/* READ_ONCE pairs with the link/unlink WRITE_ONCE. */
	return comp == READ_ONCE(hwctx->priv->cert_comp);
}

static bool check_cmd_done(struct amdxdna_hwctx *hwctx, u64 seq, struct cert_comp *comp)
{
	/*
	 * Runs as a wait_event() condition, so it must not sleep.
	 * check_cert_comp_linked() is lockless (a READ_ONCE pointer compare); a
	 * disconnect (teardown/reset) unlinks @comp and breaks the wait, and the
	 * caller then confirms real completion by re-reading read_index, so a
	 * disconnect wake is not mistaken for success.
	 */
	if (!check_cert_comp_linked(hwctx, comp))
		return true;

	return get_read_index(hwctx) > seq;
}

int aie4_cmd_wait(struct amdxdna_hwctx *hwctx, u64 seq, u32 timeout)
{
	unsigned long wait_jifs = MAX_SCHEDULE_TIMEOUT;
	struct cert_comp *cert_comp = aie4_get_cert_comp(hwctx);
	long ret;

	if (!cert_comp)
		return -EAGAIN;

	if (timeout)
		wait_jifs = msecs_to_jiffies(timeout);

	ret = wait_event_interruptible_timeout(cert_comp->waitq,
					       check_cmd_done(hwctx, seq, cert_comp),
					       wait_jifs);

	if (!ret)
		ret = -ETIME;
	else if (ret > 0 && get_read_index(hwctx) <= seq)
		/* Woke on disconnect/reset, not on real completion. */
		ret = -EAGAIN;

	aie4_put_cert_comp(cert_comp);

	return ret <= 0 ? ret : 0;
}

/* ---- kernel-mode submission (driver fills the queue and rings doorbell) ---- */

/* Publish a command to CERT and return the assigned command sequence (slot). */
static u64 publish_cmd(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	u64 wi = priv->write_index;

	/* Paired with the lockless READ_ONCE() readers of write_index. */
	WRITE_ONCE(priv->write_index, wi + 1);
	/* Order the packet-slot writes before CERT sees the new write_index. */
	wmb();
	WRITE_ONCE(*priv->umq_write_index, wi + 1);
	return wi;
}

static int wait_till_seq_completed(struct amdxdna_hwctx *hwctx, u64 seq, bool killable)
{
	struct cert_comp *cert_comp;
	int ret;

	/*
	 * Without @killable (the job worker, and a submitter before any command
	 * of its job is published) the wait is interruptible: the submit path
	 * (wait_till_connected_hsa_not_full) reaches here while holding
	 * hwctx_srcu, and ctx teardown blocks on synchronize_srcu(), so a signal
	 * (e.g. the app being killed) must be able to unwind the wait. It is not
	 * freezable: a submitter frozen here would keep its job counted in
	 * job_submit_cnt until resume, and suspend's drain and the MMU notifier
	 * wait on that count. The freezer's wakeup unwinds it instead, before any
	 * of the job is published, and the ioctl restarts after resume. The job
	 * worker never gets a signal and is not frozen.
	 *
	 * A submitter that already published part of a chain passes @killable:
	 * frozen or unwound by an ordinary signal there, it would leave a chain
	 * without its last command, which cannot complete until the submitter
	 * runs again. It waits killably, which the freezer cannot freeze either.
	 * The wait ends when the previous chain completes, or when a reset or
	 * teardown disconnects the ctx. A queue that stops making progress, for
	 * example a chain left without its last command or a stalled CERT, is
	 * timed out by firmware's context-level timeout (2 s), which does not
	 * depend on the CERT opcode checker (cert_timeout_ms): CERT reports a chain
	 * complete only after its last command, so a chain left without one times
	 * out too. The reset of the ctx then ends the wait. The driver does not
	 * enforce that timeout, so a fatal signal still unwinds the wait; the dying
	 * task's file release then destroys the ctx and fails the job, and if
	 * firmware is dead, the destroy message times out instead of blocking.
	 */
	cert_comp = aie4_get_cert_comp(hwctx);
	if (!cert_comp)
		return -EAGAIN;

	if (killable) {
		ret = wait_event_killable(cert_comp->waitq,
					  check_cmd_done(hwctx, seq, cert_comp));
	} else {
		ret = wait_event_interruptible(cert_comp->waitq,
					       check_cmd_done(hwctx, seq, cert_comp));
	}
	if (ret) {
		aie4_put_cert_comp(cert_comp);
		return ret;	/* -ERESTARTSYS: signal on the submit path */
	}

	if (check_cert_comp_linked(hwctx, cert_comp))
		ret = 0;			/* real completion */
	else
		ret = -EAGAIN;			/* disconnect (suspend or TDR) */

	aie4_put_cert_comp(cert_comp);
	return ret;
}

static int wait_till_connected_hsa_not_full(struct amdxdna_hwctx *hwctx,
					    bool wait_through_reset)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	u64 wi = READ_ONCE(priv->write_index);
	bool hsa_not_full = !!(wi < CTX_MAX_CMDS);
	int ret;

	do {
		mutex_unlock(&priv->io_lock);
		if (!hsa_not_full) {
			/* Killable once part of the chain is published. */
			ret = wait_till_seq_completed(hwctx, wi - CTX_MAX_CMDS,
						      !wait_through_reset);
			if (ret && ret != -EAGAIN) {
				mutex_lock(&priv->io_lock);
				return ret;
			}
			if (!ret)
				hsa_not_full = true;
		}
		/*
		 * Disconnected, before any command of the job is published
		 * (wait_through_reset): wait for the ctx to reconnect. A suspend/resume
		 * or TDR recreate relinks cert_comp (the connected sentinel) after
		 * republishing the doorbell; block here transparently across it, so a
		 * not-yet-published submit survives a reset and runs on the fresh ctx -
		 * the queue indices are continuous across the recreate (create does not
		 * reset them; the drain advances read_index to write_index), so the
		 * already-sampled wi stays valid. Never spins; cert_comp is published
		 * after the doorbell on create. A ctx aborted by aie4_hwctx_abort()
		 * never reconnects, so the submitter unwinds with -ENODEV instead.
		 * Interruptible, not freezable, as in wait_till_seq_completed().
		 */
		if (wait_through_reset) {
			ret = wait_event_interruptible(priv->job_list_wq,
						       aie4_hwctx_connected(hwctx) ||
						       READ_ONCE(priv->dead));
			mutex_lock(&priv->io_lock);
			if (ret)
				return ret;
			if (READ_ONCE(priv->dead))
				return -ENODEV;
			continue;
		}

		/*
		 * Disconnected once a prefix is published: do not wait for a
		 * reconnect, unwind. The chain cannot be split across a reset, and
		 * the SUBMITTING submitter must release pending_head so that
		 * aie4_hwctx_wait_for_running() does not block on it. Every
		 * disconnect such a submitter can see is a reset or an abort, which
		 * set has_reset or dead before unlinking cert_comp. A suspend cannot
		 * disconnect it: the freezer cannot freeze it here, so it finishes
		 * publishing before suspend destroys the ctx, and runtime suspend
		 * waits for its job to be freed.
		 */
		mutex_lock(&priv->io_lock);
		if (!aie4_hwctx_connected(hwctx)) {
			if (READ_ONCE(priv->dead))
				return -ENODEV;
			drm_WARN_ON_ONCE(&xdna->ddev, !aie4_hwctx_has_reset(hwctx));
			XDNA_DBG(xdna, "ctx %s reset while submitting; unwinding -ECONNRESET",
				 hwctx->name);
			return -ECONNRESET;
		}
	} while (!hsa_not_full || !aie4_hwctx_connected(hwctx));
	return 0;
}

static int fill_indirect_pkt_level1(struct amdxdna_hwctx_priv *priv, u64 slot_idx,
				    struct amdxdna_cmd_start_dpu *dpu, u16 entries)
{
	struct host_queue_packet *pkt = &priv->umq_pkts[slot_idx];
	struct host_indirect_packet_entry *hipe =
		(struct host_indirect_packet_entry *)(pkt->data);
	/* parenthesized for clang -Wsizeof-array-div */
	size_t max_entries = sizeof(pkt->data) / (sizeof(*hipe));
	u16 i;

	/*
	 * pkt->data holds the level-1 entries inline. A longer chain is a
	 * level-2 header, so reject it before hipe walks off the packet.
	 */
	if (entries > max_entries) {
		XDNA_ERR(priv->hwctx->client->xdna,
			 "DPU chain of %u exceeds the %zu entries a level-1 packet holds",
			 entries, max_entries);
		return -EINVAL;
	}

	for (i = 0; i < entries; i++, dpu++, hipe++) {
		struct host_indirect_packet_data *hipd;
		u64 indirect_pkt_dev_addr;
		u32 uci = dpu->uc_index;
		u32 idx;

		/*
		 * uc_index is the column this entry targets, so the only bound
		 * that applies is what the entry can encode - a wider value is
		 * truncated by hipe_set_uc_index() and would silently target the
		 * wrong column.  dpu is the user-shared cmd_abo payload, so read
		 * it once and check before use, and reject rather than skip: the
		 * slot is reused, so a skipped entry would leave a stale one that
		 * count still advertises to CERT.
		 */
		if (uci > HIPE_UC_INDEX_MAX) {
			XDNA_ERR(priv->hwctx->client->xdna, "Invalid uc index %u", uci);
			return -EINVAL;
		}
		/*
		 * Which leaf an entry points at is host-private - CERT follows
		 * the pointer below and takes the column from the entry - so
		 * index the pool by position in the chain.  Indexing it by
		 * uc_index would tie the pool's width to the column number.
		 */
		idx = slot_idx * HSA_MAX_LEVEL1_INDIRECT_ENTRIES + i;
		hipd = &priv->umq_indirect_pkts[idx];
		indirect_pkt_dev_addr = priv->umq_indirect_pkts_dev_addr +
			sizeof(struct host_indirect_packet_data) * idx;

		/* Point the indirect entry at the indirect packet. */
		hipe->host_addr_low = lower_32_bits(indirect_pkt_dev_addr);
		hipe_set_host_addr_high(&hipe->host_addr_high_uc_index,
					upper_32_bits(indirect_pkt_dev_addr));
		hipe_set_uc_index(&hipe->host_addr_high_uc_index, uci);

		/* Fill in the indirect packet. */
		hipd->payload.dpu_control_code_host_addr_low =
			lower_32_bits(dpu->instruction_buffer);
		hipd->payload.dpu_control_code_host_addr_high =
			upper_32_bits(dpu->instruction_buffer);
		hipd->payload.dtrace_buf_host_addr_low =
			lower_32_bits(dpu->dtrace_buffer);
		hipd->payload.dtrace_buf_host_addr_high =
			lower_16_bits(upper_32_bits(dpu->dtrace_buffer));
	}
	pkt->pkt_header.common_header.distribute = 1;
	pkt->pkt_header.common_header.indirect = 1;
	pkt->pkt_header.common_header.count = entries * sizeof(*hipe);
	return 0;
}

static int fill_indirect_pkt_level2(struct amdxdna_hwctx_priv *priv, u64 slot_idx,
				    struct amdxdna_cmd_start_dpu *dpu, u16 entries)
{
	struct host_queue_packet *pkt = &priv->umq_pkts[slot_idx];
	struct host_queue_indirect_hdr *hdr = &priv->umq_indirect_hdrs[slot_idx];
	struct host_indirect_packet_entry *l1 =
		(struct host_indirect_packet_entry *)(pkt->data);
	struct host_indirect_packet_entry *l2 = hdr->data;
	struct amdxdna_dev *xdna = priv->hwctx->client->xdna;
	u64 hdr_dev_addr;
	u16 i;

	/* hdr->data is the out-of-line chain; the inline packet holds only l1. */
	if (entries > ARRAY_SIZE(hdr->data)) {
		XDNA_ERR(xdna,
			 "DPU chain of %u exceeds the %zu entries a level-2 header holds",
			 entries, ARRAY_SIZE(hdr->data));
		return -EINVAL;
	}

	/* Level-1: a single inline entry pointing at this slot's level-2 header. */
	hdr_dev_addr = priv->umq_indirect_hdrs_dev_addr +
		slot_idx * sizeof(struct host_queue_indirect_hdr);
	l1->host_addr_low = lower_32_bits(hdr_dev_addr);
	hipe_set_host_addr_high(&l1->host_addr_high_uc_index,
				upper_32_bits(hdr_dev_addr));
	hipe_set_uc_index(&l1->host_addr_high_uc_index, 0); /* lead uc */

	hdr->header.distribute = 1;
	hdr->header.indirect = 1;

	for (i = 0; i < entries; i++, dpu++, l2++) {
		struct host_indirect_packet_data *leaf;
		u64 leaf_dev_addr;
		u32 uci = dpu->uc_index;
		u32 idx;

		/*
		 * dpu is the user-shared cmd_abo payload, so uc_index is read at
		 * use time here.  The leaf pool is indexed by dense entry
		 * ordinal, not uc_index: the real column travels in the level-2
		 * entry's uc_index field (what CERT reads) and CERT reaches the
		 * leaf via the explicit pointer.  Still reject an out-of-range
		 * column.  The slot is reused, so skipping the entry would leave
		 * a stale one that count still advertises to CERT.  Abort before
		 * the packet is published.
		 */
		if (uci > HIPE_UC_INDEX_MAX) {
			XDNA_ERR(xdna, "Invalid uc index %d", uci);
			return -EINVAL;
		}
		idx = slot_idx * HSA_MAX_LEVEL2_INDIRECT_ENTRIES + i;
		leaf = &priv->umq_indirect_pkts[idx];
		leaf_dev_addr = priv->umq_indirect_pkts_dev_addr +
			sizeof(struct host_indirect_packet_data) * idx;

		/* Level-2 entry -> leaf, tagged with the real column. */
		l2->host_addr_low = lower_32_bits(leaf_dev_addr);
		hipe_set_host_addr_high(&l2->host_addr_high_uc_index,
					upper_32_bits(leaf_dev_addr));
		hipe_set_uc_index(&l2->host_addr_high_uc_index, uci);

		/* Leaf: the direct exec_buf for this column. */
		leaf->payload.dpu_control_code_host_addr_low =
			lower_32_bits(dpu->instruction_buffer);
		leaf->payload.dpu_control_code_host_addr_high =
			upper_32_bits(dpu->instruction_buffer);
		leaf->payload.dtrace_buf_host_addr_low =
			lower_32_bits(dpu->dtrace_buffer);
		leaf->payload.dtrace_buf_host_addr_high =
			lower_16_bits(upper_32_bits(dpu->dtrace_buffer));
	}

	/*
	 * Publish counts only after every entry is accepted, so a rejected
	 * uc_index does not advertise a partial chain to CERT.
	 */
	hdr->header.count = entries * sizeof(*l2);
	pkt->pkt_header.common_header.distribute = 1;
	pkt->pkt_header.common_header.indirect = 1;
	pkt->pkt_header.common_header.count = sizeof(*l1);
	return 0;
}

static int fill_indirect_pkt(struct amdxdna_hwctx_priv *priv, u64 slot_idx,
			     struct amdxdna_cmd_start_dpu *dpu, u16 entries)
{
	struct amdxdna_dev *xdna = priv->hwctx->client->xdna;

	if (AIE4_HSA_LEVEL2_INDIRECT(xdna))
		return fill_indirect_pkt_level2(priv, slot_idx, dpu, entries);

	return fill_indirect_pkt_level1(priv, slot_idx, dpu, entries);
}

static void fill_direct_pkt(struct amdxdna_hwctx_priv *priv, u64 slot_idx,
			    struct amdxdna_cmd_start_dpu *dpu)
{
	struct host_queue_packet *pkt = &priv->umq_pkts[slot_idx];
	struct exec_buf *ebuf = (struct exec_buf *)(pkt->data);

	memset(pkt->data, 0, sizeof(pkt->data));
	ebuf->dpu_control_code_host_addr_low = lower_32_bits(dpu->instruction_buffer);
	ebuf->dpu_control_code_host_addr_high = upper_32_bits(dpu->instruction_buffer);
	ebuf->dtrace_buf_host_addr_low = lower_32_bits(dpu->dtrace_buffer);
	ebuf->dtrace_buf_host_addr_high = lower_16_bits(upper_32_bits(dpu->dtrace_buffer));
	pkt->pkt_header.common_header.distribute = 0;
	pkt->pkt_header.common_header.indirect = 0;
	pkt->pkt_header.common_header.count = sizeof(*ebuf);
}

/*
 * Build and submit one HSA command for @cmd_abo into the user host queue and
 * ring the doorbell.  Called with io_lock held.
 *
 * Security: cmd_abo is shared with user space; cache and validate its fields
 * before use and never trust the queue content (only read_index is read back).
 */
static int submit_one_cmd(struct amdxdna_hwctx *hwctx,
			  struct amdxdna_gem_obj *cmd_abo, bool last_of_chain,
			  bool first_cmd, u64 *seq)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_cmd_start_dpu *dpu;
	struct host_queue_packet *pkt;
	u32 payload_size;
	u16 max_indirect;
	u64 slot_idx;
	u16 chained;
	int ret;
	u32 op;
	u64 ri;

	op = amdxdna_cmd_get_op(cmd_abo);
	if (op != ERT_START_DPU) {
		XDNA_ERR(xdna, "Invalid exec buf op, %d", op);
		return -EINVAL;
	}

	dpu = amdxdna_cmd_get_payload(cmd_abo, &payload_size);
	if (!dpu) {
		XDNA_ERR(xdna, "Invalid DPU payload");
		return -EINVAL;
	}
	/*
	 * cmd_abo is shared with user space; validate the cached chained count
	 * against the actual payload size before dereferencing chained+1 DPU
	 * entries, so a bogus count cannot drive an out-of-bounds read.
	 */
	chained = dpu->chained;
	max_indirect = AIE4_HSA_LEVEL2_INDIRECT(xdna) ?
		HSA_MAX_LEVEL2_INDIRECT_ENTRIES : HSA_MAX_LEVEL1_INDIRECT_ENTRIES;
	if (chained >= max_indirect) {
		XDNA_ERR(xdna, "DPU chain of %u exceeds the %u entries a packet holds",
			 chained + 1, max_indirect);
		return -EINVAL;
	}
	if (payload_size < (u32)(chained + 1) * sizeof(*dpu)) {
		XDNA_ERR(xdna, "DPU payload %u too small for %u entries",
			 payload_size, chained + 1);
		return -EINVAL;
	}

	/*
	 * Block until a queue slot is free and the ctx is connected (io_lock is
	 * dropped across the sleeps inside and re-acquired). It fails with
	 * -ERESTARTSYS on a signal - any signal for the first command of a job,
	 * only a fatal one once part of a chain is published - -ECONNRESET on a
	 * reset after part of a chain was published, or -ENODEV once the ctx is
	 * aborted for destroy.
	 */
	ret = wait_till_connected_hsa_not_full(hwctx, first_cmd);
	if (ret) {
		XDNA_DBG(xdna, "Wait for queue slot / ctx reconnect interrupted, ret %d", ret);
		return ret;
	}

	slot_idx = priv->write_index & (CTX_MAX_CMDS - 1);
	if (chained) {
		ret = fill_indirect_pkt(priv, slot_idx, dpu, chained + 1);
		if (ret)
			return ret;
	} else {
		fill_direct_pkt(priv, slot_idx, dpu);
	}

	pkt = &priv->umq_pkts[slot_idx];
	pkt->pkt_header.common_header.opcode = OPCODE_EXEC_BUF;
	pkt->pkt_header.common_header.chain_flag =
		last_of_chain ? CHAIN_FLG_LAST_CMD : CHAIN_FLG_NOT_LAST_CMD;
	pkt->pkt_header.common_header.reserved = 0x0;
	pkt->pkt_header.completion_signal = amdxdna_gem_dev_addr(cmd_abo) +
					    offsetof(struct amdxdna_cmd, header);
	ri = get_read_index(hwctx);
	*seq = publish_cmd(hwctx);
	aie4_doorbell_ring(hwctx);
	trace_xdna_job_queue(hwctx->name, *seq, *seq + 1 - ri, "job submitted");
	XDNA_DBG(xdna, "Submitted one cmd, %s seq %lld", hwctx->name, *seq);
	return 0;
}

/*
 * Return the head running job without removing it.  The job worker keeps the
 * in-flight job on the list while it waits so that a disconnect (suspend) can
 * just leave it there for resume - no dequeue/requeue - and running_job_list is
 * never transiently empty while a job is in flight.
 */
static struct amdxdna_sched_job *peek_running_job(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_sched_job *job;

	mutex_lock(&priv->io_lock);
	job = list_first_entry_or_null(&priv->running_job_list,
				       struct amdxdna_sched_job, aie4_job_list);
	mutex_unlock(&priv->io_lock);
	return job;
}

/* Remove a job from the running list once it is completed or reaped. */
static void dequeue_running_job(struct amdxdna_hwctx *hwctx, struct amdxdna_sched_job *job)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	mutex_lock(&priv->io_lock);
	list_del(&job->aie4_job_list);
	mutex_unlock(&priv->io_lock);
}

static void aie4_job_release(struct kref *ref)
{
	struct amdxdna_sched_job *job =
		container_of(ref, struct amdxdna_sched_job, refcnt);

	amdxdna_job_cleanup(job);
	kfree(job);
}

static void job_done(struct amdxdna_sched_job *job)
{
	amdxdna_io_stats_job_done(job->hwctx->client);
	job->aie4_job_state = AIE4_JOB_STATE_DONE;
	/*
	 * Release the address-space reference taken at submit.  On SVA/IOMMU
	 * platforms the device walks the submitter's page tables while the job
	 * runs, so its mm must stay alive until completion.
	 */
	mmput_async(job->mm);
	kref_put(&job->refcnt, aie4_job_release);
}

static void job_complete(struct amdxdna_sched_job *job)
{
	job_done(job);
}

/*
 * When CERT cannot complete a command (context teardown), the driver advances
 * read_index so any waiter observes the command as finished.  Only valid while
 * the context is disconnected -- never race CERT's own read_index updates.
 */
static void update_read_index(struct amdxdna_hwctx *hwctx, u64 idx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	/* Order cmd-bo state write before the waiter observes completion. */
	wmb();
	WRITE_ONCE(*priv->umq_read_index, idx);
}

static void job_abort(struct amdxdna_sched_job *job)
{
	struct amdxdna_hwctx *hwctx = job->hwctx;

	XDNA_WARN(hwctx->client->xdna, "aborting %s job %lld", hwctx->name, job->seq);
	amdxdna_cmd_set_state(job->cmd_bo, ERT_CMD_STATE_ABORT);
	/*
	 * Only force read_index forward when CERT has not already moved it past this
	 * job. On the reset drain read_index is still <= job->seq (CERT stopped), so
	 * advance it here to release waiters. For a partial chain closed by a later
	 * command's LAST_CMD, CERT has already advanced read_index past this job -
	 * do not clobber it.
	 */
	if (get_read_index(hwctx) <= job->seq)
		update_read_index(hwctx, job->seq + 1);
	job_done(job);
}

/*
 * For a timed-out command chain, identify the failing sub-command from the
 * cached health report's runlist index, record it in the chain's error_index,
 * and fill that sub-command's data region with the health report. The runlist
 * index and the report body are read under a single io_lock hold so they cannot
 * be taken from two different cached reports.
 */
static void aie4_fill_chain_health_data(struct amdxdna_hwctx *hwctx,
					struct amdxdna_gem_obj *cmd_abo)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_cmd_chain *payload;
	struct amdxdna_gem_obj *sub_abo;
	u32 payload_len, ccnt, i = 0;

	payload = amdxdna_cmd_get_payload(cmd_abo, &payload_len);
	if (!payload) {
		XDNA_ERR(xdna, "No chain payload for timed-out command");
		return;
	}
	ccnt = payload->command_count;
	if (!ccnt || payload_len < struct_size(payload, data, ccnt))
		return;

	mutex_lock(&priv->io_lock);
	if (priv->cached_ctx_error_valid)
		i = priv->cached_ctx_error.app_health_report.runlist_read_idx;
	if (i >= ccnt)
		i = 0;
	payload->error_index = i;
	sub_abo = amdxdna_gem_get_obj(hwctx->client, (u32)payload->data[i], AMDXDNA_BO_SHARE);
	if (sub_abo)
		aie4_fill_health_data_locked(sub_abo, hwctx);
	mutex_unlock(&priv->io_lock);

	if (sub_abo)
		amdxdna_gem_put_obj_async(sub_abo);
	else
		XDNA_ERR(xdna, "Failed to find sub cmd BO %u", (u32)payload->data[i]);
}

/*
 * Complete an in-flight job that could not finish because the context hit a
 * critical firmware error and is being reset. Attach the cached health report
 * (into the failing sub-command for a chain), mark the command TIMEOUT, advance
 * read_index so waiters observe completion, and signal the fence. Runs with the
 * context DISCONNECTED (firmware quiesced by aie4_hwctx_destroy).
 */
static void job_timeout(struct amdxdna_sched_job *job)
{
	struct amdxdna_hwctx *hwctx = job->hwctx;

	XDNA_ERR(hwctx->client->xdna, "timing out %s job %lld", hwctx->name, job->seq);

	if (amdxdna_cmd_get_op(job->cmd_bo) == ERT_CMD_CHAIN)
		aie4_fill_chain_health_data(hwctx, job->cmd_bo);
	else
		aie4_fill_health_data(job->cmd_bo, hwctx);

	amdxdna_cmd_set_state(job->cmd_bo, ERT_CMD_STATE_TIMEOUT);
	update_read_index(hwctx, job->seq + 1);
	job_done(job);
}

static void job_worker(struct work_struct *work)
{
	struct amdxdna_hwctx_priv *priv =
		container_of(work, struct amdxdna_hwctx_priv, job_work);
	struct amdxdna_hwctx *hwctx = priv->hwctx;
	struct amdxdna_sched_job *job;

	while ((job = peek_running_job(hwctx))) {
		u64 ri;

		wait_till_seq_completed(hwctx, job->seq, false);
		ri = get_read_index(hwctx);
		if (ri > job->seq) {
			trace_xdna_job_queue(hwctx->name, job->seq,
					     READ_ONCE(hwctx->priv->write_index) - ri,
					     "job complete");
			dequeue_running_job(hwctx, job);
			/*
			 * read_index advanced past this job. A fully published
			 * job (SUBMITTED) ran to completion. A partial chain
			 * (SUBMITTING: a later sub-command failed to publish, so
			 * the chain never got CHAIN_FLG_LAST_CMD) only reaches
			 * here once a *later* command's LAST_CMD closes the
			 * dangling runlist and advances read_index past it - so
			 * report it ABORT, not a false completion. If no such
			 * command follows, read_index never advances and we stay
			 * parked in wait_till_seq_completed() above until
			 * firmware times out the ctx and its reset drains it.
			 */
			if (job->aie4_job_state != AIE4_JOB_STATE_SUBMITTED)
				job_abort(job);
			else
				job_complete(job);
		} else if (aie4_hwctx_has_reset(hwctx)) {
			bool faulted;

			dequeue_running_job(hwctx, job);
			/*
			 * A cached ctx-error report means a genuine fault: the
			 * oldest undrained job is the one that faulted, so report it
			 * TIMEOUT with the report attached and consume the report.
			 * Every job after that - and any benign teardown that set
			 * has_reset without a fault (suspend-clean/FLR/fini) - is
			 * ABORTed. cached_ctx_error_valid is per-ctx and cleared here
			 * or in aie4_hwctx_create(), so a job drained by a later
			 * worker invocation of the same reset - e.g. a partial chain
			 * re-queued after the faulting head was timed out - is
			 * ABORTed, not reported TIMEOUT a second time.
			 */
			mutex_lock(&priv->io_lock);
			faulted = priv->cached_ctx_error_valid;
			mutex_unlock(&priv->io_lock);
			if (faulted) {
				job_timeout(job);
				mutex_lock(&priv->io_lock);
				priv->cached_ctx_error_valid = false;
				mutex_unlock(&priv->io_lock);
			} else {
				job_abort(job);
			}
		} else {
			/* suspend/resume */
			break;
		}
	}
}

void aie4_hwctx_wait_for_running(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_sched_job *job;

	if (!priv->kernel_submit)
		return;

	/*
	 * An in-flight submitter parks the head job at AIE4_JOB_STATE_SUBMITTING
	 * while it publishes (holding io_lock across sleeps) and advances
	 * pending_head when it completes or unwinds, waking job_list_wq. Wait for
	 * it so we do not tear down under an active publisher.
	 */
	mutex_lock(&priv->io_lock);
	job = READ_ONCE(priv->pending_head);
	if (job && job->aie4_job_state == AIE4_JOB_STATE_SUBMITTING) {
		mutex_unlock(&priv->io_lock);
		wait_event(priv->job_list_wq,
			   READ_ONCE(priv->pending_head) != job);
	} else {
		mutex_unlock(&priv->io_lock);
	}

	/*
	 * Wait for the worker to finish draining the running list. On a reset
	 * (has_reset set by aie4_hwctx_destroy, which does NOT cancel the worker)
	 * the worker times out the faulting head job and aborts the rest. Any
	 * unwound submitter has already put its job on the running list before
	 * advancing pending_head above (waited on in Part 1), and no new submitter
	 * can publish under has_reset, so one worker pass drains everything left.
	 * Kick it and flush_work() so we wait for that pass to *finish* - not merely
	 * for the list to look empty, which a peeked wait condition would observe
	 * after dequeue but before the last job's timeout/abort completes, letting
	 * teardown race the worker.
	 */
	queue_work(priv->job_work_q, &priv->job_work);
	flush_work(&priv->job_work);
}

/*
 * Abort the jobs a suspend parked, for a ctx whose graceful destroy preserved
 * nothing (AIE4_CTX_RESTORE_LOST).  Firmware never reached a safe point, so the
 * packets still queued cannot be re-driven against the ctx the resume will
 * create.
 *
 * Runs from the suspend, right after the destroy, while the ctx is still
 * disconnected: the next create clears has_reset and republishes the connected
 * sentinel, after which the worker would treat the drain as a live ctx and
 * re-park the jobs instead of aborting them.  Marking the ctx reset is what
 * puts the worker on the drain path; aie4_hwctx_create() clears it again.
 * User-mode submission keeps no driver-side job list, so there is nothing to
 * abort there.
 */
void aie4_hwctx_abort_jobs(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	if (!priv->kernel_submit)
		return;

	XDNA_WARN(hwctx->client->xdna, "ctx %s not restored, aborting parked jobs",
		  hwctx->name);

	mutex_lock(&priv->io_lock);
	WRITE_ONCE(priv->has_reset, true);
	mutex_unlock(&priv->io_lock);
	wake_up_all(&priv->job_list_wq);

	aie4_hwctx_wait_for_running(hwctx);
}

/*
 * Resume kernel-mode submission after the ctx was recreated (S3/S4 resume).  Any
 * jobs the worker preserved on suspend are still queued on running_job_list, and
 * the HSA queue (a host-resident BO) kept its packets and write/read indices
 * across suspend.  Ring the doorbell so the fresh firmware ctx re-consumes the
 * un-drained packets, then restart the worker to reap them as they complete.
 */
void aie4_hwctx_resume_jobs(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	if (!priv->kernel_submit)
		return;

	mutex_lock(&priv->io_lock);
	if (list_empty(&priv->running_job_list)) {
		mutex_unlock(&priv->io_lock);
		return;
	}
	aie4_doorbell_ring(hwctx);
	mutex_unlock(&priv->io_lock);

	queue_work(priv->job_work_q, &priv->job_work);
}

/*
 * Submit the command(s) carried by @job into the host queue.  Called with
 * io_lock held.  A single ERT_START_DPU maps to one queue entry; an
 * ERT_CMD_CHAIN expands to one entry per sub-command, only the last of which
 * carries CHAIN_FLG_LAST_CMD so CERT runs the whole chain back to back.
 *
 * job->seq tracks the last published sequence; the worker waits on it to reap
 * the entire chain.  job->aie4_job_state advances past PENDING as soon as any
 * sub-command is published, so the caller knows whether in-flight commands must
 * still be reaped even when a later sub-command fails to enqueue.
 *
 * Security: the chain payload and its BO handles come from user space; cache
 * command_count and validate it against the payload size before walking the
 * handle array so a bogus count cannot drive an out-of-bounds read.
 */
static int submit_job_cmds(struct amdxdna_hwctx *hwctx, struct amdxdna_sched_job *job)
{
	struct amdxdna_gem_obj *cmd_abo = job->cmd_bo;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_cmd_chain *payload;
	u32 op = amdxdna_cmd_get_op(cmd_abo);
	u32 payload_len, ccnt;
	int ret;
	u32 i;

	/* Single cmd. */
	if (op == ERT_START_DPU) {
		ret = submit_one_cmd(hwctx, cmd_abo, true, true, &job->seq);
		if (!ret)
			job->aie4_job_state = AIE4_JOB_STATE_SUBMITTED;
		return ret;
	}

	/* Cmd chain. */
	payload = amdxdna_cmd_get_payload(cmd_abo, &payload_len);
	if (!payload) {
		XDNA_ERR(xdna, "Invalid cmd payload for chained cmd");
		return -EINVAL;
	}
	ccnt = payload->command_count;
	/*
	 * A chain (runlist) must fit within the queue. CERT advances the host-visible
	 * read_index only once per runlist - at the last sub-command (CHAIN_FLG_LAST_CMD),
	 * not per sub-command - so a chain's own entries never free a queue slot until
	 * the whole chain has been published and run. A chain longer than the queue
	 * could therefore never publish its tail: it would block forever in
	 * wait_till_connected_hsa_not_full() waiting for a slot that only frees at chain end.
	 * Reject ccnt > CTX_MAX_CMDS. Also validate against the payload size before
	 * walking the handle array so a bogus count cannot drive an out-of-bounds read.
	 */
	if (!ccnt || ccnt > CTX_MAX_CMDS ||
	    payload_len < struct_size(payload, data, ccnt)) {
		XDNA_ERR(xdna, "Invalid command count %u", ccnt);
		return -EINVAL;
	}

	for (i = 0; i < ccnt; i++) {
		u32 boh = (u32)(payload->data[i]);
		struct amdxdna_gem_obj *abo;

		abo = amdxdna_gem_get_obj(hwctx->client, boh, AMDXDNA_BO_SHARE);
		if (!abo) {
			XDNA_ERR(xdna, "Failed to find cmd BO %u", boh);
			ret = -ENOENT;
			break;
		}
		/*
		 * submit_one_cmd() blocks in wait_till_connected_hsa_not_full() until the
		 * ctx is connected and a slot is free. The first sub-command (i == 0,
		 * nothing published yet) waits out a suspend or TDR reset and runs on
		 * the recreated ctx, and returns -ERESTARTSYS on any signal. A later
		 * sub-command does not wait for a reconnect: it returns -ECONNRESET on a
		 * reset or -ENODEV on an abort, so the published prefix is not split
		 * across the reset, and -ERESTARTSYS only on a fatal signal. A
		 * validation error is returned too. Break on any; a published prefix is
		 * then reaped by the job worker's reset drain (see below).
		 */
		ret = submit_one_cmd(hwctx, abo, i + 1 == ccnt, i == 0, &job->seq);
		amdxdna_gem_put_obj_async(abo);
		if (ret)
			break;
		job->aie4_job_state = AIE4_JOB_STATE_SUBMITTING;
	}
	if (i == ccnt)
		job->aie4_job_state = AIE4_JOB_STATE_SUBMITTED;

	/*
	 * As long as at least one sub-command was published, return success so the
	 * caller enqueues the job on the running list; the job worker then reaps the
	 * published prefix and reports the partial chain as failed (ABORT). Only when
	 * nothing was published (i == 0) is the error returned to the caller.
	 */
	if (i > 0)
		return 0;

	return ret;
}

/*
 * Whole-job submission is serialized across submitters that share a ctx via the
 * pending list: a job is appended on entry and only the head of the list is
 * allowed to publish its command(s).  Because the head stays on the list for the
 * entire duration of submit_job_cmds() -- which may drop io_lock to wait for
 * free queue slots -- no other submitter can interleave its commands into the
 * middle of the head job's command chain.  io_lock protects the lists; the
 * job_list_wq waitqueue notifies parked submitters when the head changes.
 */
/* Publish the current pending-list head for the lockless submit wait condition.
 * Caller holds io_lock.
 */
static void update_pending_head(struct amdxdna_hwctx_priv *priv)
{
	WRITE_ONCE(priv->pending_head,
		   list_first_entry_or_null(&priv->pending_job_list,
					    struct amdxdna_sched_job, aie4_job_list));
}

static void enqueue_pending_job(struct amdxdna_hwctx *hwctx,
				struct amdxdna_sched_job *job)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	mutex_lock(&priv->io_lock);
	list_add_tail(&job->aie4_job_list, &priv->pending_job_list);
	job->aie4_job_state = AIE4_JOB_STATE_PENDING;
	update_pending_head(priv);
	mutex_unlock(&priv->io_lock);
}

static void cancel_pending_job(struct amdxdna_hwctx *hwctx,
			       struct amdxdna_sched_job *job)
{
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	mutex_lock(&priv->io_lock);
	list_del(&job->aie4_job_list);
	job->aie4_job_state = AIE4_JOB_STATE_INIT;
	update_pending_head(priv);
	mutex_unlock(&priv->io_lock);
	/* Let the next pending submitter re-check whether it is now first. */
	wake_up_all(&priv->job_list_wq);
}

int aie4_cmd_submit(struct amdxdna_hwctx *hwctx, struct amdxdna_sched_job *job, u64 *seq)
{
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_dev *xdna = client->xdna;
	u32 op;
	int ret;

	XDNA_DBG(xdna, "ctx %s job 0x%llx received", hwctx->name, (u64)job);

	if (!priv->kernel_submit) {
		/* User-mode submission rings its own doorbell; no kernel submit. */
		XDNA_ERR(xdna, "cmd submit ioctl not supported in user-mode submission");
		return -EOPNOTSUPP;
	}

	if (!job->cmd_bo) {
		XDNA_ERR(xdna, "No command BO in job");
		return -EINVAL;
	}

	op = amdxdna_cmd_get_op(job->cmd_bo);
	if (op != ERT_START_DPU && op != ERT_CMD_CHAIN) {
		XDNA_ERR(xdna, "Invalid cmd opcode %d", op);
		return -EINVAL;
	}

	INIT_LIST_HEAD(&job->aie4_job_list);

	/*
	 * Hold a reference on the submitter's address space until the job
	 * completes (job_done): on SVA/IOMMU platforms the device walks the
	 * submitter's page tables while the command runs.  Balanced with the
	 * mmput_async() in job_done() and the mmput() on the failure paths below.
	 */
	if (!mmget_not_zero(job->mm)) {
		XDNA_ERR(xdna, "Failed to get mm reference");
		return -ESRCH;
	}

	down_read(&xdna->notifier_lock);
	while (!list_empty(&client->bo_invalid_list)) {
		up_read(&xdna->notifier_lock);
		ret = amdxdna_client_populate_ranges(client);
		if (ret) {
			XDNA_ERR(xdna, "Populate ranges failed, ret %d", ret);
			goto put_mm;
		}
		down_read(&xdna->notifier_lock);
	}
	atomic64_inc(&hwctx->job_submit_cnt);
	job->submitted = true;
	up_read(&xdna->notifier_lock);

	/*
	 * Wait until this job is at the head of the pending list before touching
	 * the queue (see enqueue_pending_job).  Interruptible so a signal (app
	 * exit/kill/^C) unwinds it and does not keep ctx teardown
	 * (synchronize_srcu) blocked.  Not freezable: the freezer's wakeup unwinds
	 * it too, so a frozen submitter never keeps its job counted in
	 * job_submit_cnt across suspend (see wait_till_seq_completed()).  No
	 * disconnect check is needed here: submit_one_cmd() waits on the connected
	 * sentinel in wait_till_connected_hsa_not_full(), so a submit onto a
	 * torn-down ctx blocks until reconnect instead of publishing onto a dead
	 * doorbell. A chain with part of it published does not wait for a
	 * reconnect: it unwinds with -ECONNRESET or -ENODEV, and only a fatal
	 * signal interrupts it meanwhile.
	 */
	enqueue_pending_job(hwctx, job);
	ret = wait_event_interruptible(priv->job_list_wq,
				       READ_ONCE(priv->pending_head) == job);
	if (ret)
		goto put_mm_dec;

	mutex_lock(&priv->io_lock);
	ret = submit_job_cmds(hwctx, job);
	if (ret) {
		mutex_unlock(&priv->io_lock);
		goto put_mm_dec;
	}

	list_move_tail(&job->aie4_job_list, &priv->running_job_list);
	update_pending_head(priv);
	*seq = job->seq;
	mutex_unlock(&priv->io_lock);

	amdxdna_io_stats_job_start(client);
	/* Release the next pending submitter and kick the reaper. */
	wake_up_all(&priv->job_list_wq);
	queue_work(priv->job_work_q, &priv->job_work);
	return 0;

put_mm_dec:
	cancel_pending_job(hwctx, job);
	atomic64_dec(&hwctx->job_submit_cnt);
	wake_up(&hwctx->job_free_wq);
put_mm:
	mmput(job->mm);
	return ret;
}

/*
 * Attach or detach the debug buffer @meta describes. @meta is a kernel copy
 * of the user descriptor.
 *
 * The buffer stays attached until user space removes it or frees the
 * hardware context. After suspend, resume or context recovery, the driver
 * configures it again on the new firmware context.
 */
static int aie4_hwctx_cfg_fw_buf(struct amdxdna_hwctx *hwctx,
				 const struct amdxdna_fw_buffer_metadata *meta,
				 u32 size, bool attach)
{
	struct aie4_msg_context_config_cert_logging cl = { };
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct amdxdna_client *client = hwctx->client;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct amdxdna_gem_obj *payload_bo;
	u32 prev_size = 0;
	u64 base_addr;
	u32 property;
	u32 seen = 0;	/* uC indices in the descriptor */
	u32 used = 0;	/* uC indices with a slice size above 0 */
	int ret;
	int i;

	if (!meta || size < sizeof(*meta)) {
		XDNA_ERR(xdna, "Invalid debug buffer descriptor, size %u", size);
		return -EINVAL;
	}

	if (XDNA_MBZ_DBG(xdna, meta->pad, sizeof(meta->pad)))
		return -EINVAL;

	ret = aie4_fw_buf_property(meta->buf_type);
	if (ret < 0) {
		XDNA_ERR(xdna, "Unsupported buf_type %u", meta->buf_type);
		return ret;
	}
	property = ret;

	/*
	 * On attach, this reference is held until detach or context teardown.
	 * The device reaches the buffer through the process address space
	 * (PASID), so the BO is not pinned or fenced: if the process changes
	 * that mapping, only its own jobs are affected.
	 */
	payload_bo = amdxdna_gem_get_obj(client, meta->bo_handle, AMDXDNA_BO_SHARE);
	if (!payload_bo) {
		XDNA_ERR(xdna, "Get bo %u failed", meta->bo_handle);
		return -EINVAL;
	}

	if (!attach) {
		if (payload_bo != priv->fw_buf_bo[meta->buf_type]) {
			XDNA_ERR(xdna, "BO %u is not attached as debug buffer type %u on %s",
				 meta->bo_handle, meta->buf_type, hwctx->name);
			ret = -EINVAL;
			goto put_obj;
		}

		/*
		 * While the context has a firmware context, remove the buffer
		 * from it. After a reset or resume that could not recreate it,
		 * there is no firmware context, so only drop the driver's
		 * reference to the BO.
		 */
		if (priv->hw_ctx_id != CTX_INVALID_ID) {
			ret = aie4_configure_hw_context_cert_log(ndev, priv->hw_ctx_id,
								 property, &cl);
			/* Firmware may still use it, so keep it attached. */
			if (ret)
				goto put_obj;
		}

		/* Release the attach reference; put_obj drops the lookup one. */
		aie4_hwctx_put_fw_buf(hwctx, meta->buf_type);
		XDNA_DBG(xdna, "Detached debug buffer type %u BO %u from %s",
			 meta->buf_type, meta->bo_handle, hwctx->name);
		ret = 0;
		goto put_obj;
	}

	if (!meta->num_ucs || meta->num_ucs > AIE4_MAX_NUM_CERTS ||
	    size < struct_size(meta, uc_info, meta->num_ucs)) {
		XDNA_ERR(xdna, "Invalid num_ucs %u for size %u", meta->num_ucs, size);
		ret = -EINVAL;
		goto put_obj;
	}

	/* One buffer of each type per context. */
	if (priv->fw_buf_bo[meta->buf_type]) {
		XDNA_ERR(xdna, "Debug buffer type %u already attached on %s",
			 meta->buf_type, hwctx->name);
		ret = -EBUSY;
		goto put_obj;
	}

	if (payload_bo->assigned_hwctx != AMDXDNA_INVALID_CTX_HANDLE) {
		XDNA_ERR(xdna, "BO %u already attached to a context",
			 meta->bo_handle);
		ret = -EBUSY;
		goto put_obj;
	}

	if (priv->hw_ctx_id == CTX_INVALID_ID) {
		XDNA_ERR(xdna, "No firmware context to attach debug buffer type %u on %s",
			 meta->buf_type, hwctx->name);
		ret = -ENODEV;
		goto put_obj;
	}

	base_addr = amdxdna_gem_dev_addr(payload_bo);
	if (base_addr == AMDXDNA_INVALID_ADDR) {
		XDNA_ERR(xdna, "Debug buffer type %u payload BO %u is not mapped",
			 meta->buf_type, meta->bo_handle);
		ret = -EINVAL;
		goto put_obj;
	}

	for (i = 0; i < meta->num_ucs; i++) {
		u32 slice_size = meta->uc_info[i].size;
		u32 index = meta->uc_info[i].index;
		u32 next_size;

		if (index >= AIE4_MAX_NUM_CERTS) {
			XDNA_ERR(xdna, "Invalid uc index %u", index);
			ret = -EINVAL;
			goto put_obj;
		}

		if (seen & BIT(index)) {
			XDNA_ERR(xdna, "Duplicate uc index %u", index);
			ret = -EINVAL;
			goto put_obj;
		}
		seen |= BIT(index);

		if (!slice_size)
			continue;

		if (check_add_overflow(prev_size, slice_size, &next_size) ||
		    next_size > payload_bo->mem.size) {
			XDNA_ERR(xdna, "uc[%u] slice 0x%x at 0x%x overflows bo size %lu",
				 index, slice_size, prev_size, payload_bo->mem.size);
			ret = -EINVAL;
			goto put_obj;
		}

		cl.info[index].paddr = base_addr + prev_size;
		cl.info[index].size = slice_size;
		used |= BIT(index);
		prev_size = next_size;
	}

	if (!used) {
		XDNA_ERR(xdna, "Debug buffer type %u: all uc slices are empty",
			 meta->buf_type);
		ret = -EINVAL;
		goto put_obj;
	}

	/* cl.info[] is indexed by uC, so cover up to the highest one used. */
	cl.num = FIELD_PREP(AIE4_MSG_CERT_LOG_NUM, fls(used));
	ret = aie4_configure_hw_context_cert_log(ndev, priv->hw_ctx_id, property, &cl);
	if (ret)
		goto put_obj;

	/* Keep the lookup reference. */
	payload_bo->assigned_hwctx = hwctx->id;
	priv->fw_buf_bo[meta->buf_type] = payload_bo;
	priv->fw_buf_cl[meta->buf_type] = cl;
	XDNA_DBG(xdna, "Attached debug buffer type %u BO %u to %s",
		 meta->buf_type, meta->bo_handle, hwctx->name);
	return 0;

put_obj:
	amdxdna_gem_put_obj_async(payload_bo);
	return ret;
}

int aie4_hwctx_config(struct amdxdna_hwctx *hwctx, u32 type, u64 value, void *buf, u32 size)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	switch (type) {
	case DRM_AMDXDNA_HWCTX_ASSIGN_FW_BUF:
		return aie4_hwctx_cfg_fw_buf(hwctx, buf, size, true);
	case DRM_AMDXDNA_HWCTX_REMOVE_FW_BUF:
		return aie4_hwctx_cfg_fw_buf(hwctx, buf, size, false);
	default:
		XDNA_DBG(xdna, "Not supported type %d", type);
		return -EOPNOTSUPP;
	}
}
