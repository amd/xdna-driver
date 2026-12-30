// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 *
 * VE2 device ops for the shared aie4 core.
 *
 * Probe runs the shared aie4 version and geometry queries. Those opcodes are
 * carried out through the Xilinx AIE driver by amdxdna_mailbox_ve2.c. The
 * npu12 DRAM work-buffer attach is not used: VE2 CERT has no such buffer, and
 * that opcode stays unimplemented.
 *
 * The ops below are the attachment to the shared aie4 core, which runs the
 * context and kernel-mode command path. The partition and hardware-context
 * opcodes it sends are carried out by amdxdna_mailbox_ve2.c. The transport
 * hooks here ring CERT through an AIE user event, and wake the aie4 cert_comp
 * from the AIE partition's completion callback.
 *
 * CERT faults reach aie4_handle_dev_event() through the mailbox. AIE tile errors
 * are decoded by the shared amdxdna_error code, from a report the mailbox builds.
 */

#include <drm/drm_drv.h>
#include <drm/drm_gem.h>
#include <drm/drm_managed.h>
#include <linux/moduleparam.h>
#include <linux/xarray.h>

#include "aie4.h"
#include "aie4_host_queue.h"
#include "ve2.h"
#include "amdxdna_ctx.h"
#include "amdxdna_dpt.h"
#include "amdxdna_drv.h"
#include "amdxdna_gem.h"
#include "amdxdna_mailbox.h"
#include "amdxdna_pm.h"
#include "ve2_trace.h"

/*
 * Test-only maximum AIE column window. partition_arbitration loads the module
 * with max_col=24 to exercise temporal sharing on a 24-column partition.
 */
static int ve2_max_col;
module_param_named(max_col, ve2_max_col, int, 0644);
MODULE_PARM_DESC(max_col, "Maximum AIE columns available to the VE2 allocator");

/*
 * The doorbell is addressed by priv->hw_ctx_id; register the aie4-owned
 * queue indices with the VE2 transport so a shared partition can schedule
 * this context without changing the aie4 command path.
 */
int aie4_doorbell_setup(struct amdxdna_hwctx *hwctx,
			const struct aie4_msg_create_hw_context_resp *resp)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct amdxdna_hwctx_priv *priv = hwctx->priv;

	return ve2_mbox_bind_ctx(ndev->mbox, resp->hw_context_id,
				 priv->umq_read_index, &priv->write_index);
}

void aie4_doorbell_ring(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	int ret;

	ret = ve2_mbox_ring_doorbell(ndev->mbox, hwctx->priv->hw_ctx_id);
	if (ret)
		XDNA_ERR(xdna, "ctx %s doorbell failed: %d", hwctx->name, ret);
}

static void ve2_cert_comp_notify(void *data)
{
	struct cert_comp *comp = data;

	wake_up_all(&comp->waitq);
}

int aie4_request_notification(struct cert_comp *comp)
{
	return ve2_mbox_attach_notify(comp->ndev->mbox, comp->msix_idx,
				      ve2_cert_comp_notify, comp);
}

void aie4_free_notification(struct cert_comp *comp)
{
	ve2_mbox_detach_notify(comp->ndev->mbox, comp->msix_idx);
}

bool aie4_is_vf(struct amdxdna_dev_hdl *ndev)
{
	return false;
}

int aie4_set_dpm(struct amdxdna_dev_hdl *ndev, u32 dpm_level)
{
	return 0;
}

void aie4_update_counters(struct amdxdna_dev_hdl *ndev)
{
}

/* No host-side DPM table: levels come from firmware only. */
const struct dpm_clk_freq *aie4_default_dpm_clk_tbl(struct amdxdna_dev_hdl *ndev)
{
	return NULL;
}

/*
 * Only kernel-mode submission is supported: user-mode submission needs a
 * user-mappable doorbell, which this transport does not provide. There is no
 * SR-IOV PF/VF split, so hw contexts always run and the hysteresis is always
 * programmed.
 */
void aie4_transport_debugfs_init(struct amdxdna_dev *xdna)
{
	aie4_debugfs_add_kernel_submit(xdna, false);
	aie4_debugfs_add_ctx_hysteresis(xdna);
	aie4_debugfs_add_cert_timeout(xdna);
}

static int ve2_mailbox_init(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct mailbox_channel *chann;
	int ret;

	ndev->mbox = xdnam_mailbox_create(&xdna->ddev, NULL);
	if (IS_ERR(ndev->mbox)) {
		ret = PTR_ERR(ndev->mbox);
		ndev->mbox = NULL;
		XDNA_ERR(xdna, "failed to create VE2 mailbox, ret %d", ret);
		return ret;
	}

	chann = xdna_mailbox_alloc_channel(ndev->mbox);
	if (!chann) {
		XDNA_ERR(xdna, "failed to alloc mailbox channel");
		return -ENODEV;
	}

	xdna_mailbox_set_async_cb(chann, ndev, aie4_mgmt_async_event_handler);

	ret = xdna_mailbox_start_channel(chann, NULL, NULL, 0, 0, 0);
	if (ret) {
		xdna_mailbox_free_channel(chann);
		return ret;
	}

	aie_set_mgmt_chann(&ndev->aie, chann);
	return 0;
}

static void ve2_mailbox_fini(struct amdxdna_dev_hdl *ndev)
{
	aie_destroy_mgmt_chann(&ndev->aie);
}

/* Arm CERT's opcode deadlock checker with the platform default. */
static void ve2_config_fw(struct amdxdna_dev_hdl *ndev)
{
	aie4_set_cert_timeout(ndev, ndev->cert_timeout_ms);
}

static int ve2_init(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev;
	int ret;

	ndev = aie4_dev_hdl_alloc(xdna);
	if (!ndev)
		return -ENOMEM;

	ndev->cert_timeout_ms = AIE4_CERT_TIMEOUT_MS;

	/* No report buffers: the pool only provides the fault workqueue. */
	ret = amdxdna_async_events_alloc(&ndev->aie, 0);
	if (ret) {
		XDNA_ERR(xdna, "Allocate async events failed, ret %d", ret);
		goto xa_fini;
	}

	ret = ve2_mailbox_init(ndev);
	if (ret)
		goto events_free;

	ret = ve2_mbox_load_fw(ndev->mbox);
	if (ret)
		goto mbox_fini;

	/*
	 * Same feature negotiation as the platform path: IDENTIFY plus the
	 * CERT version turn on AIE4_HSA_COMMAND, which aie4_hwctx_init()
	 * requires. Skip the platform work-buffer attach; that opcode is not
	 * implemented here and VE2 CERT does not use the buffer.
	 */
	ret = aie4_query_fw(ndev);
	if (ret)
		goto mbox_fini;

	ndev->aie.fw_prot_major = xdna->fw_ver.major;
	ndev->aie.fw_prot_minor = xdna->fw_ver.minor;
	ret = aie_check_protocol(&ndev->aie);
	if (ret) {
		XDNA_ERR(xdna, "firmware %u.%u is not supported",
			 xdna->fw_ver.major, xdna->fw_ver.minor);
		goto mbox_fini;
	}

	ve2_config_fw(ndev);

	ret = aie4_setup_aie(ndev);
	if (ret)
		goto mbox_fini;

	ret = ve2_mbox_set_max_cols(ndev->mbox, ve2_max_col);
	if (ret) {
		XDNA_ERR(xdna, "invalid max_col %d for %u-column AIE, ret %d",
			 ve2_max_col, ndev->total_col, ret);
		goto mbox_fini;
	}
	if (ve2_max_col) {
		ndev->total_col = ve2_max_col;
		XDNA_INFO(xdna, "VE2 allocator limited to %u columns", ndev->total_col);
	}

	aie4_xdna_init(xdna);
	amdxdna_pm_init(xdna);
	amdxdna_vbnv_init(xdna);
	return 0;

mbox_fini:
	ve2_mailbox_fini(ndev);
events_free:
	amdxdna_async_events_free(&ndev->aie);
xa_fini:
	aie4_dev_hdl_fini(ndev);
	return ret;
}

static void ve2_fini(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	if (!ndev)
		return;

	amdxdna_pm_fini(xdna);
	aie4_xdna_fini(xdna);
	ve2_mailbox_fini(ndev);
	ve2_mbox_release(ndev->mbox);
	/* Free the pool after the mailbox stops, draining any queued fault. */
	amdxdna_async_events_free(&ndev->aie);
	aie4_dev_hdl_fini(ndev);
}

static int ve2_suspend(struct amdxdna_dev *xdna)
{
	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	aie4_hwctx_suspend_all(xdna->dev_handle, false);
	return 0;
}

static int ve2_resume(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	ret = aie4_hwctx_resume_all(ndev);
	if (ret) {
		XDNA_ERR(xdna, "hwctx resume failed, %d", ret);
		aie4_hwctx_suspend_all(ndev, true);
	}
	return ret;
}

/*
 * Shared aie4 requires per-hwctx partition widths in multiples of
 * AIE4_PART_COL_ALIGN. Widen VE2 requests whose column count is not already
 * aligned (for example a 5-column graph) to the next multiple when it fits
 * the device, without modifying the shared aie4 core.
 */
static int ve2_hwctx_init(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	u32 core_rows = ndev->aie.metadata.core.row_count;

	if (hwctx->num_tiles && core_rows) {
		u32 col_count = DIV_ROUND_UP(hwctx->num_tiles, core_rows);
		u32 aligned_cols = ALIGN(col_count, AIE4_PART_COL_ALIGN);

		if (aligned_cols != col_count && aligned_cols <= ndev->total_col)
			hwctx->num_tiles = aligned_cols * core_rows;
	}

	return aie4_hwctx_init(hwctx);
}

static int ve2_cmd_submit(struct amdxdna_hwctx *hwctx, struct amdxdna_sched_job *job, u64 *seq)
{
	int ret;

	trace_xdna_cmd_submit_start(READ_ONCE(hwctx->priv->hw_ctx_id));
	ret = aie4_cmd_submit(hwctx, job, seq);
	if (!ret)
		trace_xdna_cmd_submit(READ_ONCE(hwctx->priv->hw_ctx_id), *seq);
	return ret;
}

static int ve2_cmd_wait(struct amdxdna_hwctx *hwctx, u64 seq, u32 timeout)
{
	u32 id = READ_ONCE(hwctx->priv->hw_ctx_id);
	int ret;

	trace_xdna_cmd_wait_start(id, seq);
	ret = aie4_cmd_wait(hwctx, seq, timeout);
	if (!ret)
		trace_xdna_queue_read_index(id, seq, READ_ONCE(*hwctx->priv->umq_read_index));
	trace_xdna_cmd_wait_done(id, seq, ret);
	return ret;
}

const struct amdxdna_dev_ops ve2_ops = {
	.init			= ve2_init,
	.fini			= ve2_fini,
	.debugfs_init		= aie4_debugfs_init,
	.hwctx_init		= ve2_hwctx_init,
	.hwctx_fini		= aie4_hwctx_fini,
	.hwctx_abort		= aie4_hwctx_abort,
	.hwctx_config		= aie4_hwctx_config,
	.cmd_submit		= ve2_cmd_submit,
	.cmd_wait		= ve2_cmd_wait,
	.get_aie_info		= aie4_get_info,
	.set_aie_state		= aie4_set_state,
	.get_array		= aie4_get_array,
	.resume			= ve2_resume,
	.suspend		= ve2_suspend,
	.runtime_resume		= ve2_resume,
	.runtime_suspend	= ve2_suspend,
	.handle_dev_async_event	= aie4_handle_dev_event,
};
