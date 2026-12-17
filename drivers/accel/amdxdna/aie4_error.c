// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2023-2026, Advanced Micro Devices, Inc.
 */

#include <drm/drm_device.h>
#include <drm/drm_print.h>
#include <linux/bitfield.h>
#include <linux/bitops.h>
#include <linux/bits.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/minmax.h>
#include <linux/mutex.h>
#include <linux/srcu.h>
#include <linux/workqueue.h>

#include "aie.h"
#include "aie4.h"
#include "aie4_msg_priv.h"
#include "amdxdna_coredump.h"
#include "amdxdna_ctx.h"
#include "amdxdna_dpt.h"
#include "amdxdna_error.h"
#include "amdxdna_drv.h"

/*
 * The async event scaffolding, GET_ARRAY query and the generic category /
 * module to driver-error mapping are shared with aie2 and live in
 * amdxdna_error.c. This file adds the aie4 specific pieces: the mailbox register
 * call, the MAX status code sentinel, the aie4 (AIE4/MDS generation) event_id to
 * category tables, and the aie4 only context-error handling (app health report
 * logging plus context reset).
 */

static enum amdxdna_error_num aie4_ctx_error_num(u32 error_type)
{
	switch (error_type) {
	case AIE4_ASYNC_EVENT_CTX_ERR_HWSCH_FAILURE:
	case AIE4_ASYNC_EVENT_CTX_ERR_STOP_FAILURE:
		return AMDXDNA_ERROR_NUM_KDS_CU;
	case AIE4_ASYNC_EVENT_CTX_ERR_AIE_FAILURE:
	case AIE4_ASYNC_EVENT_CTX_ERR_PREEMPTION_TIMEOUT:
	case AIE4_ASYNC_EVENT_CTX_ERR_NEW_PROCESS_FAILURE:
	case AIE4_ASYNC_EVENT_CTX_ERR_UC_CRITICAL_ERROR:
	case AIE4_ASYNC_EVENT_CTX_ERR_UC_COMPLETION_TIMEOUT:
		return AMDXDNA_ERROR_NUM_KDS_EXEC;
	default:
		return AMDXDNA_ERROR_NUM_UNKNOWN;
	}
}

static struct amdxdna_hwctx *hw_ctx_id2hwctx(struct aie_device *aie, u32 hw_ctx_id,
					     int *srcu_idx)
{
	struct amdxdna_dev *xdna = aie->xdna;
	struct amdxdna_client *client;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_idx;
	int idx;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	amdxdna_for_each_client(xdna, client) {
		idx = srcu_read_lock(&client->hwctx_srcu);
		amdxdna_for_each_hwctx(client, hwctx_idx, hwctx) {
			if (hwctx->priv && hwctx->priv->hw_ctx_id == hw_ctx_id) {
				/* Released by the caller. */
				*srcu_idx = idx;
				return hwctx;
			}
		}
		srcu_read_unlock(&client->hwctx_srcu, idx);
	}
	XDNA_WARN(xdna, "Could not find context for hw_ctx_id=%u", hw_ctx_id);
	return NULL;
}

/*
 * When a critical context error occurs, find the matching context and reset it
 * by destroying then recreating it.
 */
static void aie4_ctx_reset(struct aie_device *aie, u32 hw_ctx_id)
{
	struct amdxdna_dev *xdna = aie->xdna;
	struct amdxdna_hwctx *hwctx;
	int ret, idx;

	mutex_lock(&xdna->dev_lock);

	hwctx = hw_ctx_id2hwctx(aie, hw_ctx_id, &idx);
	if (hwctx) {
		/*
		 * Firmware can only dump a context that still exists, so capture
		 * before the destroy below invalidates fw_ctx_id. A single fault
		 * raises this path more than once (device event plus one
		 * notification per reporting uC), and only the first dump runs
		 * before the context is torn down, so keep it rather than
		 * replacing it with a later failure. GET_ARRAY consumes it. The
		 * capture allocates no memory: reclaim could run the MMU
		 * notifier, which may wait for the jobs of this context, and
		 * only the reset below ends them.
		 */
		if (xdna->auto_coredump && !amdxdna_coredump_pending(hwctx)) {
			ret = amdxdna_coredump_capture(hwctx);
			if (ret)
				XDNA_WARN(xdna, "Skipped core dump on ctx error: %d", ret);
		}

		/*
		 * TDR reset: ERROR destroys the fw context and marks it reset
		 * (has_reset), so the job worker times out the faulting job and
		 * aborts the rest; wait_for_running then blocks until that drain
		 * completes before the context is recreated.
		 */
		aie4_hwctx_destroy(hwctx, AIE4_HWCTX_ERROR);
		aie4_hwctx_wait_for_running(hwctx);

		ret = aie4_hwctx_create(hwctx);
		if (ret) {
			XDNA_ERR(xdna, "Reset hw_ctx_id=%u ctx failed, ret %d",
				 hw_ctx_id, ret);
			aie4_hwctx_mark_dead(hwctx);
		}
		srcu_read_unlock(&hwctx->client->hwctx_srcu, idx);
	}

	mutex_unlock(&xdna->dev_lock);
}

/* Human-readable name for an aie4 async context-error type. */
static const char *aie4_ctx_error_type_str(u32 error_type)
{
	switch (error_type) {
	case AIE4_ASYNC_EVENT_CTX_ERR_HWSCH_FAILURE:
		return "HWSCH_FAILURE";
	case AIE4_ASYNC_EVENT_CTX_ERR_STOP_FAILURE:
		return "STOP_FAILURE";
	case AIE4_ASYNC_EVENT_CTX_ERR_AIE_FAILURE:
		return "AIE_FAILURE";
	case AIE4_ASYNC_EVENT_CTX_ERR_PREEMPTION_TIMEOUT:
		return "PREEMPTION_TIMEOUT";
	case AIE4_ASYNC_EVENT_CTX_ERR_NEW_PROCESS_FAILURE:
		return "NEW_PROCESS_FAILURE";
	case AIE4_ASYNC_EVENT_CTX_ERR_UC_CRITICAL_ERROR:
		return "UC_CRITICAL_ERROR";
	case AIE4_ASYNC_EVENT_CTX_ERR_UC_COMPLETION_TIMEOUT:
		return "UC_COMPLETION_TIMEOUT";
	default:
		return "UNKNOWN";
	}
}

/* Dump a populated firmware app health report to the kernel log for debugging. */
static void aie4_log_ctx_health_report(struct amdxdna_dev *xdna,
				       struct aie4_msg_app_health_report *health,
				       u32 ctx_status, u32 num_uc)
{
	struct uc_health_info *uc;
	u32 i;

	XDNA_ERR(xdna, "Context health report:");
	XDNA_ERR(xdna, "\tVersion: %u.%u",
		 (u32)FIELD_GET(AIE4_APP_HEALTH_MAJOR_VER, health->version),
		 (u32)FIELD_GET(AIE4_APP_HEALTH_MINOR_VER, health->version));
	XDNA_ERR(xdna, "\tContext status: %u", ctx_status);
	XDNA_ERR(xdna, "\tActive uC count: %u", num_uc);
	XDNA_ERR(xdna, "\tRunlist read index: %u", health->runlist_read_idx);

	for (i = 0; i < min_t(u32, num_uc, AIE4_MPNPUFW_MAX_UC_COUNT); i++) {
		uc = &health->uc_info[i];
		XDNA_ERR(xdna, "\tuC[%u]: idx: %u fw_state: %u page: %u offset: 0x%x",
			 i, uc->uc_idx, uc->fw_state, uc->page_idx, uc->offset);
		/* Parse idle_status bits */
		if (uc->uc_idle_status) {
			XDNA_ERR(xdna, "\t\tIdle status: 0x%x %s%s%s",
				 uc->uc_idle_status,
				 (uc->uc_idle_status & BIT(0)) ? "HSA_queue_not_empty " : "",
				 (uc->uc_idle_status & BIT(1)) ? "preempt_done " : "",
				 (uc->uc_idle_status & BIT(2)) ? "CERT_idle" : "");
		}
		/* Parse misc_status bits */
		if (uc->misc_status) {
			XDNA_ERR(xdna, "\t\tMisc status: 0x%x %s%s",
				 uc->misc_status,
				 (uc->misc_status & BIT(0)) ? "FW_EXCEPTION " : "",
				 (uc->misc_status & BIT(1)) ? "CTRL_CODE_HANG" : "");
		}
		/* Exception details */
		if (uc->misc_status & BIT(0)) {
			XDNA_ERR(xdna, "\t\tException: PC: 0x%x EAR: 0x%x ESR: 0x%x",
				 uc->uc_pc, uc->uc_ear, uc->uc_esr);
			/*
			 * PC  = Program Counter at crash (instruction address)
			 * EAR = Exception Address Register (faulting memory address)
			 * ESR = Exception Status Register (arch-specific exception info)
			 */
		}
	}
}

static void aie4_async_ctx_error_cache(struct aie_device *aie,
				       struct aie4_async_ctx_error *ctx_err)
{
	enum amdxdna_error_num err_num = aie4_ctx_error_num(ctx_err->error_type);
	struct aie4_msg_app_health_report *health = &ctx_err->app_health_report;
	struct amdxdna_async_error *record = &aie->last_async_err;
	struct amdxdna_dev *xdna = aie->xdna;
	struct amdxdna_hwctx *hwctx;
	u32 ctx_status;
	u32 num_uc;
	int idx;

	ctx_status = FIELD_GET(AIE4_APP_HEALTH_CTX_STATUS, health->ctx_num_uc);
	num_uc = FIELD_GET(AIE4_APP_HEALTH_NUM_UC, health->ctx_num_uc);

	/* Firmware can leave the report empty if it failed to collect one. */
	XDNA_ERR(xdna, "Context %u encountered error: %s",
		 ctx_err->ctx_id, aie4_ctx_error_type_str(ctx_err->error_type));
	if (health->version)
		aie4_log_ctx_health_report(xdna, health, ctx_status, num_uc);
	else
		XDNA_ERR(xdna, "firmware did not include app health report in ctx-error buffer");

	mutex_lock(&xdna->dev_lock);
	record->err_code = AMDXDNA_ERROR_ENCODE(err_num, AMDXDNA_ERROR_MODULE_AIE_CORE);
	record->ts_us = ktime_to_us(ktime_get_real());
	/*
	 * Reuse the __u64 ex_err_code field with a context-error encoding
	 * distinct from the tile-error row/col encoding: high 32 bits are the
	 * firmware context status, low 32 bits are the context id. The two
	 * encodings are disambiguated by the KDS category in err_code.
	 */
	record->ex_err_code = AMDXDNA_EXTRA_ERR_CTX_ENCODE(ctx_status, ctx_err->ctx_id);

	/*
	 * Cache the full report on the owning kernel-mode context so the
	 * timeout/recovery path can attach it to the failing command. Only
	 * kernel-mode contexts consume it; io_lock serializes this multi-word
	 * write against that reader. The device-level last_async_err above
	 * stays unconditional so GET_ARRAY works for all contexts.
	 */
	hwctx = hw_ctx_id2hwctx(aie, ctx_err->ctx_id, &idx);
	if (hwctx) {
		struct amdxdna_hwctx_priv *priv = hwctx->priv;

		if (priv->kernel_submit) {
			mutex_lock(&hwctx->io_lock);
			memcpy(&priv->cached_ctx_error, ctx_err, sizeof(*ctx_err));
			/*
			 * Mark a ctx error cached: the ensuing ERROR teardown sets
			 * has_reset, so the job worker reports the faulting job as
			 * TIMEOUT with this health report attached (and aborts the rest).
			 */
			priv->cached_ctx_error_valid = true;
			mutex_unlock(&hwctx->io_lock);
		}
		srcu_read_unlock(&hwctx->client->hwctx_srcu, idx);
	}
	mutex_unlock(&xdna->dev_lock);
}

/*
 * Dispatch on the async event type read from the mailbox response. Returns true
 * when the event was consumed here (the shared AIE tile decode is then skipped),
 * false to let the caller run the shared tile decode.
 */
bool aie4_handle_dev_event(struct aie_device *aie, u32 type, void *vaddr)
{
	struct amdxdna_dev *xdna = aie->xdna;
	struct aie4_async_ctx_error *ctx_err;

	switch (type) {
	case AIE4_ASYNC_EVENT_TYPE_AIE_ERROR:
		/* Let the caller run the shared AIE tile error decode. */
		return false;
	case AIE4_ASYNC_EVENT_TYPE_CTX_ERROR:
		ctx_err = vaddr;
		XDNA_DBG(xdna, "Context error: ctx_id: %u error_type: %u",
			 ctx_err->ctx_id, ctx_err->error_type);
		/* Cache the error/health first, then recover the context. */
		aie4_async_ctx_error_cache(aie, ctx_err);
		aie4_ctx_reset(aie, ctx_err->ctx_id);
		return true;
	default:
		XDNA_WARN(xdna, "Unhandled/unknown async event type %u, skipping", type);
		return true;
	}
}

/* Human-readable name for an aie4 async notification id. */
static const char *aie4_async_note_str(u32 event_id)
{
	switch (event_id) {
	case AIE4_ASYNC_NOTE_FW_LOG_WATERMARK:
		return "FW_LOG_WATERMARK";
	case AIE4_ASYNC_NOTE_FW_TRACE_WATERMARK:
		return "FW_TRACE_WATERMARK";
	case AIE4_ASYNC_NOTE_DEBUG_MODE_ACTIVATED:
		return "DEBUG_MODE_ACTIVATED";
	case AIE4_ASYNC_NOTE_CONTEXT_ERROR:
		return "CONTEXT_ERROR";
	case AIE4_ASYNC_NOTE_REPORT_DROPPED:
		return "REPORT_DROPPED";
	case AIE4_ASYNC_NOTE_POWER_ERROR:
		return "POWER_ERROR";
	default:
		return "UNKNOWN";
	}
}

/*
 * A fault produces only one of the two async flavours, so this path owes the
 * caller the same recovery aie4_handle_dev_event() does: aie4 has no
 * driver-side TDR, and without the reset that error-completes the outstanding
 * job the submitter blocks in aie4_cmd_wait() forever. The notification carries
 * only a context id, so synthesize the KDS_EXEC / AIE_CORE record the
 * report-carrying path produces for CTX_ERR_AIE_FAILURE. Runs on the
 * async-event ordered workqueue, like the report-carrying handler.
 */
static void aie4_async_note_ctx_error_recover(struct aie_device *aie, u32 ctx_id)
{
	struct amdxdna_async_error *record = &aie->last_async_err;
	struct amdxdna_dev *xdna = aie->xdna;
	struct amdxdna_hwctx *hwctx;
	int idx;

	mutex_lock(&xdna->dev_lock);
	record->err_code = AMDXDNA_ERROR_ENCODE(AMDXDNA_ERROR_NUM_KDS_EXEC,
						AMDXDNA_ERROR_MODULE_AIE_CORE);
	record->ts_us = ktime_to_us(ktime_get_real());
	record->ex_err_code = AMDXDNA_EXTRA_ERR_CTX_ENCODE(0, ctx_id);

	hwctx = hw_ctx_id2hwctx(aie, ctx_id, &idx);
	if (hwctx) {
		struct amdxdna_hwctx_priv *priv = hwctx->priv;

		if (priv->kernel_submit) {
			mutex_lock(&hwctx->io_lock);
			memset(&priv->cached_ctx_error, 0, sizeof(priv->cached_ctx_error));
			priv->cached_ctx_error_valid = true;
			mutex_unlock(&hwctx->io_lock);
		}
		srcu_read_unlock(&hwctx->client->hwctx_srcu, idx);
	}
	mutex_unlock(&xdna->dev_lock);

	aie4_ctx_reset(aie, ctx_id);
}

/* Recover every firmware context whose bit is set in ctx_err_pending. */
static void aie4_ctx_error_worker(struct work_struct *work)
{
	struct amdxdna_dev_hdl *ndev =
		container_of(work, struct amdxdna_dev_hdl, ctx_err_work);
	unsigned int ctx_id;

	/*
	 * Clear the bit before recovering, so an error reported while the
	 * recovery runs queues another one rather than being lost.
	 */
	for_each_set_bit(ctx_id, ndev->ctx_err_pending, MAX_HWCTX_ID) {
		if (test_and_clear_bit(ctx_id, ndev->ctx_err_pending))
			aie4_async_note_ctx_error_recover(&ndev->aie, ctx_id);
	}
}

/*
 * Queue the recovery of a firmware context that reported an error. Called from
 * the mailbox RX worker, so it must not do a memory allocation: one that enters
 * reclaim may invoke the MMU notifier, which waits for the context's hung job,
 * and only the recovery queued here completes that job. The request is a bit
 * per context id instead, and reports for a context already pending collapse
 * into one recovery.
 */
static void aie4_queue_ctx_error_recover(struct amdxdna_dev_hdl *ndev, u32 ctx_id)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;

	if (ctx_id >= MAX_HWCTX_ID) {
		XDNA_WARN(xdna, "Invalid ctx_id %u in async notification", ctx_id);
		return;
	}

	set_bit(ctx_id, ndev->ctx_err_pending);
	if (!amdxdna_async_events_queue_work(&ndev->aie, &ndev->ctx_err_work)) {
		clear_bit(ctx_id, ndev->ctx_err_pending);
		XDNA_WARN(xdna, "Async workqueue not ready, dropping recovery of ctx_id %u",
			  ctx_id);
	}
}

void aie4_async_note_init(struct amdxdna_dev_hdl *ndev)
{
	INIT_WORK(&ndev->ctx_err_work, aie4_ctx_error_worker);
}

/*
 * Channel async callback for firmware-initiated messages. Runs in the mailbox
 * RX worker, which also delivers every management response, so it must neither
 * block nor do a memory allocation. It logs each note here and defers only
 * context-error recovery, through aie4_queue_ctx_error_recover(). A DPT
 * watermark note is forwarded inline: amdxdna_dpt_chan_notify() does not sleep,
 * and this keeps it from waiting behind context-error recovery. Returns -ENOMSG
 * for any ID other than AIE4_ASYNC_MSG_ID, and 0 otherwise so a notification
 * can never wedge the channel.
 */
int aie4_mgmt_async_event_handler(void *handle, u32 msg_id, u32 opcode,
				  void __iomem *data, size_t size)
{
	struct aie4_msg_async_note __iomem *msg = data;
	struct amdxdna_dev_hdl *ndev = handle;
	struct aie_device *aie = &ndev->aie;
	struct amdxdna_dev *xdna;
	u32 async_event_type;
	u32 event_id;
	u32 ctx_id;

	xdna = aie->xdna;

	if (msg_id != AIE4_ASYNC_MSG_ID)
		return -ENOMSG;

	if (opcode != AIE4_MSG_OP_ASYNC_EVENT_NOTE) {
		XDNA_WARN(xdna, "Unhandled async mailbox opcode 0x%x", opcode);
		return 0;
	}

	if (!data || size < sizeof(*msg)) {
		XDNA_WARN(xdna, "Malformed async notification, size %zu", size);
		return 0;
	}

	event_id = readl(&msg->event_id);
	switch (event_id) {
	case AIE4_ASYNC_NOTE_FW_LOG_WATERMARK:
		XDNA_DBG(xdna, "async notification %s", aie4_async_note_str(event_id));
		amdxdna_dpt_chan_notify(&xdna->fw_log);
		return 0;
	case AIE4_ASYNC_NOTE_FW_TRACE_WATERMARK:
		XDNA_DBG(xdna, "async notification %s", aie4_async_note_str(event_id));
		amdxdna_dpt_chan_notify(&xdna->fw_trace);
		return 0;
	case AIE4_ASYNC_NOTE_CONTEXT_ERROR:
		ctx_id = readl(&msg->context_error.ctx_id);
		XDNA_ERR(xdna, "async notification %s, ctx_id=%u",
			 aie4_async_note_str(event_id), ctx_id);
		aie4_queue_ctx_error_recover(ndev, ctx_id);
		break;
	case AIE4_ASYNC_NOTE_DEBUG_MODE_ACTIVATED:
		/*
		 * Firmware armed with ARM_ON_ERROR reports that it has entered
		 * debug mode. A coredump is only meaningful once this arrives.
		 */
		ctx_id = readl(&msg->context_error.ctx_id);
		XDNA_INFO(xdna, "async notification %s, ctx_id=%u",
			  aie4_async_note_str(event_id), ctx_id);
		break;
	case AIE4_ASYNC_NOTE_REPORT_DROPPED:
		async_event_type = readl(&msg->report_dropped.async_event_type);
		ctx_id = readl(&msg->report_dropped.ctx_id);
		XDNA_ERR(xdna,
			 "async notification %s: no async buffer for event type %u, ctx_id=%u",
			 aie4_async_note_str(event_id), async_event_type, ctx_id);
		/*
		 * Firmware reports a context timeout or uC critical error in a
		 * report buffer. With none free it sends only this note, so
		 * recover the context here as the report path would. A VF
		 * registers no buffers, so on a VF these errors always arrive
		 * this way.
		 */
		if (async_event_type == AIE4_ASYNC_EVENT_TYPE_CTX_ERROR)
			aie4_queue_ctx_error_recover(ndev, ctx_id);
		break;
	case AIE4_ASYNC_NOTE_POWER_ERROR:
		XDNA_ERR(xdna, "async notification %s: unrecoverable power sequencing error",
			 aie4_async_note_str(event_id));
		break;
	default:
		/* The remaining events leave the union at its reserved fill. */
		XDNA_DBG(xdna, "async notification %s (id=%u) ignored",
			 aie4_async_note_str(event_id), event_id);
		break;
	}

	return 0;
}

/* aie4 core and mem module error events (combined table). */
static const struct aie_error_event aie4_core_mem_error_events[] = {
	AIE_ERROR_EVENT(95U,  AIE_ERROR_STREAM, "Control packet error"),
	AIE_ERROR_EVENT(96U,  AIE_ERROR_BUS, "AXI-MM slave error"),
	AIE_ERROR_EVENT(97U,  AIE_ERROR_ACCESS, "Stream read collision"),
	AIE_ERROR_EVENT(98U,  AIE_ERROR_ACCESS, "DM address out of range"),
	AIE_ERROR_EVENT(100U, AIE_ERROR_ECC, "PM ECC error scrub 2bit"),
	AIE_ERROR_EVENT(102U, AIE_ERROR_ECC, "PM ECC error 2bit"),
	AIE_ERROR_EVENT(103U, AIE_ERROR_ACCESS, "PM address out of range"),
	AIE_ERROR_EVENT(104U, AIE_ERROR_ACCESS, "DM access to unavailable"),
	AIE_ERROR_EVENT(105U, AIE_ERROR_LOCK, "Lock access to unavailable"),
	AIE_ERROR_EVENT(108U, AIE_ERROR_INSTRUCTION, "Data error"),
	AIE_ERROR_EVENT(109U, AIE_ERROR_STREAM, "Stream switch port parity error"),
	AIE_ERROR_EVENT(110U, AIE_ERROR_BUS, "Processor bus error"),
	AIE_ERROR_EVENT(112U, AIE_ERROR_ECC, "DM ECC error scrub 2bit"),
	AIE_ERROR_EVENT(114U, AIE_ERROR_ECC, "DM ECC error 2bit"),
	AIE_ERROR_EVENT(115U, AIE_ERROR_MEM_PARITY, "DM parity error"),
	AIE_ERROR_EVENT(116U, AIE_ERROR_DMA, "DMA error"),
	{ }
};

/* aie4 shim (PL) module error events. */
static const struct aie_error_event aie4_shim_tile_error_events[] = {
	AIE_ERROR_EVENT(153U, AIE_ERROR_BUS, "AXI-MM slave tile error"),
	AIE_ERROR_EVENT(154U, AIE_ERROR_STREAM, "Control packet error"),
	AIE_ERROR_EVENT(155U, AIE_ERROR_STREAM, "Stream switch port parity error"),
	AIE_ERROR_EVENT(156U, AIE_ERROR_BUS, "NSU error"),
	AIE_ERROR_EVENT(157U, AIE_ERROR_DMA, "DMA error"),
	AIE_ERROR_EVENT(158U, AIE_ERROR_LOCK, "Lock error"),
	AIE_ERROR_EVENT(160U, AIE_ERROR_DMA, "DMA HW error"),
	AIE_ERROR_EVENT(161U, AIE_ERROR_DMA, "uC module A error"),
	AIE_ERROR_EVENT(162U, AIE_ERROR_DMA, "uC module B error"),
	AIE_ERROR_EVENT(163U, AIE_ERROR_BUS, "uC module A AXI-MM error"),
	AIE_ERROR_EVENT(164U, AIE_ERROR_BUS, "uC module B AXI-MM error"),
	AIE_ERROR_EVENT(167U, AIE_ERROR_ECC, "uC module A ECC error 2bit"),
	AIE_ERROR_EVENT(168U, AIE_ERROR_ECC, "uC module B ECC error 2bit"),
	{ }
};

/* aie4 mem tile module error events. */
static const struct aie_error_event aie4_mem_tile_error_events[] = {
	AIE_ERROR_EVENT(164U, AIE_ERROR_ECC, "DM ECC error scrub 2bit"),
	AIE_ERROR_EVENT(166U, AIE_ERROR_ECC, "DM ECC error 2bit"),
	AIE_ERROR_EVENT(167U, AIE_ERROR_DMA, "DMA S2MM error"),
	AIE_ERROR_EVENT(168U, AIE_ERROR_DMA, "DMA MM2S error"),
	AIE_ERROR_EVENT(169U, AIE_ERROR_STREAM, "Stream switch port parity error"),
	AIE_ERROR_EVENT(170U, AIE_ERROR_STREAM, "Control packet error"),
	AIE_ERROR_EVENT(171U, AIE_ERROR_BUS, "AXI-MM slave error"),
	AIE_ERROR_EVENT(172U, AIE_ERROR_LOCK, "Lock error"),
	{ }
};

/*
 * Error events of the AIE4 array (npu3 family). The aie2ps array (npu12, VE2)
 * has its own numbering, see aie2ps_async_error_desc below.
 *
 * core and mem both point at the combined table because AIE4 merges the
 * core-tile core and mem module error broadcast switch.
 */
const struct aie_async_error_desc aie4_async_error_desc = {
	.luts			= {
		.shim		= aie4_shim_tile_error_events,
		.core		= aie4_core_mem_error_events,
		.mem_tile	= aie4_mem_tile_error_events,
		.mem		= aie4_core_mem_error_events,
	},
	.max_status_code	= MAX_AIE4_MSG_STATUS_CODE,
};

/*
 * Error events of the aie2ps array (npu12, VE2). It numbers its events
 * differently from the AIE4 array above. The firmware reports the raw event id
 * with the module and tile, so these tables set the category. Core and mem are
 * separate modules here, each with its own numbering.
 */

/* aie2ps shim (PL) module error events. */
static const struct aie_error_event aie2ps_shim_tile_error_events[] = {
	AIE_ERROR_EVENT(114U, AIE_ERROR_BUS, "AXI-MM slave tile error"),
	AIE_ERROR_EVENT(115U, AIE_ERROR_STREAM, "Control packet error"),
	AIE_ERROR_EVENT(116U, AIE_ERROR_STREAM, "Stream switch port parity error"),
	AIE_ERROR_EVENT(117U, AIE_ERROR_BUS, "AXI-MM decode NSU error"),
	AIE_ERROR_EVENT(118U, AIE_ERROR_BUS, "AXI-MM slave NSU error"),
	AIE_ERROR_EVENT(119U, AIE_ERROR_BUS, "AXI-MM unsupported traffic"),
	AIE_ERROR_EVENT(120U, AIE_ERROR_BUS, "AXI-MM unsecure access in secure mode"),
	AIE_ERROR_EVENT(121U, AIE_ERROR_BUS, "AXI-MM byte strobe error"),
	AIE_ERROR_EVENT(122U, AIE_ERROR_DMA, "NoC 0 DMA S2MM error"),
	AIE_ERROR_EVENT(123U, AIE_ERROR_DMA, "NoC 1 DMA S2MM error"),
	AIE_ERROR_EVENT(124U, AIE_ERROR_DMA, "NoC 0 DMA MM2S error"),
	AIE_ERROR_EVENT(125U, AIE_ERROR_DMA, "NoC 1 DMA MM2S error"),
	AIE_ERROR_EVENT(126U, AIE_ERROR_LOCK, "NoC 0 lock error"),
	AIE_ERROR_EVENT(127U, AIE_ERROR_LOCK, "NoC 1 lock error"),
	AIE_ERROR_EVENT(128U, AIE_ERROR_DMA, "NoC 0 DMA task token stall"),
	AIE_ERROR_EVENT(129U, AIE_ERROR_DMA, "NoC 1 DMA task token stall"),
	AIE_ERROR_EVENT(130U, AIE_ERROR_DMA, "NoC 0 DMA HW error"),
	AIE_ERROR_EVENT(131U, AIE_ERROR_DMA, "NoC 1 DMA HW error"),
	{ }
};

/* aie2ps core module error events. */
static const struct aie_error_event aie2ps_core_error_events[] = {
	AIE_ERROR_EVENT(48U, AIE_ERROR_SATURATION, "SRS overflow"),
	AIE_ERROR_EVENT(49U, AIE_ERROR_SATURATION, "UPS overflow"),
	AIE_ERROR_EVENT(50U, AIE_ERROR_FP, "FP huge"),
	AIE_ERROR_EVENT(51U, AIE_ERROR_FP, "Integer to FP zero"),
	AIE_ERROR_EVENT(52U, AIE_ERROR_FP, "FP invalid"),
	AIE_ERROR_EVENT(53U, AIE_ERROR_FP, "FP infinity"),
	AIE_ERROR_EVENT(54U, AIE_ERROR_INSTRUCTION, "Reserved"),
	AIE_ERROR_EVENT(55U, AIE_ERROR_ACCESS, "PM register access failure"),
	AIE_ERROR_EVENT(56U, AIE_ERROR_STREAM, "Stream packet parity error"),
	AIE_ERROR_EVENT(57U, AIE_ERROR_STREAM, "Control packet error"),
	AIE_ERROR_EVENT(58U, AIE_ERROR_BUS, "AXI-MM slave error"),
	AIE_ERROR_EVENT(59U, AIE_ERROR_INSTRUCTION, "Instruction decompression error"),
	AIE_ERROR_EVENT(60U, AIE_ERROR_ACCESS, "DM address out of range"),
	AIE_ERROR_EVENT(61U, AIE_ERROR_ECC, "PM ECC error scrub corrected"),
	AIE_ERROR_EVENT(62U, AIE_ERROR_ECC, "PM ECC error scrub 2bit"),
	AIE_ERROR_EVENT(63U, AIE_ERROR_ECC, "PM ECC error 1bit"),
	AIE_ERROR_EVENT(64U, AIE_ERROR_ECC, "PM ECC error 2bit"),
	AIE_ERROR_EVENT(65U, AIE_ERROR_ACCESS, "PM address out of range"),
	AIE_ERROR_EVENT(66U, AIE_ERROR_ACCESS, "DM access to unavailable"),
	AIE_ERROR_EVENT(67U, AIE_ERROR_LOCK, "Lock access to unavailable"),
	AIE_ERROR_EVENT(68U, AIE_ERROR_INSTRUCTION, "Instruction warning"),
	AIE_ERROR_EVENT(69U, AIE_ERROR_INSTRUCTION, "Instruction error"),
	AIE_ERROR_EVENT(70U, AIE_ERROR_INSTRUCTION, "Sparsity overflow"),
	AIE_ERROR_EVENT(71U, AIE_ERROR_STREAM, "Stream switch port parity error"),
	AIE_ERROR_EVENT(72U, AIE_ERROR_BUS, "Processor bus error"),
	{ }
};

/* aie2ps mem module (core tile data memory) error events. */
static const struct aie_error_event aie2ps_mem_error_events[] = {
	AIE_ERROR_EVENT(87U, AIE_ERROR_ECC, "DM ECC error scrub corrected"),
	AIE_ERROR_EVENT(88U, AIE_ERROR_ECC, "DM ECC error scrub 2bit"),
	AIE_ERROR_EVENT(89U, AIE_ERROR_ECC, "DM ECC error 1bit"),
	AIE_ERROR_EVENT(90U, AIE_ERROR_ECC, "DM ECC error 2bit"),
	AIE_ERROR_EVENT(91U, AIE_ERROR_MEM_PARITY, "DM parity error bank 2"),
	AIE_ERROR_EVENT(92U, AIE_ERROR_MEM_PARITY, "DM parity error bank 3"),
	AIE_ERROR_EVENT(93U, AIE_ERROR_MEM_PARITY, "DM parity error bank 4"),
	AIE_ERROR_EVENT(94U, AIE_ERROR_MEM_PARITY, "DM parity error bank 5"),
	AIE_ERROR_EVENT(95U, AIE_ERROR_MEM_PARITY, "DM parity error bank 6"),
	AIE_ERROR_EVENT(96U, AIE_ERROR_MEM_PARITY, "DM parity error bank 7"),
	AIE_ERROR_EVENT(97U, AIE_ERROR_DMA, "DMA S2MM 0 error"),
	AIE_ERROR_EVENT(98U, AIE_ERROR_DMA, "DMA S2MM 1 error"),
	AIE_ERROR_EVENT(99U, AIE_ERROR_DMA, "DMA MM2S 0 error"),
	AIE_ERROR_EVENT(100U, AIE_ERROR_DMA, "DMA MM2S 1 error"),
	AIE_ERROR_EVENT(101U, AIE_ERROR_LOCK, "Lock error"),
	AIE_ERROR_EVENT(102U, AIE_ERROR_DMA, "DMA task token stall"),
	{ }
};

/* aie2ps mem tile module error events. */
static const struct aie_error_event aie2ps_mem_tile_error_events[] = {
	AIE_ERROR_EVENT(129U, AIE_ERROR_ECC, "DM ECC error scrub corrected"),
	AIE_ERROR_EVENT(130U, AIE_ERROR_ECC, "DM ECC error scrub 2bit"),
	AIE_ERROR_EVENT(131U, AIE_ERROR_ECC, "DM ECC error 1bit"),
	AIE_ERROR_EVENT(132U, AIE_ERROR_ECC, "DM ECC error 2bit"),
	AIE_ERROR_EVENT(133U, AIE_ERROR_DMA, "DMA S2MM error"),
	AIE_ERROR_EVENT(134U, AIE_ERROR_DMA, "DMA MM2S error"),
	AIE_ERROR_EVENT(135U, AIE_ERROR_STREAM, "Stream switch port parity error"),
	AIE_ERROR_EVENT(136U, AIE_ERROR_STREAM, "Stream packet parity error"),
	AIE_ERROR_EVENT(137U, AIE_ERROR_STREAM, "Control packet error"),
	AIE_ERROR_EVENT(138U, AIE_ERROR_BUS, "AXI-MM slave error"),
	AIE_ERROR_EVENT(139U, AIE_ERROR_LOCK, "Lock error"),
	AIE_ERROR_EVENT(140U, AIE_ERROR_DMA, "DMA task token stall"),
	{ }
};

const struct aie_async_error_desc aie2ps_async_error_desc = {
	.luts			= {
		.shim		= aie2ps_shim_tile_error_events,
		.core		= aie2ps_core_error_events,
		.mem_tile	= aie2ps_mem_tile_error_events,
		.mem		= aie2ps_mem_error_events,
	},
	.max_status_code	= MAX_AIE4_MSG_STATUS_CODE,
};

int aie4_async_event_register(struct aie_device *aie, dma_addr_t addr, u32 size,
			      void *handle, int (*cb)(void *, void __iomem *, size_t))
{
	struct amdxdna_dev_hdl *ndev = aie->xdna->dev_handle;

	return aie4_register_asyn_event_msg(ndev, addr, size, handle, cb);
}

int aie4_get_array_async_error(struct amdxdna_dev_hdl *ndev,
			       struct amdxdna_drm_get_array *args)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	return amdxdna_get_array_last_async_error(&ndev->aie, args);
}
