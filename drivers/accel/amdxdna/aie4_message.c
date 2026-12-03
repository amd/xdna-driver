// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_cache.h>
#include <drm/drm_print.h>
#include <drm/gpu_scheduler.h>
#include <linux/bitfield.h>
#include <linux/bits.h>
#include <linux/ktime.h>
#include <linux/mutex.h>

#include "aie.h"
#include "aie4.h"
#include "aie4_msg_priv.h"
#include "amdxdna_ctx.h"
#include "amdxdna_mailbox.h"
#include "amdxdna_mailbox_helper.h"
#include "amdxdna_drv.h"

#define AIE4_OP_CLASSIC		BIT(0)
#define AIE4_OP_PF		BIT(1)
#define AIE4_OP_VF		BIT(2)
#define AIE4_OP_ALL		(AIE4_OP_CLASSIC | AIE4_OP_PF | AIE4_OP_VF)
#define AIE4_OP_CV		(AIE4_OP_CLASSIC | AIE4_OP_VF)
#define AIE4_OP_CP		(AIE4_OP_CLASSIC | AIE4_OP_PF)

struct aie4_role_allow {
	/* Mailbox opcode, or OP code subtype. */
	u32 id;
	u32 roles;
};

/*
 * Mailbox opcodes the driver may send, by device role. Unknown opcodes are
 * denied (no firmware send).
 */
static const struct aie4_role_allow aie4_opcode_allow[] = {
	/* 0x1xxxx */
	{ AIE4_MSG_OP_IDENTIFY,				AIE4_OP_ALL },
	{ AIE4_MSG_OP_SUSPEND,				AIE4_OP_ALL },
	{ AIE4_MSG_OP_ASYNC_EVENT_REPORT,		AIE4_OP_ALL },
	{ AIE4_MSG_OP_GET_TELEMETRY,			AIE4_OP_CP },
	{ AIE4_MSG_OP_START_FW_TRACE,			AIE4_OP_CP },
	{ AIE4_MSG_OP_STOP_FW_TRACE,			AIE4_OP_CP },
	{ AIE4_MSG_OP_SET_FW_TRACE_CATEGORIES,		AIE4_OP_CP },
	{ AIE4_MSG_OP_QUERY_CERT_FIRMWARE_VERSION,	AIE4_OP_ALL },
	{ AIE4_MSG_OP_GET_NPUFW_TIME,			AIE4_OP_ALL },
	{ AIE4_MSG_OP_SET_RUNTIME_CONFIG,		AIE4_OP_ALL },
	{ AIE4_MSG_OP_GET_RUNTIME_CONFIG,		AIE4_OP_ALL },

	/* 0x2xxxx */
	{ AIE4_MSG_OP_CREATE_VFS,			AIE4_OP_PF },
	{ AIE4_MSG_OP_DESTROY_VFS,			AIE4_OP_PF },

	/* 0x3xxxx */
	{ AIE4_MSG_OP_CREATE_PARTITION,			AIE4_OP_CV },
	{ AIE4_MSG_OP_DESTROY_PARTITION,		AIE4_OP_CV },
	{ AIE4_MSG_OP_CREATE_HW_CONTEXT,		AIE4_OP_CV },
	{ AIE4_MSG_OP_DESTROY_HW_CONTEXT,		AIE4_OP_CV },
	{ AIE4_MSG_OP_CONFIGURE_HW_CONTEXT,		AIE4_OP_CV },
	{ AIE4_MSG_OP_AIE_TILE_INFO,			AIE4_OP_CV },
	{ AIE4_MSG_OP_AIE_VERSION_INFO,			AIE4_OP_CV },
	{ AIE4_MSG_OP_AIE_COLUMN_INFO,			AIE4_OP_CV },
	{ AIE4_MSG_OP_POWER_HINT,			AIE4_OP_CV },
	{ AIE4_MSG_OP_POWER_OVERRIDE,			AIE4_OP_CV },
	{ AIE4_MSG_OP_AIE_RW_ACCESS,			AIE4_OP_CV },
	{ AIE4_MSG_OP_GET_APP_HEALTH_STATUS,		AIE4_OP_CV },
	{ AIE4_MSG_OP_AIE_COREDUMP,			AIE4_OP_CV },
	{ AIE4_MSG_OP_GET_DPM_FREQ_TABLE,		AIE4_OP_CV },
	{ AIE4_MSG_OP_GET_CURRENT_DPM_LEVEL,		AIE4_OP_CV },
	{ AIE4_MSG_OP_GET_CTX_RESTORE_POOL_SIZE,	AIE4_OP_CV },
	{ AIE4_MSG_OP_GET_CTX_RESTORE_POOL,		AIE4_OP_CV },
	{ AIE4_MSG_OP_SET_CTX_RESTORE_POOL,		AIE4_OP_CV },

	/* 0x4xxxx */
	{ AIE4_MSG_OP_ATTACH_WORK_BUFFER,		AIE4_OP_CP },
	{ AIE4_MSG_OP_START_FW_LOG,			AIE4_OP_CP },
	{ AIE4_MSG_OP_STOP_FW_LOG,			AIE4_OP_CP },
	{ AIE4_MSG_OP_CALIBRATE_CLOCK,			AIE4_OP_CP },
	{ AIE4_MSG_OP_GET_AIE_ACTIVITY_COUNTERS,	AIE4_OP_CP },
};

/*
 * SET/GET_RUNTIME_CONFIG carry a subtype selecting which firmware config they
 * access, and firmware accepts each of those per role, so they are gated
 * individually by both the set and get paths. Unlisted subtypes are denied.
 */
static const struct aie4_role_allow aie4_runtime_cfg_allow[] = {
	{ AIE4_RUNTIME_CONFIG_FORCE_PREEMPTION,		AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_FW_LOG_LEVEL,		AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_CERT_TIMEOUT,		AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_HWS_DEBUG_MODE,		AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_CTX_SWITCH_HYSTERESIS,	AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_CONFIGURE_DPM,		AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_DPM_BW_BUSYNESS_ENABLE,	AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_CONFIGURE_DPM_BW,		AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_DPM_CAP_PERCENT_TABLE,	AIE4_OP_CP },
	{ AIE4_RUNTIME_CONFIG_DPM_PWR_OVR_PERCENT_TABLE, AIE4_OP_CP },
};

static u32 aie4_dev_role(struct aie_device *aie)
{
	if (aie->xdna->dev_info->device_type == AMDXDNA_DEV_TYPE_PF)
		return AIE4_OP_PF;

	if (aie4_is_vf(aie->xdna->dev_handle))
		return AIE4_OP_VF;

	return AIE4_OP_CLASSIC;
}

static bool aie4_role_allowed(struct aie_device *aie, const struct aie4_role_allow *tbl,
			      size_t entries, u32 id)
{
	u32 role = aie4_dev_role(aie);
	size_t i;

	for (i = 0; i < entries; i++) {
		if (tbl[i].id == id)
			return tbl[i].roles & role;
	}
	return false;
}

static bool aie4_opcode_allowed(struct aie_device *aie, u32 opcode)
{
	return aie4_role_allowed(aie, aie4_opcode_allow,
				 ARRAY_SIZE(aie4_opcode_allow), opcode);
}

int aie4_send_mgmt_msg_wait(struct aie_device *aie, struct xdna_mailbox_msg *msg)
{
	if (!aie4_opcode_allowed(aie, msg->opcode)) {
		XDNA_DBG(aie->xdna, "opcode 0x%x not allowed on this device", msg->opcode);
		return -EOPNOTSUPP;
	}

	return aie_send_mgmt_msg_wait(aie, msg);
}

u32 aie4_msg_pasid(struct amdxdna_client *client)
{
	if (!amdxdna_pasid_on(client))
		return 0;

	return FIELD_PREP(AIE4_MSG_PASID, client->pasid) |
	       FIELD_PREP(AIE4_MSG_PASID_VLD, 1);
}

int aie4_suspend_fw(struct amdxdna_dev_hdl *ndev)
{
	DECLARE_AIE_MSG(aie4_msg_suspend, AIE4_MSG_OP_SUSPEND);
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(ndev->aie.xdna, "Failed to suspend fw, ret %d", ret);

	return ret;
}

int aie4_calibrate_clock(struct amdxdna_dev_hdl *ndev)
{
	DECLARE_AIE_MSG(aie4_msg_calibrate_clock, AIE4_MSG_OP_CALIBRATE_CLOCK);
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_CALIBRATE_CLOCK)) {
		XDNA_DBG(ndev->aie.xdna, "Calibrate clock not supported, skipped");
		return 0;
	}

	req.time_base_ns = ktime_get_real_ns();

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(ndev->aie.xdna, "Calibrate clock failed, ret %d", ret);
		return ret;
	}

	return 0;
}

int aie4_get_aie_activity_counters(struct amdxdna_dev_hdl *ndev,
				   struct aie4_msg_get_aie_activity_counters_resp *counters)
{
	DECLARE_AIE_MSG(aie4_msg_get_aie_activity_counters,
			AIE4_MSG_OP_GET_AIE_ACTIVITY_COUNTERS);
	const struct amdxdna_aie_activity *act = ndev->aie.xdna->dev_info->aie_activity;
	size_t resp_size;
	u32 n, i;
	int ret;

	if (!act)
		return -EOPNOTSUPP;

	n = act->counters;
	resp_size = offsetof(struct aie4_msg_get_aie_activity_counters_resp,
			     activity_counters) +
		    n * sizeof(counters->activity_counters[0]) +
		    act->resp_tail;
	/*
	 * Firmware's payload is smaller than the max-sized response on parts
	 * that return fewer counters (and, on npu12, a raw trailer). The
	 * mailbox callback rejects a size mismatch, so ask for that payload.
	 */
	if (!n || n > AIE4_AIE_ACTIVITY_COUNTERS_MAX || resp_size > sizeof(resp))
		return -EOPNOTSUPP;

	hdl.size = resp_size;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		return ret;

	counters->sample_state = resp.sample_state;
	counters->timestamp_ms = resp.timestamp_ms;
	for (i = 0; i < n; i++)
		counters->activity_counters[i] = resp.activity_counters[i];

	return 0;
}

int aie4_query_aie_version(struct amdxdna_dev_hdl *ndev,
			   struct amdxdna_drm_query_aie_version *aie_version)
{
	DECLARE_AIE_MSG(aie4_msg_aie4_version_info, AIE4_MSG_OP_AIE_VERSION_INFO);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		return ret;

	XDNA_DBG(xdna, "Query AIE version - major: %u minor: %u",
		 resp.major, resp.minor);

	aie_version->major = resp.major;
	aie_version->minor = resp.minor;

	return 0;
}

int aie4_query_npu_firmware_version(struct amdxdna_dev_hdl *ndev,
				    struct amdxdna_drm_query_firmware_version *fw_version)
{
	DECLARE_AIE_MSG(aie4_msg_identify, AIE4_MSG_OP_IDENTIFY);
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		return ret;

	fw_version->major = resp.fw_major;
	fw_version->minor = resp.fw_minor;
	fw_version->patch = resp.fw_patch;
	fw_version->build = resp.fw_build;

	return 0;
}

int aie4_query_cert_firmware_version(struct amdxdna_dev_hdl *ndev,
				     struct amdxdna_drm_query_firmware_version *cert_version)
{
	DECLARE_AIE_MSG(aie4_msg_query_cert_firmware_version,
			AIE4_MSG_OP_QUERY_CERT_FIRMWARE_VERSION);
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		return ret;

	ret = aie_check_cert_protocol(&ndev->aie,
				      resp.host_queue_major, resp.host_queue_minor);
	if (ret) {
		XDNA_ERR(ndev->aie.xdna, "host queue %d.%d is not supported",
			 resp.host_queue_major, resp.host_queue_minor);
		return ret;
	}

	cert_version->major = resp.major_version;
	cert_version->minor = resp.minor_version;
	cert_version->patch = resp.hotfix;
	cert_version->build = resp.build;

	return 0;
}

int aie4_query_dpm_level(struct amdxdna_dev_hdl *ndev,
			 u32 *aieclk_dpm_level, u32 *npuhclk_dpm_level)
{
	DECLARE_AIE_MSG(aie4_msg_get_dpm_level, AIE4_MSG_OP_GET_CURRENT_DPM_LEVEL);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		return ret;

	if (resp.aieclk_dpm_level >= AIE4_MAX_DPM_LEVEL_COUNT ||
	    resp.npuhclk_dpm_level >= AIE4_MAX_DPM_LEVEL_COUNT) {
		XDNA_ERR(xdna, "invalid dpm level, aieclk: %u, npuhclk: %u",
			 resp.aieclk_dpm_level, resp.npuhclk_dpm_level);
		return -EINVAL;
	}

	*aieclk_dpm_level = resp.aieclk_dpm_level;
	*npuhclk_dpm_level = resp.npuhclk_dpm_level;

	XDNA_DBG(xdna, "Current DPM level - aieclk: %u npuhclk: %u",
		 resp.aieclk_dpm_level, resp.npuhclk_dpm_level);

	return 0;
}

int aie4_get_npufw_time(struct amdxdna_dev_hdl *ndev, u64 *timestamp_ns)
{
	DECLARE_AIE_MSG(aie4_msg_get_npufw_time, AIE4_MSG_OP_GET_NPUFW_TIME);
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_GET_NPUFW_TIME)) {
		XDNA_DBG(ndev->aie.xdna, "Get NPU firmware time not supported");
		return -EOPNOTSUPP;
	}

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		return ret;

	*timestamp_ns = resp.timestamp_ns;

	return 0;
}

int aie4_query_aie_metadata(struct amdxdna_dev_hdl *ndev,
			    struct amdxdna_drm_query_aie_metadata *metadata)
{
	DECLARE_AIE_MSG(aie4_msg_aie4_tile_info, AIE4_MSG_OP_AIE_TILE_INFO);
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		return ret;

	metadata->col_size = resp.info.size;
	metadata->cols = resp.info.cols;
	metadata->rows = resp.info.rows;

	metadata->version.major = resp.info.major;
	metadata->version.minor = resp.info.minor;

	metadata->core.row_count = resp.info.core_rows;
	metadata->core.row_start = resp.info.core_row_start;
	metadata->core.dma_channel_count = resp.info.core_dma_channels;
	metadata->core.lock_count = resp.info.core_locks;
	metadata->core.event_reg_count = resp.info.core_events;

	metadata->mem.row_count = resp.info.mem_rows;
	metadata->mem.row_start = resp.info.mem_row_start;
	metadata->mem.dma_channel_count = resp.info.mem_dma_channels;
	metadata->mem.lock_count = resp.info.mem_locks;
	metadata->mem.event_reg_count = resp.info.mem_events;

	metadata->shim.row_count = resp.info.shim_rows;
	metadata->shim.row_start = resp.info.shim_row_start;
	metadata->shim.dma_channel_count = resp.info.shim_dma_channels;
	metadata->shim.lock_count = resp.info.shim_locks;
	metadata->shim.event_reg_count = resp.info.shim_events;

	return 0;
}

int aie4_attach_work_buffer(struct amdxdna_dev_hdl *ndev, dma_addr_t addr, u32 size)
{
	DECLARE_AIE_MSG(aie4_msg_attach_work_buffer, AIE4_MSG_OP_ATTACH_WORK_BUFFER);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	req.buff_addr = addr;
	req.buff_size = size;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(xdna, "Failed to attach work buffer, ret %d", ret);
	else
		XDNA_DBG(xdna, "Attached work buffer, size %d", size);

	return ret;
}

int aie4_msg_get_ctx_restore_pool_size(struct amdxdna_dev_hdl *ndev, u32 *buff_size)
{
	DECLARE_AIE_MSG(aie4_msg_get_ctx_restore_pool_size,
			AIE4_MSG_OP_GET_CTX_RESTORE_POOL_SIZE);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "Failed to query ctx restore pool size, ret %d", ret);
		return ret;
	}

	*buff_size = resp.buff_size;

	return 0;
}

int aie4_msg_get_ctx_restore_pool(struct amdxdna_dev_hdl *ndev, dma_addr_t addr, u32 size)
{
	DECLARE_AIE_MSG(aie4_msg_get_ctx_restore_pool, AIE4_MSG_OP_GET_CTX_RESTORE_POOL);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	req.buff_addr = addr;
	req.buff_size = size;
	req.pasid = 0;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(xdna, "Failed to save ctx restore pool, ret %d", ret);

	return ret;
}

/*
 * Returns -EEXIST when firmware rejects the pool with ERROR. Firmware that did
 * not go through a suspend still holds its own pool and refuses another one;
 * that happens on every VF suspend that the PF does not follow, so it is not
 * logged as a failure.
 */
int aie4_msg_set_ctx_restore_pool(struct amdxdna_dev_hdl *ndev, dma_addr_t addr, u32 size)
{
	DECLARE_AIE_MSG(aie4_msg_set_ctx_restore_pool, AIE4_MSG_OP_SET_CTX_RESTORE_POOL);
	struct aie_device *aie = &ndev->aie;
	struct amdxdna_dev *xdna = aie->xdna;
	int ret;

	if (!aie4_opcode_allowed(aie, msg.opcode))
		return -EOPNOTSUPP;

	if (!aie->mgmt_chann)
		return -ENODEV;

	req.buff_addr = addr;
	req.buff_size = size;
	req.pasid = 0;

	ret = xdna_send_msg_wait(xdna, aie->mgmt_chann, &msg);
	if (ret == -ETIME)
		aie_destroy_chann(aie, &aie->mgmt_chann);
	if (!ret && resp.status == AIE4_MSG_STATUS_ERROR)
		return -EEXIST;
	if (!ret && resp.status)
		ret = -EINVAL;
	if (ret)
		XDNA_ERR(xdna, "Failed to load ctx restore pool, ret %d, status 0x%x",
			 ret, resp.status);

	return ret;
}

void aie4_msg_set_power_hint(struct amdxdna_dev_hdl *ndev, u8 power_hint)
{
	DECLARE_AIE_MSG(aie4_msg_power_hint, AIE4_MSG_OP_POWER_HINT);
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_POWER_HINT)) {
		XDNA_DBG(ndev->aie.xdna, "Power hint not supported, skipped");
		return;
	}

	req.power_hint = power_hint;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_WARN(ndev->aie.xdna,
			  "Failed to set power hint %u, ret %d", (u32)power_hint, ret);
	} else {
		XDNA_DBG(ndev->aie.xdna, "Power hint set to %u", (u32)power_hint);
	}
}

int aie4_msg_set_power_mode(struct amdxdna_dev_hdl *ndev, u8 power_mode)
{
	DECLARE_AIE_MSG(aie4_msg_power_override, AIE4_MSG_OP_POWER_OVERRIDE);
	int ret;

	req.power_mode = power_mode;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_WARN(ndev->aie.xdna,
			  "Failed to set power mode %u, ret %d", (u32)power_mode, ret);
	else
		XDNA_DBG(ndev->aie.xdna, "Power mode set to %u", (u32)power_mode);

	return ret;
}

int aie4_force_preemption(struct amdxdna_dev_hdl *ndev, bool enable)
{
	struct aie4_msg_runtime_config_force_preemption cfg = {
		.enabled = enable,
	};
	int ret;

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_FORCE_PREEMPTION,
				   &cfg, sizeof(cfg));
	if (ret)
		XDNA_WARN(ndev->aie.xdna,
			  "Failed to set force preemption, ret %d", ret);
	else
		XDNA_DBG(ndev->aie.xdna, "Force preemption=%d", enable);

	return ret;
}

/* The CONFIGURE_HW_CONTEXT frame size before info[] was widened. */
static_assert(offsetof(struct aie4_msg_configure_hw_context_req, cert_logging.info) +
	      AIE4_CERT_LOG_LEGACY_NUM *
	      sizeof(struct aie4_msg_context_config_cert_logging_info) == 84,
	      "CONFIGURE_HW_CONTEXT minimum frame size changed");

/*
 * Size of a CONFIGURE_HW_CONTEXT frame carrying @num cert_logging.info[]
 * entries. It is never smaller than AIE4_CERT_LOG_LEGACY_NUM entries, so parts
 * that stay within that send the frame they always did. sizeof(req) is no
 * longer that size.
 */
static size_t aie4_cfg_hw_ctx_msg_size(u32 num)
{
	return offsetof(struct aie4_msg_configure_hw_context_req, cert_logging.info) +
	       max_t(u32, num, AIE4_CERT_LOG_LEGACY_NUM) *
	       sizeof(struct aie4_msg_context_config_cert_logging_info);
}

int aie4_configure_hw_context_cert_log(struct amdxdna_dev_hdl *ndev,
				       u32 hw_context_id, u32 property,
				       const struct aie4_msg_context_config_cert_logging *cl)
{
	DECLARE_AIE_MSG(aie4_msg_configure_hw_context, AIE4_MSG_OP_CONFIGURE_HW_CONTEXT);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	req.hw_context_id = hw_context_id;
	req.property = property;
	req.cert_logging = *cl;
	msg.send_size = aie4_cfg_hw_ctx_msg_size(FIELD_GET(AIE4_MSG_CERT_LOG_NUM, cl->num));

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(xdna, "Configure debug buffer failed, ctx %u property %u ret %d",
			 hw_context_id, property, ret);

	return ret;
}

void aie4_configure_hw_context_dpm(struct amdxdna_dev_hdl *ndev, u32 hw_context_id,
				   const struct amdxdna_qos_info *qos)
{
	DECLARE_AIE_MSG(aie4_msg_configure_hw_context, AIE4_MSG_OP_CONFIGURE_HW_CONTEXT);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_CTX_DPM_QOS)) {
		XDNA_DBG(xdna, "ctx DPM QoS not supported, skipped");
		return;
	}

	/*
	 * Forward QoS hints directly to firmware, matching MCDM behavior.
	 * Zero values (the common default) are valid "no hint" inputs;
	 * firmware applies its own defaults for any zero field.
	 */
	req.hw_context_id = hw_context_id;
	req.property = AIE4_CONFIGURE_HW_CONTEXT_PROPERTY_DPM;
	req.dpm.egops = qos->gops;
	req.dpm.fps = qos->fps;
	req.dpm.data_movement = 0; /* not supported yet; always zero */
	req.dpm.latency_in_us = qos->latency;
	msg.send_size = aie4_cfg_hw_ctx_msg_size(0);

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_WARN(xdna, "DPM configure failed, ctx %u ret %d",
			  hw_context_id, ret);
	} else {
		XDNA_DBG(xdna, "DPM configured, ctx %u gops %u fps %u latency %u us",
			 hw_context_id, qos->gops, qos->fps, qos->latency);
	}
}

int aie4_register_asyn_event_msg(struct amdxdna_dev_hdl *ndev, dma_addr_t addr, u32 size,
				 void *handle, int (*cb)(void *, void __iomem *, size_t))
{
	struct aie4_msg_async_event_config_req req = { 0 };
	struct xdna_mailbox_msg msg = {
		.send_data = (u8 *)&req,
		.send_size = sizeof(req),
		.handle = handle,
		.opcode = AIE4_MSG_OP_ASYNC_EVENT_REPORT,
		.notify_cb = cb,
	};

	req.buff_addr = addr;
	req.buff_size = size;
	/* Management channel buffer in the default domain: no PASID. */
	req.pasid = 0;

	/*
	 * Unlike aie_send_mgmt_msg_wait(), this sends directly, so explicitly
	 * reject a channel torn down by a prior mailbox timeout.
	 */
	if (!ndev->aie.mgmt_chann)
		return -ENODEV;

	XDNA_DBG(ndev->aie.xdna, "Register addr 0x%llx size 0x%x", addr, size);
	if (!aie4_opcode_allowed(&ndev->aie, msg.opcode)) {
		XDNA_DBG(ndev->aie.xdna, "opcode 0x%x not allowed", msg.opcode);
		return -EOPNOTSUPP;
	}
	return xdna_mailbox_send_msg(ndev->aie.mgmt_chann, &msg);
}

int aie4_get_aie_coredump(struct amdxdna_hwctx *hwctx,
			  struct amdxdna_msg_buf_hdl *list_hdl,
			  u32 num_bufs)
{
	DECLARE_AIE_MSG(aie4_msg_aie4_coredump, AIE4_MSG_OP_AIE_COREDUMP);
	struct amdxdna_dev_hdl *ndev = hwctx->client->xdna->dev_handle;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	int ret;

	req.context_id = hwctx->fw_ctx_id;

	req.pasid = 0;
	req.num_buffers = num_bufs;
	req.buffer_list_addr = to_dma_addr(list_hdl, 0);

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(xdna,
			 "Get coredump ctx %u num_bufs %u failed, status 0x%x, detail 0x%x 0x%x 0x%x 0x%x",
			 req.context_id, num_bufs, resp.status,
			 resp.error_detail[0], resp.error_detail[1],
			 resp.error_detail[2], resp.error_detail[3]);

	return ret;
}

int aie4_rw_aie_reg(struct amdxdna_hwctx *hwctx, bool is_read,
		    u8 row, u8 col, u32 addr, u32 *value)
{
	DECLARE_AIE_MSG(aie4_msg_aie4_debug_access, AIE4_MSG_OP_AIE_RW_ACCESS);
	struct amdxdna_dev_hdl *ndev = hwctx->client->xdna->dev_handle;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	enum aie4_access_type type;
	int ret;

	type = is_read ? AIE4_ACCESS_TYPE_REG_READ : AIE4_ACCESS_TYPE_REG_WRITE;

	req.opcode = type;
	req.context_id = hwctx->fw_ctx_id;
	req.row = row;
	req.col = col;
	req.reg_access.reg_addr = addr;
	if (!is_read)
		req.reg_access.reg_wval = *value;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "AIE reg %s failed, ret %d",
			 is_read ? "read" : "write", ret);
		return ret;
	}

	if (is_read)
		*value = resp.reg_rval;

	return 0;
}

int aie4_rw_aie_mem(struct amdxdna_hwctx *hwctx, bool is_read,
		    u8 row, u8 col, u32 aie_addr,
		    dma_addr_t dram_addr, u32 size)
{
	DECLARE_AIE_MSG(aie4_msg_aie4_debug_access, AIE4_MSG_OP_AIE_RW_ACCESS);
	struct amdxdna_dev_hdl *ndev = hwctx->client->xdna->dev_handle;
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	enum aie4_access_type type;
	int ret;

	type = is_read ? AIE4_ACCESS_TYPE_MEM_READ : AIE4_ACCESS_TYPE_MEM_WRITE;

	req.opcode = type;
	req.context_id = hwctx->fw_ctx_id;
	req.row = row;
	req.col = col;
	req.mem_access.buffer_addr = dram_addr;
	req.mem_access.buffer_size = size;
	req.mem_access.mem_addr = aie_addr;
	req.mem_access.mem_size = size;
	req.mem_access.pasid = aie4_msg_pasid(hwctx->client);

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "AIE mem %s failed, ret %d",
			 is_read ? "read" : "write", ret);
		return ret;
	}

	return 0;
}

static int aie4_query_telemetry(struct aie_device *aie, char __user *buf, u32 size,
				struct amdxdna_drm_query_telemetry_header *header)
{
	DECLARE_AIE_MSG(aie4_msg_get_telemetry, AIE4_MSG_OP_GET_TELEMETRY);
	struct amdxdna_dev *xdna = aie->xdna;
	struct amdxdna_msg_buf_hdl *buf_hdl;
	int ret;

	if (header->type >= AIE4_TELEMETRY_TYPE_MAX)
		return -EINVAL;

	buf_hdl = amdxdna_alloc_msg_buff(xdna,
					 clamp_t(u32, size,
						 AIE4_MIN_TELEMETRY_BUFF_SIZE, SZ_4M));
	if (IS_ERR(buf_hdl))
		return PTR_ERR(buf_hdl);

	req.type = header->type;
	req.buf_addr = to_dma_addr(buf_hdl, 0);
	req.buf_size = to_buf_size(buf_hdl);
	/* Kernel DMA buffer in the default domain: leave the PASID valid bit clear. */
	req.pasid = 0;
	req.hw_context_id = 0;

	memset(to_cpu_addr(buf_hdl, 0), 0, to_buf_size(buf_hdl));
	amdxdna_cache_flush(to_cpu_addr(buf_hdl, 0), to_buf_size(buf_hdl));

	ret = aie4_send_mgmt_msg_wait(aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "Get telemetry failed, ret %d", ret);
		goto free_buf;
	}

	amdxdna_cache_flush(to_cpu_addr(buf_hdl, 0), to_buf_size(buf_hdl));

	size = min(size, to_buf_size(buf_hdl));
	if (copy_to_user(buf, to_cpu_addr(buf_hdl, 0), size)) {
		XDNA_ERR(xdna, "Failed to copy telemetry to user space");
		ret = -EFAULT;
		goto free_buf;
	}

	header->major = 0;
	header->minor = 0;

free_buf:
	amdxdna_free_msg_buff(buf_hdl);
	return ret;
}

int aie4_set_runtime_cfg(struct amdxdna_dev_hdl *ndev, u32 type,
			 const void *data, size_t size)
{
	DECLARE_AIE_MSG(aie4_msg_set_runtime_cfg, AIE4_MSG_OP_SET_RUNTIME_CONFIG);
	u8 buf[sizeof(req.type) + AIE4_RUNTIME_CFG_MAX_DATA_SIZE] = { 0 };
	int ret;

	if (size > AIE4_RUNTIME_CFG_MAX_DATA_SIZE)
		return -EINVAL;

	if (!aie4_role_allowed(&ndev->aie, aie4_runtime_cfg_allow,
			       ARRAY_SIZE(aie4_runtime_cfg_allow), type)) {
		XDNA_DBG(ndev->aie.xdna, "runtime cfg %u not allowed on this device", type);
		return -EOPNOTSUPP;
	}

	/*
	 * Firmware expects a 4-byte @type immediately followed by the
	 * per-type payload (size validated against the struct npu_msg_-
	 * runtime_config_* picked by @type). The shared request struct
	 * carries an inline @data[4] slot, so stage only the 4-byte @type
	 * header plus the variable payload contiguously and send exactly
	 * that many bytes on the wire.
	 */
	req.type = type;
	memcpy(buf, &req.type, sizeof(req.type));
	memcpy(buf + sizeof(req.type), data, size);

	msg.send_data = buf;
	msg.send_size = sizeof(req.type) + size;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(ndev->aie.xdna, "Failed to set runtime cfg %u: %d", type, ret);
	return ret;
}

int aie4_set_ctx_hysteresis(struct amdxdna_dev_hdl *ndev, u32 timeout_us)
{
	struct aie4_msg_runtime_config_ctx_switch_hysteresis cfg = {
		.timeout_us = timeout_us,
	};
	int ret;

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_CTX_SWITCH_HYSTERESIS,
				   &cfg, sizeof(cfg));
	if (ret)
		XDNA_WARN(ndev->aie.xdna,
			  "Failed to set ctx switch hysteresis to %u us (%d), using fw default",
			  timeout_us, ret);
	else
		XDNA_DBG(ndev->aie.xdna, "Context switch hysteresis set to %u us", timeout_us);

	return ret;
}

int aie4_set_cert_timeout(struct amdxdna_dev_hdl *ndev, u32 timeout_ms)
{
	struct aie4_msg_runtime_config_cert_timeout cfg = {
		.timeout_ms = timeout_ms,
	};
	int ret;

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_CERT_TIMEOUT,
				   &cfg, sizeof(cfg));
	if (ret)
		XDNA_WARN(ndev->aie.xdna,
			  "Failed to set CERT opcode timeout to %u ms (%d)",
			  timeout_ms, ret);
	else
		XDNA_DBG(ndev->aie.xdna, "CERT opcode timeout set to %u ms", timeout_ms);

	return ret;
}

void aie4_set_dpm_compute_params(struct amdxdna_dev_hdl *ndev)
{
	/*
	 * Match MCDM defaults: aggressive thresholds (25/10 vs fw default 80/50)
	 * allow the activity monitor to raise compute DPM faster, improving
	 * latency for short-burst workloads that don't sustain high AIE4 busyness.
	 * Other fields are set to 0 (firmware ignore/keep-default), matching MCDM.
	 */
	struct aie4_msg_runtime_config_configure_dpm cfg = {
		.active_hysteresis_ms		= 0,
		.sampling_window_ms		= 5,
		.up_threshold			= 25,
		.down_threshold			= 10,
		.compute_sys_efficiency_percent	= 0,
		.bw_sys_efficiency_percent	= 0,
	};
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_CONFIGURE_DPM)) {
		XDNA_DBG(ndev->aie.xdna, "DPM compute params not supported, skipped");
		return;
	}

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_CONFIGURE_DPM,
				   &cfg, sizeof(cfg));
	if (ret) {
		XDNA_WARN(ndev->aie.xdna, "Failed to set DPM compute params, ret %d", ret);
	} else {
		XDNA_DBG(ndev->aie.xdna,
			 "DPM compute params set: window=%u ms up=%u%% down=%u%%",
			 cfg.sampling_window_ms, cfg.up_threshold, cfg.down_threshold);
	}
}

void aie4_set_dpm_bw_busyness(struct amdxdna_dev_hdl *ndev)
{
	/*
	 * CAC thresholds are absolute hardware counter values (not percentages).
	 * Values match MCDM DEFAULT_DPM_BW_HIGH/LOW_CAC_THRESHOLD defaults;
	 * sampling window matches the compute DPM window.
	 */
	struct aie4_msg_runtime_config_configure_dpm_bw bw = {
		.bw_high_cac_threshold  = 5000,
		.bw_low_cac_threshold   = 2500,
		.bw_sampling_window_ms  = 5,
	};
	struct aie4_msg_runtime_config_dpm_bw_busyness_enable en = {
		.state = 1,
	};
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_DPM_BW_BUSYNESS)) {
		XDNA_DBG(xdna, "DPM BW busyness not supported, skipped");
		return;
	}

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_CONFIGURE_DPM_BW,
				   &bw, sizeof(bw));
	if (ret) {
		XDNA_WARN(xdna, "Failed to configure DPM BW params, ret %d", ret);
		return;
	}

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_DPM_BW_BUSYNESS_ENABLE,
				   &en, sizeof(en));
	if (ret)
		XDNA_WARN(xdna, "Failed to enable DPM BW busyness, ret %d", ret);
	else
		XDNA_DBG(xdna, "DPM BW busyness enabled");
}

/*
 * Default DPM power override percent table matching MCDM
 * DefaultDpmPowerOverridePercentTable. Indexed by power mode:
 * DEFAULT=0 (reserved, must be {0,0}), LOW=1, MEDIUM=2, HIGH=3, TURBO=4.
 */
static const struct aie4_msg_runtime_config_dpm_pwr_ovr_percent_table
aie4_default_dpm_pwr_ovr = {
	.data = {
		{ 0,   0   }, /* DEFAULT - reserved */
		{ 0,   0   }, /* LOW     -> Fmin    */
		{ 50,  50  }, /* MEDIUM  -> 50%     */
		{ 100, 100 }, /* HIGH    -> Fmax    */
		{ 100, 100 }, /* TURBO   -> Fmax    */
	},
};

void aie4_set_dpm_pwr_ovr_percent_table(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_DPM_PWR_OVR_TABLE)) {
		XDNA_DBG(ndev->aie.xdna, "DPM power override percent table not supported, skipped");
		return;
	}

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_DPM_PWR_OVR_PERCENT_TABLE,
				   &aie4_default_dpm_pwr_ovr,
				   sizeof(aie4_default_dpm_pwr_ovr));
	if (ret) {
		XDNA_WARN(ndev->aie.xdna,
			  "Failed to set DPM power override percent table, ret %d", ret);
	} else {
		XDNA_DBG(ndev->aie.xdna, "DPM power override percent table set");
	}
}

/*
 * Default DPM cap percent table matching MCDM DefaultDpmCapPercentTable.
 * Indexed by [row][priority_band]. The three rows represent efficiency levels
 * from Best Efficiency (row 0) to Best Performance (row 2). Firmware maps
 * the active power hint to a row internally — the row index does NOT
 * correspond directly to aie4_msg_power_hint enum values. Firmware log
 * confirms that sending AIE4_NPU_AC_PERF (0x0) selects row 2 (Best
 * Performance). Priority bands are IDLE, NORMAL, FOCUS, REAL_TIME. IDLE
 * is at Fmin (0%), REAL_TIME always at Fmax (100%). NORMAL and FOCUS are
 * capped per row:
 *   compute (AIE clk): 20 / 50 / 100%
 *   bandwidth (H clk): 33 / 66 / 100%
 */
static const struct aie4_msg_runtime_config_dpm_cap_percent_table aie4_default_dpm_cap = {
	.data = {
		/* row 0: Best Efficiency */
		{ {0, 0}, {20, 33}, {20, 33}, {100, 100} },
		/* row 1: Balanced       */
		{ {0, 0}, {50, 66}, {50, 66}, {100, 100} },
		/* row 2: Best Performance */
		{ {0, 0}, {100, 100}, {100, 100}, {100, 100} },
	},
};

void aie4_set_dpm_cap_percent_table(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_DPM_CAP_TABLE)) {
		XDNA_DBG(ndev->aie.xdna, "DPM cap percent table not supported, skipped");
		return;
	}

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_DPM_CAP_PERCENT_TABLE,
				   &aie4_default_dpm_cap, sizeof(aie4_default_dpm_cap));
	if (ret)
		XDNA_WARN(ndev->aie.xdna, "Failed to set DPM cap percent table, ret %d", ret);
}

int aie4_configure_hws_debug_mode(struct amdxdna_dev_hdl *ndev, u8 mode)
{
	struct aie4_msg_runtime_config_hws_debug_mode cfg = {
		.mode = mode,
		.ctx_id = 0,
	};
	int ret;

	ret = aie4_set_runtime_cfg(ndev, AIE4_RUNTIME_CONFIG_HWS_DEBUG_MODE,
				   &cfg, sizeof(cfg));
	if (ret)
		XDNA_ERR(ndev->aie.xdna, "Failed to set HWS debug mode %u: %d",
			 mode, ret);
	else
		XDNA_DBG(ndev->aie.xdna, "HWS debug mode=%u", mode);

	return ret;
}

/*
 * Auto coredump on AIE4 is firmware HWS debug mode ARM_ON_ERROR, not a
 * driver-side timeout hook. Firmware ignores ctx_id for DISABLE and
 * ARM_ON_ERROR.
 */
static int aie4_configure_auto_coredump(struct aie_device *aie, u32 enabled)
{
	struct amdxdna_dev_hdl *ndev = container_of(aie, struct amdxdna_dev_hdl, aie);
	u8 mode = enabled ? AIE4_HWS_DEBUG_MODE_ARM_ON_ERROR
			  : AIE4_HWS_DEBUG_MODE_DISABLE;

	return aie4_configure_hws_debug_mode(ndev, mode);
}

void aie4_restore_hws_debug_mode(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;

	if (!xdna->auto_coredump)
		return;

	if (aie4_configure_hws_debug_mode(ndev, AIE4_HWS_DEBUG_MODE_ARM_ON_ERROR))
		XDNA_WARN(xdna,
			  "Failed to restore HWS debug mode; auto coredump remains enabled");
}

int aie4_get_ctx_hysteresis(struct amdxdna_dev_hdl *ndev, u32 *timeout_us)
{
	DECLARE_AIE_MSG(aie4_msg_get_ctx_hysteresis, AIE4_MSG_OP_GET_RUNTIME_CONFIG);
	u32 type = AIE4_RUNTIME_CONFIG_CTX_SWITCH_HYSTERESIS;
	int ret;

	if (!aie4_role_allowed(&ndev->aie, aie4_runtime_cfg_allow,
			       ARRAY_SIZE(aie4_runtime_cfg_allow), type)) {
		XDNA_DBG(ndev->aie.xdna, "runtime cfg %u not allowed on this device", type);
		return -EOPNOTSUPP;
	}

	req.type = type;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(ndev->aie.xdna, "Failed to get ctx switch hysteresis: %d", ret);
		return ret;
	}

	*timeout_us = resp.timeout_us;

	return 0;
}

int aie4_get_dpm_compute_params(struct amdxdna_dev_hdl *ndev,
				struct aie4_msg_runtime_config_configure_dpm *cfg)
{
	DECLARE_AIE_MSG(aie4_msg_get_dpm_compute, AIE4_MSG_OP_GET_RUNTIME_CONFIG);
	u32 type = AIE4_RUNTIME_CONFIG_CONFIGURE_DPM;
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_CONFIGURE_DPM) ||
	    !aie4_role_allowed(&ndev->aie, aie4_runtime_cfg_allow,
			       ARRAY_SIZE(aie4_runtime_cfg_allow), type)) {
		XDNA_DBG(ndev->aie.xdna, "runtime cfg %u not supported on this device", type);
		return -EOPNOTSUPP;
	}

	req.type = type;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(ndev->aie.xdna, "Failed to get DPM compute params: %d", ret);
		return ret;
	}

	*cfg = resp.cfg;

	return 0;
}

int aie4_get_dpm_bw_params(struct amdxdna_dev_hdl *ndev,
			   struct aie4_msg_runtime_config_configure_dpm_bw *cfg)
{
	DECLARE_AIE_MSG(aie4_msg_get_dpm_bw, AIE4_MSG_OP_GET_RUNTIME_CONFIG);
	u32 type = AIE4_RUNTIME_CONFIG_CONFIGURE_DPM_BW;
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_DPM_BW_BUSYNESS) ||
	    !aie4_role_allowed(&ndev->aie, aie4_runtime_cfg_allow,
			       ARRAY_SIZE(aie4_runtime_cfg_allow), type)) {
		XDNA_DBG(ndev->aie.xdna, "runtime cfg %u not supported on this device", type);
		return -EOPNOTSUPP;
	}

	req.type = type;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(ndev->aie.xdna, "Failed to get DPM BW params: %d", ret);
		return ret;
	}

	*cfg = resp.cfg;

	return 0;
}

int aie4_start_fw_log(struct amdxdna_dev_hdl *ndev,
		      struct amdxdna_msg_buf_hdl *buf_hdl, u8 level,
		      size_t size)
{
	DECLARE_AIE_MSG(aie4_msg_start_fw_log, AIE4_MSG_OP_START_FW_LOG);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	dma_addr_t addr;
	int ret;

	addr = to_dma_addr(buf_hdl, 0);
	if (!addr) {
		XDNA_ERR(xdna, "Invalid DMA address");
		return -EINVAL;
	}

	req.buff_addr = addr;
	req.buff_size = size;
	req.log_level = level;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "Start fw log failed, ret %d status 0x%x",
			 ret, resp.status);
		return ret;
	}

	return 0;
}

int aie4_start_fw_trace(struct amdxdna_dev_hdl *ndev,
			struct amdxdna_msg_buf_hdl *buf_hdl, size_t size,
			u32 categories)
{
	DECLARE_AIE_MSG(aie4_msg_start_fw_trace, AIE4_MSG_OP_START_FW_TRACE);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	dma_addr_t addr;
	int ret;

	addr = to_dma_addr(buf_hdl, 0);
	if (!addr) {
		XDNA_ERR(xdna, "Invalid DMA address");
		return -EINVAL;
	}

	req.destination = AIE4_FW_TRACE_DESTINATION_DRAM;
	req.timestamp = AIE4_FW_TRACE_TIMESTAMP_NS_OFFSET;
	req.categories = categories;
	req.buff_addr = addr;
	req.buff_size = size;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "Start FW trace failed, ret %d status 0x%x",
			 ret, resp.status);
		return ret;
	}

	return 0;
}

static int aie4_query_status(struct amdxdna_msg_buf_hdl *buf_hdl, u32 *cols_filled, u32 *resp_size)
{
	DECLARE_AIE_MSG(aie4_msg_aie_column_info, AIE4_MSG_OP_AIE_COLUMN_INFO);
	struct amdxdna_dev *xdna = buf_hdl->xdna;
	struct aie_device *aie = to_aie_dev(xdna);
	u32 aie_bitmap;
	int ret;

	aie_bitmap = GENMASK(aie->metadata.cols - 1, 0);

	req.dump_buff_addr = to_dma_addr(buf_hdl, 0);
	req.dump_buff_size = to_buf_size(buf_hdl);
	req.pasid = 0;
	req.aie4_col_bitmap = aie_bitmap;

	ret = aie4_send_mgmt_msg_wait(aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "Error during NPU query, status %d", ret);
		return ret;
	}

	*cols_filled = aie_bitmap;
	*resp_size = resp.size;

	return 0;
}

int aie4_query_app_health(struct amdxdna_dev_hdl *ndev, u32 context_id,
			  struct aie4_msg_app_health_report *report)
{
	DECLARE_AIE_MSG(aie4_msg_app_health, AIE4_MSG_OP_GET_APP_HEALTH_STATUS);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct amdxdna_msg_buf_hdl *buf_hdl;
	int ret;

	if (!AIE_FEATURE_ON(&ndev->aie, AIE4_APP_HEALTH)) {
		XDNA_DBG(xdna, "App health feature not supported");
		return -EOPNOTSUPP;
	}

	buf_hdl = amdxdna_alloc_msg_buff(xdna, sizeof(*report));
	if (IS_ERR(buf_hdl)) {
		XDNA_ERR(xdna, "Failed to allocate buffer for app health");
		return PTR_ERR(buf_hdl);
	}

	req.context_id = context_id;
	req.pasid = 0;
	req.report_buff_addr = to_dma_addr(buf_hdl, 0);
	req.report_buff_size = to_buf_size(buf_hdl);

	memset(to_cpu_addr(buf_hdl, 0), 0, to_buf_size(buf_hdl));
	amdxdna_cache_flush(to_cpu_addr(buf_hdl, 0), to_buf_size(buf_hdl));
	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret || resp.app_health_status != AIE4_APP_HEALTH_CHECK_SUCCESS) {
		if (!ret)
			ret = -EIO;
		switch (resp.app_health_status) {
		case AIE4_APP_HEALTH_CHECK_INVALID_PARAM:
			XDNA_ERR(xdna,
				 "Get app health failed: invalid param or context id %u",
				 context_id);
			break;
		case AIE4_APP_HEALTH_CHECK_DRAM_BUFFER_INVALID:
			XDNA_ERR(xdna,
				 "Get app health failed: DRAM buffer invalid, min size 0x%x",
				 resp.min_buffer_size);
			break;
		case AIE4_APP_HEALTH_CHECK_NOAVAIL:
			XDNA_ERR(xdna,
				 "Get app health failed: TLB failed or PASID not available");
			break;
		default:
			XDNA_ERR(xdna, "Get app health failed, ret %d status 0x%x",
				 ret, resp.status);
			break;
		}
		goto free_buf;
	}

	amdxdna_cache_flush(to_cpu_addr(buf_hdl, 0), to_buf_size(buf_hdl));
	memcpy(report, to_cpu_addr(buf_hdl, 0), sizeof(*report));

	if (report->context_id != context_id) {
		XDNA_ERR(xdna, "App health context id mismatch, expected %u got %u",
			 context_id, report->context_id);
		ret = -EINVAL;
	}

free_buf:
	amdxdna_free_msg_buff(buf_hdl);
	return ret;
}

int aie4_fill_hwctx_health(struct amdxdna_hwctx *hwctx, struct amdxdna_drm_hwctx_entry *entry)
{
	struct amdxdna_dev_hdl *ndev = hwctx->client->xdna->dev_handle;
	struct aie4_msg_app_health_report report;
	u32 num_uc;
	int ret;

	ret = aie4_query_app_health(ndev, hwctx->fw_ctx_id, &report);
	if (ret)
		return ret;

	num_uc = min_t(u32, FIELD_GET(AIE4_APP_HEALTH_NUM_UC, report.ctx_num_uc),
		       AMDXDNA_HWCTX_MAX_UC);

	entry->npu_gen = AMDXDNA_HWCTX_NPU_GEN_AIE4;
	entry->fw_ctx_status = FIELD_GET(AIE4_APP_HEALTH_CTX_STATUS, report.ctx_num_uc);
	entry->num_uc = num_uc;
	entry->ctx_error_type = 0;
	if (num_uc)
		memcpy(entry->uc_info, report.uc_info,
		       num_uc * sizeof(report.uc_info[0]));

	return 0;
}

static_assert(sizeof(struct uc_health_info) == AMDXDNA_HWCTX_UC_HEALTH_BYTES);
static_assert(AIE4_MPNPUFW_MAX_UC_COUNT == AMDXDNA_HWCTX_MAX_UC);
/* Header before activity_counters is status + sample_state + timestamp_ms. */
static_assert(offsetof(struct aie4_msg_get_aie_activity_counters_resp,
		       activity_counters) == 16);
static_assert(sizeof(struct aie4_msg_get_aie_activity_counters_resp) ==
	      16 + AIE4_AIE_ACTIVITY_COUNTERS_MAX * sizeof(u64));

u32 aie4_qos2dev_priority_band(u32 qos_priority)
{
	switch (qos_priority) {
	case AMDXDNA_QOS_LOW_PRIORITY:
		/* Map low to normal to avoid idle ctx which may suffer starvation
		 * due to the current firmware implementation. Firmware guarantees
		 * no starvation for all priority levels except idle.
		 */
		return AIE4_CONTEXT_PRIORITY_BAND_NORMAL;
	case AMDXDNA_QOS_NORMAL_PRIORITY:
		return AIE4_CONTEXT_PRIORITY_BAND_NORMAL;
	case AMDXDNA_QOS_HIGH_PRIORITY:
		return AIE4_CONTEXT_PRIORITY_BAND_FOCUS;
	case AMDXDNA_QOS_REALTIME_PRIORITY:
		return AIE4_CONTEXT_PRIORITY_BAND_REAL_TIME;
	default:
		return AIE4_CONTEXT_PRIORITY_BAND_NORMAL;
	}
}

/*
 * Firmware uses priority_level to determine the priority band for DPM cap
 * table lookup. The ranges are: IDLE=0, NORMAL=1-15, FOCUS=16-29,
 * REAL_TIME=30-31. Without setting this, priority_level=0 causes firmware
 * to treat the context as IDLE band for DPM, regardless of priority_band.
 */
u8 aie4_band_to_priority_level(u32 band)
{
	switch (band) {
	case AIE4_CONTEXT_PRIORITY_BAND_IDLE:		return 0;
	case AIE4_CONTEXT_PRIORITY_BAND_NORMAL:		return 1;
	case AIE4_CONTEXT_PRIORITY_BAND_FOCUS:		return 16;
	case AIE4_CONTEXT_PRIORITY_BAND_REAL_TIME:	return 30;
	default:					return 1;
	}
}

void aie4_msg_init(struct amdxdna_dev_hdl *ndev)
{
	if (AIE_FEATURE_ON(&ndev->aie, AIE4_GET_COREDUMP))
		ndev->aie.msg_ops.get_coredump = aie4_get_aie_coredump;

	if (AIE_FEATURE_ON(&ndev->aie, AIE4_RW_ACCESS)) {
		ndev->aie.msg_ops.rw_reg = aie4_rw_aie_reg;
		ndev->aie.msg_ops.rw_mem = aie4_rw_aie_mem;
	}

	ndev->aie.msg_ops.query_status = aie4_query_status;
	ndev->aie.msg_ops.query_telemetry = aie4_query_telemetry;
	ndev->aie.msg_ops.fill_hwctx_health = aie4_fill_hwctx_health;
	ndev->aie.msg_ops.configure_auto_coredump = aie4_configure_auto_coredump;
	/*
	 * A non-zero limit makes amdxdna_get_telemetry() emit a
	 * firmware-context-id to driver-context-id map at the head of the
	 * telemetry buffer (like aie2), so the shim can label per-context
	 * telemetry with the driver context id. The firmware assigns each
	 * context an id in the range [0, MAX_HWCTX_ID) and indexes its
	 * per-context telemetry (preemption counters) by that id, so the
	 * telemetry map needs one entry per possible id.
	 */
	ndev->aie.hwctx_limit = MAX_HWCTX_ID;

	/*
	 * FW logging is owned by the PF; a VF must not start its own log
	 * channel. Leaving msg_ops.fw_log_* NULL on VF is enough to keep
	 * amdxdna_dpt_init and the FW-log ioctls dormant on that path.
	 */
	if (AIE_FEATURE_ON(&ndev->aie, AIE4_FW_LOG) &&
	    !aie4_is_vf(ndev)) {
		ndev->aie.msg_ops.fw_log_init   = aie4_fw_log_init;
		ndev->aie.msg_ops.fw_log_config = aie4_fw_log_config;
		ndev->aie.msg_ops.fw_log_fini   = aie4_fw_log_fini;
		ndev->aie.msg_ops.fw_log_parse  = aie4_fw_log_parse;
	}

	if (AIE_FEATURE_ON(&ndev->aie, AIE4_FW_TRACE)) {
		ndev->aie.msg_ops.fw_trace_init   = aie4_fw_trace_init;
		ndev->aie.msg_ops.fw_trace_config = aie4_fw_trace_config;
		ndev->aie.msg_ops.fw_trace_fini   = aie4_fw_trace_fini;
	}
}
