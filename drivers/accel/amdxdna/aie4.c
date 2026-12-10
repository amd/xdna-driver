// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 *
 * Transport-independent aie4 core: query/policy helpers.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_cache.h>
#include <drm/drm_drv.h>
#include <drm/drm_managed.h>
#include <linux/delay.h>
#include <linux/pm_runtime.h>
#include <linux/rcupdate.h>

#include "aie.h"
#include "aie4.h"
#include "aie4_msg_priv.h"
#include "amdxdna_coredump.h"
#include "amdxdna_ctx.h"
#include "amdxdna_ctx_status.h"
#include "amdxdna_mailbox.h"
#include "amdxdna_dpt.h"
#include "amdxdna_error.h"
#include "amdxdna_gem.h"
#include "amdxdna_mailbox_helper.h"
#include "amdxdna_drv.h"
#include "amdxdna_pm.h"
#include "amdxdna_sensors.h"
#include "amdxdna_tile_read_write.h"

int aie4_partition_create(struct amdxdna_dev_hdl *ndev, u32 col_start,
			  u32 col_count, u32 *part_id)
{
	DECLARE_AIE_MSG(aie4_msg_create_partition, AIE4_MSG_OP_CREATE_PARTITION);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	req.partition_col_start = col_start;
	req.partition_col_count = col_count;
	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "create partition failed: col_start %u, col_count %u, ret %d",
			 col_start, col_count, ret);
		return ret;
	}

	*part_id = resp.partition_id;
	XDNA_DBG(xdna, "partition %u, %u columns", *part_id, col_count);

	return 0;
}

void aie4_partition_destroy(struct amdxdna_dev_hdl *ndev, u32 part_id)
{
	DECLARE_AIE_MSG(aie4_msg_destroy_partition, AIE4_MSG_OP_DESTROY_PARTITION);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	req.partition_id = part_id;
	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (!ret)
		return;

	/*
	 * Firmware also refuses this while another context still shares the
	 * partition, which is the common case once partitions are handed out
	 * per context. It reports that with the same status as a real failure,
	 * which aie_send_mgmt_msg_wait() has already logged, and there is
	 * nothing to unwind either way, so only trace it here.
	 */
	if (AIE4_PART_PER_HWCTX(xdna))
		XDNA_DBG(xdna, "destroy partition %u failed: %d", part_id, ret);
	else
		XDNA_ERR(xdna, "destroy partition %u failed: %d", part_id, ret);
}

/*
 * Firmware always boots in POWER_MODE_DEFAULT after a (re)load, so re-send the
 * cached user override whenever the hardware starts. This keeps the driver
 * cache (ndev->pw_mode) and the firmware power state consistent across
 * suspend/resume and runtime PM cycles. On a fresh probe pw_mode is
 * POWER_MODE_DEFAULT and this is a no-op. The override is a best-effort tuning
 * knob, so a failure warns but does not fail hw start (mirrors ctx hysteresis).
 *
 * Power override is a per-VF property in firmware: each supervisor (VF) stores
 * its own requested mode and the hypervisor arbitrates globally by taking the
 * highest mode across all supervisors. A full firmware reload on suspend clears
 * every supervisor override back to default, so each VF and classic device
 * must re-send its own cached override on resume. PF devices do not support
 * this opcode and this function is a no-op for them.
 */
void aie4_restore_power_mode(struct amdxdna_dev_hdl *ndev)
{
	if (ndev->pw_mode == POWER_MODE_DEFAULT)
		return;

	aie4_msg_set_power_mode(ndev, ndev->pw_mode);
}

/*
 * A full firmware reload on suspend puts the scheduler back to its default of
 * no forced preemption, so a cached enable has to be re-sent on resume. Only an
 * enable is worth sending, disabled being that default. Force preemption is a
 * debug and test knob, so a failure warns rather than failing hw start.
 */
void aie4_restore_force_preemption(struct amdxdna_dev_hdl *ndev)
{
	if (!ndev->aie.force_preempt_enabled)
		return;

	aie4_force_preemption(ndev, true);
}

int aie4_query_fw(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	ret = aie4_query_npu_firmware_version(ndev, &xdna->fw_ver);
	if (ret)
		return ret;

	ret = aie4_query_cert_firmware_version(ndev, &ndev->cert_version);
	if (ret)
		return ret;

	aie4_restore_force_preemption(ndev);
	aie4_restore_hws_debug_mode(ndev);

	return 0;
}

/*
 * Configure the firmware once its mailbox is up: calibrate the clock, attach
 * the DRAM work buffer, then apply the tuning knobs. The knobs are
 * best-effort; a failure is warned inside and does not fail hw start. The
 * DPM ones are skipped when the firmware lacks the feature, and the CERT
 * opcode timeout is only sent by a transport that sets one, since 0
 * disables the checker.
 */
int aie4_config_fw(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie4_calibrate_clock(ndev);
	if (ret)
		return ret;

	/*
	 * Firmware releases the DRAM work buffer internally during suspend_fw.
	 * There is none when probe could not allocate it.
	 */
	if (ndev->work_buf_hdl) {
		ret = aie4_attach_work_buffer(ndev,
					      to_dma_addr(ndev->work_buf_hdl, 0),
					      to_buf_size(ndev->work_buf_hdl));
		if (ret)
			return ret;
	}

	aie4_set_ctx_hysteresis(ndev, ndev->ctx_switch_hysteresis_us);
	if (ndev->cert_timeout_ms)
		aie4_set_cert_timeout(ndev, ndev->cert_timeout_ms);
	aie4_set_dpm_compute_params(ndev);
	aie4_set_dpm_bw_busyness(ndev);
	aie4_set_dpm_pwr_ovr_percent_table(ndev);
	aie4_set_dpm_cap_percent_table(ndev);

	return 0;
}

/*
 * Allocate the device handle and set up the state every aie4 transport
 * shares. The handle is drm-managed; aie4_dev_hdl_fini() undoes the rest.
 */
struct amdxdna_dev_hdl *aie4_dev_hdl_alloc(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev;

	ndev = drmm_kzalloc(&xdna->ddev, sizeof(*ndev), GFP_KERNEL);
	if (!ndev)
		return NULL;

	ndev->aie.xdna = xdna;
	xdna->dev_handle = ndev;

	/* The driver fills the HSA queue and rings the doorbell by default. */
	ndev->kernel_submit = true;

	/* Only fails for lack of memory, which the callers report. */
	if (drmm_mutex_init(&xdna->ddev, &ndev->aie.mgmt_chann_lock))
		return NULL;

	xa_init_flags(&ndev->cert_comp_xa, XA_FLAGS_ALLOC);
	mutex_init(&ndev->cert_comp_lock);
	aie4_async_note_init(ndev);

	return ndev;
}

void aie4_dev_hdl_fini(struct amdxdna_dev_hdl *ndev)
{
	mutex_destroy(&ndev->cert_comp_lock);
	xa_destroy(&ndev->cert_comp_xa);
}

/*
 * Bring up the services that need a running firmware: the message handlers and
 * firmware log/trace (best-effort, its result is ignored). Runtime PM is left
 * to the transport, as the SR-IOV VF does not use it.
 */
void aie4_xdna_init(struct amdxdna_dev *xdna)
{
	aie4_msg_init(xdna->dev_handle);
	amdxdna_dpt_init(&xdna->dev_handle->aie);
}

/* Undo aie4_xdna_init(); firmware log/trace teardown needs the mailbox. */
void aie4_xdna_fini(struct amdxdna_dev *xdna)
{
	amdxdna_dpt_fini(&xdna->dev_handle->aie);
}

/*
 * Seed ndev->dpm_clk_tbl from the transport's host-side default table, if it
 * has one, then replace it with the tables the firmware reports.
 */
int aie4_init_dpm_freq_table(struct amdxdna_dev_hdl *ndev)
{
	DECLARE_AIE_MSG(aie4_msg_get_dpm_freq_table, AIE4_MSG_OP_GET_DPM_FREQ_TABLE);
	const struct dpm_clk_freq *def_tbl = aie4_default_dpm_clk_tbl(ndev);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	u32 aie_levels, npu_levels, i;
	int ret;

	for (i = 0; i < AIE4_MAX_DPM_LEVEL_COUNT && def_tbl && def_tbl[i].hclk; i++)
		ndev->dpm_clk_tbl[i] = def_tbl[i];
	ndev->max_aieclk_level = i ? i - 1 : 0;
	ndev->max_npuhclk_level = i ? i - 1 : 0;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_WARN(xdna, "Get DPM freq table failed, ret %d status 0x%x",
			  ret, resp.status);
		return ret;
	}

	aie_levels = resp.aieclk_table.num_levels;
	npu_levels = resp.npuhclk_table.num_levels;

	if (!aie_levels || !npu_levels ||
	    aie_levels > AIE4_MAX_DPM_LEVEL_COUNT ||
	    npu_levels > AIE4_MAX_DPM_LEVEL_COUNT) {
		XDNA_ERR(xdna, "invalid dpm levels, aieclk: %u, npuhclk: %u",
			 aie_levels, npu_levels);
		return -EINVAL;
	}

	for (i = 0; i < aie_levels; i++) {
		if (!resp.aieclk_table.values[i]) {
			XDNA_ERR(xdna, "invalid dpm aieclk frequency 0 at level %u", i);
			return -EINVAL;
		}
	}

	for (i = 0; i < npu_levels; i++) {
		if (!resp.npuhclk_table.values[i]) {
			XDNA_ERR(xdna, "invalid dpm npuhclk frequency 0 at level %u", i);
			return -EINVAL;
		}
	}

	memset(ndev->dpm_clk_tbl, 0, sizeof(ndev->dpm_clk_tbl));
	for (i = 0; i < aie_levels; i++)
		ndev->dpm_clk_tbl[i].npuclk = resp.aieclk_table.values[i];

	for (i = 0; i < npu_levels; i++)
		ndev->dpm_clk_tbl[i].hclk = resp.npuhclk_table.values[i];

	/*
	 * The AIE clock and the NPUH clock have separate DPM tables of
	 * different lengths, so each has its own max level. For example, the
	 * firmware table of an NPU3 part:
	 *
	 *   DPM level  AIE clock (MHz)  NPUH clock (MHz)
	 *   0            400              400
	 *   1            480              960
	 *   2            576             1108
	 *   3            576             1200 (max NPUH)
	 *   4            847                -
	 *   5           1029 (max AIE)      -
	 *
	 * The AIE array runs on the AIE clock, so the TOPS and the AIE load use
	 * max_aieclk_level.
	 */
	ndev->max_aieclk_level = aie_levels - 1;
	ndev->max_npuhclk_level = npu_levels - 1;

	return 0;
}

/*
 * Column count the device exposes: the fixed count of parts that cap their
 * columns, else what firmware reports. The SR-IOV PF never runs
 * aie4_setup_aie(), so only a capped part has a count there.
 */
static u32 aie4_dev_cols(struct amdxdna_dev_hdl *ndev)
{
	return ndev->aie.xdna->dev_info->max_cols ?: ndev->total_col;
}

int aie4_setup_aie(struct amdxdna_dev_hdl *ndev)
{
	u32 max_cols = ndev->aie.xdna->dev_info->max_cols;
	int ret;

	ret = aie4_query_aie_version(ndev, &ndev->aie.version);
	if (ret)
		return ret;

	ret = aie4_query_aie_metadata(ndev, &ndev->aie.metadata);
	if (ret)
		return ret;

	/*
	 * Do not reset ndev->pw_mode here: this runs on every resume, and
	 * clobbering the cache would drop the user's power override. The
	 * cached override is re-applied to firmware by aie4_restore_power_mode().
	 */
	ndev->total_col = ndev->aie.metadata.cols;
	if (max_cols)
		ndev->total_col = min(ndev->total_col, max_cols);
	ndev->aie.frame_boundary_preempt_enabled = 1;

	ret = aie4_init_dpm_freq_table(ndev);
	if (ret)
		/* if query dpm from fw failed, using default value */
		(void)aie4_set_dpm(ndev, 0);

	/* Parts that partition per hwctx make their own; see aie4_hwctx_create(). */
	if (!AIE4_PART_PER_HWCTX(ndev->aie.xdna)) {
		ret = aie4_partition_create(ndev, 0, aie4_dev_cols(ndev),
					    &ndev->partition_id);
		if (ret)
			return ret;
	}

	/*
	 * VE2 leaves register_async_event unset: its mailbox has no
	 * ASYNC_EVENT_REPORT opcode, so it has no pool and reports no tile
	 * errors.
	 */
	if (!ndev->aie.xdna->dev_info->ops->register_async_event) {
		XDNA_DBG(ndev->aie.xdna, "Async event registration is not supported");
	} else {
		ret = amdxdna_async_events_init(&ndev->aie);
		if (ret) {
			XDNA_ERR(ndev->aie.xdna, "Register async events failed, ret %d", ret);
			goto partition_fini;
		}
	}

	/*
	 * NPU_AC_PERF is hard-coded for now to maximize throughput; a sysfs
	 * control node to allow runtime mode changes may be added later.
	 */
	aie4_msg_set_power_hint(ndev, AIE4_NPU_AC_PERF);
	aie4_restore_power_mode(ndev);

	return 0;

partition_fini:
	if (!AIE4_PART_PER_HWCTX(ndev->aie.xdna))
		aie4_partition_destroy(ndev, ndev->partition_id);
	return ret;
}

static int aie4_get_power_mode(struct amdxdna_client *client,
			       struct amdxdna_drm_get_info *args)
{
	struct amdxdna_drm_get_power_mode mode = {};
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_dev_hdl *ndev;
	int min;

	ndev = xdna->dev_handle;
	mode.power_mode = ndev->pw_mode;

	min = min(args->buffer_size, sizeof(mode));
	if (copy_to_user(u64_to_user_ptr(args->buffer), &mode, min))
		return -EFAULT;

	return 0;
}

void aie4_max_clks_at_curr_dpm(struct amdxdna_dev_hdl *ndev,
			       u32 *npuclk, u32 *hclk)
{
	u32 aieclk_level, npuhclk_level;
	int ret;

	ret = aie4_query_dpm_level(ndev, &aieclk_level, &npuhclk_level);
	if (ret) {
		/* Firmware query failed; DPM 0 is the safest known clock to report. */
		XDNA_WARN_RATELIMITED(ndev->aie.xdna, "cannot get dpm level from fw, using DPM 0");
		aieclk_level = 0;
		npuhclk_level = 0;
	}

	*npuclk = ndev->dpm_clk_tbl[aieclk_level].npuclk;
	*hclk = ndev->dpm_clk_tbl[npuhclk_level].hclk;
}

static int aie4_query_clock_metadata(struct amdxdna_client *client,
				     struct amdxdna_drm_get_info *args)
{
	struct amdxdna_drm_query_clock_metadata *clock;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_dev_hdl *ndev;
	int ret = 0;
	u32 buf_sz;

	ndev = xdna->dev_handle;
	clock = kzalloc_obj(*clock);
	if (!clock)
		return -ENOMEM;

	aie4_update_counters(ndev);
	snprintf(clock->mp_npu_clock.name, sizeof(clock->mp_npu_clock.name),
		 "NPU H Clock");
	clock->mp_npu_clock.freq_mhz = ndev->aie.hclk_freq;
	snprintf(clock->h_clock.name, sizeof(clock->h_clock.name), "AIE Clock");
	clock->h_clock.freq_mhz = ndev->aie.npuclk_freq;

	buf_sz = min(args->buffer_size, sizeof(*clock));
	if (copy_to_user(u64_to_user_ptr(args->buffer), clock, buf_sz))
		ret = -EFAULT;

	kfree(clock);
	return ret;
}

static int aie4_query_resource_info(struct amdxdna_client *client,
				    struct amdxdna_drm_get_info *args)
{
	struct amdxdna_drm_get_resource_info res_info = {};
	struct amdxdna_dev_hdl *ndev;
	struct amdxdna_dev *xdna;
	u32 npuclk, hclk;
	u32 buf_sz;

	xdna = client->xdna;
	ndev = xdna->dev_handle;

	aie4_update_counters(ndev);
	/* On AIE4, .npuclk is the AIE clock. */
	res_info.npu_clk_max = ndev->dpm_clk_tbl[ndev->max_aieclk_level].npuclk;
	res_info.npu_tops_max = ndev->aie.max_tops;
	res_info.npu_tops_curr = ndev->aie.curr_tops;
	/* npu_curr_clk_max: the AIE clock at the current DPM level */
	if (AIE_FEATURE_ON(&ndev->aie, AIE4_QUERY_DPM_LEVEL)) {
		aie4_max_clks_at_curr_dpm(ndev, &npuclk, &hclk);
		res_info.npu_curr_clk_max = npuclk;
	}

	buf_sz = min(args->buffer_size, sizeof(res_info));
	if (copy_to_user(u64_to_user_ptr(args->buffer), &res_info, buf_sz))
		return -EFAULT;

	return 0;
}

#define AIE4_AIE_LOAD_SAMPLE_INTERVAL_MS	2U
#define AIE4_AIE_LOAD_SAMPLE_MAX_MS		1000U
#define AIE4_ARRAY_MAX_CLOCK_HZ			1000000000ULL

static int aie4_aie_load_from_samples(struct amdxdna_dev_hdl *ndev,
				      const struct aie4_msg_get_aie_activity_counters_resp *first,
				      const struct aie4_msg_get_aie_activity_counters_resp *second,
				      struct amdxdna_drm_query_aie_load *load)
{
	const struct amdxdna_aie_activity *act = ndev->aie.xdna->dev_info->aie_activity;
	u64 modulus;
	u32 ncounters;
	u64 max_safe_elapsed_ms;
	u32 load_percent;
	u64 denominator;
	u64 aie_clk_hz;
	u64 elapsed_ms;
	u64 sum_delta;
	u32 i;

	if (!act || !act->counter_modulus || !act->counters ||
	    act->counters > AIE4_AIE_ACTIVITY_COUNTERS_MAX)
		return -EINVAL;

	modulus = act->counter_modulus;
	ncounters = act->counters;

	if (second->timestamp_ms <= first->timestamp_ms) {
		XDNA_ERR(ndev->aie.xdna,
			 "timestamp did not advance (first=%llu second=%llu)",
			 first->timestamp_ms, second->timestamp_ms);
		return -EAGAIN;
	}

	elapsed_ms = second->timestamp_ms - first->timestamp_ms;

	aie_clk_hz = ndev->dpm_clk_tbl[ndev->max_aieclk_level].npuclk;
	if (aie_clk_hz)
		aie_clk_hz *= 1000000ULL;
	else
		aie_clk_hz = AIE4_ARRAY_MAX_CLOCK_HZ;

	max_safe_elapsed_ms = modulus / (aie_clk_hz / 1000ULL) / 2ULL;
	if (elapsed_ms >= max_safe_elapsed_ms) {
		XDNA_ERR(ndev->aie.xdna,
			 "elapsed=%llu ms exceeds safe single-wrap window=%llu ms",
			 elapsed_ms, max_safe_elapsed_ms);
		return -ERANGE;
	}

	sum_delta = 0;
	for (i = 0; i < ncounters; i++)
		sum_delta += (second->activity_counters[i] + modulus -
			      first->activity_counters[i]) % modulus;

	denominator = elapsed_ms * (u64)act->hw_monitors * aie_clk_hz;
	load_percent = denominator ?
		(u32)min(sum_delta * 100000ULL / denominator, 100ULL) : 0;
	load->load_percent = load_percent;
	load->operations_per_second = elapsed_ms ? sum_delta * 1000ULL / elapsed_ms : 0;

	return 0;
}

static int aie4_query_aie_load(struct amdxdna_client *client,
			       struct amdxdna_drm_get_info *args)
{
	struct aie4_msg_get_aie_activity_counters_resp second = {};
	struct aie4_msg_get_aie_activity_counters_resp first = {};
	struct amdxdna_drm_query_aie_load __user *user_load;
	struct amdxdna_drm_query_aie_load load = {};
	const struct amdxdna_aie_activity *act;
	struct amdxdna_dev_hdl *ndev;
	struct amdxdna_dev *xdna;
	u32 counters;
	u32 duration_ms;
	u32 hdr_size;
	u32 out_size;
	int ret;

	xdna = client->xdna;
	ndev = xdna->dev_handle;
	act = xdna->dev_info->aie_activity;
	if (!act)
		return -EOPNOTSUPP;

	counters = act->counters;
	if (!counters || counters > AIE4_AIE_ACTIVITY_COUNTERS_MAX)
		return -EOPNOTSUPP;

	hdr_size = offsetof(struct amdxdna_drm_query_aie_load, activity_counters);
	out_size = hdr_size + counters * sizeof(u64);

	if (args->buffer_size < hdr_size)
		return -EINVAL;

	if (args->buffer_size < out_size) {
		args->buffer_size = out_size;
		return -ENOSPC;
	}
	user_load = u64_to_user_ptr(args->buffer);
	if (copy_from_user(&duration_ms, user_load, sizeof(duration_ms)))
		return -EFAULT;

	duration_ms = duration_ms ?: AIE4_AIE_LOAD_SAMPLE_INTERVAL_MS;
	duration_ms = min(duration_ms, AIE4_AIE_LOAD_SAMPLE_MAX_MS);
	load.sample_duration_ms = duration_ms;

	ret = aie4_get_aie_activity_counters(ndev, &first);
	if (ret)
		return ret;

	if (first.sample_state == AIE4_AIE_ACTIVITY_COUNTERS_STATE_RAIL_OFF) {
		load.load_percent = 0;
		load.timestamp_ms = first.timestamp_ms;
		goto out;
	}

	if (first.sample_state != AIE4_AIE_ACTIVITY_COUNTERS_STATE_SAMPLED &&
	    first.sample_state != AIE4_AIE_ACTIVITY_COUNTERS_STATE_RESET_SAMPLED) {
		XDNA_WARN(xdna, "first activity counter sample unavailable (state=%u)",
			  first.sample_state);
		return -EIO;
	}

	mutex_unlock(&xdna->dev_lock);
	msleep(duration_ms);
	mutex_lock(&xdna->dev_lock);

	ret = aie4_get_aie_activity_counters(ndev, &second);
	if (ret)
		return ret;

	load.timestamp_ms = second.timestamp_ms;
	load.num_activity_counters = counters;

	if (second.sample_state == AIE4_AIE_ACTIVITY_COUNTERS_STATE_RAIL_OFF) {
		load.load_percent = 0;
		goto out;
	}

	if (second.sample_state != AIE4_AIE_ACTIVITY_COUNTERS_STATE_SAMPLED) {
		XDNA_WARN(xdna, "second activity counter sample unavailable (state=%u)",
			  second.sample_state);
		return -EIO;
	}

	ret = aie4_aie_load_from_samples(ndev, &first, &second, &load);
	if (ret)
		return ret;

out:
	out_size = struct_size(&load, activity_counters, load.num_activity_counters);
	if (copy_to_user(user_load, &load, hdr_size))
		return -EFAULT;
	if (load.num_activity_counters &&
	    copy_to_user(user_load->activity_counters, second.activity_counters,
			 load.num_activity_counters * sizeof(u64)))
		return -EFAULT;

	args->buffer_size = out_size;
	return 0;
}

int aie4_get_info(struct amdxdna_client *client, struct amdxdna_drm_get_info *args)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	int ret, idx;

	if (!drm_dev_enter(&xdna->ddev, &idx))
		return -ENODEV;

	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		goto dev_exit;

	switch (args->param) {
	case DRM_AMDXDNA_QUERY_AIE_STATUS:
		ret = amdxdna_get_aie_status(client, args);
		break;
	case DRM_AMDXDNA_QUERY_AIE_METADATA:
		ret = amdxdna_get_metadata(client, args);
		break;
	case DRM_AMDXDNA_QUERY_AIE_VERSION:
		ret = amdxdna_get_aie_version(client, args, &ndev->aie.version);
		break;
	case DRM_AMDXDNA_QUERY_CLOCK_METADATA:
		ret = aie4_query_clock_metadata(client, args);
		break;
	case DRM_AMDXDNA_QUERY_SENSORS:
		ret = amdxdna_query_sensors(args, aie4_dev_cols(ndev));
		break;
	case DRM_AMDXDNA_QUERY_FIRMWARE_VERSION:
		ret = amdxdna_get_firmware_version(client, args, &xdna->fw_ver);
		break;
	case DRM_AMDXDNA_QUERY_CERT_FIRMWARE_VERSION:
		ret = amdxdna_get_firmware_version(client, args, &ndev->cert_version);
		break;
	case DRM_AMDXDNA_GET_POWER_MODE:
		ret = aie4_get_power_mode(client, args);
		break;
	case DRM_AMDXDNA_QUERY_RESOURCE_INFO:
		ret = aie4_query_resource_info(client, args);
		break;
	case DRM_AMDXDNA_QUERY_HW_CONTEXTS:
		ret = amdxdna_get_hwctx_status(client, args);
		break;
	case DRM_AMDXDNA_QUERY_TELEMETRY:
		ret = amdxdna_get_telemetry(client, args);
		break;
	case DRM_AMDXDNA_GET_FORCE_PREEMPT_STATE:
		ret = amdxdna_get_force_preempt_state(&ndev->aie, args);
		break;
	case DRM_AMDXDNA_GET_FRAME_BOUNDARY_PREEMPT_STATE:
		ret = amdxdna_get_frame_boundary_preempt_state(&ndev->aie, args);
		break;
	case DRM_AMDXDNA_GET_AUTO_COREDUMP:
		ret = amdxdna_get_auto_coredump_mode(client, args);
		break;
	case DRM_AMDXDNA_QUERY_AIE_LOAD:
		ret = aie4_query_aie_load(client, args);
		break;
	default:
		XDNA_ERR(xdna, "Not supported request parameter %u", args->param);
		ret = -EOPNOTSUPP;
	}

	amdxdna_pm_suspend_put(xdna);
	XDNA_DBG(xdna, "Got param %d", args->param);

dev_exit:
	drm_dev_exit(idx);
	return ret;
}

/*
 * Hand firmware a defined work buffer instead of relying on it to clear its own
 * partitions. Four of the five partition init callbacks memset on attach, but
 * the telemetry one only records the pointer, so its counters would otherwise
 * start from whatever the page allocator left behind.
 */
void aie4_zero_work_buffer(struct amdxdna_dev_hdl *ndev)
{
	void *vaddr;
	u32 size;

	if (!ndev->work_buf_hdl)
		return;

	vaddr = to_cpu_addr(ndev->work_buf_hdl, 0);
	size = to_buf_size(ndev->work_buf_hdl);
	memset(vaddr, 0, size);
	amdxdna_cache_flush(vaddr, size);
}

int aie4_alloc_work_buffer(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;

	ndev->work_buf_hdl = amdxdna_alloc_msg_buff(xdna, AIE4_WORK_BUFFER_MIN_SIZE);
	if (IS_ERR(ndev->work_buf_hdl)) {
		int ret = PTR_ERR(ndev->work_buf_hdl);

		XDNA_ERR(xdna, "Failed to alloc work buffer, size 0x%x",
			 AIE4_WORK_BUFFER_MIN_SIZE);
		ndev->work_buf_hdl = NULL;
		return ret;
	}

	/* amdxdna_alloc_msg_buff() does not zero, and firmware attaches this. */
	aie4_zero_work_buffer(ndev);

	XDNA_DBG(xdna, "Work buffer allocated: size 0x%x",
		 to_buf_size(ndev->work_buf_hdl));

	return 0;
}

void aie4_free_work_buffer(struct amdxdna_dev_hdl *ndev)
{
	if (!ndev->work_buf_hdl)
		return;

	amdxdna_free_msg_buff(ndev->work_buf_hdl);
	ndev->work_buf_hdl = NULL;
}

int aie4_get_array(struct amdxdna_client *client,
		   struct amdxdna_drm_get_array *args)
{
	struct amdxdna_dev_hdl *ndev = client->xdna->dev_handle;
	struct amdxdna_dev *xdna = client->xdna;
	bool needs_dev_lock;
	int ret, idx;

	if (!drm_dev_enter(&xdna->ddev, &idx))
		return -ENODEV;

	/* FW_LOG / FW_TRACE paths use SRCU instead of dev_lock so multiple
	 * xrt-smi watchers can sleep in wait_event_interruptible concurrently
	 * while an admin can still disable logging / tracing via the
	 * corresponding SET state ioctl.
	 */
	switch (args->param) {
	case DRM_AMDXDNA_FW_LOG:
	case DRM_AMDXDNA_FW_LOG_CONFIG:
	case DRM_AMDXDNA_FW_TRACE:
	case DRM_AMDXDNA_FW_TRACE_CONFIG:
		needs_dev_lock = false;
		break;
	default:
		needs_dev_lock = true;
		break;
	}

	ret = amdxdna_pm_resume_get(xdna);
	if (ret)
		goto dev_exit;

	if (needs_dev_lock)
		mutex_lock(&xdna->dev_lock);

	switch (args->param) {
	case DRM_AMDXDNA_HW_CONTEXT_ALL:
		ret = amdxdna_query_ctx_status_array(client, args);
		break;
	case DRM_AMDXDNA_HW_CONTEXT_BY_ID:
		ret = amdxdna_query_ctx_status_by_id(client, args);
		break;
	case DRM_AMDXDNA_AIE_COREDUMP:
		ret = amdxdna_get_coredump(client, args);
		break;
	case DRM_AMDXDNA_AIE_TILE_READ:
		ret = amdxdna_aie_tile_read(client, args);
		break;
	case DRM_AMDXDNA_HW_LAST_ASYNC_ERR:
		ret = aie4_get_array_async_error(ndev, args);
		break;
	case DRM_AMDXDNA_BO_USAGE:
		ret = amdxdna_drm_get_bo_usage(&xdna->ddev, args);
		break;
	case DRM_AMDXDNA_FW_LOG:
		ret = amdxdna_get_fw_log(&ndev->aie, args);
		break;
	case DRM_AMDXDNA_FW_LOG_CONFIG:
		ret = amdxdna_get_fw_log_configs(&ndev->aie, args);
		break;
	case DRM_AMDXDNA_FW_TRACE:
		ret = amdxdna_get_fw_trace(&ndev->aie, args);
		break;
	case DRM_AMDXDNA_FW_TRACE_CONFIG:
		ret = amdxdna_get_fw_trace_configs(&ndev->aie, args);
		break;
	default:
		ret = -EOPNOTSUPP;
		break;
	}

	if (needs_dev_lock)
		mutex_unlock(&xdna->dev_lock);

	amdxdna_pm_suspend_put(xdna);

dev_exit:
	drm_dev_exit(idx);
	return ret;
}

/*
 * Power override is a per-VF request but a single physical outcome. Firmware
 * keeps a separate override per supervisor (one supervisor per VF mailbox under
 * SR-IOV) and arbitrates them globally with a highest-wins policy: the applied
 * DPM level is derived from max(override) across all supervisors, ordered
 * DEFAULT < LOW < MEDIUM < HIGH < TURBO. Consequences when VFs disagree:
 *
 *   - The device runs at the highest mode any VF has requested. Example: VF A
 *     requests TURBO and VF B requests LOW, the whole device runs at TURBO.
 *   - A VF cannot pull the device below a peer's request. Lowering (or
 *     resetting to DEFAULT) one VF only drops the physical DPM level once no
 *     other VF still holds a higher override.
 *   - Every VF's request is honored; there is no PF-only restriction on this
 *     opcode (unlike force preemption, which firmware rejects under SR-IOV).
 *
 * The driver therefore just records this VF's own request in ndev->pw_mode and
 * forwards it; the cross-VF arbitration lives entirely in firmware.
 */
static int aie4_set_power_mode(struct amdxdna_client *client, struct amdxdna_drm_set_state *args)
{
	struct amdxdna_drm_set_power_mode power_state;
	struct amdxdna_dev *xdna = client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	int ret;
	u8 power_mode;

	if (copy_from_user(&power_state, u64_to_user_ptr(args->buffer),
			   sizeof(power_state))) {
		XDNA_ERR(xdna, "Failed to copy power mode request into kernel");
		return -EFAULT;
	}

	if (XDNA_MBZ_DBG(xdna, power_state.pad, sizeof(power_state.pad)))
		return -EINVAL;

	power_mode = power_state.power_mode;
	if (power_mode > POWER_MODE_TURBO) {
		XDNA_ERR(xdna, "Invalid power mode %d", power_mode);
		return -EINVAL;
	}

	ret = aie4_msg_set_power_mode(xdna->dev_handle, power_mode);
	if (ret)
		return ret;

	ndev->pw_mode = power_mode;
	return 0;
}

void aie4_hwctx_suspend_all(struct amdxdna_dev_hdl *ndev, int clean_jobs)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct amdxdna_client *client;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_id;
	unsigned long deadline;
	int idx;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	/* One deadline for all contexts, so suspend waits at most this long. */
	deadline = jiffies + msecs_to_jiffies(AIE4_SUSPEND_DRAIN_TIMEOUT_MS);
	amdxdna_for_each_client(xdna, client) {
		idx = srcu_read_lock(&client->hwctx_srcu);
		amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
			/* Let the submitted jobs complete, then abort what is left. */
			if (!clean_jobs && aie4_hwctx_drain(hwctx, deadline)) {
				aie4_hwctx_destroy(hwctx, AIE4_HWCTX_NORMAL);
				continue;
			}
			if (!clean_jobs)
				XDNA_WARN(xdna, "ctx %s did not drain, aborting its jobs",
					  hwctx->name);
			aie4_hwctx_destroy(hwctx, AIE4_HWCTX_ERROR);
			aie4_hwctx_wait_for_running(hwctx);
		}
		srcu_read_unlock(&client->hwctx_srcu, idx);
	}

	XDNA_DBG(xdna, "Finished hwctx suspend");
}

int aie4_hwctx_resume_all(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct amdxdna_client *client;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_id;
	int ret, idx;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	amdxdna_for_each_client(xdna, client) {
		idx = srcu_read_lock(&client->hwctx_srcu);
		amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
			ret = aie4_hwctx_create(hwctx);
			if (ret)
				goto error;
		}
		srcu_read_unlock(&client->hwctx_srcu, idx);
	}

	XDNA_DBG(xdna, "Finished hwctx resume");
	return 0;
error:
	srcu_read_unlock(&client->hwctx_srcu, idx);
	XDNA_DBG(xdna, "Failed hwctx resume");
	return ret;
}

void aie4_hwctx_disconnect_all(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct amdxdna_client *client;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_id;
	int idx;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	amdxdna_for_each_client(xdna, client) {
		idx = srcu_read_lock(&client->hwctx_srcu);
		amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
			/* AIE4_HWCTX_DISCONNECT will not talk to firmware */
			aie4_hwctx_destroy(hwctx, AIE4_HWCTX_DISCONNECT);
		}
		srcu_read_unlock(&client->hwctx_srcu, idx);
	}
}

int aie4_hwctx_reconnect_all(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct amdxdna_client *client;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_id;
	int ret, idx;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	amdxdna_for_each_client(xdna, client) {
		idx = srcu_read_lock(&client->hwctx_srcu);
		amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
			/* when reset is done, safely abort all previously running jobs. */
			aie4_hwctx_wait_for_running(hwctx);
			XDNA_INFO(xdna, "aborting hwctx_id %lu", hwctx_id);

			/* firmware is stateless, thus no need to send destroy request. */
			ret = aie4_hwctx_create(hwctx);
			if (ret) {
				srcu_read_unlock(&client->hwctx_srcu, idx);
				return ret;
			}

			XDNA_INFO(xdna, "resumed hwctx_id %u", hwctx->priv->hw_ctx_id);
		}
		srcu_read_unlock(&client->hwctx_srcu, idx);
	}

	return 0;
}

/*
 * Force preemption is one global flag in the firmware scheduler, not a
 * per-context or per-client one, and it stays set until firmware is told
 * otherwise. Send both edges down as they are asked for: firmware samples the
 * flag when it loads a context, so a stale enable preempts every later context,
 * whoever created it. aie2 names the context in its own runtime config and so
 * arms per context instead, which is why this cannot be shared with it.
 */
static int aie4_set_force_preempt_state(struct amdxdna_client *client,
					struct amdxdna_drm_set_state *args)
{
	struct amdxdna_dev_hdl *ndev = client->xdna->dev_handle;
	struct amdxdna_drm_attribute_state state = {};
	u32 buf_sz;
	int ret;

	buf_sz = min(args->buffer_size, sizeof(state));
	if (copy_from_user(&state, u64_to_user_ptr(args->buffer), buf_sz))
		return -EFAULT;

	if (state.state > 1)
		return -EINVAL;

	if (XDNA_MBZ_DBG(client->xdna, state.pad, sizeof(state.pad)))
		return -EINVAL;

	ret = aie4_force_preemption(ndev, state.state);
	if (ret)
		return ret;

	ndev->aie.force_preempt_enabled = state.state;

	return 0;
}

int aie4_set_state(struct amdxdna_client *client,
		   struct amdxdna_drm_set_state *args, u32 *settle_ms)
{
	struct amdxdna_dev_hdl *ndev = client->xdna->dev_handle;
	struct amdxdna_dev *xdna = client->xdna;
	int ret, idx;

	if (!drm_dev_enter(&xdna->ddev, &idx))
		return -ENODEV;

	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		goto dev_exit;

	switch (args->param) {
	case DRM_AMDXDNA_SET_POWER_MODE:
		ret = aie4_set_power_mode(client, args);
		break;
	case DRM_AMDXDNA_SET_FORCE_PREEMPT:
		ret = aie4_set_force_preempt_state(client, args);
		break;
	case DRM_AMDXDNA_AIE_TILE_WRITE:
		ret = amdxdna_aie_tile_write(client, args);
		break;
	case DRM_AMDXDNA_SET_FW_LOG_STATE:
		ret = amdxdna_set_fw_log_state(&ndev->aie, args);
		break;
	case DRM_AMDXDNA_SET_FW_TRACE_STATE:
		ret = amdxdna_set_fw_trace_state(&ndev->aie, args);
		break;
	case DRM_AMDXDNA_SET_AUTO_COREDUMP:
		ret = amdxdna_set_auto_coredump_mode(client, args);
		break;
	default:
		XDNA_ERR(xdna, "Not supported request parameter %u", args->param);
		ret = -EOPNOTSUPP;
		break;
	}

	amdxdna_pm_suspend_put(xdna);

dev_exit:
	drm_dev_exit(idx);
	return ret;
}
