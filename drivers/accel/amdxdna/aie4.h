/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 *
 * Transport-independent aie4 core: device/hwctx state, firmware messaging and
 * query/policy helpers shared by the PCI and platform transports.
 */

#ifndef _AIE4_H_
#define _AIE4_H_

#include <linux/device.h>
#include <linux/iopoll.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "aie.h"
#include "aie4_msg_priv.h"	/* struct aie4_async_ctx_error */
#include "amdxdna_ctx.h"	/* MAX_HWCTX_ID */
#include "amdxdna_error.h"
#include "amdxdna_mailbox.h"

struct host_queue_packet;
struct host_queue_indirect_hdr;
struct host_indirect_packet_data;
struct amdxdna_hwctx;
struct amdxdna_dev_priv;

/* Default context switch hysteresis timeout in microseconds. */
#define AIE4_CTX_HYSTERESIS_US	1000

/* Default CERT opcode deadlock interval in milliseconds. 0 disables it. */
#define AIE4_CERT_TIMEOUT_MS	50

/*
 * Longest time suspend waits for the jobs of all kernel-submission contexts to
 * complete. A queue holds up to CTX_MAX_CMDS commands, so this is far longer
 * than AIE2's 2 s. Jobs still running after it are aborted.
 */
#define AIE4_SUSPEND_DRAIN_TIMEOUT_MS	60000

struct cert_comp {
	struct amdxdna_dev_hdl          *ndev;
	u32                             msix_idx;
	int                             irq;
	struct kref                     kref;
	wait_queue_head_t               waitq;
};

/*
 * aie4 kernel-submission job states (stored in amdxdna_sched_job priv.aie4.state).
 * Anonymous enum - the aie4_job_state identifier is already a field-access macro.
 */
enum {
	AIE4_JOB_STATE_INIT,
	AIE4_JOB_STATE_PENDING,
	AIE4_JOB_STATE_SUBMITTING,
	AIE4_JOB_STATE_SUBMITTED,
	AIE4_JOB_STATE_DONE,
};

struct amdxdna_hwctx_priv {
	struct amdxdna_hwctx            *hwctx;
	struct amdxdna_gem_obj          *umq_bo;
	u64                             *umq_read_index;
	u64                             *umq_write_index;
	/* Last valid read_index, returned when a sampled index looks invalid. */
	u64                             last_read_index;

	struct cert_comp                *cert_comp;
	u32                             hw_ctx_id;
	/* Attached debug buffers, held until removal or fini. */
	struct amdxdna_gem_obj          *fw_buf_bo[AMDXDNA_FW_BUF_NUM];
	/*
	 * Their CONFIGURE_HW_CONTEXT frames, built on attach and sent as they
	 * are when the context is created again, so that never allocates.
	 * Owned by the context and freed with the buffer, as the size follows
	 * the device's uC count.
	 */
	struct aie4_msg_configure_hw_context_req *fw_buf_req[AMDXDNA_FW_BUF_NUM];
	/*
	 * Partition this ctx runs in: its own when
	 * dev_info->partition_per_hwctx is set, otherwise a copy of the
	 * device-wide partition_id. 0 means none, which is also what firmware
	 * reserves as an invalid partition id.
	 */
	u32                             partition_id;
	/* Snapshot of kernel_mode_submission for this ctx's lifetime. */
	bool                            kernel_submit;

	/*
	 * Last CERT async context-error report for this ctx, cached by the async
	 * error worker and consumed by the kernel-mode timeout/recovery path.
	 * Both the flag and the multi-word report body are protected by io_lock
	 * (cached only for kernel-mode contexts); the flag alone is insufficient
	 * because the worker can overwrite the body while a reader consumes it.
	 * The job worker consumes it on the reset path (has_reset) to attach the
	 * report to the faulting job; that access is serialized against the io_lock
	 * writers by dev_lock (cache, reset and destroy run under dev_lock).
	 */
	bool                            cached_ctx_error_valid;
	struct aie4_async_ctx_error     cached_ctx_error;
	bool				has_reset; /* if hwctx disconnection due to reset */
	bool				dead; /* aborted, or not recreated after a reset */

	/*
	 * Kernel-mode submission: the driver fills the HSA queue and rings
	 * the doorbell.
	 *
	 * With PASID, the queue resides in the user umq_bo.
	 * Without PASID (IOVA/physical mode), the device walks a shared IOMMU
	 * domain.  A malicious user could manipulate the queue structure via the
	 * shared umq_bo.  The driver therefore allocates its own private queue
	 * buffer (drv_umq_buf) and passes its DMA address to firmware.  Note:
	 * packet payload addresses remain user-supplied and unvalidated;
	 * NO_PASID/IOVA is still a single-trust environment.
	 *
	 * The driver owns the queue packet contents.  The read_index is updated
	 * by firmware to indicate consumed queue entries.
	 */
	struct amdxdna_msg_buf_hdl      *drv_umq_buf;
	u64                             write_index;
	struct host_queue_packet        *umq_pkts;
	struct host_queue_indirect_hdr  *umq_indirect_hdrs;
	u64                             umq_indirect_hdrs_dev_addr;
	struct host_indirect_packet_data *umq_indirect_pkts;
	u64                             umq_indirect_pkts_dev_addr;
	/*
	 * Transport-private doorbell kick target.  On PCI this is doorbell_base +
	 * doorbell_off + firmware offset, set by aie4_doorbell_setup() and
	 * dereferenced only by aie4_doorbell_ring() in aie4_pci.c.  Never touched
	 * by aie4_ctx.c (unused on the platform build).  Gated by the cert_comp
	 * connected sentinel, so it needs no INVALID poison.
	 */
	void                    __iomem *doorbell_addr;

	struct list_head                pending_job_list;
	/* Head of pending_job_list, updated under io_lock; read locklessly by the
	 * submit wait condition so it never takes a lock inside wait_event().
	 */
	struct amdxdna_sched_job        *pending_head;
	struct list_head                running_job_list;
	wait_queue_head_t               job_list_wq;
	struct work_struct              job_work;
	struct workqueue_struct         *job_work_q;
};

struct amdxdna_dev_hdl {
	struct aie_device		aie; /* must be the first member, see to_aie_dev() */
	const struct amdxdna_dev_priv	*priv;
	void			__iomem *mbox_base;
	void			__iomem *rbuf_base;
	void			__iomem *doorbell_base;

	struct mailbox			*mbox;
	u32				partition_id;
	u32				num_vfs;
	u32				total_col;
	u32				max_dpm_level;

	struct dpm_clk_freq		dpm_clk_tbl[AIE4_MAX_DPM_LEVEL_COUNT];

	struct xarray                   cert_comp_xa; /* device level indexed by msix id */
	struct mutex                    cert_comp_lock; /* xa, refs; lookup allocates outside it */

	struct amdxdna_msg_buf_hdl	*work_buf_hdl;

	u8				pw_mode;

	/* aie4 kernel-mode submission default; tunable via debugfs. */
	bool				kernel_submit;

	/*
	 * Context switch hysteresis timeout in microseconds; pushed to the
	 * firmware at hw start and tunable at runtime via debugfs.
	 */
	u32				ctx_switch_hysteresis_us;

	/*
	 * CERT opcode deadlock interval in milliseconds. The platform device
	 * programs it at firmware setup. Root can change it through debugfs.
	 * 0 disables the checker. Other aie4 devices leave this at 0 until a
	 * debugfs write succeeds.
	 */
	u32				cert_timeout_ms;

	struct amdxdna_drm_query_firmware_version cert_version;

	/*
	 * Firmware context ids with a reported context error, set by the mailbox
	 * RX worker and recovered by ctx_err_work on the async-event workqueue.
	 */
	DECLARE_BITMAP(ctx_err_pending, MAX_HWCTX_ID);
	struct work_struct		ctx_err_work;
};

struct aie4_msg_context_config_cert_logging;
struct aie4_msg_create_hw_context_resp;

/* aie4_ctx.c */
enum aie4_hwctx_flags {
	AIE4_HWCTX_NORMAL = 0,
	AIE4_HWCTX_DISCONNECT, /* sets has_reset, do not destroy context */
	AIE4_HWCTX_ERROR, /* sets has_reset, destroy context */
};

int aie4_hwctx_init(struct amdxdna_hwctx *hwctx);
void aie4_hwctx_fini(struct amdxdna_hwctx *hwctx);
void aie4_hwctx_abort(struct amdxdna_hwctx *hwctx);
void aie4_hwctx_mark_dead(struct amdxdna_hwctx *hwctx);
int aie4_hwctx_config(struct amdxdna_hwctx *hwctx, u32 type, u64 value,
		      void *buf, u32 size);
int aie4_cmd_wait(struct amdxdna_hwctx *hwctx, u64 seq, u32 timeout);
int aie4_cmd_submit(struct amdxdna_hwctx *hwctx, struct amdxdna_sched_job *job, u64 *seq);
int aie4_hwctx_create(struct amdxdna_hwctx *hwctx);
void aie4_hwctx_destroy(struct amdxdna_hwctx *hwctx, enum aie4_hwctx_flags);
bool aie4_hwctx_drain(struct amdxdna_hwctx *hwctx, unsigned long deadline);
void aie4_hwctx_wait_for_running(struct amdxdna_hwctx *hwctx);

/*
 * Transport hooks: one definition per build (aie4_pci.c for PCI; a future
 * OF/platform transport provides its own), selected at compile time.  aie4_ctx.c is
 * transport-neutral and reaches the doorbell kick and the completion interrupt
 * only through these.  The cert_comp object itself (allocation/xarray/kref/
 * waitq) is firmware-driven and stays neutral in aie4_ctx.c; only the notification
 * wiring (PCI MSI-X vs platform IPI callback) is transport-specific.
 */
int aie4_doorbell_setup(struct amdxdna_hwctx *hwctx,
			const struct aie4_msg_create_hw_context_resp *resp);
void aie4_doorbell_ring(struct amdxdna_hwctx *hwctx);
int aie4_request_notification(struct cert_comp *comp);
void aie4_free_notification(struct cert_comp *comp);
/*
 * SR-IOV virtual functions exist only on the PCI transport, so VF detection is
 * transport-specific: the PCI hook compares against aie4_vf_ops while the
 * platform hook returns false.  Shared code (aie4_message.c) reaches it through
 * this hook instead of referencing the PCI-only aie4_vf_ops symbol.
 *
 * DEPRECATED: do not add new aie4_is_vf() callers.  Branching PF/VF/classic
 * behaviour on this predicate is legacy design; per-feature behaviour should be
 * driven by the fw/cert feature tables (AIE_FEATURE_ON) instead.  This hook is
 * expected to be removed once the remaining callers are converted.
 */
bool aie4_is_vf(struct amdxdna_dev_hdl *ndev);

/* aie4_message.c */
int aie4_query_aie_metadata(struct amdxdna_dev_hdl *ndev,
			    struct amdxdna_drm_query_aie_metadata *metadata);
int aie4_get_aie_activity_counters(struct amdxdna_dev_hdl *ndev,
				   struct aie4_msg_get_aie_activity_counters_resp *counters);
int aie4_query_aie_version(struct amdxdna_dev_hdl *ndev,
			   struct amdxdna_drm_query_aie_version *version);
int aie4_query_npu_firmware_version(struct amdxdna_dev_hdl *ndev,
				    struct amdxdna_drm_query_firmware_version *fw_version);
int aie4_query_dpm_level(struct amdxdna_dev_hdl *ndev,
			 u32 *aieclk_dpm_level, u32 *npuhclk_dpm_level);
int aie4_get_npufw_time(struct amdxdna_dev_hdl *ndev, u64 *timestamp_ns);
int aie4_query_app_health(struct amdxdna_dev_hdl *ndev, u32 context_id,
			  struct aie4_msg_app_health_report *report);
int aie4_fill_hwctx_health(struct amdxdna_hwctx *hwctx, struct amdxdna_drm_hwctx_entry *entry);
int aie4_init_dpm_freq_table(struct amdxdna_dev_hdl *ndev);
int aie4_query_cert_firmware_version(struct amdxdna_dev_hdl *ndev,
				     struct amdxdna_drm_query_firmware_version *cert_version);
int aie4_suspend_fw(struct amdxdna_dev_hdl *ndev);
int aie4_attach_work_buffer(struct amdxdna_dev_hdl *ndev, dma_addr_t addr, u32 size);
void aie4_msg_set_power_hint(struct amdxdna_dev_hdl *ndev, u8 power_hint);
int aie4_msg_set_power_mode(struct amdxdna_dev_hdl *ndev, u8 power_mode);
int aie4_force_preemption(struct amdxdna_dev_hdl *ndev, bool enable);
int aie4_configure_hws_debug_mode(struct amdxdna_dev_hdl *ndev, u8 mode);
int aie4_set_ctx_hysteresis(struct amdxdna_dev_hdl *ndev, u32 timeout_us);
int aie4_set_cert_timeout(struct amdxdna_dev_hdl *ndev, u32 timeout_ms);
int aie4_get_ctx_hysteresis(struct amdxdna_dev_hdl *ndev, u32 *timeout_us);
int aie4_get_dpm_compute_params(struct amdxdna_dev_hdl *ndev,
				struct aie4_msg_runtime_config_configure_dpm *cfg);
int aie4_get_dpm_bw_params(struct amdxdna_dev_hdl *ndev,
			   struct aie4_msg_runtime_config_configure_dpm_bw *cfg);
int aie4_get_power_override(struct amdxdna_dev_hdl *ndev, u8 *power_mode);
void aie4_set_dpm_cap_percent_table(struct amdxdna_dev_hdl *ndev);
void aie4_set_dpm_compute_params(struct amdxdna_dev_hdl *ndev);
void aie4_set_dpm_pwr_ovr_percent_table(struct amdxdna_dev_hdl *ndev);
void aie4_set_dpm_bw_busyness(struct amdxdna_dev_hdl *ndev);
void aie4_configure_hw_context_dpm(struct amdxdna_dev_hdl *ndev, u32 hw_context_id,
				   const struct amdxdna_qos_info *qos);
int aie4_configure_hw_context_cert_log(struct amdxdna_dev_hdl *ndev,
				       u32 hw_context_id, u32 property,
				       struct aie4_msg_configure_hw_context_req *frame);
int aie4_calibrate_clock(struct amdxdna_dev_hdl *ndev);
void aie4_msg_init(struct amdxdna_dev_hdl *ndev);
u32 aie4_msg_pasid(struct amdxdna_client *client);
int aie4_register_asyn_event_msg(struct amdxdna_dev_hdl *ndev, dma_addr_t addr, u32 size,
				 void *handle, int (*cb)(void *, void __iomem *, size_t));

/* aie4_error.c */
extern const struct aie_async_error_desc aie4_async_error_desc;
extern const struct aie_async_error_desc aie2ps_async_error_desc;
int aie4_async_event_register(struct aie_device *aie, dma_addr_t addr, u32 size,
			      void *handle, int (*cb)(void *, void __iomem *, size_t));
bool aie4_handle_dev_event(struct aie_device *aie, u32 type, void *vaddr);
void aie4_async_note_init(struct amdxdna_dev_hdl *ndev);
int aie4_mgmt_async_event_handler(void *handle, u32 msg_id, u32 opcode,
				  void __iomem *data, size_t size);
int aie4_get_array_async_error(struct amdxdna_dev_hdl *ndev,
			       struct amdxdna_drm_get_array *args);

enum aie4_fw_feature {
	AIE4_GET_COREDUMP,
	AIE4_RW_ACCESS,
	AIE4_FW_LOG,
	AIE4_FW_TRACE,
	AIE4_CALIBRATE_CLOCK,
	AIE4_HSA_COMMAND,
	AIE4_APP_HEALTH,
	AIE4_POWER_HINT,
	AIE4_DPM_CAP_TABLE,
	AIE4_CONFIGURE_DPM,
	AIE4_CTX_DPM_QOS,
	AIE4_DPM_BW_BUSYNESS,
	AIE4_DPM_PWR_OVR_TABLE,
	AIE4_GET_NPUFW_TIME,
	AIE4_QUERY_DPM_LEVEL,
	AIE4_POWER_OVR_STATUS,
	AIE4_FEATURE_MAX
};

u8 aie4_band_to_priority_level(u32 band);
u32 aie4_qos2dev_priority_band(u32 qos_priority);
int aie4_get_aie_coredump(struct amdxdna_hwctx *hwctx,
			  struct amdxdna_msg_buf_hdl *list_hdl,
			  u32 num_bufs);
int aie4_rw_aie_reg(struct amdxdna_hwctx *hwctx, bool is_read,
		    u8 row, u8 col, u32 addr, u32 *value);
int aie4_rw_aie_mem(struct amdxdna_hwctx *hwctx, bool is_read,
		    u8 row, u8 col, u32 aie_addr,
		    dma_addr_t dram_addr, u32 size);

int aie4_send_mgmt_msg_wait(struct aie_device *aie, struct xdna_mailbox_msg *msg);

int aie4_set_runtime_cfg(struct amdxdna_dev_hdl *ndev, u32 type,
			 const void *data, size_t size);
int aie4_start_fw_log(struct amdxdna_dev_hdl *ndev,
		      struct amdxdna_msg_buf_hdl *buf_hdl, u8 level, size_t size);
int aie4_start_fw_trace(struct amdxdna_dev_hdl *ndev,
			struct amdxdna_msg_buf_hdl *buf_hdl, size_t size, u32 categories);

/*
 * Partition geometry required by the npu12 platform firmware: a column count
 * must be a multiple of AIE4_PART_COL_ALIGN, which is also the smallest
 * partition it will create. These do not describe the PCI parts, which size
 * their device-wide partition to ndev->total_col.
 *
 * AIE4_PART_AUTO_COL as the start column asks firmware to place the partition
 * itself.
 */
#define AIE4_PART_AUTO_COL	0xFF
#define AIE4_PART_COL_ALIGN	4U

/*
 * True when each hardware context gets its own partition rather than sharing
 * one made at probe.
 */
#define AIE4_PART_PER_HWCTX(xdna) ((xdna)->dev_info->partition_per_hwctx)
#define AIE4_HSA_LEVEL2_INDIRECT(xdna) ((xdna)->dev_info->hsa_level2_indirect)

/*
 * Column count the device exposes: the fixed count of parts that cap their
 * columns, else what firmware reports. The SR-IOV PF never runs
 * aie4_setup_aie(), so only a capped part has a count there.
 */
static inline u32 aie4_dev_cols(const struct amdxdna_dev_hdl *ndev)
{
	return ndev->aie.xdna->dev_info->max_cols ?: ndev->total_col;
}

/* aie4.c transport-independent query/policy helpers. */
int aie4_partition_create(struct amdxdna_dev_hdl *ndev, u32 col_start,
			  u32 col_count, u32 *part_id);
void aie4_partition_destroy(struct amdxdna_dev_hdl *ndev, u32 part_id);
void aie4_restore_power_mode(struct amdxdna_dev_hdl *ndev);
void aie4_restore_force_preemption(struct amdxdna_dev_hdl *ndev);
void aie4_restore_hws_debug_mode(struct amdxdna_dev_hdl *ndev);
int aie4_query_fw(struct amdxdna_dev_hdl *ndev);
int aie4_config_fw(struct amdxdna_dev_hdl *ndev);
struct amdxdna_dev_hdl *aie4_dev_hdl_alloc(struct amdxdna_dev *xdna);
void aie4_dev_hdl_fini(struct amdxdna_dev_hdl *ndev);
void aie4_xdna_init(struct amdxdna_dev *xdna);
void aie4_xdna_fini(struct amdxdna_dev *xdna);
int aie4_setup_aie(struct amdxdna_dev_hdl *ndev);
int aie4_get_info(struct amdxdna_client *client, struct amdxdna_drm_get_info *args);
void aie4_zero_work_buffer(struct amdxdna_dev_hdl *ndev);
int aie4_alloc_work_buffer(struct amdxdna_dev_hdl *ndev);
void aie4_free_work_buffer(struct amdxdna_dev_hdl *ndev);
int aie4_get_array(struct amdxdna_client *client, struct amdxdna_drm_get_array *args);
void aie4_hwctx_suspend_all(struct amdxdna_dev_hdl *ndev, int clean_jobs);
int aie4_hwctx_resume_all(struct amdxdna_dev_hdl *ndev);
void aie4_hwctx_disconnect_all(struct amdxdna_dev_hdl *ndev);
int aie4_hwctx_reconnect_all(struct amdxdna_dev_hdl *ndev);
int aie4_set_state(struct amdxdna_client *client, struct amdxdna_drm_set_state *args,
		   u32 *settle_ms);
void aie4_max_clks_at_curr_dpm(struct amdxdna_dev_hdl *ndev, u32 *npuclk, u32 *hclk);

/* aie4_dpt.c firmware log/trace over the debug/trace path. */
int aie4_fw_log_init(struct amdxdna_dev *xdna, size_t size, u32 level);
int aie4_fw_log_config(struct amdxdna_dev *xdna, u32 level);
int aie4_fw_log_fini(struct amdxdna_dev *xdna);
void aie4_fw_log_parse(struct amdxdna_dev *xdna, char *buf, size_t size);
int aie4_fw_trace_init(struct amdxdna_dev *xdna, size_t size, u32 categories);
int aie4_fw_trace_config(struct amdxdna_dev *xdna, u32 categories);
int aie4_fw_trace_fini(struct amdxdna_dev *xdna);

/* aie4_debugfs.c */
void aie4_debugfs_init(struct amdxdna_dev *xdna);
void aie4_debugfs_add_kernel_submit(struct amdxdna_dev *xdna, bool writable);
void aie4_debugfs_add_ctx_hysteresis(struct amdxdna_dev *xdna);
void aie4_debugfs_add_cert_timeout(struct amdxdna_dev *xdna);
void aie4_debugfs_add_dpm_config(struct amdxdna_dev *xdna);

/*
 * Transport hooks: each transport (aie4_pci.c, aie4_plat.c, ve2.c) provides
 * these so the shared aie4.c can reach the device's DPM, performance counters
 * and transport-specific debugfs knobs without depending on the transport.
 * aie4_default_dpm_clk_tbl() returns the host-side default DPM table that seeds
 * ndev->dpm_clk_tbl before the firmware levels are overlaid, or NULL if none.
 */
int aie4_set_dpm(struct amdxdna_dev_hdl *ndev, u32 dpm_level);
void aie4_update_counters(struct amdxdna_dev_hdl *ndev);
const struct dpm_clk_freq *aie4_default_dpm_clk_tbl(struct amdxdna_dev_hdl *ndev);
void aie4_transport_debugfs_init(struct amdxdna_dev *xdna);

#endif /* _AIE4_H_ */
