/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 */
#ifndef _AIE_H_
#define _AIE_H_

#include "amdxdna_drv.h"
#include "amdxdna_mailbox.h"
#include <drm/drm_cache.h>

#define AIE_INTERVAL	20000	/* us */
#define AIE_TIMEOUT	1000000	/* us */

struct aie_device;
struct psp_device;
struct smu_device;
struct amdxdna_hwctx;
struct amdxdna_msg_buf_hdl;
struct amdxdna_async_events;

struct aie_msg_ops {
	int (*get_coredump)(struct amdxdna_hwctx *hwctx,
			    struct amdxdna_msg_buf_hdl *list_hdl,
			    u32 num_bufs);
	int (*rw_reg)(struct amdxdna_hwctx *hwctx, bool is_read,
		      u8 row, u8 col, u32 addr, u32 *value);
	int (*rw_mem)(struct amdxdna_hwctx *hwctx, bool is_read,
		      u8 row, u8 col, u32 aie_addr,
		      dma_addr_t dram_addr, u32 size);

	int (*query_status)(struct amdxdna_msg_buf_hdl *buf_hdl,
			    u32 *cols_filled, u32 *resp_size);

	int (*query_telemetry)(struct aie_device *aie, char __user *buf, u32 size,
			       struct amdxdna_drm_query_telemetry_header *header);
	/* Optional per-arch FW health hook; leave NULL when unsupported. */
	int (*fill_hwctx_health)(struct amdxdna_hwctx *hwctx,
				 struct amdxdna_drm_hwctx_entry *entry);
	/* Optional arm firmware auto coredump. Leave NULL when unused. */
	int (*configure_auto_coredump)(struct aie_device *aie, u32 enabled);

	int  (*fw_log_init)(struct amdxdna_dev *xdna, size_t size, u32 level);
	int  (*fw_log_config)(struct amdxdna_dev *xdna, u32 level);
	int  (*fw_log_fini)(struct amdxdna_dev *xdna);
	void (*fw_log_parse)(struct amdxdna_dev *xdna, char *buf, size_t size);

	int  (*fw_trace_init)(struct amdxdna_dev *xdna, size_t size, u32 categories);
	int  (*fw_trace_config)(struct amdxdna_dev *xdna, u32 categories);
	int  (*fw_trace_fini)(struct amdxdna_dev *xdna);

	/*
	 * Optional DPT notification hooks; leave NULL when unused. init and
	 * fini run under dev_lock, and fini also runs after a failed init and
	 * may run twice in a row. ack runs from amdxdna_dpt_notify(), possibly
	 * in hard IRQ context.
	 */
	int  (*dpt_notify_init)(struct amdxdna_dpt *dpt);
	void (*dpt_notify_fini)(struct amdxdna_dpt *dpt);
	void (*dpt_notify_ack)(struct amdxdna_dpt *dpt);
};

struct aie_device {
	struct amdxdna_dev *xdna;
	/*
	 * Serializes management messages, held across each send and the wait
	 * for its response, and guards mgmt_chann, which is published, cleared
	 * and read under it. The mailbox transport's send runs under it, and so
	 * does the RX drain of a wait that timed out, which waits for every
	 * pending response and async callback; those callbacks must never take
	 * this lock.
	 */
	struct mutex mgmt_chann_lock;
	struct mailbox_channel *mgmt_chann;
	struct xdna_mailbox_chann_res mgmt_x2i;
	struct xdna_mailbox_chann_res mgmt_i2x;
	u32 mgmt_chan_idx;
	u32 fw_prot_major;
	u32 fw_prot_minor;
	unsigned long feature_mask;

	struct psp_device *psp_hdl;
	struct smu_device *smu_hdl;

	struct amdxdna_drm_query_aie_version version;
	struct amdxdna_drm_query_aie_metadata metadata;
	struct aie_msg_ops msg_ops;
	u32	force_preempt_enabled;
	u32	frame_boundary_preempt_enabled;

	/* FW hwctx slot count for the telemetry map; 0 if arch has no map. */
	u32 hwctx_limit;

	u32 clk_gating;
	u32 npuclk_freq;
	u32 hclk_freq;
	u32 max_tops;
	u32 curr_tops;

	/* Async error reporting state, shared by aie2 and aie4. */
	struct amdxdna_async_events	*async_events;
	struct amdxdna_async_error	last_async_err;
};

struct aie_hw_ops {
	int (*set_dpm)(struct aie_device *aie, u32 dpm_level);
	int (*update_counters)(struct aie_device *aie);
};

#define AIE_DPM_TOPS(ndev, hclk) (4096 * (ndev)->total_col * (hclk) / 1000000)

#define aie_update_counters(ndev)					\
({									\
	typeof(ndev) _ndev = ndev;					\
	if ((_ndev)->priv->hw_ops->update_counters)			\
		(_ndev)->priv->hw_ops->update_counters(&_ndev->aie);	\
})

#define DECLARE_AIE_MSG(name, op) \
	DECLARE_XDNA_MSG_COMMON(name, op, -1)
#define AIE_FEATURE_ON(aie, feature) test_bit(feature, &(aie)->feature_mask)

#define PSP_REG_BAR(ndev, idx) ((ndev)->priv->psp_regs_off[(idx)].bar_idx)
#define PSP_REG_OFF(ndev, idx) ((ndev)->priv->psp_regs_off[(idx)].offset)

#define SMU_REG_BAR(ndev, idx) ((ndev)->priv->smu_regs_off[(idx)].bar_idx)
#define SMU_REG_OFF(ndev, idx) ((ndev)->priv->smu_regs_off[(idx)].offset)

#define DEFINE_BAR_OFFSET(reg_name, bar, reg_addr) \
	[reg_name] = {bar##_BAR_INDEX, (reg_addr) - bar##_BAR_BASE}

struct dpm_clk_freq {
	u32	npuclk;
	u32	hclk;
};

enum smu_reg_idx {
	SMU_CMD_REG = 0,
	SMU_ARG_REG,
	SMU_INTR_REG,
	SMU_RESP_REG,
	SMU_OUT_REG,
	SMU_MAX_REGS /* Keep this at the end */
};

enum psp_reg_idx {
	PSP_CMD_REG = 0,
	PSP_ARG0_REG,
	PSP_ARG1_REG,
	PSP_ARG2_REG,
	PSP_NUM_IN_REGS, /* number of input registers */
	PSP_INTR_REG = PSP_NUM_IN_REGS,
	PSP_STATUS_REG,
	PSP_RESP_REG,
	PSP_PWAITMODE_REG,
	PSP_MAX_REGS /* Keep this at the end */
};

struct aie_bar_off_pair {
	int	bar_idx;
	u32	offset;
};

struct smu_config {
	void __iomem    *smu_regs[SMU_MAX_REGS];
	bool		intr_enabled;
};

struct psp_config {
	const void		*fw_buf;
	u32			fw_size;
	const void              *certfw_buf;
	u32                     certfw_size;
	void __iomem		*psp_regs[PSP_MAX_REGS];
	u32			arg2_mask;
	u32			notify_val;
};

/* Device revision to VBNV string mapping table entry */
struct amdxdna_rev_vbnv {
	u32		revision;
	const char	*vbnv;
};

/* aie.c */
void aie_dump_mgmt_chann_debug(struct aie_device *aie);
void aie_set_mgmt_chann(struct aie_device *aie, struct mailbox_channel *chann);
void aie_destroy_mgmt_chann(struct aie_device *aie);
bool aie_mgmt_chann_alive(struct aie_device *aie);
int aie_send_mgmt_msg(struct aie_device *aie, struct xdna_mailbox_msg *msg);
int aie_send_mgmt_msg_wait(struct aie_device *aie, struct xdna_mailbox_msg *msg);
int aie_check_protocol(struct aie_device *aie);
int aie_check_cert_protocol(struct aie_device *aie, u32 cert_major, u32 cert_minor);
void amdxdna_vbnv_init(struct amdxdna_dev *xdna);
int amdxdna_get_metadata(struct amdxdna_client *client, struct amdxdna_drm_get_info *args);
int amdxdna_get_aie_version(struct amdxdna_client *client,
			    struct amdxdna_drm_get_info *args,
			    struct amdxdna_drm_query_aie_version *version);
int amdxdna_get_firmware_version(struct amdxdna_client *client,
				 struct amdxdna_drm_get_info *args,
				 struct amdxdna_drm_query_firmware_version *version);
int amdxdna_get_aie_status(struct amdxdna_client *client, struct amdxdna_drm_get_info *args);
int amdxdna_get_telemetry(struct amdxdna_client *client, struct amdxdna_drm_get_info *args);
int amdxdna_get_force_preempt_state(struct aie_device *aie, struct amdxdna_drm_get_info *args);
int amdxdna_get_frame_boundary_preempt_state(struct aie_device *aie,
					     struct amdxdna_drm_get_info *args);
struct amdxdna_msg_buf_hdl {
	struct amdxdna_dev	*xdna;
	void			*vaddr;
	dma_addr_t		dma_addr;
	u32			size;
};

#define to_cpu_addr(hdl, offset)  ((void *)((u8 *)(hdl)->vaddr + (offset)))
#define to_buf_size(hdl)          ((hdl)->size)

/*
 * Address to put into a management mailbox message for @hdl. Real firmware
 * DMAs to the buffer via its DMA address; an in-driver emulated mailbox
 * (dev_info->mbox_uses_kva) runs on the host CPU and dereferences the KVA.
 */
static inline dma_addr_t to_dma_addr(const struct amdxdna_msg_buf_hdl *hdl, size_t offset)
{
	if (hdl->xdna->dev_info->mbox_uses_kva)
		return (dma_addr_t)(uintptr_t)to_cpu_addr(hdl, offset);
	return hdl->dma_addr + offset;
}

/*
 * Cache-flush a driver DMA buffer. The x86 NPU parts are non-coherent DMA
 * masters the kernel treats as coherent (so dma_sync_*() no-ops), so their
 * cacheable buffers need an explicit flush. On the non-coherent platform these
 * buffers are allocated coherent (non-cacheable) and need no cache maintenance
 * -- and drm_clflush_virt_range() only WARNs there, so gate it to x86.
 */
static inline void amdxdna_cache_flush(void *addr, size_t len)
{
	if (IS_ENABLED(CONFIG_X86))
		drm_clflush_virt_range(addr, len);
}

struct amdxdna_msg_buf_hdl *amdxdna_alloc_msg_buff(struct amdxdna_dev *xdna, u32 size);
void amdxdna_free_msg_buff(struct amdxdna_msg_buf_hdl *hdl);

/* aie_psp.c */
struct psp_device *aiem_psp_create(struct drm_device *ddev, struct psp_config *conf);
void aiem_psp_destroy(struct psp_device *psp);
int aie_psp_start(struct psp_device *psp);
void aie_psp_stop(struct psp_device *psp);
int aie_psp_waitmode_poll(struct psp_device *psp);

/* aie_smu.c */
struct smu_device *aiem_smu_create(struct drm_device *ddev, struct smu_config *conf);
int aie_smu_init(struct smu_device *smu);
void aie_smu_fini(struct smu_device *smu);
int aie_smu_set_clocks(struct smu_device *smu, u32 *npuclk, u32 *hclk);
int aie_smu_set_dpm(struct smu_device *smu, u32 dpm_level);

void amdxdna_io_stats_job_start(struct amdxdna_client *client);
void amdxdna_io_stats_job_done(struct amdxdna_client *client);
u64 amdxdna_io_stats_busy_time_ns(struct amdxdna_client *client);

#endif /* _AIE_H_ */
