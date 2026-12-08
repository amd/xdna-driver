// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_cache.h>
#include <drm/drm_drv.h>
#include <drm/drm_managed.h>
#include <drm/drm_print.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/firmware.h>
#include <linux/interrupt.h>
#include <linux/pci.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/sizes.h>
#include <linux/pm_runtime.h>

#include "aie.h"
#include "amdxdna_coredump.h"
#include "amdxdna_ctx_status.h"
#include "amdxdna_tile_read_write.h"
#include "aie4_pci.h"
#include "aie4_msg_priv.h"
#include "amdxdna_ctx.h"
#include "amdxdna_dpt.h"
#include "amdxdna_gem.h"
#include "amdxdna_mailbox.h"
#include "amdxdna_mailbox_helper.h"
#include "amdxdna_drv.h"
#include "amdxdna_pm.h"
#include "amdxdna_sensors.h"
#include "trace/events/amdxdna.h"

#define NO_IOHUB		0
#define CERTFW_MAX_SIZE         (SZ_32K + SZ_256)
#define PSP_NOTIFY_INTR		0xD007BE11
#define AIE4_TOTAL_COLUMN	3
/* Largest buffer amdxdna_alloc_msg_buff() can hand back. */
#define AIE4_MAX_CTX_RESTORE_POOL_SIZE	(PAGE_SIZE << MAX_PAGE_ORDER)

/* Not upstreamed: echo a bypass magic to FW right after work-buffer attach for npu3a. */
#ifdef AMDXDNA_NPU3A
#define AIE4_MSG_OP_ECHO	0x10001
#define MAKE_MAGIC(a, b, c, d)	((u32)((a) << 24 | (b) << 16 | (c) << 8 | (d)))

struct aie4_msg_echo_req {
	u32 val1;
	u32 val2;
} __packed;

struct aie4_msg_echo_resp {
	enum aie4_msg_status status;
	u32 val1;
	u32 val2;
} __packed;

static int aie4_iommu_bypass_echo(struct amdxdna_dev_hdl *ndev)
{
	DECLARE_AIE_MSG(aie4_msg_echo, AIE4_MSG_OP_ECHO);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	req.val1 = MAKE_MAGIC('B', 'Y', 'P', 'A');
	req.val2 = MAKE_MAGIC('M', 'A', 'G', 'C');

	ret = aie_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_ERR(xdna, "iommu bypass echo failed, ret %d", ret);
		return ret;
	}

	if (resp.val1 != req.val1 || resp.val2 != req.val2) {
		XDNA_ERR(xdna, "iommu bypass echo bad value 0x%x 0x%x",
			 resp.val1, resp.val2);
		return -EIO;
	}

	XDNA_INFO(xdna, "iommu bypass echo ok");

	return 0;
}
#endif /* AMDXDNA_NPU3A */

/*
 * The management mailbox channel is allocated by firmware.
 * The related register and ring buffer information is on SRAM BAR.
 * This struct is the register layout.
 */
struct mailbox_info {
	__u32 valid;
	__u32 protocol_major;
	__u32 protocol_minor;
	__u32 x2i_tail_offset;
	__u32 x2i_head_offset;
	__u32 x2i_buffer_addr;
	__u32 x2i_buffer_size;
	__u32 i2x_tail_offset;
	__u32 i2x_head_offset;
	__u32 i2x_buffer_addr;
	__u32 i2x_buffer_size;
	__u32 i2x_msi_idx;
	__u32 reserved[4];
};

static void aie4_fw_clear_alive(struct amdxdna_dev *xdna)
{
	const struct amdxdna_dev_priv *npriv = xdna->dev_info->dev_priv;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	void __iomem *src;

	src = ndev->rbuf_base + npriv->mbox_info_off;
	writel(0, src + offsetof(struct mailbox_info, valid));

	XDNA_DBG(xdna, "alive=%u", readl(src + offsetof(struct mailbox_info, valid)));
}

static int aie4_fw_is_alive(struct amdxdna_dev *xdna)
{
	const struct amdxdna_dev_priv *npriv = xdna->dev_info->dev_priv;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	void __iomem *src;
	u32 fw_is_valid;
	int ret;

	src = ndev->rbuf_base + npriv->mbox_info_off;

	ret = readx_poll_timeout(readl, src + offsetof(struct mailbox_info, valid),
				 fw_is_valid, (fw_is_valid == 0x1),
				 AIE_INTERVAL, AIE_TIMEOUT);
	if (ret)
		XDNA_ERR(xdna, "fw_is_valid=%d after %d ms",
			 fw_is_valid, DIV_ROUND_CLOSEST(AIE_TIMEOUT, 1000000));

	return ret;
}

static void aie4_read_mbox_info(struct amdxdna_dev *xdna,
				struct mailbox_info *mbox_info)
{
	const struct amdxdna_dev_priv *npriv = xdna->dev_info->dev_priv;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	u32 *dst = (u32 *)mbox_info;
	u32 __iomem *src;
	int i;

	src = ndev->rbuf_base + npriv->mbox_info_off;

	for (i = 0; i < sizeof(*mbox_info) / sizeof(u32); i++)
		dst[i] = readl(&src[i]);
}

static int aie4_mailbox_info(struct amdxdna_dev *xdna,
			     struct mailbox_info *mbox_info)
{
	struct aie_device *aie = &xdna->dev_handle->aie;
	int ret;

	ret = aie4_fw_is_alive(xdna);
	if (ret)
		return ret;

	aie4_read_mbox_info(xdna, mbox_info);

	aie->fw_prot_major = mbox_info->protocol_major;
	aie->fw_prot_minor = mbox_info->protocol_minor;

	ret = aie_check_protocol(aie);
	if (ret)
		XDNA_ERR(xdna, "mailbox major.minor %d.%d is not supported",
			 mbox_info->protocol_major, mbox_info->protocol_minor);

	return ret;
}

static void aie4_mailbox_fini(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;

	aie_destroy_chann(&ndev->aie, &ndev->aie.mgmt_chann);
	drmm_kfree(&xdna->ddev, ndev->mbox);
	ndev->mbox = NULL;
}

static irqreturn_t cert_comp_isr(int irq, void *p)
{
	struct cert_comp *cert_comp = p;

	trace_uc_irq_handle("cert", cert_comp->msix_idx);
	wake_up_all(&cert_comp->waitq);
	return IRQ_HANDLED;
}

/*
 * Transport hook: wire the per-cert completion notification.  PCI maps the
 * firmware-provided MSI-X index to a Linux irq and registers cert_comp_isr;
 * the platform build registers an IPI mailbox callback instead.
 */
int aie4_request_notification(struct cert_comp *comp)
{
	struct pci_dev *pdev = to_pci_dev(comp->ndev->aie.xdna->ddev.dev);
	int ret;

	ret = pci_irq_vector(pdev, comp->msix_idx);
	if (ret < 0)
		return ret;
	comp->irq = ret;

	ret = request_irq(comp->irq, cert_comp_isr, 0, "xdna_hsa", comp);
	if (ret) {
		comp->irq = -ENOENT;
		return ret;
	}

	return 0;
}

/* Transport hook: tear down the completion notification wired by the hook above. */
void aie4_free_notification(struct cert_comp *comp)
{
	if (comp->irq >= 0)
		free_irq(comp->irq, comp);
}

/*
 * Transport hook: take what this transport needs from the create-context
 * response.  PCI validates the firmware-provided doorbell offset against the
 * mapped doorbell BAR and stores this context's kick target.  Caller holds
 * io_lock, which also serializes the read in aie4_doorbell_ring(), so plain
 * accesses (no WRITE_ONCE/READ_ONCE) are sufficient.
 */
int aie4_doorbell_setup(struct amdxdna_hwctx *hwctx,
			const struct aie4_msg_create_hw_context_resp *resp)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct amdxdna_hwctx_priv *priv = hwctx->priv;
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	u64 db_off = (u64)ndev->priv->doorbell_off + resp->doorbell_offset;

	/*
	 * doorbell_base is a pcim_iomap() of the whole doorbell BAR.  The offset
	 * comes from firmware (or, on a VF, the PF/hypervisor); reject one that
	 * would place the u32 doorbell write past the mapped BAR before
	 * aie4_doorbell_ring() ever dereferences priv->doorbell_addr.  Mirrors the
	 * bounds check on the user mmap path (aie4_doorbell_mmap).
	 */
	if (db_off + sizeof(u32) >
	    pci_resource_len(pdev, xdna->dev_info->doorbell_bar)) {
		XDNA_ERR(xdna, "doorbell offset 0x%llx out of BAR", db_off);
		return -EINVAL;
	}

	priv->doorbell_addr = ndev->doorbell_base + ndev->priv->doorbell_off +
			      resp->doorbell_offset;
	return 0;
}

/* Transport hook: ring this context's doorbell (kick CERT). */
void aie4_doorbell_ring(struct amdxdna_hwctx *hwctx)
{
	writel(0, hwctx->priv->doorbell_addr);
}

static int aie4_irq_init(struct amdxdna_dev *xdna)
{
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	int ret, nvec;

	nvec = pci_msix_vec_count(pdev);
	XDNA_DBG(xdna, "irq vectors:%d", nvec);
	if (nvec <= 0) {
		XDNA_ERR(xdna, "does not get number of interrupt vector");
		return -EINVAL;
	}

	ret = pci_alloc_irq_vectors(pdev, nvec, nvec, PCI_IRQ_MSIX);
	if (ret < 0) {
		XDNA_ERR(xdna, "failed to alloc irq vector, ret: %d", ret);
		return ret;
	}

	return 0;
}

static int aie4_mailbox_start(struct amdxdna_dev *xdna,
			      struct mailbox_info *mbi)
{
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	const struct amdxdna_dev_priv *npriv = xdna->dev_info->dev_priv;
	struct xdna_mailbox_chann_res *i2x;
	struct xdna_mailbox_chann_res *x2i;
	int mgmt_mb_irq;
	int ret;

	struct xdna_mailbox_res mbox_res = {
		.ringbuf_base = ndev->rbuf_base,
		.ringbuf_size = pci_resource_len(pdev, npriv->mbox_rbuf_bar),
		.mbox_base = ndev->mbox_base,
		.mbox_size = pci_resource_len(pdev, npriv->mbox_bar),
		.name = "xdna_aie4_mailbox",
	};

	i2x = &ndev->aie.mgmt_i2x;
	x2i = &ndev->aie.mgmt_x2i;

	x2i->mb_head_ptr_reg = mbi->x2i_head_offset;
	x2i->mb_tail_ptr_reg = mbi->x2i_tail_offset;
	x2i->rb_start_addr = mbi->x2i_buffer_addr;
	x2i->rb_size = mbi->x2i_buffer_size;

	i2x->rb_start_addr = mbi->i2x_buffer_addr;
	i2x->rb_size = mbi->i2x_buffer_size;
	i2x->mb_head_ptr_reg = mbi->i2x_head_offset;
	i2x->mb_tail_ptr_reg = mbi->i2x_tail_offset;

	ndev->aie.mgmt_chan_idx = mbi->i2x_msi_idx;
	aie_dump_mgmt_chann_debug(&ndev->aie);

	ndev->mbox = xdnam_mailbox_create(&xdna->ddev, &mbox_res);
	if (!ndev->mbox) {
		XDNA_ERR(xdna, "failed to create mailbox device");
		return -ENODEV;
	}

	ndev->aie.mgmt_chann = xdna_mailbox_alloc_channel(ndev->mbox);
	if (!ndev->aie.mgmt_chann) {
		XDNA_ERR(xdna, "failed to alloc mailbox channel");
		return -ENODEV;
	}

	/* Firmware-initiated messages arrive with mailbox id 0. */
	xdna_mailbox_set_async_cb(ndev->aie.mgmt_chann, ndev,
				  aie4_mgmt_async_event_handler);

	mgmt_mb_irq = pci_irq_vector(pdev, ndev->aie.mgmt_chan_idx);
	if (mgmt_mb_irq < 0) {
		XDNA_ERR(xdna, "failed to alloc irq vector, return %d", mgmt_mb_irq);
		ret = mgmt_mb_irq;
		goto free_channel;
	}

	/*
	 * At any given time, at most AMDXDNA_MAX_ASYNC_EVENT_BUFS async event
	 * messages plus 1 other management command can be unresponded.
	 */
	ret = xdna_mailbox_start_channel(ndev->aie.mgmt_chann,
					 &ndev->aie.mgmt_x2i,
					 &ndev->aie.mgmt_i2x,
					 NO_IOHUB,
					 mgmt_mb_irq,
					 AMDXDNA_MAX_ASYNC_EVENT_BUFS + 1);
	if (ret) {
		XDNA_ERR(xdna, "failed to start management mailbox channel");
		ret = -EINVAL;
		goto free_channel;
	}

	XDNA_DBG(xdna, "Mailbox management channel created");
	return 0;

free_channel:
	xdna_mailbox_free_channel(ndev->aie.mgmt_chann);
	ndev->aie.mgmt_chann = NULL;
	return ret;
}

static int aie4_mailbox_init(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct mailbox_info mbox_info;
	int ret;

	ret = aie4_mailbox_info(xdna, &mbox_info);
	if (ret)
		return ret;

	return aie4_mailbox_start(xdna, &mbox_info);
}

static void aie4_fw_unload(struct amdxdna_dev_hdl *ndev)
{
	aie_psp_stop(ndev->aie.psp_hdl);
	aie_smu_fini(ndev->aie.smu_hdl);
}

static int aie4_fw_load(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie_smu_init(ndev->aie.smu_hdl);
	if (ret) {
		XDNA_ERR(ndev->aie.xdna, "failed to init smu, ret %d", ret);
		return ret;
	}

	ret = aie_psp_start(ndev->aie.psp_hdl);
	if (ret) {
		XDNA_ERR(ndev->aie.xdna, "failed to start psp, ret %d", ret);
		aie_smu_fini(ndev->aie.smu_hdl);
	}

	return ret;
}

static void aie4_free_ctx_restore_pool(struct amdxdna_dev_hdl *ndev)
{
	if (!ndev->restore_pool_hdl)
		return;

	amdxdna_free_msg_buff(ndev->restore_pool_hdl);
	ndev->restore_pool_hdl = NULL;
}

/*
 * Drop the ids handed out by the graceful destroys. Firmware cannot honour an
 * id with no pool behind it, so let the next create build a context from
 * scratch. The parked jobs stay put and are re-driven against it.
 */
static void aie4_clear_ctx_restore_ids(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct amdxdna_client *client;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_id;
	int idx;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	amdxdna_for_each_client(xdna, client) {
		idx = srcu_read_lock(&client->hwctx_srcu);
		amdxdna_for_each_hwctx(client, hwctx_id, hwctx)
			hwctx->priv->restore_id = 0;
		srcu_read_unlock(&client->hwctx_srcu, idx);
	}
}

/*
 * Firmware drops its context restore pool on suspend. Copy it out while
 * firmware is still up and every context is already gracefully destroyed,
 * otherwise the pool is incomplete. Returns 0 only if a pool was saved.
 */
static int aie4_save_ctx_restore_pool(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct amdxdna_msg_buf_hdl *buf_hdl;
	u32 size;
	int ret;

	aie4_free_ctx_restore_pool(ndev);

	ret = aie4_msg_get_ctx_restore_pool_size(ndev, &size);
	if (ret)
		return ret;

	if (!size)
		return -ENODATA;

	if (size > AIE4_MAX_CTX_RESTORE_POOL_SIZE) {
		XDNA_ERR(xdna, "Ctx restore pool size 0x%x exceeds 0x%lx", size,
			 AIE4_MAX_CTX_RESTORE_POOL_SIZE);
		return -EFBIG;
	}

	buf_hdl = amdxdna_alloc_msg_buff(xdna, size);
	if (IS_ERR(buf_hdl)) {
		ret = PTR_ERR(buf_hdl);
		XDNA_ERR(xdna, "Failed to alloc ctx restore pool, size 0x%x, ret %d",
			 size, ret);
		return ret;
	}

	memset(to_cpu_addr(buf_hdl, 0), 0, to_buf_size(buf_hdl));
	amdxdna_cache_flush(to_cpu_addr(buf_hdl, 0), to_buf_size(buf_hdl));

	ret = aie4_msg_get_ctx_restore_pool(ndev, to_dma_addr(buf_hdl, 0),
					    to_buf_size(buf_hdl));
	if (ret) {
		amdxdna_free_msg_buff(buf_hdl);
		return ret;
	}

	ndev->restore_pool_hdl = buf_hdl;
	XDNA_DBG(xdna, "Saved ctx restore pool, size 0x%x", to_buf_size(buf_hdl));

	return 0;
}

/*
 * Push the pool back before any context is recreated: a restore id means
 * nothing to firmware until its pool is in place. A VF cannot tell whether the
 * PF suspended firmware after it, so the pool is pushed on every resume.
 * Firmware that stayed up rejects it and still honours the ids. Any other
 * failure takes every entry with it, so drop the ids too.
 */
static void aie4_restore_ctx_restore_pool(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_msg_buf_hdl *buf_hdl = ndev->restore_pool_hdl;
	int ret;

	if (!buf_hdl)
		return;

	ret = aie4_msg_set_ctx_restore_pool(ndev, to_dma_addr(buf_hdl, 0),
					    to_buf_size(buf_hdl));
	if (ret == -EEXIST)
		XDNA_DBG(ndev->aie.xdna, "Firmware kept its ctx restore pool");
	else if (ret)
		aie4_clear_ctx_restore_ids(ndev);

	aie4_free_ctx_restore_pool(ndev);
}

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
	return 0;
}

void aie4_partition_destroy(struct amdxdna_dev_hdl *ndev, u32 part_id)
{
	DECLARE_AIE_MSG(aie4_msg_destroy_partition, AIE4_MSG_OP_DESTROY_PARTITION);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret;

	req.partition_id = part_id;
	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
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

static int aie4_config_fw(struct amdxdna_dev_hdl *ndev)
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

	/* Best-effort tuning knobs; failure is warned inside and does not fail hw start. */
	aie4_set_ctx_hysteresis(ndev, ndev->ctx_switch_hysteresis_us);
	aie4_set_dpm_compute_params(ndev);
	aie4_set_dpm_bw_busyness(ndev);
	aie4_set_dpm_pwr_ovr_percent_table(ndev);
	aie4_set_dpm_cap_percent_table(ndev);

#ifdef AMDXDNA_NPU3A
	ret = aie4_iommu_bypass_echo(ndev);
	if (ret)
		return ret;
#endif

	return 0;
}

/*
 * PCI copy of the DPM freq table query.  It seeds ndev->dpm_clk_tbl from the
 * host-side default table in the PCI dev_priv (ndev->priv->dpm_clk_tbl) before
 * overlaying the firmware-reported levels; the platform copy in aie4.c has no
 * such host-side table.
 */
int aie4_init_dpm_freq_table(struct amdxdna_dev_hdl *ndev)
{
	DECLARE_AIE_MSG(aie4_msg_get_dpm_freq_table, AIE4_MSG_OP_GET_DPM_FREQ_TABLE);
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	u32 i;
	int ret;

	for (i = 0; i < AIE4_MAX_DPM_LEVEL_COUNT && ndev->priv->dpm_clk_tbl[i].hclk; i++)
		ndev->dpm_clk_tbl[i] = ndev->priv->dpm_clk_tbl[i];
	ndev->max_dpm_level = i ? i - 1 : 0;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret) {
		XDNA_WARN(xdna, "Get DPM freq table failed, ret %d status 0x%x",
			  ret, resp.status);
		return ret;
	}

	if (resp.aieclk_table.num_levels > AIE4_MAX_DPM_LEVEL_COUNT ||
	    resp.npuhclk_table.num_levels > AIE4_MAX_DPM_LEVEL_COUNT) {
		XDNA_ERR(xdna, "invalid dpm levels, aieclk: %u, npuhclk: %u",
			 resp.aieclk_table.num_levels, resp.npuhclk_table.num_levels);
		return -EINVAL;
	}

	for (i = 0; i < resp.aieclk_table.num_levels; i++)
		ndev->dpm_clk_tbl[i].npuclk = resp.aieclk_table.values[i];
	for (i = 0; i < resp.npuhclk_table.num_levels; i++)
		ndev->dpm_clk_tbl[i].hclk = resp.npuhclk_table.values[i];

	/* store the highest valid DPM level index (num_levels - 1) */
	ndev->max_dpm_level =
		max_t(u32, resp.aieclk_table.num_levels, resp.npuhclk_table.num_levels);
	if (ndev->max_dpm_level)
		ndev->max_dpm_level--;

	return 0;
}

int aie4_setup_aie(struct amdxdna_dev_hdl *ndev)
{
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
	 * probe-time default is set in aie4m_pcidev_init(), and the cached
	 * override is re-applied to firmware by aie4_restore_power_mode().
	 */
	ndev->total_col = min(AIE4_TOTAL_COLUMN, ndev->aie.metadata.cols);
	ndev->aie.frame_boundary_preempt_enabled = 1;

	ret = aie4_init_dpm_freq_table(ndev);
	if (ret)
		/* if query dpm from fw failed, using default value */
		(void)ndev->priv->hw_ops->set_dpm(&ndev->aie, 0);

	/* Parts that partition per hwctx make their own; see aie4_hwctx_create(). */
	if (!AIE4_PART_PER_HWCTX(ndev->aie.xdna)) {
		ret = aie4_partition_create(ndev, 0, AIE4_TOTAL_COLUMN,
					    &ndev->partition_id);
		if (ret)
			return ret;
	}

	ret = amdxdna_async_events_init(&ndev->aie);
	if (ret) {
		XDNA_ERR(ndev->aie.xdna, "Register async events failed, ret %d", ret);
		goto partition_fini;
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

/*
 * Suspend the firmware before a failed restart tears its mailbox down, as
 * aie4_teardown_fw() does. Firmware withdraws PMFW's consent to power-off on
 * the first driver message and grants it again only while handling SUSPEND,
 * so without one the aie4_fw_unload() of a failed probe or resume cannot power
 * the NPU off, and the SMU then refuses every later probe. A timed-out message
 * destroys the channel, and then no SUSPEND can be sent.
 */
static void aie4_restart_unwind_suspend(struct amdxdna_dev_hdl *ndev)
{
	if (ndev->aie.mgmt_chann)
		aie4_suspend_fw(ndev);
}

/* Query and configure the firmware once its mailbox is up. */
static int aie4_pf_hw_config(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie4_query_fw(ndev);
	if (ret)
		return ret;

	return aie4_config_fw(ndev);
}

//FIX this after fw_load can work after FLR
static int aie4_pf_hw_restart(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie4_mailbox_init(ndev);
	if (ret)
		return ret;

	ret = aie4_pf_hw_config(ndev);
	if (ret)
		goto mbox_fini;

	return 0;

mbox_fini:
	aie4_restart_unwind_suspend(ndev);
	aie4_mailbox_fini(ndev);
	/* Drain notification workers after the mailbox is stopped. */
	amdxdna_async_events_fini(&ndev->aie);
	return ret;
}

static int aie4_pf_hw_start(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie4_fw_load(ndev);
	if (ret)
		return ret;

	ret = aie4_pf_hw_restart(ndev);
	if (ret)
		goto fw_unload;

	return 0;

fw_unload:
	aie4_fw_unload(ndev);
	return ret;
}

static void aie4_teardown_fw(struct amdxdna_dev_hdl *ndev)
{
	aie4_suspend_fw(ndev);
	aie4_mailbox_fini(ndev);
	aie4_fw_unload(ndev);
}

static void aie4_pf_hw_stop(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	aie4_teardown_fw(ndev);
	/* Drain notification workers after the mailbox is torn down. */
	amdxdna_async_events_fini(&ndev->aie);
}

static int aie4_vf_hw_start(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie4_mailbox_init(ndev);
	if (ret)
		return ret;

	ret = aie4_query_fw(ndev);
	if (ret)
		goto mbox_fini;

	ret = aie4_setup_aie(ndev);
	if (ret)
		goto mbox_fini;

	return 0;

mbox_fini:
	aie4_mailbox_fini(ndev);
	/* Drain notification workers after the mailbox is stopped. */
	amdxdna_async_events_fini(&ndev->aie);
	return ret;
}

static void aie4_vf_hw_stop(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	if (!AIE4_PART_PER_HWCTX(xdna))
		aie4_partition_destroy(ndev, ndev->partition_id);
	aie4_mailbox_fini(ndev);
	/*
	 * Drain after the mailbox is torn down, so that no notification worker
	 * it queued runs after this returns.
	 */
	amdxdna_async_events_fini(&ndev->aie);
}

/* Query, configure and set up the firmware once its mailbox is up. */
static int aie4_classic_hw_config(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie4_query_fw(ndev);
	if (ret)
		return ret;

	ret = aie4_config_fw(ndev);
	if (ret)
		return ret;

	return aie4_setup_aie(ndev);
}

//FIX this after fw_load can work after FLR
static int aie4_classic_hw_restart(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie4_mailbox_init(ndev);
	if (ret)
		return ret;

	ret = aie4_classic_hw_config(ndev);
	if (ret)
		goto mbox_fini;

	return 0;

mbox_fini:
	aie4_restart_unwind_suspend(ndev);
	aie4_mailbox_fini(ndev);
	/* Unarm a partially-armed async pool after the mailbox is stopped. */
	amdxdna_async_events_fini(&ndev->aie);
	return ret;
}

static int aie4_classic_hw_start(struct amdxdna_dev_hdl *ndev)
{
	int ret;

	ret = aie4_fw_load(ndev);
	if (ret)
		return ret;

	ret = aie4_classic_hw_restart(ndev);
	if (ret)
		goto fw_unload;

	return 0;

fw_unload:
	aie4_fw_unload(ndev);
	return ret;
}

static void aie4_classic_hw_stop(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	if (!AIE4_PART_PER_HWCTX(xdna))
		aie4_partition_destroy(ndev, ndev->partition_id);
	aie4_teardown_fw(ndev);
	/*
	 * Unarm and drain after the mailbox is torn down, because the teardown
	 * runs the async callback of every armed slot and each one queues a
	 * report worker. The buffers stay allocated for the next hw start.
	 */
	amdxdna_async_events_fini(&ndev->aie);
}

static int aie4_request_firmware(struct amdxdna_dev_hdl *ndev,
				 const char *npufw_name, const char *certfw_name,
				 const struct firmware **npufw,
				 const struct firmware **certfw)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	char fw_name[128];
	int ret;

	ret = snprintf(fw_name, sizeof(fw_name), "amdnpu/%04x_%02x/%s",
		       pdev->device, pdev->revision, npufw_name);
	if (ret >= sizeof(fw_name)) {
		XDNA_ERR(xdna, "npu firmware path is truncated");
		return -EINVAL;
	}

	ret = request_firmware(npufw, fw_name, &pdev->dev);
	if (ret) {
		XDNA_DBG(xdna, "no firmware %s, ret %d", fw_name, ret);
		return ret;
	}

	ret = snprintf(fw_name, sizeof(fw_name), "amdnpu/%04x_%02x/%s",
		       pdev->device, pdev->revision, certfw_name);
	if (ret >= sizeof(fw_name)) {
		XDNA_ERR(xdna, "cert firmware path is truncated");
		ret = -EINVAL;
		goto release_npufw;
	}

	ret = request_firmware(certfw, fw_name, &pdev->dev);
	if (ret) {
		XDNA_INFO(xdna, "no firmware file %s found", fw_name);
		goto release_npufw;
	}

	if ((*certfw)->size > CERTFW_MAX_SIZE) {
		XDNA_ERR(xdna, "CERTFW over maximum size of 32 KB + 256 B");
		ret = -EINVAL;
		goto release_certfw;
	}

	return 0;

release_certfw:
	release_firmware(*certfw);
release_npufw:
	release_firmware(*npufw);

	return ret;
}

static void aie4_release_firmware(struct amdxdna_dev_hdl *ndev,
				  const struct firmware *npufw,
				  const struct firmware *certfw)
{
	release_firmware(certfw);
	release_firmware(npufw);
}

static struct psp_device *aie4_create_psp(struct amdxdna_dev_hdl *ndev,
					  const char *npufw_name,
					  const char *certfw_name,
					  void __iomem *tbl[PCI_NUM_RESOURCES])
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	const struct firmware *npufw, *certfw;
	struct psp_config psp_conf;
	struct psp_device *psp;
	int ret, i;

	ret = aie4_request_firmware(ndev, npufw_name, certfw_name, &npufw, &certfw);
	if (ret)
		return ERR_PTR(ret);

	psp_conf.fw_size = npufw->size;
	psp_conf.fw_buf = npufw->data;
	psp_conf.certfw_size = certfw->size;
	psp_conf.certfw_buf = certfw->data;
	psp_conf.arg2_mask = ~0;
	psp_conf.notify_val = PSP_NOTIFY_INTR;
	for (i = 0; i < PSP_MAX_REGS; i++)
		psp_conf.psp_regs[i] = tbl[PSP_REG_BAR(ndev, i)] + PSP_REG_OFF(ndev, i);
	psp = aiem_psp_create(&xdna->ddev, &psp_conf);
	aie4_release_firmware(ndev, npufw, certfw);
	if (!psp) {
		XDNA_ERR(xdna, "failed to create psp");
		return ERR_PTR(-ENOMEM);
	}

	return psp;
}

/* Firmware images, tried in this order: DEV, RSA, LMS signed */
static const struct {
	const char	*npufw;
	const char	*certfw;
} aie4_fw_images[] = {
	{ "npu.dev.sbin", "cert.dev.sbin" },
	{ "npu.rsa.sbin", "cert.rsa.sbin" },
	{ "npu.lms.sbin", "cert.lms.sbin" },
};

/*
 * Create the SMU, find the first image the PSP starts and keep its PSP
 * in ndev->aie.psp_hdl for aie4_fw_load(). The SMU is not powered off
 * between tries. The started firmware is left running, so probe skips
 * aie4_fw_load().
 */
static int aie4_select_fw(struct amdxdna_dev_hdl *ndev,
			  void __iomem *tbl[PCI_NUM_RESOURCES])
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct smu_config smu_conf = {};
	struct psp_device *psp;
	int ret, i;

	for (i = 0; i < SMU_MAX_REGS; i++)
		smu_conf.smu_regs[i] = tbl[SMU_REG_BAR(ndev, i)] + SMU_REG_OFF(ndev, i);
	ndev->aie.smu_hdl = aiem_smu_create(&xdna->ddev, &smu_conf);
	if (!ndev->aie.smu_hdl) {
		XDNA_ERR(xdna, "failed to create smu");
		return -ENOMEM;
	}

	/*
	 * Probe only: power the SMU on once, then try each firmware image as a
	 * fallback. While the SMU is on, the PSP rejects an image that does not
	 * match this platform, and the next one is tried. On success, the
	 * firmware is up and running when this function returns.
	 */
	ret = aie_smu_init(ndev->aie.smu_hdl);
	if (ret) {
		XDNA_ERR(xdna, "failed to init smu, ret %d", ret);
		return ret;
	}

	ret = -ENOENT;
	for (i = 0; i < ARRAY_SIZE(aie4_fw_images); i++) {
		psp = aie4_create_psp(ndev, aie4_fw_images[i].npufw,
				      aie4_fw_images[i].certfw, tbl);
		if (IS_ERR(psp)) {
			/* A missing image must not hide why an earlier one failed */
			if (PTR_ERR(psp) != -ENOENT)
				ret = PTR_ERR(psp);
			if (PTR_ERR(psp) == -ENOMEM)
				break;
			continue;
		}

		ret = aie_psp_start(psp);
		if (!ret) {
			XDNA_INFO(xdna, "firmware %s started", aie4_fw_images[i].npufw);
			ndev->aie.psp_hdl = psp;
			return 0;
		}
		/* A timed out command may still be reading the buffers */
		if (ret != -EIO)
			break;
		aiem_psp_destroy(psp);
		XDNA_INFO(xdna, "%s is not for this platform, trying the next firmware",
			  aie4_fw_images[i].npufw);
	}

	XDNA_ERR(xdna, "no working NPU firmware found, ret %d", ret);
	aie_smu_fini(ndev->aie.smu_hdl);
	return ret;
}

static int aie4m_pcidev_init(struct amdxdna_dev *xdna)
{
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	struct amdxdna_dev_hdl *ndev;
	void __iomem *tbl[PCI_NUM_RESOURCES] = {0};
	unsigned long bars = 0;
	int ret, i;

	ndev = drmm_kzalloc(&xdna->ddev, sizeof(*ndev), GFP_KERNEL);
	if (!ndev)
		return -ENOMEM;

	ndev->priv = xdna->dev_info->dev_priv;
	ndev->aie.xdna = xdna;
	ndev->kernel_submit = true;
	ndev->ctx_switch_hysteresis_us = AIE4_CTX_HYSTERESIS_US;
	ndev->pw_mode = POWER_MODE_DEFAULT;
	xdna->dev_handle = ndev;

	xa_init_flags(&ndev->cert_comp_xa, XA_FLAGS_ALLOC);
	mutex_init(&ndev->cert_comp_lock);

	/* Enable managed PCI device */
	ret = pcim_enable_device(pdev);
	if (ret) {
		XDNA_ERR(xdna, "pcim enable device failed, ret %d", ret);
		return ret;
	}

	ret = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(64));
	if (ret) {
		XDNA_ERR(xdna, "failed to set DMA mask to 64:%d", ret);
		return ret;
	}

	for (i = 0; i < PSP_MAX_REGS; i++)
		set_bit(PSP_REG_BAR(ndev, i), &bars);
	for (i = 0; i < SMU_MAX_REGS; i++)
		set_bit(SMU_REG_BAR(ndev, i), &bars);
	set_bit(xdna->dev_info->mbox_bar, &bars);
	set_bit(xdna->dev_info->sram_bar, &bars);
	set_bit(xdna->dev_info->doorbell_bar, &bars);

	for (i = 0; i < PCI_NUM_RESOURCES; i++) {
		if (!test_bit(i, &bars))
			continue;
		tbl[i] = pcim_iomap(pdev, i, 0);
		if (!tbl[i]) {
			XDNA_ERR(xdna, "map bar %d failed", i);
			return -ENOMEM;
		}
	}

	ndev->mbox_base = tbl[xdna->dev_info->mbox_bar];
	ndev->rbuf_base = tbl[xdna->dev_info->sram_bar];
	ndev->doorbell_base = tbl[xdna->dev_info->doorbell_bar];

	pci_set_master(pdev);

	ret = aie4_irq_init(xdna);
	if (ret)
		return ret;

	/* Leaves the firmware running; probe skips aie4_fw_load() */
	if (ndev->priv->npufw_path && ndev->priv->certfw_path) {
		ret = aie4_select_fw(ndev, tbl);
		if (ret)
			return ret;
	}

	amdxdna_vbnv_init(xdna);

	XDNA_DBG(xdna, "init finished");
	return 0;
}

/*
 * Validate a doorbell mmap request and return the pfn to map.  The page offset
 * must belong to one of the caller's own user-mode contexts (kernel-mode
 * contexts carry the AMDXDNA_INVALID_DOORBELL_OFFSET sentinel and are never
 * mappable), and the resulting page must lie fully within the doorbell BAR - a
 * BAR whose length is not page-aligned must not leak the MMIO that follows it
 * into the last mapped page.
 */
static int aie4_doorbell_mmap_pfn(struct amdxdna_client *client,
				  unsigned long vm_pgoff, unsigned long *pfnp)
{
	struct amdxdna_dev *xdna = client->xdna;
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	const struct amdxdna_dev_priv *npriv = xdna->dev_info->dev_priv;
	phys_addr_t res_start, res_end;
	struct amdxdna_hwctx *hwctx;
	unsigned long hwctx_id, pfn;
	bool owned = false;
	int idx;

	mutex_lock(&xdna->dev_lock);
	idx = srcu_read_lock(&client->hwctx_srcu);
	amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
		if (hwctx->doorbell_offset == AMDXDNA_INVALID_DOORBELL_OFFSET)
			continue;
		if (vm_pgoff == (hwctx->doorbell_offset >> PAGE_SHIFT)) {
			owned = true;
			break;
		}
	}
	srcu_read_unlock(&client->hwctx_srcu, idx);
	mutex_unlock(&xdna->dev_lock);
	if (!owned)
		return -EINVAL;

	res_start = pci_resource_start(pdev, xdna->dev_info->doorbell_bar) + npriv->doorbell_off;
	res_end = pci_resource_end(pdev, xdna->dev_info->doorbell_bar);
	pfn = PHYS_PFN(res_start) + vm_pgoff;
	if (((phys_addr_t)pfn << PAGE_SHIFT) + PAGE_SIZE - 1 > res_end)
		return -EINVAL;

	*pfnp = pfn;
	return 0;
}

static int aie4_doorbell_mmap(struct amdxdna_client *client, struct vm_area_struct *vma)
{
	struct amdxdna_dev *xdna = client->xdna;
	unsigned long pfn;
	int ret;

	if (vma_pages(vma) != 1) {
		XDNA_ERR(xdna, "can only map one page, got %ld", vma_pages(vma));
		return -EINVAL;
	}

	ret = aie4_doorbell_mmap_pfn(client, vma->vm_pgoff, &pfn);
	if (ret) {
		XDNA_ERR(xdna, "Invalid doorbell page offset 0x%lx", vma->vm_pgoff);
		return ret;
	}

	vma->vm_page_prot = pgprot_noncached(vma->vm_page_prot);
	vm_flags_set(vma, VM_IO | VM_DONTEXPAND | VM_DONTDUMP);
	ret = io_remap_pfn_range(vma, vma->vm_start, pfn, PAGE_SIZE, vma->vm_page_prot);

	XDNA_DBG(xdna, "doorbell ret %d", ret);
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

	aie_update_counters(ndev);
	snprintf(clock->mp_npu_clock.name, sizeof(clock->mp_npu_clock.name),
		 "NPU H Clock");
	clock->mp_npu_clock.freq_mhz = ndev->aie.npuclk_freq;
	snprintf(clock->h_clock.name, sizeof(clock->h_clock.name), "AIE Clock");
	clock->h_clock.freq_mhz = ndev->aie.hclk_freq;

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

	aie4_max_clks_at_curr_dpm(ndev, &npuclk, &hclk);
	/*
	 * The NPU and the AIE array share the same clock, which the firmware
	 * reports as the AIE clock and dpm_clk_tbl keeps in .npuclk. .hclk holds
	 * the NPUH clock.
	 */
	res_info.npu_clk_max = ndev->dpm_clk_tbl[ndev->max_dpm_level].npuclk;
	res_info.npu_tops_max = AIE_DPM_TOPS(ndev, ndev->dpm_clk_tbl[ndev->max_dpm_level].hclk);
	res_info.npu_tops_curr = AIE_DPM_TOPS(ndev, hclk);
	res_info.npu_curr_clk_max = npuclk;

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

	aie_clk_hz = ndev->dpm_clk_tbl[ndev->max_dpm_level].hclk;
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
		ret = amdxdna_query_sensors(args, AIE4_TOTAL_COLUMN);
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
	int idx;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	amdxdna_for_each_client(xdna, client) {
		idx = srcu_read_lock(&client->hwctx_srcu);
		amdxdna_for_each_hwctx(client, hwctx_id, hwctx) {
			/* clean up workers and drain running jobs */
			if (clean_jobs) {
				aie4_hwctx_destroy(hwctx, AIE4_HWCTX_ERROR);
				aie4_hwctx_wait_for_running(hwctx);
			} else {
				/*
				 * Park the ctx in firmware, then drop its jobs
				 * if firmware preserved nothing.
				 */
				aie4_hwctx_destroy(hwctx, AIE4_HWCTX_GRACEFUL);
				if (hwctx->priv->restore_state == AIE4_CTX_RESTORE_LOST)
					aie4_hwctx_abort_jobs(hwctx);
			}
		}
		srcu_read_unlock(&client->hwctx_srcu, idx);
	}

	if (!clean_jobs && aie4_save_ctx_restore_pool(ndev))
		aie4_clear_ctx_restore_ids(ndev);

	XDNA_DBG(xdna, "Finished hwctx suspend");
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

	aie4_free_ctx_restore_pool(ndev);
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
			bool restore = hwctx->priv->restore_id;

			ret = aie4_hwctx_create(hwctx);
			/*
			 * Firmware lost the state behind the restore id. Retry from
			 * scratch only if the create sent the id and dropped it; an
			 * earlier failure would repeat with the same id.
			 */
			if (ret && restore && !hwctx->priv->restore_id) {
				XDNA_WARN(xdna, "ctx %s restore failed %d, recreating it",
					  hwctx->name, ret);
				ret = aie4_hwctx_create(hwctx);
			}
			if (ret)
				goto error;
			aie4_hwctx_resume_jobs(hwctx);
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

			aie4_hwctx_resume_jobs(hwctx);
			XDNA_INFO(xdna, "resumed hwctx_id %u", hwctx->priv->hw_ctx_id);
		}
		srcu_read_unlock(&client->hwctx_srcu, idx);
	}

	return 0;
}

/*
 * AIE4 Suspend/Resume steps per device type.
 * -> SUSPEND
 * <- RESUME
 *
 * Y(R1) = Runtime PM only; blocks PF suspend if a VF is alive
 * Y(R2) = Runtime PM only; VF does not send mailbox message, PF tears down stateless FW
 *
 *                              | PF    | VF    | Classic
 * -----------------------------|-------|-------|--------
 * -> vfs_alive                 | Y(R1) |  -    |   -
 * -> hwctx_suspend_all         |  -    |  Y    |   Y
 * -> partition_fini            |  -    | Y(R2) |   Y
 * -> teardown_fw               |  Y    |  -    |   Y
 *      -> suspend_fw           |  Y    |  -    |   Y
 * -> mailbox_fini              |  -    |  Y    |   -
 * -> async_events_fini         |  Y    |  Y    |   Y
 *    ---- power boundary ----
 * <- pci_enable + set_master   |  Y    |  Y    |   Y
 * <- fw_load                   |  Y    |  -    |   Y
 * <- mailbox_init              |  Y    |  Y    |   Y
 * <- query_fw                  |  Y    |  Y    |   Y
 *      <- restore_force_preempt|  Y    |  Y    |   Y
 * <- config_fw                 |  Y    |  -    |   Y
 *      <- calibrate_clock      |  Y    |  -    |   Y
 *      <- attach_work_buffer   |  Y    |  -    |   Y
 *      <- set_dpm_compute      |  Y    |  -    |   Y
 *      <- set_dpm_bw_busyness  |  Y    |  -    |   Y
 *      <- set_pwr_ovr_table    |  Y    |  -    |   Y
 *      <- set_dpm_cap_table    |  Y    |  -    |   Y
 * <- setup_aie                 |  -    |  Y    |   Y
 *      <- partition_init       |  -    |  Y    |   Y
 *      <- async_events_init    |  -    |  Y    |   Y
 *      <- set_power_hint       |  -    |  Y    |   Y
 *      <- restore_power_mode   |  -    |  Y    |   Y
 * <- hwctx_resume_all          |  -    |  Y    |   Y
 * <- restore VFs               |  Y    |  -    |   -
 */

static int aie4_pf_suspend(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	/* PF suspend will cleanup fw status */
	aie4_pf_hw_stop(ndev);

	XDNA_DBG(xdna, "pf suspend done");
	return 0;
}

static int aie4_pf_runtime_suspend(struct amdxdna_dev *xdna)
{
	int ret;

	ret = aie4_vfs_alive(xdna);
	if (ret)
		return ret;

	return aie4_pf_suspend(xdna);
}

static int aie4_vf_suspend(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	aie4_hwctx_suspend_all(ndev, false);
	/* when PF and VF both present, PF suspend will do cleanup for all VFs */
	aie4_mailbox_fini(ndev);
	/* Drain the pool after the mailbox is torn down, as hw stop does. */
	amdxdna_async_events_fini(&ndev->aie);

	XDNA_DBG(xdna, "vf suspend done");
	return 0;
}

static int aie4_vf_runtime_suspend(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	aie4_hwctx_suspend_all(ndev, false);
	aie4_vf_hw_stop(ndev);

	XDNA_DBG(xdna, "vf runtime suspend done");
	return 0;
}

static int aie4_classic_suspend(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));
	aie4_hwctx_suspend_all(ndev, false);
	aie4_classic_hw_stop(ndev);

	XDNA_DBG(xdna, "classic suspend done");
	return 0;
}

static int aie4_restore_sriov(struct amdxdna_dev_hdl *ndev)
{
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	int ret;

	/* restore fw status */
	if (ndev->num_vfs) {
		if (pci_num_vf(pdev) != ndev->num_vfs) {
			XDNA_ERR(xdna, "inconsistent vf number");
			return -EINVAL;
		}
		ret = aie4_create_vfs(ndev, ndev->num_vfs);
		if (ret) {
			XDNA_ERR(xdna, "create vfs failed, %d", ret);
			return ret;
		}
		XDNA_DBG(xdna, "restored num_vfs %d", ndev->num_vfs);
	}

	return 0;
}

static int aie4_pf_resume(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	ret = pci_enable_device(pdev);
	if (ret) {
		XDNA_ERR(xdna, "enable pci device failed %d", ret);
		return ret;
	}
	pci_set_master(pdev);

	ret = aie4_pf_hw_start(ndev);
	if (ret) {
		XDNA_ERR(xdna, "hw_start failed %d", ret);
		goto pci_disable;
	}

	ret = aie4_restore_sriov(ndev);
	if (ret)
		goto hw_stop;

	XDNA_DBG(xdna, "pf resume done");
	return 0;
hw_stop:
	aie4_pf_hw_stop(ndev);
pci_disable:
	pci_disable_device(pdev);
	return ret;
}

static int aie4_vf_resume(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	ret = pci_enable_device(pdev);
	if (ret) {
		XDNA_ERR(xdna, "enable pci device failed %d", ret);
		return ret;
	}
	pci_set_master(pdev);

	ret = aie4_vf_hw_start(ndev);
	if (ret) {
		XDNA_ERR(xdna, "hw_start failed %d", ret);
		goto pci_disable;
	}

	aie4_restore_ctx_restore_pool(ndev);

	ret = aie4_hwctx_resume_all(ndev);
	if (ret) {
		XDNA_ERR(xdna, "hwctx_resume failed %d", ret);
		goto hw_clear;
	}

	XDNA_DBG(xdna, "vf resume done");
	return 0;

hw_clear:
	aie4_hwctx_suspend_all(ndev, true);
	aie4_vf_hw_stop(ndev);
pci_disable:
	pci_disable_device(pdev);
	return ret;
}

static int aie4_classic_resume(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct pci_dev *pdev = to_pci_dev(xdna->ddev.dev);
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	ret = pci_enable_device(pdev);
	if (ret) {
		XDNA_ERR(xdna, "enable pci device failed %d", ret);
		return ret;
	}
	pci_set_master(pdev);

	ret = aie4_classic_hw_start(ndev);
	if (ret) {
		XDNA_ERR(xdna, "hw_start failed %d", ret);
		goto pci_disable;
	}

	aie4_restore_ctx_restore_pool(ndev);

	ret = aie4_hwctx_resume_all(ndev);
	if (ret) {
		XDNA_ERR(xdna, "hwctx_resume failed %d", ret);
		goto hw_clear;
	}

	XDNA_DBG(xdna, "classic resume done");
	return 0;
hw_clear:
	aie4_hwctx_suspend_all(ndev, true);
	aie4_classic_hw_stop(ndev);
pci_disable:
	pci_disable_device(pdev);
	return ret;
}

/*
 * AIE4 FLR (Function Level Reset) steps per device type.
 * -> reset_prepare: called before the kernel issues the PCI FLR
 * <- reset_done:    called after the kernel completes the PCI FLR
 *
 *                              | PF  | VF  | Classic
 * -----------------------------|-----|-----|--------
 * -> dpt_reset_prepare         |  Y  |  Y  |   Y
 * -> hwctx_disconnect_all      |  -  |  Y  |   Y
 * -> mailbox_fini              |  Y  |  Y  |   Y
 * -> async_events_fini         |  Y  |  Y  |   Y
 * -> fw_clear_alive            |  Y  |  Y  |   Y
 *    ---- FLR boundary ----
 * <- zero_work_buffer          |  Y  |  -  |   Y
 * <- fw_load(*)                |  Y  |  -  |   Y
 * <- mailbox_init              |  Y  |  Y  |   Y
 * <- query_fw                  |  Y  |  Y  |   Y
 *      <- restore_force_preempt|  Y  |  Y  |   Y
 * <- config_fw                 |  Y  |  -  |   Y
 *      <- calibrate_clock      |  Y  |  -  |   Y
 *      <- attach_work_buffer   |  Y  |  -  |   Y
 *      <- set_dpm_compute      |  Y  |  -  |   Y
 *      <- set_dpm_bw_busyness  |  Y  |  -  |   Y
 *      <- set_pwr_ovr_table    |  Y  |  -  |   Y
 *      <- set_dpm_cap_table    |  Y  |  -  |   Y
 * <- setup_aie                 |  -  |  Y  |   Y
 *      <- partition_init       |  -  |  Y  |   Y
 *      <- async_events_init    |  -  |  Y  |   Y
 *      <- set_power_hint       |  -  |  Y  |   Y
 *      <- restore_power_mode   |  -  |  Y  |   Y
 * <- restore_sriov             |  Y  |  -  |   -
 * <- hwctx_reconnect_all       |  -  |  Y  |   Y
 * <- dpt_reset_done            |  Y  |  Y  |   Y
 *
 * dpt_reset_prepare runs first: it sends no firmware messages, so it is
 * safe even when the firmware is unresponsive, and it releases any parked
 * watcher and stops the DPT poll timer before the rest of the teardown
 * runs. Anything the firmware logs after that snapshot is lost, but no
 * step below it sends a command, so there is nothing left to report. It
 * mirrors dpt_reset_done, which cannot move earlier because
 * amdxdna_dpt_resume_chan() re-attaches the ring over the mailbox.
 *
 * dpt_reset_done runs last and only when everything before it succeeded,
 * so a failed reset leaves the DPT channels suspended rather than active
 * on firmware that is not running.
 *
 * (*) fw_load is required but currently skipped for PF and Classic due to a
 *     firmware bug where reloading FW after FLR causes a hang; see
 *     aie4_pf_hw_restart and aie4_classic_hw_restart.
 *     Will be replaced with the full hw_start once the bug is fixed.
 */
static void aie4_pf_reset_prepare(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	/* Release parked DPT watchers and stop the poll timer; see above. */
	amdxdna_dpt_reset_prepare(xdna);

	/*
	 * PF has no hwctx. Just tear down the mailbox so no firmware
	 * messages are sent during the reset window, then clear the
	 * alive flag so reset_done can poll for FW readiness.
	 */
	aie4_mailbox_fini(ndev);
	/* Drain notification workers before the reset window. */
	amdxdna_async_events_fini(&ndev->aie);

	aie4_fw_clear_alive(xdna);
}

static void aie4_pf_reset_done(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	/*
	 * FLR only: suspend asks firmware to release the work buffer, so what it
	 * leaves behind is retained state. An FLR gives it no such chance - PMFW
	 * resets the NPU underneath it, possibly mid-DMA - so the contents are
	 * indeterminate and are cleared before firmware attaches them again.
	 */
	aie4_zero_work_buffer(ndev);

	/* PF owns firmware: must do full fw_load cycle after FLR. */
	ret = aie4_pf_hw_restart(ndev);
	if (ret)
		goto done;

	ret = aie4_restore_sriov(ndev);
	if (ret)
		goto hw_stop;

	/*
	 * Restart DPT last and only here: on any failure above the channels
	 * stay SUSPENDED, which turns a would-be watcher away with
	 * -ESHUTDOWN rather than parking it on firmware that is not running.
	 */
	ret = amdxdna_dpt_reset_done(xdna);
	if (ret)
		XDNA_WARN(xdna, "DPT restart after reset failed: %d", ret);

	XDNA_INFO(xdna, "reset done, service online");
	return;

hw_stop:
	aie4_pf_hw_stop(ndev);
done:
	XDNA_ERR(xdna, "reset failed: %d, service offline", ret);
}

static void aie4_vf_reset_prepare(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	/* Release parked DPT watchers and stop the poll timer; see above. */
	amdxdna_dpt_reset_prepare(xdna);

	aie4_hwctx_disconnect_all(ndev);
	aie4_mailbox_fini(ndev);
	/*
	 * Drain after the mailbox is torn down, so that no notification worker
	 * it queued runs into the reset window.
	 */
	amdxdna_async_events_fini(&ndev->aie);
	aie4_fw_clear_alive(xdna);
}

static void aie4_vf_reset_done(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	/* VF does not own firmware: skip fw_load, PF has already reloaded it. */
	ret = aie4_vf_hw_start(ndev);
	if (ret)
		goto done;

	ret = aie4_hwctx_reconnect_all(ndev);
	if (ret)
		goto hw_clear;

	/*
	 * Restart DPT last and only here: on any failure above the channels
	 * stay SUSPENDED, which turns a would-be watcher away with
	 * -ESHUTDOWN rather than parking it on firmware that is not running.
	 */
	ret = amdxdna_dpt_reset_done(xdna);
	if (ret)
		XDNA_WARN(xdna, "DPT restart after reset failed: %d", ret);

	XDNA_INFO(xdna, "reset done, service online");
	return;

hw_clear:
	aie4_hwctx_suspend_all(ndev, true);
	aie4_vf_hw_stop(ndev);
done:
	XDNA_ERR(xdna, "reset failed: %d, service offline", ret);
}

static void aie4_classic_reset_prepare(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	/* Release parked DPT watchers and stop the poll timer; see above. */
	amdxdna_dpt_reset_prepare(xdna);

	/*
	 * In this situation, the firmware might be not responsive, thus
	 * do NOT send and mailbox messages, just cleanup driver cached
	 * info and mark in-flight traffic for future to abort operation
	 * when reset done and system is back.
	 */
	aie4_hwctx_disconnect_all(ndev);

	aie4_mailbox_fini(ndev);

	/*
	 * Unarm and drain after the mailbox is torn down, because the teardown
	 * runs the async callback of every armed slot and each one queues a
	 * report worker. The buffers outlive the reset; the FLR clears the
	 * firmware registrations, and reset_done arms the slots again.
	 */
	amdxdna_async_events_fini(&ndev->aie);

	aie4_fw_clear_alive(xdna);
}

static void aie4_classic_reset_done(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	/* FLR only, for the reason in aie4_pf_reset_done(). */
	aie4_zero_work_buffer(ndev);

	ret = aie4_classic_hw_restart(ndev);
	if (ret)
		goto done;

	ret = aie4_hwctx_reconnect_all(ndev);
	if (ret)
		goto hw_clear;

	/*
	 * Restart DPT last and only here: on any failure above the channels
	 * stay SUSPENDED, which turns a would-be watcher away with
	 * -ESHUTDOWN rather than parking it on firmware that is not running.
	 */
	ret = amdxdna_dpt_reset_done(xdna);
	if (ret)
		XDNA_WARN(xdna, "DPT restart after reset failed: %d", ret);

	XDNA_INFO(xdna, "reset done, service online");
	return;

hw_clear:
	aie4_hwctx_suspend_all(ndev, true);
	aie4_classic_hw_stop(ndev);
done:
	XDNA_ERR(xdna, "reset failed: %d, service offline", ret);
}

static void aie4_xdna_init(struct amdxdna_dev *xdna)
{
	aie4_msg_init(xdna->dev_handle);
	amdxdna_dpt_init(&xdna->dev_handle->aie);
	amdxdna_pm_init(xdna);
}

static void aie4_xdna_fini(struct amdxdna_dev *xdna)
{
	amdxdna_pm_fini(xdna);
	amdxdna_dpt_fini(&xdna->dev_handle->aie);
}

static int aie4_pf_init(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev;
	int ret;

	ret = aie4m_pcidev_init(xdna);
	if (ret)
		return ret;

	/*
	 * aie4_select_fw() left the firmware running, so probe skips
	 * aie4_fw_load(). No driver message has reached the firmware yet, and
	 * until one does it lets aie4_fw_unload() shut it down through PSP and
	 * SMU without a SUSPEND, which a failed mailbox setup relies on.
	 */
	ndev = xdna->dev_handle;
	ret = aie4_mailbox_init(ndev);
	if (ret)
		goto fw_unload;

	/* Not fatal: without a work buffer firmware refuses hardware contexts */
	ret = aie4_alloc_work_buffer(ndev);
	if (ret)
		XDNA_WARN(xdna, "No work buffer, ret %d, hardware context creation will fail",
			  ret);

	/*
	 * The PF registers no report buffers. Under SR-IOV firmware would write
	 * the AIE tile-error backtraces of every context into them, but the PF
	 * cannot query the AIE metadata needed to decode those. Its pool still
	 * carries its firmware notifications.
	 */
	ret = amdxdna_async_events_alloc(&ndev->aie, 0);
	if (ret) {
		XDNA_ERR(xdna, "Allocate async events failed, ret %d", ret);
		goto mbox_fini;
	}

	ret = aie4_pf_hw_config(ndev);
	if (ret)
		goto mbox_fini;

	aie4_xdna_init(xdna);
	return 0;

mbox_fini:
	aie4_restart_unwind_suspend(ndev);
	aie4_mailbox_fini(ndev);
	/* Drain notification workers after the mailbox is stopped. */
	amdxdna_async_events_fini(&ndev->aie);
fw_unload:
	aie4_fw_unload(ndev);
	amdxdna_async_events_free(&ndev->aie);
	aie4_free_work_buffer(ndev);
	return ret;
}

static int aie4_vf_init(struct amdxdna_dev *xdna)
{
	int ret;

	ret = aie4m_pcidev_init(xdna);
	if (ret)
		return ret;

	/*
	 * A VF registers no report buffers, by design. Under SR-IOV firmware
	 * never writes AIE tile-error backtraces into a VF's buffers, so a VF's
	 * buffers would only ever carry the health report of a context error.
	 * The context error itself still reaches the VF as a firmware
	 * notification, which needs the pool's workqueue.
	 */
	ret = amdxdna_async_events_alloc(&xdna->dev_handle->aie, 0);
	if (ret) {
		XDNA_ERR(xdna, "Allocate async events failed, ret %d", ret);
		return ret;
	}

	ret = aie4_vf_hw_start(xdna->dev_handle);
	if (ret)
		goto free_async_events;

	aie4_xdna_init(xdna);
	return 0;

free_async_events:
	amdxdna_async_events_free(&xdna->dev_handle->aie);
	return ret;
}

static int aie4_classic_init(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev;
	int ret;

	ret = aie4m_pcidev_init(xdna);
	if (ret)
		return ret;

	/* Running firmware, no message sent yet: see aie4_pf_init() */
	ndev = xdna->dev_handle;
	ret = aie4_mailbox_init(ndev);
	if (ret)
		goto fw_unload;

	/* Not fatal: without a work buffer firmware refuses hardware contexts */
	ret = aie4_alloc_work_buffer(ndev);
	if (ret)
		XDNA_WARN(xdna, "No work buffer, ret %d, hardware context creation will fail",
			  ret);

	/*
	 * Fatal: the firmware notifications need the pool. Report buffers
	 * that cannot be allocated leave it with fewer slots instead.
	 */
	ret = amdxdna_async_events_alloc(&ndev->aie, AMDXDNA_MAX_ASYNC_EVENT_BUFS);
	if (ret) {
		XDNA_ERR(xdna, "Allocate async events failed, ret %d", ret);
		goto mbox_fini;
	}

	ret = aie4_classic_hw_config(ndev);
	if (ret)
		goto mbox_fini;

	aie4_xdna_init(xdna);
	return 0;

mbox_fini:
	aie4_restart_unwind_suspend(ndev);
	aie4_mailbox_fini(ndev);
	/* Unarm a partially-armed async pool after the mailbox is stopped. */
	amdxdna_async_events_fini(&ndev->aie);
fw_unload:
	aie4_fw_unload(ndev);
	/* Firmware is stopped; no slot buffer can be written. */
	amdxdna_async_events_free(&ndev->aie);
	aie4_free_work_buffer(ndev);
	return ret;
}

static void aie4_pf_fini(struct amdxdna_dev *xdna)
{
	int ret;

	aie4_xdna_fini(xdna);

	ret = aie4_sriov_stop(xdna->dev_handle);
	if (ret == -EPERM)
		XDNA_ERR(xdna, "VFs in passthrough - VM disruption expected");
	else if (ret)
		XDNA_ERR(xdna, "Unconfig sriov failed: %d", ret);

	aie4_pf_hw_stop(xdna->dev_handle);
	amdxdna_async_events_free(&xdna->dev_handle->aie);
	aie4_free_work_buffer(xdna->dev_handle);
}

static void aie4_vf_fini(struct amdxdna_dev *xdna)
{
	aie4_xdna_fini(xdna);
	aie4_vf_hw_stop(xdna->dev_handle);
	aie4_free_ctx_restore_pool(xdna->dev_handle);
	amdxdna_async_events_free(&xdna->dev_handle->aie);
}

static void aie4_classic_fini(struct amdxdna_dev *xdna)
{
	aie4_xdna_fini(xdna);
	aie4_classic_hw_stop(xdna->dev_handle);
	aie4_free_ctx_restore_pool(xdna->dev_handle);
	amdxdna_async_events_free(&xdna->dev_handle->aie);
	aie4_free_work_buffer(xdna->dev_handle);
}

int aie4_fw_log_init(struct amdxdna_dev *xdna, size_t size, u32 level)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	struct amdxdna_dpt *dpt;
	u32 msi_idx = 0, msi_address = 0;
	int ret;

	if (level >= AIE4_FW_LOG_LEVEL_MAX) {
		XDNA_ERR(xdna, "Invalid firmware log level: %d", level);
		return -EINVAL;
	}

	dpt = rcu_dereference_protected(xdna->fw_log.data,
					lockdep_is_held(&xdna->dev_lock));
	if (!dpt) {
		XDNA_ERR(xdna, "FW log handle not allocated");
		return -ENXIO;
	}

	ret = aie4_start_fw_log(ndev, dpt->buf, level, size, &msi_idx, &msi_address);
	if (ret) {
		if (ret != -EOPNOTSUPP)
			XDNA_ERR(xdna, "Failed to start FW log: %d", ret);
		return ret;
	}

	dpt->io_base = ndev->mbox_base;
	dpt->msi_address = msi_address & AIE4_DPT_MSI_ADDR_MASK;
	dpt->msi_idx = msi_idx;

	return 0;
}

int aie4_fw_log_config(struct amdxdna_dev *xdna, u32 level)
{
	struct aie4_msg_runtime_config_fw_log_level cfg = { .log_level = level };

	if (level == AIE4_FW_LOG_LEVEL_OFF || level >= AIE4_FW_LOG_LEVEL_MAX) {
		XDNA_ERR(xdna, "Invalid firmware log level: %d", level);
		return -EINVAL;
	}

	return aie4_set_runtime_cfg(xdna->dev_handle, AIE4_RUNTIME_CONFIG_FW_LOG_LEVEL,
				    &cfg, sizeof(cfg));
}

int aie4_fw_log_fini(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	DECLARE_AIE_MSG(aie4_msg_stop_fw_log, AIE4_MSG_OP_STOP_FW_LOG);
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(xdna, "Failed to stop FW log: %d", ret);

	return ret;
}

/* Max bytes printed per dmesg line; firmware entries are newline-delimited
 * text, so split on '\n' and cap overly long lines at this chunk size.
 */
#define AIE4_FW_LOG_CHUNK	800

void aie4_fw_log_parse(struct amdxdna_dev *xdna, char *buffer, size_t size)
{
	size_t offset = 0;

	if (!buffer || size == 0)
		return;

	while (offset < size) {
		const char *p = buffer + offset;
		size_t remaining = size - offset;
		size_t n = remaining < AIE4_FW_LOG_CHUNK ? remaining : AIE4_FW_LOG_CHUNK;
		const char *nl = memchr(p, '\n', n);

		if (nl)
			n = (size_t)(nl - p) + 1;

		XDNA_INFO(xdna, "[FW LOG] %.*s", (int)n, p);
		offset += n;
	}
}

int aie4_fw_trace_init(struct amdxdna_dev *xdna, size_t size, u32 categories)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	u32 msi_idx = 0, msi_address = 0;
	struct amdxdna_dpt *dpt;
	int ret;

	dpt = rcu_dereference_protected(xdna->fw_trace.data,
					lockdep_is_held(&xdna->dev_lock));
	if (!dpt) {
		XDNA_ERR(xdna, "FW trace handle not allocated");
		return -ENXIO;
	}

	ret = aie4_start_fw_trace(ndev, dpt->buf, size, categories, &msi_idx,
				  &msi_address);
	if (ret) {
		if (ret != -EOPNOTSUPP)
			XDNA_ERR(xdna, "Failed to start FW trace: %d", ret);
		return ret;
	}

	dpt->io_base = ndev->mbox_base;
	dpt->msi_address = msi_address & AIE4_DPT_MSI_ADDR_MASK;
	dpt->msi_idx = msi_idx;

	return 0;
}

int aie4_fw_trace_config(struct amdxdna_dev *xdna, u32 categories)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	DECLARE_AIE_MSG(aie4_msg_set_fw_trace_categories,
			AIE4_MSG_OP_SET_FW_TRACE_CATEGORIES);
	int ret;

	req.categories = categories;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(xdna,
			 "Set FW trace categories failed, ret %d status 0x%x",
			 ret, resp.status);
	return ret;
}

int aie4_fw_trace_fini(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;
	DECLARE_AIE_MSG(aie4_msg_stop_fw_trace, AIE4_MSG_OP_STOP_FW_TRACE);
	int ret;

	ret = aie4_send_mgmt_msg_wait(&ndev->aie, &msg);
	if (ret)
		XDNA_ERR(xdna, "Failed to stop FW trace: %d", ret);

	return ret;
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

static int aie4_ctx_hysteresis_get(void *data, u64 *val)
{
	struct amdxdna_dev_hdl *ndev = data;
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	u32 timeout_us;
	int ret, idx;

	if (!drm_dev_enter(&xdna->ddev, &idx))
		return -ENODEV;

	mutex_lock(&xdna->dev_lock);

	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		goto unlock;

	/*
	 * Report firmware's value but do not cache it: the cache holds what hw
	 * start and resume re-apply, which may differ from firmware's default
	 * if that best-effort SET failed.
	 */
	ret = aie4_get_ctx_hysteresis(ndev, &timeout_us);
	if (!ret)
		*val = timeout_us;

	amdxdna_pm_suspend_put(xdna);

unlock:
	mutex_unlock(&xdna->dev_lock);
	drm_dev_exit(idx);

	return ret;
}

static int aie4_ctx_hysteresis_set(void *data, u64 val)
{
	struct amdxdna_dev_hdl *ndev = data;
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret, idx;

	if (val > U32_MAX)
		return -EINVAL;

	if (!drm_dev_enter(&xdna->ddev, &idx))
		return -ENODEV;

	mutex_lock(&xdna->dev_lock);

	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		goto unlock;

	ret = aie4_set_ctx_hysteresis(ndev, (u32)val);
	if (!ret)
		ndev->ctx_switch_hysteresis_us = (u32)val;

	amdxdna_pm_suspend_put(xdna);

unlock:
	mutex_unlock(&xdna->dev_lock);
	drm_dev_exit(idx);

	return ret;
}

/* Context switch hysteresis timeout in microseconds; 0 disables hysteresis. */
DEFINE_DEBUGFS_ATTRIBUTE(aie4_ctx_hysteresis_fops, aie4_ctx_hysteresis_get,
			 aie4_ctx_hysteresis_set, "%llu\n");

static int aie4_npufw_time_get(void *data, u64 *val)
{
	struct amdxdna_dev_hdl *ndev = data;
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	u64 timestamp_ns = 0;
	int ret, idx;

	if (!drm_dev_enter(&xdna->ddev, &idx))
		return -ENODEV;

	mutex_lock(&xdna->dev_lock);

	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		goto unlock;

	ret = aie4_get_npufw_time(ndev, &timestamp_ns);

	amdxdna_pm_suspend_put(xdna);

unlock:
	mutex_unlock(&xdna->dev_lock);
	drm_dev_exit(idx);

	if (!ret)
		*val = timestamp_ns;

	return ret;
}

/* Current NPU firmware timestamp in nanoseconds (read-only). */
DEFINE_DEBUGFS_ATTRIBUTE(aie4_npufw_time_fops, aie4_npufw_time_get,
			 NULL, "%llu\n");

/*
 * DPM activity monitor parameters currently in effect in firmware (read-only).
 * Firmware reports resolved values, so a field programmed as 0 (keep default)
 * reads back as the firmware default. The compute and BW configs are
 * independent, so leave out a config this device does not support, but fail
 * the read if any supported config could not be read.
 */
static int aie4_dpm_config_show(struct seq_file *m, void *unused)
{
	struct aie4_msg_runtime_config_configure_dpm_bw bw = {};
	struct aie4_msg_runtime_config_configure_dpm dpm = {};
	struct amdxdna_dev_hdl *ndev = m->private;
	struct amdxdna_dev *xdna = ndev->aie.xdna;
	int ret, ret_dpm = -EOPNOTSUPP, ret_bw = -EOPNOTSUPP;
	int idx;

	if (!drm_dev_enter(&xdna->ddev, &idx))
		return -ENODEV;

	mutex_lock(&xdna->dev_lock);

	ret = amdxdna_pm_resume_get_locked(xdna);
	if (ret)
		goto unlock;

	if (AIE_FEATURE_ON(&ndev->aie, AIE4_CONFIGURE_DPM))
		ret_dpm = aie4_get_dpm_compute_params(ndev, &dpm);
	if (AIE_FEATURE_ON(&ndev->aie, AIE4_DPM_BW_BUSYNESS))
		ret_bw = aie4_get_dpm_bw_params(ndev, &bw);

	amdxdna_pm_suspend_put(xdna);

	if (ret_dpm && ret_dpm != -EOPNOTSUPP)
		ret = ret_dpm;
	else if (ret_bw && ret_bw != -EOPNOTSUPP)
		ret = ret_bw;
	else if (ret_dpm && ret_bw)
		ret = -EOPNOTSUPP;

unlock:
	mutex_unlock(&xdna->dev_lock);
	drm_dev_exit(idx);

	if (ret)
		return ret;

	if (!ret_dpm) {
		seq_printf(m, "active_hysteresis_ms: %u\n", dpm.active_hysteresis_ms);
		seq_printf(m, "sampling_window_ms: %u\n", dpm.sampling_window_ms);
		seq_printf(m, "up_threshold: %u\n", dpm.up_threshold);
		seq_printf(m, "down_threshold: %u\n", dpm.down_threshold);
		seq_printf(m, "compute_sys_efficiency_percent: %u\n",
			   dpm.compute_sys_efficiency_percent);
		seq_printf(m, "bw_sys_efficiency_percent: %u\n",
			   dpm.bw_sys_efficiency_percent);
	}
	if (!ret_bw) {
		seq_printf(m, "bw_high_cac_threshold: %u\n", bw.bw_high_cac_threshold);
		seq_printf(m, "bw_low_cac_threshold: %u\n", bw.bw_low_cac_threshold);
		seq_printf(m, "bw_sampling_window_ms: %u\n", bw.bw_sampling_window_ms);
	}

	return 0;
}
DEFINE_SHOW_ATTRIBUTE(aie4_dpm_config);

void aie4_debugfs_init(struct amdxdna_dev *xdna)
{
	struct amdxdna_dev_hdl *ndev = xdna->dev_handle;

	/*
	 * Submission mode only applies where the driver runs hw contexts (the
	 * VF and classic paths); the SR-IOV PF has no submission path, so do
	 * not expose the knob there.
	 * 0 - submit by user space, 1 - submit by driver (default).
	 */
	if (xdna->dev_info->ops != &aie4_pf_ops)
		debugfs_create_bool("kernel_mode_submission", 0600,
				    xdna->ddev.accel->debugfs_root,
				    &ndev->kernel_submit);

	/*
	 * Context switch hysteresis is a system-control runtime config that is
	 * only programmed on the PF/classic hw start paths, never on a VF.
	 * Only expose the knob where the driver actually applies it.
	 */
	if (!to_pci_dev(xdna->ddev.dev)->is_virtfn)
		debugfs_create_file_unsafe("ctx_switch_hysteresis_us", 0600,
					   xdna->ddev.accel->debugfs_root, ndev,
					   &aie4_ctx_hysteresis_fops);

	/*
	 * NPU firmware timestamp is fetched over the firmware mailbox, which
	 * every aie4 path (PF, VF and classic) brings up, so expose it on all
	 * of them when the firmware supports it.
	 */
	if (AIE_FEATURE_ON(&ndev->aie, AIE4_GET_NPUFW_TIME))
		debugfs_create_file_unsafe("npu_fw_time", 0400,
					   xdna->ddev.accel->debugfs_root, ndev,
					   &aie4_npufw_time_fops);

	/*
	 * The driver programs and permits the DPM runtime configs only on the
	 * PF and classic paths (see aie4_runtime_cfg_allow), so expose them
	 * there alone.
	 */
	if (xdna->dev_info->ops != &aie4_vf_ops &&
	    (AIE_FEATURE_ON(&ndev->aie, AIE4_CONFIGURE_DPM) ||
	     AIE_FEATURE_ON(&ndev->aie, AIE4_DPM_BW_BUSYNESS)))
		debugfs_create_file("dpm_config", 0400,
				    xdna->ddev.accel->debugfs_root, ndev,
				    &aie4_dpm_config_fops);
}

const struct amdxdna_dev_ops aie4_pf_ops = {
	.init			= aie4_pf_init,
	.fini			= aie4_pf_fini,
	.debugfs_init		= aie4_debugfs_init,
	.sriov_configure        = aie4_sriov_configure,
	.get_aie_info		= aie4_get_info,
	.set_aie_state		= aie4_set_state,
	.get_array		= aie4_get_array,
	.resume			= aie4_pf_resume,
	.suspend		= aie4_pf_suspend,
	.runtime_resume		= aie4_pf_resume,
	.runtime_suspend	= aie4_pf_runtime_suspend, /* additional check on VM passthrough */
	.reset_prepare		= aie4_pf_reset_prepare,
	.reset_done		= aie4_pf_reset_done,
	.register_async_event	= aie4_async_event_register,
	.handle_dev_async_event	= aie4_handle_dev_event,
};

const struct amdxdna_dev_ops aie4_vf_ops = {
	.init			= aie4_vf_init,
	.fini			= aie4_vf_fini,
	.debugfs_init		= aie4_debugfs_init,
	.hwctx_init		= aie4_hwctx_init,
	.hwctx_fini		= aie4_hwctx_fini,
	.hwctx_config		= aie4_hwctx_config,
	.mmap			= aie4_doorbell_mmap,
	.cmd_submit		= aie4_cmd_submit,
	.cmd_wait		= aie4_cmd_wait,
	.get_aie_info		= aie4_get_info,
	.set_aie_state		= aie4_set_state,
	.get_array		= aie4_get_array,
	.resume			= aie4_vf_resume,
	.suspend		= aie4_vf_suspend,
	.runtime_resume		= aie4_vf_resume,
	.runtime_suspend	= aie4_vf_runtime_suspend, /* each VF needs to clean up itself */
	.reset_prepare		= aie4_vf_reset_prepare,
	.reset_done		= aie4_vf_reset_done,
	.register_async_event	= aie4_async_event_register,
	.handle_dev_async_event	= aie4_handle_dev_event,
};

bool aie4_is_vf(struct amdxdna_dev_hdl *ndev)
{
	return ndev->aie.xdna->dev_info->ops == &aie4_vf_ops;
}

const struct amdxdna_dev_ops aie4_classic_ops = {
	.init			= aie4_classic_init,
	.fini			= aie4_classic_fini,
	.debugfs_init		= aie4_debugfs_init,
	.hwctx_init		= aie4_hwctx_init,
	.hwctx_fini		= aie4_hwctx_fini,
	.hwctx_config		= aie4_hwctx_config,
	.mmap			= aie4_doorbell_mmap,
	.cmd_submit		= aie4_cmd_submit,
	.cmd_wait		= aie4_cmd_wait,
	.get_aie_info		= aie4_get_info,
	.set_aie_state		= aie4_set_state,
	.get_array		= aie4_get_array,
	.resume			= aie4_classic_resume,
	.suspend		= aie4_classic_suspend,
	.runtime_resume		= aie4_classic_resume,
	.runtime_suspend	= aie4_classic_suspend,
	.reset_prepare		= aie4_classic_reset_prepare,
	.reset_done		= aie4_classic_reset_done,
	.register_async_event	= aie4_async_event_register,
	.handle_dev_async_event	= aie4_handle_dev_event,
};
