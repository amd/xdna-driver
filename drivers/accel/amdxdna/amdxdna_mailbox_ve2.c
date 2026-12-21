// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 *
 * VE2 management transport.
 *
 * VE2 aie2ps has no mailbox IP. This file still provides the
 * amdxdna_mailbox.h API so the shared aie4 probe path can send the same
 * opcodes it sends on npu12. A handler calls the Xilinx AIE driver and
 * completes the message locally. An opcode that is not implemented returns
 * -EOPNOTSUPP.
 *
 * Implemented here: firmware identity, CERT version, AIE geometry, the
 * partition and hardware-context opcodes, the CERT opcode timeout, and CERT
 * fault reports handed to aie4_handle_dev_event(), the CERT log and debug
 * buffers, the AIE tile register & memory access, and AIE tile errors reported
 * to the shared amdxdna_error decode as a device would. Tile register and memory
 * access goes through CERT's debug queue when enable_debug_queue is set.
 *
 * CREATE_PARTITION takes or shares an AIE column-range partition, while
 * CREATE_HW_CONTEXT creates a logical context with its own HSA queue. CERT
 * runs one such queue at a time; the per-partition scheduler switches the
 * handshake when a waiting context needs the partition. The physical AIE
 * partition id remains the shared completion index, while logical context IDs
 * route doorbells. The aie4 hooks reach this layer through
 * ve2_mbox_ring_doorbell() and ve2_mbox_attach_notify().
 */

#include <drm/drm_device.h>
#include <drm/drm_managed.h>
#include <linux/bitfield.h>
#include <linux/bitmap.h>
#include <linux/firmware.h>
#include <linux/iopoll.h>
#include <linux/ktime.h>
#include <linux/moduleparam.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

#include "trace/events/amdxdna.h"

#include "aie4.h"
#include "aie4_host_queue.h"
#include "aie4_msg_priv.h"
#include "ve2.h"
#include "amdxdna_drv.h"
#include "amdxdna_error.h"
#include "amdxdna_mailbox.h"
#include "ve2_aie.h"

#define VE2_CERT_FW			"amdnpu/release_cert_ve2.elf"
#define VE2_PROG_DATA_MEMORY_OFF	0x80000
#define VE2_CERT_VERSION_OFF		0x50
#define VE2_CERT_VERSION_SIZE		0x40
#define VE2_FW_HASH_LEN			41
#define VE2_FW_DATE_LEN			11

/* Same name every aie4 mailbox transport gives its mbox_* events. */
#define MAILBOX_NAME			"xdna_mailbox"

/* Reported to aie4 so the shared feature check accepts this CERT. */
#define VE2_HOST_QUEUE_MAJOR		1
#define VE2_HOST_QUEUE_MINOR		0

#define VE2_MAX_COLS			256

/* Partitions start and size on 4-column boundaries. */
#define VE2_PART_COL_ALIGN		4
/* AIE4_PART_AUTO_COL: no start column requested, the transport places it. */
#define VE2_PART_AUTO_COL		0xFF

/* Column field of an AIE array tile address; gives CERT its partition base. */
#define VE2_COL_SHIFT			25
#define VE2_ROW_SHIFT			20
/* Shim tile (col 0, row 0) event generate register and the CERT doorbell event. */
#define VE2_EVENT_GENERATE_REG		0x00034008
#define VE2_USER_EVENT_ID		0xB6

#define VE2_CERT_ALIVE_MAGIC		0x404C5645
#define VE2_HS_PARTITION_SIZE		GENMASK(6, 0)
#define VE2_HS_ADDR_INVALID		0xFFFFFFFF
/* CERT's handshake location in the lead shim tile's privileged memory. */
#define VE2_CERT_HANDSHAKE_OFF		0x88000
#define VE2_CERT_HSA_NOT_EMPTY		BIT(0)
#define VE2_CERT_IDLE			BIT(2)
#define VE2_CERT_CTX_SWITCH_SHARE	BIT(0)

/*
 * CERT handshake image, one per column, at the start of the uC private data
 * memory. Named fields are the only ones this driver programs or reads.
 * reserved0..reserved2 keep ctx_switch_req, cert_idle_status, host_time and
 * the debug-queue address at the offsets CERT uses. reserved3 is the rest of
 * the 0x104-byte firmware image (context save, counters, and similar state
 * this driver does not interpret). The image is allocated zeroed and copied
 * in full on every CERT restart, so a context switch clears that tail.
 */
struct ve2_cert_handshake {
	u32 mpaie_alive;
	u32 partition_base_address;
	u32 aie_info;
	u32 hsa_addr_high;
	u32 hsa_addr_low;
	u32 ctx_switch_req;
	u32 reserved0;
	u32 cert_idle_status;
	u32 reserved1;
	u32 log_addr_high;	/* CERT log buffer of this column's uC */
	u32 log_addr_low;
	u32 log_buf_size;
	u32 host_time_high;
	u32 host_time_low;
	u32 reserved2[7];
	u32 dbg_hsa_addr_high;
	u32 dbg_hsa_addr_low;
	u32 dbg_buf_addr_high;		/* CERT debug buffer of this column's uC */
	u32 dbg_buf_addr_low;
	u32 dbg_buf_size;
	u32 reserved3[5];
	u32 save_dbg_buf_offset;	/* CERT's write offset into the debug buffer */
	u32 reserved4[30];
	u32 opcode_timeout_config;	/* CERT opcode deadlock interval, ms; 0 = off */
	u32 reserved5[2];
};

static_assert(sizeof(struct ve2_cert_handshake) == 0x104);
static_assert(offsetof(struct ve2_cert_handshake, ctx_switch_req) == 0x14);
static_assert(offsetof(struct ve2_cert_handshake, cert_idle_status) == 0x1c);
static_assert(offsetof(struct ve2_cert_handshake, log_addr_high) == 0x24);
static_assert(offsetof(struct ve2_cert_handshake, host_time_high) == 0x30);
static_assert(offsetof(struct ve2_cert_handshake, dbg_hsa_addr_high) == 0x54);
static_assert(offsetof(struct ve2_cert_handshake, dbg_buf_addr_high) == 0x5c);
static_assert(offsetof(struct ve2_cert_handshake, save_dbg_buf_offset) == 0x7c);
static_assert(offsetof(struct ve2_cert_handshake, opcode_timeout_config) == 0xf8);

/* Handshake offsets of the per-uC health fields. */
#define VE2_HS_IDLE_STATUS_OFF		0x1c
#define VE2_HS_MISC_STATUS_OFF		0x20
#define VE2_HS_RESTORE_PAGE_OFF		0x40
#define VE2_HS_RESTORE_PAGE_IDX		GENMASK(14, 0)
#define VE2_HS_RESTORE_PAGE_OFFSET	GENMASK(31, 16)
#define VE2_HS_RUNLIST_READ_IDX_OFF	0x70
#define VE2_HS_VM_FW_STATE_OFF		0xa0
#define VE2_HS_VM_PAGE_OFF		0xa4
#define VE2_HS_VM_PPC_OFF		0xa8
#define VE2_HS_EXC_EAR_OFF		0xac
#define VE2_HS_EXC_ESR_OFF		0xb0
#define VE2_HS_EXC_PC_OFF		0xb4

#define VE2_APP_HEALTH_MAJOR		2
#define VE2_APP_HEALTH_MINOR		1

static bool enable_debug_queue;
module_param(enable_debug_queue, bool, 0444);
MODULE_PARM_DESC(enable_debug_queue,
		 "Access AIE tiles through the CERT debug queue (needs a debug-queue CERT)");

/*
 * CERT debug queue: a host queue CERT polls while a dtrace break() halts the
 * job, so the host can read and write tiles of the halted partition and then
 * resume it. CERT does not ring the host; it advances read_index.
 */
#define VE2_DBG_Q_ENTRIES		32
#define VE2_DBG_Q_TIMEOUT_US		(5 * USEC_PER_SEC)
#define VE2_DBG_Q_POLL_US		1000
/* CERT opcode deadlock interval while debugging, as XRT's cert_timeout_ms sets it. */
#define VE2_DBG_Q_CERT_TIMEOUT_MS	9999999U
/* Packet type, the low byte of common_header.reserved. */
#define VE2_DBG_PKT_VALID		0
#define VE2_DBG_PKT_INVALID		1
/* A tile write to this column resumes CERT from break(); the test ABI uses it. */
#define VE2_DBG_EXIT_COL		3

enum ve2_dbg_cmd {
	VE2_DBG_CMD_EXIT = 11,
	VE2_DBG_CMD_READ = 12,
	VE2_DBG_CMD_WRITE = 13,
};

struct ve2_dbg_rw_mem {
	u32 aie_addr;
	u32 length;	/* in 32-bit words */
	u32 host_addr_high;
	u32 host_addr_low;
};

struct ve2_dbg_queue {
	struct host_queue_header	hdr;
	struct host_queue_packet	pkt[VE2_DBG_Q_ENTRIES];
	u64				completion[VE2_DBG_Q_ENTRIES];
};

static_assert(sizeof(struct host_queue_header) == 0x80);

struct ve2_ctx;

struct ve2_part {
	struct mailbox			*mb;
	struct device			*aie_dev;
	struct amdxdna_dev		*xdna;
	struct ve2_ctx			*active;
	struct mutex			sched_lock; /* protects contexts and scheduler state */
	struct list_head		contexts;
	struct list_head		runq;
	struct delayed_work		sched_work;
	void				(*notify_cb)(void *data);
	void				*notify_data;
	spinlock_t			notify_lock; /* protects notify_*, aie_error */
	u32				id;
	u32				start_col;
	u32				num_col;
	u32				users;
	bool				torn_down;
	bool				switch_requested;
	bool				aie_error; /* tile errors latched, not yet reported */
};

/*
 * Logical hardware context sharing a physical AIE partition. The HSA queue
 * remains owned by aie4; the pointers registered at doorbell setup are used
 * only to verify the active queue is drained during teardown.
 */
/*
 * Firmware buffer slice of one column's uC. save_off is only used by the debug
 * buffer: CERT's write offset when it last stopped, restored on the next start.
 */
struct ve2_buf_slice {
	u64			addr;
	u32			size;
	u32			save_off;
};

struct ve2_ctx {
	struct ve2_part		*part;
	struct list_head	part_node;
	struct list_head	run_node;
	u64			hsa_addr;
	u64			*read_index;
	u64			*write_index;
	struct ve2_buf_slice	*log; /* [part->num_col], or NULL without a log buffer */
	struct ve2_buf_slice	*dbg; /* [part->num_col], or NULL without a debug buffer */
	struct amdxdna_msg_buf_hdl *dbg_q; /* CERT debug queue, or NULL */
	struct amdxdna_msg_buf_hdl *dbg_q_data; /* scratch DMA buffer for dbg_q */
	u32			id;
	bool			queued;
	bool			faulted; /* CERT fault already reported */
};

struct mailbox {
	struct amdxdna_dev		*xdna;
	struct mutex			lock; /* serializes VE2 mailbox opcodes */
	bool				dropped;
	bool				cert_ready;
	bool				dev_info_ready;
	u16				max_cols;
	struct ve2_aie_device_info	dev_info;
	u8				cert_major;
	u8				cert_minor;
	u8				cert_hotfix;
	u8				cert_build;
	char				cert_git[VE2_FW_HASH_LEN];
	char				cert_date[VE2_FW_DATE_LEN];
	struct xarray			parts; /* struct ve2_part, by AIE partition id */
	struct xarray			ctxs; /* struct ve2_ctx, by hardware context id */
	u32				cert_timeout_ms; /* from runtime config, see start_cert */
	/* See ve2_error_worker(). dev_lock protects these. */
	struct amdxdna_async_error	tile_restore;
	u32				tile_restore_ctx;
	bool				tile_restore_valid;
	DECLARE_BITMAP(used_cols, VE2_MAX_COLS);
};

struct mailbox_channel {
	struct mailbox			*mb;
	bool				started;
	void				*async_handle;
	xdna_mailbox_async_cb_t	async_cb;
};

static int ve2_reply(const struct xdna_mailbox_msg *msg, const void *resp, size_t len)
{
	if (!msg->notify_cb || !msg->handle)
		return -EINVAL;

	return msg->notify_cb(msg->handle, (void __iomem *)resp, len);
}

static void ve2_part_schedule(struct ve2_part *part);

/* AIE user_event1 callback: CERT raised its completion interrupt. */
static void ve2_part_event(u32 partition_id, void *priv)
{
	struct ve2_part *part = priv;
	unsigned long flags;

	/* part->id is the index the aie4 layer registered the cert under. */
	trace_uc_irq_handle("cert", part->id);

	spin_lock_irqsave(&part->notify_lock, flags);
	if (part->notify_cb)
		part->notify_cb(part->notify_data);
	if (!part->torn_down)
		ve2_part_schedule(part);
	spin_unlock_irqrestore(&part->notify_lock, flags);
}

/*
 * AIE error notification: the partition latched tile errors. The scheduler
 * reports them, since this runs with the AIE driver's aperture lock held.
 */
static void ve2_part_aie_error(void *priv)
{
	struct ve2_part *part = priv;
	unsigned long flags;

	spin_lock_irqsave(&part->notify_lock, flags);
	if (!part->torn_down) {
		part->aie_error = true;
		ve2_part_schedule(part);
	}
	spin_unlock_irqrestore(&part->notify_lock, flags);
}

static void ve2_part_free(struct mailbox *mb, struct ve2_part *part)
{
	unsigned long flags;

	spin_lock_irqsave(&part->notify_lock, flags);
	part->torn_down = true;
	part->notify_cb = NULL;
	part->notify_data = NULL;
	spin_unlock_irqrestore(&part->notify_lock, flags);
	cancel_delayed_work_sync(&part->sched_work);
	xa_erase(&mb->parts, part->id);
	ve2_aie_unregister_error_cb(part->aie_dev);
	ve2_aie_partition_teardown(part->aie_dev);
	ve2_aie_partition_release(part->aie_dev);
	bitmap_clear(mb->used_cols, part->start_col, part->num_col);
	mutex_destroy(&part->sched_lock);
	kfree(part);
}

static void ve2_ctx_free(struct ve2_ctx *ctx)
{
	kfree(ctx->log);
	kfree(ctx->dbg);
	amdxdna_free_msg_buff(ctx->dbg_q_data);
	amdxdna_free_msg_buff(ctx->dbg_q);
	kfree(ctx);
}

static void ve2_mbox_drop(struct mailbox *mb)
{
	struct ve2_ctx *ctx;
	struct ve2_part *part;
	unsigned long id;

	if (!mb || mb->dropped)
		return;

	mb->dropped = true;
	/*
	 * Stop every scheduler before freeing the logical contexts it may still
	 * reference through part->active or part->runq.
	 */
	xa_for_each(&mb->parts, id, part)
		ve2_part_free(mb, part);
	xa_for_each(&mb->ctxs, id, ctx) {
		xa_erase(&mb->ctxs, id);
		ve2_ctx_free(ctx);
	}
	xa_destroy(&mb->ctxs);
	xa_destroy(&mb->parts);
	mutex_destroy(&mb->lock);
}

static void ve2_mbox_drop_action(struct drm_device *ddev, void *arg)
{
	ve2_mbox_drop(arg);
}

void ve2_mbox_release(struct mailbox *mb)
{
	ve2_mbox_drop(mb);
}

static int ve2_ensure_dev_info(struct mailbox *mb)
{
	int ret;

	if (mb->dev_info_ready)
		return 0;

	ret = ve2_aie_get_device_info(&mb->dev_info);
	if (ret) {
		XDNA_ERR(mb->xdna, "AIE device info failed, ret %d", ret);
		return ret;
	}

	if (!mb->dev_info.cols || mb->dev_info.cols > VE2_MAX_COLS ||
	    !mb->dev_info.core_rows) {
		XDNA_ERR(mb->xdna, "unexpected AIE geometry cols %u core rows %u",
			 mb->dev_info.cols, mb->dev_info.core_rows);
		return -EINVAL;
	}

	mb->dev_info_ready = true;
	return 0;
}

static int ve2_load_cert(struct mailbox *mb)
{
	struct amdxdna_dev *xdna = mb->xdna;
	u8 raw[VE2_CERT_VERSION_SIZE];
	const struct firmware *fw;
	struct device *aie_dev;
	char *image;
	int ret;

	ret = request_firmware(&fw, VE2_CERT_FW, xdna->ddev.dev);
	if (ret) {
		XDNA_ERR(xdna, "request fw %s failed %d", VE2_CERT_FW, ret);
		return -ENODEV;
	}

	image = kmemdup(fw->data, fw->size, GFP_KERNEL);
	release_firmware(fw);
	if (!image)
		return -ENOMEM;

	aie_dev = ve2_aie_partition_request(0, 0, NULL, NULL, NULL);
	if (IS_ERR(aie_dev)) {
		ret = PTR_ERR(aie_dev);
		XDNA_ERR(xdna, "CERT partition request failed: %d", ret);
		goto out_image;
	}

	ret = ve2_aie_partition_initialize(aie_dev, VE2_AIE_INIT_FIRMWARE, NULL, 0);
	if (ret) {
		XDNA_ERR(xdna, "CERT partition init failed: %d", ret);
		goto out_release;
	}

	ret = ve2_aie_load_cert(aie_dev, image);
	if (ret) {
		XDNA_ERR(xdna, "CERT load failed: %d", ret);
		goto out_teardown;
	}

	ret = ve2_aie_read(aie_dev, 0, 0,
			   VE2_PROG_DATA_MEMORY_OFF + VE2_CERT_VERSION_OFF,
			   sizeof(raw), raw);
	if (ret < 0) {
		XDNA_ERR(xdna, "CERT version read failed: %d", ret);
		goto out_teardown;
	}

	mb->cert_major = raw[0];
	mb->cert_minor = raw[1];
	memcpy(mb->cert_git, raw + 2, VE2_FW_HASH_LEN);
	mb->cert_git[VE2_FW_HASH_LEN - 1] = '\0';
	memcpy(mb->cert_date, raw + 2 + VE2_FW_HASH_LEN, VE2_FW_DATE_LEN);
	mb->cert_date[VE2_FW_DATE_LEN - 1] = '\0';
	mb->cert_hotfix = raw[2 + VE2_FW_HASH_LEN + VE2_FW_DATE_LEN];
	mb->cert_build = raw[2 + VE2_FW_HASH_LEN + VE2_FW_DATE_LEN + 1];
	mb->cert_ready = true;

	XDNA_INFO(xdna, "CERT %u.%u hotfix %u build %u",
		  mb->cert_major, mb->cert_minor, mb->cert_hotfix, mb->cert_build);
	ret = 0;

out_teardown:
	ve2_aie_partition_teardown(aie_dev);
out_release:
	ve2_aie_partition_release(aie_dev);
out_image:
	kfree(image);
	return ret;
}

static int ve2_ensure_cert(struct mailbox *mb)
{
	if (mb->cert_ready)
		return 0;

	return ve2_load_cert(mb);
}

/*
 * Probe-time load, in the product driver's order: AIE geometry first, then
 * CERT. Runs before the mailbox has users, so mb->lock is not taken across the
 * CERT broadcast wait. The IDENTIFY and CERT version opcodes then answer from
 * the cached results.
 */
int ve2_mbox_load_fw(struct mailbox *mb)
{
	int ret;

	ret = ve2_ensure_dev_info(mb);
	if (ret == -ENODEV)
		return -EPROBE_DEFER;
	if (ret)
		return ret;

	return ve2_ensure_cert(mb);
}

int ve2_mbox_set_max_cols(struct mailbox *mb, u32 max_cols)
{
	int ret;

	ret = ve2_ensure_dev_info(mb);
	if (ret)
		return ret;
	if (max_cols && max_cols > mb->dev_info.cols)
		return -ERANGE;

	mb->max_cols = max_cols;
	return 0;
}

static int ve2_op_identify(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	struct aie4_msg_identify_resp resp = { };
	int ret;

	ret = ve2_ensure_cert(mb);
	if (ret)
		return ret;

	resp.status = AIE4_MSG_STATUS_SUCCESS;
	resp.fw_major = mb->cert_major;
	resp.fw_minor = mb->cert_minor;
	resp.fw_patch = mb->cert_hotfix;
	resp.fw_build = mb->cert_build;
	return ve2_reply(msg, &resp, sizeof(resp));
}

static int ve2_op_cert_version(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	struct aie4_msg_query_cert_firmware_version_resp resp = { };
	int ret;

	ret = ve2_ensure_cert(mb);
	if (ret)
		return ret;

	resp.status = AIE4_MSG_STATUS_SUCCESS;
	resp.major_version = mb->cert_major;
	resp.minor_version = mb->cert_minor;
	memcpy(resp.git_hash, mb->cert_git, sizeof(resp.git_hash));
	memcpy(resp.date, mb->cert_date, sizeof(resp.date));
	resp.hotfix = mb->cert_hotfix;
	resp.build = mb->cert_build;
	resp.host_queue_major = VE2_HOST_QUEUE_MAJOR;
	resp.host_queue_minor = VE2_HOST_QUEUE_MINOR;
	return ve2_reply(msg, &resp, sizeof(resp));
}

static int ve2_op_version(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	struct aie4_msg_aie4_version_info_resp resp = { };
	int ret;

	ret = ve2_ensure_dev_info(mb);
	if (ret)
		return ret;

	/*
	 * aie_get_device_info() has no generation field. Report success so
	 * aie4_setup_aie() can continue; column and row counts come from
	 * AIE_TILE_INFO.
	 */
	resp.status = AIE4_MSG_STATUS_SUCCESS;
	return ve2_reply(msg, &resp, sizeof(resp));
}

static int ve2_op_tile_info(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	struct aie4_msg_aie4_tile_info_resp resp = { };
	struct ve2_aie_device_info *info;
	int ret;

	ret = ve2_ensure_dev_info(mb);
	if (ret)
		return ret;

	info = &mb->dev_info;
	resp.status = AIE4_MSG_STATUS_SUCCESS;
	resp.info.size = 0x100000;
	resp.info.cols = info->cols;
	resp.info.rows = info->rows;
	resp.info.core_rows = info->core_rows;
	resp.info.mem_rows = info->mem_rows;
	resp.info.shim_rows = info->shim_rows;
	resp.info.shim_row_start = 0;
	resp.info.mem_row_start = info->shim_rows;
	resp.info.core_row_start = info->shim_rows + info->mem_rows;
	return ve2_reply(msg, &resp, sizeof(resp));
}

static bool ve2_cols_free(struct mailbox *mb, u32 start, u32 count)
{
	return find_next_bit(mb->used_cols, start + count, start) >= start + count;
}

static struct ve2_part *
ve2_find_shared_part(struct mailbox *mb, u32 start, u32 count, bool pinned)
{
	struct ve2_part *part, *best = NULL;
	unsigned long id;

	xa_for_each(&mb->parts, id, part) {
		if (part->num_col != count || (pinned && part->start_col != start))
			continue;
		if (!best || part->users < best->users)
			best = part;
	}

	return best;
}

static void ve2_part_scheduler(struct work_struct *work);

static int ve2_part_alloc(struct mailbox *mb, u32 start, u32 count,
			  struct ve2_part **out)
{
	struct ve2_part *part;
	int ret;

	part = kzalloc_obj(*part);
	if (!part)
		return -ENOMEM;

	mutex_init(&part->sched_lock);
	INIT_LIST_HEAD(&part->contexts);
	INIT_LIST_HEAD(&part->runq);
	INIT_DELAYED_WORK(&part->sched_work, ve2_part_scheduler);
	spin_lock_init(&part->notify_lock);
	part->start_col = start;
	part->num_col = count;
	part->users = 1;
	part->xdna = mb->xdna;
	part->mb = mb;
	part->aie_dev = ve2_aie_partition_request(start, count, ve2_part_event, part,
						  &part->id);
	if (IS_ERR(part->aie_dev)) {
		ret = PTR_ERR(part->aie_dev);
		XDNA_ERR(mb->xdna, "AIE partition request col %u+%u failed: %d",
			 start, count, ret);
		mutex_destroy(&part->sched_lock);
		kfree(part);
		return ret;
	}

	ret = xa_insert(&mb->parts, part->id, part, GFP_KERNEL);
	if (ret)
		goto release;

	ret = ve2_aie_register_error_cb(part->aie_dev, ve2_part_aie_error, part);
	if (ret) {
		XDNA_ERR(mb->xdna, "partition 0x%x AIE error notification failed: %d",
			 part->id, ret);
		xa_erase(&mb->parts, part->id);
		goto release;
	}

	bitmap_set(mb->used_cols, start, count);
	*out = part;
	return 0;

release:
	ve2_aie_partition_release(part->aie_dev);
	mutex_destroy(&part->sched_lock);
	kfree(part);
	return ret;
}

static int ve2_op_create_partition(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	const struct aie4_msg_create_partition_req *req = (const void *)msg->send_data;
	struct aie4_msg_create_partition_resp resp = { };
	struct ve2_part *part;
	bool pinned;
	u32 start = 0, count, cols;
	int ret;

	if (msg->send_size < sizeof(*req))
		return -EINVAL;

	ret = ve2_ensure_dev_info(mb);
	if (ret)
		return ret;

	cols = mb->max_cols ? mb->max_cols : mb->dev_info.cols;
	count = req->partition_col_count;
	if (!count || !IS_ALIGNED(count, VE2_PART_COL_ALIGN) || count > cols)
		return -EINVAL;

	pinned = req->partition_col_start != VE2_PART_AUTO_COL;
	if (!pinned) {
		for (start = 0; start + count <= cols; start += VE2_PART_COL_ALIGN) {
			if (ve2_cols_free(mb, start, count))
				break;
		}
	} else {
		start = req->partition_col_start;
		if (!IS_ALIGNED(start, VE2_PART_COL_ALIGN) || start >= cols ||
		    count > cols - start)
			return -ERANGE;
	}

	/*
	 * A pinned request shares an existing matching physical range, or creates
	 * that exact range when it is free. An automatic request takes a free
	 * range first, then shares the least-used matching partition once the
	 * array has no suitable free range.
	 */
	if (pinned) {
		part = ve2_find_shared_part(mb, start, count, pinned);
		if (part) {
			part->users++;
		} else if (ve2_cols_free(mb, start, count)) {
			ret = ve2_part_alloc(mb, start, count, &part);
			if (ret)
				return ret;
		} else {
			return -EBUSY;
		}
	} else if (start + count > cols) {
		part = ve2_find_shared_part(mb, start, count, false);
		if (!part)
			return -EBUSY;
		part->users++;
	} else {
		ret = ve2_part_alloc(mb, start, count, &part);
		if (ret)
			return ret;
	}

	resp.status = AIE4_MSG_STATUS_SUCCESS;
	resp.partition_id = part->id;
	ret = ve2_reply(msg, &resp, sizeof(resp));
	if (ret && !--part->users)
		ve2_part_free(mb, part);
	return ret;
}

static int ve2_op_destroy_partition(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	const struct aie4_msg_destroy_partition_req *req = (const void *)msg->send_data;
	struct aie4_msg_destroy_partition_resp resp = { };
	struct ve2_part *part;

	if (msg->send_size < sizeof(*req))
		return -EINVAL;

	part = xa_load(&mb->parts, req->partition_id);
	if (!part)
		return -ENOENT;

	if (!part->users)
		return -EINVAL;
	/*
	 * Each aie4 context releases its partition lease after destroying its
	 * own hardware context. Other sharers can still be live, so dropping a
	 * non-final lease must succeed rather than returning -EBUSY; aie4 does
	 * not retry a partition destroy that it regards as complete.
	 */
	if (part->users == 1 && !list_empty(&part->contexts))
		return -EBUSY;
	if (!--part->users)
		ve2_part_free(mb, part);
	resp.status = AIE4_MSG_STATUS_SUCCESS;
	return ve2_reply(msg, &resp, sizeof(resp));
}

/*
 * CERT keeps writing the debug buffer as a ring. Before the handshake is
 * rewritten, remember where it stopped so the context resumes from there when
 * it is started again.
 */
static void ve2_part_save_dbg_off(struct ve2_part *part)
{
	struct ve2_ctx *old = part->active;
	u32 col;

	if (!old || !old->dbg)
		return;

	for (col = 0; col < part->num_col; col++) {
		u32 off;

		if (ve2_aie_priv_read(part->aie_dev,
				      ((size_t)col << VE2_COL_SHIFT) + VE2_CERT_HANDSHAKE_OFF +
				      offsetof(struct ve2_cert_handshake, save_dbg_buf_offset),
				      sizeof(off), &off))
			continue;
		old->dbg[col].save_off = off;
	}
}

/*
 * Write the CERT handshake into every column of @part, then wake the lead uC.
 * Only the lead column runs the host queue of @ctx.
 */
static int ve2_part_start_cert(struct ve2_part *part, struct ve2_ctx *ctx)
{
	struct ve2_aie_handshake *hs_data;
	struct ve2_cert_handshake *hs;
	u64 host_time = ktime_get_ns();
	u32 col;
	int ret;

	ve2_part_save_dbg_off(part);

	hs = kcalloc(part->num_col, sizeof(*hs), GFP_KERNEL);
	hs_data = kcalloc(part->num_col, sizeof(*hs_data), GFP_KERNEL);
	if (!hs || !hs_data) {
		ret = -ENOMEM;
		goto out;
	}

	for (col = 0; col < part->num_col; col++) {
		hs[col].mpaie_alive = VE2_CERT_ALIVE_MAGIC;
		hs[col].partition_base_address = part->start_col << VE2_COL_SHIFT;
		hs[col].aie_info = FIELD_PREP(VE2_HS_PARTITION_SIZE, part->num_col);
		if (!col) {
			hs[col].hsa_addr_high = upper_32_bits(ctx->hsa_addr);
			hs[col].hsa_addr_low = lower_32_bits(ctx->hsa_addr);
		} else {
			hs[col].hsa_addr_high = VE2_HS_ADDR_INVALID;
			hs[col].hsa_addr_low = VE2_HS_ADDR_INVALID;
		}
		if (!col && ctx->dbg_q) {
			hs[col].dbg_hsa_addr_high = upper_32_bits(ctx->dbg_q->dma_addr);
			hs[col].dbg_hsa_addr_low = lower_32_bits(ctx->dbg_q->dma_addr);
		} else {
			hs[col].dbg_hsa_addr_high = VE2_HS_ADDR_INVALID;
			hs[col].dbg_hsa_addr_low = VE2_HS_ADDR_INVALID;
		}
		if (ctx->log) {
			hs[col].log_addr_high = upper_32_bits(ctx->log[col].addr);
			hs[col].log_addr_low = lower_32_bits(ctx->log[col].addr);
			hs[col].log_buf_size = ctx->log[col].size;
		}
		if (ctx->dbg) {
			hs[col].dbg_buf_addr_high = upper_32_bits(ctx->dbg[col].addr);
			hs[col].dbg_buf_addr_low = lower_32_bits(ctx->dbg[col].addr);
			hs[col].dbg_buf_size = ctx->dbg[col].size;
			hs[col].save_dbg_buf_offset = ctx->dbg[col].save_off;
		}
		hs[col].host_time_high = upper_32_bits(host_time);
		hs[col].host_time_low = lower_32_bits(host_time);
		hs[col].opcode_timeout_config = READ_ONCE(part->mb->cert_timeout_ms);
		/*
		 * A job halted at a dtrace break() waits for the host on purpose.
		 * CERT applies its own short default for 0, so give it a long
		 * interval instead of disabling the checker.
		 */
		if (ctx->dbg_q)
			hs[col].opcode_timeout_config = max(hs[col].opcode_timeout_config,
							    VE2_DBG_Q_CERT_TIMEOUT_MS);

		hs_data[col].addr = &hs[col];
		hs_data[col].size = sizeof(*hs);
		hs_data[col].col = col;
	}

	ret = ve2_aie_partition_initialize(part->aie_dev, VE2_AIE_INIT_RUNTIME,
					   hs_data, part->num_col);
	if (ret) {
		XDNA_ERR(part->xdna, "partition 0x%x runtime init failed: %d", part->id, ret);
		goto out;
	}

	ret = ve2_aie_partition_wake_lead_uc(part->aie_dev);
	if (ret)
		XDNA_ERR(part->xdna, "partition 0x%x lead uC wake-up failed: %d", part->id, ret);
out:
	kfree(hs_data);
	kfree(hs);
	return ret;
}

static int ve2_part_ring_locked(struct ve2_part *part)
{
	u32 event = VE2_USER_EVENT_ID;

	return ve2_aie_write(part->aie_dev, 0, 0, VE2_EVENT_GENERATE_REG,
			     sizeof(event), &event);
}

static int ve2_part_request_switch_locked(struct ve2_part *part)
{
	u32 req = 0;
	int ret;

	if (part->switch_requested)
		return 0;

	ret = ve2_aie_priv_read(part->aie_dev,
				VE2_CERT_HANDSHAKE_OFF +
				offsetof(struct ve2_cert_handshake, ctx_switch_req),
				sizeof(req), &req);
	if (ret)
		return ret;

	req |= VE2_CERT_CTX_SWITCH_SHARE;
	ret = ve2_aie_priv_write(part->aie_dev,
				 VE2_CERT_HANDSHAKE_OFF +
				 offsetof(struct ve2_cert_handshake, ctx_switch_req),
				 sizeof(req), &req);
	if (!ret)
		part->switch_requested = true;
	return ret;
}

static int ve2_part_activate_locked(struct ve2_part *part, struct ve2_ctx *ctx)
{
	int ret;

	ret = ve2_part_start_cert(part, ctx);
	if (ret)
		return ret;

	if (ctx->queued) {
		list_del_init(&ctx->run_node);
		ctx->queued = false;
	}
	part->active = ctx;
	part->switch_requested = false;
	return 0;
}

static void ve2_part_schedule(struct ve2_part *part)
{
	/*
	 * CERT can complete a short command while the previous scheduler pass
	 * is still reprogramming the partition. A plain work item drops that
	 * completion because it is already running. Delayed work with no delay
	 * is explicitly requeueable from this IRQ callback.
	 */
	mod_delayed_work(system_wq, &part->sched_work, 0);
}

/* CERT has consumed every command published for this context. */
static bool ve2_ctx_queue_drained(struct ve2_ctx *ctx)
{
	u64 ri, wi;

	if (!ctx->read_index || !ctx->write_index)
		return false;

	ri = READ_ONCE(*ctx->read_index);
	/* Order the CERT-owned read index before the driver-owned write index. */
	smp_rmb();
	wi = READ_ONCE(*ctx->write_index);
	return ri >= wi;
}

/* CERT has acknowledged a switch request or has gone idle on its own. */
static bool ve2_part_cert_yielded(struct ve2_part *part)
{
	u32 status = 0;
	int ret;

	ret = ve2_aie_priv_read(part->aie_dev,
				VE2_CERT_HANDSHAKE_OFF +
				offsetof(struct ve2_cert_handshake, cert_idle_status),
				sizeof(status), &status);
	return !ret && (status & (VE2_CERT_HSA_NOT_EMPTY | VE2_CERT_IDLE));
}

/*
 * Install @ctx's HSA queue and ring CERT. The command was published before
 * the context was queued, so reinitialization alone does not start it.
 */
static int ve2_part_dispatch_locked(struct ve2_part *part, struct ve2_ctx *ctx)
{
	int ret;

	ret = ve2_part_activate_locked(part, ctx);
	if (ret)
		return ret;

	return ve2_part_ring_locked(part);
}

static u32 ve2_hs_word(const void *hs, u32 off)
{
	return le32_to_cpup((const __le32 *)(hs + off));
}

/*
 * Fill @report from the CERT handshake of each column of @part. Caller holds
 * part->sched_lock.
 */
static void ve2_part_health_locked(struct ve2_part *part, u32 hw_ctx_id,
				   struct aie4_msg_app_health_report *report)
{
	struct ve2_cert_handshake *hs;
	u32 num_uc;
	u32 col;
	int ret;

	memset(report, 0, sizeof(*report));
	hs = kcalloc(1, sizeof(*hs), GFP_NOWAIT);
	num_uc = hs ? min_t(u32, part->num_col, AIE4_MPNPUFW_MAX_UC_COUNT) : 0;
	for (col = 0; col < num_uc; col++) {
		struct uc_health_info *uc = &report->uc_info[col];
		u32 restore;

		ret = ve2_aie_priv_read(part->aie_dev,
					((size_t)col << VE2_COL_SHIFT) + VE2_CERT_HANDSHAKE_OFF,
					sizeof(*hs), hs);
		if (ret) {
			XDNA_ERR(part->xdna, "handshake read failed col %u ret %d", col, ret);
			break;
		}

		restore = ve2_hs_word(hs, VE2_HS_RESTORE_PAGE_OFF);
		uc->uc_idx = part->start_col + col;
		uc->uc_idle_status = ve2_hs_word(hs, VE2_HS_IDLE_STATUS_OFF);
		uc->misc_status = ve2_hs_word(hs, VE2_HS_MISC_STATUS_OFF);
		uc->fw_state = ve2_hs_word(hs, VE2_HS_VM_FW_STATE_OFF);
		uc->page_idx = ve2_hs_word(hs, VE2_HS_VM_PAGE_OFF);
		uc->offset = ve2_hs_word(hs, VE2_HS_VM_PPC_OFF);
		uc->restore_page = FIELD_GET(VE2_HS_RESTORE_PAGE_IDX, restore);
		uc->restore_offset = FIELD_GET(VE2_HS_RESTORE_PAGE_OFFSET, restore);
		uc->uc_ear = ve2_hs_word(hs, VE2_HS_EXC_EAR_OFF);
		uc->uc_esr = ve2_hs_word(hs, VE2_HS_EXC_ESR_OFF);
		uc->uc_pc = ve2_hs_word(hs, VE2_HS_EXC_PC_OFF);
		if (!col)
			report->runlist_read_idx = ve2_hs_word(hs, VE2_HS_RUNLIST_READ_IDX_OFF);
	}
	kfree(hs);

	report->version = FIELD_PREP(AIE4_APP_HEALTH_MAJOR_VER, VE2_APP_HEALTH_MAJOR) |
			  FIELD_PREP(AIE4_APP_HEALTH_MINOR_VER, VE2_APP_HEALTH_MINOR);
	report->context_id = hw_ctx_id;
	report->ctx_num_uc = FIELD_PREP(AIE4_APP_HEALTH_CTX_STATUS, AIE4_CTX_STATUS_ERROR) |
			     FIELD_PREP(AIE4_APP_HEALTH_NUM_UC, col);
}

struct ve2_error_work {
	struct work_struct		work;
	struct aie_device		*aie;
	struct mailbox			*mb;
	struct aie_err_info		*report; /* AIE tile errors, or NULL */
	bool				has_ctx_err;
	struct aie4_async_ctx_error	ctx_err;
};

/*
 * Put the tile error cached for @ctx_id back as the last async error. Caller
 * holds dev_lock.
 */
static void ve2_restore_tile_error_locked(struct mailbox *mb, u32 ctx_id)
{
	if (!mb->tile_restore_valid || mb->tile_restore_ctx != ctx_id)
		return;

	to_aie_dev(mb->xdna)->last_async_err = mb->tile_restore;
	mb->tile_restore_valid = false;
}

/*
 * Runs off sched_lock: the handler takes dev_lock and destroys the context.
 *
 * The AIE tile errors are decoded as a device would report them. Resetting the
 * context then caches a KDS_EXEC context error over the tile error, which
 * userspace cannot decode as an AIE error. Put the tile error back as the last
 * async error from the context destroy, which the reset runs under dev_lock,
 * so a waiter woken by the reset cannot query the context error first.
 */
static void ve2_error_worker(struct work_struct *work)
{
	struct ve2_error_work *ew = container_of(work, struct ve2_error_work, work);
	struct amdxdna_dev *xdna = ew->aie->xdna;
	struct mailbox *mb = ew->mb;
	u32 ctx_id = ew->ctx_err.ctx_id;
	bool cached = false;

	if (ew->report)
		cached = amdxdna_aie_decode_tile_error(ew->aie, ew->report,
						       struct_size(ew->report, payload,
								   ew->report->err_cnt));
	if (cached && ew->has_ctx_err) {
		mutex_lock(&xdna->dev_lock);
		mb->tile_restore = ew->aie->last_async_err;
		mb->tile_restore_ctx = ctx_id;
		mb->tile_restore_valid = true;
		mutex_unlock(&xdna->dev_lock);
	}

	if (ew->has_ctx_err)
		aie4_handle_dev_event(ew->aie, AIE4_ASYNC_EVENT_TYPE_CTX_ERROR, &ew->ctx_err);

	if (cached && ew->has_ctx_err) {
		/*
		 * Restore unconditionally: a concurrent context destroy may
		 * have cleared tile_restore_valid before aie4_handle_dev_event()
		 * overwrote last_async_err with KDS_EXEC. The ordered error
		 * workqueue keeps tile_restore stable across this worker.
		 */
		mutex_lock(&xdna->dev_lock);
		ew->aie->last_async_err = mb->tile_restore;
		mb->tile_restore_valid = false;
		mutex_unlock(&xdna->dev_lock);
	}
	kfree(ew->report);
	kfree(ew);
}

/*
 * Queue an error report. @report, AIE tile errors, is decoded as the last async
 * error; @ctx, if given, is reported with @error_type, which resets it. Takes
 * @report, and frees it if the report cannot be queued. Returns false if it
 * could not be queued. Caller holds part->sched_lock.
 */
static bool ve2_part_post_error_locked(struct ve2_part *part, struct ve2_ctx *ctx,
				       u32 error_type, struct aie_err_info *report)
{
	struct ve2_error_work *ew;

	ew = kcalloc(1, sizeof(*ew), GFP_NOWAIT);
	if (!ew) {
		kfree(report);
		return false;
	}

	ew->aie = to_aie_dev(part->xdna);
	ew->mb = part->mb;
	ew->report = report;
	if (ctx) {
		ew->has_ctx_err = true;
		ew->ctx_err.ctx_id = ctx->id;
		ew->ctx_err.error_type = error_type;
		ve2_part_health_locked(part, ctx->id, &ew->ctx_err.app_health_report);
	}

	INIT_WORK(&ew->work, ve2_error_worker);
	if (!amdxdna_async_events_queue_work(ew->aie, &ew->work)) {
		kfree(ew->report);
		kfree(ew);
		return false;
	}
	return true;
}

#define VE2_ERROR_RETRY_MS		10

/*
 * Run the scheduler again after a delay to retry an error report that could not
 * be queued. @aie_error marks the AIE tile errors as pending again; a CERT fault
 * stays latched in misc_status and needs no flag.
 */
static void ve2_part_retry_error(struct ve2_part *part, bool aie_error)
{
	unsigned long flags;

	spin_lock_irqsave(&part->notify_lock, flags);
	if (!part->torn_down) {
		if (aie_error)
			part->aie_error = true;
		mod_delayed_work(system_wq, &part->sched_work,
				 msecs_to_jiffies(VE2_ERROR_RETRY_MS));
	}
	spin_unlock_irqrestore(&part->notify_lock, flags);
}

/*
 * Report a CERT fault latched in the lead uC's misc_status, once per context.
 * Returns true while the active context is faulted, so nothing is dispatched
 * behind it. That includes a fault whose report could not be queued, which is
 * scheduled for retry.
 */
static bool ve2_part_check_fault_locked(struct ve2_part *part)
{
	struct ve2_ctx *ctx = part->active;
	u32 misc = 0;

	if (!ctx)
		return false;
	if (ctx->faulted)
		return true;

	if (ve2_aie_priv_read(part->aie_dev, VE2_CERT_HANDSHAKE_OFF + VE2_HS_MISC_STATUS_OFF,
			      sizeof(misc), &misc) || !misc)
		return false;

	XDNA_ERR(part->xdna, "CERT fault on partition 0x%x, ctx %u, misc_status 0x%x",
		 part->id, ctx->id, misc);
	if (!ve2_part_post_error_locked(part, ctx, AIE4_ASYNC_EVENT_CTX_ERR_UC_CRITICAL_ERROR,
					NULL)) {
		XDNA_ERR(part->xdna, "cannot report CERT fault of ctx %u", ctx->id);
		ve2_part_retry_error(part, false);
		return true;
	}

	ctx->faulted = true;
	return true;
}

static_assert((u32)VE2_AIE_ERROR_MODULE_MEMORY == AIE_MEM_MOD);
static_assert((u32)VE2_AIE_ERROR_MODULE_CORE == AIE_CORE_MOD);
static_assert((u32)VE2_AIE_ERROR_MODULE_PL == AIE_PL_MOD);

static bool ve2_part_take_aie_error(struct ve2_part *part)
{
	bool pending;

	spin_lock_irq(&part->notify_lock);
	pending = part->aie_error;
	part->aie_error = false;
	spin_unlock_irq(&part->notify_lock);
	return pending;
}

/*
 * Report the tile errors latched on @part as an AIE tile error report, which
 * the error worker decodes and caches as the last async error. CERT may never
 * complete the command that ran into them, so the active context is reset as an
 * AIE failure. Returns false if recovery could not be queued and has been
 * scheduled for retry. Caller holds part->sched_lock.
 */
static bool ve2_part_report_aie_error_locked(struct ve2_part *part)
{
	struct amdxdna_dev *xdna = part->xdna;
	struct ve2_ctx *ctx = part->active;
	struct ve2_aie_errors *errs;
	struct aie_err_info *report = NULL;
	u32 i;

	errs = ve2_aie_get_errors(part->aie_dev);
	if (IS_ERR(errs)) {
		XDNA_WARN(xdna, "partition 0x%x AIE errors read failed: %ld",
			  part->id, PTR_ERR(errs));
	} else {
		report = kzalloc(struct_size(report, payload, errs->num_err), GFP_NOWAIT);
		if (!report) {
			XDNA_ERR(xdna, "cannot allocate AIE error report of partition 0x%x",
				 part->id);
		} else {
			report->err_cnt = errs->num_err;
			for (i = 0; i < errs->num_err; i++) {
				report->payload[i].row = errs->errors[i].row;
				report->payload[i].col = errs->errors[i].col;
				report->payload[i].mod_type = errs->errors[i].module;
				report->payload[i].event_id = errs->errors[i].error_id;
			}
		}
		ve2_aie_free_errors(errs);
	}

	/* A context that already faulted keeps its first report. */
	if (ctx && ctx->faulted)
		ctx = NULL;
	if (!ctx && !report)
		return true;

	if (!ve2_part_post_error_locked(part, ctx, AIE4_ASYNC_EVENT_CTX_ERR_AIE_FAILURE,
					report)) {
		XDNA_ERR(xdna, "cannot report AIE error of partition 0x%x", part->id);
		ve2_part_retry_error(part, true);
		return false;
	}

	if (ctx)
		ctx->faulted = true;
	return true;
}

static void ve2_part_scheduler(struct work_struct *work)
{
	struct delayed_work *dwork = to_delayed_work(work);
	struct ve2_part *part = container_of(dwork, struct ve2_part, sched_work);
	struct ve2_ctx *next;
	int ret;

	mutex_lock(&part->sched_lock);
	if (part->torn_down)
		goto out;
	if (ve2_part_take_aie_error(part) &&
	    !ve2_part_report_aie_error_locked(part))
		goto out;
	if (ve2_part_check_fault_locked(part) || list_empty(&part->runq))
		goto out;

	next = list_first_entry(&part->runq, struct ve2_ctx, run_node);
	/*
	 * Switch immediately only when the active context has no published
	 * command left. CERT's HSA-not-empty bit is set while a command is
	 * running, so it is a yield acknowledgment only after this scheduler
	 * has asked CERT to yield. Restarting the partition earlier aborts the
	 * running command and the host observes a zero output.
	 */
	if (!part->active || ve2_ctx_queue_drained(part->active) ||
	    (part->switch_requested && ve2_part_cert_yielded(part))) {
		XDNA_INFO(part->xdna, "dispatch VE2 context %u on partition 0x%x",
			  next->id, part->id);
		ret = ve2_part_dispatch_locked(part, next);
		if (ret)
			XDNA_ERR(part->xdna, "dispatch VE2 context %u failed: %d",
				 next->id, ret);
		goto out;
	}

	if (!part->switch_requested) {
		ret = ve2_part_request_switch_locked(part);
		if (ret) {
			XDNA_ERR(part->xdna, "request VE2 context switch failed: %d", ret);
			goto out;
		}
		ret = ve2_part_ring_locked(part);
		if (ret)
			XDNA_ERR(part->xdna, "ring VE2 context switch failed: %d", ret);
	}
out:
	mutex_unlock(&part->sched_lock);
}

/* The CERT opcode timeout applies to CERTs started after this message. */
static int ve2_op_set_runtime_cfg(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	const struct aie4_msg_set_runtime_cfg_req *req = (const void *)msg->send_data;
	struct aie4_msg_set_runtime_cfg_resp resp = { };
	u32 timeout_ms;

	if (msg->send_size < sizeof(*req))
		return -EINVAL;

	switch (req->type) {
	case AIE4_RUNTIME_CONFIG_CERT_TIMEOUT:
		memcpy(&timeout_ms, req->data, sizeof(timeout_ms));
		WRITE_ONCE(mb->cert_timeout_ms, timeout_ms);
		break;
	default:
		return -EOPNOTSUPP;
	}

	resp.status = AIE4_MSG_STATUS_SUCCESS;
	return ve2_reply(msg, &resp, sizeof(resp));
}

/*
 * Set or clear the buffer behind @slot, the log or debug buffer of @ctx. VE2
 * has one uC per column, so entry i of the request is column i of the
 * partition. CERT reads the buffer address from its handshake when it starts,
 * so the active context is restarted to pick it up, which is only safe while
 * it has no command in flight.
 */
static int ve2_ctx_set_buf(struct ve2_ctx *ctx, struct ve2_buf_slice **slot,
			   const struct aie4_msg_configure_hw_context_req *req, size_t size)
{
	struct ve2_part *part = ctx->part;
	struct ve2_buf_slice *buf = NULL;
	u32 num = FIELD_GET(AIE4_MSG_CERT_LOG_NUM, req->cert_logging.num);
	u32 i;
	int ret = 0;

	if (num > part->num_col || size < aie4_cert_log_frame_size(num))
		return -EINVAL;

	if (num) {
		buf = kcalloc(part->num_col, sizeof(*buf), GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		for (i = 0; i < num; i++) {
			buf[i].addr = req->cert_logging.info[i].paddr;
			buf[i].size = req->cert_logging.info[i].size;
		}
	}

	mutex_lock(&part->sched_lock);
	if (part->torn_down) {
		ret = -ENODEV;
	} else if (part->active == ctx && ctx->read_index && !ve2_ctx_queue_drained(ctx)) {
		ret = -EBUSY;
	} else {
		swap(*slot, buf);
		if (part->active == ctx)
			ret = ve2_part_start_cert(part, ctx);
	}
	mutex_unlock(&part->sched_lock);

	kfree(buf);
	return ret;
}

static int ve2_op_configure_hw_context(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	const struct aie4_msg_configure_hw_context_req *req = (const void *)msg->send_data;
	struct aie4_msg_configure_hw_context_resp resp = { };
	struct ve2_ctx *ctx;
	int ret;

	if (msg->send_size < sizeof(*req))
		return -EINVAL;

	ctx = xa_load(&mb->ctxs, req->hw_context_id);
	if (!ctx)
		return -ENOENT;

	switch (req->property) {
	case AIE4_CONFIGURE_HW_CONTEXT_PROPERTY_CERT_LOG_BUFFER:
		ret = ve2_ctx_set_buf(ctx, &ctx->log, req, msg->send_size);
		break;
	case AIE4_CONFIGURE_HW_CONTEXT_PROPERTY_CERT_DEBUG_BUFFER:
		ret = ve2_ctx_set_buf(ctx, &ctx->dbg, req, msg->send_size);
		break;
	default:
		return -EOPNOTSUPP;
	}
	if (ret)
		return ret;

	resp.status = AIE4_MSG_STATUS_SUCCESS;
	return ve2_reply(msg, &resp, sizeof(resp));
}

static int ve2_dbg_q_alloc(struct mailbox *mb, struct ve2_ctx *ctx)
{
	struct ve2_dbg_queue *q;
	int i;

	ctx->dbg_q = amdxdna_alloc_msg_buff(mb->xdna, sizeof(*q));
	if (IS_ERR(ctx->dbg_q)) {
		int ret = PTR_ERR(ctx->dbg_q);

		ctx->dbg_q = NULL;
		return ret;
	}

	q = ctx->dbg_q->vaddr;
	memset(q, 0, sizeof(*q));
	q->hdr.version.major = HOST_QUEUE_MAJOR_VERSION;
	q->hdr.version.minor = HOST_QUEUE_MINOR_VERSION;
	q->hdr.capacity = VE2_DBG_Q_ENTRIES;
	q->hdr.data_address = ctx->dbg_q->dma_addr + offsetof(struct ve2_dbg_queue, pkt);
	for (i = 0; i < VE2_DBG_Q_ENTRIES; i++)
		q->pkt[i].pkt_header.common_header.reserved = VE2_DBG_PKT_INVALID;
	return 0;
}

/*
 * Run one command on @ctx's debug queue and wait for CERT to consume it. CERT
 * services the queue only while a dtrace break() halts the job. Commands are
 * serialized by mb->lock, so the queue holds at most one at a time.
 */
static int ve2_dbg_q_submit(struct mailbox *mb, struct ve2_ctx *ctx, enum ve2_dbg_cmd cmd,
			    u32 aie_addr, dma_addr_t data, u32 size)
{
	struct ve2_dbg_queue *q = ctx->dbg_q->vaddr;
	struct host_queue_packet *pkt;
	struct ve2_dbg_rw_mem *rw;
	u64 wi = q->hdr.write_index;
	u32 slot = wi & (VE2_DBG_Q_ENTRIES - 1);
	u64 ri;
	int ret;

	pkt = &q->pkt[slot];
	memset(pkt, 0, sizeof(*pkt));
	pkt->pkt_header.common_header.opcode = cmd;
	pkt->pkt_header.common_header.chain_flag = CHAIN_FLG_LAST_CMD;
	pkt->pkt_header.common_header.count = sizeof(*rw);
	pkt->pkt_header.completion_signal = ctx->dbg_q->dma_addr +
		offsetof(struct ve2_dbg_queue, completion) + slot * sizeof(u64);
	rw = (struct ve2_dbg_rw_mem *)pkt->data;
	rw->aie_addr = aie_addr;
	rw->length = size / sizeof(u32);
	rw->host_addr_high = upper_32_bits(data);
	rw->host_addr_low = lower_32_bits(data);
	pkt->pkt_header.common_header.reserved = VE2_DBG_PKT_VALID;

	/* Publish the packet before the write index CERT polls. */
	dma_wmb();
	WRITE_ONCE(q->hdr.write_index, wi + 1);

	ret = read_poll_timeout(READ_ONCE, ri, ri > wi, VE2_DBG_Q_POLL_US,
				VE2_DBG_Q_TIMEOUT_US, false, q->hdr.read_index);
	/* Order the read index before the data CERT wrote. */
	dma_rmb();
	pkt->pkt_header.common_header.reserved = VE2_DBG_PKT_INVALID;
	if (ret)
		XDNA_ERR(mb->xdna,
			 "VE2 context %u debug queue cmd %u timed out, is CERT at break()?",
			 ctx->id, cmd);
	return ret;
}

/* Tile access through CERT's debug queue. Caller holds part->sched_lock. */
static int ve2_dbg_q_tile_rw(struct mailbox *mb, struct ve2_ctx *ctx, bool is_read, u8 row,
			     u8 col, u32 offset, void *buf, u32 size)
{
	struct ve2_dbg_queue *q = ctx->dbg_q->vaddr;
	struct amdxdna_msg_buf_hdl *data;
	enum ve2_dbg_cmd cmd;
	u32 aie_addr;
	int ret;

	if (!size || !IS_ALIGNED(size, sizeof(u32)))
		return -EINVAL;

	if (offset >= BIT(VE2_ROW_SHIFT) || size > BIT(VE2_ROW_SHIFT) - offset)
		return -EINVAL;

	/* Refuse new commands while a timed-out one is still unconsumed by CERT. */
	if (READ_ONCE(q->hdr.read_index) != q->hdr.write_index)
		return -EBUSY;

	if (!ctx->dbg_q_data || ctx->dbg_q_data->size < size) {
		data = amdxdna_alloc_msg_buff(mb->xdna, size);
		if (IS_ERR(data))
			return PTR_ERR(data);
		amdxdna_free_msg_buff(ctx->dbg_q_data);
		ctx->dbg_q_data = data;
	}
	data = ctx->dbg_q_data;

	aie_addr = offset + ((u32)col << VE2_COL_SHIFT) + ((u32)row << VE2_ROW_SHIFT);
	if (is_read) {
		cmd = VE2_DBG_CMD_READ;
	} else if (col == VE2_DBG_EXIT_COL) {
		cmd = VE2_DBG_CMD_EXIT;
	} else {
		cmd = VE2_DBG_CMD_WRITE;
		memcpy(data->vaddr, buf, size);
	}

	ret = ve2_dbg_q_submit(mb, ctx, cmd, aie_addr, data->dma_addr, size);
	if (!ret && is_read)
		memcpy(buf, data->vaddr, size);

	return ret;
}

static int ve2_op_create_hw_context(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	const struct aie4_msg_create_hw_context_req *req = (const void *)msg->send_data;
	struct aie4_msg_create_hw_context_resp resp = { };
	struct ve2_part *part;
	struct ve2_ctx *ctx;
	u32 id;
	u64 hsa_addr;
	int ret;

	if (msg->send_size < sizeof(*req))
		return -EINVAL;

	part = xa_load(&mb->parts, req->partition_id);
	if (!part)
		return -ENOENT;

	hsa_addr = ((u64)req->hsa_addr_high << 32) | req->hsa_addr_low;
	if (!hsa_addr)
		return -EINVAL;

	ctx = kzalloc_obj(*ctx);
	if (!ctx)
		return -ENOMEM;
	INIT_LIST_HEAD(&ctx->part_node);
	INIT_LIST_HEAD(&ctx->run_node);
	ctx->part = part;
	ctx->hsa_addr = hsa_addr;
	if (enable_debug_queue) {
		ret = ve2_dbg_q_alloc(mb, ctx);
		if (ret) {
			kfree(ctx);
			return ret;
		}
	}
	ret = xa_alloc(&mb->ctxs, &id, ctx, XA_LIMIT(1, U32_MAX), GFP_KERNEL);
	if (ret) {
		ve2_ctx_free(ctx);
		return ret;
	}
	ctx->id = id;

	mutex_lock(&part->sched_lock);
	list_add_tail(&ctx->part_node, &part->contexts);
	if (!part->active)
		ret = ve2_part_activate_locked(part, ctx);
	if (ret)
		list_del_init(&ctx->part_node);
	mutex_unlock(&part->sched_lock);
	if (ret) {
		xa_erase(&mb->ctxs, ctx->id);
		ve2_ctx_free(ctx);
		return ret;
	}

	resp.status = AIE4_MSG_STATUS_SUCCESS;
	resp.hw_context_id = ctx->id;
	resp.job_complete_msix_idx = part->id;
	ret = ve2_reply(msg, &resp, sizeof(resp));
	if (ret) {
		mutex_lock(&part->sched_lock);
		if (part->active == ctx)
			part->active = NULL;
		list_del(&ctx->part_node);
		mutex_unlock(&part->sched_lock);
		xa_erase(&mb->ctxs, ctx->id);
		ve2_ctx_free(ctx);
	}
	return ret;
}

static int ve2_op_destroy_hw_context(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	const struct aie4_msg_destroy_hw_context_req *req = (const void *)msg->send_data;
	struct aie4_msg_destroy_hw_context_resp resp = { };
	struct ve2_ctx *ctx, *next = NULL;
	struct ve2_part *part;
	int ret = 0;

	if (msg->send_size < sizeof(*req))
		return -EINVAL;

	ctx = xa_load(&mb->ctxs, req->hw_context_id);
	if (!ctx)
		return -ENOENT;
	part = ctx->part;

	mutex_lock(&part->sched_lock);
	if (ctx->queued) {
		list_del_init(&ctx->run_node);
		ctx->queued = false;
	}
	if (part->active == ctx) {
		part->active = NULL;
		if (!list_empty(&part->runq))
			next = list_first_entry(&part->runq, struct ve2_ctx, run_node);
		if (next)
			ret = ve2_part_dispatch_locked(part, next);
	}
	list_del(&ctx->part_node);
	mutex_unlock(&part->sched_lock);
	if (ret)
		return ret;

	xa_erase(&mb->ctxs, ctx->id);
	/* The reset of a context that reported an AIE tile error destroys it here. */
	ve2_restore_tile_error_locked(mb, ctx->id);
	ve2_ctx_free(ctx);
	resp.status = AIE4_MSG_STATUS_SUCCESS;
	return ve2_reply(msg, &resp, sizeof(resp));
}

/* aie4 completion hook: route @index's CERT interrupt to @cb. */
int ve2_mbox_attach_notify(struct mailbox *mb, u32 index, void (*cb)(void *data),
			   void *data)
{
	struct ve2_part *part;
	int ret = 0;

	mutex_lock(&mb->lock);
	part = xa_load(&mb->parts, index);
	if (part) {
		spin_lock_irq(&part->notify_lock);
		part->notify_cb = cb;
		part->notify_data = data;
		spin_unlock_irq(&part->notify_lock);
	} else {
		ret = -ENOENT;
	}
	mutex_unlock(&mb->lock);
	return ret;
}

/* On return, @index's callback is no longer running and will not run again. */
void ve2_mbox_detach_notify(struct mailbox *mb, u32 index)
{
	struct ve2_part *part;

	mutex_lock(&mb->lock);
	part = xa_load(&mb->parts, index);
	if (part) {
		spin_lock_irq(&part->notify_lock);
		part->notify_cb = NULL;
		part->notify_data = NULL;
		spin_unlock_irq(&part->notify_lock);
	}
	mutex_unlock(&mb->lock);
}

int ve2_mbox_bind_ctx(struct mailbox *mb, u32 hw_ctx_id, u64 *read_index,
		      u64 *write_index)
{
	struct ve2_ctx *ctx;
	struct ve2_part *part;
	int ret = 0;

	if (!read_index || !write_index)
		return -EINVAL;

	mutex_lock(&mb->lock);
	ctx = xa_load(&mb->ctxs, hw_ctx_id);
	if (!ctx) {
		ret = -ENOENT;
		goto out_mbox;
	}

	part = ctx->part;
	mutex_lock(&part->sched_lock);
	if (part->torn_down) {
		ret = -ENODEV;
	} else {
		ctx->read_index = read_index;
		ctx->write_index = write_index;
	}
	mutex_unlock(&part->sched_lock);
out_mbox:
	mutex_unlock(&mb->lock);
	return ret;
}

/*
 * aie4 doorbell hook: an active context can ring CERT directly. A context
 * sharing the partition is queued, asks CERT to yield, and is started by the
 * per-partition worker after CERT reports idle.
 */
int ve2_mbox_ring_doorbell(struct mailbox *mb, u32 hw_ctx_id)
{
	struct ve2_ctx *ctx;
	struct ve2_part *part;
	int ret;

	mutex_lock(&mb->lock);
	ctx = xa_load(&mb->ctxs, hw_ctx_id);
	if (!ctx) {
		ret = -ENOENT;
		goto out_mbox;
	}

	part = ctx->part;
	mutex_lock(&part->sched_lock);
	if (part->torn_down || !ctx->read_index) {
		ret = -ENODEV;
	} else if (part->active == ctx) {
		ret = ve2_part_ring_locked(part);
	} else {
		if (!ctx->queued) {
			list_add_tail(&ctx->run_node, &part->runq);
			ctx->queued = true;
		}
		ve2_part_schedule(part);
		ret = 0;
	}
	mutex_unlock(&part->sched_lock);
out_mbox:
	mutex_unlock(&mb->lock);
	return ret < 0 ? ret : 0;
}

struct mailbox *xdnam_mailbox_create(struct drm_device *ddev,
				     const struct xdna_mailbox_res *res)
{
	struct mailbox *mb;
	int ret;

	mb = drmm_kzalloc(ddev, sizeof(*mb), GFP_KERNEL);
	if (!mb)
		return ERR_PTR(-ENOMEM);

	mb->xdna = to_xdna_dev(ddev);
	mutex_init(&mb->lock);
	xa_init(&mb->parts);
	xa_init_flags(&mb->ctxs, XA_FLAGS_ALLOC);

	ret = drmm_add_action_or_reset(ddev, ve2_mbox_drop_action, mb);
	if (ret)
		return ERR_PTR(ret);

	return mb;
}

struct mailbox_channel *xdna_mailbox_alloc_channel(struct mailbox *mb)
{
	struct mailbox_channel *chann;

	chann = kzalloc_obj(*chann);
	if (!chann)
		return NULL;

	chann->mb = mb;
	return chann;
}

int xdna_mailbox_start_channel(struct mailbox_channel *mb_chann,
			       const struct xdna_mailbox_chann_res *x2i,
			       const struct xdna_mailbox_chann_res *i2x,
			       u32 xdna_mailbox_intr_reg, int mb_irq, u32 n_msg)
{
	if (!mb_chann)
		return -EINVAL;

	mb_chann->started = true;
	return 0;
}

void xdna_mailbox_set_async_cb(struct mailbox_channel *mailbox_chann,
			       void *async_handle, xdna_mailbox_async_cb_t async_cb)
{
	if (!mailbox_chann)
		return;

	mailbox_chann->async_handle = async_handle;
	mailbox_chann->async_cb = async_cb;
}

void xdna_mailbox_free_channel(struct mailbox_channel *mailbox_chann)
{
	kfree(mailbox_chann);
}

void xdna_mailbox_stop_channel(struct mailbox_channel *mailbox_chann)
{
	if (mailbox_chann)
		mailbox_chann->started = false;
}

void xdna_mailbox_drain_channel(struct mailbox_channel *mailbox_chann)
{
}

/*
 * Read or write AIE tile registers or memory of @hw_ctx_id's partition. The
 * context must be the one running on it, since a shared partition holds the
 * state of whichever context CERT runs. Caller holds mb->lock.
 */
static int ve2_tile_rw_locked(struct mailbox *mb, u32 hw_ctx_id, bool is_read, u8 row,
			      u8 col, u32 offset, void *buf, u32 size)
{
	struct ve2_part *part;
	struct ve2_ctx *ctx;
	int ret;

	ctx = xa_load(&mb->ctxs, hw_ctx_id);
	if (!ctx)
		return -ENOENT;

	part = ctx->part;
	if (col >= part->num_col)
		return -EINVAL;

	mutex_lock(&part->sched_lock);
	if (part->torn_down)
		ret = -ENODEV;
	else if (part->active != ctx)
		ret = -EBUSY;
	else if (ctx->dbg_q)
		ret = ve2_dbg_q_tile_rw(mb, ctx, is_read, row, col, offset, buf, size);
	else if (is_read)
		ret = ve2_aie_read(part->aie_dev, col, row, offset, size, buf);
	else
		ret = ve2_aie_write(part->aie_dev, col, row, offset, size, buf);
	mutex_unlock(&part->sched_lock);

	return ret < 0 ? ret : 0;
}

static int ve2_op_rw_access(struct mailbox *mb, const struct xdna_mailbox_msg *msg)
{
	const struct aie4_msg_aie4_debug_access_req *req = (const void *)msg->send_data;
	struct aie4_msg_aie4_debug_access_resp resp = { };
	u32 val = 0;
	int ret;

	if (msg->send_size < sizeof(*req))
		return -EINVAL;

	switch (req->opcode) {
	case AIE4_ACCESS_TYPE_REG_READ:
		ret = ve2_tile_rw_locked(mb, req->context_id, true, req->row, req->col,
					 req->reg_access.reg_addr, &val, sizeof(val));
		resp.reg_rval = val;
		break;
	case AIE4_ACCESS_TYPE_REG_WRITE:
		val = req->reg_access.reg_wval;
		ret = ve2_tile_rw_locked(mb, req->context_id, false, req->row, req->col,
					 req->reg_access.reg_addr, &val, sizeof(val));
		break;
	case AIE4_ACCESS_TYPE_MEM_READ:
	case AIE4_ACCESS_TYPE_MEM_WRITE:
		if (!req->mem_access.buffer_addr || !req->mem_access.mem_size ||
		    req->mem_access.buffer_size < req->mem_access.mem_size)
			return -EINVAL;
		ret = ve2_tile_rw_locked(mb, req->context_id,
					 req->opcode == AIE4_ACCESS_TYPE_MEM_READ,
					 req->row, req->col, req->mem_access.mem_addr,
					 (void *)(uintptr_t)req->mem_access.buffer_addr,
					 req->mem_access.mem_size);
		break;
	default:
		return -EOPNOTSUPP;
	}
	if (ret)
		return ret;

	resp.status = AIE4_MSG_STATUS_SUCCESS;
	return ve2_reply(msg, &resp, sizeof(resp));
}

bool xdna_mailbox_channel_alive(struct mailbox_channel *mb_chann)
{
	return mb_chann && mb_chann->started;
}

int xdna_mailbox_send_msg(struct mailbox_channel *mailbox_chann,
			  const struct xdna_mailbox_msg *msg)
{
	struct mailbox *mb;
	int ret;

	if (!mailbox_chann || !mailbox_chann->started || !msg)
		return -EINVAL;

	mb = mailbox_chann->mb;
	mutex_lock(&mb->lock);
	/*
	 * Messages are handled inline and carry no id, so tail and head are
	 * both reported with id 0 and always pair up under mb->lock.  The
	 * channel/irq argument is 0 as there is no mailbox interrupt.
	 */
	trace_mbox_set_tail(MAILBOX_NAME, 0, msg->opcode, 0);
	switch (msg->opcode) {
	case AIE4_MSG_OP_IDENTIFY:
		ret = ve2_op_identify(mb, msg);
		break;
	case AIE4_MSG_OP_QUERY_CERT_FIRMWARE_VERSION:
		ret = ve2_op_cert_version(mb, msg);
		break;
	case AIE4_MSG_OP_AIE_VERSION_INFO:
		ret = ve2_op_version(mb, msg);
		break;
	case AIE4_MSG_OP_AIE_TILE_INFO:
		ret = ve2_op_tile_info(mb, msg);
		break;
	case AIE4_MSG_OP_CREATE_PARTITION:
		ret = ve2_op_create_partition(mb, msg);
		break;
	case AIE4_MSG_OP_DESTROY_PARTITION:
		ret = ve2_op_destroy_partition(mb, msg);
		break;
	case AIE4_MSG_OP_SET_RUNTIME_CONFIG:
		ret = ve2_op_set_runtime_cfg(mb, msg);
		break;
	case AIE4_MSG_OP_CREATE_HW_CONTEXT:
		ret = ve2_op_create_hw_context(mb, msg);
		break;
	case AIE4_MSG_OP_DESTROY_HW_CONTEXT:
		ret = ve2_op_destroy_hw_context(mb, msg);
		break;
	case AIE4_MSG_OP_CONFIGURE_HW_CONTEXT:
		ret = ve2_op_configure_hw_context(mb, msg);
		break;
	case AIE4_MSG_OP_AIE_RW_ACCESS:
		ret = ve2_op_rw_access(mb, msg);
		break;
	default:
		XDNA_DBG(mb->xdna, "VE2 opcode 0x%x is not implemented", msg->opcode);
		ret = -EOPNOTSUPP;
		break;
	}
	trace_mbox_set_head(MAILBOX_NAME, 0, msg->opcode, 0);
	mutex_unlock(&mb->lock);
	return ret;
}
