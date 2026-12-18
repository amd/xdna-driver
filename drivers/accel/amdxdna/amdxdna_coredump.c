// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 */

#include "drm/amdxdna_accel.h"
#include <drm/drm_cache.h>
#include <drm/drm_print.h>
#include <linux/errno.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "aie.h"
#include "amdxdna_coredump.h"
#include "amdxdna_ctx.h"
#include "amdxdna_drv.h"

static const size_t coredump_data_chunk_size = SZ_1M;

struct amdxdna_coredump_walk_arg {
	struct amdxdna_hwctx_key	key;

	struct amdxdna_drm_get_array	*args;
	u8 __user			*buf;
	size_t				buf_size;
};

/* amdxdna_hwctx_match() casts the walk arg to struct amdxdna_hwctx_key. */
static_assert(offsetof(struct amdxdna_coredump_walk_arg, key) == 0,
	      "key must be the first member for amdxdna_hwctx_match()");

/* Number of chunks, one per tile, that a core dump of @hwctx takes. */
static u32 amdxdna_coredump_num_bufs(struct amdxdna_hwctx *hwctx)
{
	struct aie_device *aie = to_aie_dev(hwctx->client->xdna);
	u32 orig_col = hwctx->num_col - hwctx->num_unused_col;

	return aie->metadata.rows * orig_col;
}

static size_t amdxdna_coredump_total_buf_size(struct amdxdna_hwctx *hwctx)
{
	return amdxdna_coredump_num_bufs(hwctx) * coredump_data_chunk_size;
}

/*
 * DMA buffers firmware writes a core dump into: a list of chunks, and one
 * chunk per tile. While auto coredump is on, the device keeps a set big
 * enough for its widest context, so that recovery can capture a dump without
 * allocating memory before it destroys the context: memory reclaim could run
 * the MMU notifier, which may wait for the jobs of that context.
 */
struct amdxdna_coredump_buf {
	struct amdxdna_msg_buf_hdl	*list_hdl;
	struct amdxdna_msg_buf_hdl	**data_hdls;
	u32				num_bufs;
};

static void amdxdna_coredump_buf_free(struct amdxdna_coredump_buf *cbuf)
{
	u32 i;

	if (!cbuf)
		return;

	if (cbuf->data_hdls) {
		for (i = 0; i < cbuf->num_bufs; i++)
			amdxdna_free_msg_buff(cbuf->data_hdls[i]);
	}
	kfree(cbuf->data_hdls);
	amdxdna_free_msg_buff(cbuf->list_hdl);
	kfree(cbuf);
}

static struct amdxdna_coredump_buf *
amdxdna_coredump_buf_alloc(struct amdxdna_dev *xdna, u32 num_bufs)
{
	struct amdxdna_coredump_buf_entry *buf_list;
	struct amdxdna_coredump_buf *cbuf;
	int ret;
	u32 i;

	cbuf = kzalloc_obj(*cbuf);
	if (!cbuf)
		return ERR_PTR(-ENOMEM);

	cbuf->num_bufs = num_bufs;
	cbuf->list_hdl = amdxdna_alloc_msg_buff(xdna, num_bufs * sizeof(*buf_list));
	if (IS_ERR(cbuf->list_hdl)) {
		ret = PTR_ERR(cbuf->list_hdl);
		cbuf->list_hdl = NULL;
		XDNA_ERR(xdna, "Failed to allocate buffer list: %d", ret);
		goto free;
	}

	buf_list = to_cpu_addr(cbuf->list_hdl, 0);
	memset(buf_list, 0, to_buf_size(cbuf->list_hdl));

	cbuf->data_hdls = kzalloc_objs(*cbuf->data_hdls, num_bufs);
	if (!cbuf->data_hdls) {
		ret = -ENOMEM;
		goto free;
	}

	for (i = 0; i < num_bufs; i++) {
		cbuf->data_hdls[i] = amdxdna_alloc_msg_buff(xdna, coredump_data_chunk_size);
		if (IS_ERR(cbuf->data_hdls[i])) {
			ret = PTR_ERR(cbuf->data_hdls[i]);
			cbuf->data_hdls[i] = NULL;
			XDNA_ERR(xdna, "Failed to allocate data buffer %d: %d", i, ret);
			goto free;
		}

		buf_list[i].buf_addr = to_dma_addr(cbuf->data_hdls[i], 0);
		buf_list[i].buf_size = coredump_data_chunk_size;
	}
	amdxdna_cache_flush(buf_list, to_buf_size(cbuf->list_hdl));

	return cbuf;

free:
	amdxdna_coredump_buf_free(cbuf);
	return ERR_PTR(ret);
}

/* Have firmware dump @hwctx into @cbuf. Allocates no memory. */
static int amdxdna_coredump_buf_fill(struct amdxdna_hwctx *hwctx,
				     struct amdxdna_coredump_buf *cbuf)
{
	u32 num_bufs = amdxdna_coredump_num_bufs(hwctx);
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct aie_device *aie = to_aie_dev(xdna);
	int ret;
	u32 i;

	if (!aie->msg_ops.get_coredump)
		return -EOPNOTSUPP;
	if (WARN_ON(num_bufs > cbuf->num_bufs))
		return -EINVAL;

	for (i = 0; i < num_bufs; i++) {
		memset(to_cpu_addr(cbuf->data_hdls[i], 0), 0, to_buf_size(cbuf->data_hdls[i]));
		amdxdna_cache_flush(to_cpu_addr(cbuf->data_hdls[i], 0),
				    to_buf_size(cbuf->data_hdls[i]));
	}

	ret = aie->msg_ops.get_coredump(hwctx, cbuf->list_hdl, num_bufs);
	if (ret)
		XDNA_ERR(xdna, "Failed to get coredump from firmware: %d", ret);
	return ret;
}

/*
 * Make the device's buffers firmware dumps into hold @num_bufs chunks,
 * replacing them with a bigger set if they are smaller. dev_lock serializes
 * the callers. The new set is allocated and the old one freed outside
 * coredump_lock, which a capture holds while it uses the set.
 */
static int amdxdna_coredump_buf_fit(struct amdxdna_dev *xdna, u32 num_bufs)
{
	struct amdxdna_coredump_buf *cbuf;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	if (xdna->coredump_buf && xdna->coredump_buf->num_bufs >= num_bufs)
		return 0;

	cbuf = amdxdna_coredump_buf_alloc(xdna, num_bufs);
	if (IS_ERR(cbuf))
		return PTR_ERR(cbuf);

	scoped_guard(mutex, &xdna->coredump_lock)
		swap(xdna->coredump_buf, cbuf);
	amdxdna_coredump_buf_free(cbuf);
	return 0;
}

/*
 * Give @hwctx a buffer to save a core dump in. Called for every context when
 * auto coredump is turned on, and for a context created while it is on.
 * Allocates nothing if firmware cannot dump a context.
 */
int amdxdna_coredump_prepare(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct aie_device *aie = to_aie_dev(xdna);

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	if (!aie->msg_ops.get_coredump)
		return 0;

	if (!hwctx->coredump) {
		char *dump = kvmalloc(amdxdna_coredump_total_buf_size(hwctx), GFP_KERNEL);

		if (!dump)
			return -ENOMEM;

		scoped_guard(mutex, &xdna->coredump_lock) {
			hwctx->coredump = dump;
			hwctx->coredump_pending = false;
		}
	}

	/*
	 * Recovery has firmware dump into the device's buffers, so they must
	 * hold a dump of every context; a new one may be the widest yet.
	 */
	return amdxdna_coredump_buf_fit(xdna, amdxdna_coredump_num_bufs(hwctx));
}

/* Free the core dump buffer of @hwctx, with a dump not read yet. */
void amdxdna_coredump_release(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	char *dump;

	scoped_guard(mutex, &xdna->coredump_lock) {
		dump = hwctx->coredump;
		hwctx->coredump = NULL;
		hwctx->coredump_pending = false;
	}
	kvfree(dump);
}

static int amdxdna_coredump_capture_locked(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_coredump_buf *cbuf = xdna->coredump_buf;
	u32 i, num_bufs;
	int ret;

	lockdep_assert_held(&xdna->coredump_lock);

	if (!cbuf || !hwctx->coredump)
		return -ENOBUFS;

	ret = amdxdna_coredump_buf_fill(hwctx, cbuf);
	if (ret)
		return ret;

	num_bufs = amdxdna_coredump_num_bufs(hwctx);
	for (i = 0; i < num_bufs; i++)
		memcpy(hwctx->coredump + i * coredump_data_chunk_size,
		       to_cpu_addr(cbuf->data_hdls[i], 0), coredump_data_chunk_size);
	hwctx->coredump_pending = true;
	return 0;
}

/*
 * Capture a core dump of @hwctx for context recovery and save it in the
 * context, replacing a dump not read yet; if the capture fails, that dump is
 * kept. Firmware can only dump a context that still exists, so recovery
 * calls this before it destroys the context. It allocates no memory, and
 * fails while auto coredump is off.
 */
int amdxdna_coredump_capture(struct amdxdna_hwctx *hwctx)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct aie_device *aie = to_aie_dev(xdna);

	if (!aie->msg_ops.get_coredump)
		return -EOPNOTSUPP;

	guard(mutex)(&xdna->coredump_lock);
	return amdxdna_coredump_capture_locked(hwctx);
}

/* True if @hwctx holds a core dump recovery captured that was not read yet. */
bool amdxdna_coredump_pending(struct amdxdna_hwctx *hwctx)
{
	guard(mutex)(&hwctx->client->xdna->coredump_lock);
	return hwctx->coredump_pending;
}

static int amdxdna_coredump_buf_to_user(struct amdxdna_hwctx *hwctx,
					struct amdxdna_coredump_buf *cbuf, u8 __user *buf)
{
	u32 i, num_bufs = amdxdna_coredump_num_bufs(hwctx);

	for (i = 0; i < num_bufs; i++, buf += coredump_data_chunk_size) {
		if (copy_to_user(buf, to_cpu_addr(cbuf->data_hdls[i], 0),
				 coredump_data_chunk_size))
			return -EFAULT;
	}
	return 0;
}

static int amdxdna_get_coredump_cb(struct amdxdna_hwctx *hwctx, void *arg)
{
	struct amdxdna_dev *xdna = hwctx->client->xdna;
	struct amdxdna_coredump_walk_arg *wa = arg;
	struct amdxdna_coredump_buf *cbuf;
	size_t total_size;
	char *dump;
	int ret;

	if (!amdxdna_client_visible(hwctx->client)) {
		XDNA_ERR(xdna, "Permission denied for context %u", wa->key.ctx_id);
		return -EPERM;
	}

	total_size = amdxdna_coredump_total_buf_size(hwctx);
	if (wa->buf_size < total_size) {
		XDNA_DBG(xdna, "Insufficient buffer size %zu, need %zu",
			 wa->buf_size, total_size);
		wa->args->element_size = total_size;
		return -ENOSPC;
	}

	/*
	 * While auto coredump is off, the context has no buffer to save a dump
	 * in: dump it now, into buffers just for this query.
	 */
	if (!hwctx->coredump) {
		cbuf = amdxdna_coredump_buf_alloc(xdna, amdxdna_coredump_num_bufs(hwctx));
		if (IS_ERR(cbuf))
			return PTR_ERR(cbuf);

		ret = amdxdna_coredump_buf_fill(hwctx, cbuf);
		if (!ret)
			ret = amdxdna_coredump_buf_to_user(hwctx, cbuf, wa->buf);

		amdxdna_coredump_buf_free(cbuf);
		return ret;
	}

	/*
	 * Otherwise read the dump recovery saved, capturing one now if there is
	 * none. The context gets a new buffer in exchange for the one holding
	 * the dump, which is then copied to user space without coredump_lock:
	 * the copy can fault and enter memory reclaim, which may wait for a
	 * recovery that needs the lock.
	 */
	dump = kvmalloc(total_size, GFP_KERNEL);
	if (!dump)
		return -ENOMEM;

	scoped_guard(mutex, &xdna->coredump_lock) {
		ret = hwctx->coredump_pending ? 0 : amdxdna_coredump_capture_locked(hwctx);
		if (!ret) {
			swap(hwctx->coredump, dump);
			hwctx->coredump_pending = false;
		}
	}

	if (!ret && copy_to_user(wa->buf, dump, total_size))
		ret = -EFAULT;
	kvfree(dump);
	return ret;
}

int amdxdna_get_coredump(struct amdxdna_client *client, struct amdxdna_drm_get_array *args)
{
	struct amdxdna_drm_aie_coredump config = {};
	struct amdxdna_dev *xdna = client->xdna;
	struct aie_device *aie = to_aie_dev(xdna);
	struct amdxdna_coredump_walk_arg wa;
	struct amdxdna_client *tmp_client;
	int ret = -ENOENT;
	size_t buf_size;
	u8 __user *buf;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	if (!aie->msg_ops.get_coredump)
		return -EOPNOTSUPP;

	if (args->num_element != 1) {
		XDNA_ERR(xdna, "Invalid num_element %u, expected 1",
			 args->num_element);
		return -EINVAL;
	}

	buf_size = (size_t)args->num_element * args->element_size;
	buf = u64_to_user_ptr(args->buffer);
	if (!access_ok(buf, buf_size)) {
		XDNA_ERR(xdna, "Failed to access buffer, element num %d size 0x%x",
			 args->num_element, args->element_size);
		return -EFAULT;
	}

	if (buf_size < sizeof(config)) {
		XDNA_ERR(xdna, "Insufficient buffer size: 0x%zx", buf_size);
		args->element_size = sizeof(config);
		return -ENOSPC;
	}

	if (copy_from_user(&config, buf, sizeof(config))) {
		XDNA_ERR(xdna, "Failed to copy coredump config from user");
		return -EFAULT;
	}

	if (XDNA_MBZ_DBG(xdna, &config.pad, sizeof(config.pad)))
		return -EINVAL;

	XDNA_DBG(xdna, "AIE Coredump request for context_id=%u pid=%llu",
		 config.context_id, config.pid);

	wa.key.ctx_id = config.context_id;
	wa.key.pid = config.pid;
	wa.buf_size = buf_size;
	wa.args = args;
	wa.buf = buf;

	amdxdna_for_each_client(xdna, tmp_client) {
		ret = amdxdna_hwctx_walk(tmp_client, &wa,
					 amdxdna_hwctx_match,
					 amdxdna_get_coredump_cb);
		if (ret != -ENOENT)
			break;
	}
	if (ret == -ENOENT)
		XDNA_ERR(xdna, "Context %u for pid %llu not found",
			 config.context_id, config.pid);
	return ret;
}

static int amdxdna_coredump_prepare_cb(struct amdxdna_hwctx *hwctx, void *arg)
{
	return amdxdna_coredump_prepare(hwctx);
}

static int amdxdna_coredump_release_cb(struct amdxdna_hwctx *hwctx, void *arg)
{
	amdxdna_coredump_release(hwctx);
	return 0;
}

/*
 * Free the device's core dump buffers and every saved dump. Called when auto
 * coredump is turned off, and when the device goes away with it still on.
 */
void amdxdna_coredump_disable(struct amdxdna_dev *xdna)
{
	struct amdxdna_coredump_buf *cbuf;
	struct amdxdna_client *client;

	amdxdna_for_each_client(xdna, client)
		amdxdna_hwctx_walk(client, NULL, NULL, amdxdna_coredump_release_cb);

	scoped_guard(mutex, &xdna->coredump_lock) {
		cbuf = xdna->coredump_buf;
		xdna->coredump_buf = NULL;
	}
	amdxdna_coredump_buf_free(cbuf);
}

/*
 * Allocate what auto coredump needs before it is turned on: the device's
 * buffers firmware dumps into, sized for the widest context, and a buffer per
 * context to save its dump in. Recovery then allocates no memory for it.
 */
static int amdxdna_coredump_enable(struct amdxdna_dev *xdna)
{
	struct amdxdna_client *client;
	int ret;

	amdxdna_for_each_client(xdna, client) {
		ret = amdxdna_hwctx_walk(client, NULL, NULL, amdxdna_coredump_prepare_cb);
		if (ret) {
			if (!xdna->auto_coredump)
				amdxdna_coredump_disable(xdna);
			return ret;
		}
	}

	return 0;
}

static int amdxdna_set_auto_coredump_state(struct amdxdna_client *client, u32 enabled)
{
	struct amdxdna_dev *xdna = client->xdna;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	if (enabled > 1)
		return -EINVAL;

	XDNA_DBG(xdna, "Setting auto coredump to %u", enabled);

	xdna->auto_coredump = enabled;

	/* auto core dump is disabled, clean up all saved cores. */
	if (!enabled)
		amdxdna_coredump_disable(xdna);

	return 0;
}

int
amdxdna_set_auto_coredump_mode(struct amdxdna_client *client,
			       struct amdxdna_drm_set_state *args)
{
	struct amdxdna_drm_attribute_state state = {};
	struct amdxdna_dev *xdna = client->xdna;
	struct aie_device *aie = to_aie_dev(xdna);
	u32 buf_sz;
	int ret;

	drm_WARN_ON(&xdna->ddev, !mutex_is_locked(&xdna->dev_lock));

	buf_sz = min(args->buffer_size, sizeof(state));
	if (copy_from_user(&state, u64_to_user_ptr(args->buffer), buf_sz))
		return -EFAULT;

	if (state.state > 1)
		return -EINVAL;

	if (XDNA_MBZ_DBG(client->xdna, state.pad, sizeof(state.pad)))
		return -EINVAL;

	if (state.state) {
		ret = amdxdna_coredump_enable(xdna);
		if (ret)
			return ret;
	}

	if (aie->msg_ops.configure_auto_coredump) {
		ret = aie->msg_ops.configure_auto_coredump(aie, state.state);
		if (ret) {
			if (state.state && !xdna->auto_coredump)
				amdxdna_coredump_disable(xdna);
			return ret;
		}
	}

	return amdxdna_set_auto_coredump_state(client, state.state);
}

int
amdxdna_get_auto_coredump_mode(struct amdxdna_client *client,
			       struct amdxdna_drm_get_info *args)
{
	struct amdxdna_drm_attribute_state state = {};
	struct amdxdna_dev *xdna = client->xdna;
	u32 buf_sz;

	state.state = xdna->auto_coredump;
	buf_sz = min(args->buffer_size, sizeof(state));
	if (copy_to_user(u64_to_user_ptr(args->buffer), &state, buf_sz))
		return -EFAULT;

	return 0;
}
