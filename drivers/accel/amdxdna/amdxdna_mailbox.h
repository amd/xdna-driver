/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2022-2026, Advanced Micro Devices, Inc.
 */

#ifndef _AIE_MAILBOX_H_
#define _AIE_MAILBOX_H_

struct drm_device;
struct mailbox;
struct mailbox_channel;

/*
 * Handler for firmware-initiated messages, routed by @opcode. The mailbox
 * calls it for every message that is not a reply. It returns -ENOMSG if
 * @msg_id is not an ID its firmware uses for the messages it sends on its
 * own, and the mailbox then handles the message as one with a bad ID.
 */
typedef int (*xdna_mailbox_async_cb_t)(void *handle, u32 msg_id, u32 opcode,
				       void __iomem *data, size_t size);

/*
 * xdna_mailbox_msg - message struct
 *
 * @opcode:	opcode for firmware
 * @handle:	handle used for the notify callback
 * @notify_cb:  callback function to notify the sender when there is response
 * @send_data:	pointing to sending data
 * @send_size:	size of the sending data
 *
 * The mailbox will split the sending data in to multiple firmware message if
 * the size of the data is too big. This is transparent to the sender. The
 * sender will receive one notification.
 */
struct xdna_mailbox_msg {
	u32		opcode;
	void		*handle;
	int		(*notify_cb)(void *handle, void __iomem *data, size_t size);
	u8		*send_data;
	size_t		send_size;
};

/*
 * xdna_mailbox_res - mailbox hardware resource
 *
 * @ringbuf_base:	ring buffer base address
 * @ringbuf_size:	ring buffer size
 * @mbox_base:		mailbox base address
 * @mbox_size:		mailbox size
 */
struct xdna_mailbox_res {
	void __iomem	*ringbuf_base;
	size_t		ringbuf_size;
	void __iomem	*mbox_base;
	size_t		mbox_size;
	const char	*name;
};

/*
 * xdna_mailbox_chann_res - resources
 *
 * @rb_start_addr:	ring buffer start address
 * @rb_size:		ring buffer size
 * @mb_head_ptr_reg:	mailbox head pointer register
 * @mb_tail_ptr_reg:	mailbox tail pointer register
 */
struct xdna_mailbox_chann_res {
	u32 rb_start_addr;
	u32 rb_size;
	u32 mb_head_ptr_reg;
	u32 mb_tail_ptr_reg;
};

/*
 * xdna_mailbox_create() -- create mailbox subsystem and initialize
 *
 * @ddev: device pointer
 * @res: SRAM and mailbox resources
 *
 * Return: If success, return a handle of mailbox subsystem.
 * Otherwise, return NULL pointer.
 */
struct mailbox *xdnam_mailbox_create(struct drm_device *ddev,
				     const struct xdna_mailbox_res *res);

/*
 * xdna_mailbox_alloc_channel() -- alloc a mailbox channel
 *
 * @mb: mailbox handle
 */
struct mailbox_channel *xdna_mailbox_alloc_channel(struct mailbox *mb);

/*
 * xdna_mailbox_start_channel() -- start a mailbox channel instance
 *
 * @mb_chann: the handle return from xdna_mailbox_alloc_channel()
 * @x2i: host to firmware mailbox resources
 * @i2x: firmware to host mailbox resources
 * @xdna_mailbox_intr_reg: register addr of MSI-X interrupt
 * @mb_irq: Linux IRQ number associated with mailbox MSI-X interrupt vector index
 * @n_msg: number of message slots to pre-allocate; must be non-zero for
 *         the PCI transport (the platform transport ignores this argument).
 *         Each slot is rb_size bytes. The caller must ensure at most n_msg
 *         messages are in flight at any time.
 *
 * Return: If success, return a handle of mailbox channel. Otherwise, return NULL.
 */
int
xdna_mailbox_start_channel(struct mailbox_channel *mb_chann,
			   const struct xdna_mailbox_chann_res *x2i,
			   const struct xdna_mailbox_chann_res *i2x,
			   u32 xdna_mailbox_intr_reg,
			   int mb_irq, u32 n_msg);

/*
 * xdna_mailbox_set_async_cb() -- register an async notification handler
 *
 * @mailbox_chann: the handle returned from xdna_mailbox_alloc_channel()
 * @async_handle: opaque handle passed back to @async_cb
 * @async_cb: callback invoked with the message ID of every message that is not
 *            a reply, routed by @opcode. It returns -ENOMSG for an ID its
 *            firmware does not use for the messages it sends on its own,
 *            which the mailbox then handles as a bad ID. Must be
 *            non-blocking; any other return value is advisory only and never
 *            tears the channel down.
 */
void xdna_mailbox_set_async_cb(struct mailbox_channel *mailbox_chann, void *async_handle,
			       xdna_mailbox_async_cb_t async_cb);

/*
 * xdna_mailbox_free_channel() -- free mailbox channel
 *
 * @mailbox_chann: the handle return from xdna_mailbox_create_channel()
 */
void xdna_mailbox_free_channel(struct mailbox_channel *mailbox_chann);

/*
 * xdna_mailbox_quiesce_channel() -- shut down the receive path of a channel
 *
 * @mailbox_chann: the handle return from xdna_mailbox_create_channel()
 *
 * Release the irq and drain the RX worker, so that no more responses are
 * consumed from the channel. Messages that are still in flight are left
 * pending; use xdna_mailbox_abort_msgs() to complete them.
 */
void xdna_mailbox_quiesce_channel(struct mailbox_channel *mailbox_chann);

/*
 * xdna_mailbox_abort_msgs() -- complete the messages still in flight
 *
 * @mailbox_chann: the handle return from xdna_mailbox_create_channel()
 *
 * Call each pending message's notify_cb with no data, which tells the caller
 * that the message was aborted. The channel must be quiesced first.
 */
void xdna_mailbox_abort_msgs(struct mailbox_channel *mailbox_chann);

/*
 * xdna_mailbox_stop_channel() -- stop mailbox channel
 *
 * @mailbox_chann: the handle return from xdna_mailbox_create_channel()
 *
 * Quiesce the channel and abort the messages still in flight.
 */
void xdna_mailbox_stop_channel(struct mailbox_channel *mailbox_chann);

/*
 * xdna_mailbox_drain_channel() -- consume responses already in the ring buffer
 *
 * @mailbox_chann: the handle return from xdna_mailbox_alloc_channel()
 *
 * Run the receive path once and wait for it, for callers that cannot assume a
 * response was announced by an interrupt. Does nothing if the channel is in
 * bad state, since the receive path refuses to run there. Safe to call with a
 * NULL channel.
 */
void xdna_mailbox_drain_channel(struct mailbox_channel *mailbox_chann);

/*
 * xdna_mailbox_channel_alive() -- check whether a channel can still be used
 *
 * @mb_chann: the handle returned from xdna_mailbox_alloc_channel()
 *
 * Return: false while the transport refuses to send on the channel, true
 * otherwise. The receive path puts a channel in bad state when it cannot
 * handle a message, and sends stay refused until the channel is started again.
 */
bool xdna_mailbox_channel_alive(struct mailbox_channel *mb_chann);

/*
 * Rules for mailbox senders:
 *
 * 1. The management channel is serialized by aie_device::mgmt_chann_lock,
 *    held across each send and, for aie_send_mgmt_msg_wait(), the wait for its
 *    response.
 * 2. A context channel is serialized by its context's io_lock.
 * 3. On a transport that supports PASID, sending and receiving a message must
 *    not do a memory allocation. With PASID the device works on process memory
 *    directly, and the MMU notifier that invalidates that memory waits for the
 *    jobs using it to complete. Completing a hung job takes context recovery,
 *    which sends messages, so a sender or the RX worker blocked in an
 *    allocation that entered reclaim would deadlock against the notifier.
 *    Response and async callbacks run in the RX worker and must defer any work
 *    that allocates.
 *
 * Only the PCI transport supports PASID today. It sends from the slots
 * preallocated by xdna_mailbox_start_channel() and has no lock of its own for
 * senders, relying on 1 and 2. The platform and VE2 transports still allocate
 * when sending and must meet rule 3 before they support PASID.
 */

/*
 * xdna_mailbox_send_msg() -- Send a message
 *
 * @mailbox_chann: Mailbox channel handle
 * @msg: message struct for message information
 *
 * Return: If success return 0, otherwise, return error code
 */
int xdna_mailbox_send_msg(struct mailbox_channel *mailbox_chann,
			  const struct xdna_mailbox_msg *msg);

#endif /* _AIE_MAILBOX_ */
