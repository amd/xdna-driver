/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 */

#ifndef _VE2_H_
#define _VE2_H_

#include <linux/types.h>

struct amdxdna_dev_ops;
struct mailbox;
struct amdxdna_async_error;

extern const struct amdxdna_dev_ops ve2_ops;

void ve2_mbox_release(struct mailbox *mb);
int ve2_mbox_load_fw(struct mailbox *mb);
int ve2_mbox_set_max_cols(struct mailbox *mb, u32 max_cols);
int ve2_mbox_attach_notify(struct mailbox *mb, u32 index, void (*cb)(void *data),
			   void *data);
void ve2_mbox_detach_notify(struct mailbox *mb, u32 index);
int ve2_mbox_bind_ctx(struct mailbox *mb, u32 hw_ctx_id, u64 *read_index,
		      u64 *write_index);
int ve2_mbox_ring_doorbell(struct mailbox *mb, u32 hw_ctx_id);
bool ve2_mbox_last_tile_error(struct mailbox *mb, u64 last_ts_us,
			      struct amdxdna_async_error *err);

#endif /* _VE2_H_ */
