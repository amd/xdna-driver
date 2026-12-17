/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 */
#ifndef _AMDXDNA_COREDUMP_H_
#define _AMDXDNA_COREDUMP_H_

#include <linux/types.h>

struct amdxdna_client;
struct amdxdna_dev;
struct amdxdna_hwctx;
struct amdxdna_drm_get_array;
struct amdxdna_drm_get_info;
struct amdxdna_drm_set_state;

/*
 * struct amdxdna_coredump_buf_entry - __packed to match firmware buffer_list
 */
struct amdxdna_coredump_buf_entry {
	u64				buf_addr;
	u32				buf_size;
	u32				reserved;
} __packed;

int amdxdna_get_coredump(struct amdxdna_client *client, struct amdxdna_drm_get_array *args);
int amdxdna_coredump_prepare(struct amdxdna_hwctx *hwctx);
void amdxdna_coredump_release(struct amdxdna_hwctx *hwctx);
int amdxdna_coredump_capture(struct amdxdna_hwctx *hwctx);
bool amdxdna_coredump_pending(struct amdxdna_hwctx *hwctx);
void amdxdna_coredump_disable(struct amdxdna_dev *xdna);
int amdxdna_get_auto_coredump_mode(struct amdxdna_client *client,
				   struct amdxdna_drm_get_info *args);
int amdxdna_set_auto_coredump_mode(struct amdxdna_client *client,
				   struct amdxdna_drm_set_state *args);

#endif /* _AMDXDNA_COREDUMP_H_ */
