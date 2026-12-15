/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2022-2026, Advanced Micro Devices, Inc.
 */

#ifndef _AMDXDNA_CTX_H_
#define _AMDXDNA_CTX_H_

#include <linux/bitfield.h>

#include "amdxdna_gem.h"
#include "drm/amdxdna_accel.h"

struct amdxdna_hwctx_priv;

/* Driver-wide maximum hardware context id / count. */
#define MAX_HWCTX_ID		1024

/*
 * Most sub-commands an ERT_CMD_CHAIN command may hold, and the size of
 * job->chain_bos[]. AIE4 runs a whole chain from its queue of CTX_MAX_CMDS
 * entries; XRT submits at most 24.
 */
#define AMDXDNA_MAX_CHAIN_CMDS	32

enum ert_cmd_opcode {
	ERT_START_CU = 0,
	ERT_START_DPU = 18,
	ERT_CMD_CHAIN = 19,
	ERT_START_NPU = 20,
	ERT_START_NPU_PREEMPT = 21,
	ERT_START_NPU_PREEMPT_ELF = 22,
	ERT_INVALID_CMD	= ~0U,
};

enum ert_cmd_state {
	ERT_CMD_STATE_INVALID,
	ERT_CMD_STATE_NEW,
	ERT_CMD_STATE_QUEUED,
	ERT_CMD_STATE_RUNNING,
	ERT_CMD_STATE_COMPLETED,
	ERT_CMD_STATE_ERROR,
	ERT_CMD_STATE_ABORT,
	ERT_CMD_STATE_SUBMITTED,
	ERT_CMD_STATE_TIMEOUT,
	ERT_CMD_STATE_NORESPONSE,
};

/*
 * Interpretation of the beginning of data payload for ERT_START_NPU in
 * amdxdna_cmd. The rest of the payload in amdxdna_cmd is regular kernel args.
 */
struct amdxdna_cmd_start_npu {
	u64 buffer;       /* instruction buffer address */
	u32 buffer_size;  /* size of buffer in bytes */
	u32 prop_count;	  /* properties count */
	u32 prop_args[];  /* properties and regular kernel arguments */
};

/*
 * struct amdxdna_cmd_start_dpu - interpretation of data payload for
 * ERT_START_DPU in amdxdna_cmd.
 */
struct amdxdna_cmd_start_dpu {
	u64 dtrace_buffer;		/* dtrace buffer address 2 words */
	u64 instruction_buffer;		/* buffer address 2 words */
	u32 instruction_buffer_size;	/* size of buffer in bytes */
	u16 uc_index;			/* microblaze controller index */
	u16 chained;			/* number of following amdxdna_cmd_start_dpu elements */
};

/*
 * Interpretation of the beginning of data payload for ERT_CMD_CHAIN in
 * amdxdna_cmd. The rest of the payload in amdxdna_cmd is cmd BO handles.
 */
struct amdxdna_cmd_chain {
	u32 command_count;
	u32 submit_index;
	u32 error_index;
	u32 reserved[3];
	u64 data[];
};

/*
 * Interpretation of the beginning of data payload for ERT_START_NPU_PREEMPT in
 * amdxdna_cmd. The rest of the payload in amdxdna_cmd is regular kernel args.
 */
struct amdxdna_cmd_preempt_data {
	u64 inst_buf;	    /* instruction buffer address */
	u64 save_buf;	    /* save buffer address */
	u64 restore_buf;    /* restore buffer address */
	u32 inst_size;	    /* size of instruction buffer in bytes */
	u32 save_size;	    /* size of save buffer in bytes */
	u32 restore_size;   /* size of restore buffer in bytes */
	u32 inst_prop_cnt;  /* properties count */
	u32 prop_args[];    /* properties and regular kernel arguments */
};

#define AMDXDNA_CMD_CTX_HEALTH_V1	1
#define AMDXDNA_CMD_CTX_HEALTH_AIE2	0
struct amdxdna_ctx_health {
	u32 version;
	u32 npu_gen;
};

/*
 * Per-uC health entry. Layout matches the XRT ert_uc_health_info ABI
 * (drm/detail/ert.h) and the aie4 firmware report; shared by the aie4 firmware
 * app-health report (struct aie4_msg_app_health_report) and the command-data
 * health structure below.
 */
struct uc_health_info {
	u32 uc_idx;
	u32 uc_idle_status;
	u32 misc_status;
	u32 fw_state;
	u32 page_idx;
	u32 offset;
	u32 restore_page;
	u32 restore_offset;
	u32 uc_ear;
	u32 uc_esr;
	u32 uc_pc;
};

/* Context health data payload for aie2/aie2p (matches XRT ert_ctx_health_data_aie2). */
struct amdxdna_ctx_health_data_aie2 {
	u32 txn_op_idx;
	u32 ctx_pc;
	u32 fatal_error_type;
	u32 fatal_error_exception_type;
	u32 fatal_error_exception_pc;
	u32 fatal_error_app_module;
};

/*
 * Max per-uC health entries in amdxdna_ctx_health_data_aie4. A fixed size (not
 * a flexible array) is required because this struct is a union member; matches
 * the firmware AIE4_MPNPUFW_MAX_UC_COUNT.
 */
#define AMDXDNA_CTX_HEALTH_MAX_UC	6

/* Context health data payload for aie2ps/aie4 (matches XRT ert_ctx_health_data_aie4). */
struct amdxdna_ctx_health_data_aie4 {
	u32 ctx_state;
	u32 num_uc;
	u32 ctx_error_type;
	struct uc_health_info uc_info[AMDXDNA_CTX_HEALTH_MAX_UC];
};

/*
 * Interpretation of the amdxdna_cmd payload when a command completes with
 * ERT_CMD_STATE_TIMEOUT; @npu_gen selects the per-generation union member.
 * Layout matches the XRT struct ert_ctx_health_data_v1 (drm/detail/ert.h).
 * Only version 1 is produced/supported by this driver.
 */
struct amdxdna_ctx_health_data {
#define AMDXDNA_CTX_HEALTH_DATA_V1	1
	u32 version;
#define AMDXDNA_NPU_GEN_AIE2		0
#define AMDXDNA_NPU_GEN_AIE4		1
	u32 npu_gen;
	union {
		struct amdxdna_ctx_health_data_aie2 aie2;
		struct amdxdna_ctx_health_data_aie4 aie4;
	};
};

/* Exec buffer command header format */
#define AMDXDNA_CMD_STATE		GENMASK(3, 0)
#define AMDXDNA_CMD_EXTRA_CU_MASK	GENMASK(11, 10)
#define AMDXDNA_CMD_COUNT		GENMASK(22, 12)
#define AMDXDNA_CMD_OPCODE		GENMASK(27, 23)
struct amdxdna_cmd {
	u32 header;
	u32 data[];
};

#define INVALID_CU_IDX		(~0U)

struct amdxdna_hwctx {
	struct amdxdna_client		*client;
	struct amdxdna_hwctx_priv	*priv;
	char				*name;
	/*
	 * Serializes submission to the context and protects its job state; on
	 * AIE2 it also serializes the messages sent on the context's channel.
	 */
	struct mutex			io_lock;

	u32				id;
	u32				max_opc;
	u32				num_tiles;
	u32				mem_size;
	u32				fw_ctx_id;
	u32				col_list_len;
	u32				*col_list;
	u32				start_col;
	u32				num_col;
	u32				umq_bo_hdl;
	u32				doorbell_offset;
	u32				num_unused_col;
	u32				last_attached_heap;

	struct amdxdna_qos_info		     qos;
	struct amdxdna_hwctx_param_config_cu *cus;
	u32				syncobj_hdl;

	/*
	 * Job submission attempts started and ended on this ctx, by
	 * amdxdna_job_start() and amdxdna_job_end(). Both only
	 * grow; they are equal when no attempt is in flight.
	 */
	atomic64_t			job_submit_cnt;
	atomic64_t			job_end_cnt ____cacheline_aligned_in_smp;
	wait_queue_head_t		job_end_wq;

	/* Saved core dump, captured automatically on timeout if device auto_coredump is set. */
	char				*coredump;
};

static inline u32
amdxdna_hwctx_report_state(struct amdxdna_hwctx *hwctx,
			   u64 *submitted, u64 *completed)
{
	u64 s, c;

	/* Read completions first: avoid stale-submit false idle on concurrent submit. */
	c = atomic64_read(&hwctx->job_end_cnt);
	s = atomic64_read(&hwctx->job_submit_cnt);
	if (submitted)
		*submitted = s;
	if (completed)
		*completed = c;
	return (hwctx->fw_ctx_id == (u32)-1 || s == c) ?
		AMDXDNA_HWCTX_STATE_IDLE : AMDXDNA_HWCTX_STATE_ACTIVE;
}

/*
 * True once every job attempt started on @hwctx has ended. Unlike
 * amdxdna_hwctx_report_state(), which reports a ctx without a fw context as
 * idle, this counts the jobs of such a ctx too: it may still have counted
 * jobs, as AIE4 destroys the fw context before its job worker ends the jobs
 * left on it. The MMU notifier waits for this, and so does suspend before it
 * destroys the fw context. Runs as a wait_event() condition, so it must not
 * sleep.
 */
static inline bool amdxdna_hwctx_jobs_drained(struct amdxdna_hwctx *hwctx)
{
	/*
	 * Read the end count first: an attempt is counted as started before it
	 * is counted as ended (amdxdna_job_end()), so an end count read
	 * before the start count never makes a busy ctx look drained.
	 */
	u64 ended = atomic64_read_acquire(&hwctx->job_end_cnt);

	return atomic64_read(&hwctx->job_submit_cnt) == ended;
}

enum amdxdna_job_opcode {
	DEFAULT_IO,
	SYNC_DEBUG_BO,
	ATTACH_DEBUG_BO,
	DETACH_DEBUG_BO,
};

struct amdxdna_drv_cmd {
	enum amdxdna_job_opcode	opcode;
	u32			result;
	struct kref		refcnt;
};

union amdxdna_job_priv {
	/* aie4 kernel submission: queue linkage + job state */
	struct {
		struct list_head	list;
		u32			state;
	} aie4;
};

struct amdxdna_sched_job {
	struct kref		refcnt;
	struct amdxdna_hwctx	*hwctx;
	struct mm_struct	*mm;
	/* set between amdxdna_job_start() and amdxdna_job_end(); for validation only */
	bool			submitted;
	u64			seq;
	/* Created at submission, signaled and released by amdxdna_job_end() */
	struct dma_fence	*fence;
	struct amdxdna_drv_cmd	*drv_cmd;
	struct amdxdna_gem_obj	*cmd_bo;
	/*
	 * Sub-command BOs of an ERT_CMD_CHAIN command, looked up and mapped at
	 * submission and held until the job is released. chain_cnt is 0 for
	 * any other command.
	 */
	u32			chain_cnt;
	struct amdxdna_gem_obj	*chain_bos[AMDXDNA_MAX_CHAIN_CMDS];
	union amdxdna_job_priv	priv;
	size_t			bo_cnt;
	struct drm_gem_object	*bos[] __counted_by(bo_cnt);
};

#define aie4_job_list        priv.aie4.list
#define aie4_job_state       priv.aie4.state

static inline u32
amdxdna_cmd_get_op(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_cmd *cmd = amdxdna_gem_vmap(abo);

	if (!cmd)
		return ERT_INVALID_CMD;

	return FIELD_GET(AMDXDNA_CMD_OPCODE, cmd->header);
}

static inline void
amdxdna_cmd_set_state(struct amdxdna_gem_obj *abo, enum ert_cmd_state s)
{
	struct amdxdna_cmd *cmd = amdxdna_gem_vmap(abo);

	if (!cmd)
		return;

	cmd->header &= ~AMDXDNA_CMD_STATE;
	cmd->header |= FIELD_PREP(AMDXDNA_CMD_STATE, s);
}

static inline enum ert_cmd_state
amdxdna_cmd_get_state(struct amdxdna_gem_obj *abo)
{
	struct amdxdna_cmd *cmd = amdxdna_gem_vmap(abo);

	if (!cmd)
		return ERT_CMD_STATE_INVALID;

	return FIELD_GET(AMDXDNA_CMD_STATE, cmd->header);
}

/* Return the whole writable data region of a cmd BO (e.g. for health data). */
static inline void *
amdxdna_cmd_get_data(struct amdxdna_gem_obj *abo, u32 *size)
{
	struct amdxdna_cmd *cmd = amdxdna_gem_vmap(abo);

	if (size)
		*size = 0;

	if (!cmd)
		return NULL;

	/* Guard against a BO too small to hold the command header. */
	if (abo->mem.size <= offsetof(struct amdxdna_cmd, data))
		return NULL;

	if (size)
		*size = abo->mem.size - offsetof(struct amdxdna_cmd, data);
	return cmd->data;
}

void *amdxdna_cmd_get_payload(struct amdxdna_gem_obj *abo, u32 *size);
u32 amdxdna_cmd_get_cu_idx(struct amdxdna_gem_obj *abo);
int amdxdna_cmd_set_error(struct amdxdna_gem_obj *abo,
			  struct amdxdna_sched_job *job, u32 cmd_idx,
			  enum ert_cmd_state error_state,
			  void *err_data, size_t size);

void amdxdna_job_cleanup(struct amdxdna_sched_job *job);
bool amdxdna_client_has_pending_jobs(struct amdxdna_client *client);
void amdxdna_client_wait_idle(struct amdxdna_client *client);
int amdxdna_job_start(struct amdxdna_sched_job *job);
void amdxdna_job_end(struct amdxdna_sched_job *job, int error);
int amdxdna_job_restart(struct amdxdna_sched_job *job);
void amdxdna_hwctx_remove_all(struct amdxdna_client *client);
int amdxdna_hwctx_walk(struct amdxdna_client *client, void *arg,
		       bool (*filter)(struct amdxdna_hwctx *hwctx, void *arg),
		       int (*walk)(struct amdxdna_hwctx *hwctx, void *arg));

/*
 * Key for matching a hwctx by (pid, ctx_id). Embed it as the first member
 * of an amdxdna_hwctx_walk() arg struct to reuse amdxdna_hwctx_match().
 */
struct amdxdna_hwctx_key {
	s64	pid;
	u32	ctx_id;
};

bool amdxdna_hwctx_match(struct amdxdna_hwctx *hwctx, void *arg);
int amdxdna_hwctx_sync_debug_bo(struct amdxdna_client *client, u32 debug_bo_hdl);
int amdxdna_update_heap(struct amdxdna_client *client, struct amdxdna_hwctx *hwctx);

int amdxdna_cmd_submit(struct amdxdna_client *client,
		       struct amdxdna_drv_cmd *drv_cmd, u32 cmd_bo_hdls,
		       u32 *arg_bo_hdls, u32 arg_bo_cnt,
		       u32 hwctx_hdl, u64 *seq);

int amdxdna_cmd_wait(struct amdxdna_client *client, u32 hwctx_hdl,
		     u64 seq, u32 timeout);

int amdxdna_drm_create_hwctx_ioctl(struct drm_device *dev, void *data, struct drm_file *filp);
int amdxdna_drm_config_hwctx_ioctl(struct drm_device *dev, void *data, struct drm_file *filp);
int amdxdna_drm_destroy_hwctx_ioctl(struct drm_device *dev, void *data, struct drm_file *filp);
int amdxdna_drm_submit_cmd_ioctl(struct drm_device *dev, void *data, struct drm_file *filp);
int amdxdna_drm_wait_cmd_ioctl(struct drm_device *dev, void *data, struct drm_file *filp);

#endif /* _AMDXDNA_CTX_H_ */
