/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (C) 2026, Advanced Micro Devices, Inc.
 *
 * VE2 latency tracepoints, in the same "amdxdna" trace system as the common
 * events. Profiling tools match events by name and read the key=value fields,
 * so both are kept stable. "hwctx" is the hardware context id everywhere.
 */

#if !defined(_VE2_TRACE_H_) || defined(TRACE_HEADER_MULTI_READ)
#define _VE2_TRACE_H_

#include <linux/tracepoint.h>

#undef TRACE_SYSTEM
#define TRACE_SYSTEM amdxdna

DECLARE_EVENT_CLASS(ve2_ctx_cols,
		    TP_PROTO(u32 hwctx, u32 start_col, u32 num_col),

		    TP_ARGS(hwctx, start_col, num_col),

		    TP_STRUCT__entry(__field(u32, hwctx)
				     __field(u32, start_col)
				     __field(u32, num_col)),

		    TP_fast_assign(__entry->hwctx = hwctx;
				   __entry->start_col = start_col;
				   __entry->num_col = num_col;),

		    TP_printk("hwctx=%u start_col=%u num_col=%u", __entry->hwctx,
			      __entry->start_col, __entry->num_col)
);

DEFINE_EVENT(ve2_ctx_cols, xdna_hwctx_init_start,
	     TP_PROTO(u32 hwctx, u32 start_col, u32 num_col),
	     TP_ARGS(hwctx, start_col, num_col)
);

DEFINE_EVENT(ve2_ctx_cols, xdna_hwctx_init_done,
	     TP_PROTO(u32 hwctx, u32 start_col, u32 num_col),
	     TP_ARGS(hwctx, start_col, num_col)
);

DEFINE_EVENT(ve2_ctx_cols, xdna_hwctx_fini_start,
	     TP_PROTO(u32 hwctx, u32 start_col, u32 num_col),
	     TP_ARGS(hwctx, start_col, num_col)
);

DEFINE_EVENT(ve2_ctx_cols, xdna_partition_init_start,
	     TP_PROTO(u32 hwctx, u32 start_col, u32 num_col),
	     TP_ARGS(hwctx, start_col, num_col)
);

DEFINE_EVENT(ve2_ctx_cols, xdna_partition_init_done,
	     TP_PROTO(u32 hwctx, u32 start_col, u32 num_col),
	     TP_ARGS(hwctx, start_col, num_col)
);

DEFINE_EVENT(ve2_ctx_cols, xdna_sched_work_start,
	     TP_PROTO(u32 hwctx, u32 start_col, u32 num_col),
	     TP_ARGS(hwctx, start_col, num_col)
);

DEFINE_EVENT(ve2_ctx_cols, xdna_sched_work_done,
	     TP_PROTO(u32 hwctx, u32 start_col, u32 num_col),
	     TP_ARGS(hwctx, start_col, num_col)
);

TRACE_EVENT(xdna_hwctx_fini_done,
	    TP_PROTO(u32 hwctx, u64 submitted, u64 completed),

	    TP_ARGS(hwctx, submitted, completed),

	    TP_STRUCT__entry(__field(u32, hwctx)
			     __field(u64, submitted)
			     __field(u64, completed)),

	    TP_fast_assign(__entry->hwctx = hwctx;
			   __entry->submitted = submitted;
			   __entry->completed = completed;),

	    TP_printk("hwctx=%u submitted=%llu completed=%llu", __entry->hwctx,
		      __entry->submitted, __entry->completed)
);

/* command_index is the queue write index, one past the command's seq. */
DECLARE_EVENT_CLASS(ve2_schedule_cmd,
		    TP_PROTO(u32 hwctx, u32 start_col, u64 command_index),

		    TP_ARGS(hwctx, start_col, command_index),

		    TP_STRUCT__entry(__field(u32, hwctx)
				     __field(u32, start_col)
				     __field(u64, command_index)),

		    TP_fast_assign(__entry->hwctx = hwctx;
				   __entry->start_col = start_col;
				   __entry->command_index = command_index;),

		    TP_printk("hwctx=%u start_col=%u command_index=%llu", __entry->hwctx,
			      __entry->start_col, __entry->command_index)
);

DEFINE_EVENT(ve2_schedule_cmd, xdna_mgmt_schedule_cmd_start,
	     TP_PROTO(u32 hwctx, u32 start_col, u64 command_index),
	     TP_ARGS(hwctx, start_col, command_index)
);

DEFINE_EVENT(ve2_schedule_cmd, xdna_mgmt_schedule_cmd_done,
	     TP_PROTO(u32 hwctx, u32 start_col, u64 command_index),
	     TP_ARGS(hwctx, start_col, command_index)
);

DECLARE_EVENT_CLASS(ve2_queue_index,
		    TP_PROTO(u32 hwctx, u64 seq, u64 index),

		    TP_ARGS(hwctx, seq, index),

		    TP_STRUCT__entry(__field(u32, hwctx)
				     __field(u64, seq)
				     __field(u64, index)),

		    TP_fast_assign(__entry->hwctx = hwctx;
				   __entry->seq = seq;
				   __entry->index = index;),

		    TP_printk("hwctx=%u seq=%llu index=%llu", __entry->hwctx,
			      __entry->seq, __entry->index)
);

DEFINE_EVENT(ve2_queue_index, xdna_queue_write_index,
	     TP_PROTO(u32 hwctx, u64 seq, u64 index),
	     TP_ARGS(hwctx, seq, index)
);

DEFINE_EVENT(ve2_queue_index, xdna_queue_read_index,
	     TP_PROTO(u32 hwctx, u64 seq, u64 index),
	     TP_ARGS(hwctx, seq, index)
);

/* The command has no sequence number until it is submitted. */
TRACE_EVENT(xdna_cmd_submit_start,
	    TP_PROTO(u32 hwctx),

	    TP_ARGS(hwctx),

	    TP_STRUCT__entry(__field(u32, hwctx)),

	    TP_fast_assign(__entry->hwctx = hwctx;),

	    TP_printk("hwctx=%u", __entry->hwctx)
);

DECLARE_EVENT_CLASS(ve2_cmd_seq,
		    TP_PROTO(u32 hwctx, u64 seq),

		    TP_ARGS(hwctx, seq),

		    TP_STRUCT__entry(__field(u32, hwctx)
				     __field(u64, seq)),

		    TP_fast_assign(__entry->hwctx = hwctx;
				   __entry->seq = seq;),

		    TP_printk("hwctx=%u seq=%llu", __entry->hwctx, __entry->seq)
);

DEFINE_EVENT(ve2_cmd_seq, xdna_cmd_submit,
	     TP_PROTO(u32 hwctx, u64 seq),
	     TP_ARGS(hwctx, seq)
);

DEFINE_EVENT(ve2_cmd_seq, xdna_cmd_wait_start,
	     TP_PROTO(u32 hwctx, u64 seq),
	     TP_ARGS(hwctx, seq)
);

TRACE_EVENT(xdna_cmd_wait_done,
	    TP_PROTO(u32 hwctx, u64 seq, int ret),

	    TP_ARGS(hwctx, seq, ret),

	    TP_STRUCT__entry(__field(u32, hwctx)
			     __field(u64, seq)
			     __field(int, ret)),

	    TP_fast_assign(__entry->hwctx = hwctx;
			   __entry->seq = seq;
			   __entry->ret = ret;),

	    TP_printk("hwctx=%u seq=%llu ret=%d", __entry->hwctx, __entry->seq,
		      __entry->ret)
);

#endif /* !defined(_VE2_TRACE_H_) || defined(TRACE_HEADER_MULTI_READ) */

/* This part must be outside protection */
#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#undef TRACE_INCLUDE_FILE
#define TRACE_INCLUDE_FILE ve2_trace
#include <trace/define_trace.h>
