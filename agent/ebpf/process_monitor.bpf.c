// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* linuxguard: one exec event per successful execve. */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024); /* 256 KiB */
} events SEC(".maps");

/* index 0: events dropped because the ring buffer was full */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/*
 * Tracepoint: sched:sched_process_exec (verified format in the VM,
 * kernel 6.8.0-155-generic):
 *
 *   field:__data_loc char[] filename;  offset:8;  size:4;
 *   field:pid_t pid;                  offset:12; size:4;
 *   field:pid_t old_pid;              offset:16; size:4;
 *
 * __data_loc packs (offset << 16) | len of the inline string; the
 * low 16 bits are the byte offset of the filename inside the record.
 * pid/ppid/uid come from current task helpers instead of ctx fields
 * (the tracepoint fires while current IS the new process).
 */
SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct linuxguard_event *e;
	struct task_struct *task;
	__u32 fname_off;
	__u64 id;

	id = bpf_get_current_pid_tgid();

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		__u32 k = 0;
		__u64 *v = bpf_map_lookup_elem(&stats, &k);

		if (v)
			__sync_fetch_and_add(v, 1);
		return 0;
	}

	e->type = LINUXGUARD_EVENT_PROCESS_EXEC;
	e->pid = id >> 32; /* tgid = userspace-visible pid */
	task = (struct task_struct *)bpf_get_current_task();
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);
	/* Parent comm at event time: the parent can exit before a
	 * userspace /proc lookup, which lost R2 alerts under bursts. */
	BPF_CORE_READ_STR_INTO(&e->parent_comm, task, real_parent, comm);
	e->uid = (__u32)bpf_get_current_uid_gid(); /* low 32 bits = uid */
	e->ktime_ns = bpf_ktime_get_ns();
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	fname_off = ctx->__data_loc_filename & 0xFFFF;
	bpf_probe_read_str(&e->filename, sizeof(e->filename),
			   (void *)ctx + fname_off);

	e->flags = 0;
	e->af = 0;
	e->port = 0;
	e->_pad = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));

	bpf_ringbuf_submit(e, 0);
	return 0;
}
