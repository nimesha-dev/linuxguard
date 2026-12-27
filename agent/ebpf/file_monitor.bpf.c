// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* linuxguard: file_open (openat) and file_delete (unlinkat/unlink).
 *
 * Scope: only paths under the lab folder are recorded — system-wide
 * openat volume would drown the pipeline. Phase 6 adds one watched
 * sensitive path (/etc/shadow) so rule R3 can see access attempts;
 * both prefixes are compile-time constants. Relative paths that do
 * not start with a prefix are not resolved against the process cwd
 * (documented limitation in docs/file-monitoring.md).
 *
 * Syscall-entry context structs are NOT in vmlinux.h on this kernel
 * (only the generic trace_event_raw_sys_enter is), so the record
 * layouts below are transcribed from the tracefs format files:
 *
 *   sys_enter_openat   (ID 702): dfd@16, filename@24, flags@32, mode@40
 *   sys_enter_unlinkat (ID 804): dfd@16, pathname@24, flag@32
 *   sys_enter_unlink   (ID 802): pathname@16
 *
 * Direct ctx deref of these layouts passes the verifier on kernel
 * 6.8.0-155-generic (tested with bpftool prog load before use).
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Lab folder only — matches docs/scope.md safety rules. */
#define LG_LAB_PREFIX "/home/ubuntu/linuxguard-lab/"
#define LG_LAB_PREFIX_LEN (sizeof(LG_LAB_PREFIX) - 1)

/* Watched sensitive file for rule R3 (openat only, read-only watch). */
#define LG_SENSITIVE_PREFIX "/etc/shadow"
#define LG_SENSITIVE_PREFIX_LEN (sizeof(LG_SENSITIVE_PREFIX) - 1)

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

struct sys_enter_openat_args {
	struct trace_entry ent;
	int __syscall_nr;
	long dfd;
	const char *filename;
	long flags;
	long mode;
};

struct sys_enter_unlinkat_args {
	struct trace_entry ent;
	int __syscall_nr;
	long dfd;
	const char *pathname;
	long flag;
};

struct sys_enter_unlink_args {
	struct trace_entry ent;
	int __syscall_nr;
	const char *pathname;
};

static __always_inline void count_drop(void)
{
	__u32 k = 0;
	__u64 *v = bpf_map_lookup_elem(&stats, &k);

	if (v)
		__sync_fetch_and_add(v, 1);
}

/* Bounded, verifier-friendly prefix compare against a constant. */
static __always_inline int has_lab_prefix(const char *path)
{
#pragma unroll
	for (int i = 0; i < (int)LG_LAB_PREFIX_LEN; i++) {
		if (path[i] != LG_LAB_PREFIX[i])
			return 0;
	}
	return 1;
}

static __always_inline int has_sensitive_prefix(const char *path)
{
#pragma unroll
	for (int i = 0; i < (int)LG_SENSITIVE_PREFIX_LEN; i++) {
		if (path[i] != LG_SENSITIVE_PREFIX[i])
			return 0;
	}
	return 1;
}

static __always_inline void fill_common(struct linuxguard_event *e, __u32 type)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct task_struct *task;

	e->type = type;
	e->pid = id >> 32;
	task = (struct task_struct *)bpf_get_current_task();
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);
	BPF_CORE_READ_STR_INTO(&e->parent_comm, task, real_parent, comm);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->ktime_ns = bpf_ktime_get_ns();
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	e->filename[0] = '\0';
	e->flags = 0;
	e->af = 0;
	e->port = 0;
	e->_pad = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));
}

SEC("tp/syscalls/sys_enter_openat")
int handle_file_open(struct sys_enter_openat_args *ctx)
{
	char path[FILENAME_LEN] = {};
	struct linuxguard_event *e;

	if (bpf_probe_read_user_str(path, sizeof(path), ctx->filename) < 0)
		return 0;
	if (!has_lab_prefix(path) && !has_sensitive_prefix(path))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_common(e, LINUXGUARD_EVENT_FILE_OPEN);
	__builtin_memcpy(e->filename, path, sizeof(e->filename));
	e->flags = (__u32)ctx->flags;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_unlinkat")
int handle_file_delete_at(struct sys_enter_unlinkat_args *ctx)
{
	char path[FILENAME_LEN] = {};
	struct linuxguard_event *e;

	if (bpf_probe_read_user_str(path, sizeof(path), ctx->pathname) < 0)
		return 0;
	if (!has_lab_prefix(path))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_common(e, LINUXGUARD_EVENT_FILE_DELETE);
	__builtin_memcpy(e->filename, path, sizeof(e->filename));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp/syscalls/sys_enter_unlink")
int handle_file_delete(struct sys_enter_unlink_args *ctx)
{
	char path[FILENAME_LEN] = {};
	struct linuxguard_event *e;

	if (bpf_probe_read_user_str(path, sizeof(path), ctx->pathname) < 0)
		return 0;
	if (!has_lab_prefix(path))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_common(e, LINUXGUARD_EVENT_FILE_DELETE);
	__builtin_memcpy(e->filename, path, sizeof(e->filename));
	bpf_ringbuf_submit(e, 0);
	return 0;
}
