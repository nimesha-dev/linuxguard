// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* linuxguard: net_connect (connect syscall).
 *
 * Only AF_INET and AF_INET6 are recorded (LG_AF_INET / LG_AF_INET6);
 * other families (e.g. AF_UNIX) are ignored in schema version 1, per
 * docs/event-schema.md section 5.4. Raw address bytes and the port in
 * network byte order are shipped to userspace; the loader formats the
 * IP string (inet_ntop) and host-order port (ntohs).
 *
 * sys_enter_connect context (NOT in vmlinux.h on this kernel; layout
 * transcribed from the tracefs format file, ID 1555):
 *   fd@16, uservaddr@24 (struct sockaddr *), addrlen@32
 *
 * sockaddr layouts read from user memory at fixed offsets:
 *   sockaddr_in  (16 B): family u16@0, port u16@2 (be), addr 4 B@4
 *   sockaddr_in6 (28 B): family u16@0, port u16@2 (be), addr 16 B@8
 */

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

struct sys_enter_connect_args {
	struct trace_entry ent;
	int __syscall_nr;
	long fd;
	const void *uservaddr; /* struct sockaddr * */
	long addrlen;
};

static __always_inline void count_drop(void)
{
	__u32 k = 0;
	__u64 *v = bpf_map_lookup_elem(&stats, &k);

	if (v)
		__sync_fetch_and_add(v, 1);
}

SEC("tp/syscalls/sys_enter_connect")
int handle_net_connect(struct sys_enter_connect_args *ctx)
{
	const void *sa = ctx->uservaddr;
	struct linuxguard_event *e;
	__u16 family = 0;
	__u16 port_be = 0;

	if (!sa || ctx->addrlen < 8)
		return 0;
	if (bpf_probe_read_user(&family, sizeof(family), sa) < 0)
		return 0;
	if (family != LG_AF_INET && family != LG_AF_INET6)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	e->type = LINUXGUARD_EVENT_NET_CONNECT;
	{
		__u64 id = bpf_get_current_pid_tgid();
		struct task_struct *task;

		e->pid = id >> 32;
		task = (struct task_struct *)bpf_get_current_task();
		e->ppid = BPF_CORE_READ(task, real_parent, tgid);
		BPF_CORE_READ_STR_INTO(&e->parent_comm, task, real_parent, comm);
		e->uid = (__u32)bpf_get_current_uid_gid();
		e->ktime_ns = bpf_ktime_get_ns();
		bpf_get_current_comm(&e->comm, sizeof(e->comm));
	}
	e->filename[0] = '\0';
	e->flags = 0;
	e->af = family;
	e->_pad = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));

	if (bpf_probe_read_user(&port_be, sizeof(port_be),
				(const char *)sa + 2) < 0) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	e->port = port_be;

	if (family == LG_AF_INET) {
		if (bpf_probe_read_user(e->addr, 4, (const char *)sa + 4) < 0) {
			bpf_ringbuf_discard(e, 0);
			return 0;
		}
	} else {
		if (bpf_probe_read_user(e->addr, 16, (const char *)sa + 8) < 0) {
			bpf_ringbuf_discard(e, 0);
			return 0;
		}
	}

	bpf_ringbuf_submit(e, 0);
	return 0;
}
