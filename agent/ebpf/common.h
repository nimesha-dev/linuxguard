#ifndef LINUXGUARD_COMMON_H
#define LINUXGUARD_COMMON_H

/*
 * Shared definitions between the BPF program (kernel space) and the
 * libbpf loader (user space). Kept free of kernel-only or libc-only
 * headers so both sides can include it:
 *   - BPF side: after vmlinux.h (provides __u32/__u64)
 *   - loader:  after <linux/types.h> (provides __u32/__u64)
 */

#define TASK_COMM_LEN 16
#define FILENAME_LEN 256

/* Event type discriminator stored in every ring-buffer record. */
enum linuxguard_event_type {
	LINUXGUARD_EVENT_PROCESS_EXEC = 1,
	/* Phase 5 will add LinuxGuardEventFile / LinuxGuardEventNet here. */
};

/*
 * One record per successful exec. Layout must stay in sync with
 * agent/collector/schema.py (LoaderEvent).
 */
struct process_event {
	__u32 type;		 /* enum linuxguard_event_type */
	__u32 pid;		 /* tgid of the new process */
	__u32 ppid;		 /* tgid of real_parent */
	__u32 uid;		 /* real uid at exec time */
	__u64 ktime_ns;		 /* bpf_ktime_get_ns() */
	char comm[TASK_COMM_LEN];	 /* bpf_get_current_comm() */
	char filename[FILENAME_LEN];	 /* exec path, NUL-terminated */
};

#endif /* LINUXGUARD_COMMON_H */
