#ifndef LINUXGUARD_COMMON_H
#define LINUXGUARD_COMMON_H

/*
 * Shared definitions between the BPF programs (kernel space) and the
 * libbpf loader (user space). Kept free of kernel-only or libc-only
 * headers so both sides can include it:
 *   - BPF side: after vmlinux.h (provides __u32/__u64)
 *   - loader:  after <linux/types.h> (provides __u32/__u64)
 */

#define TASK_COMM_LEN 16
#define FILENAME_LEN 256
#define ADDR_LEN 16 /* IPv6-sized; IPv4 uses the first 4 bytes */

/* Address families (values from <linux/socket.h>; not present in
 * vmlinux.h on kernel 6.8.0-155). */
#define LG_AF_INET 2
#define LG_AF_INET6 10

/* Event type discriminator stored in every ring-buffer record. */
enum linuxguard_event_type {
	LINUXGUARD_EVENT_PROCESS_EXEC = 1,
	LINUXGUARD_EVENT_FILE_OPEN = 2,
	LINUXGUARD_EVENT_FILE_DELETE = 3,
	LINUXGUARD_EVENT_NET_CONNECT = 4,
};

/*
 * One record per event, shared by all three BPF objects. Fields that
 * do not apply to an event type are zero. Layout must stay in sync
 * with agent/collector/schema.py (Loader*Event models).
 */
struct linuxguard_event {
	__u32 type;		  /* enum linuxguard_event_type */
	__u32 pid;		  /* tgid of the process */
	__u32 ppid;		  /* tgid of real_parent */
	__u32 uid;		  /* real uid */
	__u64 ktime_ns;		  /* bpf_ktime_get_ns() */
	char comm[TASK_COMM_LEN];	  /* bpf_get_current_comm() */
	char parent_comm[TASK_COMM_LEN];	  /* real_parent comm at event time */
	char filename[FILENAME_LEN];	  /* exec path / file path ("" for net) */
	__u32 flags;		  /* open(2) flags (file_open only) */
	__u32 af;		  /* LG_AF_INET / LG_AF_INET6 (net only) */
	__u16 port;		  /* destination port, network byte order */
	__u16 _pad;
	__u8 addr[ADDR_LEN];	  /* ipv4: first 4 bytes; ipv6: all 16 */
};

#endif /* LINUXGUARD_COMMON_H */
