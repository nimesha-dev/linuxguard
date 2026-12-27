// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * linuxguard-loader: load the three BPF objects (process, file, net),
 * attach every program to its tracepoint, drain all "events" ring
 * buffers, print one JSON object per line to stdout.
 *
 * JSON lines are consumed by agent/collector/collector.py (or piped
 * anywhere with --stdin). No libbpf skeleton: the .bpf.o files are
 * opened at runtime so a rebuild does not require regenerating C code.
 *
 * A "stats" ARRAY map per object counts dropped events (ring buffer
 * full); totals are printed to stderr every ~5 s and at shutdown.
 *
 * Usage: linuxguard-loader [ebpf-dir]
 *        (default: <dir-of-exe>/../ebpf)
 */

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <inttypes.h>
#include <linux/types.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "../ebpf/common.h"

#define MAX_OBJECTS 3
#define MAX_LINKS 8
#define STATS_INTERVAL_ITERS 50 /* poll interval is 100 ms -> 5 s */

static volatile sig_atomic_t exiting;

static void handle_signal(int sig)
{
	(void)sig;
	exiting = 1;
}

struct prog_attach {
	const char *prog_name;
	const char *category;
	const char *tp_name;
};

struct object_spec {
	const char *file_name;
	struct prog_attach progs[4];
	int nprogs;
	const char *stat_label;
};

static const struct object_spec specs[MAX_OBJECTS] = {
	{ "process_monitor.bpf.o",
	  { { "handle_exec", "sched", "sched_process_exec" } },
	  1,
	  "exec" },
	{ "file_monitor.bpf.o",
	  { { "handle_file_open", "syscalls", "sys_enter_openat" },
	    { "handle_file_delete_at", "syscalls", "sys_enter_unlinkat" },
	    { "handle_file_delete", "syscalls", "sys_enter_unlink" } },
	  3,
	  "file" },
	{ "net_monitor.bpf.o",
	  { { "handle_net_connect", "syscalls", "sys_enter_connect" } },
	  1,
	  "net" },
};

/* Escape a C string for embedding inside a JSON string literal. */
static void json_escape(char *dst, size_t dst_sz, const char *src)
{
	size_t j = 0;

	if (dst_sz == 0)
		return;
	for (size_t i = 0; src[i] != '\0'; i++) {
		unsigned char c = (unsigned char)src[i];
		int n;

		if (j + 7 >= dst_sz) /* room for \u00XX + NUL */
			break;
		switch (c) {
		case '"':
			dst[j++] = '\\';
			dst[j++] = '"';
			break;
		case '\\':
			dst[j++] = '\\';
			dst[j++] = '\\';
			break;
		case '\n':
			dst[j++] = '\\';
			dst[j++] = 'n';
			break;
		case '\r':
			dst[j++] = '\\';
			dst[j++] = 'r';
			break;
		case '\t':
			dst[j++] = '\\';
			dst[j++] = 't';
			break;
		default:
			if (c < 0x20) {
				n = snprintf(dst + j, dst_sz - j,
					     "\\u%04x", c);
				if (n > 0)
					j += (size_t)n;
			} else {
				dst[j++] = (char)c;
			}
		}
	}
	dst[j] = '\0';
}

static const char *event_type_str(__u32 type)
{
	switch (type) {
	case LINUXGUARD_EVENT_PROCESS_EXEC:
		return "process_exec";
	case LINUXGUARD_EVENT_FILE_OPEN:
		return "file_open";
	case LINUXGUARD_EVENT_FILE_DELETE:
		return "file_delete";
	case LINUXGUARD_EVENT_NET_CONNECT:
		return "net_connect";
	default:
		return "unknown";
	}
}

static void print_common(const struct linuxguard_event *e, char *comm_esc,
			 char *filename_esc)
{
	char pcomm_esc[TASK_COMM_LEN * 6 + 1];

	json_escape(comm_esc, TASK_COMM_LEN * 6 + 1, e->comm);
	json_escape(pcomm_esc, TASK_COMM_LEN * 6 + 1, e->parent_comm);
	json_escape(filename_esc, FILENAME_LEN * 6 + 1, e->filename);
	printf("{\"event_type\":\"%s\",\"pid\":%u,\"ppid\":%u,\"uid\":%u,"
	       "\"comm\":\"%s\",\"parent_comm\":\"%s\"",
	       event_type_str(e->type), e->pid, e->ppid, e->uid, comm_esc,
	       pcomm_esc);
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	const struct linuxguard_event *e = data;
	char comm_esc[TASK_COMM_LEN * 6 + 1];
	char filename_esc[FILENAME_LEN * 6 + 1];
	char ip[INET6_ADDRSTRLEN];

	(void)ctx;
	if (data_sz < sizeof(*e))
		return 0;

	switch (e->type) {
	case LINUXGUARD_EVENT_PROCESS_EXEC:
	case LINUXGUARD_EVENT_FILE_DELETE:
		print_common(e, comm_esc, filename_esc);
		printf(",\"filename\":\"%s\",\"ktime_ns\":%" PRIu64 "}\n",
		       filename_esc, (uint64_t)e->ktime_ns);
		break;
	case LINUXGUARD_EVENT_FILE_OPEN:
		print_common(e, comm_esc, filename_esc);
		printf(",\"filename\":\"%s\",\"flags\":%u,"
		       "\"ktime_ns\":%" PRIu64 "}\n",
		       filename_esc, e->flags, (uint64_t)e->ktime_ns);
		break;
	case LINUXGUARD_EVENT_NET_CONNECT:
		print_common(e, comm_esc, filename_esc);
		if (!inet_ntop(e->af, e->addr, ip, sizeof(ip)))
			snprintf(ip, sizeof(ip), "?");
		printf(",\"af\":%u,\"ip\":\"%s\",\"port\":%u,"
		       "\"ktime_ns\":%" PRIu64 "}\n",
		       e->af, ip, (unsigned)ntohs(e->port),
		       (uint64_t)e->ktime_ns);
		break;
	default:
		break;
	}
	fflush(stdout);
	return 0;
}

static void print_stats(const int *stat_fds, const char *const *labels,
			int nstat)
{
	__u32 key = 0;
	__u64 val;

	fprintf(stderr, "linuxguard-loader: stats dropped:");
	for (int i = 0; i < nstat; i++) {
		val = 0;
		if (bpf_map_lookup_elem(stat_fds[i], &key, &val) != 0)
			val = 0;
		fprintf(stderr, " %s=%" PRIu64, labels[i], (uint64_t)val);
	}
	fprintf(stderr, "\n");
	fflush(stderr);
}

/* Default ebpf dir: sibling ../ebpf of this executable's directory. */
static int default_ebpf_dir(char *buf, size_t buf_sz)
{
	char exe[PATH_MAX];
	ssize_t n;
	char *slash;

	n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (n < 0)
		return -1;
	exe[n] = '\0';
	slash = strrchr(exe, '/');
	if (!slash)
		return -1;
	*slash = '\0'; /* .../agent/loader */
	slash = strrchr(exe, '/');
	if (!slash)
		return -1;
	*slash = '\0'; /* .../agent */
	if ((size_t)snprintf(buf, buf_sz, "%s/ebpf", exe) >= buf_sz)
		return -1;
	return 0;
}

int main(int argc, char **argv)
{
	struct bpf_object *objs[MAX_OBJECTS] = { NULL };
	struct bpf_link *links[MAX_LINKS] = { NULL };
	struct ring_buffer *rb = NULL;
	char ebpf_dir[PATH_MAX];
	char obj_path[PATH_MAX + 64];
	int stat_fds[MAX_OBJECTS] = { -1 };
	const char *stat_labels[MAX_OBJECTS] = { NULL };
	int nlinks = 0, nstat = 0, nobjs = 0;
	int err = 0, iter = 0;

	if (argc > 1) {
		if ((size_t)snprintf(ebpf_dir, sizeof(ebpf_dir), "%s",
				     argv[1]) >= sizeof(ebpf_dir)) {
			fprintf(stderr,
				"linuxguard-loader: ebpf dir too long\n");
			return 1;
		}
	} else if (default_ebpf_dir(ebpf_dir, sizeof(ebpf_dir)) != 0) {
		fprintf(stderr,
			"linuxguard-loader: cannot derive ebpf dir; pass it as argv[1]\n");
		return 1;
	}

	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	for (int i = 0; i < MAX_OBJECTS; i++) {
		const struct object_spec *spec = &specs[i];
		struct bpf_object *obj;
		struct bpf_map *map;

		snprintf(obj_path, sizeof(obj_path), "%s/%s", ebpf_dir,
			 spec->file_name);
		obj = bpf_object__open_file(obj_path, NULL);
		if (!obj) {
			err = -errno;
			fprintf(stderr,
				"linuxguard-loader: failed to open %s: %s\n"
				"build first: make -C agent  (vmlinux.h must exist)\n",
				obj_path, strerror(errno));
			goto cleanup;
		}
		objs[nobjs++] = obj;

		err = bpf_object__load(obj);
		if (err) {
			fprintf(stderr,
				"linuxguard-loader: failed to load %s: %d\n",
				spec->file_name, err);
			goto cleanup;
		}

		for (int p = 0; p < spec->nprogs; p++) {
			const struct prog_attach *pa = &spec->progs[p];
			struct bpf_program *prog;
			struct bpf_link *link;

			prog = bpf_object__find_program_by_name(obj,
								pa->prog_name);
			if (!prog) {
				fprintf(stderr,
					"linuxguard-loader: program %s not found in %s\n",
					pa->prog_name, spec->file_name);
				err = -ENOENT;
				goto cleanup;
			}
			link = bpf_program__attach_tracepoint(prog,
							      pa->category,
							      pa->tp_name);
			err = libbpf_get_error(link);
			if (err) {
				fprintf(stderr,
					"linuxguard-loader: failed to attach %s:%s: %d\n",
					pa->category, pa->tp_name, err);
				link = NULL;
				goto cleanup;
			}
			links[nlinks++] = link;
			fprintf(stderr,
				"linuxguard-loader: attached %s:%s (%s)\n",
				pa->category, pa->tp_name, pa->prog_name);
		}

		map = bpf_object__find_map_by_name(obj, "events");
		if (!map) {
			fprintf(stderr,
				"linuxguard-loader: map events not found in %s\n",
				spec->file_name);
			err = -ENOENT;
			goto cleanup;
		}
		if (!rb) {
			rb = ring_buffer__new(bpf_map__fd(map), handle_event,
					      NULL, NULL);
			if (!rb) {
				err = -errno;
				fprintf(stderr,
					"linuxguard-loader: ring buffer create failed: %s\n",
					strerror(errno));
				goto cleanup;
			}
		} else if (ring_buffer__add(rb, bpf_map__fd(map), handle_event,
					    NULL)) {
			err = -errno;
			fprintf(stderr,
				"linuxguard-loader: ring buffer add failed: %s\n",
				strerror(errno));
			goto cleanup;
		}

		map = bpf_object__find_map_by_name(obj, "stats");
		if (map) {
			stat_fds[nstat] = bpf_map__fd(map);
			stat_labels[nstat] = spec->stat_label;
			nstat++;
		}
	}

	fprintf(stderr, "linuxguard-loader: streaming JSON...\n");

	while (!exiting) {
		err = ring_buffer__poll(rb, 100 /* ms */);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr,
				"linuxguard-loader: ring buffer poll error: %d\n",
				err);
			break;
		}
		if (++iter % STATS_INTERVAL_ITERS == 0)
			print_stats(stat_fds, stat_labels, nstat);
	}
	print_stats(stat_fds, stat_labels, nstat);

cleanup:
	for (int i = 0; i < nlinks; i++)
		bpf_link__destroy(links[i]);
	ring_buffer__free(rb);
	for (int i = 0; i < nobjs; i++)
		bpf_object__close(objs[i]);
	return err < 0 ? 1 : 0;
}
