// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * linuxguard-loader: attach to sched:sched_process_exec, drain the
 * "events" ring buffer, print one JSON object per line to stdout.
 *
 * JSON lines are consumed by agent/collector/collector.py (or piped
 * anywhere with --stdin). No libbpf skeleton: the .bpf.o is opened
 * at runtime so a rebuild does not require regenerating C code.
 *
 * Usage: linuxguard-loader [path/to/process_monitor.bpf.o]
 *        (default: <dir-of-exe>/../ebpf/process_monitor.bpf.o)
 */

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#include <inttypes.h>
#include <linux/types.h>

#include <bpf/libbpf.h>

#include "../ebpf/common.h"

static volatile sig_atomic_t exiting;

static void handle_signal(int sig)
{
	(void)sig;
	exiting = 1;
}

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
	default:
		return "unknown";
	}
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	const struct process_event *e = data;
	char comm_esc[TASK_COMM_LEN * 6 + 1];
	char filename_esc[FILENAME_LEN * 6 + 1];

	(void)ctx;
	if (data_sz < sizeof(*e))
		return 0;

	json_escape(comm_esc, sizeof(comm_esc), e->comm);
	json_escape(filename_esc, sizeof(filename_esc), e->filename);

	printf("{\"event_type\":\"%s\",\"pid\":%u,\"ppid\":%u,\"uid\":%u,"
	       "\"comm\":\"%s\",\"filename\":\"%s\",\"ktime_ns\":%" PRIu64 "}\n",
	       event_type_str(e->type), e->pid, e->ppid, e->uid,
	       comm_esc, filename_esc, (uint64_t)e->ktime_ns);
	fflush(stdout);
	return 0;
}

/* Default object path: sibling ../ebpf of this executable's directory. */
static int default_obj_path(char *buf, size_t buf_sz)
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
	if ((size_t)snprintf(buf, buf_sz, "%s/ebpf/process_monitor.bpf.o",
			     exe) >= buf_sz)
		return -1;
	return 0;
}

int main(int argc, char **argv)
{
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_map *map;
	struct bpf_link *link = NULL;
	struct ring_buffer *rb = NULL;
	char obj_path[PATH_MAX];
	int err;

	if (argc > 1) {
		if ((size_t)snprintf(obj_path, sizeof(obj_path), "%s",
				     argv[1]) >= sizeof(obj_path)) {
			fprintf(stderr, "linuxguard-loader: object path too long\n");
			return 1;
		}
	} else if (default_obj_path(obj_path, sizeof(obj_path)) != 0) {
		fprintf(stderr,
			"linuxguard-loader: cannot derive object path; pass it as argv[1]\n");
		return 1;
	}

	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		err = -errno;
		fprintf(stderr,
			"linuxguard-loader: failed to open %s: %s\n"
			"build it first: make -C agent  (vmlinux.h must exist)\n",
			obj_path, strerror(errno));
		return -err;
	}

	err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "linuxguard-loader: failed to load BPF object: %d\n",
			err);
		goto cleanup;
	}

	prog = bpf_object__find_program_by_name(obj, "handle_exec");
	if (!prog) {
		fprintf(stderr, "linuxguard-loader: program handle_exec not found\n");
		err = -ENOENT;
		goto cleanup;
	}

	link = bpf_program__attach_tracepoint(prog, "sched",
					      "sched_process_exec");
	err = libbpf_get_error(link);
	if (err) {
		fprintf(stderr,
			"linuxguard-loader: failed to attach sched:sched_process_exec: %d\n",
			err);
		link = NULL;
		goto cleanup;
	}

	map = bpf_object__find_map_by_name(obj, "events");
	if (!map) {
		fprintf(stderr, "linuxguard-loader: map events not found\n");
		err = -ENOENT;
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(map), handle_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "linuxguard-loader: failed to create ring buffer: %s\n",
			strerror(errno));
		goto cleanup;
	}

	fprintf(stderr,
		"linuxguard-loader: attached sched:sched_process_exec, streaming JSON...\n");

	while (!exiting) {
		err = ring_buffer__poll(rb, 100 /* ms */);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "linuxguard-loader: ring buffer poll error: %d\n",
				err);
			break;
		}
	}

cleanup:
	bpf_link__destroy(link);
	ring_buffer__free(rb);
	bpf_object__close(obj);
	return err < 0 ? 1 : 0;
}
