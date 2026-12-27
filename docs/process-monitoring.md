# Process monitoring (Phase 4)

First real LinuxGuard component: capture every successful `execve` on the
host with an eBPF tracepoint, ship it through a ring buffer to a libbpf
loader, enrich and validate it in a Python collector.

```
sched:sched_process_exec (kernel)
        │  struct linuxguard_event
        ▼
BPF ring buffer "events"          agent/ebpf/process_monitor.bpf.c
        │
        ▼
linuxguard-loader (libbpf, root)  agent/loader/linuxguard_loader.c
        │  one JSON line per event on stdout
        ▼
collector (pydantic v2)           agent/collector/collector.py
        │  + event_id, timestamp, host, parent name, schema validation
        ▼
stdout / --server-url stub (Phase 7)
```

(Phase 5 renamed `struct process_event` to the shared
`struct linuxguard_event` in `common.h`, so all three monitors use one
record layout; the loader now also attaches the file and network
programs — see `docs/file-monitoring.md` and
`docs/network-monitoring.md`.)

All commands below were run in the Multipass VM `linuxguard-vm`
(Ubuntu 24.04, kernel `6.8.0-155-generic`, clang 18.1.3, libbpf-dev 1.3.0).
`vmlinux.h` is generated per VM and **not committed** (see `.gitignore`).

## Build

```bash
# once per VM: generate vmlinux.h from the running kernel's BTF
sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > agent/ebpf/vmlinux.h

make -C agent
```

Real output (clean build, `-Wall -Wextra`, no warnings):

```text
clang -target bpf -O2 -g -Wall -Wextra -I ebpf -c ebpf/process_monitor.bpf.c -o ebpf/process_monitor.bpf.o
cc -Wall -Wextra -O2 -o loader/linuxguard-loader loader/linuxguard_loader.c -lbpf -lelf -lz
```

## Tracepoint format (read from the VM first)

`/sys/kernel/debug/tracing/events/sched/sched_process_exec/format`:

```text
field:__data_loc char[] filename;	offset:8;	size:4;	signed:0;
field:pid_t pid;	offset:12;	size:4;	signed:1;
field:pid_t old_pid;	offset:16;	size:4;	signed:1;
```

The matching struct in the generated `vmlinux.h`:

```c
struct trace_event_raw_sched_process_exec {
	struct trace_entry ent;
	u32 __data_loc_filename;
	pid_t pid;
	pid_t old_pid;
	char __data[0];
};
```

`__data_loc` packs `(offset << 16) | len`; the BPF program reads the low
16 bits as the byte offset of the filename string inside the record.
`pid`/`ppid`/`uid` are taken from current-task helpers instead
(the tracepoint fires while `current` **is** the new process).

## Run

```bash
cd ~/linuxguard
python -m agent.collector.collector        # spawns: sudo -n agent/loader/linuxguard-loader
```

While attached, `bpftool` shows the program:

```text
106: tracepoint  name handle_exec  tag 2aec047722a3aa85  gpl
	loaded_at 2026-12-26T02:14:08+0530  uid 0
	xlated 416B  jited 241B  memlock 4096B  map_ids 12
	btf_id 96
```

Collector stderr (loader diagnostics pass through):

```text
linuxguard-loader: attached sched:sched_process_exec, streaming JSON...
```

## Real events

Test sequence run while the collector was live
(`ls /etc/hostname`, `sleep 2`, `sleep 10`, `python3 --version`,
`bash -c "echo phase4-bash-exec"`). Excerpts of the actual stdout
(event IDs and timestamps from that run):

```json
{"schema_version":1,"event_id":"cfc3c0a8-e2a5-47e0-9545-6b83f2efc516","timestamp":"2026-12-25T20:44:10.561Z","host":{"name":"linuxguard-vm"},"event":{"category":"process","action":"process_exec","outcome":"success"},"process":{"pid":8556,"ppid":8544,"name":"ls","executable":"/usr/bin/ls","parent":{"name":"bash"}},"user":{"id":1000}}
{"schema_version":1,"event_id":"52069180-e312-4d8c-9c81-e56cf8145a43","timestamp":"2026-12-25T20:44:10.565Z","host":{"name":"linuxguard-vm"},"event":{"category":"process","action":"process_exec","outcome":"success"},"process":{"pid":8557,"ppid":8544,"name":"sleep","executable":"/usr/bin/sleep","parent":{"name":"bash"}},"user":{"id":1000}}
{"schema_version":1,"event_id":"1732bb0a-0c30-4e77-978b-97a0376bb5e4","timestamp":"2026-12-25T20:44:12.568Z","host":{"name":"linuxguard-vm"},"event":{"category":"process","action":"process_exec","outcome":"success"},"process":{"pid":8558,"ppid":8544,"name":"sleep","executable":"/usr/bin/sleep","parent":{"name":"bash"}},"user":{"id":1000}}
{"schema_version":1,"event_id":"9515af64-545d-4492-84ea-b59844f2da0f","timestamp":"2026-12-25T20:44:22.573Z","host":{"name":"linuxguard-vm"},"event":{"category":"process","action":"process_exec","outcome":"success"},"process":{"pid":8561,"ppid":8544,"name":"python3","executable":"/usr/bin/python3","parent":{"name":"bash"}},"user":{"id":1000}}
{"schema_version":1,"event_id":"fbf2c019-6ab7-4d72-8795-20f5b67c024c","timestamp":"2026-12-25T20:44:22.578Z","host":{"name":"linuxguard-vm"},"event":{"category":"process","action":"process_exec","outcome":"success"},"process":{"pid":8562,"ppid":8544,"name":"bash","executable":"/usr/bin/bash","parent":{"name":"bash"}},"user":{"id":1000}}
```

Checks against the real data:

* `ls` at `20:44:10.561`, first `sleep` at `20:44:10.565` — sub-10 ms
  detection latency for the trigger commands.
* The 10 s `sleep` (`pid 8558`, `20:44:12.568`) and `python3`
  (`pid 8561`, `20:44:22.573`) differ by **10.005 s** — matches the
  `sleep 10` in the script.
* Clean shutdown: `kill -TERM` on the collector → exit code 0, no
  `collector`/`linuxguard-loader` processes left.

The run also captured its own helper commands (`sudo`, `bpftool`,
`uname`, `basename` — the bpftool inspection above). The agent observes
the whole host, including itself; exec events are still unfiltered.
(Phase 5 added a lab-folder allowlist for *file* events only — exec
and network events remain host-wide.)

## Offline mode (`--stdin`)

The same collector can re-process recorded loader lines without root:

```bash
sudo -n ./agent/loader/linuxguard-loader > /tmp/raw.json   # capture raw lines
python -m agent.collector.collector --stdin < /tmp/raw.json
```

Raw loader line (C side):

```json
{"event_type":"process_exec","pid":7826,"ppid":999999,"uid":1000,"comm":"ls","parent_comm":"","filename":"/usr/bin/ls","ktime_ns":92267832860242}
```

Enriched result (same event, replayed with a dead parent pid 999999;
`parent` is omitted because both the event-time `parent_comm` capture
and the `/proc/<ppid>/comm` fallback are best effort for a pid that
does not exist — since Phase 5 the collector drops null optional
fields with `model_dump_json(exclude_none=True)`):

```json
{"schema_version":1,"event_id":"506c4f0b-e858-4c56-a81d-f071ffe60791","timestamp":"2026-12-25T20:34:36.231Z","host":{"name":"linuxguard-vm"},"event":{"category":"process","action":"process_exec","outcome":"success"},"process":{"pid":7826,"ppid":999999,"name":"ls","executable":"/usr/bin/ls"},"user":{"id":1000}}
```

## Design notes

* **Timestamps** — the loader reports `ktime_ns` (kernel
  `bpf_ktime_get_ns()`, CLOCK_MONOTONIC/boot epoch). The collector
  captures `time.time() - clock_gettime(CLOCK_BOOTTIME)` once at startup
  and computes `timestamp = offset + ktime_ns` as ISO 8601 UTC with
  milliseconds (`…Z`). On this VM (never suspended) BOOTTIME and
  MONOTONIC epochs coincide.
* **Validation** — `agent/collector/schema.py` (pydantic v2) rejects
  unknown `schema_version`, missing fields, wrong types, non-UUID
  `event_id` and non-`Z` timestamps. Invalid loader lines are reported
  on stderr and skipped; valid events are printed with
  `event.model_dump_json(exclude_none=True)` (null optional fields such
  as `parent` are omitted — Phase 5 change).
* **Shutdown** — the collector waits on `select()` with a 0.5 s timeout
  so SIGTERM/SIGINT (which only set a flag) are noticed promptly; it then
  terminates the loader (`sudo` → SIGTERM) and exits 0.
* **`--server-url`** — Phase 7 ingestion stub: batches of 50 events or
  1 s, `POST {url}/events` with `Authorization: Bearer $API_TOKEN`,
  3 retries with exponential backoff, drops the batch after final
  failure (durable buffering is Phase 7 work).

## Tests

```bash
make check
```

`tests/test_schema.py` covers: valid event passes, missing field fails,
wrong type fails, unknown `schema_version` fails, plus UUID/timestamp
rules and loader-line validation. Phase 5 extended the same file with
all four loader event types and the file/network final events —
29 tests total with the repo-structure checks.

## Screenshots

TODO (user): capture terminal screenshots of
1. `make -C agent` build,
2. live collector streaming while running `ls` in a second terminal,
3. `bpftool prog show name handle_exec` during a run.
