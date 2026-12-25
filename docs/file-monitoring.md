# File monitoring (Phase 5)

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Phase** | 5 (file and network monitoring) |
| **Status** | Complete — real outputs recorded, screenshots TODO |
| **Last updated** | 2026-12-26 |

`file_open` and `file_delete` events, restricted to the lab folder,
from three syscall-entry tracepoints through the shared multi-program
loader to the pydantic collector.

```
sys_enter_openat / sys_enter_unlinkat / sys_enter_unlink   (kernel)
        │  struct linuxguard_event  (lab-prefix filter in BPF)
        ▼
BPF ring buffer "events"          agent/ebpf/file_monitor.bpf.c
        │  + "stats" map (dropped counter)
        ▼
linuxguard-loader (libbpf, root)  agent/loader/linuxguard_loader.c
        │  one JSON line per event on stdout (all 5 programs share
        │  one loader process; stats to stderr every ~5 s)
        ▼
collector (pydantic v2)           agent/collector/collector.py
        │  + file.path, file.flags, file.access (flags & 3),
        │    event.outcome = "unknown"
        ▼
stdout / --server-url stub (Phase 7)
```

All commands below were run in the Multipass VM `linuxguard-vm`
(kernel `6.8.0-155-generic`, clang 18.1.3, libbpf-dev 1.3.0).

## Tracepoint formats (read from the VM first)

`/sys/kernel/debug/tracing/events/syscalls/sys_enter_openat/format`
(ID 702) — arguments start after the 16-byte trace entry +
`__syscall_nr`:

```text
	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
	field:int dfd;	offset:16;	size:8;	signed:0;
	field:const char * filename;	offset:24;	size:8;	signed:0;
	field:int flags;	offset:32;	size:8;	signed:0;
	field:umode_t mode;	offset:40;	size:8;	signed:0;
```

`sys_enter_unlinkat` (ID 804): `dfd@16, pathname@24, flag@32`.
`sys_enter_unlink` (ID 802): `pathname@16` only.

**Why two delete hooks.** `strace` on this kernel shows coreutils `rm`
calls `unlinkat`, while Python `os.unlink` calls `unlink`. Hooking only
`unlinkat` (the starting point in `docs/event-schema.md` section 4)
would silently miss the Python path, so `file_monitor.bpf.c` attaches
all three programs. `docs/event-schema.md` now records
`sys_enter_unlink` as an additional `file_delete` source.

**No per-syscall structs in `vmlinux.h`.** On this kernel `vmlinux.h`
only contains the generic `trace_event_raw_sys_enter { long id;
unsigned long args[6]; }` — not `trace_event_raw_sys_enter_openat` and
friends. The BPF source therefore defines the record layout itself
(verified against the format files above), and direct context
dereferences were confirmed to pass the verifier with `bpftool prog
load` before being used.

## Scope: lab folder only

Recording every `openat` on the host would drown the pipeline (dozens
per second from systemd, snapd, …). `file_monitor.bpf.c` therefore
keeps an event only when the path starts with the compile-time
constant:

```c
#define LG_LAB_PREFIX "/home/ubuntu/linuxguard-lab/"
```

The compare is an unrolled byte loop against the constant — bounded and
verifier-friendly. Two consequences, both intentional:

* **Relative paths are not resolved.** `cat fake_shadow` from inside
  the lab folder passes `fake_shadow` (no prefix) and is *not* recorded.
  Only absolute paths under the prefix match. Documented limitation;
  a cwd-aware filter is future work.
* **`/etc/hostname` and friends never reach userspace** — the negative
  test below proves it.

## Build

```bash
make -C agent
```

Real output (clean build, `-Wall -Wextra`, no warnings):

```text
clang -target bpf -O2 -g -Wall -Wextra -I ebpf -c ebpf/process_monitor.bpf.c -o ebpf/process_monitor.bpf.o
clang -target bpf -O2 -g -Wall -Wextra -I ebpf -c ebpf/file_monitor.bpf.c -o ebpf/file_monitor.bpf.o
clang -target bpf -O2 -g -Wall -Wextra -I ebpf -c ebpf/net_monitor.bpf.c -o ebpf/net_monitor.bpf.o
cc -Wall -Wextra -O2 -o loader/linuxguard-loader loader/linuxguard_loader.c -lbpf -lelf -lz
```

## Run

```bash
cd ~/linuxguard
python -m agent.collector.collector        # spawns: sudo -n agent/loader/linuxguard-loader
```

While attached, `bpftool prog show` lists all five programs (three of
them file hooks):

```text
148: tracepoint  name handle_file_open  tag f88417d227cb5ebf  gpl
	loaded_at 2026-12-26T02:56:21+0530  uid 0
149: tracepoint  name handle_file_delete_at  tag e731d91fdb97f440  gpl
	loaded_at 2026-12-26T02:56:21+0530  uid 0
150: tracepoint  name handle_file_delete  tag b09cb2295d5f70ed  gpl
	loaded_at 2026-12-26T02:56:21+0530  uid 0
```

Collector stderr (loader diagnostics + dropped-event stats):

```text
linuxguard-loader: attached sched:sched_process_exec (handle_exec)
linuxguard-loader: attached syscalls:sys_enter_openat (handle_file_open)
linuxguard-loader: attached syscalls:sys_enter_unlinkat (handle_file_delete_at)
linuxguard-loader: attached syscalls:sys_enter_unlink (handle_file_delete)
linuxguard-loader: attached syscalls:sys_enter_connect (handle_net_connect)
linuxguard-loader: streaming JSON...
linuxguard-loader: stats dropped: exec=0 file=0 net=0
```

`stats` is a per-object `BPF_MAP_TYPE_ARRAY` with one `u64`; the BPF
program increments it with `__sync_fetch_and_add` whenever
`bpf_ringbuf_reserve` fails. The loader reads all three counters every
~5 s and once more at shutdown — **stdout stays pure JSON**, stats go
to stderr.

## Real events

Test sequence run while the collector was live: `cat fake_shadow`,
`echo … >> test.txt`, `cat /etc/hostname` (negative),
`python3 -c 'os.unlink(test.txt)'`, recreate + `rm test.txt`,
`python3 -m http.server 8080 --bind 127.0.0.1` + `curl`. Excerpts of
the actual stdout (event IDs and timestamps from that run):

```json
{"schema_version":1,"event_id":"4f6118e8-b4b0-4e4d-bc5e-b28aea0e3174","timestamp":"2026-12-25T21:25:44.562Z","host":{"name":"linuxguard-vm"},"event":{"category":"file","action":"file_open","outcome":"unknown"},"process":{"pid":9863,"ppid":9853,"name":"cat","parent":{"name":"bash"}},"user":{"id":1000},"file":{"path":"/home/ubuntu/linuxguard-lab/fake_shadow","flags":0,"access":"read"}}
{"schema_version":1,"event_id":"05b5759c-9ea8-4199-a662-bbef01054f81","timestamp":"2026-12-25T21:25:44.563Z","host":{"name":"linuxguard-vm"},"event":{"category":"file","action":"file_open","outcome":"unknown"},"process":{"pid":9853,"ppid":9852,"name":"bash","parent":{"name":"sshd"}},"user":{"id":1000},"file":{"path":"/home/ubuntu/linuxguard-lab/test.txt","flags":1089,"access":"write"}}
{"schema_version":1,"event_id":"8641a257-69f8-4e7f-8c47-abe97f181ff8","timestamp":"2026-12-25T21:25:44.624Z","host":{"name":"linuxguard-vm"},"event":{"category":"file","action":"file_delete","outcome":"unknown"},"process":{"pid":9865,"ppid":9853,"name":"python3","parent":{"name":"bash"}},"user":{"id":1000},"file":{"path":"/home/ubuntu/linuxguard-lab/test.txt"}}
{"schema_version":1,"event_id":"6c6d1d08-9b53-400a-ba35-c7b9a0dbcdaa","timestamp":"2026-12-25T21:25:44.641Z","host":{"name":"linuxguard-vm"},"event":{"category":"file","action":"file_delete","outcome":"unknown"},"process":{"pid":9866,"ppid":9853,"name":"rm","parent":{"name":"bash"}},"user":{"id":1000},"file":{"path":"/home/ubuntu/linuxguard-lab/test.txt"}}
```

Checks against the real data:

* **Both delete syscalls captured**: `python3` (`os.unlink` →
  `sys_enter_unlink`) at `.624` and `rm` (`sys_enter_unlinkat`) at
  `.641` — same file, two different syscalls, two events.
* **Negative test passed**: `cat /etc/hostname` produced an exec event
  but **no** `file_open` for `/etc/hostname` — the lab-prefix filter
  dropped it in the kernel.
* `event.outcome` is `"unknown"` everywhere: these are syscall-*entry*
  hooks; the return value does not exist yet when we record.

## Flag decoding table

`file.access` is computed in the collector from the lowest two bits
(the access mode, `flags & 0o3`), per `open(2)`. Values confirmed
against the VM (`python3 -c 'import os; print(os.O_*)'` and
`/usr/include/asm-generic/fcntl.h`):

| Constant | Octal | Decimal | Meaning |
|---|---|---|---|
| `O_RDONLY` | `0o0` | 0 | read |
| `O_WRONLY` | `0o1` | 1 | write |
| `O_RDWR` | `0o2` | 2 | read and write |
| `O_CREAT` | `0o100` | 64 | create if missing |
| `O_TRUNC` | `0o1000` | 512 | truncate to zero |
| `O_APPEND` | `0o2000` | 1024 | append on write |
| `O_DIRECTORY` | `0o200000` | 65536 | must be a directory |
| `O_CLOEXEC` | `0o2000000` | 524288 | close on exec |

Decode rule: `mode = flags & 3` → `0` read, `1` write, `2`
read_write; mode `3` is invalid and rejected with a stderr warning
(`decode_access` in `agent/collector/collector.py`). Observed flags in
the real run:

| flags | Octal | Bits | Decoded |
|---|---|---|---|
| 0 | `0o0` | `O_RDONLY` | `read` (cat fake_shadow) |
| 1089 | `0o2101` | `O_WRONLY\|O_CREAT\|O_APPEND` | `write` (echo >> test.txt) |
| 577 | `0o1101` | `O_WRONLY\|O_CREAT\|O_TRUNC` | `write` (echo > test.txt) |
| 578 | `0o1102` | `O_RDWR\|O_CREAT\|O_TRUNC` | `read_write` (stdin demo) |
| 591872 | `0o2204000` | `O_DIRECTORY\|O_CLOEXEC` | `read` (http.server opens the lab dir) |

## Offline mode (`--stdin`)

```bash
printf '%s\n' \
  '{"event_type":"file_open","pid":43,"ppid":41,"uid":1000,"comm":"vi","filename":"/home/ubuntu/linuxguard-lab/notes.txt","flags":578,"ktime_ns":1000001000}' \
  | python -m agent.collector.collector --stdin
```

Real output (same line, enriched):

```json
{"schema_version":1,"event_id":"2a4911dd-0115-4dc3-81d4-aa3e5f7ad01f","timestamp":"2026-12-24T18:56:49.398Z","host":{"name":"linuxguard-vm"},"event":{"category":"file","action":"file_open","outcome":"unknown"},"process":{"pid":43,"ppid":41,"name":"vi","parent":{"name":"irq/9-acpi"}},"user":{"id":1000},"file":{"path":"/home/ubuntu/linuxguard-lab/notes.txt","flags":578,"access":"read_write"}}
```

(`parent` is looked up best-effort from `/proc`; pid 41 on this VM is
`irq/9-acpi`. `file_delete` events carry only `file.path` — no
`flags`/`access`, per schema section 5.3 — and null optional fields
are omitted from the JSON by `model_dump_json(exclude_none=True)`.)

## Design notes

* **Filter in the kernel, not Python.** Dropping non-lab paths in the
  BPF program keeps the ring buffer (256 KiB) and the collector free of
  noise; the cost is the hardcoded prefix (single-VM project, matches
  `docs/scope.md`).
* **One struct for all event types.** `struct linuxguard_event` in
  `agent/ebpf/common.h` carries the common fields plus per-type
  payloads (`filename`, `flags`, `af`, `port`, `addr`); unused fields
  are zeroed. The loader switches on `type` to print the right JSON.
* **`dfd` is ignored.** Absolute lab paths do not need the directory
  fd; `AT_FDCWD`-relative paths are outside the filter anyway.
* **Dropped events are counted, never hidden.** Ring-buffer-full
  drops increment the `stats` map; the counter is reported on stderr
  (`exec=0 file=0 net=0` in the run above — zero drops).

## Tests

```bash
make check
```

`tests/test_schema.py` (29 tests total with repo checks): loader-line
validation for all four types, missing-`flags` rejection, file/net final
events, `outcome` must be `unknown` for file events, and
`decode_access` for `0/1/2/578/65` plus rejection of mode 3.

## Screenshots

TODO (user): capture terminal screenshots of
1. live collector while creating/deleting a file in the lab folder,
2. `bpftool prog show name handle_file_open` during a run.
