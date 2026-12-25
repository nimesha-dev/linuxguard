# eBPF Fundamentals (study draft)

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Study draft for Phase 3 — I will explain every line of the bootstrap example from memory after the quiz in `docs/learning-log.md` |
| **Last updated** | 2026-12-26 |

> Study draft, not exam answers. Everything below was built and run on my VM (`linuxguard-vm`, kernel 6.8.0-155) — the outputs are real, copied from my terminal.

---

## 1. What eBPF is

eBPF = **extended Berkeley Packet Filter**. It lets you run small programs *inside the Linux kernel* at fixed hook points, without changing or recompiling the kernel.

- Programs are written in C (a restricted subset), compiled to bytecode, and loaded through a syscall.
- Before anything runs, the kernel's **verifier** checks the program. If it cannot prove the program is safe, it is rejected and never loads.
- A typical monitor program does very little: read a few fields at a tracepoint, write one record into a queue. All the heavy work (formatting, sending, storing) happens in user space.

This is exactly what LinuxGuard will do: small observer programs in the kernel, a C loader reading the queue, Python doing everything else.

## 2. The verifier

The verifier is a static analyzer that runs **before** the program ever executes. It simulates every possible path through the program and rejects it if it can prove any of:

- an out-of-bounds memory access,
- an unbounded loop (no guaranteed termination),
- an invalid or unsafe pointer use,
- a helper call with wrong argument types.

Why it matters for safety: a buggy eBPF program cannot crash or corrupt the kernel — it simply fails to load, with an error message naming the offending instruction. That is why we can develop in a VM without fear of bricking anything, and why the loader needs root but the risk stays low.

## 3. Maps

A **map** is a shared data structure between kernel and user space (or between BPF programs). LinuxGuard will use these types:

| Type | What it does | Used in |
|---|---|---|
| `BPF_MAP_TYPE_RINGBUF` | Fast queue: BPF writes records, user space reads them in order | Carrying events out (our main channel) |
| `BPF_MAP_TYPE_HASH` | Key→value store | bootstrap: PID → start time, to compute process lifetime |
| `BPF_MAP_TYPE_ARRAY` | Fixed-size array | bootstrap: `.rodata` (read-only config passed from user space) |

## 4. Ring buffer

The **ring buffer** is a shared-memory queue between kernel and user space:

1. The BPF program calls `bpf_ringbuf_reserve()` to claim space for one record.
2. It fills the record in.
3. `bpf_ringbuf_submit()` publishes it.
4. In user space, `ring_buffer__poll()` wakes up and delivers each record to a callback.

If the consumer is too slow and the buffer fills, new records are dropped — that is why LinuxGuard will keep a **dropped-event counter** (Phase 5) instead of pretending nothing was lost. The kernel also has an older per-CPU "perf buffer"; the ring buffer is the modern replacement: single buffer, ordered, faster.

## 5. Tracepoint vs kprobe

| | Tracepoint | Kprobe |
|---|---|---|
| What it is | A static, documented hook the kernel developers built in | A dynamic probe attached to (almost) any kernel function |
| Stability | Part of the kernel ABI — names and fields stable across versions | Can break if the function signature changes |
| Discovery | `ls /sys/kernel/debug/tracing/events/` | `bpftrace -l 'kprobe:*'` etc. |
| Our choice | **Tracepoints first** (e.g. `sched:sched_process_exec`, `sys_enter_openat`) | Fallback only if no tracepoint exists |

## 6. libbpf, CO-RE and BTF

- **libbpf** — the standard C library that loads `.bpf.o` files, verifies them, attaches them, and gives user space APIs (ring buffer, maps). Our `linuxguard-loader` will use it directly.
- **BTF** (BPF Type Format) — the kernel publishes its struct layouts as type information at `/sys/kernel/btf/vmlinux` (5.9 MB file, checked in Phase 1).
- **CO-RE** (Compile Once, Run Everywhere) — you compile once against `vmlinux.h` (generated from that BTF); at load time libbpf uses BTF to fix up field offsets for *this* kernel. So one `.bpf.o` runs on different kernel versions, even if struct layouts differ. `BPF_CORE_READ()` is the safe read helper that performs this relocation.

## 7. The libbpf-bootstrap `bootstrap` example, line by line

Built and run on my VM. Three files:

### 7.1 `bootstrap.h` — the shared struct

```c
struct event {
	int pid;
	int ppid;
	unsigned exit_code;
	unsigned long long duration_ns;
	char comm[TASK_COMM_LEN];      /* 16 */
	char filename[MAX_FILENAME_LEN]; /* 127 */
	bool exit_event;               /* false = EXEC, true = EXIT */
};
```

One struct, included by **both** the BPF program and the C loader — this guarantees both sides agree on the byte layout. (Our LinuxGuard `common.h` will do the same.)

### 7.2 `bootstrap.bpf.c` — the kernel side

```c
SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
```

- `SEC("tp/sched/sched_process_exec")` tells libbpf: this function attaches to the tracepoint `sched_process_exec` in the `sched` category. The section name *is* the attach instruction.
- `ctx` is the tracepoint's own argument struct — the kernel hands us the event's fields directly.

```c
	pid = bpf_get_current_pid_tgid() >> 32;
	ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&exec_start, &pid, &ts, BPF_ANY);
```

- `bpf_get_current_pid_tgid()` returns a 64-bit value: high 32 bits = TGID (process id), low 32 bits = TID (thread id). `>> 32` keeps the process id.
- `bpf_ktime_get_ns()` = nanoseconds since boot (this is the same clock our `ktime_ns` field will use).
- Record the exec time in the `exec_start` hash so `handle_exit` can compute lifetime.

```c
	e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e)
		return 0;   /* buffer full: drop, never block the kernel */
```

Reserve one record in the ring buffer. **If it fails we just return** — an eBPF program must not sleep or spin waiting; dropping is the safe choice.

```c
	task = (struct task_struct *)bpf_get_current_task();
	e->pid = pid;
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
```

- `bpf_get_current_task()` gives the current `task_struct` (our process control block).
- `BPF_CORE_READ(task, real_parent, tgid)` walks `task → real_parent → tgid` **with CO-RE relocations** — safe, bounds-checked, kernel-version independent. This is where PPID comes from.
- `bpf_get_current_comm()` copies the 16-byte kernel process name (`comm`).

```c
	fname_off = ctx->__data_loc_filename & 0xFFFF;
	bpf_probe_read_str(&e->filename, sizeof(e->filename), (void *)ctx + fname_off);
```

The tracepoint stores the filename as a *relative* offset inside `ctx` (`__data_loc_filename`, low 16 bits = offset). Mask it, add it to `ctx`, and copy the string out with `bpf_probe_read_str` (the safe "read from kernel memory" helper). This is exactly the pattern we will use for `openat`/`unlinkat` paths in Phase 5.

```c
	bpf_ringbuf_submit(e, 0);
```

Publish the record to user space.

`handle_exit` is similar but: ignores thread exits (`pid != tid`), computes `duration_ns` from `exec_start`, sets `exit_event = true` and `exit_code`.

### 7.3 `bootstrap.c` — the user-space loader

```c
skel = bootstrap_bpf__open();          /* open the skeleton (generated code wrapping libbpf) */
skel->rodata->min_duration_ns = ...;   /* pass config into BPF read-only data */
bootstrap_bpf__load(skel);             /* load into kernel -> VERIFIER runs here */
bootstrap_bpf__attach(skel);           /* attach via SEC() names */
rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
while (!exiting) {
    err = ring_buffer__poll(rb, 100);  /* wait up to 100 ms for events */
    ...
}
ring_buffer__free(rb);
bootstrap_bpf__destroy(skel);          /* detach + unload on exit */
```

The **skeleton** (`bootstrap.skel.h`, generated by `bpftool gen skeleton`) is just generated C that knows the BPF object's layout: map names, `rodata`, program pointers. The flow is *open → load (verifier!) → attach → poll → destroy* — this is the exact lifecycle our `linuxguard-loader` will follow in Phase 4.

`handle_event()` is the callback per record: it prints one line (`EXEC`/`EXIT`, comm, pid, ppid, filename). Same idea as our loader printing one JSON line per event.

## 8. Real output from my VM

### 8.1 Build (after installing `libssl-dev` — bpftool needs OpenSSL headers)

```
  BPF      .output/bootstrap.bpf.o
  GEN-SKEL .output/bootstrap.skel.h
  CC       .output/bootstrap.o
  BINARY   bootstrap
```

### 8.2 Running `sudo ./bootstrap` while I ran `ls` in another session

```
TIME     EVENT COMM             PID     PPID    FILENAME/EXIT CODE
01:45:11 EXIT  sleep            6647    6641    [0]
01:45:11 EXEC  ls               6649    6641    /usr/bin/ls
01:45:11 EXIT  ls               6649    6641    [0] (2ms)
01:45:11 EXEC  ls               6650    6641    /usr/bin/ls
01:45:11 EXIT  ls               6650    6641    [0] (1ms)
01:45:11 EXEC  sleep            6641    6640    /usr/bin/sleep
01:45:12 EXIT  sleep            6641    6640    [0] (1003ms)
```

My two `ls` commands appear with the right PID/PPID and filename — the kernel-side capture and ring-buffer delivery both work.

### 8.3 `sudo bpftool prog list` while it ran (extract)

```
80: tracepoint  name handle_exec  tag 940dafac05451dc4  gpl
	loaded_at 2026-12-26T01:45:09+0530  uid 0
	xlated 504B  jited 295B  memlock 4096B  map_ids 4,7,5
	btf_id 60
82: tracepoint  name handle_exit  tag 3e9f69cc556a67e9  gpl
	loaded_at 2026-12-26T01:45:09+0530  uid 0
	xlated 672B  jited 386B  memlock 4096B  map_ids 4,7,5
	btf_id 60
```

- Type `tracepoint` confirms these attach to tracepoints (not kprobes).
- `map_ids 4,7,5` = the three maps below.
- `btf_id 60` = BTF is in use (CO-RE is active).
- When I stopped bootstrap, both programs disappeared from the list — unload is automatic.

### 8.4 `sudo bpftool map list` while it ran (extract)

```
4: hash  name exec_start  flags 0x0
	key 4B  value 8B  max_entries 8192  memlock 656528B
	btf_id 60
5: ringbuf  name rb  flags 0x0
	key 0B  value 0B  max_entries 262144  memlock 275864B
7: array  name bootstra.rodata  flags 0x480
	key 4B  value 8B  max_entries 1  memlock 8192B
	btf_id 60  frozen
```

Exactly the three maps from the source: the `exec_start` hash (PID→time), the 256 KB ring buffer `rb`, and the `.rodata` array holding `min_duration_ns` (frozen = read-only after load).

## 9. C practice: struct + pointer

`agent/ebpf/examples/struct_pointer.c` — compiled with `gcc -Wall -Wextra`, zero warnings:

```
address of ev: 0x7ffcbb7d3030
event via pointer: pid=3110 ppid=3100 uid=1000 name=python3
after uid via pointer: pid=3110 ppid=3100 uid=0 name=python3
```

Shows the `->` operator reading struct fields through a pointer, and that writing through the pointer changes the original — the same pointer discipline C loaders need when handling `struct event *` from the ring buffer.
