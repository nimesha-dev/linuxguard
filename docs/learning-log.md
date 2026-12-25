# LinuxGuard Learning Log

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Purpose** | How I study: plain-English summaries, self-quizzes with answers, and exact demo commands for each phase |
| **Last updated** | 2026-12-26 |

---

## Phase 2: Linux fundamentals (2026-12-26)

### (a) What I built and why (plain English)

Phase 2 was about understanding **what LinuxGuard will actually watch**. I learned that everything on Linux is a process with a PID and a parent PID, and that new processes appear through two syscalls: `fork()` copies the current process, `execve()` swaps in a new program. I used `strace` to watch real syscalls — when I type `ls`, the shell forks a child, the child execs `/usr/bin/ls`, the dynamic linker opens shared libraries with `openat`, `ls` reads directory entries with `getdents64`, and writes the output with `write`. The `strace -c ls` summary showed 150 calls including 12 errors; the one `openat` error was a harmless `ENOENT` while probing for a locale file. That failure is exactly why our schema records `event.outcome = unknown` for syscall-entry events: at syscall entry the result does not exist yet, so claiming success or failure would be a lie.

I also built a small experiment, `agent/collector/experiments/list_processes.py`, which uses `psutil` to list PID, PPID, user and name — the same fields our future collector will read from the kernel. And I wrote `docs/linux-fundamentals.md` as my study draft for these topics.

### (b) Self-quiz (5 questions with answers)

1. **What is the difference between `fork()` and `execve()`?**
   **Answer:** `fork()` makes a copy of the running process (new PID, same program still running). `execve()` replaces the current program with a different one, keeping the same PID. A shell does `fork()` first, then `execve()` in the child.

2. **Why does typing `ls` not close my terminal, even though `ls` replaces the child process?**
   **Answer:** Because only the *child* process calls `execve()`. The shell itself keeps running and waits for the child to finish, then prints the prompt again.

3. **What is PID 1 on a normal Ubuntu system, and what does PPID 2 mean?**
   **Answer:** PID 1 is `systemd` (the first process everything else descends from). PPID 2 means the process was created by `kthreadd`, the kernel's process factory — so it is a kernel thread, not a user program.

4. **I ran `strace -c ls` and saw `openat ... = -1 ENOENT`. Is that an attack? Why or why not?**
   **Answer:** No. `ls` probed for a translation/locale file (`/usr/share/coreutils/locales/ls/en-US.ftl`) that does not exist on this system. "File not found" for an optional file is normal behaviour. This also shows an attempted open is not a successful open.

5. **Why does our schema set `event.outcome = "unknown"` for `file_open` events but `"success"` for `process_exec`?**
   **Answer:** `file_open` comes from the syscall *entry* tracepoint — the kernel has not run the open yet, so the result is genuinely unknown at that moment. `process_exec` comes from `sched:sched_process_exec`, which only fires after the exec has happened, so success is known.

### (c) Exact commands to demo it

```bash
# 1. List processes with PID, PPID, user, name (my experiment)
python agent/collector/experiments/list_processes.py

# 2. Watch the syscalls of ls (summary table)
strace -c ls

# 3. Watch only openat calls of ls — see the ENOENT locale probe
strace -e trace=openat ls

# 4. Watch cat reading a file
strace -c cat /etc/hostname

# 5. Practice commands from the roadmap
ps aux
top
pstree -p
id
ls -l /etc/hostname
ls -ld /tmp /etc /var/log

# 6. See /proc for one process (replace PID with a real one)
cat /proc/1/status | head -5
```

---

## Phase 3: C and eBPF fundamentals (2026-12-26)

### (a) What I built and why (plain English)

Phase 3 was my first real contact with eBPF. I wrote a small C program (`agent/ebpf/examples/struct_pointer.c`) that defines a struct, points at it, and reads/writes fields through the pointer — the same pointer discipline a BPF loader needs when it handles `struct event *` coming out of the ring buffer. It compiled with zero warnings under `gcc -Wall -Wextra`.

Then I cloned `libbpf/libbpf-bootstrap` in the VM (needed `sudo apt-get install libssl-dev` first — bpftool's bootstrap build includes a signature tool that needs OpenSSL headers). I built and ran the `bootstrap` example: it attaches to the `sched:sched_process_exec` and `sched:sched_process_exit` tracepoints and prints one line per process start/exit. While it ran, my `ls` commands appeared as real `EXEC`/`EXIT` lines, and I captured `sudo bpftool prog list` / `map list` showing the two loaded tracepoint programs and their three maps (the `exec_start` hash, the `rb` ring buffer, the frozen `.rodata` array).

The key ideas I now understand: the **verifier** proves a BPF program safe before it runs (reject = no load, so a bug can't hurt the kernel); **maps** carry data between kernel and user space; the **ring buffer** is the ordered queue events travel through, and it drops rather than blocks when full; **tracepoints** are stable kernel hooks (vs kprobes which can break between versions); **libbpf** loads/attaches everything; **CO-RE + BTF** let one compiled object run on different kernels by fixing struct offsets at load time. The bootstrap lifecycle — *open → load (verifier runs) → attach → poll → destroy* — is exactly what our Phase 4 loader will follow.

### (b) Self-quiz (5 questions with answers)

1. **What does the verifier do, and what happens if a program fails it?**
   **Answer:** The verifier statically checks every code path for unsafe memory access, unbounded loops and bad pointer use *before* the program runs. If it can't prove the program safe, the load is rejected with an error and the program never executes — so a buggy BPF program cannot harm the kernel.

2. **Why does `handle_exec` just `return 0` when `bpf_ringbuf_reserve()` fails?**
   **Answer:** Because a BPF program must never block or wait — it runs in kernel context where sleeping is not allowed. If the ring buffer is full, dropping the event and returning is the only safe option. This is why LinuxGuard counts dropped events instead of pretending none are lost.

3. **What is the difference between a tracepoint and a kprobe, and which do we use first?**
   **Answer:** A tracepoint is a static hook built into the kernel with stable name/fields (ABI); a kprobe attaches dynamically to (almost) any function but can break when signatures change. We use tracepoints first (`sched_process_exec`, `sys_enter_openat`, ...) because they're stable and documented.

4. **How do CO-RE and BTF work together?**
   **Answer:** BTF is the kernel's type information at `/sys/kernel/btf/vmlinux`. We compile our BPF program once against `vmlinux.h` (generated from BTF); at load time libbpf uses the *running* kernel's BTF to relocate struct field offsets, so the same `.bpf.o` works across kernel versions. `BPF_CORE_READ()` performs these safe, relocated reads.

5. **In the bootstrap loader, what is the skeleton and what does `ring_buffer__poll(rb, 100)` do?**
   **Answer:** The skeleton (`bootstrap.skel.h`) is generated C code that wraps the BPF object — it exposes maps, `rodata` config and program handles so the loader can open/load/attach them cleanly. `ring_buffer__poll(rb, 100)` waits up to 100 ms for new records in the ring buffer and invokes the `handle_event` callback for each one; it returns `-EINTR` on Ctrl-C.

### (c) Exact commands to demo it

```bash
# 1. C practice: struct + pointer (on host or VM)
gcc -Wall -Wextra -o struct_pointer agent/ebpf/examples/struct_pointer.c
./struct_pointer

# 2. In the VM: clone and build libbpf-bootstrap
multipass exec linuxguard-vm -- bash -lc '
  sudo apt-get install -y libssl-dev
  git clone --recursive https://github.com/libbpf/libbpf-bootstrap ~/libbpf-bootstrap
  cd ~/libbpf-bootstrap/examples/c && make bootstrap'

# 3. Run it, then trigger events in another terminal
multipass exec linuxguard-vm -- bash -lc 'cd ~/libbpf-bootstrap/examples/c && sudo ./bootstrap'
# (in a second multipass exec):  ls / ; sleep 2

# 4. While it runs: see the loaded programs and maps
multipass exec linuxguard-vm -- sudo bpftool prog list
multipass exec linuxguard-vm -- sudo bpftool map list

# 5. Stop bootstrap (Ctrl-C or pkill) and confirm programs unload
multipass exec linuxguard-vm -- bash -lc 'pgrep -a bootstrap || echo stopped'
```

## Phase 4: Process monitor (2026-12-26)

**Summary:** Shipped the first real LinuxGuard component end to end in
the VM. Read the actual `sched:sched_process_exec` tracepoint format
before writing code (`__data_loc filename` at offset 8, `pid` at 12) and
confirmed the matching struct in a freshly generated `vmlinux.h`
(`u32 __data_loc_filename`). The BPF program reserves a
`struct process_event` on a 256 KiB ring buffer, fills pid/ppid/uid
from current-task helpers, comm via `bpf_get_current_comm`, filename via
`bpf_probe_read_str` at the `__data_loc` offset. The C loader opens the
`.bpf.o` at runtime (no skeleton regeneration), attaches with
`bpf_program__attach_tracepoint`, drains the ring buffer, and prints
manually-escaped JSON lines. The pydantic collector enriches each line
(UUID `event_id`, boot-offset timestamp in ISO 8601 UTC, host from
`/etc/hostname`, best-effort parent name from `/proc`), validates
against `docs/event-schema.md`, and supports `--stdin` plus a Phase 7
`--server-url` batch/POST stub. Built clean with `-Wall -Wextra`, ran
the roadmap test sequence (`ls`, `sleep 10`, `python3 --version`,
`bash`), verified the 10.005 s gap between the `sleep` and `python3`
events, and confirmed clean SIGTERM shutdown (exit 0, no stray
processes). Two bugs found and fixed along the way: the loader first
assigned the `bpf_link *` return of `attach_tracepoint` to an `int`
(fixed with `libbpf_get_error` + `bpf_link__destroy`), and a blocking
`readline()` ignored SIGTERM (fixed with `select()` + 0.5 s timeout).
A separate experiment-script bug (`cd … && python … &` made `$!` the
subshell, so `kill` orphaned Python) taught me to background single
commands, not `&&` lists.

**Self-quiz:**

1. **Why does the BPF program read the filename with
   `ctx->__data_loc_filename & 0xFFFF` instead of a normal struct field?**
   **Answer:** `__data_loc` is a tracepoint convention: the 32-bit field
   stores `(byte_offset << 16) | length` of a variable-length string
   that lives later in the same record. Masking with `0xFFFF` extracts
   the offset; `(void *)ctx + offset` then points at the string for
   `bpf_probe_read_str`. A plain field would only work for fixed-size
   types.

2. **Why do pid, ppid and uid come from helpers (`bpf_get_current_pid_tgid`,
   `BPF_CORE_READ(task, real_parent, tgid)`, `bpf_get_current_uid_gid`)
   even though the tracepoint record has a `pid` field?**
   **Answer:** At `sched_process_exec` the current task *is* the new
   process, so the helpers are authoritative and cheaper than parsing
   ctx fields; they also give ppid and uid, which the tracepoint format
   does not carry at all. The ctx `pid` field would only duplicate what
   `bpf_get_current_pid_tgid() >> 32` already returns.

3. **What exactly does `timestamp = boot_offset + ktime_ns` mean, and
   why capture `boot_offset` only once?**
   **Answer:** `ktime_ns` is nanoseconds since the kernel time epoch
   (CLOCK_MONOTONIC/boot); `boot_offset = time.time() -
   clock_gettime(CLOCK_BOOTTIME)` converts that epoch into Unix wall
   clock at collector start. It is constant for the run, so computing
   it once keeps all events consistent; recomputing per event would let
   NTP steps make timestamps jump non-monotonically.

4. **Why does `process.parent.name` come back `null` in the `--stdin`
   demo while live events show `{"name":"bash"}`?**
   **Answer:** It is best effort: the collector reads
   `/proc/<ppid>/comm`, which only exists while that process is alive.
   In the offline demo the parent (pid 7817) had already exited, so the
   lookup fails and the optional field stays null — schema-valid,
   honestly degraded.

5. **What happens if the ring buffer fills up?**
   **Answer:** `bpf_ringbuf_reserve()` returns NULL and the program
   returns 0 — the event is silently dropped because BPF code must
   never block in kernel context. That is why Phase 5 adds a
   dropped-event counter: without it we could not tell "no attacks"
   from "we lost the evidence".

**Demo commands (real outputs in `docs/process-monitoring.md`):**

```bash
# in the VM
sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > agent/ebpf/vmlinux.h
make -C agent
python -m agent.collector.collector          # terminal A (spawns sudo loader)
ls; sleep 10; python3 --version; bash        # terminal B
sudo bpftool prog show name handle_exec      # while attached
python -m agent.collector.collector --stdin < /tmp/raw.json   # offline replay
make check                                   # host: ruff + 11 tests green
```

