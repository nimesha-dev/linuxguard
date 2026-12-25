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

---

*(Next section: Phase 4 — process monitor, the first real LinuxGuard component.)*
