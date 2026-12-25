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

*(Next section: Phase 3 — C and eBPF fundamentals.)*
