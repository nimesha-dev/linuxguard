# Linux Fundamentals (study draft)

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Study draft for Phase 2 — I will rewrite the key points in my own words after the quiz in `docs/learning-log.md` |
| **Last updated** | 2026-12-26 |

> This is a study draft: a clear summary I study from, not exam answers. The real test is whether I can explain it without looking.

---

## 1. Processes, PID and PPID

A **process** is a program that is actually running. When Linux starts one, it gives it a number called the **PID** (process ID). Every process also records which process started it: the **PPID** (parent PID).

PID 1 is `systemd` (or `init`) — the first process; every other process is its descendant somewhere. Kernel threads (names in brackets like `kworker`) have PPID 2 (`kthreadd`), because the kernel created them, not a user program.

Real output from my machine (`python agent/collector/experiments/list_processes.py`):

```
    PID     PPID  USER          NAME
      1        0  root          systemd
      2        0  root          kthreadd
      3        2  root          pool_workqueue_release
```

## 2. `fork` and `execve` (how new processes appear)

Two different syscalls, two different jobs:

- **`fork()`** — the kernel copies the current process. The child gets a new PID but starts as a *copy* of the parent (same memory, same open files). Nothing new runs yet.
- **`execve()`** — replaces the running program with a new one. The process keeps its PID, but its code, data and executable path are swapped out.

A shell uses both: `fork()` to make a child, then `execve()` in the child to turn it into `ls`. That is why typing `ls` does not close your terminal — the shell itself never execs, only its child does.

**PATH lookup** happens *before* `execve`: the shell searches the directories in `$PATH` (`/usr/local/bin`, `/usr/bin`, `/bin`, ...) for a file named `ls`, and passes the full path (`/usr/bin/ls`) to `execve`. If you type `./myscript`, no search happens — you gave the path yourself.

## 3. `/proc`: the kernel's report card

`/proc` is a virtual filesystem: it does not store files on disk, the kernel generates it on demand.

| Path | What it shows |
|---|---|
| `/proc/<pid>/status`, `/proc/<pid>/stat` | PID, PPID, state, memory of one process |
| `/proc/<pid>/cmdline` | The full command line (arguments) |
| `/proc/<pid>/maps` | Which libraries the process loaded |
| `/proc/self/` | A process looking at *itself* |
| `/proc/filesystems` | Filesystems the kernel supports |

Tools like `ps` and `top` do not have special powers — they just read `/proc` and format it.

## 4. Users and UID

Every process runs as a **UID** (user ID), a number: `0` is root (full power), normal users are 1000+. `/etc/passwd` maps numbers to names, `/etc/shadow` stores password hashes (readable only by root). `sudo` temporarily runs a command with UID 0. Our schema records the numeric `user.id` because numbers are stable — names can change.

## 5. Step by step: what happens when I type `ls`

1. **Shell parses the line**, finds no shell built-in, so looks up `ls` in `$PATH` → `/usr/bin/ls`.
2. **Shell `fork()`s** a child process.
3. **Child calls `execve("/usr/bin/ls")`** → kernel loads the ELF binary, switches the memory image.
4. **Dynamic linker (`ld-linux.so`) runs first**: it opens the shared libraries the binary needs — `openat()` on `libc.so.6`, `libm.so.6`, etc. (this is where most `openat` calls in the trace come from).
5. **`ls` runs**: it `openat()`s the directory (`.`, with `O_DIRECTORY`), reads entries with **`getdents64`** (get directory entries), then **`write()`s** the formatted names to stdout (your terminal).
6. Process exits; the shell is told, prompt returns.

Real summary from `strace -c ls` on this machine (host Ubuntu 26.04, kernel 7.0.0-48):

```
% time     seconds  usecs/call     calls    errors syscall
------ ----------- ----------- --------- --------- ------------------
 27.20    0.000658         658         1           execve
 23.65    0.000572          17        32           mmap
  9.59    0.000232          14        16           read
  8.97    0.000217          24         9           mprotect
  8.10    0.000196          16        12         1 openat
  2.77    0.000067           6        10           fstat
  0.00    0.000000           0         7         7 ioctl
  0.00    0.000000           0         2           getdents64
  0.00    0.000000           0         1           write
------ ----------- ----------- --------- --------- ------------------
100.00    0.002419          16       150        12 total
```

(Only the interesting lines are shown; the full trace had 150 calls, 12 errors.)

**Why one `openat` failed:** the trace shows
`openat(AT_FDCWD, "/usr/share/coreutils/locales/ls/en-US.ftl", ...) = -1 ENOENT`.
`ls` probes for a translation file that simply does not exist on this system. Trying and getting "No such file" is *normal* — not an attack, not a crash. It shows why "a file open was attempted" is not the same as "a file was opened".

**Why our schema says `event.outcome = unknown` for syscall-entry events:** LinuxGuard attaches to syscall *entry* tracepoints (`sys_enter_openat`). At that instant the kernel has not run the syscall yet — success or failure is not known. Claiming `success` would be a lie. So we honestly record `unknown` (see `docs/event-schema.md` section 3). The exec tracepoint (`sched:sched_process_exec`) is different: it fires only after the exec happened, so `process_exec` events get `outcome: success`.
