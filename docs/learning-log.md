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


---

## Phase 5: File and network monitoring (2026-12-26)

**Summary:** Extended the agent from one program to five across three
BPF objects. Before writing any code I read the real tracepoint format
files in the VM (`sys_enter_openat` ID 702, `sys_enter_unlinkat` 804,
`sys_enter_unlink` 802, `sys_enter_connect` 1555) — and found that
`strace` splits deletes: coreutils `rm` calls `unlinkat` while Python
`os.unlink` calls `unlink`, so `file_delete` had to hook **both**. This
kernel's `vmlinux.h` has no per-syscall context structs (only the
generic `trace_event_raw_sys_enter`), so the BPF sources define the
record layouts themselves; I proved direct ctx derefs pass the verifier
with `bpftool prog load` before committing to that style. Every openat
on a host is far too noisy, so `file_monitor.bpf.c` keeps only paths
under the compile-time lab prefix `/home/ubuntu/linuxguard-lab/`
(unrolled byte compare; relative paths are a documented limitation).
`net_monitor.bpf.c` reads the `sockaddr` at fixed offsets, keeps only
AF_INET/AF_INET6, and ships raw port/address bytes; the loader
converts with `ntohs`/`inet_ntop` so the kernel never formats strings.
The loader became multi-object: it opens all three `.bpf.o` files,
attaches five tracepoints, drains three ring buffers through one
`ring_buffer__new` + `ring_buffer__add`, and reads a per-object
`stats` map (dropped events) to **stderr** every ~5 s — stdout stays a
pure JSON contract. The pydantic layer grew a discriminated union on
`event_type`, `decode_access` (`flags & 3`), the `af → ipv4/ipv6`
map, `outcome: unknown` enforcement per event class, and
`exclude_none` output. Real test run: lab file read/append/create,
deletes from both syscalls, `127.0.0.1` and `::1` curl connects, and
`/etc/hostname` correctly **absent** (kernel filter), with
`stats dropped: exec=0 file=0 net=0`. Bugs fixed along the way: a
sign-compare warning in the prefix loop, `PRIu64` vs `__u64` format
mismatch on this glibc, an `obj_path` truncation warning, and a
Python `TypeError` from passing `process=` twice after refactoring
`_common`.

**Self-quiz:**

1. **Why does `file_delete` attach two different tracepoints, and how
   did I find out it needed to?**
   **Answer:** Because different programs use different syscalls for
   the same action: `strace` showed coreutils `rm` going through
   `unlinkat` while Python `os.unlink` goes through `unlink`. Hooking
   only `unlinkat` (the original plan in the schema table) would have
   silently missed every Python-initiated delete — I caught it by
   reading strace output *before* writing the BPF code, then updated
   the schema table and changelog.

2. **Why can't the BPF program just do `struct sys_enter_openat_args
   *ctx` with a type from `vmlinux.h` like it does for
   `sched_process_exec`?**
   **Answer:** Because this kernel's generated `vmlinux.h` only
   contains the generic `trace_event_raw_sys_enter { long id; unsigned
   long args[6]; }` — the per-syscall structs exist in the tracepoint
   format files but were never emitted into BTF. So I transcribed the
   field offsets from the format files into structs in the BPF source
   and first verified with `bpftool prog load` that the verifier
   accepts direct ctx dereferences of those layouts.

3. **Why filter on the lab folder inside the BPF program instead of
   letting the collector drop irrelevant paths?**
   **Answer:** Volume. A desktop/server host does dozens of `openat`s
   per second (systemd, snapd, editors); pushing all of them through a
   256 KiB ring buffer and pydantic just to discard them wastes CPU on
   both sides and risks real lab events being dropped when the buffer
   is full. Filtering in the kernel costs one unrolled byte compare
   and keeps the pipeline dedicated to what we care about. The
   trade-off — hardcoded prefix, no cwd resolution for relative paths —
   is documented in `docs/file-monitoring.md`.

4. **The `curl -6` test connected to `[::1]:8080` where nothing was
   listening, yet the event says `outcome: "unknown"` instead of
   `"failure"`. Is that a bug?**
   **Answer:** No — it is the design working. We hook
   `sys_enter_connect`, which fires *before* the kernel tries the
   connection, so the return value simply does not exist yet at record
   time. Claiming `"failure"` would be guessing (and would be wrong for
   the successful IPv4 curl recorded a few lines earlier from the same
   hook). The refused IPv6 connect is the perfect real-world proof of
   why syscall-entry events must say `unknown` until we add exit hooks.

5. **Why do the BPF program and the loader split the work of
   formatting a network event — raw bytes out, `ntohs`/`inet_ntop` in
   userspace?**
   **Answer:** Two reasons: (a) BPF code must stay tiny and
   verifier-friendly — `inet_ntop` does variable-length formatting
   with branches, which is painful to verify and pointless in-kernel;
   (b) one conversion point in the loader means the JSON always has
   host-order ports and canonical IP strings, no matter which program
   produced the event. Same philosophy as the collector doing
   timestamps and UUIDs: keep the kernel side simple, do the fussy
   work in one well-tested userspace place.

**Demo commands (real outputs in `docs/file-monitoring.md` and
`docs/network-monitoring.md`):**

```bash
# in the VM
mkdir -p ~/linuxguard-lab
echo "fake root hash line" > ~/linuxguard-lab/fake_shadow
make -C agent                              # 3 BPF objects + loader, no warnings
python -m agent.collector.collector        # terminal A (spawns sudo loader)
cat ~/linuxguard-lab/fake_shadow           # terminal B -> file_open read
echo x >> ~/linuxguard-lab/test.txt        # -> file_open write (flags 1089)
python3 -c 'import os; os.unlink("/home/ubuntu/linuxguard-lab/test.txt")'  # -> file_delete via unlink
echo y > ~/linuxguard-lab/test.txt         # recreate
rm ~/linuxguard-lab/test.txt               # -> file_delete via unlinkat
cat /etc/hostname                          # -> NO file event (lab filter)
python3 -m http.server 8080 --bind 127.0.0.1 &
curl http://127.0.0.1:8080/                # -> net_connect ipv4
curl -6 "http://[::1]:8080/"               # -> net_connect ipv6 (refused, outcome unknown)
sudo bpftool prog show | grep handle_      # 5 programs while attached
make check                                 # host: ruff + 29 tests green
```

---

## Phase 6: Detection engine (2026-12-26)

**Summary:** Turned raw events into alerts. Rules live in YAML
(`rules/r1.yml`…`r5.yml`) so they can be reviewed without touching
Python; `server/detection/rules.py` validates them with pydantic
(exactly one of condition/correlation, severity + reason required).
The engine (`server/detection/engine.py`) evaluates a small condition
DSL (`all`/`any`/`not` + `in`/`not_in`/`starts_with`/`ends_with`/
`equals`) against dotted event fields — and a missing field always
evaluates to `False`, so unknown data never raises an alert. R1 runs
from a temp dir (Medium, High as root via `severity_overrides`), R2
shell with unexpected parent (High), R3 monitored sensitive file
(High), R4 port outside the allowlist (Medium); R5 correlates alerts
by walking the pid→ppid links recorded from every event: when ≥2
distinct rules fire for the same process tree within 60 s, one
Critical alert is emitted for that burst (never spammed — the state
stays "fired" until the window drains). To make R3 testable I
extended `file_monitor.bpf.c` to also record `openat` of
`/etc/shadow` (the lab prefix filter had excluded all of `/etc`).
The `lab/` scripts simulate S1–S5 harmlessly (loopback only,
non-root, decoy file). Live run in the VM through
`collector | detector`: every scenario produced its expected alert,
including a fresh-pipeline S5 that fired R1→R3→**R5 Critical**→R4.
The negative tests earned their keep: **N7 (`sudo apt update`)
produced 6 High R2 alerts** because apt legitimately spawns `sh` for
sandboxed method calls — I fixed the rule (allowlisted
`apt`/`apt-get`/`dpkg`, recorded in `false_positives`), re-ran N7 →
0 alerts, and locked it in with a unit test. Final state: 60 tests
green, `docs/detection-rules.md` carries the real alert JSON for
every rule.

**Self-quiz:**

1. **Why do rules live in YAML files instead of Python `if`
   statements?**
   **Answer:** So a security analyst can read, review and change a
   rule without knowing — or trusting — Python code; rules become
   reviewable artifacts like Sigma rules, and changing a threshold
   never risks breaking the engine. The trade-off is that I must
   write a validator: YAML will happily accept nonsense, so pydantic
   checks ids, severity, and that each rule has exactly one of a
   condition or a correlation block.

2. **What does the engine do when a condition references a field the
   event does not have (for example `process.parent.name` on an event
   whose parent already exited)?**
   **Answer:** Every leaf evaluates to `False` — unknown data never
   alerts. That is a deliberate bias: missing information is not
   evidence. The alternative (treating "parent unknown" as "parent
   suspicious") would flood us with alerts whenever a short-lived
   parent exits before the collector reads `/proc`.

3. **How does R5 decide that several alerts belong to "one process
   tree", and why does it fire only once per burst?**
   **Answer:** Every event carries pid and ppid, so the engine keeps a
   `pid → ppid` map and walks it upward to the highest ancestor it
   has seen (e.g. the session's `bash`). Alerts whose walks end at the
   same root are grouped. The state is marked `fired` when the
   threshold (2 distinct rules in 60 s) is first reached and is only
   cleared when every entry ages out — otherwise a long attack chain
   would emit Critical alerts every few seconds instead of one
   actionable alert per incident.

4. **N7 (`sudo apt update`) produced six High R2 alerts. Was the
   rule wrong or the test wrong?**
   **Answer:** The rule was wrong — apt really does spawn `sh`, but
   for legitimate sandboxed method calls, so alerting on it is a false
   positive that would train me to ignore R2. The roadmap explicitly
   offered "document as expected false positives **or fix the
   rule**"; I fixed it by allowlisting `apt`/`apt-get`/`dpkg`, wrote
   the finding into the rule's `false_positives`, re-ran N7 to prove
   0 alerts, and added `test_r2_near_miss_shell_from_apt` so the fix
   cannot regress. The first run's bad output is still recorded in
   `docs/detection-rules.md` — evidence of the process, not a
   redacted history.

5. **Why did the first combined run show S1+S2 firing R5, but the S5
   script in that same run did not fire R5 again?**
   **Answer:** Because all scenarios ran inside one shell tree, and
   R5 fires **once per burst** — S1 (R1) and S2 (R2) already pushed
   that tree over the threshold (LG-000009), so when S5 later added
   R1+R3+R4 the tree's state was still marked `fired` and within the
   60 s window. To capture the canonical S5 evidence (R1→R3→R5→R4) I
   re-ran `lab/s5_chain.sh` in a **fresh** pipeline where the tree's
   state started empty. Lesson: test isolation matters when the
   system under test is deliberately stateful.

**Demo commands (real outputs in `docs/detection-rules.md`):**

```bash
# host: validate rules + full test suite
make load-rules                              # 5 rules summary on stderr
make check                                   # ruff + 60 tests green

# VM: live pipeline (terminal A)
python -m agent.collector.collector | python -m server.detection > /tmp/alerts.ndjson

# VM: scenarios (terminal B)
bash lab/s1_tmp_exec.sh                     # R1 medium
python3 lab/s2_shell_from_service.py        # R2 high
bash lab/s3_decoy.sh                        # R3 high (decoy)
bash lab/s3_real_denied.sh                  # R3 high (attempt, denied)
bash lab/s4_unusual_connect.sh              # R4 medium (port 4444)
bash lab/s5_chain.sh                        # R1+R3+R5 critical+R4

# negatives
ls; pwd; whoami; python3 --version          # N1/N2: no alerts
curl https://example.com                     # N5: no alert (443 allowed)
sudo apt update                             # N7: 0 alerts after rule fix
```

---

## Phase 7: Server, database, API and dashboard (2026-12-27)

**Summary:** Closed the loop from kernel event to analyst click.
Four PostgreSQL tables (`events`, `alerts`, `rules`, `incidents`)
live as SQLAlchemy models with an Alembic migration `0001` — and a
test that diffs the migrated schema against the models so the two
can never silently drift. FastAPI (`server/api/`) authenticates
every endpoint with `Authorization: Bearer <API_TOKEN>`
(constant-time compare), ingests collector batches, runs each
validated event through the Phase 6 detection engine in-process
(under a lock — the engine keeps pid→ppid state), stores the event
and any alerts, and serves `GET /events`, `GET /alerts`,
`GET /alerts/{id}` (with related events joined in),
`PATCH /alerts/{id}/status`, `GET /statistics`, `GET /rules` and
incidents CRUD. The Streamlit dashboard (`server/dashboard/`) has
the six roadmap pages and talks **only** to the API — the
architecture rule that access control has exactly one place.
`docker compose up` brings up postgres + api + dashboard; the
dashboard and API share the token from `.env`. The live E2E from
the VM collector to the host API is where the project got real:
215 events stored, R1 fired on `/tmp/lg_test` (`LG-000013`), and I
PATCHed it to `investigating` — the whole done-when chain in one
run. Two bugs surfaced and were fixed on the way: the VM venv had
no `requests` (collector crashed on its first POST with
`ModuleNotFoundError` — exactly why `agent/requirements.txt` now
exists with pins), and partial batches only flushed when the
*next* event arrived, so a quiet VM kept events hostage forever
(`EventSender.flush_if_due()` now runs from the collector's idle
select loop, sending within ~1–2 s). One honest finding recorded,
not hidden: 27 of the 28 alerts were R4 fired by **the collector's
own POSTs** to port 8000 — classic EDR self-noise, documented in
R4's `false_positives` and deferred (excluding the agent's own
process is a Phase 8/9 decision, not a silent rule weakening).

**Self-quiz:**

1. **Why does the dashboard never connect to PostgreSQL directly?**
   **Answer:** So access control has exactly one place — the API.
   If the dashboard talked to the database, every page would need
   its own credentials and validation, and a bug in any page could
   bypass the token check entirely. With one door, revoking a token
   or rate-limiting ingestion is a single change, and the same rule
   will hold when the dashboard moves to another machine.

2. **What does the Alembic drift test actually protect against?**
   **Answer:** Two sources of truth for the schema — the SQLAlchemy
   models in code and the migration files — silently disagreeing.
   I change a model, forget the migration, and `docker compose up`
   builds tables that don't match what the code expects (or worse,
   works on my machine where I ran `create_all`). The test runs
   `alembic upgrade head` on a temp database and compares the
   resulting columns to `Base.metadata` table-by-table, so CI fails
   the moment either side changes alone.

3. **The collector crashed with `ModuleNotFoundError: requests`
   during the first E2E run. Why did it only crash then, and not in
   the Phase 6 pipeline tests?**
   **Answer:** `requests` is imported *inside*
   `EventSender.flush()`, and Phase 6 never used `--server-url` —
   the pipeline was `collector | detector` over pipes, so the code
   path that needs HTTP was never executed. Unit tests passed
   because they mock `requests`. It is a classic integration gap:
   every component green in isolation, one missing dependency in
   the wiring. That is exactly what E2E runs are for, and it is why
   `agent/requirements.txt` pins agent-only dependencies separately
   from the server's.

4. **Why did I fix the missing-`requests` bug but only *document* the
   R4 self-noise alerts?**
   **Answer:** Different categories. A missing dependency is
   unambiguously broken — there is nothing to weigh, you fix it.
   The R4 alerts are *correct detections*: the collector really is
   connecting to a non-allowlisted port, and the rule cannot tell
   "agent management traffic" from "attacker C2 on port 8000".
   Allowlisting 8000 for everyone would weaken real detection to
   silence my own tool, so the honest move is to record it as a
   known false positive (in the rule and the docs) and fix it
   properly later by excluding the agent's own process — the way
   production EDRs do.

5. **The batch flush bug: events printed to stdout but never
   POSTed. What was the logic error?**
   **Answer:** `add()` only checked "is the batch due?" when a new
   event arrived. On a quiet VM — one exec, then silence — no new
   event ever arrived to trigger the check, so the batch waited
   indefinitely (until process exit). The fix moves the check to
   the idle branch of the `select()` loop, which wakes every 0.5 s
   regardless of traffic: `flush_if_due()` sends a batch once the
   1 s interval has elapsed. Lesson: time-based conditions need a
   *timer* to evaluate them, not just the arrival of more work —
   the same mistake as a cache that only expires on access.

**Demo commands (real outputs in `docs/running-the-agent.md`):**

```bash
# host: start the stack (needs .env with API_TOKEN)
docker compose up -d --build
curl -s http://localhost:8000/health                 # {"status":"ok"}

# host: start the agent in the VM (token from .env)
TOKEN=$(grep '^API_TOKEN=' .env | cut -d= -f2)
multipass exec linuxguard-vm -- bash -lc "
  cd ~/linuxguard; API_TOKEN=$TOKEN PYTHONPATH=\$PWD \
  nohup ~/lgvenv/bin/python -u -m agent.collector.collector \
    --server-url http://10.97.0.1:8000 \
    > /tmp/collector.out 2> /tmp/collector.err & echo \$! > /tmp/collector.pid"

# trigger S1, then (collector still running) query the API
multipass exec linuxguard-vm -- bash -lc 'bash ~/linuxguard/lab/s1_tmp_exec.sh'
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/statistics
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/alerts

# update the alert (same call the Investigation page makes)
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"status":"investigating"}' \
  http://localhost:8000/alerts/LG-000013/status

# dashboard
open http://localhost:8501

# stop the agent safely (by PID, never pkill -f)
multipass exec linuxguard-vm -- bash -lc 'kill $(cat /tmp/collector.pid)'

# tests + rules
make check                                    # ruff + 79 tests
make load-rules                               # 5 rules summary
```

---

## Phase 8: Evaluation (2026-12-27)

**Summary:** Prove it works with measured numbers, and be honest about the ones that
miss. I wrote the lab runners (`run-S1`–`run-S5`, `run-N1`–`run-N7`,
`baseline-workload.sh`, `perf-workload.sh`), took a VM snapshot, and ran everything
against commit `cccaf38`. Functional: S1–S5 ten times each, **10/10 for every rule** —
S5 alone produced 40 alerts (R1×10 + R3×10 + R4×10 + R5×10 critical). False positives:
N1–N7 and a 10-minute baseline, **0 alerts and 0 drops** over 10 775 events. The
evaluation earned its keep by finding three real bugs before the final runs: S2 only
scored 9/10 because the collector read the parent name from `/proc` *after* the burst
(fixed by capturing `parent_comm` in BPF at event time), system `cron → sh` trips R2
(allowlisted), and fwupd/glib `connect()` to port 0 trips R4 (added to `not_in`).
Measurement taught me as much as the code: alert counts by time window silently break
when the host and VM clocks disagree (use id boundaries), `date -s "@$(date +%s)"`
*inside* the VM sets the VM's own time and changes nothing (expand on the host), and
the host clock turned out to be +4 s off true UTC (Cloudflare `Date:` header) — so the
raw 5104 ms latency is really **1104 ms**, which matches the `BATCH_INTERVAL_S = 1.0`
flush design. For performance, host steal swung between 19 % and 46 % across the day,
so wall times lied; interleaved `time` pairs using CPU (user+sys) showed the real
overhead: workload CPU 5.16 s → 6.83 s (**+32 %**), agent itself **17.9 %** of one
core while collecting and 0.47 % idle. Final verdict on SC1–SC8: six met, **SC4 not
met** (target was < 5 % while active), **SC7 partial** (no fresh-VM walkthrough yet) —
both recorded in `docs/testing.md` instead of quietly redefining the targets.

**Self-quiz:**

1. **S2 scored 9/10 on the first run. What was the race, and why does capturing the
   parent name at event time fix it?**
   **Answer:** The collector read `/proc/<ppid>/comm` when it drained the batch —
   by then the parent shell from the burst had already exited, so `parent_comm` came
   back empty and R2 had nothing to match. Process lifetimes are milliseconds; batch
   drains are up to a second later. The fix moves the read to the only moment where
   the answer is guaranteed correct: the kernel's exec event itself. The BPF program
   reads the parent's comm while handling the tracepoint (both processes still
   exist), puts it in the ring-buffer event, and the loader prints it. `/proc` stays
   only as a fallback. Lesson: enrich facts at the source, not at consumption time.

2. **Why did the first alert count say 6 when 10 alerts existed?**
   **Answer:** I counted with `WHERE timestamp BETWEEN window_start AND window_end`,
   but `timestamp` is written with the VM clock and my window came from the host
   clock — they had drifted seconds apart, so three alerts fell outside the window.
   The database's own `id` column is a monotonic sequence on one clock (the API's),
   so counting `max(id)` before and after a batch is immune to any clock skew. Rule:
   use the system's own ordering when clocks disagree, and only use time windows
   after you have measured the offset.

3. **The SQL said median 5104 ms, but you report 1104 ms. How do you know which is
   right?**
   **Answer:** I measured both clocks against an external reference (Cloudflare's
   `Date:` header): the VM is NTP-correct (0.0 s off), the host was +4.0 s ahead.
   `created_at` uses the host clock and `timestamp` the VM clock, so the raw
   difference overstates latency by exactly that offset: 5104 − 4000 = 1104 ms.
   Two independent checks agree: my first "resync" was a no-op (`$(date +%s)` inside
   the VM expands to the VM's own time — it must be expanded on the host), and the
   collector's `BATCH_INTERVAL_S = 1.0` predicts ≈1 s from event to insert. When a
   number depends on two clocks, measure the clocks first and corroborate with the
   design.

4. **Wall time suggested the agent nearly doubled the workload's duration. Why
   didn't you trust it, and what did you use instead?**
   **Answer:** Host CPU steal varied from 19 % to 46 % across the day, and a stolen
   vCPU stalls *everything* running in the guest — wall time then measures the host's
   other work, not my agent. CPU time (`user + sys` from `time`) only accrues while a
   process actually executes, so it is immune to steal. I interleaved 5 runs with the
   agent up and 5 down within minutes of each other: 6.83 s vs 5.16 s of CPU — a real
   **+32 %** overhead from the eBPF hooks running inside the workload's syscall
   context, reproduced in the recheck. Lesson: pick the metric that is blind to the
   confounder, and interleave to cancel what you cannot control.

5. **SC4 required under 5 % of one core; you measured 17.9 %. What goes in the
   report?**
   **Answer:** The number as measured, marked **not met** — 17.9 % while collecting
   (~160 events/s: collector 9.5 % + loader 8.4 %), 0.47 % idle, with the analysis
   (per-event Python enrichment and ring-buffer polling are the cost) and the options
   for fixing it (further batching, less per-event work) written up in
   `performance-evaluation.md` for `limitations.md` in Phase 9. Lowering the target
   after seeing the result would make the whole success-criteria table meaningless;
   a missed target reported honestly is worth more than a met target that was moved.

**Demo commands (real outputs in `results/` and `docs/testing.md`):**

```bash
# functional: 10 runs of a scenario (alerts counted by id boundary afterwards)
bash lab/run-S1.sh 10          # also run-S2/S3a/S3b/S4/S5

# false positives and baseline
bash lab/run-N7.sh             # also run-N1..N6
bash lab/baseline-workload.sh 10

# performance: workload with the collector running
bash lab/perf-workload.sh 250
pidstat -u -p $(cat /tmp/collector.pid) 1 8     # collector %CPU during load

# latency: produce 10 alerts, then (replace <before> with max(id) first)
docker compose exec db psql -U linuxguard -d linuxguard_db -c \
  "SELECT count(*),
          round(percentile_cont(0.5) WITHIN GROUP
            (ORDER BY extract(epoch FROM (a.created_at - a.timestamp))*1000))
   FROM alerts a WHERE a.id > <before>;"

# clock ground truth (host vs VM vs external)
date -u +%s && multipass exec linuxguard-vm -- date -u +%s
curl -sI https://www.cloudflare.com | grep -i '^date:'

# evidence index and gate
ls results/functional results/false-positives results/performance
make check                     # ruff + format + 88 tests
```

---

## Phase 9: Polish and release (2026-12-27)

**Summary:** The phase where the project stops being "my build" and becomes
"someone else's first five minutes". I rewrote the README from a status board
into a release document with the full contract — overview, **problem**
(why runtime detection, why not antivirus), architecture diagram, install,
usage with real commands, a measured-results table (SC1–SC8 with the two
misses visible), limitations and future work — and wrote
`docs/limitations.md` as the single honest list: by-design choices
(observe-only, one host, five rules), detection gaps (file monitoring only
covers the lab folder and `/etc/shadow`, R4 allowlists ports not
destinations, name-based parent allowlists are spoofable), the measured SC4
miss (17.9 % active CPU) and operational limits (root required, one tested
kernel, bearer token, no heartbeat). Makefile shortcuts (`vm-sync`,
`vm-build`, `alerts`, `stats`, `demo`) replace the ad-hoc `multipass exec`
commands I kept retyping during the evaluation. The docs sweep updated five
stale "Draft v0.2 (Phase 0)" headers and verified every `.md` link resolves.
The secrets audit answered one question properly: *has a secret ever been
committed?* — `git log --all --diff-filter=A` for `.env`/keys found nothing,
a token-shaped grep across tracked files found nothing, and the one
`changeme` left in `docker-compose.yml` is a local default for the postgres
password while `API_TOKEN` is `${API_TOKEN:?set API_TOKEN in .env}` — the
stack refuses to start without a real token. Deliberately **not** done:
tagging `v1.0`. The phase's done-when is "a stranger can follow the README
on a fresh VM", and that walkthrough (plus screenshots and the demo video)
has not happened yet — a tag now would claim a release that has not been
shown to work from scratch.

**Self-quiz:**

1. **What are the sections of a release README, and which one was missing
   before this phase?**
   **Answer:** Overview, problem statement, architecture diagram, install
   steps, usage, screenshots, test results, limitations and future work —
   that list is literally the README row of the definition of done in
   `scope.md`. The old README had no problem statement (it opened with a
   status board), no install or usage steps, and its limitations section
   said "will be repeated here once the project is evaluated" long after
   the evaluation existed. The rewrite also flipped every "will do" to
   present tense, because a released project describes what it *does*.

2. **Why does `limitations.md` exist separately from the threat model?**
   **Answer:** They answer different questions from different chairs. The
   threat model asks "what would an attacker do to this system and what do
   we knowingly not stop" — attacker-centric, written in Phase 0. The
   limitations page asks "what does this build not do, including things we
   only learned by measuring" — builder-centric, and it carries numbers the
   threat model never had (17.9 % active CPU, 1104 ms batch-bound latency,
   +32 % workload overhead, SC7 partial). Overlap is intentional and
   cross-linked; what would be wrong is *only* having one of them.

3. **The secrets audit found `changeme` in `docker-compose.yml`. Is that a
   finding, and what made the audit pass anyway?**
   **Answer:** It is a local-development default for `POSTGRES_PASSWORD`
   only, overridable from `.env` — not a committed secret, because a
   secret is a value that grants access *as shipped*. The audit passes on
   three legs: (1) history — no `.env`, key or cert file was ever added to
   any commit; (2) content — no token-shaped string in tracked files, and
   `.env.example` contains only placeholders; (3) fail-loud design —
   `API_TOKEN` is `${API_TOKEN:?set API_TOKEN in .env}`, so the stack
   cannot come up with a default token. The rule: defaults may be
   *insecure-for-local-only* if the thing that actually guards access
   refuses to run without a real value.

4. **What do `vm-sync` and `vm-build` in the Makefile actually save?**
   **Answer:** They wrap the two `multipass exec linuxguard-vm -- bash -c
   'cd ~/linuxguard && ...'` commands I retyped dozens of times during
   Phases 7–8 (pull the latest commit, rebuild the eBPF programs). A
   shortcut is worth adding when the same multi-part command appears in
   three documents *and* in your muscle memory — it becomes the one
   documented way instead of five slightly different spellings. `alerts`
   and `stats` do the same for the two `curl` calls with the token-grep
   preamble, and `demo` prints the walkthrough so the video step list is
   never invented on the spot.

5. **The evaluation already failed SC4. Why not quietly raise the target to
   20 % before release?**
   **Answer:** Because the target's job is to be able to fail. SC4 was
   chosen *before* any measurement, which is the only time a threshold
   means anything; changing it after seeing 17.9 % would turn the whole
   success-criteria table into decoration — next time I could not claim
   "measured against a pre-declared bar" for any row. The honest release
   moves the miss into `limitations.md` with the analysis and the fix
   plan (batch further, cut per-event work), and keeps the table as-is.
   A documented miss is a result; a redefined target is a cover-up.

**Demo commands (the Phase 9 surface):**

```bash
make help          # every shortcut with a one-line description
make demo          # print the 6-step demo walkthrough for the video
make check         # ruff + format + 88 tests (what CI runs)
make alerts        # list alerts from the running API (needs .env)
make stats         # event/alert statistics (needs .env)
make vm-sync       # git pull --ff-only inside linuxguard-vm
make vm-build      # make -C agent inside linuxguard-vm (eBPF rebuild)

# release evidence
grep -c "" docs/limitations.md      # the honest list
ls results/functional results/false-positives results/performance
# secrets: prove nothing sensitive was ever added
git log --all --diff-filter=A --name-only --pretty=format: | sort -u \
  | grep -E "\.env$|\.pem|\.key$" || echo "no secret files ever added"
```
