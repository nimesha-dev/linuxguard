# Detection rules (Phase 6)

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Phase** | 6 (detection engine) |
| **Status** | Complete — real outputs recorded, screenshots TODO |
| **Last updated** | 2026-12-26 |

How LinuxGuard turns events into alerts: YAML rules, a condition
engine, and the R5 correlation rule. All outputs below are real,
captured in the `linuxguard-vm` on 2026-12-26.

```
collector stdout (NDJSON events)
        │
        ▼
python -m server.detection        server/detection/
        │  rules.py  — load + validate rules/*.yml (pydantic)
        │  engine.py — condition eval, alert build, R5 correlation
        ▼
stdout (NDJSON alerts)  /  stderr (rule summary)
```

Live pipeline used for every run in this document:

```bash
python -m agent.collector.collector | python -m server.detection > /tmp/alerts.ndjson
```

The engine lives under `server/detection/` (not `agent/`) because
`docs/architecture.md` places detection on the server — one place for
rules, testable without a kernel. Phase 7 imports the same package
into FastAPI.

## Rule files and loader

Rules live in `rules/r1.yml` … `rules/r5.yml`. Load them with:

```bash
make load-rules        # python3 -m server.detection --validate-only
```

Real output:

```text
server.detection: loaded 5 rules: R1 (medium), R2 (high), R3 (high), R4 (medium), R5 (critical, correlation)
```

Validation is pydantic: a rule missing `severity_reason`, with an
unknown id, with a malformed condition, or with **both** a condition
and a correlation block fails to load (covered in
`tests/test_detector.py`).

### Condition DSL

A condition is either one **leaf** (`field` + exactly one operator) or
one **combinator** (`all` / `any` / `not` around other conditions):

| Operator | Meaning |
|---|---|
| `in` | value is in the list |
| `not_in` | value is not in the list |
| `starts_with` / `ends_with` | string prefix / suffix (lists) |
| `equals` | exact match |

Rules:

* Fields use dotted paths from the event schema
  (`process.executable`, `process.parent.name`, `file.path`,
  `destination.port`, `user.id`).
* **A missing field makes every leaf `False`** — unknown data never
  raises an alert. (`process.parent.name` absent → R2 stays quiet.)
* Membership uses Python `in` (types must match: port `4444` vs
  string `"4444"` would not match — ports are integers in the schema).

### Severity and ATT&CK

Each rule carries `severity`, a one-sentence `severity_reason`, and
`attack` tags from the threat-model mapping table
(`docs/threat-model.md` section on ATT&CK). R1 supports
`severity_overrides`: the same event is `medium`, but `high` when
`user.id == 0` (root execution from a world-writable directory).

Alert ids are generated locally as `LG-######` (per-engine counter).
Schema section 7 assigns id allocation to the server database
sequence; Phase 7 will move it there.

## The five rules — match evidence

### R1 — Program executed from a temporary directory (Medium)

Condition: `process.executable` starts with `/tmp/`, `/var/tmp/` or
`/dev/shm/`. Attack: `T1059`, `T1105`.

Real alert (scenario S1, `lab/s1_tmp_exec.sh`):

```json
{"alert_id":"LG-000007","timestamp":"2026-12-25T21:52:21.259Z","rule_id":"R1","rule_title":"Program executed from a temporary directory","severity":"medium","attack":["T1059","T1105"],"description":"Process 'lg_test' (PID 10793) executed '/tmp/lg_test' from a temporary directory as user 1000.","process":{"pid":10793,"ppid":10791,"name":"lg_test","executable":"/tmp/lg_test","user_id":1000},"related_event_ids":["ee7d3c1d-c8bc-4b30-bda9-77a5dc3c6bf8"],"recommended_action":"Check where the file came from and whether the user expected to run it.\n","status":"new"}
```

Near-misses (pytest + live N4): `/usr/bin/ls`, `/home/ubuntu/bin/tool`
→ no alert. Root override (`uid=0` → High) covered by
`test_r1_root_execution_is_high`.

### R2 — Shell started by an unexpected parent (High)

Condition: `process.name` in `sh/bash/dash` **and**
`process.parent.name` not in
`bash, sh, zsh, sshd, systemd, init, login, tmux, screen, apt,
apt-get, dpkg, cron, anacron`. Attack: `T1059.004`.

Real alert (scenario S2, `lab/s2_shell_from_service.py` — python3
stands in for a compromised service):

```json
{"alert_id":"LG-000008","timestamp":"2026-12-25T21:52:21.330Z","rule_id":"R2","rule_title":"Shell started by an unexpected parent","severity":"high","attack":["T1059.004"],"description":"Process 'sh' (PID 10796) was started by 'python3' (PID 10795), which is not an expected shell parent.","process":{"pid":10796,"ppid":10795,"name":"sh","executable":"/bin/sh","user_id":1000},"related_event_ids":["544015a6-f948-46c9-b293-0afa474bfb54"],"recommended_action":"Inspect the parent process and ask how it came to start a shell.\n","status":"new"}
```

Near-misses: shell from `bash` (N3), shell with **unknown** parent
(`None` → never alert), `python3` started by `cron` (not a shell),
shell from `cron` (allowlisted after the Phase 8 finding below).

### R3 — Monitored sensitive file opened (High)

Condition: `file.path` in `{/etc/shadow, lab decoy}` **and**
`process.name` not in the auth-helper allowlist
(`sshd, sudo, su, passwd, unix_chkpwd, chage, chpasswd, cron`).
Attack: `T1003.008`.

The kernel side was extended for this rule: `file_monitor.bpf.c`
records `openat` of `/etc/shadow` in addition to the lab folder
(Phase 6 change; `/etc` was previously filtered out with everything
outside the lab).

Real alerts (scenarios S3a decoy and S3b real-denied):

```json
{"alert_id":"LG-000010","timestamp":"2026-12-25T21:52:21.354Z","rule_id":"R3","rule_title":"Monitored sensitive file opened","severity":"high","attack":["T1003.008"],"description":"Process 'cat' (PID 10799) opened the monitored sensitive file '/home/ubuntu/linuxguard-lab/fake_shadow' as user 1000.","process":{"pid":10799,"ppid":10797,"name":"cat","user_id":1000},"related_event_ids":["ec13a7ed-1541-4788-b8fb-7988c10c7a4d"],"recommended_action":"Check whether the user or script was expected to read password hashes, and look for other signals from the same process tree.\n","status":"new"}
{"alert_id":"LG-000011","timestamp":"2026-12-25T21:52:21.377Z","rule_id":"R3","rule_title":"Monitored sensitive file opened","severity":"high","attack":["T1003.008"],"description":"Process 'cat' (PID 10804) opened the monitored sensitive file '/etc/shadow' as user 1000.","process":{"pid":10804,"ppid":10800,"name":"cat","user_id":1000},"related_event_ids":["5b377629-893d-45ba-a7dc-cb6b82a6a3fa"],"recommended_action":"Check whether the user or script was expected to read password hashes, and look for other signals from the same process tree.\n","status":"new"}
```

S3b ran as `ubuntu` (uid 1000) and was **denied**
(`cat: /etc/shadow: Permission denied`) — the alert proves
syscall-*entry* hooks record the attempt, not the result
(`outcome: "unknown"`).

Near-misses: `sudo`/`sshd` reading `/etc/shadow` (allowlisted), any
process reading an ordinary lab file (N6).

### R4 — Outgoing connection breaks the port allowlist (Medium)

Condition: `destination.port` not in `0, 22, 53, 80, 443`. Attack:
`T1071`. (v1 allowlists ports only; destination allowlisting is
future work — see limitations. Port 0 was added in Phase 8: glib
services such as `fwupd` probe with `connect()` to port 0 before
their real `:443` socket — strace confirmed the syscall, so the
capture was right and the probe is simply not service traffic.)

Exception block (Phase 8 prerequisite fix): the rule does **not**
fire when `process.name` is `python`/`python3`/`linuxguard-loader`
**and** `destination.port` is `8000` — the agent's own collector
POSTing batches to the LinuxGuard API. This is deliberately narrow:
a `curl` to port 8000 or a `python` process to any other unusual
port still fires R4 (locked in by pytest).

Real alert (scenario S4):

```json
{"alert_id":"LG-000012","timestamp":"2026-12-25T21:52:22.399Z","rule_id":"R4","rule_title":"Outgoing connection breaks the port allowlist","severity":"medium","attack":["T1071"],"description":"Process 'curl' (PID 10808) connected to 127.0.0.1:4444, which is outside the port allowlist (22, 53, 80, 443).","process":{"pid":10808,"ppid":10805,"name":"curl","user_id":1000},"related_event_ids":["cc429201-2f09-4fd3-a695-b5932708bde0"],"recommended_action":"Check whether the destination is expected; unusual ports are often command-and-control or data exfiltration.\n","status":"new"}
```

Near-misses (pytest + live N5): ports 22/53/80/443 → no alert
(`curl https://example.com` produced none); port 0 → no alert
(Phase 8 fwupd finding above, locked in by
`test_r4_near_miss_port_zero_probe`).

### R5 — Several suspicious signals from one process tree (Critical)

Correlation block (no condition): group alerts by **process tree**
(walk of the pid→ppid links recorded from every event), keep entries
inside a **60 s window**, and when **≥ 2 distinct** source rules
(R1–R4) have fired for that tree, emit one Critical alert for the
burst. Attack: `T1059, T1059.004, T1003.008, T1071`.

Real alerts — two bursts, both captured:

**Burst 1** (first run, S1+S2 adjacent in one shell tree): R1 and R2
fired within 70 ms →

```json
{"alert_id":"LG-000009","timestamp":"2026-12-25T21:52:21.330Z","rule_id":"R5","rule_title":"Several suspicious signals from one process tree","severity":"critical","attack":["T1059","T1059.004","T1003.008","T1071"],"description":"Process tree rooted at PID 10494 triggered 2 distinct rules (R1, R2) within 60 seconds: Process 'lg_test' (PID 10793) executed '/tmp/lg_test' from a temporary directory as user 1000.","process":{"pid":10796,"ppid":10795,"name":"sh","executable":"/bin/sh","user_id":1000},"related_event_ids":["ee7d3c1d-c8bc-4b30-bda9-77a5dc3c6bf8","544015a6-f948-46c9-b293-0afa474bfb54"],"recommended_action":"Treat the process tree as compromised: capture the involved processes, keep the related events, and check how the first signal started.\n","status":"new"}
```

**Burst 2** (fresh pipeline, `lab/s5_chain.sh` only) — the canonical
S5 evidence: R1, R3, then **R5 Critical** at the second distinct rule,
then R4 (no second R5 — one per burst, by design):

```json
{"alert_id":"LG-000001","timestamp":"2026-12-25T21:55:32.085Z","rule_id":"R1", ... "severity":"medium", ... "description":"Process 'lg_s5' (PID 11675) executed '/tmp/lg_s5' from a temporary directory as user 1000.", ...}
{"alert_id":"LG-000002","timestamp":"2026-12-25T21:55:32.092Z","rule_id":"R3", ... "severity":"high", ... "description":"Process 'cat' (PID 11677) opened the monitored sensitive file '/home/ubuntu/linuxguard-lab/fake_shadow' as user 1000.", ...}
{"alert_id":"LG-000003","timestamp":"2026-12-25T21:55:32.092Z","rule_id":"R5", ... "severity":"critical", ... "description":"Process tree rooted at PID 11383 triggered 2 distinct rules (R1, R3) within 60 seconds: Process 'lg_s5' (PID 11675) executed '/tmp/lg_s5' from a temporary directory as user 1000.", ... "related_event_ids":["6cc7401b-11fe-433d-b305-534f7c8daa0e","1e5ce72a-0cfb-42ab-b929-13dfbc58cf24"], ...}
{"alert_id":"LG-000004","timestamp":"2026-12-25T21:55:33.111Z","rule_id":"R4", ... "severity":"medium", ... "description":"Process 'curl' (PID 11680) connected to 127.0.0.1:4444, which is outside the port allowlist (22, 53, 80, 443).", ...}
```

Near-misses (pytest): same rule twice in a window (distinct = 1),
two rules in **different** trees, two rules **90 s apart** (> 60 s
window) → no R5.

## Scenario and negative-test results

First full run (one live pipeline, 332 events in, 15 alerts out,
`stats dropped: exec=0 file=0 net=0`):

| ID | Action | Alerts observed | Verdict |
|---|---|---|---|
| N1 | `ls`, `pwd`, `whoami`, `date` | none | PASS |
| N2 | `python3 --version` | none | PASS |
| N3 | `bash -c "echo n3-ok"` from the terminal shell | none (parent `bash` allowlisted) | PASS |
| N4 | build+run `~/linuxguard-lab/homebin/tool` | none (not a temp dir) | PASS |
| N5 | `curl https://example.com` (443) | none | PASS |
| N6 | read a normal file in the lab folder | none (not in R3 path list) | PASS |
| N7 (before fix) | `sudo apt update` | **6 × R2 High** — `apt` spawning `sh` | FP found → rule fixed |
| N7 (after fix) | `sudo apt update`, fresh pipeline | **0 alerts** (`apt exit: 0`, alerts file 0 lines) | PASS |
| S1 | `lab/s1_tmp_exec.sh` | R1 Medium (LG-000007) | PASS |
| S2 | `lab/s2_shell_from_service.py` | R2 High (LG-000008) | PASS |
| S3a | `lab/s3_decoy.sh` | R3 High (LG-000010) | PASS |
| S3b | `lab/s3_real_denied.sh` (denied, uid 1000) | R3 High (LG-000011) | PASS |
| S4 | `lab/s4_unusual_connect.sh` (127.0.0.1:4444) | R4 Medium (LG-000012) | PASS |
| S5 | `lab/s5_chain.sh` (fresh pipeline) | R1 + R3 + **R5 Critical** + R4 | PASS |

**N7 review (the one false positive found):** `apt update` (as root)
legitimately spawns `sh` for its sandboxed method calls — 6 High
alerts in the first run. Per the roadmap ("record as expected false
positives **or fix the rule**") I fixed the rule: `apt`, `apt-get`
and `dpkg` joined the R2 parent allowlist, with the finding recorded
in the rule's `false_positives` list. Re-run: 0 alerts. The unit
test `test_r2_near_miss_shell_from_apt` locks the fix in.

**Phase 7 E2E review (second false positive, found and fixed):**
in the live collector→API run (2026-12-27, 215 events, 28 alerts),
27 of the 28 alerts were **R4 Medium fired by LinuxGuard's own
collector** — every event batch POSTs to `10.97.0.1:8000`, which is
outside the port allowlist, and the eBPF hook correctly sees that
connection. This is classic EDR self-noise: the tool alerting on its
own management traffic. The first response (Phase 7 gate) was to
document it only, because allowlisting port 8000 for *every*
process would weaken the rule for real traffic. The Phase 8
prerequisite fix added a narrow `exceptions:` block to `rules/r4.yml`
instead: only `python`/`python3`/`linuxguard-loader` processes
connecting to port 8000 are exempt — the port allowlist itself is
untouched. Pytest proves both sides: a collector-style connection
produces no alert, while `curl` to `127.0.0.1:4444` (and `python`
to any other unusual port) still fires R4. Re-verified live in the
VM: no R4 storm with the agent running, S4 still fires. The S1
evidence from the E2E run is unaffected: **R1 Medium
(LG-000013)** for `/tmp/lg_test`.

**Phase 8 evaluation findings (third and fourth, found and fixed):**
running the S×10 batches surfaced two real problems. First, a
`cron`-spawned `sh` (Ubuntu's cron.d jobs: motd, e2scrub, sysstat)
raised **R2 High** (`LG-000021`) — cron is as routine a shell parent
as apt, so `cron` and `anacron` joined the R2 allowlist, recorded in
`false_positives` and locked in by
`test_r2_near_miss_shell_from_cron`. Second, S2 caught only 9 of 10
runs: the parent name was read from `/proc/<ppid>/comm` **when the
collector drained the ring buffer**, and a short-lived parent
(`python3`) had already exited under the burst of ssh-login motd
events — `parent` came out `None` and R2 (which never alerts on
unknown data) stayed quiet. The fix moves the capture into the kernel:
all three BPF programs now read `real_parent->comm` into the event
at event time (`parent_comm` in `common.h`), the loader prints it,
and the collector prefers it, keeping the `/proc` lookup only as a
fallback for old loader lines. Tests: event-time value wins over
`/proc`, and a line without `parent_comm` still parses.

## Design notes

* **One R5 per burst.** After firing, a tree's correlation state
  stays "fired" until every entry ages out of the 60 s window; a
  continuing stream of signals does not spam Critical alerts. This is
  why the combined first run fired R5 once (LG-000009) and the S5
  signals in the same tree did not fire it again — the canonical S5
  evidence therefore comes from a fresh pipeline (RUN B).
* **Process tree = pid→ppid walk.** Every event updates
  `pid → ppid`; the root is the highest ancestor still known to the
  engine. Processes that started before the capture (e.g. the
  session's `bash`) become the root — correct for single-session VM
  tests; multi-session hosts could over-correlate (documented
  limitation; schema already warns that rules are name-based).
* **Missing data never alerts.** Implemented once in `evaluate()`:
  a `None` field makes every leaf `False`. R2 with an unknown parent
  stays quiet instead of guessing.
* **Alert process block** carries `executable` only when the event
  has one (file/network events omit it, `exclude_none` drops the
  key), matching the schema samples.
* **No transport field** on net alerts (still unknown at syscall
  entry) — `network.transport` stays omitted per schema section 5.4.

## Tests

```bash
make check
```

60 tests green: rule loading/validation (missing severity, both
condition+correlation, bad condition shapes), `resolve`/`evaluate`
semantics (missing field → False), one match **and** at least one
near-miss per rule R1–R5, R5 window/tree/once-per-burst behaviour,
and sequential alert ids.

## Limitations (honest)

* R4 allowlists **ports only**; unusual *destinations* on allowed
  ports are not detected yet.
* R1 only checks the executed path — `python3 /tmp/script.py`
  executes `/usr/bin/python3` and is missed (already noted in
  `docs/threat-model.md`).
* Name-based allowlists can be spoofed by an attacker who renames a
  binary (threat model weakness 5); R5 reduces but does not remove
  this.
* Alert ids are local until Phase 7 moves allocation to the server.

## Screenshots

TODO (user): capture terminal screenshots of
1. the live pipeline printing alerts while `lab/s5_chain.sh` runs,
2. `make load-rules` output.
