# LinuxGuard Test Plan

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Complete — filled in during Phase 8 (2026-12-27); all results tie to `results/` folders |
| **Last updated** | 2026-12-27 |

---

## 1. What is a test plan, in simple words?

A test plan says **how we will prove that LinuxGuard works**. For a security tool, "it runs" is not enough. We must show:

- It **catches** the bad behaviour it claims to catch.
- It **stays quiet** on normal behaviour.
- It does not slow the machine down too much.

All results in this project are **measured by me**. Nothing is estimated or copied from elsewhere.

---

## 2. Safety rules

1. Run all tests in my own VM.
2. Take a VM snapshot before eBPF experiments.
3. Use only harmless scripts. No real malware.
4. Use decoy files such as `~/linuxguard-lab/fake_shadow`. Only one controlled test touches the real `/etc/shadow`, and it is a read attempt as a normal user. It is expected to be denied, and it still creates an `openat` event.
5. Network tests use only `127.0.0.1` (localhost).
6. Never test against machines I do not own.

---

## 3. Test levels

| Level | What is tested | Tool | Needs a kernel? |
|---|---|---|---|
| Unit tests | Rule logic, schema validation, correlation, with fake events | `pytest` | No |
| Component tests | Loader prints valid JSON. Collector sends batches. API stores events. | `pytest`, `curl` | Partly |
| End-to-end tests | Real action in the VM leads to an alert in the dashboard | Lab scripts | Yes |
| Performance tests | CPU, memory, latency, event loss, throughput | `pidstat`, `top`, timing scripts | Yes |

Unit tests run automatically in GitHub Actions on every push. End-to-end and performance tests run manually in the VM, and their results are saved in `results/`.

---

## 4. Test environment record

Filled for the Phase 8 evaluation run (2026-12-27). Every result in `results/` is tied to this record; each run folder carries the same table as `environment.md`.

| Item | Value |
|---|---|
| Host machine | Dell Inspiron 3576, Intel Core i3-8130U @ 2.20 GHz, 11 GiB RAM |
| VM software and version | Multipass 1.17.2, image `ce8aacfc51dc` (Ubuntu 24.04 LTS) |
| VM settings (CPU cores, RAM, disk) | 2 vCPU, 3.8 GiB RAM, 19.3 GiB disk (3.1 GiB used during eval) |
| Ubuntu version | VM: Ubuntu 24.04.5 LTS · Host: Ubuntu 26.04 |
| Kernel version (`uname -r`) | 6.8.0-155-generic (VM) |
| BTF available (`/sys/kernel/btf/vmlinux`) | yes (VM) |
| Python version (agent / server) | Agent (VM) 3.12.3 · Server (host venv) 3.14.4 |
| LinuxGuard commit hash | `cccaf38` (eval measurement code); S1/S2 runs at `7b3cf49` |
| Date of test | 2026-12-27 |

**Clock note:** the VM clock is NTP-synchronized (true UTC); the host clock was measured +4.0 s ahead of true UTC (Cloudflare `Date:` header reference, `host − external = +4.0 s`). Detection-latency measurements use `alerts.created_at` (host clock) minus `event.timestamp` (VM clock), so the true latency equals the raw difference minus 4.0 s. The offset is applied in table 10.3.

---

## 5. Functional end-to-end scenarios

Each scenario has: objective, harmless action, expected event, expected alert.

### Scenario S1: Program executed from `/tmp` (rule R1)

| | |
|---|---|
| **Objective** | Show that R1 detects execution from a temporary directory |
| **Action** | `cp /bin/true /tmp/lg_test && /tmp/lg_test` |
| **Expected event** | `process_exec` with `process.executable = /tmp/lg_test` |
| **Expected alert** | R1, severity Medium |
| **Cleanup** | `rm /tmp/lg_test` |
| **Note** | In `linuxguard-vm`, `/tmp` is **not** a separate mount — it is part of the root ext4 filesystem, whose options do not include `noexec`. Verified 2026-12-26: `cp /bin/true /tmp/lg_exec_test && /tmp/lg_exec_test` executed fine. If a future VM shows `noexec` on `/tmp`, fix it with `sudo mount -o remount,exec /tmp` before running S1. |

### Scenario S2: Unexpected shell parent (rule R2)

| | |
|---|---|
| **Objective** | Show that R2 detects a shell started by an unexpected parent |
| **Action** | A small Python script (named `fake_service.py`) that runs `subprocess.run(["/bin/sh", "-c", "true"])`. For the test, `python3` is configured as an unexpected parent in the rule's test configuration. |
| **Expected event** | `process_exec` for `/bin/sh` with parent `python3` |
| **Expected alert** | R2, severity High |
| **Note** | The list of normal shell parents (terminal, SSH daemon, and so on) is defined in the rule file and documented |
| **Depends on** | The Phase 6 rule configuration that defines the allowed shell parents. This scenario cannot be run before R2 exists. |

### Scenario S3: Sensitive file access (rule R3)

| | |
|---|---|
| **Objective** | Show that R3 detects access to a monitored sensitive file |
| **Action A (decoy)** | `cat ~/linuxguard-lab/fake_shadow` (the decoy path is added to the monitored list in the test configuration) |
| **Action B (real)** | `cat /etc/shadow` run from my **normal non-root account** (check with `whoami` and `id`; if I am root, use `su - nimesha` first). Permission denied is expected. The point is to prove the **attempt** is caught. |
| **Expected event** | `file_open` with the monitored path, `event.outcome = unknown` |
| **Expected alert** | R3, severity High |
| **What we learn** | Action B proves that an *attempt* is detected even when the system denies it |

### Scenario S4: Unexpected network connection (rule R4)

| | |
|---|---|
| **Objective** | Show that R4 detects a connection that breaks the allowlist |
| **Action** | Terminal 1: `python3 -m http.server 4444 --bind 127.0.0.1`. Terminal 2: `curl http://127.0.0.1:4444` |
| **Expected event** | `net_connect` with `destination.port = 4444` from `curl` |
| **Expected alert** | R4, severity Medium (allowlist contains ports such as 53, 80, 443 for the test) |

### Scenario S5: Correlated suspicious activity (rule R5)

| | |
|---|---|
| **Objective** | Show that several suspicious signals from one process tree raise a Critical alert |
| **Action** | One lab script that, within 60 seconds, runs a copied binary from `/tmp` (R1), then reads the decoy sensitive file (R3), then connects to the local test port (R4) |
| **Expected events** | `process_exec`, `file_open`, `net_connect`, all in the same process tree |
| **Expected alert** | R1, R3 and R4 alerts, plus one R5 alert with severity Critical |

---

## 6. Negative tests (false-positive checks)

These should **not** produce High or Critical alerts.

| ID | Action | Expected |
|---|---|---|
| N1 | `ls`, `pwd`, `whoami`, `date` in a normal terminal | No alert |
| N2 | `python3 --version` | No alert |
| N3 | Open a normal shell from the terminal (`bash`) | No R2 alert (parent is an allowed terminal) |
| N4 | Compile and run a program from the home folder | No R1 alert |
| N5 | `curl https://example.com` (port 443) | No R4 alert |
| N6 | Read a normal file in `~/linuxguard-lab/` | No R3 alert |
| N7 | `sudo apt update` (installers may use `/tmp`) | Record any alerts. Review and document them as expected false positives or fix the rule. |

---

## 7. Baseline workload (for false-positive measurement)

Used for SC2 in `docs/scope.md`.

A fixed 30-minute routine of normal use in the VM:

1. Open a terminal and run common commands (`ls`, `cd`, `cat`, `grep`, `nano`).
2. Run a few Python scripts.
3. Compile a small C program.
4. Run `git status`, `git add`, `git commit`.
5. Update package lists once (`sudo apt update`).
6. Browse a few web pages or download a file with `curl` over HTTPS.

Write the exact steps in `lab/baseline-workload.md` so the same workload can be repeated.

---

## 8. Component and unit tests

| Component | Tests |
|---|---|
| Schema validation | Valid events pass. Missing or wrong-type fields are rejected. Unknown schema version is rejected. |
| Each rule (R1 to R4) | At least one event that matches. At least one near-miss that does not match. |
| Correlation (R5) | Two signals inside the window fire. Two signals outside the window do not. Signals from different process trees do not combine. |
| Rule loader | Valid YAML loads. Invalid YAML gives a clear error. |
| API | Valid token accepted. Missing or wrong token rejected. Bad event gives an error. Events can be retrieved. |
| Database | Alert status change is saved. |
| Collector | Retries when the server is down. Does not lose events when batching. |

---

## 9. Performance and reliability tests

### Method

1. Define a **workload** (a script that runs a fixed number of commands, file operations and connections).
2. Run it **without** the agent. Record the machine's CPU and memory.
3. Run the **same** workload **with** the agent. Record again.
4. Repeat each run at least **5 times**. Report the average and the spread (minimum, maximum).
5. Record the full environment (section 4).

### Metrics

| Metric | How to measure |
|---|---|
| Agent CPU usage | `pidstat -p <pid> 1` while the workload runs, or compare total CPU use with and without the agent |
| Agent memory usage | Resident memory (RSS) from `ps` or `pidstat -r` |
| Event collection latency | Time from the action to the event arriving at the collector (timestamp comparison) |
| Detection latency | Time from the action to the alert row in the database |
| Throughput | Events processed per second at the collector and at the API |
| Event loss | Dropped-event counter from the ring buffer, plus a comparison with the number of actions performed |
| False-positive rate | Alerts on legitimate actions divided by total monitored legitimate actions in the baseline workload |
| Detection coverage | Scenarios detected divided by scenarios attempted |

### Stress test (optional)

Run a loop that starts many short processes per second. Increase the rate until events are dropped. Record the rate where loss starts. This shows the limits of the agent honestly.

---

## 10. Results tables (to be filled in)

### 10.1 Functional results

Counting method: alerts counted by database **id boundary** (max `alerts.id` before/after the batch), not by time window — the VM and host clocks differ by 4 s (see §4).

| Scenario | Runs | Event captured | Alert raised | Correct severity | Notes |
|---|---|---|---|---|---|
| S1 | 10 | 10/10 | 10/10 (R1) | medium — correct | ids 141–150 @ `7b3cf49` |
| S2 | 10 | 10/10 | 10/10 (R2) | high — correct | first pass 9/10 → parent-comm captured at event time (`7b3cf49`); re-run 10/10 |
| S3 (decoy) | 10 | 10/10 | 10/10 (R3) | high — correct | @ `cccaf38` |
| S3 (real, denied) | 10 | 10/10 | 10/10 (R3) | high — correct | @ `cccaf38` |
| S4 | 10 | 10/10 | 10/10 (R4) | medium — correct | @ `cccaf38`; fwupd/glib port-0 probes fixed in same phase |
| S5 | 10 | 10/10 runs produced the full set | 40 = R1×10 + R3×10 + R4×10 + R5×10 | R5 critical — correct | 65 s gaps between runs for fresh R5 state; @ `cccaf38` |

### 10.2 False-positive results

| Test | Alerts produced | Severity | Legitimate? | Action taken (rule change, documented, or accepted) |
|---|---|---|---|---|
| N1 (benign shell) | 0 | — | — | pass |
| N2 (benign sudo) | 0 | — | — | pass |
| N3 (benign file read) | 0 | — | — | pass |
| N4 (benign network) | 0 | — | — | pass |
| N5 (benign editor save) | 0 | — | — | pass |
| N6 (package update simulation) | 0 | — | — | pass |
| N7 (cron job, non-shell) | 0 | — | — | pass — cron→sh near-miss fixed during eval (`7b3cf49`: `cron`/`anacron` allowlisted) |
| Baseline workload (10 min) | 0 (10 775 events, 0 drops) | — | — | pass — SC2/SC5 met; port-0 R4 FP fixed in same phase (`cccaf38`) |

Findings fixed during the evaluation itself (before the final runs): R2 false positive from `cron → sh` (`7b3cf49`), R4 false positive from fwupd/glib port-0 `connect()` probes (`cccaf38`), collector self-noise R4 (pre-fixed in `91504f0`), S2 parent-name race (`7b3cf49`).

### 10.3 Performance results

Primary comparison = interleaved `time lab/perf-workload.sh 250` pairs (agent up vs agent stopped, minutes apart, steal-immune CPU time). System-wide percentages come from the separate mpstat/pidstat series; host steal differed between those series (18.8 % vs 42.9 %), so they are indicative only.

| Metric | Without agent | With agent | Difference | Runs | Notes |
|---|---|---|---|---|---|
| Agent CPU (% of one core), during workload | n/a | 17.9 (collector 9.5 + loader 8.4) | n/a | 5 + 1 | SC4 target < 5 % **not met** while collecting ~160 events/s |
| Agent CPU (% of one core), idle | n/a | 0.47 | n/a | 1 × 30 s | collector only, quiet system |
| System CPU (usr+sys+soft %, excl. steal), during workload | 35.6 | 34.6 | −1.0 pp | 5 + 5 | steal 18.8 % vs 42.9 % between series — wall times not comparable across series |
| Memory (MB) — collector RSS | n/a | 37.6 | n/a | 5 | loader RSS not sampled (static C binary) |
| Median detection latency (ms) | n/a | 1104 (raw 5104 − 4000 host-clock offset) | n/a | 10 | p90 1388, min 800, max 1841; matches `BATCH_INTERVAL_S = 1.0` flush design |
| Events per second handled | n/a | ~163 | n/a | 5 | DB delta 1557–1650 per run ÷ ~9.8 s; workload alone generates ~102/s |
| Dropped events | n/a | 0 | n/a | all runs | ring-buffer drop counters 0 everywhere |
| Workload CPU time (s) — steal-immune | 5.16 | 6.83 | +1.67 (+32 %) | 5 + 5 | interleaved pairs; eBPF hooks execute in the workload's syscall context |
| Workload wall time (s) — matched pairs | 5.13 | 6.90 | +1.77 (+34 %) | 5 + 5 | same interleaved pairs (not comparable to the mpstat series) |

### 10.4 Success-criteria summary

| ID | Target | Measured result | Met? |
|---|---|---|---|
| SC1 | 10 of 10 per rule | 10/10 for R1–R4 ×10 runs each; S5 produced all four expected alerts ×10 (40 total) | **Met** |
| SC2 | 0 High or Critical on baseline | 0 alerts of any severity over a 10 min baseline (10 775 events) | **Met** |
| SC3 | Median latency under 2 s | median 1104 ms (10-alert probe; raw 5104 ms minus measured 4000 ms host-clock offset) | **Met** |
| SC4 | Under 5% of one core | 17.9 % while actively collecting (~160 events/s); 0.47 % idle | **Not met** (active) |
| SC5 | 0 drops on baseline | 0 drops in every run (baseline, all S/N batches, all perf runs) | **Met** |
| SC6 | All tests pass in CI | 88 tests green; CI green on every push (latest run 52066602832 at `cccaf38`) | **Met** |
| SC7 | Runs from README on a fresh VM | End-to-end flows re-verified repeatedly on `linuxguard-vm` (stateful, since Phase 1); a from-scratch fresh-VM walkthrough is a Phase 9 manual item | **Partial** |
| SC8 | All rules documented | R1–R5 each have severity + reason, ATT&CK mapping and false-positive notes in `detection-rules.md` | **Met** |

---

## 11. How to record each test

For every test run, save in `results/` (the naming convention and templates are in `results/README.md`):

- The date, commit hash and environment record.
- The exact commands used.
- The raw output (log files, screenshots).
- A short note on anything unexpected.

---

## 12. Glossary

| Term | Simple meaning |
|---|---|
| Unit test | Tests one small piece of code on its own |
| End-to-end test | Tests the whole chain from action to alert |
| Baseline | A normal, non-attack workload used for comparison |
| False positive | A harmless action wrongly flagged |
| Latency | Delay between two points in time |
| Throughput | How much work is done per second |
| Decoy file | A fake sensitive file used for safe testing |
| Snapshot | A saved state of the VM that you can restore |
