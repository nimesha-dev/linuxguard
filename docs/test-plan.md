# LinuxGuard Test Plan

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Draft v0.2 (Phase 0). Results tables are filled in during Phases 4 to 8. |
| **Last updated** | 2026-12-23 |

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

Fill this in once, and update it whenever it changes. Every result must be tied to this record.

**Status: empty until the VM exists (Phase 1).** Copy the same table into each run folder in `results/` as `environment.md`.

| Item | Value |
|---|---|
| Host machine | (model, RAM) |
| VM software and version | |
| VM settings (CPU cores, RAM, disk) | |
| Ubuntu version | |
| Kernel version (`uname -r`) | |
| BTF available (`/sys/kernel/btf/vmlinux`) | |
| Python version (agent / server) | |
| LinuxGuard commit hash | |
| Date of test | |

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

| Scenario | Runs | Event captured | Alert raised | Correct severity | Notes |
|---|---|---|---|---|---|
| S1 | 10 | | | | |
| S2 | 10 | | | | |
| S3 (decoy) | 10 | | | | |
| S3 (real, denied) | 10 | | | | |
| S4 | 10 | | | | |
| S5 | 10 | | | | |

### 10.2 False-positive results

| Test | Alerts produced | Severity | Legitimate? | Action taken (rule change, documented, or accepted) |
|---|---|---|---|---|
| N1 | | | | |
| N2 | | | | |
| N3 | | | | |
| N4 | | | | |
| N5 | | | | |
| N6 | | | | |
| N7 | | | | |
| Baseline workload (30 min) | | | | |

### 10.3 Performance results

| Metric | Without agent | With agent | Difference | Runs | Notes |
|---|---|---|---|---|---|
| Average CPU (%) | | | | | |
| Memory (MB) | | | | | |
| Median detection latency (ms) | n/a | | n/a | | |
| Events per second handled | n/a | | n/a | | |
| Dropped events | n/a | | n/a | | |

### 10.4 Success-criteria summary

| ID | Target | Measured result | Met? |
|---|---|---|---|
| SC1 | 10 of 10 per rule | | |
| SC2 | 0 High or Critical on baseline | | |
| SC3 | Median latency under 2 s | | |
| SC4 | Under 5% of one core | | |
| SC5 | 0 drops on baseline | | |
| SC6 | All tests pass in CI | | |
| SC7 | Runs from README on a fresh VM | | |
| SC8 | All rules documented | | |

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
