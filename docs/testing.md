# Testing report (Phase 8)

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Phase** | 8 (evaluation) |
| **Status** | Complete — all success criteria measured; screenshots and fresh-VM walkthrough remain Phase 9 manual items |
| **Last updated** | 2026-12-27 |

This is the report for the test plan in [test-plan.md](test-plan.md). Every number below points to a run folder in [`results/`](../results/). Nothing is estimated.

## What was tested

- **Environment:** see [test-plan.md §4](test-plan.md#4-test-environment-record) — Multipass VM on an i3-8130U host, kernel 6.8.0-155, commit `cccaf38` (S1/S2 final runs at `7b3cf49`).
- **Method:** scenarios S1–S5 run 10× each with the collector live; negative tests N1–N7; a 10-minute baseline; performance runs with and without the agent. Alerts are counted by **database id boundary** (`max(alerts.id)` before/after each batch), because the host clock runs 4 s ahead of the VM clock (measured against a Cloudflare `Date:` header) and time-window counts are unreliable.
- **Run folders:** `results/functional/`, `results/false-positives/`, `results/performance/` — each with `environment.md`, `commands.txt`, `output.log`, `notes.md`.

## Functional results (SC1)

| Scenario | Result | Evidence |
|---|---|---|
| S1 — exec from `/tmp` (R1) | 10/10, medium | `results/functional/2026-12-27_S1_10x_7b3cf49/` |
| S2 — unexpected shell parent (R2) | 10/10, high (after fix) | `results/functional/2026-12-27_S2_10x_7b3cf49/` |
| S3a — sensitive file, decoy (R3) | 10/10, high | `results/functional/2026-12-27_S3a_10x_cccaf38/` |
| S3b — sensitive file, real/denied (R3) | 10/10, high | `results/functional/2026-12-27_S3b_10x_cccaf38/` |
| S4 — unusual outbound connect (R4) | 10/10, medium | `results/functional/2026-12-27_S4_10x_cccaf38/` |
| S5 — correlated activity (R5) | 10/10 runs → 40 alerts: R1×10 + R3×10 + R4×10 + R5×10, R5 critical | `results/functional/2026-12-27_S5_10x_cccaf38/` |

Full table: [test-plan.md §10.1](test-plan.md#101-functional-results).

## False-positive results (SC2)

| Test | Alerts | Evidence |
|---|---|---|
| N1 (ls/pwd/whoami/date) | 0 | `results/false-positives/2026-12-27_N1_cccaf38/` |
| N2 (`python3 --version`) | 0 | `.../N2_cccaf38/` |
| N3 (normal shell) | 0 | `.../N3_cccaf38/` |
| N4 (compile + run in home) | 0 | `.../N4_cccaf38/` |
| N5 (`curl https://example.com`) | 0 | `.../N5_cccaf38/` |
| N6 (read normal lab file) | 0 | `.../N6_cccaf38/` |
| N7 (`sudo apt-get update`) | 0 | `.../N7_cccaf38/` |
| Baseline, 10 min | **0 alerts, 0 drops**, 10 775 events | `.../baseline-10min_cccaf38/` |

The test plan describes a 30-minute human baseline; the recorded baseline is the automated `lab/baseline-workload.sh 10` (10 minutes) — a documented deviation in the baseline row of [test-plan.md §10.2](test-plan.md#102-false-positive-results).

## Findings fixed during the evaluation

Four problems were found by running the evaluation and fixed before the final runs — this is the evaluation doing its job:

1. **S2 parent-name race (9/10 → 10/10):** the collector read `/proc/<ppid>/comm` at drain time; under burst the parent shell had already exited, so `parent_comm` was empty and R2 missed one run. Fixed in `7b3cf49` — the parent name is now captured in BPF at event time (`parent_comm` in the ring-buffer event), with `/proc` only as fallback.
2. **`cron → sh` R2 false positive:** system cron launching `/bin/sh` matched R2. Fixed in `7b3cf49` — `cron, anacron` allowlisted in `rules/r2.yml` (near-miss unit test added).
3. **fwupd/glib port-0 R4 false positive:** background probes `connect()` to port 0 (strace-confirmed). Fixed in `cccaf38` — port 0 added to R4's `not_in` list (near-miss unit test added).
4. **Measurement methodology:** host/VM clock skew (host +4 s vs true UTC) invalidated time-window alert counts and inflated raw latency. Fixed by id-boundary counting and a documented clock-offset correction (see [performance-evaluation.md](performance-evaluation.md)).

The collector self-noise R4 FP (collector POSTs matching its own network rule) was found in Phase 7 and fixed before Phase 8 (`91504f0`).

## Success criteria (SC1–SC8)

Measured honestly — full table in [test-plan.md §10.4](test-plan.md#104-success-criteria-summary):

| ID | Result | Met? |
|---|---|---|
| SC1 | 10/10 for every rule scenario (R1–R5) | **Met** |
| SC2 | 0 alerts of any severity on the 10-min baseline | **Met** |
| SC3 | Median event→alert latency **1104 ms** (< 2 s) | **Met** |
| SC4 | Agent uses **17.9 %** of one core while collecting (~160 events/s), 0.47 % idle (target < 5 %) | **Not met** while active |
| SC5 | 0 dropped events in every run | **Met** |
| SC6 | 88 tests green; CI green on every push (latest: run 52066602832) | **Met** |
| SC7 | End-to-end flows verified repeatedly on `linuxguard-vm` (stateful since Phase 1); from-scratch fresh-VM walkthrough not re-run in Phase 8 | **Partial** |
| SC8 | R1–R5 documented with severity reason, ATT&CK mapping and FP notes in [detection-rules.md](detection-rules.md) | **Met** |

SC4 and SC7 are the two non-met criteria. SC4 is a real limitation of the current design (per-event Python enrichment + BPF ring-buffer reads on a 2-vCPU VM) and is written up in [performance-evaluation.md](performance-evaluation.md); SC7 is scheduled as a Phase 9 manual item together with the demo video.

## How to reproduce

```bash
# functional scenarios (10 runs each, alerts counted by id boundary)
bash lab/run-S1.sh 10    # ... run-S2.sh, run-S3a.sh, run-S3b.sh, run-S4.sh, run-S5.sh

# negative tests and baseline
bash lab/run-N1.sh       # ... run-N7.sh
bash lab/baseline-workload.sh 10

# performance (see performance-evaluation.md for the full method)
bash lab/perf-workload.sh 250
```

Every run folder's `commands.txt` holds the exact command sequence including the SQL used for counting.

## Screenshots

Dashboard screenshots are **TODO** (Phase 9 manual item): `docs/images/` does not exist yet; the demo video and fresh-VM walkthrough are also Phase 9.
