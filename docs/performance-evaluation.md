# Performance evaluation (Phase 8)

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Phase** | 8 (evaluation) |
| **Status** | Complete — measured, one criterion not met (SC4) and reported honestly |
| **Last updated** | 2026-12-27 |

Numbers in this document come from `results/performance/2026-12-27_*_cccaf38/`. Raw logs (`mpstat`, `pidstat`, `time`, SQL) are in each folder; summaries are in each folder's `notes.md`.

## Method

**Workload.** `lab/perf-workload.sh 250` — 250 iterations of write + read + exec + `curl http://127.0.0.1:80`, generating ~1000 workload events (~100–160 events/s depending on contention) plus system noise.

**Comparing with/without the agent.** Host CPU steal varied from 19 % to 46 % across the day, which made raw wall times incomparable between series. The primary comparison is therefore **interleaved CPU-time pairs**: `time bash lab/perf-workload.sh 250` run 5× with the collector up and 5× with it stopped, minutes apart. CPU time (`user + sys` from `time`) does not accrue while a vCPU is stolen, so it is immune to steal.

**Agent CPU.** `pidstat -u -p <pid> 1 8` during the workload for the collector (python) and the loader (C); 30 s sample for idle.

**Latency (SC3).** 10 S4 alerts produced after a clock check; `percentile_cont` over `extract(epoch FROM (alerts.created_at - events.timestamp))` joined via `related_event_ids`.

**Clock correction.** `alerts.created_at` is written with the host clock, `events.timestamp` with the VM clock. Ground truth from a Cloudflare `Date:` header: **host = true UTC + 4.0 s, VM = true UTC (NTP)**. So `created_at − timestamp = true latency + 4.0 s`, and true latency = raw − 4000 ms. (A first attempt to resync the VM was a no-op — `date -s "@$(date +%s)"` inside the VM sets the VM's own time; the value must be expanded on the host.)

## Results

### CPU

| Metric | Value | Runs | Evidence |
|---|---|---|---|
| Collector (python) during workload | **9.5 %** of one core (8.73–9.98) | 5 | `with-agent_5runs/pidstat.log` |
| Loader (C) during workload | **8.36 %** of one core | 1 | `cputime-pairs/output.log` |
| **Total agent, active** | **17.9 %** of one core | — | sum of the two rows above |
| Collector, idle | **0.47 %** of one core | 1 × 30 s | `with-agent_5runs/pidstat-idle.log` |
| Workload CPU time, agent up | **6.83 s** (wall 6.90 s) | 5 | `cputime-pairs/output.log` |
| Workload CPU time, agent down | **5.16 s** (wall 5.13 s) | 5 | same |
| **Overhead on the workload** | **+1.67 s CPU (+32 %)** | 5 pairs | reproduced in interleaved recheck |

System-wide `usr+sys+soft` during the workload was 35.6 % (agent down) vs 34.6 % (agent up) — but the two mpstat series ran at different steal (18.8 % vs 42.9 %), so only the interleaved CPU-time pairs are used for the overhead claim.

### Memory

| Metric | Value | Evidence |
|---|---|---|
| Collector RSS | **37.6 MB** (38 436–38 476 KB across runs) | `with-agent_5runs/output*.log` |
| Loader RSS | not sampled (static C binary, small) | — |

### Latency (SC3)

| Metric | Raw (`created_at − timestamp`) | Corrected (−4000 ms) |
|---|---|---|
| Median | 5104 ms | **1104 ms** |
| p90 | 5388 ms | 1388 ms |
| min / max | 4800 / 5841 ms | 800 / 1841 ms |
| n | 10 alerts (second probe; first probe 5107 ms median) | |

The corrected median matches the design: the collector flushes a batch at least every `BATCH_INTERVAL_S = 1.0` s (`agent/collector/collector.py`), so event→insert ≈ one flush interval plus queueing ≈ 1.1 s. Target: < 2 s → **met**.

### Throughput and drops

| Metric | Value | Evidence |
|---|---|---|
| Events written to DB with agent on | ~163/s (delta 1557–1650 per run ÷ ~9.8 s) | `with-agent_5runs/output.log` |
| Workload events alone | ~102–159/s (contention-dependent) | `perf-workload` lines in both series |
| Dropped events (ring buffer) | **0** — every run, every series | `exec=0 file=0 net=0` in all logs |

## Success criterion SC4: not met, honestly

Target: **under 5 % of one core**. Measured: **17.9 % while actively collecting** (~160 events/s), 0.47 % idle.

- Idle meets the target easily; the cost is per-event, not per-second polling.
- The two contributors are the Python collector (9.5 %: JSON parsing, DB-bound batch building, POSTs) and the loader (8.4 %: ring-buffer polling and map updates).
- The +32 % workload CPU overhead comes from the eBPF hooks running inside the workload's syscall context (plus network-softirq attribution on the shared vCPUs).

What would be needed to meet 5 % (future work, not done in Phase 8): batch DB writes further, move enrichment out of the per-event hot path, and reduce per-event userspace work in the loader. This goes into `limitations.md` in Phase 9.

## Caveats

1. **Host contention:** steal 19–46 % during the day; wall times are only comparable within a series or in interleaved pairs. CPU time is the trustworthy metric.
2. **Micro-workload:** the perf workload is syscall-dense (~6 hooks/iteration); a real desktop's event rate is lower, so 17.9 % is closer to a worst case than an average.
3. **Clock offset:** all latency numbers depend on the +4.0 s host offset measured once against an external time source; if the host clock is NTP-corrected later, raw and corrected values converge.
4. **Single machine:** no multi-node or cloud numbers (Phase 10 is optional).

## Raw data

| Series | Folder |
|---|---|
| With agent, 5 runs (+ first high-contention series + idle sample) | `results/performance/2026-12-27_with-agent_5runs_cccaf38/` |
| Without agent, 5 runs | `results/performance/2026-12-27_without-agent_5runs_cccaf38/` |
| Interleaved CPU-time pairs + loader pidstat | `results/performance/2026-12-27_cputime-pairs_cccaf38/` |
| Latency probes + clock-offset derivation | `results/performance/2026-12-27_latency-probe_S4x10_cccaf38/` |
