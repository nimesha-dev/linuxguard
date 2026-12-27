## Goal
SC3: measure event-to-alert latency over many alerts.

## Result
Two 10-alert S4 probes after a (broken) clock resync attempt: raw medians **5107 ms** and **5104 ms** (`created_at − timestamp`). Ground truth established separately with a Cloudflare `Date:` header: **host clock = true UTC + 4.0 s, VM clock = true UTC (NTP)**. Corrected latency = raw − 4000 ms → **median 1104 ms, p90 1388 ms, min 800 ms, max 1841 ms** — under the 2 s target.

## Surprises or problems
Two measurement traps: (1) `sudo date -s "@$(date +%s)"` run *inside* the VM is a no-op (VM sets its own time) — the fix is to expand `$(date +%s)` on the host; (2) the host clock is free-running and +4 s off true UTC while the VM is NTP-synced, so raw `created_at − timestamp` overstates latency by exactly the host offset.

## Follow-up
Methodology and offset documented in `docs/test-plan.md` §4; value feeds SC3 in table 10.4. Corroborated by `BATCH_INTERVAL_S = 1.0` in `collector.py`.
