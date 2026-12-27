## Goal
Re-run S1 and count alerts with the id-boundary method after discovering clock skew invalidated time-window counts.

## Result
Time-window count showed only 6 alerts (wrong); corrected id-boundary count: **10/10 R1 medium** (ids 141–150, `LG-000002..LG-000011`).

## Surprises or problems
Host/VM clock skew (~2–3 s at this point, later measured at 4 s) made any `WHERE timestamp BETWEEN ...` count unreliable. All subsequent batches use `max(alerts.id)` before/after.

## Follow-up
Clock-offset correction documented in `docs/test-plan.md` §4; used for the latency measurement in Phase 8.
