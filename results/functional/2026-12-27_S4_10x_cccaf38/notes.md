## Goal
SC1: R4 (unexpected outbound connection) from an unusual program, 10 runs.

## Result
**10/10 R4 medium** — pass.

## Surprises or problems
During the evaluation, R4 also fired on fwupd/glib background probes that `connect()` to **port 0** (confirmed with strace) — a false positive unrelated to this scenario.

## Follow-up
Fixed in `cccaf38`: `not_in: [0, 22, 53, 80, 443]` in `rules/r4.yml` plus a near-miss unit test. This run is on the fixed code.
