## Goal
SC1: rule R2 (unexpected shell parent) must fire 10 of 10 times.

## Result
**9/10 R2 high — one run missed.** Not a pass.

## Surprises or problems
Root cause: the collector read the parent process name from `/proc/<ppid>/comm` at drain time. Under burst load the parent shell had already exited before the batch was drained, so `parent_comm` came back empty and R2 did not match. While investigating, a second false positive was also seen: `cron → sh` triggered R2 (`LG-000021`).

## Follow-up
Fixed in `7b3cf49`: parent name is now captured in BPF at event time (`parent_comm` in the ring-buffer event, loader prints it, schema/collector persist it); `/proc` read kept only as fallback. `cron, anacron` added to the R2 allowlist. Re-run: `2026-12-27_S2_10x_7b3cf49` (10/10).
