## Goal
SC1: prove rule R1 (execution from /tmp) fires 10 of 10 times.

## Result
10/10 R1 alerts, severity medium — matches expectation. Counted with a time window (clocks still aligned at the start of the evaluation).

## Surprises or problems
None in this run. The time-window count happened to be correct only because VM/host clocks had not drifted yet.

## Follow-up
Superseded by `2026-12-27_S1_10x_7b3cf49`, which re-counts the same batch by database id boundary.
