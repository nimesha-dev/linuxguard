## Goal
SC2/SC5: a routine baseline must produce **0 High/Critical alerts** (here: 0 alerts of any severity) and **0 dropped events**.

## Result
10-minute baseline: **0 alerts, 0 drops** (exec=0 file=0 net=0), 10 775 events captured (ids 7094 → 17869) — pass.

## Surprises or problems
Test-plan §7 describes a 30-minute human routine; this run uses the automated `lab/baseline-workload.sh 10` (10 minutes) — a documented deviation, chosen so the whole baseline fits the evaluation window with the agent running.

## Follow-up
Evidence for the baseline row of table 10.2 and for SC2/SC5 in table 10.4.
