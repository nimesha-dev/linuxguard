## Goal
SC1: R5 (correlated suspicious activity) — each of 10 runs must produce the full correlated set.

## Result
**40 alerts = R1×10 + R3×10 + R4×10 + R5×10**; R5 severity critical — pass. R5 alert ids listed in `output.log`.

## Surprises or problems
None. 65 s gaps between runs (`GAP=65` in `run-S5.sh`) give each run a fresh R5 correlation window.

## Follow-up
Final evidence for table 10.1 (S5 row).
