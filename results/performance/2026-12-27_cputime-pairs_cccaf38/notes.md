## Goal
Steal-immune overhead measurement: interleave `time lab/perf-workload.sh 250` runs with the agent up and down, minutes apart, comparing user+sys CPU time.

## Result
5 pairs each (3 sequential + 2 interleaved recheck):
- **With agent:** wall avg 6.90 s, CPU (user+sys) avg **6.83 s**
- **Without agent:** wall avg 5.13 s, CPU avg **5.16 s**
- **Delta: +1.67 s CPU (+32 %), +1.77 s wall (+34 %)** — reproduced in the interleaved recheck (with 6.94/6.82 vs without 4.97/5.22 CPU-s).

Loader during the workload: `Average: ... 8.36 %` (`/tmp/ps-loader.txt` copied into `output.log`), collector 9.5 % → **total agent ≈ 17.9 % of one core**.

## Surprises or problems
The first mpstat series suggested the whole wall gap was host steal; the CPU-time pairs show a real ~32 % workload CPU increase (eBPF hooks run inside the workload's syscall context). Wall time is still contention-sensitive — CPU time is the trustworthy metric here.

## Follow-up
Primary numbers for the CPU rows of table 10.3 and for the SC4 verdict.
