## Goal
Counterpart baseline: same workload with the collector stopped, for table 10.3.

## Result
5 runs: durations 6.29–7.03 s (avg 6.69 s), workload rate 142–159 events/s, host steal 18.8 % avg. Collector stopped for the series and restarted afterwards (pid recorded in `output.log`).

## Surprises or problems
Steal here (18.8 %) differs from the with-agent mpstat series (42.9 %), so these wall times are not directly comparable to that series — hence the interleaved CPU-time pairs in `cputime-pairs`.

## Follow-up
Used for the steal-immune comparison rows of table 10.3.
