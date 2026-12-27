## Goal
SC4/SC5: measure agent CPU, memory, throughput and drops while the perf workload runs with the collector active.

## Result
Main series (5 runs, `output.log`/`mpstat.log`/`pidstat.log`): durations 9.66–9.90 s, DB delta 1557–1650 events/run, **0 drops**, collector %CPU 8.73–9.98 (**avg 9.48 %** of one core), RSS 37.6 MB. Host steal averaged 42.9 % during this series (see `mpstat-high-contention.log` + `output-high-contention.log` for the first series at steal ~46 %, durations 9.21–10.47 s — kept for transparency). `pidstat-idle.log`: collector idle **0.47 %** (30 s). Loader measured separately in `cputime-pairs` folder: 8.36 % during workload → total agent ≈ 17.9 % active.

## Surprises or problems
Host CPU steal varied wildly between series (19–46 %), so wall times are only comparable inside a series. Fixed by adding steal-immune CPU-time pairs (see `cputime-pairs` folder).

## Follow-up
SC4 is **not met** during active collection (17.9 % > 5 %); reported honestly in table 10.4.
