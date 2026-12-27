# Limitations (Phase 9)

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Phase** | 9 (polish and release) |
| **Status** | Complete — honest list of what version 1 does not do, measured where measurement was possible |
| **Last updated** | 2026-12-27 |

LinuxGuard is a learning prototype, not a product. This page collects every known limit in one place: design limits chosen on purpose, limits found by measuring, and limits found by running the thing. The [threat model](threat-model.md) (sections 6–8) covers the same ground from the attacker's point of view; [testing.md](testing.md) and [performance-evaluation.md](performance-evaluation.md) hold the numbers.

## By design (chosen, documented in scope.md)

- **Observe only.** Version 1 never blocks, quarantines or changes anything on the host. Detection is the whole product.
- **One host, one VM.** No fleet, no central multi-host server, no agent registration protocol. The agent is a single collector pointed at one API.
- **Exactly five rules** (R1–R5). No rule marketplace, no Sigma import (listed as a later extra in `scope.md`).
- **No ML, no TPM, no Kubernetes, no response actions.** All explicitly out of scope.

## Detection limits

- **File monitoring is deliberately narrow.** The file hook watches the lab folder (`~/linuxguard-lab/`) and `/etc/shadow` — not the whole filesystem. Any sensitive file outside that set (SSH keys, `.aws/credentials`, browser profiles) is invisible to R3 in v1.
- **Process monitoring sees exec only.** `sched_process_exec` fires when a program starts; there are no fork/exit events, no `execve` arguments, no memory or syscall-level telemetry. `python3 /tmp/x.py` is visible as `python3`, not as the script it runs (script-argument checking is a later extra).
- **R4 allowlists ports, not destinations.** Connections to 22/53/80/443 never alert wherever they go, so exfiltration over HTTPS is not detected. Destination allowlisting is future work (noted in `detection-rules.md`). Port 0 was removed from consideration after the Phase 8 fwupd finding.
- **Parent allowlists are name-based and spoofable.** An attacker who renames a process to `apt-get` or `cron` (or simply starts a shell from an allowed parent) evades R2. Known weakness, recorded in the threat model.
- **R5 needs two rules in one process tree within 60 seconds.** A single quiet signal never correlates; an attacker who triggers only one behaviour per tree stays under the threshold.
- **No encrypted-traffic analysis.** R4 sees addresses and ports, not SNI, certificates or payloads. DNS is not parsed.
- **Kernel-level evasion is out of reach.** An attacker with root can stop the agent, unload the programs or lie to eBPF. Documented in the threat model, not fixable in v1.
- **`openat` is syscall entry, not success.** File events record an *attempt*; the return value is not captured, so a denied open and a successful one look alike (mitigated for `/etc/shadow` by monitoring as a non-root user, where denial is expected but the attempt still matters).

## Measured limits (Phase 8)

- **SC4 not met while active: 17.9 % of one core** (collector 9.5 % + loader 8.4 %) at ~160 events/s, against a < 5 % target; 0.47 % idle. The cost is per-event Python enrichment and ring-buffer polling. Reducing it (further batching, less per-event work) is the top engineering follow-up. Numbers: `performance-evaluation.md`.
- **Latency is batch-bound: median 1104 ms** (target < 2 s, met). The collector flushes at least once per `BATCH_INTERVAL_S = 1.0` s, so alerts cannot appear faster than the flush interval. Lowering the interval trades latency for API/DB load.
- **Workload CPU overhead +32 %** on a syscall-dense micro-workload (5.16 s → 6.83 s CPU over 250 iterations) because eBPF hooks run inside the workload's syscall context. A normal desktop's event rate is lower, so this is closer to a worst case.
- **SC7 partial:** the end-to-end chain is verified on `linuxguard-vm`, but the from-scratch "stranger follows the README on a fresh VM" walkthrough is a manual step (Phase 9), so the release checklist is not fully closed.
- **Eval methodology:** host and VM clocks disagreed by 4 s (host free-running, VM NTP-synced). Any future latency or timestamp work must measure the clock offset first — raw `created_at − timestamp` numbers are wrong by that offset.

## Operational limits

- **Root (CAP_BPF/CAP_PERFMON) is required** to load the eBPF programs; the collector itself runs unprivileged but only does something useful with the loader.
- **Tested on one kernel:** 6.8.0-155-generic (Ubuntu 24.04 VM). BTF/CO-RE should carry it to other modern kernels, but no other kernel has been run. Ubuntu 26.04 host is untested for the agent.
- **API authentication is a single shared bearer token.** No TLS unless the server is reached off-host, no per-user accounts, no rate limiting. The dashboard has no login of its own — it inherits the API token.
- **No agent heartbeat.** If the collector dies, the server never notices; the absence of events looks like a quiet host. Listed as a later extra in `scope.md`.
- **Drops are counted, not recovered.** The ring-buffer drop counters were 0 in every Phase 8 run, but under a real flood events would be lost permanently — the design accepts this (telemetry, not audit log).
- **Dashboard screenshots and the demo video are manual deliverables** and may be missing when you read this; the measured numbers all live under `results/`.

## Future work

The ranked list of "later extras" is in [`scope.md`](scope.md) (cloud deployment, heartbeat, script arguments, TPM, controlled response, Sigma import). The engineering follow-ups from the evaluation are: reduce per-event agent cost (SC4), destination-aware R4, and the fresh-VM walkthrough evidence.
