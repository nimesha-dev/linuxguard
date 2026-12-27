# Changelog

All notable changes to LinuxGuard are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/), and the project aims to follow [Semantic Versioning](https://semver.org/) once `v1.0` is released.

## [Unreleased]

### Added
- Phase 0 design documents: threat model, scope, event schema, architecture, test plan, research notes, roadmap.
- Repository skeleton: README, LICENSE, SECURITY, `.gitignore`, `.env.example`, Makefile.
- Continuous integration with ruff and pytest (GitHub Actions).
- `results/README.md` describing how test evidence is saved.
- Phase 2: Linux fundamentals notes, process-list experiment (`psutil`), learning log with self-quizzes.
- Phase 3: eBPF fundamentals notes, C struct/pointer practice, libbpf-bootstrap run in the VM.
- Phase 4: process exec monitor — `sched_process_exec` eBPF program, libbpf loader, pydantic collector with `--stdin` and a Phase 7 `--server-url` stub, `docs/process-monitoring.md`.
- Phase 5: file and network monitors — `openat`/`unlinkat`/`unlink` and `connect` programs with a lab-folder filter, multi-program loader with dropped-event counters, `file_open`/`file_delete`/`net_connect` events with `file.access` decoding, `docs/file-monitoring.md` + `docs/network-monitoring.md`.
- Phase 6: detection engine — YAML rules `rules/r1.yml`–`r5.yml`, `server/detection` rule loader + condition DSL + R5 process-tree correlation, `lab/` attack-simulation scripts S1–S5, `/etc/shadow` watch in the file monitor, `docs/detection-rules.md` (includes the N7 false-positive found and fixed).
- Phase 7: server stack — SQLAlchemy models + Alembic migration for `events`/`alerts`/`rules`/`incidents`, FastAPI with Bearer token auth (ingest → detection → store, alerts/statistics/rules/incidents endpoints), Streamlit dashboard with six pages (API-only), `docker-compose.yml` (postgres + api + dashboard), `agent/requirements.txt`, collector idle-loop batch flush, `docs/running-the-agent.md`; live E2E verified (VM collector → API, R1 alert, status PATCH). 79 tests green.
- Phase 8: evaluation — `lab/` runners (`run-scenario.sh`, `run-S1`–`run-S5`, `run-N1`–`run-N7`, `baseline-workload.sh`, `perf-workload.sh`), evidence under `results/` (functional, false-positives, performance folders with environment/commands/output/notes), test-environment record and results tables 10.1–10.4 filled in `docs/test-plan.md`, `docs/testing.md` and `docs/performance-evaluation.md` with measured numbers (SC1–SC8). 88 tests green.
- Phase 9 (automated items): full README (problem, architecture, install, usage, measured results, limitations, future work), `docs/limitations.md`, Makefile shortcuts (`vm-sync`, `vm-build`, `alerts`, `stats`, `demo`), documentation status sweep with a link check, secrets audit (no secrets ever committed). Manual release items (screenshots, demo video, fresh-VM walkthrough, `v1.0` tag) still pending.

### Fixed
- R4 self-noise: the collector's own POSTs to the API no longer match R4 (`exceptions:` block in `rules/r4.yml`).
- S2 miss under burst: parent process name is now captured at event time in BPF (`parent_comm` in the ring-buffer event) instead of read from `/proc` at drain time, with `/proc` kept as fallback.
- R2 false positive: `cron` and `anacron` allowlisted as expected shell parents in `rules/r2.yml`.
- R4 false positive: port-0 `connect()` probes (fwupd/glib) ignored via `not_in` in `rules/r4.yml`.
- CI: `requests` installed for the API tests.

### Changed
- Decided on a single C loader binary that loads all eBPF programs.
- Added `event.ingested` and ID conventions to the event schema.
- Recorded `syscalls:sys_enter_unlink` as an additional `file_delete` source (schema changelog, Phase 5).
- Collector omits null optional fields (`exclude_none`) since Phase 5.
- The Phase 8 baseline was recorded as a 10-minute automated workload (`lab/baseline-workload.sh 10`) instead of the planned 30-minute human routine — documented deviation in `docs/test-plan.md` §10.2.
