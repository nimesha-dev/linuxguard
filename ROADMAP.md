# LinuxGuard Roadmap

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Phase 0-8 complete. Phase 9 (polish and release) in progress — automated items done, manual items (screenshots, video, fresh-VM walkthrough, tag v1.0) pending. |
| **Last updated** | 2026-12-27 |

---

## How to use this roadmap

- The project has **10 phases** (0 to 9, plus an optional cloud phase).
- Time estimates are guides, not deadlines. Take longer when a concept is unclear.
- Do not start a phase until the "Done when" line of the previous phase is true.
- Commit to Git after each meaningful step. Never push broken code just to keep a streak.

**Overall plan:** about 8 to 10 weeks, around 2 to 3 hours per day.

---

## Phase 0: Design documents (2 to 3 days, no code)

**Goal:** Decide what to build and why, before writing code.

- [x] Choose the VM tool (VirtualBox or Multipass) and decide to do eBPF work only in the VM. **VM tool chosen:** `Multipass (Ubuntu 24.04, 2 vCPU / 4 GB / 20 GB)`
- [x] Read about Falco, Tracee, Tetragon, Sigma, ECS and MITRE ATT&CK
- [x] Complete `docs/research-notes.md` in my own words
- [x] Write `docs/threat-model.md`
- [x] Write `docs/scope.md`
- [x] Write `docs/event-schema.md`
- [x] Write `docs/architecture.md` with the diagram
- [x] Write `docs/test-plan.md`
- [x] Create `ROADMAP.md`
- [x] Add `docs/README.md`, `docs/glossary.md`, `SECURITY.md`, `CHANGELOG.md`, `results/README.md`
- [ ] Review the drafted severity reason for each of R1 to R5 and rewrite it in my own words
- [ ] Verify the ATT&CK IDs on the official website (an AI pre-check was done on 2026-12-23, but I must read each page myself and record the date in `docs/threat-model.md`)

**Done when:** every box in the Phase 0 review checklist (end of this file) is ticked.

---

## Phase 1: Setup and tooling (3 to 4 days)

**Goal:** A working development environment and a professional repository skeleton.

- [x] Create the Ubuntu VM and take a clean snapshot
- [x] Run the checks: `uname -r`, `uname -m`, `ls -lh /sys/kernel/btf/vmlinux`, `git --version`, `gcc --version`, `clang --version`, `bpftool version`
- [x] Install missing tools (clang, llvm, libbpf development files, bpftool, make)
- [x] Create the GitHub repository `linuxguard`
- [x] Create the folder structure from `docs/architecture.md`
- [x] Review the provided skeleton files (`.gitignore`, `LICENSE`, `README.md`, `.env.example`, `Makefile`, `pyproject.toml`, `SECURITY.md`, `CHANGELOG.md`). Understand every line before committing.
- [x] Create a Python virtual environment, install dependencies, then pin exact versions in `requirements.txt` and `requirements-dev.txt`
- [x] Add `ruff` and `pytest`. A first test (`tests/test_repo_structure.py`) is provided. Run `make check`.
- [x] Add the provided GitHub Actions workflow (`.github/workflows/ci.yml`) and fix anything it reports
- [x] Make the first commit and push. Confirm the CI check turns green.

**Done when:** the repository is on GitHub, CI passes, and every required tool prints its version in the VM.

---

## Phase 2: Linux fundamentals (about 1 week)

**Goal:** Understand what LinuxGuard will observe.

- [x] Learn processes, PID, PPID, `fork` and `execve`
- [x] Learn users, root, permissions and `sudo`
- [x] Learn `/proc`, `/tmp`, `/etc`, `/var/log`
- [x] Learn system calls. Use `strace` to watch `ls` and `cat`
- [x] Practice: `ps aux`, `top`, `pstree -p`, `id`, `ls -l`
- [x] Write a small `psutil` script that lists PID, name, user and PPID
- [x] Write `docs/linux-fundamentals.md` in my own words

**Done when:** I can explain what happens, step by step, when I type `ls` in a terminal.

---

## Phase 3: C and eBPF fundamentals (about 1 to 2 weeks)

**Goal:** Read, build and run a real eBPF program.

- [x] Learn C basics: variables, functions, structs, pointers, arrays, compiling with `gcc` and `make`
- [x] Write and run a small C program that uses a struct and a pointer
- [x] Learn eBPF concepts: verifier, maps, helpers, program types, tracepoints, ring buffers
- [x] Learn libbpf, CO-RE and BTF
- [x] Clone `libbpf-bootstrap`. Build and run the `bootstrap` example
- [x] Explain every line of that example in my notes
- [x] Use `bpftool` to list loaded programs and maps
- [x] Write `docs/ebpf-fundamentals.md` in my own words

**Done when:** I can explain every line of one libbpf example and what the verifier and ring buffer do.

---

## Phase 4: Process monitoring (about 1 week)

**Goal:** First real LinuxGuard component. Capture process execution.

- [x] Write `agent/ebpf/process_monitor.bpf.c` using `sched:sched_process_exec`
- [x] Write the single C loader (`linuxguard-loader`) that reads the ring buffer and prints one JSON line per event
- [x] Write the Python collector that reads the lines, adds timestamp, host and event ID, and validates the schema
- [x] Test by running `ls`, `sleep 10`, `python3 --version` and `bash`
- [x] Write pytest tests for schema validation
- [x] Write `docs/process-monitoring.md` with screenshots (screenshots: TODO for user, real outputs recorded)

**Done when:** running a command in one terminal shows a correct event in the collector within about a second.

---

## Phase 5: File and network monitoring (about 1 week)

**Goal:** Extend the agent to files and network connections.

- [x] Confirm the tracepoints exist on my kernel **Yes — read the real format files: `sys_enter_openat` (702), `sys_enter_unlinkat` (804), `sys_enter_unlink` (802), `sys_enter_connect` (1555). Also hooked `unlink` because Python `os.unlink` does not use `unlinkat`.**
- [x] Extend the same loader binary to load the file and network programs **Multi-object loader: 3 `.bpf.o`, 5 programs, shared ring buffer via `ring_buffer__add`**
- [x] Add `file_open` and `file_delete` events (start with a test folder only) **Lab-folder prefix filter in BPF (`/home/ubuntu/linuxguard-lab/`)**
- [x] Add `net_connect` events for IPv4 and IPv6 **`::1` connect captured (refused server — proves `outcome: unknown`)**
- [x] Decode file flags into `read`, `write` or `read_write` **`decode_access` = `flags & 3`; table in `docs/file-monitoring.md`**
- [x] Record `event.outcome = unknown` for syscall-entry events
- [x] Add a dropped-event counter **Per-object `stats` map, reported on stderr every ~5 s and at exit (`exec=0 file=0 net=0` in the test run)**
- [x] Test with the lab folder and a local HTTP server **Real events in `docs/file-monitoring.md` + `docs/network-monitoring.md`; `/etc/hostname` negative test passed**
- [x] Write `docs/file-monitoring.md` and `docs/network-monitoring.md`

**Done when:** the lab file actions and a local `curl` produce correct file and network events.

---

## Phase 6: Detection engine (about 1 week)

**Goal:** Turn events into meaningful alerts.

- [x] Write the YAML rule loader **`server/detection/rules.py` (pydantic), `make load-rules` validates all 5**
- [x] Implement rules R1 to R4 as YAML files **`rules/r1.yml`-`r4.yml`, condition DSL (all/any/not, in/not_in/starts_with)**
- [x] Implement correlation rule R5 with a time window **60 s window, process-tree grouping, >=2 distinct rules, one alert per burst**
- [x] Assign severity and write the reason for each rule **severity + severity_reason in each YAML; R1 root override (medium -> high)**
- [x] Add ATT&CK tags to each rule **R1 T1059+T1105, R2 T1059.004, R3 T1003.008, R4 T1071, R5 composite**
- [x] Write pytest tests: at least one match and one near-miss per rule **`tests/test_detector.py`, 60 tests green total**
- [x] Build the attack-simulation lab in `lab/` (scenarios S1 to S5) **s1-s5 scripts + README; harmless, loopback-only, non-root**
- [x] Run the negative tests (N1 to N7) and record false positives **N1-N6 clean; N7 found 6x R2 from apt spawning sh -> rule fixed (apt/apt-get/dpkg allowlisted), re-run 0 alerts; all recorded in docs/detection-rules.md**
- [x] Write `docs/detection-rules.md` **real alert outputs for every rule + both R5 bursts + N/S result table**

**Done when:** each rule fires on its scenario and normal commands do not produce High alerts.

---

## Phase 7: Server, database, API and dashboard (about 1 to 2 weeks)

**Goal:** A complete application.

- [x] Design PostgreSQL tables: `events`, `alerts`, `rules`, `incidents` — `server/database/models.py`, migration `0001`
- [x] Use SQLAlchemy and Alembic migrations — `alembic.ini` + `server/database/alembic/`, `make db-upgrade`, drift test vs metadata
- [x] Build FastAPI endpoints with API-token authentication — `server/api/` (`POST /events`, `GET /events`, `GET /alerts`, `GET /alerts/{id}`, `PATCH /alerts/{id}/status`, `GET /statistics`, `GET /rules`, `GET/POST /incidents`, `/health`; Bearer `API_TOKEN`)
- [x] Connect the collector to the API — live E2E 2026-12-27: VM collector → `http://10.97.0.1:8000`, 215 events stored, R1 fired (`LG-000013`), status PATCH verified (fixed along the way: missing `requests` in the VM venv, batch flush now runs on the collector's idle loop)
- [x] Build the Streamlit pages: Overview, Process, File, Network, Alerts, Investigation — `server/dashboard/` (six pages via `st.navigation`, all data via the API)
- [x] Write the `Dockerfile` files and `docker-compose.yml` — `server/api/Dockerfile`, `server/dashboard/Dockerfile`, `docker-compose.yml` (postgres + api + dashboard), stack verified live
- [x] Add API tests with pytest — `tests/test_api.py` + `tests/test_sender.py` (79 tests green)
- [ ] Take dashboard screenshots — **TODO (user)**: http://localhost:8501 with the compose stack running

**Done when:** `docker compose up` starts the server, the agent sends events, and I can see and update an alert in the dashboard. ✅ Verified 2026-12-27 (real JSON in `docs/running-the-agent.md`): compose stack up, VM collector sent events, `LG-000013` (R1) visible via `GET /alerts`, updated to `investigating` via `PATCH`, dashboard serves HTTP 200. R4 self-noise FP from that run (collector POSTs) was **fixed before Phase 8** with a narrow `exceptions:` block — see `docs/detection-rules.md`.

---

## Phase 8: Evaluation (about 1 week)

**Goal:** Prove it works with measured results.

- [x] Fill in the test environment record
- [x] Run scenarios S1 to S5 ten times each
- [x] Run the baseline workload and count false positives (10-minute automated run instead of the planned 30-minute human routine — documented deviation)
- [x] Measure CPU, memory, latency, throughput and dropped events with and without the agent
- [ ] Optional: run a stress test to find where events start dropping (skipped — optional)
- [x] Fill in the results tables in `docs/test-plan.md`
- [x] Write `docs/testing.md` and `docs/performance-evaluation.md`
- [x] Check success criteria SC1 to SC8 honestly (SC4 not met while active, SC7 partial — recorded in the tables)

**Done when:** every success criterion has a measured result recorded, whether met or not.

---

## Phase 9: Polish and release (about 3 to 5 days)

**Goal:** Make the project easy to present.

- [x] Write the full README: overview, problem, architecture diagram, install, usage, screenshots, results, limitations, future work (screenshots are placeholders until the images are taken)
- [x] Add the `Makefile` shortcuts (`vm-sync`, `vm-build`, `alerts`, `stats`, `demo`)
- [x] Review all docs for clarity and consistency (statuses updated, all `.md` links verified)
- [ ] Record a 3 to 5 minute demo video — **TODO (user)**
- [x] Remove secrets and check `.gitignore` (no secrets ever committed; compose uses env substitution with mandatory `API_TOKEN`)
- [ ] Tag the release `v1.0` — deferred until the fresh-VM walkthrough and screenshots exist
- [ ] Practise a 2-minute and a 10-minute explanation of the project — **TODO (user)**

**Done when:** a stranger can follow the README on a fresh VM and see the demo scenarios work.

---

## Phase 10 (optional): Cloud deployment

**Goal:** Show the real agent-to-central-server model.

- [ ] Run the server (Docker Compose) on a small cloud VM
- [ ] Add TLS and restrict access with a firewall
- [ ] Point the collector to the cloud server
- [ ] Document the setup and costs
- [ ] Shut down or delete cloud resources when done

**Done when:** events from my VM appear in the cloud dashboard securely.

---

## Phase 0 review checklist

Tick every box before moving to Phase 1.

### Decisions

- [x] I decided to do all eBPF work in a VM
- [ ] I know the project goal in one sentence

### Documents

- [x] `docs/research-notes.md` is filled in, in my own words
- [x] `docs/threat-model.md` exists
- [x] `docs/scope.md` exists
- [x] `docs/event-schema.md` exists
- [x] `docs/architecture.md` exists
- [x] `docs/test-plan.md` exists
- [x] `ROADMAP.md` exists
- [x] `docs/README.md` and `SECURITY.md` exist
- [ ] Every ATT&CK ID in `docs/threat-model.md` has a Verified date and URL
- [ ] Every rule R1 to R5 has a severity and a severity reason in my own words

### Understanding

- [ ] I can explain in two sentences what LinuxGuard detects and what it does not
- [ ] Each of my five rules has a severity, a reason and an ATT&CK mapping
- [ ] I can explain why the system has an agent and a server
- [ ] I can explain why the C loader prints JSON for Python to read
- [ ] I can explain why `openat` shows an attempt and not a result
- [ ] I can name three limitations of my design

### Repository

- [x] All documents are committed and pushed to GitHub

---

## Progress log

Add one short line each time you finish something.

| Date | What I finished | What I learned |
|---|---|---|
| 2026-12-23 | Phase 0 drafts created (6 documents and the roadmap). Skeleton files drafted. ATT&CK IDs pre-checked. | Structure of a threat model, an event schema and a test plan |
| 2026-12-25 | Phase 0 research notes complete, VM tool chosen (Multipass). Phase 1 complete: VM, tools, repo skeleton, pinned dependencies, CI green. | Reading a pip failure log; why heredoc markers must never be committed inside requirements files |
| 2026-12-26 | Phase 2 complete: process/`/proc`/syscall study, `strace -c` on `ls` and `cat`, psutil process-list experiment, `docs/linux-fundamentals.md` study draft. | The `ls` step-by-step story (fork → execve → dynamic linker openat → getdents64 → write); why syscall-entry events record `outcome: unknown` |
| 2026-12-26 | Phase 3 complete: `struct_pointer.c` (gcc -Wall clean), libbpf-bootstrap built + run in VM, real `bpftool prog/map list` captured, `docs/ebpf-fundamentals.md` study draft. | The bootstrap lifecycle (open → load/verify → attach → poll → destroy); `SEC()` names are attach instructions; `__data_loc_filename` offset trick |
| 2026-12-27 | Phase 7 complete: API + PostgreSQL + Streamlit + Compose, live VM→API E2E (`LG-000013`), `docs/running-the-agent.md`. | `import` inside a function hides a missing dependency until E2E; batch flush must run on the idle loop, not only on the next event |
| 2026-12-27 | Phase 8 complete: S1–S5 ×10 all 10/10, N1–N7 + baseline 0 alerts/0 drops, perf with/without agent, SC1–SC8 measured honestly (SC4 not met active, SC7 partial), `results/` evidence + `testing.md` + `performance-evaluation.md`; three eval-found FPs fixed (parent-comm race, cron R2, port-0 R4). | Alert counts must use id boundaries when clocks skew; `date -s @$(date +%s)` inside the VM is a no-op — expand on the host; host clock was +4 s vs true UTC (Cloudflare reference); CPU-time pairs beat wall time when steal varies 19–46 % |
| 2026-12-27 | Phase 9 automated items: full README (problem → results → limitations), `docs/limitations.md`, Makefile shortcuts (`vm-sync`/`vm-build`/`alerts`/`stats`/`demo`), docs status sweep with link check, secrets audit clean. Manual items remain: screenshots, demo video, fresh-VM walkthrough, `v1.0` tag, explanations. | A release README is a contract (overview, problem, architecture, install, usage, results, limitations, future work); `changeme` as a compose default is fine only because `API_TOKEN` is `${API_TOKEN:?}` — fail loud, never ship a default secret |
