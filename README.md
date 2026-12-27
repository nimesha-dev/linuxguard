# LinuxGuard

![CI](https://github.com/nimesha-dev/linuxguard/actions/workflows/ci.yml/badge.svg)

**An eBPF-based Linux runtime threat detection prototype.**
LinuxGuard watches kernel events on one Ubuntu host, applies five YAML detection rules, stores alerts in PostgreSQL and shows them in a dashboard.

> **Status: Phases 0–8 complete with measured results; Phase 9 (polish and release) in progress.**
> The eBPF agent runs in a Multipass VM, the server runs with `docker compose up`, and the full collector → API → alert → dashboard chain is verified live. Screenshots, the demo video and the `v1.0` tag are the remaining manual steps (see [Project status](#project-status)).

---

## The problem

Rootkits, cryptominers and hands-on-keyboard intruders do not install a signed service and wait to be found — they run a dropped binary from `/tmp`, spawn a shell from a compromised web server and phone home over an unusual port. Anti-virus sees files; attackers do not need to write new ones. **Runtime detection** watches the host while it runs: which process started, from where, under whose parent, which sensitive file it opened, where it connected.

LinuxGuard is my prototype of that idea in the smallest honest form: kernel events via eBPF, five rules an analyst can read in one page, everything measured and written down — including what does **not** work ([docs/limitations.md](docs/limitations.md)).

## What it does

- **Monitors** process execution, selected file operations and outgoing connections from inside the kernel with eBPF (tracepoints, CO-RE, one ring buffer).
- **Detects** five behaviours with YAML rules, each with severity, a one-line reason and MITRE ATT&CK tags:

| Rule | Detects | Severity |
|---|---|---|
| R1 | Program executed from `/tmp`, `/var/tmp`, `/dev/shm` | Medium (High if root) |
| R2 | Shell started by an unexpected parent (e.g. a service) | High |
| R3 | Monitored sensitive file opened (`/etc/shadow`, lab decoy) | High |
| R4 | Outgoing connection outside the port allowlist | Medium |
| R5 | One process tree triggers two or more of R1–R4 within 60 s | Critical |

- **Alerts** with severity, explanation, related event IDs and a recommended action.
- **Shows** everything in a Streamlit dashboard backed by FastAPI and PostgreSQL — events, alerts, investigation workflow.

It **observes only**. Version 1 never blocks or modifies anything on the host.

## Architecture

```mermaid
flowchart LR
    K[Kernel events] --> E[eBPF programs]
    E --> L[C loader]
    L -->|JSON lines| C[Python collector]
    C -->|HTTPS| A[FastAPI]
    A --> D[Detection engine]
    D --> P[(PostgreSQL)]
    A --> S[Streamlit dashboard]
```

`kernel event → eBPF (C) → ring buffer → C loader (JSON lines) → Python collector → HTTP → FastAPI → detection engine → PostgreSQL → dashboard`

- **Agent** (in the monitored VM): three eBPF programs, one C loader binary, one Python collector.
- **Server** (Docker Compose on the host): FastAPI, detection engine, PostgreSQL, Streamlit.

Full details: [`docs/architecture.md`](docs/architecture.md).

## Install

Prerequisites: Ubuntu (host, with Docker), [Multipass](https://multipass.run/) for the VM, Python 3.12+, git. The exact tool versions used for the evaluation are in [`docs/environment.md`](docs/environment.md).

```bash
# 1. Host: clone and set up
git clone https://github.com/nimesha-dev/linuxguard.git
cd linuxguard
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"   # paste into .env as API_TOKEN
make setup        # creates .venv, installs requirements-dev.txt
make check        # ruff + format + pytest (88 tests)

# 2. Host: start the server (PostgreSQL, API on :8000, dashboard on :8501)
make run-server

# 3. VM: create it and install the eBPF toolchain (once)
multipass launch 24.04 --name linuxguard-vm --cpus 2 --memory 4G --disk 20G
multipass exec linuxguard-vm -- sudo apt update
multipass exec linuxguard-vm -- sudo apt install -y \
  clang llvm libbpf-dev bpftool make gcc git python3-venv
# then clone the repo into the VM, create ~/lgvenv, install agent/requirements.txt
# (the versions and checks that were actually run: docs/environment.md)

# 4. VM: build the eBPF programs and loader
multipass exec linuxguard-vm -- bash -lc 'cd ~/linuxguard && make -C agent'
```

## Usage

Start the collector in the VM (token comes from the host's `.env` — full explanation in [`docs/running-the-agent.md`](docs/running-the-agent.md)):

```bash
TOKEN=$(grep '^API_TOKEN=' .env | cut -d= -f2)
multipass exec linuxguard-vm -- bash -lc "
  cd ~/linuxguard; API_TOKEN=$TOKEN PYTHONPATH=\$PWD \
  nohup ~/lgvenv/bin/python -u -m agent.collector.collector \
    --server-url http://10.97.0.1:8000 \
    > /tmp/collector.out 2> /tmp/collector.err &
  echo \$! > /tmp/collector.pid"
```

Trigger a harmless scenario and see the alert:

```bash
# S1: copy /bin/true to /tmp and run it  -> expect R1 (medium)
multipass exec linuxguard-vm -- bash -lc 'bash ~/linuxguard/lab/s1_tmp_exec.sh'

curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/alerts
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/statistics
```

Work the alert like an analyst (the dashboard's Investigation page does the same call):

```bash
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"status":"investigating"}' \
  http://localhost:8000/alerts/LG-000013/status
```

Open the dashboard: <http://localhost:8501>

Stop the agent safely (by PID, never `pkill -f`):

```bash
multipass exec linuxguard-vm -- bash -lc 'kill $(cat /tmp/collector.pid)'
```

More scenarios: `lab/run-S1.sh` … `run-S5.sh` (attacks), `run-N1.sh` … `run-N7.sh` (benign), `baseline-workload.sh`, `perf-workload.sh`. All are harmless and run only inside the VM.

## Results (measured, Phase 8)

Every number below is reproduced from the run folders in [`results/`](results/); full report in [`docs/testing.md`](docs/testing.md) and [`docs/performance-evaluation.md`](docs/performance-evaluation.md).

| Criterion | Target | Measured | Met? |
|---|---|---|---|
| Detection (SC1) | 10/10 per rule | S1–S5 ×10 each: **10/10**; S5 → 40 alerts incl. R5 critical ×10 | Yes |
| False positives (SC2) | 0 High/Critical on baseline | N1–N7 + 10-min baseline: **0 alerts, 0 drops** (10 775 events) | Yes |
| Latency (SC3) | median < 2 s | **1104 ms** (clock-offset corrected) | Yes |
| CPU (SC4) | < 5 % of one core | **17.9 %** active / 0.47 % idle | **No** |
| Drops (SC5) | 0 | **0** in every run | Yes |
| Tests (SC6) | CI green | 88 tests, CI green on every push | Yes |
| Fresh VM (SC7) | stranger runs README | verified on the existing VM; fresh walkthrough pending | Partial |
| Docs (SC8) | all rules documented | severity, reason, ATT&CK, false positives per rule | Yes |

<!-- screenshots: TODO (Phase 9 manual item) — docs/images/dashboard-alerts.png, docs/images/dashboard-overview.png, docs/images/terminal-scenario.png -->

## Project status

| Phase | Goal | Status |
|---|---|---|
| 0 | Design documents | Complete |
| 1 | Setup, repository, CI | Complete |
| 2 | Linux fundamentals | Complete |
| 3 | C and eBPF fundamentals | Complete |
| 4 | Process monitoring | Complete |
| 5 | File and network monitoring | Complete |
| 6 | Detection engine | Complete |
| 7 | Server, API, dashboard | Complete |
| 8 | Evaluation | Complete (SC4 not met, SC7 partial) |
| 9 | Polish and release v1.0 | In progress — docs, README and Makefile done; screenshots, demo video, fresh-VM walkthrough and tag pending |

Details: [`ROADMAP.md`](ROADMAP.md).

## Documentation

All documents are indexed in [`docs/README.md`](docs/README.md). The most useful starting points:

- [Threat model](docs/threat-model.md): what is protected, what is detected, what is not
- [Scope and success criteria](docs/scope.md)
- [Architecture](docs/architecture.md)
- [Detection rules](docs/detection-rules.md): every rule with real alerts and near-misses
- [Testing report](docs/testing.md) and [performance evaluation](docs/performance-evaluation.md): the proof
- [Limitations](docs/limitations.md): what version 1 does not do
- [Learning log](docs/learning-log.md): what I learned each phase, with self-quizzes

## Repository layout

```
agent/       eBPF programs (C), C loader, Python collector
server/      FastAPI, detection engine, database, Streamlit dashboard
rules/       YAML detection rules (R1–R5)
lab/         harmless attack-simulation and workload scripts
tests/       automated tests (88)
docs/        design, learning and evaluation documents
results/     measured test and performance evidence
```

## Limitations

Short version: observe-only, one host, five rules; file monitoring covers only the lab folder and `/etc/shadow`; R4 allowlists ports, not destinations; parent allowlists are name-based and spoofable; the agent costs 17.9 % of one core while actively collecting; root is required to load the programs; tested on one kernel (6.8.0-155). The full honest list with numbers: [`docs/limitations.md`](docs/limitations.md).

## Future work

- Reduce per-event agent cost toward the < 5 % CPU target (SC4).
- Destination-aware R4, agent heartbeat, script-argument checking (see [later extras](docs/scope.md)).
- Cloud deployment of the server with TLS (optional Phase 10).
- Screenshots, demo video and the `v1.0` release tag (Phase 9 manual items).

## Safety

LinuxGuard loads programs into the Linux kernel. Develop and test inside a virtual machine, use only the harmless scripts in `lab/`, and never test on systems you do not own. See [`docs/threat-model.md`](docs/threat-model.md) section 10.

## Security

To report a problem in LinuxGuard itself, see [`SECURITY.md`](SECURITY.md).

## License

[MIT](LICENSE)
