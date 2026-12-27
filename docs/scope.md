# LinuxGuard Project Scope

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Draft v0.2 (Phase 0). Definition of done updated in Phase 8: SC1–SC8 measured (see `testing.md`) |
| **Last updated** | 2026-12-27 |

---

## 1. What is a scope document, in simple words?

A scope document says exactly **what is inside the project and what is not**. Without it, projects keep growing and never finish. With it, you always know whether a new idea belongs in version 1 or in "later".

---

## 2. Project goal (one sentence)

> Detect suspicious process, file and network behaviour on one Linux host using eBPF, raise alerts mapped to MITRE ATT&CK, and let an analyst investigate them in a dashboard.

### Why this project exists

- To learn how modern Linux endpoint security works in practice.
- To produce an industry-style portfolio project for cybersecurity internships.
- To practise engineering habits used in real teams: documentation, testing, CI, and honest measurement.

---

## 3. Version 1 scope

### In scope

| Area | What version 1 includes |
|---|---|
| Monitoring | Process execution, selected file operations (open, delete), outgoing network connections |
| Detection | Five rules (R1 to R5) written in YAML, each with a severity and an ATT&CK mapping |
| Alerting | Alerts with ID, time, rule, severity, process details, description and status |
| Storage | PostgreSQL tables for events, alerts, rules and incidents |
| API | FastAPI endpoints to receive and retrieve events and alerts |
| Dashboard | Streamlit pages: Overview, Process, File, Network, Alerts, Investigation |
| Packaging | Server side (API, database, dashboard) runs with Docker Compose |
| Quality | Automated tests with pytest, linting with ruff, CI with GitHub Actions, and a `CHANGELOG.md` |
| Evaluation | Measured CPU, memory, latency, event loss and false positives. Raw results are stored in `results/` together with the environment record. |
| Documentation | README, architecture, schema, test plan, limitations, demo video |

### Out of scope for version 1

| Excluded | Reason |
|---|---|
| Automatic blocking or killing of processes | Needs careful safety design. Detection must be reliable first. |
| TPM or hardware integrity checks | Interesting, but a separate milestone |
| Multiple monitored hosts at once | Adds complexity (agent identity, scale). Version 1 uses one host. |
| Kubernetes or container-orchestration features | Not needed to learn the core skills |
| Machine learning anomaly detection | Hard to explain and measure for a first project. Rules are transparent. |
| Windows or macOS support | The project is about Linux |
| Full file-content scanning or antivirus features | Different problem |
| Production-grade scalability | The target is a working, measured prototype |

### Possible later extras

1. Cloud deployment: server on a small cloud VM, agent on the laptop or VM.
2. Agent heartbeat, so the server alerts when an agent goes silent.
3. Checking script arguments (for example `python3 /tmp/x.py`).
4. TPM-backed integrity checks.
5. Carefully controlled response actions.
6. Import of Sigma-style community rules.

### Naming conventions

| Thing | Convention |
|---|---|
| Rules | `R1` to `R5` (version 1 has exactly five) |
| Alerts | `LG-000001` and upward |
| Scenarios | `S1` to `S5` for attacks, `N1` to `N7` for normal activity |
| Success criteria | `SC1` to `SC8` |

---

## 4. Constraints

| Constraint | Detail |
|---|---|
| People | One developer, learning these technologies for the first time |
| Time | About 8 to 10 weeks, studying alongside university work |
| Hardware | Laptop with 11 GB RAM. One Ubuntu VM for eBPF work |
| Cost | Free or low cost tools. Cloud use is optional and only at the end. |
| Safety | Only harmless test scripts. Only systems I own. |

---

## 5. Success criteria

These are **targets**, not results. After building, we **measure** the real values and record them honestly. If a target is missed, we document why and what could improve it. We never invent numbers.

| ID | Criterion | How it is measured | Target |
|---|---|---|---|
| SC1 | Each of the five rules triggers on its matching test scenario | Run each attack-simulation script 10 times. Count alerts. | 10 out of 10 for each rule |
| SC2 | Normal activity does not produce high-severity alerts | Run a defined 30-minute baseline workload (see test plan). Count High and Critical alerts. | 0 High or Critical alerts. Any Medium alerts are reviewed and documented. |
| SC3 | Alerts appear quickly | Measure the time from event to alert row in the database over many events | Median under 2 seconds (to be verified) |
| SC4 | The agent is lightweight | Run the same workload with and without the agent. Measure CPU with `pidstat` or `top`. | Under 5% of one CPU core on average (to be verified) |
| SC5 | Event loss is visible and low | Read the dropped-event counter after each test workload | Report the count. Target 0 drops during the baseline workload. |
| SC6 | Automated tests protect the rules | Run `pytest` locally and in GitHub Actions | All tests pass on every push to `main`. At least one positive and one negative test per rule. |
| SC7 | Another person can run it | Follow the README on a fresh Ubuntu VM | Server starts with `docker compose up`. Agent starts with a documented command. |
| SC8 | Every rule is documented | Check `docs/detection-rules.md` | Each rule has severity reason, ATT&CK ID and known false positives |

> Numbers such as "2 seconds" and "5%" are starting targets chosen before measuring. They may be adjusted after the first real measurements, as long as the change and reason are documented.

---

## 6. Definition of done for version 1

Version 1 is finished when **all** of the following are true:

- [x] SC1 to SC8 have been measured and the results are recorded in `docs/testing.md` and `docs/performance-evaluation.md`.
- [ ] The README contains: overview, problem statement, architecture diagram, install steps, usage, screenshots, test results, limitations and future work.
- [ ] A 3 to 5 minute demo video exists.
- [ ] The repository is tagged `v1.0`.
- [ ] I can explain every file and every design decision in an interview.

---

## 7. Project risks and plans

| Risk | Likelihood | Plan |
|---|---|---|
| eBPF is hard to learn and I get stuck | High | Learn in small steps. Run the `libbpf-bootstrap` examples first. Ask for help early. |
| The kernel does not provide the data I need | Medium | Check BTF and tracepoints in Phase 1. Have a backup tracepoint for each event. |
| Python and library version problems (very new Python) | Medium | Pin versions in Docker for the server. Check compatibility before installing. |
| Scope grows too large | High | Use this document. New ideas go in the "later extras" list. |
| A VM crash loses work | Medium | Commit often. Take VM snapshots. |
| I run out of time | Medium | Phases are ordered so that after Phase 6 there is already a working detector, even if the dashboard is simple. |
