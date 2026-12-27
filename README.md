# LinuxGuard

![CI](https://github.com/nimesha-dev/linuxguard/actions/workflows/ci.yml/badge.svg)

**An eBPF-based Linux runtime threat detection prototype.**
LinuxGuard watches kernel events on one Ubuntu host, applies YAML detection rules, stores alerts in a database and shows them in a dashboard.

> **Status: Phases 0-8 complete (design → eBPF monitors → detection engine → server, API, database, dashboard → evaluation with measured results). Phase 9 (polish and release v1.0) next.**
> The eBPF agent runs in a VM, the server runs with `docker compose up`, and a live collector→API→alert chain is verified. The final version will add measured results and screenshots (screenshots are still TODO).

---

## What it will do

- **Monitor** process execution, selected file operations and outgoing network connections using eBPF.
- **Detect** five suspicious behaviours with YAML rules, each mapped to a MITRE ATT&CK technique.
- **Alert** with severity, explanation and related events.
- **Show** everything in a Streamlit dashboard backed by FastAPI and PostgreSQL.

It **observes only**. Version 1 never blocks or changes anything on the host.

## How it works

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

Full details: [`docs/architecture.md`](docs/architecture.md).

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
| 7 | Server, API, dashboard | Complete (screenshots TODO) |
| 8 | Evaluation | Complete (SC4 not met while active, SC7 partial — see [testing.md](docs/testing.md)) |
| 9 | Polish and release v1.0 | Next |

Details: [`ROADMAP.md`](ROADMAP.md).

## Documentation

All design documents are indexed in [`docs/README.md`](docs/README.md). The most useful starting points:

- [Threat model](docs/threat-model.md): what is protected, what is detected, what is not
- [Scope and success criteria](docs/scope.md)
- [Event schema](docs/event-schema.md)
- [Architecture](docs/architecture.md)
- [Test plan](docs/test-plan.md)

## Repository layout

```
agent/       eBPF programs, C loader, Python collector
server/      API, detection engine, database, dashboard
rules/       YAML detection rules
lab/         harmless attack-simulation scripts
tests/       automated tests
docs/        design and learning documents
results/     measured test and performance results
```

## Safety

LinuxGuard loads programs into the Linux kernel. Develop and test inside a virtual machine, use only harmless test scripts, and never test on systems you do not own. See [`docs/threat-model.md`](docs/threat-model.md) section 10.

## Limitations (so far)

Known limits are listed in the [threat model](docs/threat-model.md). They will be repeated here with measured results once the project is evaluated.

## Security

To report a problem in LinuxGuard itself, see [`SECURITY.md`](SECURITY.md).

## License

[MIT](LICENSE)
