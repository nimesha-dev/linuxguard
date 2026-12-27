# LinuxGuard Documentation Index

This folder contains the design, learning and evaluation documents. All documents for Phases 0–9 exist; only the optional Phase 10 (`cloud-deployment.md`) has not been written.

## Design documents (Phase 0)

| Document | What it answers | Status |
|---|---|---|
| [threat-model.md](threat-model.md) | What are we protecting, who attacks, what do we detect and not detect? | Complete — ATT&CK verification log still to finish (mine) |
| [scope.md](scope.md) | What is in version 1, what is out, how do we measure success? | Complete (definition of done updated in Phase 8) |
| [event-schema.md](event-schema.md) | What exactly does an event, an alert and a rule look like? | Complete (schema v1 implemented) |
| [architecture.md](architecture.md) | What are the components and how does data flow between them? | Complete (matches the shipped system) |
| [test-plan.md](test-plan.md) | How will we prove it works, and how do we measure it? | Complete. Results tables filled in Phase 8; see `testing.md` for the report. |
| [research-notes.md](research-notes.md) | What did I learn from Falco, Tracee, Tetragon, Sigma, ECS and ATT&CK? | **Not finished. Fill in my own words.** |
| [glossary.md](glossary.md) | What do the technical words mean? | Complete (maintained as terms appear) |

Related files in the repository root: [ROADMAP.md](../ROADMAP.md), [SECURITY.md](../SECURITY.md), [CHANGELOG.md](../CHANGELOG.md), [results/README.md](../results/README.md).

## Learning documents (written in my own words, when each phase starts)

| Document | Phase |
|---|---|
| `linux-fundamentals.md` | 2 |
| `ebpf-fundamentals.md` | 3 |

## Implementation documents (written while building)

| Document | Phase |
|---|---|
| `process-monitoring.md` | 4 |
| `file-monitoring.md` (includes the file flag decoding table) | 5 |
| `network-monitoring.md` | 5 |
| `detection-rules.md` | 6 |
| `running-the-agent.md` | 7 |

## Evaluation and release documents

| Document | Phase |
|---|---|
| `testing.md` | 8 |
| `performance-evaluation.md` | 8 |
| `limitations.md` | 9 |
| `cloud-deployment.md` (optional) | 10 |

## Reading order for a new reader

1. `../README.md` for the overview
2. `threat-model.md` for the problem
3. `architecture.md` for the solution
4. `event-schema.md` for the data
5. `test-plan.md` and later `testing.md` for the proof

## Conventions used in all documents

| Item | Convention | Example |
|---|---|---|
| Detection rules | `R` plus a number | `R1` |
| Alerts | `LG-` plus six digits | `LG-000123` |
| Events | UUID | `5a1d0c7e-...` |
| Scenarios | `S` for attack scenarios, `N` for negative tests | `S1`, `N3` |
| Success criteria | `SC` plus a number | `SC4` |
| Security requirements | `SR` plus a number | `SR2` |
| Dates | ISO 8601 | `2026-12-23` |
| Header block | Author, status, last updated at the top of every document | |
