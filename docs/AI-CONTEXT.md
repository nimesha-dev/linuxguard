# LinuxGuard: AI Context Brief

**Purpose:** give any AI assistant the full picture of this project in one read, so it can continue from where I stopped without re-explaining everything.
**Keep it current:** update section 4 (status) at the end of every work session.
**Last updated:** 2026-12-27

---

## 1. Who I am and what I am building

- **Me:** Nimesha Dilrukshi, a cybersecurity student, new to eBPF, C and Linux runtime security. GitHub: `nimesha-dev`.
- **Project:** LinuxGuard, an eBPF-based Linux runtime threat detection prototype for my internship portfolio. It must be industry-style, honest and measured.
- **One sentence:** LinuxGuard watches kernel events on one Ubuntu host, decides which look suspicious using YAML rules, stores alerts in a database, and shows them in a dashboard.
- **My machine:** Dell Inspiron 3576, 11 GB RAM, Ubuntu 26.04 on the host, Python 3.14.4 on the host, TPM 2.0 present (not used in v1). eBPF work will be done in an Ubuntu VM (tool chosen: **Multipass**, Ubuntu 24.04, 2 vCPU / 4 GB / 20 GB).
- **Not yet checked:** kernel version, BTF support, whether clang, bpftool and libbpf are installed.

## 2. Architecture in one line

`kernel event → eBPF program (C) → ring buffer → C loader (prints JSON lines) → Python collector → HTTPS → FastAPI → detection engine → PostgreSQL → Streamlit dashboard`

- **Agent** (on the monitored VM): eBPF programs, one C loader binary `linuxguard-loader`, Python collector.
- **Server** (Docker Compose): FastAPI, detection engine, PostgreSQL, Streamlit.

## 3. Decisions already made (do not change without discussing)

| Area | Decision |
|---|---|
| Scope | One host, observe only. No blocking, no TPM, no ML, no Kubernetes in v1. |
| eBPF | libbpf + CO-RE in C. Tracepoints first: `sched_process_exec`, and syscall tracepoints for `openat`, `unlinkat`, `connect`. |
| Loader | **One** C binary loads all eBPF programs and prints one JSON line per event. |
| Event format | ECS-style names, `schema_version: 1`, `event.outcome = unknown` for syscall-entry events. |
| Rules | Five YAML rules R1 to R5 (see `threat-model.md`), Sigma-inspired, each with severity, severity reason, ATT&CK tag, false positives. |
| IDs | Rules `R1` to `R5`, alerts `LG-######`, events UUID, scenarios `S1`-`S5` and `N1`-`N7`, success criteria `SC1`-`SC8`. |
| Server stack | FastAPI, SQLAlchemy and Alembic, PostgreSQL, Streamlit, Docker Compose. Python 3.12 pinned in Docker. |
| Auth | API token. TLS when the server is off-host. mTLS is future work. |
| Quality | pytest, ruff (with security rules), GitHub Actions, Makefile, Keep-a-Changelog. |
| Evidence | All results saved under `results/` per `results/README.md`. Numbers are measured, never invented. |

## 4. Current status (update every session)

| Item | Status |
|---|---|
| Phase | **Phase 0-8 complete; Phase 9 automated items done (README, `limitations.md`, Makefile shortcuts, docs sweep, secrets audit). Manual release items pending: screenshots, demo video, fresh-VM walkthrough, `v1.0` tag, explanations.** |
| Done | Design docs, repo skeleton, CI green, Linux fundamentals, C struct/pointer practice, libbpf-bootstrap built + run in VM, **process monitor shipped**: `common.h`, `process_monitor.bpf.c`, libbpf loader, pydantic schema + collector, real VM events for `ls`/`sleep 10`/`python3`/`bash`, `docs/process-monitoring.md`; **file + network monitors shipped**: `file_monitor.bpf.c` (openat/unlinkat/unlink, lab-prefix filter), `net_monitor.bpf.c` (connect, IPv4/IPv6), multi-object loader with `stats` dropped counters, discriminated-union schema + `decode_access`, 29 tests green, real VM events (lab file open/append/delete via both delete syscalls, `127.0.0.1` + `::1` curl), `docs/file-monitoring.md` + `docs/network-monitoring.md` ; **detection engine shipped**: `rules/r1-r5.yml`, `server/detection` package (loader + condition DSL + R5 correlation), `lab/` S1-S5 scripts, `/etc/shadow` BPF watch, 60 tests green, live VM run: all scenarios fired (incl. R5 Critical), N1-N7 run with one FP found+fixed (apt spawning sh), `docs/detection-rules.md`; **server shipped**: `server/database` (SQLAlchemy models for events/alerts/rules/incidents + Alembic migration 0001 with drift test), `server/api` (FastAPI, Bearer `API_TOKEN` auth, ingest→detection→store, alerts/statistics/rules/incidents endpoints), `server/dashboard` (Streamlit, six pages via `st.navigation`, API-only), `server/detection/events.py` shared parser, `docker-compose.yml` (postgres+api+dashboard) + two Dockerfiles, `tests/test_api.py` + `tests/test_sender.py` (79 tests green), collector idle-loop batch flush + missing-`requests` fix, **live E2E 2026-12-27**: VM collector → host API, 215 events, R1 `LG-000013` for `/tmp/lg_test`, PATCH to `investigating`, dashboard HTTP 200; R4 self-noise FP (collector POSTs) **fixed with a narrow `exceptions:` block** in `rules/r4.yml` (82 tests green); `docs/running-the-agent.md`; **Phase 8 evaluation complete (2026-12-27)**: `lab/` runners (`run-scenario.sh`, `run-S1`–`run-S5`, `run-N1`–`run-N7`, `baseline-workload.sh`, `perf-workload.sh`), S1–S5 ×10 all 10/10 (S5 → 40 alerts incl. R5×10 critical), N1–N7 + 10-min baseline 0 alerts/0 drops (10 775 events), perf with/without agent (agent 17.9 % of one core active / 0.47 % idle, collector RSS 37.6 MB, latency median 1104 ms after +4 s host-clock correction, 0 drops everywhere), `results/` evidence folders with notes, `docs/test-plan.md` §4 + tables 10.1–10.4 filled, `docs/testing.md` + `docs/performance-evaluation.md`, SC1–SC8 checked honestly (**SC4 not met** while active, **SC7 partial**), three eval-found FPs fixed along the way (parent-comm event-time capture `7b3cf49`, cron R2 allowlist `7b3cf49`, port-0 R4 `cccaf38`), 88 tests green; **Phase 9 automated items (2026-12-27)**: full README rewrite (problem → architecture → install → usage → measured results table → limitations → future work), `docs/limitations.md` (design + detection + measured + operational limits, SC4 analysis), Makefile shortcuts `vm-sync`/`vm-build`/`alerts`/`stats`/`demo`, docs status sweep (threat-model/event-schema/architecture/glossary headers + `docs/README.md` statuses, all `.md` links verified), secrets audit clean (no secret files ever in git history; compose `API_TOKEN` is `${API_TOKEN:?...}` mandatory) |
| Open (mine) | Decide ATT&CK mapping for R1 and R4; rewrite severity reasons in my own words; put my email in `SECURITY.md`; explain the bootstrap example from memory after the quiz; take the 3 screenshots for `docs/process-monitoring.md` and the 2+2 screenshots for `docs/file-monitoring.md` / `docs/network-monitoring.md` |
| Next | Phase 9 manual items: dashboard/terminal screenshots into `docs/images/` (README placeholder is waiting), 3–5 min demo video, fresh-VM README walkthrough (closes SC7), tag `v1.0` after those, practise 2- and 10-minute explanations; other open user items: `SECURITY.md` email (`YOUR_EMAIL_HERE`), ATT&CK verification column + R1/R4 one-sentence decisions in `docs/threat-model.md`, Phase 7 dashboard screenshots |
| Check commands for the VM | `uname -r`, `uname -m`, `ls -lh /sys/kernel/btf/vmlinux`, `git --version`, `gcc --version`, `clang --version`, `bpftool version` |
| Known unknowns | Python 3.12 vs 3.14 differences in CI |

## 5. Files in the repository and what they contain

| File | Contains |
|---|---|
| `README.md` | Overview, status table |
| `ROADMAP.md` | 10 phases as checklists, Phase 0 review, progress log |
| `docs/threat-model.md` | Assets, attacker, rules R1 to R5, ATT&CK verification log, severity reasons, limitations |
| `docs/scope.md` | In and out of scope, success criteria SC1 to SC8, definition of done |
| `docs/event-schema.md` | Event, alert and rule formats, ID conventions |
| `docs/architecture.md` | Components, data flow, design decisions, deployment |
| `docs/test-plan.md` | Scenarios, negative tests, performance method, results tables (filled in Phase 8) |
| `docs/testing.md` | Phase 8 testing report: functional + FP results, findings fixed during the evaluation, SC1–SC8 verdicts |
| `docs/performance-evaluation.md` | Phase 8 performance method and measured numbers: CPU, memory, latency (with clock-offset correction), throughput, drops |
| `docs/limitations.md` | Phase 9 honest limit list: by-design, detection, measured (SC4), operational |
| `docs/research-notes.md` | Notes on Falco, Tracee, Tetragon, Sigma, ECS, ATT&CK (complete) |
| `docs/linux-fundamentals.md` | Study draft: processes, `/proc`, syscalls, what happens when you type `ls` |
| `docs/ebpf-fundamentals.md` | Study draft: verifier, maps, ring buffer, CO-RE, bootstrap example explained line-by-line |
| `docs/learning-log.md` | My study log: summaries, self-quizzes with answers, demo commands |
| `docs/glossary.md` | Master glossary |
| `results/README.md` | How to save test evidence |

## 6. How the AI should help me

1. **Teach, do not just hand over answers.** Explain every command and every line of code in simple language. I must be able to explain it in an interview.
2. **One step at a time.** Give a small step, wait for my output, then continue.
3. **Do not write my learning notes.** `research-notes.md`, `linux-fundamentals.md` and `ebpf-fundamentals.md` must be in my own words. Help me with questions, quizzes and feedback instead.
4. **Never invent numbers or facts.** Measurements come from my runs. Say "I am not sure, check the official documentation" when unsure.
5. **Check versions and kernel support** against official documentation before giving install commands. My Python and Ubuntu versions are very new.
6. **Safety first.** Work in the VM. Take a snapshot before eBPF experiments. Only harmless test scripts. Never advise testing on systems I do not own.
7. **Keep documents consistent.** If a decision changes, tell me which files to update and what to change.
8. **Stay within scope.** Put new ideas in the "later extras" list in `scope.md`.
9. **Be honest.** Point out weaknesses and limitations. Honest scope is a strength.

## 7. Starter prompt (paste this at the start of a new AI chat)

```text
I am building a portfolio project called LinuxGuard (an eBPF-based Linux runtime
threat detection system). I am a beginner. I have attached my project context
(docs/AI-CONTEXT.md and the design documents).

Please read them first. Then help me with: <WRITE TODAY'S TASK HERE>.

Rules: explain everything in simple language, give one step at a time, wait for
my terminal output, do not write my learning notes for me, do not invent
numbers, and tell me if a step could be unsafe for my system.
```

## 8. Tips for working with AI on this project

- **Attach files, not zip files.** Upload the `.md` files, or the single bundle file, or paste text.
- **For code help, share only what is needed:** the one file you are editing, the exact error message, and the output of the command that failed.
- **Always share real outputs** (copy the terminal text). Do not describe them from memory.
- **End each session** by asking the AI for a 5-line summary, then paste it into section 4 and the `ROADMAP.md` progress log.
- **Verify before committing:** run `make check` and read every line you are about to commit.
