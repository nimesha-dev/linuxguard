# Results

This folder holds the **evidence** for every claim in the project: functional tests, false-positive checks and performance measurements.

Rule of the project: **never invent numbers.** Every figure in the README or documents must point to a run saved here.

## Folder layout

```
results/
├── README.md                  (this file)
├── functional/
│   └── 2026-12-30_S1_a1b2c3d/
│       ├── environment.md
│       ├── commands.txt
│       ├── output.log
│       └── notes.md
├── false-positives/
│   └── 2026-12-31_baseline-30min_a1b2c3d/
└── performance/
    └── 2027-01-05_cpu-with-agent_a1b2c3d/
```

## Naming convention

```
results/<type>/<YYYY-MM-DD>_<scenario>_<short-commit-hash>/
```

| Part | Meaning | Example |
|---|---|---|
| `type` | `functional`, `false-positives` or `performance` | `functional` |
| Date | Day of the run | `2026-12-30` |
| Scenario | Scenario ID from `docs/test-plan.md` | `S1`, `N7`, `baseline-30min` |
| Commit | First 7 characters of `git rev-parse HEAD` | `a1b2c3d` |

Make sure your work is committed before a run, so the hash describes the code that was tested.

## What to save in every run folder

| File | Content |
|---|---|
| `environment.md` | The test environment record (copy the template below) |
| `commands.txt` | The exact commands you ran, in order |
| `output.log` | Raw output: agent log, alert list, `pidstat` output and so on |
| `notes.md` | Observations, surprises, and what you would change |
| screenshots (optional) | Dashboard or terminal, as `.png` |

## Template: `environment.md`

```markdown
| Item | Value |
|---|---|
| Date and time | |
| Host machine (model, RAM) | |
| VM software and version | |
| VM settings (CPU cores, RAM, disk) | |
| Ubuntu version | |
| Kernel version (uname -r) | |
| BTF present (/sys/kernel/btf/vmlinux) | |
| Python version (agent / server) | |
| LinuxGuard commit hash | |
| Rule files and versions | |
| Workload description | |
| Number of repeated runs | |
```

## Template: `notes.md`

```markdown
## Goal
(What this run was meant to show.)

## Result
(Expected vs actual. Alerts raised. Alerts missing. False positives.)

## Surprises or problems

## Follow-up
(What to fix, change or document.)
```

## Safety checks before committing results

- [ ] No API tokens, passwords or `.env` content in any log.
- [ ] No private file contents or personal information in logs or screenshots.
- [ ] Large raw files (over about 10 MB) are summarised instead of committed.

## Linking results to success criteria

At the end of Phase 8, fill the summary table in `docs/test-plan.md` (section 10.4) and link each row to its run folder here.
