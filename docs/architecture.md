# LinuxGuard Architecture

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Complete — matches the shipped system (Phase 7 verified the data flow end to end) |
| **Last updated** | 2026-12-27 |

---

## 1. What is an architecture document, in simple words?

It shows **the parts of the system, what each part does, and how data moves between them**. Someone who has never seen the project should understand it from this page.

---

## 2. The big picture

LinuxGuard is split into two main parts:

- **Agent.** Runs on the monitored Ubuntu machine. It watches kernel events and sends them out.
- **Server.** Receives events, applies detection rules, stores data and shows a dashboard.

```mermaid
flowchart TB
    subgraph AGENT["Agent (Ubuntu VM)"]
        K["Linux kernel events\nprocess, file, network"]
        E["eBPF programs (C)\ntracepoints + ring buffer"]
        L["C loader (libbpf)\nprints one JSON per event"]
        C["Python collector\nadds fields, sends over HTTPS"]
        K --> E --> L --> C
    end

    subgraph SERVER["Server (Docker Compose)"]
        A["FastAPI backend\nreceives and serves events"]
        D["Detection engine\nYAML rules + ATT&CK tags"]
        P[("PostgreSQL\nevents, alerts, rules, incidents")]
        S["Streamlit dashboard"]
        A --> D --> P
        P --> A
        A --> S
    end

    C -->|"HTTPS + JSON"| A
    S --> U["Security analyst"]
```

The dashboard talks to the database through the API, never directly. This keeps one single place (the API) where access is controlled.

---

## 3. Data flow, step by step

Example: a user runs a program from `/tmp`.

1. **The kernel starts the program.** It fires a `sched_process_exec` event.
2. **The eBPF program** attached to that tracepoint reads the PID, parent PID, user ID, process name and executable path. It writes them into a **ring buffer** (a shared memory queue between kernel and user space).
3. **The C loader** reads the ring buffer and prints one JSON line.
4. **The Python collector** reads the line, adds the timestamp, host name and event ID, and groups events into small batches.
5. **The collector sends the batch** to the server over HTTPS with an API token.
6. **FastAPI** checks the token and the event format, then passes the events to the detection engine.
7. **The detection engine** compares each event with the YAML rules. Rule R1 matches. It creates an alert with severity Medium.
8. **PostgreSQL** stores the event and the alert.
9. **The Streamlit dashboard** asks the API for recent alerts and shows the new alert to the analyst.
10. **The analyst** opens the alert, reads the related events and sets the status to Investigating or Closed.

---

## 4. Components

### 4.1 Linux kernel events

| | |
|---|---|
| **What it is** | The activity inside the operating system: processes starting, files opening, connections being made |
| **Input** | Programs running on the machine |
| **Output** | Events at fixed kernel hook points (tracepoints) |
| **Why it matters** | The kernel sees every program, even ones that hide from normal tools |

### 4.2 eBPF programs (C)

| | |
|---|---|
| **What it is** | Small, safety-checked programs that run inside the kernel and observe events |
| **Input** | Kernel tracepoint events |
| **Output** | Event records in a ring buffer |
| **Files** | `agent/ebpf/*.bpf.c` |
| **Key ideas** | The **verifier** checks the program is safe before it loads. A **ring buffer** carries events to user space. **CO-RE** (Compile Once, Run Everywhere) lets the program adapt to different kernel versions. |
| **Rule for version 1** | Observe only. Never block or change anything. |

### 4.3 C loader (libbpf)

| | |
|---|---|
| **What it is** | A normal C program that loads the eBPF programs into the kernel, attaches them to tracepoints and reads the ring buffer |
| **Input** | Compiled eBPF object, ring buffer events |
| **Output** | One JSON line per event on standard output |
| **Files** | `agent/loader/` |
| **Decision** | **One binary**, `linuxguard-loader`, loads all three eBPF programs (process, file, network). It grows by one program per phase. This is simpler than running three loaders. |
| **Runs as** | Root (or with the specific capabilities needed to load eBPF) |

Why does this part exist? Python cannot easily use libbpf directly. A small C loader is the standard libbpf approach, and printing JSON lines gives Python a simple, safe way to read events.

### 4.4 Python collector

| | |
|---|---|
| **What it is** | A Python program that starts the loader, reads its output and forwards events to the server |
| **Input** | JSON lines from the loader |
| **Output** | Batched HTTPS requests to the server |
| **Work it does** | Convert kernel time to a real timestamp, add host name and event ID, look up parent process name, validate against the schema, retry if the server is unreachable |
| **Files** | `agent/collector/` |

### 4.5 FastAPI backend

| | |
|---|---|
| **What it is** | The web API of the server |
| **Input** | Event batches from agents, requests from the dashboard |
| **Output** | Stored events, alerts and statistics |
| **Endpoints (planned)** | `POST /events`, `GET /events`, `GET /alerts`, `GET /alerts/{id}`, `PATCH /alerts/{id}/status`, `GET /statistics` |
| **Security** | API token for agents, input validation with pydantic |
| **Files** | `server/api/` |

### 4.6 Detection engine

| | |
|---|---|
| **What it is** | The component that turns raw events into alerts |
| **Input** | Validated events and YAML rules |
| **Output** | Alerts with severity, ATT&CK mapping and description |
| **Parts** | Rule loader, single-event rules (R1 to R4), correlation logic (R5) |
| **Why separate** | It can be unit-tested with fake events, without eBPF or a kernel |
| **Files** | `server/detection/`, `rules/*.yml` |

### 4.7 PostgreSQL

| | |
|---|---|
| **What it is** | The relational database |
| **Stores** | `events`, `alerts`, `rules`, `incidents` |
| **Why PostgreSQL** | Reliable, standard in industry, good for filtering and searching. You already used it in a previous project. |
| **Access** | Through SQLAlchemy, with migrations (Alembic) |
| **Files** | `server/database/` |

### 4.8 Streamlit dashboard

| | |
|---|---|
| **What it is** | The web interface for the analyst |
| **Pages** | Overview, Process activity, File activity, Network activity, Alerts, Investigation |
| **Input** | Data from the FastAPI backend |
| **Output** | Charts, tables and alert status updates |
| **Files** | `server/dashboard/` |

### 4.9 Engineering practices (around everything)

| Practice | Purpose |
|---|---|
| Threat model and ATT&CK mapping | Explains why each rule exists |
| `pytest` | Tests rules and API automatically |
| `ruff` | Keeps Python code clean |
| GitHub Actions | Runs tests and linting on every push |
| Attack test lab | Harmless scripts that prove each rule works |
| Docker Compose | Starts the whole server with one command |

---

## 5. Why this design? (Design decisions)

| Decision | Reason | Alternative considered |
|---|---|---|
| Separate agent and server | Matches real EDR products. Allows cloud deployment later. The detection engine can be tested without a kernel. | One single program. Simpler, but less realistic and harder to test. |
| libbpf + CO-RE in C | The professional approach. Teaches how eBPF really loads and attaches. Portable across kernel versions. | BCC (Python scripts). Easier to start but compiles on the target machine, needs heavy dependencies and is less commonly used for production tools. |
| C loader prints JSON, Python reads it | Python has no simple libbpf interface. This is easy to debug: you can run the loader alone and read the output. | Python bindings or a custom shared library. More complex for a first project. |
| Tracepoints first | Stable, documented kernel interface. Easier than kprobes. | Kprobes. More flexible but can break between kernel versions. |
| One loader binary for all eBPF programs | One process to start, stop and monitor. One output stream for the collector to read. | Three loaders, one per program. More processes to manage with no real benefit at this size. |
| Detection on the server | One place for rules. Easier to test and update. | Detection on the agent. Lower latency but harder to update and test. Could be added later. |
| YAML rules | Readable, reviewable, no code change to add a rule | Hard-coded Python rules |
| PostgreSQL | Industry standard, good querying | SQLite (simpler but less realistic), Elasticsearch (heavier) |
| FastAPI | Modern, fast, automatic documentation, type-checked input | Flask |
| Streamlit | Quick dashboards in Python | React front end (much more work, not the project's focus) |
| Docker for the server only | Server parts are normal services and containerize well. eBPF needs deep kernel access, so the agent runs on the host first. | Everything in Docker. Needs privileged containers, which is harder for a beginner. |
| Monitor only in version 1 | Detection must be trustworthy before it is allowed to act | Automatic blocking |

---

## 6. Deployment view

### Development setup

```
Your laptop (Ubuntu or any OS)
└── Ubuntu VM (VirtualBox or Multipass)
    ├── Agent: eBPF programs + C loader + Python collector   (runs on the VM itself)
    └── Server: Docker Compose
        ├── api        (FastAPI)
        ├── db         (PostgreSQL)
        └── dashboard  (Streamlit)
```

The server can run in the same VM at first. Later it can move to a separate machine or a cloud VM. Only the collector's server address changes.

### Docker Compose topology (server only)

```mermaid
flowchart LR
    subgraph compose["docker-compose.yml"]
        db[("db<br/>PostgreSQL<br/>volume: pgdata")]
        api["api<br/>FastAPI :8000"]
        dash["dashboard<br/>Streamlit :8501"]
    end
    agent["Agent on the host<br/>(outside Docker)"] -->|"HTTP or HTTPS + token"| api
    api --> db
    dash -->|HTTP| api
    analyst(["Analyst browser"]) --> dash
```

The agent stays outside Docker because it needs deep kernel access. Only `api` and `dashboard` expose ports. The database is reachable only from inside the Compose network.

### Optional cloud setup (end of the project)

```
Monitored VM (agent)  --HTTPS-->  Small cloud VM (Docker Compose: API + DB + dashboard)
```

If you do this, protect the API with TLS and a token, and restrict access with a firewall.

---

## 7. Security of LinuxGuard itself

| Concern | Design response |
|---|---|
| Fake events sent to the API | API token required |
| Eavesdropping between agent and server | TLS outside localhost |
| Privilege of the agent | Only the loader runs as root. The collector uses the least privilege possible. |
| Secrets in the repository | `.env` files and `.gitignore`. Use `.env.example` with fake values. |
| Bad input crashing the server | Strict schema validation with pydantic |
| Missing or dropped events | The collector sends the dropped-event counter to the server. It appears in `GET /statistics` and on the dashboard Overview page. |
| Silent agent (possible tampering) | **Planned future control, not in v1:** the agent sends a heartbeat every N seconds and the server raises an alert when it stops |

### Why an API token and not mTLS?

A token is simple, easy to rotate and easy to test, which suits a single-host prototype. On `localhost` it is enough. When the server is on another machine, add TLS so the token cannot be read in transit. Mutual TLS (both sides present certificates) is stronger and is what a multi-host product would use, but it needs certificate management that is out of scope for version 1. This is listed as a future improvement.

---

## 8. Planned repository layout

```
linuxguard/
├── README.md
├── ROADMAP.md
├── LICENSE
├── Makefile
├── docker-compose.yml
├── .github/workflows/ci.yml
├── agent/
│   ├── ebpf/            # *.bpf.c kernel programs
│   ├── loader/          # C loader (libbpf)
│   └── collector/       # Python collector
├── server/
│   ├── api/             # FastAPI
│   ├── detection/       # rule engine and correlation
│   ├── database/        # models and migrations
│   └── dashboard/       # Streamlit
├── rules/               # YAML detection rules
├── tests/
├── lab/                 # harmless attack-simulation scripts
├── docs/
└── results/             # measured test and performance results
```

---

## 9. Glossary

| Term | Simple meaning |
|---|---|
| Agent | Small program on the monitored machine that collects data |
| Server | Central program that analyses and stores the data |
| eBPF | A way to run small, safety-checked programs inside the Linux kernel |
| Verifier | The kernel check that rejects unsafe eBPF programs |
| Ring buffer | A shared queue that carries events from kernel to user space |
| CO-RE | "Compile Once, Run Everywhere". Lets an eBPF program adapt to different kernels |
| BTF | Type information about the kernel that CO-RE uses |
| libbpf | The standard C library for loading eBPF programs |
| Tracepoint | A stable hook in the kernel for observing events |
| API | A set of web addresses that programs use to talk to each other |
| Docker Compose | A tool that starts several containers together from one file |
