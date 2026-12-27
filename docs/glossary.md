# LinuxGuard Glossary

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Complete — maintained when new terms appear |
| **Last updated** | 2026-12-27 |

One place for every technical word used in the project. Each document also has its own short glossary, so you can read a document alone. Terms are grouped by topic.

---

## 1. Linux basics

| Term | Simple meaning |
|---|---|
| Kernel | The core of the operating system. It manages CPU, memory, files, devices and networking. |
| User space | Where normal programs run. They must ask the kernel for help. |
| Kernel space | Where the kernel runs, with full control of the machine. |
| Process | A running program. |
| PID | Process ID. A number that identifies a process. |
| PPID | Parent process ID. The PID of the process that started this one. |
| `fork()` | A system call that creates a copy of the current process. |
| `execve()` | A system call that replaces the current process with a new program. This is what "running a program" means at kernel level. |
| System call (syscall) | A request from a program to the kernel, such as open a file or connect to a server. |
| `comm` | The short process name stored by the kernel (15 characters maximum). |
| UID | User ID. A number that identifies the user who owns a process. 0 is root. |
| Root | The administrator account with full power on the machine. |
| `sudo` | A command that runs another command with administrator rights. |
| `/proc` | A virtual folder where the kernel shows information about running processes. |
| `/tmp` | A temporary folder that any user can write to. Attackers like it for that reason. |
| `/etc/shadow` | The file that stores password hashes. Normally only root can read it. |
| Hash | A one-way scrambled version of a password. It cannot be reversed, but weak ones can be guessed. |
| Daemon | A program that runs in the background as a service, such as `sshd`. |

## 2. eBPF

| Term | Simple meaning |
|---|---|
| eBPF | A technology that lets small, safety-checked programs run inside the Linux kernel. |
| eBPF program | The small piece of C code that observes kernel events. |
| Verifier | The kernel check that rejects eBPF programs that could be unsafe. |
| Map | A data structure shared between eBPF programs and user-space programs, for example counters. |
| Helper | A function the kernel provides for eBPF programs to call, for example "get current PID". |
| Ring buffer | A fast shared queue that carries events from kernel to user space. |
| Tracepoint | A fixed, documented hook point in the kernel where eBPF can observe an event. |
| Kprobe | A hook on almost any kernel function. More flexible than a tracepoint, but less stable between kernel versions. |
| libbpf | The standard C library for loading and attaching eBPF programs. |
| BTF | Type information about the running kernel, used so programs can adapt to it. |
| CO-RE | "Compile Once, Run Everywhere". Lets one compiled eBPF program work on different kernels, using BTF. |
| Skeleton | Generated C code that makes it easy to load an eBPF program with libbpf. |
| `bpftool` | A command-line tool to inspect loaded eBPF programs and maps. |
| Loader | A normal program that loads eBPF programs into the kernel and reads their output. |

## 3. Security concepts

| Term | Simple meaning |
|---|---|
| EDR | Endpoint Detection and Response. Software on a computer that watches activity and helps investigate attacks. |
| Endpoint | A computer on a network, such as a laptop or server. |
| Runtime | The time when a program or system is running. |
| Threat model | A document that says what we protect, who attacks, and what we will and will not detect. |
| Asset | Something valuable we want to protect. |
| Attacker profile | A description of who the attacker is and what they can do. |
| Post-compromise | After the attacker has already gained access. |
| Indicator | A sign that something may be wrong. Not proof. |
| Detection rule | A condition that, when matched, creates an alert. |
| Correlation | Combining several events or alerts to find a stronger signal. |
| Alert | A warning created when a rule matches. |
| Severity | How serious an alert is: low, medium, high or critical. |
| False positive | A harmless action wrongly flagged as suspicious. |
| False negative | A real attack that was not detected. |
| Allowlist | A list of things that are expected and therefore not flagged. |
| Persistence | Ways an attacker stays on a machine after a restart. |
| C2 (command and control) | The attacker's remote server that sends orders to compromised machines. |
| Credential dumping | Stealing passwords or password hashes from a system. |
| Exfiltration | Sending stolen data out of the network. |
| Rootkit | Malware that hides deep in the system, often inside the kernel. |
| Honeypot or decoy file | A fake file used to detect or safely test access. |
| Trust boundary | A line between two parts of a system that do not fully trust each other. |

## 4. Frameworks and standards

| Term | Simple meaning |
|---|---|
| MITRE ATT&CK | A public catalogue of how real attackers behave, organised into tactics and techniques. |
| Tactic | The attacker's goal at a step, for example Execution or Credential Access. |
| Technique | How the attacker achieves the goal. Written as `T1059`. |
| Sub-technique | A more specific version of a technique. Written as `T1059.004`. |
| Sigma | An open, YAML-based format for writing detection rules. |
| ECS | Elastic Common Schema. A public list of standard field names for security data. |
| Falco, Tracee, Tetragon | Open-source runtime security tools that use kernel events. We study them for ideas. |
| STRIDE | A checklist for thinking about threats (not required in this project). |

## 5. Data and software engineering

| Term | Simple meaning |
|---|---|
| Event | One recorded thing that happened on the machine. |
| Schema | The agreed structure of an event, alert or rule. |
| JSON | A text format for structured data, written like `{ "key": "value" }`. |
| JSON Lines (NDJSON) | One JSON object per line of text. |
| YAML | A readable text format for configuration and rules. |
| API | A set of web addresses that programs use to talk to each other. |
| REST endpoint | One address of an API, for example `GET /alerts`. |
| Agent | A small program on the monitored machine that collects data. |
| Server | The central program that analyses and stores the data. |
| Batch | A group of events sent together in one request. |
| Token | A secret string that proves a program is allowed to use the API. |
| TLS | Encryption for network traffic (the "S" in HTTPS). |
| mTLS | TLS where both sides prove their identity with certificates. More complex than a token. |
| ORM | A tool (SQLAlchemy) that lets you use database tables as Python objects. |
| Migration | A versioned change to the database structure (Alembic). |
| Validation | Checking that data has the right shape before using it (pydantic). |
| Docker | A tool that packages a program and its dependencies into a container. |
| Docker Compose | A tool that starts several containers together from one file. |
| CI | Continuous Integration. Automatic checks that run on every push (GitHub Actions). |
| Linting | Automatic checking of code style and common mistakes (ruff). |
| Unit test | A test of one small piece of code. |
| End-to-end test | A test of the whole chain from action to alert. |
| Makefile | A file of shortcut commands, run with `make`. |

## 6. Measurement

| Term | Simple meaning |
|---|---|
| Baseline | A normal, non-attack workload used for comparison. |
| Latency | The delay between two points in time. |
| Throughput | How much work is done per second. |
| Overhead | The extra CPU or memory used because LinuxGuard is running. |
| Dropped event | An event that was lost because a buffer was full. |
| Detection coverage | The share of tested attack scenarios that were detected. |
| False-positive rate | The share of legitimate actions that were wrongly flagged. |
| Snapshot | A saved state of the VM that you can restore. |
