# LinuxGuard Research Notes

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Status** | Complete (v1) — every section filled in |
| **Last updated** | 2026-12-24 |

---

## How to read this document

Each section has two parts:

1. **What this tool is** — a short, plain description. Read this first so you know what the tool does.
2. **What I learned from it** — the facts I need to build LinuxGuard and to explain it in an interview.

The goal is not to memorise everything. The goal is to be able to say one clear sentence about each tool without looking at my notes.

---

## 1. Falco

**Website:** `falco.org`

### What Falco is

Falco is an open-source security tool. It watches what happens inside Linux (and containers) and raises an alert when something suspicious happens. It is run by the Cloud Native Computing Foundation (CNCF) — the same organisation that runs Kubernetes.

Falco reads **system calls** from the kernel. A system call is a low-level request a program makes, like "open this file" or "start this program". When a system call matches a rule, Falco raises an alert.

Falco is the closest "big brother" version of LinuxGuard. Reading Falco's docs taught me how real security tools organise their rules.

### How a Falco rule is built

A Falco rule is a YAML block with these parts:

| Part | What it means | Example |
|---|---|---|
| `rule` | The rule's name (must be unique) | `Read sensitive file untrusted` |
| `desc` | One line saying what it detects | "An attempt to read /etc/shadow…" |
| `condition` | The "is this suspicious?" check | `fd.name = /etc/shadow and not proc.name in (allowed)` |
| `output` | The message to print when it fires | `user=%user.name file=%fd.name` |
| `priority` | How serious it is | `WARNING` |
| `tags` | Labels to group rules | `[filesystem, mitre_credential_access]` |

Two optional helpers can be used by rules:

- **`macro`** — a reusable piece of condition (like a small function). Write once, use in many rules.
- **`list`** — a reusable set of values (like a list of allowed program names).

Think of them as "named variables" for conditions.

**Example — helpers and rule together:**

```yaml
- list: allowed_shadow_readers
  items: [passwd, useradd, usermod, groupadd, chage, sudo, su, sshd]

- macro: open_read
  condition: >
    evt.type in (open, openat, openat2) and
    evt.is_open_read=true

- rule: Read sensitive file untrusted
  desc: An attempt to read /etc/shadow by a program not in the allowed list.
  condition: >
    open_read and
    fd.name = /etc/shadow and
    not proc.name in (allowed_shadow_readers)
  output: >
    Sensitive file opened for reading by non-trusted program
    (user=%user.name command=%proc.cmdline file=%fd.name container=%container.name)
  priority: WARNING
  tags: [filesystem, mitre_credential_access]
```

### The field names Falco uses

Falco names its fields in groups. The dot tells you the group:

| Group | What it covers | Examples |
|---|---|---|
| `evt.*` | The system call itself | `evt.type` (which call), `evt.res` (its return value) |
| `proc.*` | The process | `proc.name`, `proc.pname` (parent's name), `proc.cmdline` (full command) |
| `fd.*` | File descriptor — a file or network socket | `fd.name` (file path or ip:port), `fd.rip` (remote IP) |
| `user.*` | The user running the process | `user.name`, `user.uid` |
| `container.*` | Container context | `container.name` |
| `k8s.*` | Kubernetes context | `k8s.pod.name` |

**How this compares to LinuxGuard:** We use ECS names instead — `process.name`, `file.path`, `user.id`. ECS is a public standard, so other tools understand our events. Falco's names work only inside Falco.

### How Falco handles false positives

A false positive is when a tool alerts on something harmless. Falco has three ways to reduce them:

1. **`exceptions:` block inside a rule** — a separate list of things that should not trigger this rule. Instead of writing `and not (...)` in the condition (which gets messy), you write:

```yaml
exceptions:
  - name: trusted_images
    fields: [container.image.repository]
    comps: [in]
    values: [trusted_images]
```

Each exception has three parts: which field to check (`fields`), what comparison (`comps` = "in", "=", "startswith"), and what values to compare against (`values`). It is readable and reviewable. Much better than hiding the exclusion in the condition.

2. **`list` allowlists** — reusable sets of trusted names. A rule says "fire unless the process name is in `allowed_shadow_readers`". The list is defined once.

3. **`append: true`** — lets you add extra exceptions to a default Falco rule in a separate file, so you do not have to edit the original. Upgrades do not break your customisations.

### One idea LinuxGuard will reuse

`exceptions:` blocks. In LinuxGuard, `rules/R3.yml` (sensitive file access) could carry:

```yaml
exceptions:
  - name: allowed_shadow_readers
    field: process.name
    values: [sudo, su, passwd, sshd]
```

That way the rule does not fire when `sudo` or `sshd` legitimately reads `/etc/shadow`. The list of trusted readers is visible right in the rule and easy to change.

### One thing LinuxGuard will NOT do that Falco does

**Blocking.** Falco can act on an attack — for example integrate with Kubernetes to refuse a privileged container, or signal a process. LinuxGuard version 1 is **observe-only**. It only watches and alerts. It never kills, blocks, or changes anything.

Why? Before a tool is allowed to act, its detections must be trustworthy. Building detection first, action later, is the safe order.

Falco also collects from many event sources (Kubernetes audit logs, cloud-provider APIs). LinuxGuard v1 collects only Linux host syscalls, which keeps the schema and rules simpler.

---

## 2. Tracee

**Website:** search for "Aqua Security Tracee"

### What Tracee is

Tracee is an open-source security tool from Aqua Security. It uses eBPF to watch what is happening on a Linux machine — process starts, file activity, network connections — and it raises alerts and keeps a forensics record.

Because it is built with eBPF (the same technology as LinuxGuard), its docs are the best reference for "what does a real eBPF security tool actually collect, and how does it describe events?"

### What events Tracee collects

Tracee collects a lot — over 200 event types, grouped:

| Group | Examples | What it means |
|---|---|---|
| Process lifecycle | `sched_process_exec`, `sched_process_fork`, `sched_process_exit`, `execve` | A program started / forked / exited |
| File operations | `open`, `openat`, `openat2`, `read`, `write`, `unlink`, `chmod`, `memfd_create` | A file was opened, read, written, deleted, permission changed |
| Network | `connect`, `accept`, `bind`, `listen` | A connection started or a socket opened |
| Kernel modules | `init_module`, `finit_module`, `delete_module` | A kernel module loaded or unloaded — often a bad sign |
| Identity / permissions | `setuid`, `setgid`, `setresuid`, `cap_capable` | A process changed who it is or what it is allowed to do |
| Container / LSM / BPF | `container_*`, `security_*`, `bpf_*` | Container context, Linux Security Module hooks, BPF system calls |

LinuxGuard v1 collects only a small slice of this — process exec, file open, file delete, network connect. That is deliberate. Our goal is a tested, measured prototype with a small set of rules, not a full production tool.

### How Tracee describes an event (field names)

Tracee emits JSON. Important fields:

| Field | Meaning |
|---|---|
| `timestamp` | When the event happened (kernel time) |
| `processorId` | Which CPU ran it |
| `processId` | The process ID |
| `threadId` | Thread ID inside the process |
| `parentProcessId` | The parent's process ID |
| `hostProcessId` | The PID in the host's namespace (useful inside containers) |
| `processName` | Short process name |
| `executable` | Full path to the program |
| `eventName` | The type of event (like `openat`) |
| `eventId` | A number for that event type |
| `args` | The system call arguments, as a list of `{name, type, value}` objects |
| `returnValue` | The syscall's return value (success or error code) |
| `container`, `kubernetes`, `policies` | Context objects |

So Tracee uses structured JSON, not dotted names like Falco. The idea is the same: each event has named fields, and rules look at them.

**How this compares to LinuxGuard:** we use ECS-style dotted names (`process.pid`, `file.path`, `user.id`) so other tools can read our events. Tracee's structure is valid, but tied to Tracee.

### How a Tracee "signature" differs from a simple rule

A **simple rule** looks at one event at a time. "If this event matches this condition, raise an alert." Falco's rules work this way. LinuxGuard's R1–R4 work this way.

A **signature** is bigger. It can look at a stream of events over time and remember earlier events. Examples:

- "This process opened `/etc/shadow`, and within 10 seconds called `ptrace`. Alert."
- "The same process connected to a new IP after touching a sensitive file. Alert."

Signatures are written in Rego (a policy language) or Go. They are **stateful** — they remember what happened before.

**What LinuxGuard has that is close:** R5 (correlation). It remembers alerts from the same process tree over a 60-second window and fires a Critical alert when two or more rules trigger together. That is a mini-signature. R1–R4 are simple rules, one event at a time.

### One idea LinuxGuard will reuse

The separation between "raw events" and "derived alerts". Tracee tracks raw events (what actually happened) separately from security findings (conclusions drawn from events). In LinuxGuard this is the `events` table versus the `alerts` table. That separation makes the dashboard useful — you can always drill from an alert back to the event that caused it.

---

## 3. Tetragon

**Website:** search for "Cilium Tetragon"

### What Tetragon is

Tetragon is an open-source security tool from the Cilium project. It is built on eBPF. It is designed with Kubernetes in mind but also works on plain Linux hosts.

It has two jobs:

1. **Watch** — collect events from kernel hooks.
2. **Enforce** — if configured, it can act on the event inside the kernel (kill the process, deny the syscall).

LinuxGuard v1 only does the "watch" part. Tetragon is interesting because it shows the "enforce" part.

### How Tetragon decides what to observe

You write a **TracingPolicy** — a YAML file (or a Kubernetes resource). A policy has three parts:

| Part | Meaning | Example |
|---|---|---|
| `hooks` | Where in the kernel to attach | a tracepoint, a kprobe, an LSM hook |
| `selectors` | Which events to keep | "only events where the process name is bash" |
| `matchActions` | What to do when matched | send to userspace, kill the process, deny the syscall |

The selectors run **inside the kernel** — inside the eBPF program itself. Events that do not match never leave the kernel. That is a big performance win.

### What "enforcement" means, and why it is risky

**Enforcement** = acting on the event in the kernel, not just alerting.

Two main actions in Tetragon:

- **Sigkill** — kill the offending process on the spot.
- **Override** — change the syscall's return value — usually to make it fail (for example, deny `connect()`).

It is powerful but risky. Three reasons:

1. **One wrong rule kills a real process.** A buggy selector that matches too much can kill your own shell, your database, your web server.
2. **A system can stop working.** If a policy denies a syscall that the OS or systemd needs, the system breaks in confusing ways.
3. **You cannot "un-do" an enforcement.** A wrong alert just means noise; a wrong Sigkill means a dead service and an outage.

LinuxGuard v1 is observe-only for this reason. Detection must be trusted before any action is allowed.

### Why filter in the kernel instead of user space

Some events (like `openat` — every file open by every process) happen thousands of times per second. Sending all of them from kernel to user space and then filtering in Python burns CPU, fills the ring buffer, and can drop events.

If you filter inside the eBPF program (like Tetragon does), only matching events are sent up. That can drop the volume by a factor of 100 or more.

**Trade-off:** the filter logic now lives inside the kernel program. To change it, you must recompile and reload the program. If the filter has a bug, you get a silent gap — nothing alerts, and you may not notice. LinuxGuard v1 keeps the eBPF program simple (no filter — send everything) and filters in Python on the server, where it is easy to test and easy to change.

### One idea LinuxGuard will reuse

The explicit "action" model. Tetragon makes clear that "observe" and "enforce" are two different things. LinuxGuard v1 does not enforce, but we can already put an `action` field in every rule, fixed to `observe` for now:

```yaml
action: observe
```

Adding that field now is trivial. Adding it later, after every rule is written without it, is harder. It keeps the door open for v2.

---

## 4. Sigma

**Website:** search for "SigmaHQ Sigma rules"

### What Sigma is

Sigma is a **format** (not a tool) for writing detection rules in YAML. It is the standard way the security community writes rules in a way that can be translated to any SIEM (Splunk, Elastic, Sentinel, QRadar, etc.).

You write a Sigma rule once, and a converter (`sigmac`, `pySigma`) turns it into the query language of whatever SIEM you use. So you do not have to rewrite rules for each platform.

This is the format LinuxGuard's own rule YAML is inspired by.

### The parts of a Sigma rule

A Sigma rule usually has these sections:

| Section | Purpose |
|---|---|
| `title` | Short name |
| `id` | Unique identifier (a UUID usually) |
| `status` | `experimental` / `test` / `stable` |
| `description` | What the rule detects |
| `logsource` | Where events come from (category, product) — like "process_creation on linux" |
| `detection` | The actual logic — conditions |
| `falsepositives` | Known harmless triggers — documented inside the rule |
| `level` | Severity (`informational`, `low`, `medium`, `high`, `critical`) |
| `tags` | Labels, including ATT&CK tags like `attack.t1059` |

LinuxGuard's rule format (`docs/event-schema.md` section 8) borrows the shape:

| Sigma | LinuxGuard |
|---|---|
| `level` | `severity` |
| `tags` (the `attack.*` ones) | `attack` |
| `logsource` | `event_action` (LinuxGuard only has one source: our eBPF events) |
| `detection` | `condition` (structured, not free-form) |

### How Sigma expresses "this field starts with this text"

By adding a **modifier** after a pipe `|` on the field name:

```yaml
Image|startswith: '/tmp/'
```

Other modifiers:

- `|endswith` — ends with this text
- `|contains` — contains this text anywhere
- `|re` — regular expression
- `|not` — negate the match
- `|all` — every value in the list must match
- `|any` — at least one value must match
- `|cased` — the match is case-sensitive

You can also use a list:

```yaml
Image|startswith:
  - '/tmp/'
  - '/var/tmp/'
```

That means "Image starts with `/tmp/` or `/var/tmp/`".

### One Sigma rule rewritten in LinuxGuard's own format

Sigma idea (just the shape):

```yaml
title: Execution from /tmp
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|startswith: ['/tmp/', '/var/tmp/']
  condition: selection
level: medium
tags:
  - attack.execution
  - attack.t1059
falsepositives:
  - Software installers
```

LinuxGuard rewrite (same idea, our format):

```yaml
id: R1
title: Program executed from a temporary directory
description: A program was started from a world-writable temporary directory.
status: experimental
severity: medium
attack: [T1059]
event_action: process_exec
condition:
  field: process.executable
  starts_with: [/tmp/, /var/tmp/, /dev/shm/]
false_positives:
  - Software installers
  - Build tools
```

The logic is the same. The syntax is simpler and structured (easier for a Python engine to evaluate), but every concept comes from Sigma.

### Why a vendor-neutral rule format is useful

- **Write once, use anywhere.** Same rule runs on Splunk, Elastic, Sentinel. You do not rewrite per platform.
- **Community rules.** The SigmaHQ repo has thousands of shared, reviewed rules you can borrow.
- **Reviewable.** Rules are readable by security analysts, not just developers.
- **Versionable.** They live in Git like code.

For LinuxGuard, the lesson is: keep the rule logic separate from the query language. Even though we only evaluate our rules on our own engine, writing them in Sigma-inspired form makes them readable by anyone who knows Sigma.

---

## 5. Elastic Common Schema (ECS)

**Website:** search for "Elastic Common Schema reference"

### What ECS is

ECS is a public list of field names for security and log data. It is published by Elastic (the company behind Elasticsearch), but anyone can use it.

The idea is simple: if everyone uses the same name for the same thing, tools work together. If one tool writes `process.pid` and another writes `pid` and another writes `process_id`, every integration needs a translation table. ECS fixes this by saying: the process ID is called `process.pid`.

### Fields LinuxGuard reuses from ECS

| Our field | From ECS | Meaning |
|---|---|---|
| `host.name` | ✅ | Name of the machine |
| `user.id` | ✅ | User ID |
| `process.pid` | ✅ | Process ID |
| `process.ppid` | ✅ (ECS: `process.parent.pid`) | Parent process ID |
| `process.name` | ✅ | Short name of the process |
| `process.executable` | ✅ | Full path of the program |
| `process.parent.name` | ✅ | Parent's short name |
| `file.path` | ✅ | File path |
| `destination.ip` | ✅ | Destination IP address |
| `destination.port` | ✅ | Destination port |
| `network.transport` | ✅ | tcp / udp |
| `event.category` | ✅ | process / file / network |
| `event.action` | ✅ | e.g. `process_exec` |
| `event.outcome` | ✅ | success / failure / unknown |
| `event.ingested` | ✅ | When the server received the event |

### Fields LinuxGuard named itself

- `schema_version` — our own
- `event_id` — our own (UUID)
- `network.family` — close to ECS's `network.type`
- `file.flags` — our own
- `file.access` — our own (decoded from `file.flags`)

### Why `event.outcome = unknown` is honest

Our eBPF programs attach to **syscall entry points** — `sys_enter_openat`, `sys_enter_connect`. Those fire **before** the kernel has decided whether the operation succeeds. At that moment, we literally do not know the result.

- If we called `event.outcome` `success`, we would be lying — many open calls fail (no permission, no such file).
- If we called it `failure`, we would also be lying — most opens succeed.
- `unknown` is the truth.

Later, if we added a hook on `sys_exit_openat`, we would know the return value and could use `success` or `failure`. For now `unknown` is correct.

Also, our R3 (sensitive file) rule is based on **attempts** — we want to alert even when the process is denied by the kernel. Recording `unknown` (rather than `failure`) keeps the alert meaningful.

### What ECS recommends for timestamps

- `@timestamp` is the **event time** — when the event happened. Format: ISO 8601 (e.g. `2026-12-24T10:30:05.123Z`). Timezone: UTC.
- `event.ingested` is when the **system received** the event — server clock.
- The difference between the two is the **collection delay**.
- For durations, ECS uses `event.start`, `event.end`, `event.duration`.

LinuxGuard follows this pattern: `timestamp` = event time (converted from kernel time by the collector), `event.ingested` = server receive time. The latency we measure in Phase 8 is `event.ingested - timestamp`.

---

## 6. MITRE ATT&CK

**Website:** `attack.mitre.org`

### What ATT&CK is

ATT&CK is a public catalogue of how real attackers behave. It is maintained by MITRE, a non-profit, and used worldwide by security teams.

It has two key concepts:

- **Tactic** — the attacker's goal ("I want to execute code", "I want credentials", "I want to send data out")
- **Technique** — how they achieve that goal ("use a Unix shell", "read /etc/shadow", "use web protocols for C2")

Each technique has an ID like `T1059`. A sub-technique has a dot: `T1059.004` = Unix Shell.

### The 14 enterprise tactics

1. Reconnaissance — learn about the target
2. Resource Development — build tools
3. Initial Access — get in
4. Execution — run code
5. Persistence — stay after reboot
6. Privilege Escalation — get more permissions
7. Defense Evasion — avoid detection
8. Credential Access — steal passwords
9. Discovery — map the environment
10. Lateral Movement — move to other machines
11. Collection — gather data
12. Command and Control — talk to the attacker's server
13. Exfiltration — send data out
14. Impact — damage or disable

### The four that matter most for LinuxGuard

- **Execution (TA0002)** — R1 and R2
- **Persistence (TA0003)** — will matter in v2 (cron, SSH keys); not yet
- **Credential Access (TA0006)** — R3
- **Command and Control (TA0011)** — R4

These four cover the story from "attacker has a shell" to "attacker sends data out". That is the attack story LinuxGuard v1 is built to catch.

### For each rule, why the technique fits

| Rule | Technique | Why |
|---|---|---|
| R1 — exec from /tmp | T1059 (Command and Scripting Interpreter) | Running a program is execution via interpreter. T1105 (Ingress Tool Transfer) is also related — it describes the download step. But R1 detects the execution step, so T1059 is primary. |
| R2 — shell from unexpected parent | T1059.004 (Unix Shell) | Exact match. A shell being spawned by a service is a classic command injection. |
| R3 — sensitive file access | T1003.008 (/etc/passwd and /etc/shadow) | Exact match. The technique literally says "dump these files to get password hashes". |
| R4 — unexpected outbound connection | T1071 (Application Layer Protocol) | C2 traffic. Partial fit — R4 sees the connection, not the protocol. If we could tell it was HTTP/S, T1071.001 would be more specific. |
| R5 — correlation | multiple | No single technique; it captures several techniques appearing together. |

### One technique to add later for persistence

**T1053.003 (Cron)** — scheduled tasks. On Linux, an attacker can create a cron job that re-downloads their tool every hour. That is the simplest, most common persistence mechanism on Linux. It would make a natural R6 in v2.

Other candidates: **T1546** (Event Triggered Execution) via shell rc files (`.bashrc`), or **T1098** (Account Manipulation) via SSH `authorized_keys`.

---

## 7. eBPF and libbpf (learning notes)

### What is eBPF?

eBPF is a small **virtual machine inside the Linux kernel**. Programs are written in a C-like language, compiled to bytecode, loaded into the kernel at runtime, and JIT-compiled to native code. The kernel runs them when specific events happen (a syscall, a tracepoint, a network packet).

Our LinuxGuard eBPF programs are tiny — each attaches to one tracepoint, reads a few fields, and pushes a small struct into a ring buffer. That is all they do.

### What is the verifier?

The **verifier** is a static analysis check that runs before the kernel loads the eBPF program. It checks the program:

- **Terminates** (no infinite loops — or, in newer kernels, bounded loops)
- **Only accesses memory it can prove is in bounds**
- **Does not read arbitrary kernel memory**
- **Keeps its pointers safe** (each pointer has a "type" and can only be used in ways the type allows)

If the verifier is unhappy, the program does not load — you get an error message telling you which instruction it did not like.

**Why it matters:** this is what makes eBPF safe to run even as root. A buggy eBPF program cannot crash the kernel, cannot corrupt memory, cannot modify state it was not allowed to. In LinuxGuard, the verifier is why we can develop eBPF programs without worrying about breaking the VM.

### What is a ring buffer, and why use it?

A **ring buffer** is a shared-memory queue between kernel space and user space. It has two sides:

- **Producer** — the eBPF program. Each time it fires, it writes a new event to the queue.
- **Consumer** — the loader in user space. It reads events out in order.

The kernel has a special map type for this: `BPF_MAP_TYPE_RINGBUF`. The loader opens it via `mmap` and calls `ring_buffer__poll()` to receive events.

**Why use it?** It is fast and ordered. Older kernels used "perf buffers" (one per CPU), which were slower and lost ordering. The ring buffer is the modern, standard way to move events from kernel to user space.

**One caveat:** if the consumer (our loader) is too slow, the ring buffer fills up and the kernel drops events. That is why LinuxGuard will track a dropped-event counter — to know when the tool is not keeping up.

### What is a tracepoint, and how is it different from a kprobe?

**Tracepoint** — a static, documented hook that the kernel developers built in. Examples: `sched:sched_process_exec`, `syscalls:sys_enter_openat`, `net:net_dev_queue`. They are stable across kernel versions. Their names and argument shapes are part of the kernel ABI.

**Kprobe** — a dynamic hook. You can attach to any function in the kernel by name. Much more flexible — you can probe internal functions that have no tracepoint.

**Why does LinuxGuard prefer tracepoints?**

- **Stable.** A tracepoint's fields do not change between kernel releases. A kprobe can break if the function signature changes.
- **Documented.** You can list them: `ls /sys/kernel/debug/tracing/events/`.
- **Blessed.** They are what kernel developers intended for observability.

Kprobes are useful when no tracepoint exists. For Phase 4–5, LinuxGuard checks the tracepoint exists; if not, we would fall back to a kprobe.

### What is CO-RE?

**CO-RE = Compile Once, Run Everywhere.**

The problem: an eBPF program reads fields from kernel structs (e.g. `task->real_parent->tgid`). These structs change layout between kernel versions — a field can move to a different offset. Normally you would recompile the eBPF program for each kernel version.

CO-RE's solution: compile the program with **BTF** (BPF Type Format — the kernel's type information, exposed at `/sys/kernel/btf/vmlinux`). Field accesses become **relocations** — placeholders that say "this field at whatever offset the loader finds". When the program loads, libbpf resolves the relocations against the actual kernel's BTF.

**Result:** one compiled `.bpf.o` works on many kernel versions.

Why this was one of the Phase 1 checks: without `/sys/kernel/btf/vmlinux`, CO-RE does not work. On our VM (kernel 6.8), the file exists (5.9 MB) — CO-RE is available.

---

## 8. Comparison — Falco vs Tracee vs Tetragon vs LinuxGuard

| Question | Falco | Tracee | Tetragon | LinuxGuard v1 |
|---|---|---|---|---|
| Uses eBPF? | Yes (eBPF probe or kernel module) | Yes | Yes | Yes (libbpf + CO-RE) |
| Rule format | YAML (rule / condition / output / priority / tags) | Rego signatures + Go | YAML TracingPolicy (hooks / selectors / matchActions) | YAML, Sigma-inspired (id / title / condition / severity / attack / false_positives) |
| Where is detection done? | In the agent (in-process) | In the agent (tracee-rules engine) | Some in the kernel (selectors), the rest in the agent | On the server (separate machine) |
| Can it block? | Yes, for some actions | Mostly no — focused on detection and forensics | Yes — Sigkill or Override | No — observe-only |
| Main target environment | Containers, Kubernetes, hosts | Containers, Kubernetes, hosts | Kubernetes, hosts | One Ubuntu host |
| Why is mine smaller? | Production-grade: 96 rules, multi-source | Production-grade: 200+ events, multi-source | Production-grade, Kubernetes-native | Learning prototype: 5 rules, measured results, transparent design |

**What "smaller" means in practice:** fewer rules, fewer event types, only one host, no Kubernetes, no enforcement. But the structure — agent, server, rules, alerts, tests, docs — is the same as the big tools. That is what makes it portfolio-worthy.

---

## 9. Top ideas I will reuse

1. **Sigma's rule structure.** One YAML file contains `logsource`, `detection`, `falsepositives`, and `tags` (with `attack.*`). LinuxGuard already follows this: `event_action` (like logsource), `condition` (like detection), `false_positives`, `attack`.

2. **Tetragon's observe-vs-enforce separation.** LinuxGuard v1 observes only. But we can add an `action: observe` field to every rule now, so a future v2 can add `action: block` without redesigning the rule format.

3. **Falco's `exceptions:` block.** A separate, auditable list of `(field, operator, value)` suppressions inside each rule. Cleaner than writing `and not (...)` in the condition. It goes inside every rule that needs it — visible to reviewers.

---

## 10. Open questions (for later phases)

| Question | Where I will look | When |
|---|---|---|
| How does the eBPF verifier check pointer bounds in detail? | `docs.ebpf.io`, kernel BPF docs | Phase 3 |
| Can `syscalls:sys_enter_openat` filename be trusted as the real absolute path? | Test in the VM | Phase 5 |
| Are bounded loops allowed on my kernel (6.8)? | kernel changelog | Phase 3 |
| Does `sys_enter_connect` argument include the socket's protocol family reliably? | `sys_enter_connect` tracepoint format | Phase 5 |

---

## 11. Source log

Everything I read to fill this document.

| Source | URL | Date read | One-line takeaway |
|---|---|---|---|
| Falco rules overview | https://falcosecurity.github.io/rules/ | 2026-12-23 | 96 rules, maturity levels, MITRE TTPs in tags |
| Falco rule basics | https://falco.org/docs/rules/basic-elements/ | 2026-12-23 | Rule = rule / desc / condition / output / priority; macros + lists |
| Falco custom ruleset | https://falco.org/docs/rules/custom-ruleset/ | 2026-12-23 | `exceptions:` blocks; `append: true` for overrides |
| Tracee events | https://aquasecurity.github.io/tracee/latest/docs/events/ | 2026-12-24 | 200+ event types, structured args |
| Tracee detecting | https://aquasecurity.github.io/tracee/latest/docs/detecting/ | 2026-12-24 | Signatures are stateful, look at event streams |
| Tetragon tracing policy | https://tetragon.io/docs/concepts/tracing-policy/ | 2026-12-24 | hooks + selectors + matchActions |
| Tetragon enforcement | https://tetragon.io/docs/concepts/tracing-policy/enforcement/ | 2026-12-24 | Sigkill and Override actions |
| Sigma specification | https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html | 2026-12-24 | logsource, detection, tags with attack.* |
| Sigma example rules | https://sigmahq.io/explore/ | 2026-12-24 | `\|startswith` modifier, `\|all` / `\|any` |
| ECS process fields | https://www.elastic.co/docs/reference/ecs/ecs-process | 2026-12-24 | process.pid, process.parent.pid, process.name, process.executable |
| ATT&CK tactics | https://attack.mitre.org/tactics/enterprise/ | 2026-12-24 | 14 enterprise tactics |

---

## 12. ATT&CK verification log

Every technique ID was opened on `attack.mitre.org` and confirmed.

| Technique | Date read | URL | Fits my rule? Why? |
|---|---|---|---|
| T1059 | 2026-12-24 | https://attack.mitre.org/techniques/T1059/ | ✅ R1 — parent of T1059.004; execution via interpreter |
| T1059.004 | 2026-12-24 | https://attack.mitre.org/techniques/T1059/004/ | ✅ R2 — Unix Shell, exact match |
| T1105 | 2026-12-24 | https://attack.mitre.org/techniques/T1105/ | 🔶 Related to R1 — tool transfer, not execution; secondary tag only |
| T1204 | 2026-12-24 | https://attack.mitre.org/techniques/T1204/ | 🔶 Considered for R1 — User Execution; not chosen as primary |
| T1003.008 | 2026-12-24 | https://attack.mitre.org/techniques/T1003/008/ | ✅ R3 — /etc/shadow dump, exact match |
| T1071 | 2026-12-24 | https://attack.mitre.org/techniques/T1071/ | ✅ R4 — C2 over application protocol, partial fit |
| T1571 | 2026-12-24 | https://attack.mitre.org/techniques/T1571/ | 🔶 Alternative for R4 — non-standard port; not chosen |
| T1041 | 2026-12-24 | https://attack.mitre.org/techniques/T1041/ | 🔶 Alternative for R4 — exfiltration over C2; not chosen |

ATT&CK IDs verified on: 2026-12-24

---

*End of document.*
