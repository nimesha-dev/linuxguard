# LinuxGuard Threat Model

| | |
|---|---|
| **Project** | LinuxGuard, an eBPF-based Linux runtime threat detection system |
| **Author** | Nimesha Dilrukshi |
| **Status** | Complete — ATT&CK verification log still open (my decision, Phase 9) |
| **Last updated** | 2026-12-27 |

---

## 1. What is a threat model, in simple words?

A threat model answers four plain questions before you build a security tool:

1. **What are we protecting?**
2. **Who might attack it, and how?**
3. **What will our tool catch?**
4. **What will our tool NOT catch?**

Writing this down first stops the project from promising more than it can deliver. It also makes every design choice later easy to explain: "I built this rule because of this threat."

---

## 2. What we are protecting (assets)

| Asset | Why it matters | Example location |
|---|---|---|
| User credentials | If stolen, the attacker can log in as someone else or crack passwords | `/etc/shadow`, `~/.ssh/` |
| System configuration | Changes can give the attacker persistence or more privileges | `/etc/` |
| User and application data | Confidentiality and integrity of the data | `/home/`, `/var/` |
| System integrity | Attackers run their own programs on the host | Process list, `/tmp` |
| The monitoring data itself | If an attacker can erase or fake logs, detection is useless | LinuxGuard database and agent |

---

## 3. The system under protection

- **One Linux host** running Ubuntu. During development this is a virtual machine (VM). Later it could be any Ubuntu server.
- LinuxGuard has two parts:
  - An **agent** on the host that watches kernel events using eBPF.
  - A **server** that detects threats, stores alerts, and shows a dashboard.
- The first version monitors **one host only**.

### Assumptions

These are things we treat as true. If one is false, parts of the design stop working.

1. The host kernel supports eBPF and BTF (kernel type information). We check this in Phase 1.
2. The host was **not already compromised** when LinuxGuard was installed.
3. The agent runs with the privileges eBPF needs (root, or specific Linux capabilities).
4. The agent and server clocks are roughly correct.
5. The network path between agent and server is not controlled by the attacker, or traffic is protected with TLS.

### Trust boundaries

A trust boundary is a line between two parts that do not fully trust each other. Each one is a place to check input and identity.

| Boundary | What crosses it | Protection |
|---|---|---|
| Monitored host to kernel (eBPF) | Programs loaded into the kernel | The kernel verifier; the loader runs with only the privileges eBPF needs |
| Agent to server | Event batches | API token; TLS when off-host; strict input validation |
| Analyst to dashboard | Browser requests | Dashboard runs locally by default. Adding a login is future work. |
| Server to database | SQL queries | Parameterised queries through SQLAlchemy; the database is not exposed to the network |

---

## 4. Who is the attacker?

### Attacker profile

| Property | Description |
|---|---|
| Starting point | Already has a **shell on the host** as a normal (non-root) user. For example, through a stolen password or a vulnerable web application. |
| Goal | Run their own tools, steal credentials, and send data or receive commands over the network |
| Skill level | Uses common, well-known techniques and tools. Does **not** use unknown kernel exploits. |
| Knowledge | May know that a monitoring tool exists, but is not specifically evading LinuxGuard in version 1 |

This is the "post-compromise" attacker. LinuxGuard does not try to stop the first break-in. It tries to **notice what happens next**.

### Example attack story

The attacker has just landed on the machine. They typically do something like this:

| Step | What the attacker does | What the kernel sees | LinuxGuard rule |
|---|---|---|---|
| 1 | Downloads a tool into `/tmp` and runs it | A new program starts from `/tmp` | R1 |
| 2 | The tool opens a shell | A shell is started by an unexpected parent | R2 |
| 3 | Tries to read password hashes | A process opens `/etc/shadow` | R3 |
| 4 | Sends data out or contacts a control server | An outgoing connection to an unusual destination | R4 |
| 5 | All of the above happen close together | Several suspicious events from the same process tree | R5 (correlation) |

### The attack chain as a diagram

```mermaid
flowchart LR
    A["Attacker has a shell"] --> B["Runs a tool from /tmp<br/>R1"]
    B --> C["Shell from an unexpected parent<br/>R2"]
    C --> D["Reads /etc/shadow<br/>R3"]
    D --> E["Connects to an unusual destination<br/>R4"]
    B & C & D & E --> F["Several signals within 60 s<br/>R5 Critical"]
```

---

## 5. What LinuxGuard version 1 detects

Each rule is a **suspicious indicator**, not proof of an attack. Legitimate software sometimes does the same things. For that reason every rule has a documented list of expected false positives.

| ID | Behaviour detected | Why it is suspicious | Default severity | MITRE ATT&CK |
|---|---|---|---|---|
| R1 | A program is executed from `/tmp`, `/var/tmp` or `/dev/shm` | These folders are writable by anyone. Attackers often drop tools here. Normal software rarely runs from them. | Medium (High if run by root) | T1059 (Command and Scripting Interpreter), related to T1105 (Ingress Tool Transfer) |
| R2 | A shell (`sh`, `bash`, `dash`) starts with an unexpected parent, such as a web server or a database | Attackers who exploit a service often get a shell through it | High | T1059.004 (Unix Shell) |
| R3 | A process opens a monitored sensitive file, such as `/etc/shadow` | Password hashes are a common target | High | T1003.008 (/etc/passwd and /etc/shadow) |
| R4 | A process makes an outgoing network connection that breaks the allowlist (unexpected port or destination) | Command-and-control and data theft need network access | Medium | T1071 (Application Layer Protocol) |
| R5 | One process tree triggers two or more of R1 to R4 within a time window (default 60 seconds) | One odd event may be noise. Several together are much more suspicious. | Critical | Multiple (composite) |

### ATT&CK verification log

Technique names and IDs change over time, so each one must be checked on the official site. An AI pre-check on 2026-12-23 confirmed that the five IDs below exist with these names. **The last column is for me:** open the page, read it, decide whether it really fits, then write the date and URL.

| Rule | ID | Name on attack.mitre.org | Pre-check note | Verified by me (date + URL) |
|---|---|---|---|---|
| R1 | T1059 | Command and Scripting Interpreter | It is the parent of T1059.004, so it exists. **The fit is a judgement call:** T1059 is about interpreters, and R1 is about running a program from `/tmp`. | |
| R1 | T1105 | Ingress Tool Transfer | Exists. It describes the download step (getting tools onto the host), not running them. Read T1204 (User Execution) as well, then choose the best primary technique. | |
| R2 | T1059.004 | Unix Shell | Exists. Good fit for shells spawned by an unexpected parent. | |
| R3 | T1003.008 | /etc/passwd and /etc/shadow | Exists. Credential Access. Very good fit. | |
| R4 | T1071 | Application Layer Protocol | Exists. Command and Control. **Partial fit:** it is about C2 over application protocols, while R4 only sees an unexpected connection. Read T1571 (Non-Standard Port) and T1041 (Exfiltration Over C2 Channel) before deciding. | |
| R5 | multiple | Composite of R1 to R4 | No single technique | n/a |

My decision for R1 (one sentence): `...`

My decision for R4 (one sentence): `...`

### Severity reasons (draft, rewrite in my own words)

| Rule | Severity | Why |
|---|---|---|
| R1 | Medium (High if run by root) | `/tmp` is writable by everyone and attackers drop tools there. But installers and build tools also run from it, so Medium is the honest default. Root execution has more impact, so it rises to High. |
| R2 | High | A shell started by a service such as a web server is a classic sign of command injection or exploitation. Legitimate cases are few and can be put on an allowlist. **Expected false positives:** `apt`/`apt-get`/`dpkg` (found in N7, 2026-12-26) and `cron`/`anacron` (found in the Phase 8 evaluation: Ubuntu's cron.d jobs spawn sh routinely) — both now in the parent allowlist. |
| R3 | High | Password hashes allow offline cracking. Normal users cannot read `/etc/shadow`, so an attempt is unusual. **Expected false positives:** login and authentication helpers (for example `sshd`, `sudo`, `su`, `passwd`, `unix_chkpwd`) read it legitimately. Confirm which ones appear on my VM and allowlist them by process name. |
| R4 | Medium | Outgoing connections are normal, and an unusual port or destination is only a weak signal on its own. It becomes much stronger when combined with other signals (R5). **Expected false positives:** development/test ports (the S4 lab uses 4444 on purpose), apps using uncommon-but-legitimate ports, and — found in the Phase 7 E2E run — LinuxGuard's own collector POSTing to the API port 8000 (27 self-alerts). Fixed with a narrow `exceptions:` block in `rules/r4.yml` (only `python`/`python3`/`linuxguard-loader` → port 8000 is exempt; the port allowlist is unchanged), not by allowlisting 8000 globally. And — found in the Phase 8 evaluation — glib services such as `fwupd` probe with `connect()` to **port 0** before their real `:443` socket (confirmed with strace); port 0 is now in the `not_in` list because no service listens there. |
| R5 | Critical | Several independent suspicious signals from one process tree within a short time are unlikely to be a coincidence. This is the closest we get to "probably an active attack". |


### Severity levels

| Level | Meaning |
|---|---|
| Low | Informational. Worth recording, no action needed |
| Medium | Possibly suspicious. Review when convenient |
| High | Strong indicator. Investigate soon |
| Critical | Likely active attack. Investigate immediately |

Each rule's severity choice is explained in `docs/detection-rules.md` (created in Phase 6).

---

## 6. What LinuxGuard version 1 does NOT detect

Being clear about this is a strength, not a weakness.

| Not detected | Reason |
|---|---|
| Kernel rootkits and kernel exploits | An attacker inside the kernel can hide from or disable eBPF |
| Attacks that only run in memory and touch no files or network | We only watch the selected events listed above |
| The contents of encrypted network traffic | We see connections (who talks to whom), not what is said |
| Scripts run by an interpreter from `/tmp` (for example `python3 /tmp/x.py`) | The executed program is `/usr/bin/python3`, not the script. R1 only checks the program path. Checking arguments is a future improvement. |
| Attacks on other hosts in the network | Version 1 monitors one host |
| Physical attacks and hardware tampering | Out of scope |
| Zero-day malware identification | LinuxGuard uses behaviour rules, not malware signatures or machine learning |
| Automatic blocking of attacks | Version 1 only monitors, detects and alerts |

---

## 7. Known weaknesses (honest limitations)

1. **A root attacker can stop the agent.** If the attacker gains full root, they can kill the agent or unload the eBPF programs. Mitigation idea for later: heartbeat messages, so the server raises an alert when an agent goes silent.
2. **Events can be lost.** The ring buffer between kernel and user space can overflow under heavy load. We will count and report dropped events.
3. **Syscall entry events show attempts, not results.** An `openat` event means "a process tried to open this file". It does not prove the open succeeded. We record this in the event data so we never overclaim.
4. **Path tricks.** Relative paths, symbolic links and renamed files can hide what a process really accessed. Version 1 handles the simple cases only.
5. **Allowlist evasion.** An attacker can rename a tool to look like a known program, or connect to an allowed port. Rules based on names alone are weak. Combining signals (R5) reduces this.
6. **False positives.** Legitimate installers, build tools and package managers may run from `/tmp`. We will measure and document the false-positive rate instead of claiming zero.
7. **Short-lived processes.** A process that starts and exits very quickly could be missed if our event reading falls behind.

---

## 8. Risks created by LinuxGuard itself

A security tool can become a risk. We plan for these:

| Risk | Mitigation |
|---|---|
| The agent collects command paths and file names, which may contain private information | Collect only needed fields. Document what is collected. Do not collect file contents. |
| The agent runs with high privileges | Run only the loader as root. Run the Python collector with fewer privileges where possible. |
| The server API could be abused to inject fake events | Require an API token. Use TLS outside localhost. |
| Secrets (tokens, database passwords) could leak into GitHub | Keep secrets in `.env`, add it to `.gitignore`, and never commit it. |
| A buggy eBPF program could harm the system | Develop in a VM. The kernel verifier also rejects unsafe programs. |
| Event floods could overload the server | Batch events, limit request size, and measure throughput. |

---

## 9. Security requirements for LinuxGuard

| ID | Requirement |
|---|---|
| SR1 | The agent authenticates to the server with an API token |
| SR2 | Agent-to-server traffic uses TLS when it leaves the local machine |
| SR3 | No secrets are stored in the Git repository |
| SR4 | The eBPF programs only observe. They never change or block system behaviour in version 1. |
| SR5 | The system records how many events were dropped, so gaps are visible |
| SR6 | Every detection rule is documented with a severity reason and known false positives |

---

## 10. Safe testing rules

LinuxGuard is tested only in **safe, controlled conditions**:

- Use your **own VM** or your own machine.
- Use **harmless scripts** that imitate suspicious behaviour. Do not use real malware.
- Never test against systems you do not own or have written permission to test.
- Take a **VM snapshot** before experimenting with eBPF programs.
- Use **decoy files** (for example `~/linuxguard-lab/fake_shadow`) for most file-access tests instead of real sensitive files.

---

## 11. Glossary

| Term | Simple meaning |
|---|---|
| Asset | Something valuable that we want to protect |
| Threat | Something bad that could happen |
| Attacker profile | A description of who the attacker is and what they can do |
| Post-compromise | After the attacker has already gained access |
| Indicator | A sign that something might be wrong. Not proof. |
| False positive | A harmless action that was wrongly flagged as suspicious |
| False negative | A real attack that was not detected |
| Persistence | Ways an attacker stays on a system after a reboot |
| C2 (command and control) | The attacker's remote server that sends orders to compromised machines |
| MITRE ATT&CK | A public catalogue of attacker tactics and techniques, used worldwide to describe attacks |
| Allowlist | A list of things that are expected and therefore not flagged |
