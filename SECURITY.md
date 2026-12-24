# Security Policy

LinuxGuard is a personal learning and portfolio project. It is not production software, but security problems in the code are still welcome reports.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

1. Use GitHub's private reporting: the **Security** tab of this repository, then **Report a vulnerability** (enable this in the repository settings first).
2. Or email: `YOUR_EMAIL_HERE` (replace before publishing).

Please include what you found, how to reproduce it, and the commit or version.

I will try to acknowledge reports within 7 days. This is a best-effort promise from a single maintainer.

## What is in scope

- Bugs in the agent, API, detection engine, database code or dashboard that could be abused (for example authentication bypass, injection, or unsafe handling of events).
- Secrets accidentally committed to the repository.

## What is not in scope

- The **documented limitations** in [`docs/threat-model.md`](docs/threat-model.md), such as a root attacker stopping the agent or kernel-level evasion. These are known and written down.
- Problems that need an already-compromised monitored host to exploit, unless they affect the server.
- Issues in third-party software (Linux, Docker, PostgreSQL, Python packages). Report those to their own projects.

## Supported versions

Only the latest commit on `main` is supported.

## Safe use

LinuxGuard loads programs into the Linux kernel. Use it in a virtual machine, on systems you own, with the `.env` secrets kept out of Git.
