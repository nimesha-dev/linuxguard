| Item | Value |
|---|---|
| Date and time | 2026-12-27 (UTC) |
| Host machine (model, RAM) | Dell Inspiron 3576, 11 GB RAM |
| VM software and version | Multipass (snap), linuxguard-vm |
| VM settings (CPU cores, RAM, disk) | 2 vCPU / 4 GB RAM / 20 GB disk |
| Ubuntu version | 24.04 LTS |
| Kernel version (uname -r) | 6.8.0-155-generic |
| BTF present (/sys/kernel/btf/vmlinux) | yes (5.9 MB) |
| Python version (agent / server) | agent 3.12 (~/lgvenv) / server in Docker |
| LinuxGuard commit hash | 7b3cf49 |
| Rule files and versions | rules/*.yaml (R1-R5; R2 with cron/anacron allowlist, R4 with exceptions) |
| Workload description | CPU-time pairs: bash time lab/perf-workload.sh 250 x3 with agent, x3 without (steal-immune user+sys seconds) |
| Number of repeated runs | 3 + 3 |
