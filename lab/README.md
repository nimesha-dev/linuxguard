# LinuxGuard attack-simulation lab (Phase 6)

Harmless scripts that simulate the five threat-model scenarios S1 to
S5. They only **observe-and-record**: nothing is blocked, nothing
leaves the machine, and no real credentials are touched.

| Script | Scenario | Rule expected | Safety |
|---|---|---|---|
| `s1_tmp_exec.sh` | S1: run a copied binary from `/tmp` | R1 (Medium) | Copies `/bin/true`, runs it, removes it |
| `s2_shell_from_service.py` | S2: a "service" (python3) starts a shell | R2 (High) | `sh -c true` via `subprocess` |
| `s3_decoy.sh` | S3a: read the decoy `fake_shadow` | R3 (High) | Decoy file only, inside the lab folder |
| `s3_real_denied.sh` | S3b: attempt to read real `/etc/shadow` | R3 (High) | Run as **non-root**; `Permission denied` is expected and proves attempts are caught |
| `s4_unusual_connect.sh` | S4: connection outside the port allowlist | R4 (Medium) | `127.0.0.1:4444` loopback only |
| `s5_chain.sh` | S5: R1 + R3 + R4 in one tree within 60 s | R1, R3, R4, then R5 (Critical) | Combines the safe actions above |

Run them while the live pipeline is up (repo root, two terminals):

```bash
# terminal A
python -m agent.collector.collector | python -m server.detection > /tmp/alerts.ndjson

# terminal B
bash lab/s1_tmp_exec.sh
```

Expected alert lines appear on stdout of terminal A (also captured in
`/tmp/alerts.ndjson`). Real outputs from the recorded run are in
`docs/detection-rules.md`.
