# Running the agent (collector → server)

How I run the LinuxGuard agent in `linuxguard-vm` so it sends events
to the server on the host, and how I stop it safely. Everything below
was executed for real on 2026-12-27 (Phase 7 E2E).

## Prerequisites

| | |
|---|---|
| Server running on the host | `docker compose up -d --build` from the repo root (needs `.env` with `API_TOKEN`) |
| Agent venv in the VM | `~/lgvenv` with `agent/requirements.txt` installed (`pydantic`, `requests`) |
| Repo in the VM | `~/linuxguard` (synced with the host's `main`) |
| Loader built in the VM | `make -C agent` → `agent/loader/linuxguard-loader` |

Install the agent dependencies inside the VM if `requests` is missing
(this was the actual E2E bug — the collector crashed with
`ModuleNotFoundError: No module named 'requests'` on its first POST):

```bash
multipass exec linuxguard-vm -- bash -lc \
  '~/lgvenv/bin/pip install -r ~/linuxguard/agent/requirements.txt'
```

## Start the collector

Exact command that ran in the Phase 7 E2E (from the **host**; the
token is the same `API_TOKEN` as in the host's `.env`):

```bash
TOKEN=$(grep '^API_TOKEN=' .env | cut -d= -f2)
multipass exec linuxguard-vm -- bash -lc "
  cd ~/linuxguard;
  API_TOKEN=$TOKEN PYTHONPATH=\$PWD \
  nohup ~/lgvenv/bin/python -u -m agent.collector.collector \
    --server-url http://10.97.0.1:8000 \
    > /tmp/collector.out 2> /tmp/collector.err &
  echo \$! > /tmp/collector.pid"
```

Notes:

* `PYTHONPATH=$PWD` so `python -m agent.collector.collector` resolves
  the `agent` package from the repo root (no `pip install -e` needed).
* `-u` = unbuffered stdout; each enriched event is also printed with
  `flush=True`, so `tail -f /tmp/collector.out` shows events live.
* The separator before `nohup` must be `;` (not `&&`): with
  `cd ... && cmd &` the shell backgrounds the **whole** `cd && cmd`
  list and `$!` captures the wrapper subshell, not Python.
* `--server-url` enables batching: events POST to `<url>/events` with
  `Authorization: Bearer $API_TOKEN`, flush at 50 events **or** once
  the 1 s interval elapses (the collector's idle loop calls
  `flush_if_due()` every 0.5 s, so sparse event streams still send
  within ~1–2 s).
* If `API_TOKEN` is empty the collector warns on stderr that the
  server will reject events with 401.

Check it is alive and receiving:

```bash
multipass exec linuxguard-vm -- bash -lc \
  'ps -p $(cat /tmp/collector.pid) -o pid,cmd --no-headers; tail -3 /tmp/collector.err'
```

## Trigger a scenario and see the alert

```bash
# S1: program executed from /tmp  -> expect R1 Medium
multipass exec linuxguard-vm -- bash -lc 'bash ~/linuxguard/lab/s1_tmp_exec.sh'
```

While the collector is **still running**, from the host:

```bash
TOKEN=$(grep '^API_TOKEN=' .env | cut -d= -f2)
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/statistics
curl -s -H "Authorization: Bearer $TOKEN" 'http://localhost:8000/events?limit=6'
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8000/alerts
```

### Real output (2026-12-27, abbreviated)

`GET /statistics`:

```json
{"events_total":215,"events_by_action":{"process_exec":176,"net_connect":33,"file_open":6},"alerts_total":28,"alerts_by_severity":{"medium":28},"alerts_by_status":{"new":28},"hosts":["linuxguard-vm"],"last_event_at":"2026-12-27T02:17:13.319000Z"}
```

The S1 alert from `GET /alerts` (one of 28; see FP note below):

```json
{
  "alert_id": "LG-000013",
  "rule_id": "R1",
  "severity": "medium",
  "status": "new",
  "description": "Process 'lg_test' (PID 16193) executed '/tmp/lg_test' from a temporary directory as user 1000.",
  "process": {"pid": 16193, "ppid": 16191, "name": "lg_test", "executable": "/tmp/lg_test", "user_id": 1000},
  "related_event_ids": ["cf18549e-09c2-42ec-b3c5-bf278079d8fc"]
}
```

Update it (the dashboard Investigation page does the same PATCH):

```bash
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"status":"investigating"}' \
  http://localhost:8000/alerts/LG-000013/status
# -> "status": "investigating"
```

Dashboard: <http://localhost:8501> (HTTP 200 verified).

### Known false positive in this run

27 of the 28 alerts were **R4 fired by the collector itself** — each
batch POST goes to `10.97.0.1:8000`, outside the port allowlist, and
the eBPF hook correctly sees it. **Fixed before Phase 8** with a
narrow `exceptions:` block in `rules/r4.yml` (only
`python`/`python3`/`linuxguard-loader` → port 8000 exempt; the port
allowlist unchanged) — see `docs/detection-rules.md`.

## Stop the collector safely

Stop **by PID**, never with `pkill -f <pattern>` — the pattern also
matches the outer `bash -lc` wrapper that multipass exec spawns (this
bit us in Phase 6):

```bash
multipass exec linuxguard-vm -- bash -lc \
  'kill $(cat /tmp/collector.pid); sleep 1;
   ps -p $(cat /tmp/collector.pid) >/dev/null && echo "still alive" || echo "collector stopped"'
# -> collector stopped (PID 16079)
```

`SIGTERM` makes the collector flush any pending batch, terminate its
loader child and exit. Verify no strays afterwards:

```bash
multipass exec linuxguard-vm -- bash -lc \
  'pgrep -af "linuxguard-loader|collector" | grep -v pgrep || echo "no stray processes"'
```

## `/tmp` execution note (S1)

In `linuxguard-vm`, `/tmp` is **not** a separate mount — it is part
of the root ext4 filesystem, whose options do **not** include
`noexec`. Verified: `cp /bin/true /tmp/lg_exec_test &&
/tmp/lg_exec_test` runs fine. If a future VM shows `noexec` on
`/tmp`, remount with `sudo mount -o remount,exec /tmp` before S1
(also recorded in `docs/test-plan.md`).
