# Network monitoring (Phase 5)

| | |
|---|---|
| **Author** | Nimesha Dilrukshi |
| **Phase** | 5 (file and network monitoring) |
| **Status** | Complete — real outputs recorded, screenshots TODO |
| **Last updated** | 2026-12-26 |

`net_connect` events for IPv4 and IPv6 from the `connect` syscall
entry point, shipped through the same multi-program loader as the
process and file events.

```
sys_enter_connect                                        (kernel)
        │  struct linuxguard_event  (AF_INET/AF_INET6 only)
        ▼
BPF ring buffer "events"          agent/ebpf/net_monitor.bpf.c
        │  + "stats" map (dropped counter)
        ▼
linuxguard-loader (libbpf, root)  agent/loader/linuxguard_loader.c
        │  inet_ntop (raw bytes -> IP string), ntohs (port to host order)
        ▼
collector (pydantic v2)           agent/collector/collector.py
        │  + destination.ip/port, network.family ("ipv4"/"ipv6"),
        │    event.outcome = "unknown"
        ▼
stdout / --server-url stub (Phase 7)
```

All commands below were run in the Multipass VM `linuxguard-vm`
(kernel `6.8.0-155-generic`).

## Tracepoint format (read from the VM first)

`/sys/kernel/debug/tracing/events/syscalls/sys_enter_connect/format`
(ID 1555):

```text
	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
	field:int fd;	offset:16;	size:8;	signed:0;
	field:struct sockaddr * uservaddr;	offset:24;	size:8;	signed:0;
	field:int addrlen;	offset:32;	size:8;	signed:0;
```

The tracepoint only gives a **pointer** to the `sockaddr` in user
memory. The BPF program reads it in three fixed-offset steps
(transcribed from `/usr/include/linux/in.h` and `in6.h` layouts):

```text
sockaddr_in  (16 B): family u16@0, port u16@2 (network byte order), addr 4 B@4
sockaddr_in6 (28 B): family u16@0, port u16@2 (network byte order), addr 16 B@8
```

Steps, all with `bpf_probe_read_user`:

1. read `family` at `+0`; keep only `AF_INET` (2) and `AF_INET6` (10) —
   everything else (e.g. `AF_UNIX`) is dropped in the kernel, matching
   schema section 5.4 ("other families are ignored in version 1").
2. reserve a `struct linuxguard_event` on the ring buffer.
3. read `port` (big-endian `u16`) at `+2`, then the address at `+4`
   (IPv4, 4 bytes) or `+8` (IPv6, 16 bytes).

`AF_INET`/`AF_INET6` are not defined in this kernel's `vmlinux.h`, so
`common.h` defines `LG_AF_INET 2` / `LG_AF_INET6 10` (values from
`<linux/socket.h>`, stable ABI).

## What is *not* collected

* **`network.transport`** — the schema allows `tcp`/`udp` "when known".
  At syscall entry we only have the fd number; mapping fd → socket type
  would need a `bpf_map` populated by a `socket` hook or a
  `bpf_probe_read` of kernel structs. The field is omitted
  (`exclude_none` drops it) and left for a later phase.
* **Non-`connect` traffic** — listening sockets (`bind`/`accept`) and
  one-shot sends (`sendto` without `connect`) produce no event. Phase 5
  covers outbound connect attempts only.
* **DNS details** — `getaddrinfo` results are not resolved; we record
  the IP the process actually connects to.

## Build

Same `make -C agent` as the file monitor — `net_monitor.bpf.o` is one
of the three objects (real clean-build output is in
`docs/file-monitoring.md`).

## Run

```bash
cd ~/linuxguard
python -m agent.collector.collector
```

While attached, `bpftool prog show` shows the program:

```text
152: tracepoint  name handle_net_connect  tag 8fff06f4a4039e38  gpl
	loaded_at 2026-12-26T02:56:21+0530  uid 0
```

## Real events

Test sequence: `python3 -m http.server 8080 --bind 127.0.0.1` (IPv4
loopback only), then `curl http://127.0.0.1:8080/` and
`curl -6 "http://[::1]:8080/"`. Excerpts of the actual stdout:

```json
{"schema_version":1,"event_id":"a5805282-40f2-4f4a-85af-067b315171c5","timestamp":"2026-12-25T21:25:45.686Z","host":{"name":"linuxguard-vm"},"event":{"category":"network","action":"net_connect","outcome":"unknown"},"process":{"pid":9869,"ppid":9853,"name":"curl","parent":{"name":"bash"}},"user":{"id":1000},"destination":{"ip":"127.0.0.1","port":8080},"network":{"family":"ipv4"}}
{"schema_version":1,"event_id":"d49dfea7-f58e-40e9-978d-37b8ef185874","timestamp":"2026-12-25T21:25:45.709Z","host":{"name":"linuxguard-vm"},"event":{"category":"network","action":"net_connect","outcome":"unknown"},"process":{"pid":9871,"ppid":9853,"name":"curl","parent":{"name":"bash"}},"user":{"id":1000},"destination":{"ip":"::1","port":8080},"network":{"family":"ipv6"}}
```

Checks against the real data:

* **IPv4**: `curl` → `127.0.0.1:8080`, `family: "ipv4"`. The server
  bound `--bind 127.0.0.1`, so this connect succeeded.
* **IPv6**: `curl -6` → `::1:8080`, `family: "ipv6"`. The server was
  IPv4-only, so this connect was **refused** — yet the event exists
  with `outcome: "unknown"`. That is exactly why syscall-*entry* hooks
  cannot claim `"failure"`: we record the attempt, not the result.
  (`curl` itself printed `ipv6 curl failed` in the test script.)
* `network.transport` is absent from both lines (see above).
* Zero drops: `linuxguard-loader: stats dropped: exec=0 file=0 net=0`.

## Offline mode (`--stdin`)

Synthetic line, no root needed:

```bash
printf '%s\n' \
  '{"event_type":"net_connect","pid":42,"ppid":41,"uid":1000,"comm":"python3","af":10,"ip":"::1","port":4444,"ktime_ns":1000000000}' \
  | python -m agent.collector.collector --stdin
```

Real output (same line, enriched — `af: 10` mapped to `ipv6`):

```json
{"schema_version":1,"event_id":"f21fd820-2b03-4602-ae0b-9596b1aabd36","timestamp":"2026-12-24T18:56:49.398Z","host":{"name":"linuxguard-vm"},"event":{"category":"network","action":"net_connect","outcome":"unknown"},"process":{"pid":42,"ppid":41,"name":"python3","parent":{"name":"irq/9-acpi"}},"user":{"id":1000},"destination":{"ip":"::1","port":4444},"network":{"family":"ipv6"}}
```

## Design notes

* **Byte order at the boundary.** The kernel stores `sin_port` in
  network byte order (big-endian). The BPF program ships the raw
  `u16`; the loader converts with `ntohs` so JSON ports are normal
  host-order integers (8080, not 0x901F). IP bytes go out raw and are
  formatted once with `inet_ntop(af, …)` — one place, no half-formatted
  strings in the kernel.
* **`af` travels as an integer** (2/10); the collector maps it to the
  schema strings `ipv4`/`ipv6` (`_FAMILY_BY_AF`), keeping the BPF side
  free of string compares. Unknown families raise a `ValueError` and
  the line is skipped with a stderr warning — they cannot occur today
  because the kernel filter drops them first (defense in depth).
* **Same ring buffer, same loader.** `net_monitor.bpf.o` uses the
  identical `events`/`stats` map names, so the loader's generic loop
  attaches it with no net-specific code paths beyond the JSON switch.
* **Loopback counts.** `127.0.0.1` and `::1` are recorded like any
  other destination — useful for tests, and a real detection would
  filter them in the rule layer (Phase 6), not the collection layer.

## Tests

```bash
make check
```

`tests/test_schema.py` covers: `net_connect` loader line (port range
0–65535 enforced), final `NetConnectEvent` sample, rejection of an
unknown `network.family`, and `enrich_net` mapping `af=2 → "ipv4"`.

## Screenshots

TODO (user): capture terminal screenshots of
1. live collector while `curl` runs against the local HTTP server,
2. `bpftool prog show name handle_net_connect` during a run.
