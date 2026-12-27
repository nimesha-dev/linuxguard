"""LinuxGuard collector: consume loader JSON lines, enrich, validate, emit.

Modes:
  * default  — spawn ``sudo -n agent/loader/linuxguard-loader`` and read
    its stdout (one JSON object per line).
  * --stdin  — read the same lines from stdin (pipe from the loader or
    from a recorded file).

For each line the collector enriches it into the matching schema_version 1
event (``ProcessExecEvent``, ``FileOpenEvent``, ``FileDeleteEvent`` or
``NetConnectEvent``): UUID event_id, wall-clock timestamp derived from
kernel ``ktime_ns`` + boot offset, host name from /etc/hostname,
outcome ``success`` for exec / ``unknown`` for syscall-entry hooks,
best-effort parent name from /proc, ``file.access`` decoded from the
lowest two bits of the open flags, ``network.family`` mapped from the
raw address family.

Validated events are printed to stdout as one JSON object per line
(null optional fields omitted).  With ``--server-url`` they are
additionally batched (50 events or 1 s, whichever first) and POSTed
with a Bearer token (API_TOKEN env var) — the Phase 7 ingestion stub.

Run from the repository root:
    python -m agent.collector.collector --stdin < events.ndjson
    python -m agent.collector.collector
"""

from __future__ import annotations

import json
import select
import signal
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from agent.collector.schema import (
    LOADER_ADAPTER,
    EventBase,
    FileDeleteEvent,
    FileOpenEvent,
    LoaderExecEvent,
    LoaderFileDeleteEvent,
    LoaderFileOpenEvent,
    LoaderNetEvent,
    NetConnectEvent,
    ProcessExecEvent,
)

AnyLoaderRaw = LoaderExecEvent | LoaderFileOpenEvent | LoaderFileDeleteEvent | LoaderNetEvent
AnyFinalEvent = ProcessExecEvent | FileOpenEvent | FileDeleteEvent | NetConnectEvent

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOADER = REPO_ROOT / "agent" / "loader" / "linuxguard-loader"
HOSTNAME_FILE = Path("/etc/hostname")

BATCH_SIZE = 50
BATCH_INTERVAL_S = 1.0
POST_RETRIES = 3
POST_BACKOFF_S = 0.5
SELECT_TIMEOUT_S = 0.5

# open(2) access mode = flags & O_ACCMODE (3): 0 read, 1 write, 2 read_write.
# Value 3 is invalid and rejected (see decode_access).
_ACCESS_BY_MODE: dict[int, Literal["read", "write", "read_write"]] = {
    0: "read",
    1: "write",
    2: "read_write",
}

# socket(2) families recorded by the kernel side (schema section 5.4).
_FAMILY_BY_AF: dict[int, Literal["ipv4", "ipv6"]] = {2: "ipv4", 10: "ipv6"}

exiting = False


def _handle_signal(signum: int, frame: object) -> None:
    del signum, frame
    global exiting
    exiting = True


def boot_offset() -> float:
    """Wall-clock seconds at the CLOCK_BOOTTIME epoch (collector start).

    timestamp = offset + ktime_ns / 1e9.  On this VM (no suspend) the
    boottime and monotonic epochs coincide; both are captured together
    so NTP steps do not skew relative ordering.
    """
    boot = time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.time() - boot


def read_hostname() -> str:
    try:
        return HOSTNAME_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        import socket

        return socket.gethostname()


def read_proc_comm(pid: int) -> str | None:
    """Best-effort parent process name from /proc/<pid>/comm."""
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
    except OSError:
        return None


def to_iso_utc(epoch_s: float) -> str:
    dt = datetime.fromtimestamp(epoch_s, tz=UTC)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def decode_access(flags: int) -> Literal["read", "write", "read_write"]:
    """Decode file.access from the lowest two bits of open flags.

    Returns ``"read"`` (0), ``"write"`` (1) or ``"read_write"`` (2);
    raises ``ValueError`` for the invalid access mode 3.
    """
    mode = flags & 0o3
    access = _ACCESS_BY_MODE.get(mode)
    if access is None:
        raise ValueError(f"invalid access mode {mode} in flags {flags}")
    return access


def _common(raw: AnyLoaderRaw, offset: float, host: str) -> dict[str, object]:
    """Fields shared by every enriched event (schema section 3)."""
    return {
        "schema_version": 1,
        "event_id": str(uuid.uuid4()),
        "timestamp": to_iso_utc(offset + raw.ktime_ns / 1e9),
        "host": {"name": host},
        "user": {"id": raw.uid},
    }


def _process(raw: AnyLoaderRaw) -> dict[str, object]:
    """process block shared by every enriched event (no executable).

    ``parent_comm`` was captured by the kernel at event time, so a parent
    that exits before the collector drains the ring buffer still gets a
    name. ``/proc`` is only a fallback for loader lines without the field.
    """
    name = raw.parent_comm or read_proc_comm(raw.ppid)
    return {
        "pid": raw.pid,
        "ppid": raw.ppid,
        "name": raw.comm,
        "parent": ({"name": name} if name else None),
    }


def enrich_exec(raw: LoaderExecEvent, offset: float, host: str) -> ProcessExecEvent:
    """process_exec loader line -> validated ProcessExecEvent."""
    return ProcessExecEvent(
        **_common(raw, offset, host),
        event={"category": "process", "action": "process_exec", "outcome": "success"},
        process={**_process(raw), "executable": raw.filename},
    )


def enrich_file_open(raw: LoaderFileOpenEvent, offset: float, host: str) -> FileOpenEvent:
    """file_open loader line -> validated FileOpenEvent (outcome unknown)."""
    return FileOpenEvent(
        **_common(raw, offset, host),
        process=_process(raw),
        event={"category": "file", "action": "file_open", "outcome": "unknown"},
        file={
            "path": raw.filename,
            "flags": raw.flags,
            "access": decode_access(raw.flags),
        },
    )


def enrich_file_delete(raw: LoaderFileDeleteEvent, offset: float, host: str) -> FileDeleteEvent:
    """file_delete loader line -> validated FileDeleteEvent (outcome unknown)."""
    return FileDeleteEvent(
        **_common(raw, offset, host),
        process=_process(raw),
        event={"category": "file", "action": "file_delete", "outcome": "unknown"},
        file={"path": raw.filename},
    )


def enrich_net(raw: LoaderNetEvent, offset: float, host: str) -> NetConnectEvent:
    """net_connect loader line -> validated NetConnectEvent (outcome unknown)."""
    family = _FAMILY_BY_AF.get(raw.af)
    if family is None:
        raise ValueError(f"unsupported address family {raw.af}")
    return NetConnectEvent(
        **_common(raw, offset, host),
        process=_process(raw),
        event={"category": "network", "action": "net_connect", "outcome": "unknown"},
        destination={"ip": raw.ip, "port": raw.port},
        network={"family": family},
    )


class EventSender:
    """Phase 7 ingestion stub: batch and POST to POST_URL/events."""

    def __init__(self, base_url: str, token: str | None) -> None:
        self.url = base_url.rstrip("/") + "/events"
        self.token = token
        self._batch: list[dict[str, object]] = []
        self._last_flush = time.monotonic()

    def add(self, event: EventBase) -> None:
        self._batch.append(event.model_dump(mode="json", exclude_none=True))
        if (
            len(self._batch) >= BATCH_SIZE
            or time.monotonic() - self._last_flush >= BATCH_INTERVAL_S
        ):
            self.flush()

    def flush_if_due(self) -> None:
        """Flush a partial batch once the interval has elapsed.

        Called from the collector's idle loop (every SELECT_TIMEOUT_S)
        so that sparse event streams — a single exec followed by
        silence — are still POSTed within ~1-2 s instead of waiting
        for the next event or process exit.
        """
        if self._batch and time.monotonic() - self._last_flush >= BATCH_INTERVAL_S:
            self.flush()

    def flush(self) -> None:
        if not self._batch:
            return
        payload = json.dumps({"events": self._batch}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        import requests

        last_err: Exception | None = None
        for attempt in range(POST_RETRIES):
            try:
                resp = requests.post(self.url, data=payload, headers=headers, timeout=2)
                if resp.ok:
                    self._batch = []
                    self._last_flush = time.monotonic()
                    return
                last_err = RuntimeError(f"HTTP {resp.status_code}: {resp.text[:200]}")
            except requests.RequestException as exc:  # network / timeout
                last_err = exc
            time.sleep(POST_BACKOFF_S * (2**attempt))
        print(
            f"collector: POST {self.url} failed after {POST_RETRIES} tries: {last_err}",
            file=sys.stderr,
        )
        self._batch = []  # drop: Phase 7 will add durable buffering
        self._last_flush = time.monotonic()


def process_line(
    line: str,
    offset: float,
    host: str,
    sender: EventSender | None,
) -> AnyFinalEvent | None:
    line = line.strip()
    if not line:
        return None
    try:
        raw = LOADER_ADAPTER.validate_json(line)
    except Exception as exc:  # noqa: BLE001 - report and continue
        print(f"collector: invalid loader line ({exc}): {line[:200]}", file=sys.stderr)
        return None
    try:
        if isinstance(raw, LoaderExecEvent):
            event: AnyFinalEvent = enrich_exec(raw, offset, host)
        elif isinstance(raw, LoaderFileOpenEvent):
            event = enrich_file_open(raw, offset, host)
        elif isinstance(raw, LoaderFileDeleteEvent):
            event = enrich_file_delete(raw, offset, host)
        else:
            event = enrich_net(raw, offset, host)
    except (ValueError, ValidationError) as exc:
        print(f"collector: cannot enrich loader line ({exc}): {line[:200]}", file=sys.stderr)
        return None
    print(event.model_dump_json(exclude_none=True), flush=True)
    if sender is not None:
        sender.add(event)
    return event


def spawn_loader(loader_path: Path) -> subprocess.Popen[str]:
    if not loader_path.is_file():
        sys.exit(f"collector: loader not found at {loader_path} — build with: make -C agent")
    # Absolute path avoids partial-path issues; sudo -n fails fast without
    # a passwordless sudoers entry (as in linuxguard-vm).
    import shutil

    sudo = shutil.which("sudo") or "/usr/bin/sudo"
    return subprocess.Popen(  # noqa: S603 - fixed argv, trusted binary
        [sudo, "-n", str(loader_path)],
        stdout=subprocess.PIPE,
        stderr=None,  # loader diagnostics go to our stderr
        text=True,
        bufsize=1,
        cwd=str(REPO_ROOT),
    )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    use_stdin = "--stdin" in argv
    server_url: str | None = None
    loader_path = DEFAULT_LOADER
    args = [a for a in argv if a != "--stdin"]
    i = 0
    while i < len(args):
        if args[i] == "--server-url" and i + 1 < len(args):
            server_url = args[i + 1]
            i += 2
        elif args[i] == "--loader" and i + 1 < len(args):
            loader_path = Path(args[i + 1])
            i += 2
        else:
            sys.exit(f"collector: unknown argument: {args[i]}")

    import os

    token = os.environ.get("API_TOKEN")
    if server_url and not token:
        print(
            "collector: warning: --server-url is set but the API_TOKEN "
            "environment variable is empty; the server will reject events (401)",
            file=sys.stderr,
        )
    sender = EventSender(server_url, token) if server_url else None

    offset = boot_offset()
    host = read_hostname()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    proc: subprocess.Popen[str] | None = None
    stream = sys.stdin
    try:
        if not use_stdin:
            proc = spawn_loader(loader_path)
            if proc.stdout is None:
                sys.exit("collector: loader stdout unavailable")
            stream = proc.stdout
        # select() so SIGTERM/SIGINT (which only set `exiting`) are noticed
        # within SELECT_TIMEOUT_S instead of blocking forever in readline().
        while not exiting:
            ready, _, _ = select.select([stream], [], [], SELECT_TIMEOUT_S)
            if not ready:
                # select() timed out: flush batches that became due while
                # no new events arrived (sparse streams, quiet VMs).
                if sender is not None:
                    sender.flush_if_due()
                continue
            line = stream.readline()
            if line == "":  # EOF
                break
            process_line(line, offset, host, sender)
    finally:
        if sender is not None:
            sender.flush()
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
