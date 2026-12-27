"""Tests for agent.collector.schema and collector helpers (schema_version 1).

Four required cases: valid passes, missing field fails, wrong type
fails, unknown schema_version fails.  Plus loader-line validation for
all four event types, the ISO-8601-Z timestamp rule, and the
file.access / network.family decoding helpers.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from agent.collector.collector import decode_access, enrich_file_delete, enrich_net
from agent.collector.schema import (
    LOADER_ADAPTER,
    FileDeleteEvent,
    FileOpenEvent,
    NetConnectEvent,
    ProcessExecEvent,
)


def valid_event() -> dict[str, object]:
    return {
        "schema_version": 1,
        "event_id": "5a1d0c7e-6e57-4a0b-9f0a-1f2f3c4d5e6f",
        "timestamp": "2026-12-26T10:30:05.123Z",
        "host": {"name": "linuxguard-vm"},
        "event": {
            "category": "process",
            "action": "process_exec",
            "outcome": "success",
        },
        "process": {
            "pid": 3110,
            "ppid": 3100,
            "name": "python3",
            "executable": "/usr/bin/python3",
            "parent": {"name": "bash"},
        },
        "user": {"id": 1000},
    }


def test_valid_event_passes() -> None:
    event = ProcessExecEvent.model_validate(valid_event())
    assert event.schema_version == 1
    assert event.process.pid == 3110
    assert event.process.executable == "/usr/bin/python3"
    assert event.user.id == 1000


def test_missing_field_fails() -> None:
    payload = valid_event()
    del payload["timestamp"]
    with pytest.raises(ValidationError):
        ProcessExecEvent.model_validate(payload)


def test_wrong_type_fails() -> None:
    payload = valid_event()
    process = dict(payload["process"])  # type: ignore[arg-type]
    process["pid"] = "not-an-int"
    payload["process"] = process
    with pytest.raises(ValidationError):
        ProcessExecEvent.model_validate(payload)


def test_unknown_schema_version_fails() -> None:
    payload = valid_event()
    payload["schema_version"] = 2
    with pytest.raises(ValidationError):
        ProcessExecEvent.model_validate(payload)


def test_non_uuid_event_id_fails() -> None:
    payload = valid_event()
    payload["event_id"] = "not-a-uuid"
    with pytest.raises(ValidationError):
        ProcessExecEvent.model_validate(payload)


def test_timestamp_must_be_utc_z() -> None:
    payload = valid_event()
    payload["timestamp"] = "2026-12-26T10:30:05.123+00:00"  # no Z suffix
    with pytest.raises(ValidationError):
        ProcessExecEvent.model_validate(payload)


# --- loader lines (discriminated on event_type) -----------------------------

EXEC_LINE = (
    '{"event_type":"process_exec","pid":4145,"ppid":4108,"uid":1000,'
    '"comm":"ls","filename":"/usr/bin/ls","ktime_ns":2937008346478}'
)
FILE_OPEN_LINE = (
    '{"event_type":"file_open","pid":4150,"ppid":4108,"uid":1000,'
    '"comm":"cat","filename":"/home/ubuntu/linuxguard-lab/fake_shadow",'
    '"flags":0,"ktime_ns":2937008346478}'
)
FILE_DELETE_LINE = (
    '{"event_type":"file_delete","pid":4160,"ppid":4108,"uid":1000,'
    '"comm":"rm","filename":"/home/ubuntu/linuxguard-lab/test.txt",'
    '"ktime_ns":2937008346478}'
)
NET_LINE = (
    '{"event_type":"net_connect","pid":4170,"ppid":4108,"uid":1000,'
    '"comm":"curl","af":2,"ip":"127.0.0.1","port":8080,'
    '"ktime_ns":2937008346478}'
)


def test_loader_exec_line_passes() -> None:
    raw = LOADER_ADAPTER.validate_json(EXEC_LINE)
    assert raw.event_type == "process_exec"
    assert raw.comm == "ls"
    assert raw.ktime_ns == 2937008346478


def test_loader_exec_line_parent_comm() -> None:
    # New loader lines carry the parent comm captured at event time.
    raw = LOADER_ADAPTER.validate_json(
        '{"event_type":"process_exec","pid":9,"ppid":4,"uid":1000,'
        '"comm":"sh","parent_comm":"python3","filename":"/bin/sh","ktime_ns":1}'
    )
    assert raw.parent_comm == "python3"


def test_loader_line_without_parent_comm_defaults_empty() -> None:
    # Lines from an older loader still parse; parent_comm falls back to /proc.
    raw = LOADER_ADAPTER.validate_json(EXEC_LINE)
    assert raw.parent_comm == ""


def test_enrich_prefers_event_time_parent_comm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent.collector import collector as coll

    monkeypatch.setattr(coll, "read_proc_comm", lambda pid: "from-proc")
    raw = LOADER_ADAPTER.validate_json(
        '{"event_type":"process_exec","pid":9,"ppid":4,"uid":1000,'
        '"comm":"sh","parent_comm":"python3","filename":"/bin/sh","ktime_ns":1}'
    )
    event = coll.enrich_exec(raw, offset=0.0, host="linuxguard-vm")
    assert event.process.parent is not None
    assert event.process.parent.name == "python3"


def test_enrich_falls_back_to_proc_without_parent_comm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent.collector import collector as coll

    monkeypatch.setattr(coll, "read_proc_comm", lambda pid: "from-proc")
    raw = LOADER_ADAPTER.validate_json(
        '{"event_type":"process_exec","pid":9,"ppid":4,"uid":1000,'
        '"comm":"sh","filename":"/bin/sh","ktime_ns":1}'
    )
    event = coll.enrich_exec(raw, offset=0.0, host="linuxguard-vm")
    assert event.process.parent is not None
    assert event.process.parent.name == "from-proc"


def test_loader_file_open_line_passes() -> None:
    raw = LOADER_ADAPTER.validate_json(FILE_OPEN_LINE)
    assert raw.event_type == "file_open"
    assert raw.flags == 0
    assert raw.filename.endswith("fake_shadow")


def test_loader_file_delete_line_passes() -> None:
    raw = LOADER_ADAPTER.validate_json(FILE_DELETE_LINE)
    assert raw.event_type == "file_delete"
    assert raw.comm == "rm"


def test_loader_net_line_passes() -> None:
    raw = LOADER_ADAPTER.validate_json(NET_LINE)
    assert raw.event_type == "net_connect"
    assert raw.ip == "127.0.0.1"
    assert raw.port == 8080


def test_loader_line_rejects_unknown_event_type() -> None:
    with pytest.raises(ValidationError):
        LOADER_ADAPTER.validate_json(
            '{"event_type":"file_write","pid":1,"ppid":0,"uid":0,'
            '"comm":"x","filename":"/x","ktime_ns":1}'
        )


def test_loader_line_rejects_missing_field() -> None:
    with pytest.raises(ValidationError):
        LOADER_ADAPTER.validate_json(
            '{"event_type":"process_exec","pid":1,"ppid":0,"comm":"x","filename":"/x","ktime_ns":1}'
        )


def test_loader_file_open_rejects_missing_flags() -> None:
    with pytest.raises(ValidationError):
        LOADER_ADAPTER.validate_json(
            '{"event_type":"file_open","pid":1,"ppid":0,"uid":0,'
            '"comm":"x","filename":"/x","ktime_ns":1}'
        )


def test_loader_net_rejects_port_out_of_range() -> None:
    with pytest.raises(ValidationError):
        LOADER_ADAPTER.validate_json(
            '{"event_type":"net_connect","pid":1,"ppid":0,"uid":0,'
            '"comm":"x","af":2,"ip":"127.0.0.1","port":70000,"ktime_ns":1}'
        )


# --- final file/network events ----------------------------------------------


def valid_file_open() -> dict[str, object]:
    return {
        "schema_version": 1,
        "event_id": "9b7e6a52-2b6c-4a3e-8d63-0a9d3c1e7f10",
        "timestamp": "2026-12-26T10:31:12.480Z",
        "host": {"name": "linuxguard-vm"},
        "event": {
            "category": "file",
            "action": "file_open",
            "outcome": "unknown",
        },
        "process": {"pid": 3201, "ppid": 3110, "name": "cat"},
        "user": {"id": 1000},
        "file": {
            "path": "/home/ubuntu/linuxguard-lab/fake_shadow",
            "flags": 0,
            "access": "read",
        },
    }


def test_valid_file_open_passes() -> None:
    event = FileOpenEvent.model_validate(valid_file_open())
    assert event.event.outcome == "unknown"
    assert event.file.access == "read"
    assert event.file.path.endswith("fake_shadow")


def test_file_open_wrong_outcome_fails() -> None:
    payload = valid_file_open()
    event_info = dict(payload["event"])  # type: ignore[arg-type]
    event_info["outcome"] = "success"  # syscall entry: not known
    payload["event"] = event_info
    with pytest.raises(ValidationError):
        FileOpenEvent.model_validate(payload)


def test_file_delete_sample_passes() -> None:
    payload = valid_file_open()
    payload["event"] = {
        "category": "file",
        "action": "file_delete",
        "outcome": "unknown",
    }
    payload["file"] = {"path": "/home/ubuntu/linuxguard-lab/test.txt"}
    event = FileDeleteEvent.model_validate(payload)
    assert event.file.path.endswith("test.txt")
    assert event.file.flags is None
    assert event.file.access is None


def test_net_connect_sample_passes() -> None:
    payload = valid_file_open()
    payload["event"] = {
        "category": "network",
        "action": "net_connect",
        "outcome": "unknown",
    }
    del payload["file"]
    payload["destination"] = {"ip": "127.0.0.1", "port": 4444}
    payload["network"] = {"family": "ipv4"}
    event = NetConnectEvent.model_validate(payload)
    assert event.destination.port == 4444
    assert event.network.family == "ipv4"
    assert event.network.transport is None


def test_net_connect_rejects_bad_family() -> None:
    payload = valid_file_open()
    payload["event"] = {
        "category": "network",
        "action": "net_connect",
        "outcome": "unknown",
    }
    del payload["file"]
    payload["destination"] = {"ip": "::1", "port": 4444}
    payload["network"] = {"family": "ipv7"}
    with pytest.raises(ValidationError):
        NetConnectEvent.model_validate(payload)


# --- collector helpers ------------------------------------------------------


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (0, "read"),  # O_RDONLY
        (1, "write"),  # O_WRONLY
        (2, "read_write"),  # O_RDWR
        (578, "read_write"),  # O_RDWR|O_CREAT|O_TRUNC (2|64|512)
        (65, "write"),  # O_WRONLY|O_CREAT (1|64)
    ],
)
def test_decode_access(flags: int, expected: str) -> None:
    assert decode_access(flags) == expected


def test_decode_access_rejects_mode_3() -> None:
    with pytest.raises(ValueError):
        decode_access(3)


def test_enrich_file_delete_outcome_unknown() -> None:
    raw = LOADER_ADAPTER.validate_json(FILE_DELETE_LINE)
    assert raw.event_type == "file_delete"
    event = enrich_file_delete(raw, offset=0.0, host="linuxguard-vm")
    assert event.event.outcome == "unknown"
    assert event.process.name == "rm"


def test_enrich_net_maps_family() -> None:
    raw = LOADER_ADAPTER.validate_json(NET_LINE)
    assert raw.event_type == "net_connect"
    event = enrich_net(raw, offset=0.0, host="linuxguard-vm")
    assert event.network.family == "ipv4"
    assert event.destination.ip == "127.0.0.1"
