"""Tests for agent.collector.schema (schema_version 1).

Four required cases: valid passes, missing field fails, wrong type
fails, unknown schema_version fails.  Plus loader-line validation and
the ISO-8601-Z timestamp rule.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from agent.collector.schema import LoaderEvent, ProcessExecEvent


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


def test_valid_loader_line_passes() -> None:
    raw = LoaderEvent.model_validate_json(
        '{"event_type":"process_exec","pid":4145,"ppid":4108,"uid":1000,'
        '"comm":"ls","filename":"/usr/bin/ls","ktime_ns":2937008346478}'
    )
    assert raw.event_type == "process_exec"
    assert raw.comm == "ls"
    assert raw.ktime_ns == 2937008346478


def test_loader_line_rejects_unknown_event_type() -> None:
    with pytest.raises(ValidationError):
        LoaderEvent.model_validate_json(
            '{"event_type":"file_open","pid":1,"ppid":0,"uid":0,'
            '"comm":"x","filename":"/x","ktime_ns":1}'
        )


def test_loader_line_rejects_missing_field() -> None:
    with pytest.raises(ValidationError):
        LoaderEvent.model_validate_json(
            '{"event_type":"process_exec","pid":1,"ppid":0,"comm":"x","filename":"/x","ktime_ns":1}'
        )
