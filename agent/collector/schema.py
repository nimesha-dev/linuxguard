"""Pydantic models for LinuxGuard event schema_version 1.

Two layers:

* ``LoaderEvent`` — the raw JSON line printed by the C loader
  (``agent/loader/linuxguard_loader.c``).  Field names and types must
  match that program exactly.
* ``ProcessExecEvent`` — the enriched, validated event that matches
  ``docs/event-schema.md`` (common fields + process_exec specifics).

Unknown ``schema_version`` values fail validation via ``Literal[1]``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

# --- loader line (raw) -----------------------------------------------------


class LoaderEvent(BaseModel):
    """One line as printed by linuxguard-loader."""

    event_type: Literal["process_exec"]
    pid: int
    ppid: int
    uid: int
    comm: str
    filename: str
    ktime_ns: int = Field(ge=0)


# --- final enriched event (docs/event-schema.md) ---------------------------


class Host(BaseModel):
    name: str


class EventInfo(BaseModel):
    category: Literal["process", "file", "network"]
    action: Literal["process_exec", "file_open", "file_delete", "net_connect"]
    outcome: Literal["unknown", "success", "failure"]


class Parent(BaseModel):
    name: str | None = None


class Process(BaseModel):
    pid: int
    ppid: int
    name: str
    executable: str | None = None
    parent: Parent | None = None


class User(BaseModel):
    id: int


class ProcessExecEvent(BaseModel):
    """Full process_exec event as emitted by agent/collector/collector.py."""

    schema_version: Literal[1]
    event_id: str
    timestamp: str
    host: Host
    event: EventInfo
    process: Process
    user: User

    @field_validator("event_id")
    @classmethod
    def _event_id_is_uuid(cls, v: str) -> str:
        UUID(v)  # raises ValueError -> ValidationError on bad input
        return v

    @field_validator("timestamp")
    @classmethod
    def _timestamp_is_iso_utc(cls, v: str) -> str:
        # ISO 8601 UTC, e.g. 2026-12-26T10:30:05.123Z
        if not v.endswith("Z"):
            raise ValueError("timestamp must be UTC with a trailing Z")
        datetime.fromisoformat(v[:-1] + "+00:00")
        return v
