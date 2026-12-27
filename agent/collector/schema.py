"""Pydantic models for LinuxGuard event schema_version 1.

Two layers:

* ``LoaderEvent`` — the raw JSON line printed by the C loader
  (``agent/loader/linuxguard_loader.c``).  One model per event type,
  discriminated on ``event_type``; field names and types must match
  that program exactly.
* ``ProcessExecEvent`` / ``FileOpenEvent`` / ``FileDeleteEvent`` /
  ``NetConnectEvent`` — the enriched, validated events that match
  ``docs/event-schema.md`` (common fields + per-type extras).

Unknown ``schema_version`` values fail validation via ``Literal[1]``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, Field, TypeAdapter, field_validator

# --- loader line (raw) -----------------------------------------------------


class LoaderExecEvent(BaseModel):
    """One process_exec line as printed by linuxguard-loader."""

    event_type: Literal["process_exec"]
    pid: int
    ppid: int
    uid: int
    comm: str
    parent_comm: str = ""
    filename: str
    ktime_ns: int = Field(ge=0)


class LoaderFileOpenEvent(BaseModel):
    """One file_open line (openat) as printed by linuxguard-loader."""

    event_type: Literal["file_open"]
    pid: int
    ppid: int
    uid: int
    comm: str
    parent_comm: str = ""
    filename: str
    flags: int = Field(ge=0)
    ktime_ns: int = Field(ge=0)


class LoaderFileDeleteEvent(BaseModel):
    """One file_delete line (unlinkat/unlink) as printed by the loader."""

    event_type: Literal["file_delete"]
    pid: int
    ppid: int
    uid: int
    comm: str
    parent_comm: str = ""
    filename: str
    ktime_ns: int = Field(ge=0)


class LoaderNetEvent(BaseModel):
    """One net_connect line as printed by linuxguard-loader.

    ``af`` is the raw address family (2 = AF_INET, 10 = AF_INET6);
    the loader has already formatted ``ip`` and converted the port to
    host byte order.
    """

    event_type: Literal["net_connect"]
    pid: int
    ppid: int
    uid: int
    comm: str
    parent_comm: str = ""
    af: int
    ip: str
    port: int = Field(ge=0, le=65535)
    ktime_ns: int = Field(ge=0)


LoaderEvent = Annotated[
    LoaderExecEvent | LoaderFileOpenEvent | LoaderFileDeleteEvent | LoaderNetEvent,
    Field(discriminator="event_type"),
]
LOADER_ADAPTER: TypeAdapter[LoaderEvent] = TypeAdapter(LoaderEvent)

# --- final enriched event (docs/event-schema.md) ---------------------------


class Host(BaseModel):
    name: str


class EventInfo(BaseModel):
    category: Literal["process", "file", "network"]
    action: Literal["process_exec", "file_open", "file_delete", "net_connect"]
    outcome: Literal["unknown", "success", "failure"]


class ProcessEventInfo(EventInfo):
    category: Literal["process"] = "process"
    action: Literal["process_exec"] = "process_exec"
    outcome: Literal["success"] = "success"


class FileOpenEventInfo(EventInfo):
    category: Literal["file"] = "file"
    action: Literal["file_open"] = "file_open"
    outcome: Literal["unknown"] = "unknown"


class FileDeleteEventInfo(EventInfo):
    category: Literal["file"] = "file"
    action: Literal["file_delete"] = "file_delete"
    outcome: Literal["unknown"] = "unknown"


class NetConnectEventInfo(EventInfo):
    category: Literal["network"] = "network"
    action: Literal["net_connect"] = "net_connect"
    outcome: Literal["unknown"] = "unknown"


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


class File(BaseModel):
    """file.path always; file.flags + file.access only for file_open."""

    path: str
    flags: int | None = None
    access: Literal["read", "write", "read_write"] | None = None


class Destination(BaseModel):
    ip: str
    port: int = Field(ge=0, le=65535)


class Network(BaseModel):
    family: Literal["ipv4", "ipv6"]
    transport: Literal["tcp", "udp"] | None = None


class EventBase(BaseModel):
    """Fields common to every schema_version 1 event (doc section 3)."""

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


class ProcessExecEvent(EventBase):
    """Full process_exec event as emitted by agent/collector/collector.py."""

    event: ProcessEventInfo


class FileOpenEvent(EventBase):
    """Full file_open event (path, raw flags, decoded access)."""

    event: FileOpenEventInfo
    file: File


class FileDeleteEvent(EventBase):
    """Full file_delete event (path only, per doc section 5.3)."""

    event: FileDeleteEventInfo
    file: File


class NetConnectEvent(EventBase):
    """Full net_connect event (destination + family; transport when known)."""

    event: NetConnectEventInfo
    destination: Destination
    network: Network
