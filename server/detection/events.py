"""Parse collector events into typed models (shared by the CLI and the API)."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from agent.collector.schema import (
    FileDeleteEvent,
    FileOpenEvent,
    NetConnectEvent,
    ProcessExecEvent,
)

EVENT_MODELS: dict[str, type[BaseModel]] = {
    "process_exec": ProcessExecEvent,
    "file_open": FileOpenEvent,
    "file_delete": FileDeleteEvent,
    "net_connect": NetConnectEvent,
}


def parse_event_data(data: dict[str, Any]) -> BaseModel:
    """Validate one already-decoded event object by its ``event.action``."""
    action = data.get("event", {}).get("action")
    model = EVENT_MODELS.get(action)
    if model is None:
        raise ValueError(f"unknown event.action: {action!r}")
    return model.model_validate(data)


def parse_event(line: str) -> BaseModel:
    """Dispatch one NDJSON collector line to the right event model."""
    return parse_event_data(json.loads(line))
