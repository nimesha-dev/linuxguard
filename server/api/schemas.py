"""Pydantic request/response models for the LinuxGuard API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

StatusValue = Literal["new", "investigating", "closed"]


class EventBatch(BaseModel):
    """``POST /events`` body: one batch of collector events (max 500)."""

    events: list[dict[str, Any]] = Field(max_length=500)


class IngestResult(BaseModel):
    """What the server did with a batch."""

    accepted: int
    rejected: int
    alerts: int


class StatusUpdate(BaseModel):
    """``PATCH /alerts/{alert_id}/status`` body."""

    status: StatusValue
    incident_id: int | None = None


class IncidentCreate(BaseModel):
    """``POST /incidents`` body."""

    title: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)


class AlertOut(BaseModel):
    """One alert as the API returns it (engine JSON plus workflow columns)."""

    id: int
    alert_id: str
    timestamp: str
    rule_id: str
    rule_title: str
    severity: str
    attack: list[str]
    description: str
    process: dict[str, Any]
    related_event_ids: list[str]
    recommended_action: str | None
    status: str
    incident_id: int | None


class AlertDetail(AlertOut):
    """Alert plus the raw events it references (for the Investigation page)."""

    related_events: list[dict[str, Any]]


class EventOut(BaseModel):
    """One stored event (the exact JSON the agent sent)."""

    id: int
    event_id: str
    payload: dict[str, Any]


class Statistics(BaseModel):
    """``GET /statistics`` aggregates for the Overview page."""

    events_total: int
    events_by_action: dict[str, int]
    alerts_total: int
    alerts_by_severity: dict[str, int]
    alerts_by_status: dict[str, int]
    hosts: list[str]
    last_event_at: str | None


class RuleOut(BaseModel):
    """One synced rule from the ``rules`` table."""

    rule_id: str
    title: str
    status: str
    severity: str
    severity_reason: str
    attack: list[str]


class IncidentOut(BaseModel):
    """One incident with the alert ids attached to it."""

    id: int
    title: str
    description: str | None
    status: str
    created_at: str
    alert_ids: list[str]
