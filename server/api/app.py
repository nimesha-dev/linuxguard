"""FastAPI application: event ingestion, alerts, statistics, rules, incidents.

The collector POSTs batches to ``/events``; the detection engine runs
in-process (rules loaded from ``rules/*.yml``); PostgreSQL (or SQLite
in tests) stores everything. The Streamlit dashboard talks only to
these endpoints — never to the database directly.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from agent.collector.schema import EventBase
from server.api.auth import require_token
from server.api.schemas import (
    AlertDetail,
    AlertOut,
    EventBatch,
    EventOut,
    IncidentCreate,
    IncidentOut,
    IngestResult,
    RuleOut,
    Statistics,
    StatusUpdate,
)
from server.database.models import AlertRow, Base, EventRow, IncidentRow, RuleRow
from server.database.session import create_session_factory
from server.detection import Alert, DetectionEngine, Rule, load_rules
from server.detection.events import parse_event_data

AuthDep = Annotated[None, Depends(require_token)]


def _db_session(request: Request) -> Iterator[Session]:
    """One DB session per request, taken from the app's session factory."""
    factory: sessionmaker[Session] = request.app.state.session_factory
    session = factory()
    try:
        yield session
    finally:
        session.close()


DbDep = Annotated[Session, Depends(_db_session)]


def _iso(value: datetime | None) -> str | None:
    """Serialize a DB datetime as an ISO 8601 string (UTC when aware)."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat().replace("+00:00", "Z")


def _alert_out(row: AlertRow) -> AlertOut:
    return AlertOut(
        id=row.id,
        alert_id=row.alert_id,
        timestamp=_iso(row.timestamp) or "",
        rule_id=row.rule_id,
        rule_title=row.rule_title,
        severity=row.severity,
        attack=list(row.attack or []),
        description=row.description,
        process=dict(row.process or {}),
        related_event_ids=list(row.related_event_ids or []),
        recommended_action=row.recommended_action,
        status=row.status,
        incident_id=row.incident_id,
    )


def _sync_rules(session: Session, rules: list[Rule]) -> None:
    """Upsert the YAML rules into the ``rules`` table at startup."""
    for rule in rules:
        source: dict[str, Any]
        if rule.correlation is not None:
            source = {"correlation": rule.correlation.model_dump()}
        else:
            source = {
                "event_action": rule.event_action,
                "condition": rule.condition.model_dump() if rule.condition else None,
            }
        row = session.scalar(select(RuleRow).where(RuleRow.rule_id == rule.id))
        if row is None:
            row = RuleRow(rule_id=rule.id)
            session.add(row)
        row.title = rule.title
        row.description = rule.description
        row.status = rule.status
        row.severity = rule.severity
        row.severity_reason = rule.severity_reason
        row.attack = list(rule.attack)
        row.source = source
        row.loaded_at = datetime.now(UTC)
    session.commit()


def _store_event(session: Session, event: EventBase) -> bool:
    """Insert one event row; return False when event_id already exists."""
    exists = session.scalar(select(EventRow.id).where(EventRow.event_id == event.event_id))
    if exists is not None:
        return False
    data = event.model_dump(mode="json", exclude_none=True)
    proc = data["process"]
    session.add(
        EventRow(
            event_id=event.event_id,
            schema_version=str(data["schema_version"]),
            timestamp=datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00")),
            host=data["host"]["name"],
            category=data["event"]["category"],
            action=data["event"]["action"],
            outcome=data["event"].get("outcome"),
            pid=proc.get("pid"),
            ppid=proc.get("ppid"),
            process_name=proc.get("name"),
            user_id=data["user"]["id"],
            payload=data,
        )
    )
    return True


def _store_alert(session: Session, alert: Alert) -> None:
    """Insert one alert row, keeping alert_id unique across restarts."""
    alert_id = alert.alert_id
    taken = session.scalar(select(AlertRow.id).where(AlertRow.alert_id == alert_id))
    if taken is not None:
        alert_id = f"{alert.alert_id}-{uuid4().hex[:8]}"
    data = alert.model_dump(mode="json")
    session.add(
        AlertRow(
            alert_id=alert_id,
            timestamp=datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00")),
            rule_id=data["rule_id"],
            rule_title=data["rule_title"],
            severity=data["severity"],
            attack=data["attack"],
            description=data["description"],
            process=data["process"],
            related_event_ids=data["related_event_ids"],
            recommended_action=data["recommended_action"],
            status=data["status"],
        )
    )


def create_app(
    database_url: str | None = None,
    api_token: str | None = None,
    rules_dir: Path | None = None,
    create_tables: bool = False,
) -> FastAPI:
    """Build the FastAPI app (tests pass their own URL/token; compose uses env)."""
    token = api_token if api_token is not None else os.environ.get("API_TOKEN", "")
    engine, factory = create_session_factory(database_url)
    if create_tables:
        Base.metadata.create_all(engine)
    rules = load_rules(rules_dir)
    detection = DetectionEngine(rules)
    engine_lock = threading.Lock()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> Iterator[None]:
        try:
            with factory() as session:
                _sync_rules(session, rules)
        except Exception as exc:  # pragma: no cover - misconfigured DB
            raise RuntimeError(
                "database not migrated? run: python -m alembic -c alembic.ini upgrade head"
            ) from exc
        app.state.rules = rules
        yield

    app = FastAPI(title="LinuxGuard API", version="0.1.0", lifespan=lifespan)
    app.state.api_token = token
    app.state.detection_engine = detection
    app.state.engine_lock = engine_lock
    app.state.session_factory = factory

    # --- health (no auth: container healthchecks) ------------------------

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # --- ingestion --------------------------------------------------------

    @app.post("/events", response_model=IngestResult)
    def post_events(batch: EventBatch, db: DbDep, _: AuthDep) -> IngestResult:
        accepted = 0
        rejected = 0
        new_alerts: list[Alert] = []
        events: list[EventBase] = []
        for raw in batch.events:
            try:
                event = parse_event_data(raw)
            except (ValidationError, ValueError, TypeError):
                rejected += 1
                continue
            if _store_event(db, event):
                events.append(event)
                accepted += 1
        with engine_lock:
            for event in events:
                for alert in detection.process(event):
                    _store_alert(db, alert)
                    new_alerts.append(alert)
        db.commit()
        return IngestResult(accepted=accepted, rejected=rejected, alerts=len(new_alerts))

    # --- queries ----------------------------------------------------------

    @app.get("/events", response_model=list[EventOut])
    def get_events(
        db: DbDep,
        _: AuthDep,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
        action: str | None = None,
        host: str | None = None,
        pid: int | None = None,
    ) -> list[EventOut]:
        stmt = select(EventRow).order_by(EventRow.id.desc()).limit(limit)
        if action:
            stmt = stmt.where(EventRow.action == action)
        if host:
            stmt = stmt.where(EventRow.host == host)
        if pid is not None:
            stmt = stmt.where(EventRow.pid == pid)
        rows = db.scalars(stmt).all()
        return [EventOut(id=r.id, event_id=r.event_id, payload=dict(r.payload)) for r in rows]

    @app.get("/alerts", response_model=list[AlertOut])
    def get_alerts(
        db: DbDep,
        _: AuthDep,
        limit: Annotated[int, Query(ge=1, le=1000)] = 100,
        severity: str | None = None,
        alert_status: str | None = Query(default=None, alias="status"),
        rule_id: str | None = None,
    ) -> list[AlertOut]:
        stmt = select(AlertRow).order_by(AlertRow.id.desc()).limit(limit)
        if severity:
            stmt = stmt.where(AlertRow.severity == severity)
        if alert_status:
            stmt = stmt.where(AlertRow.status == alert_status)
        if rule_id:
            stmt = stmt.where(AlertRow.rule_id == rule_id)
        return [_alert_out(r) for r in db.scalars(stmt).all()]

    @app.get("/alerts/{alert_id}", response_model=AlertDetail)
    def get_alert(alert_id: str, db: DbDep, _: AuthDep) -> AlertDetail:
        row = db.scalar(select(AlertRow).where(AlertRow.alert_id == alert_id))
        if row is None:
            raise HTTPException(status_code=404, detail="alert not found")
        related: list[dict[str, Any]] = []
        ids = list(row.related_event_ids or [])
        if ids:
            rows = db.scalars(select(EventRow).where(EventRow.event_id.in_(ids)).limit(50)).all()
            related = [dict(r.payload) for r in rows]
        return AlertDetail(**_alert_out(row).model_dump(), related_events=related)

    @app.patch("/alerts/{alert_id}/status", response_model=AlertOut)
    def patch_alert_status(alert_id: str, update: StatusUpdate, db: DbDep, _: AuthDep) -> AlertOut:
        row = db.scalar(select(AlertRow).where(AlertRow.alert_id == alert_id))
        if row is None:
            raise HTTPException(status_code=404, detail="alert not found")
        if update.incident_id is not None:
            incident = db.scalar(select(IncidentRow).where(IncidentRow.id == update.incident_id))
            if incident is None:
                raise HTTPException(status_code=404, detail="incident not found")
        row.status = update.status
        row.incident_id = update.incident_id
        db.commit()
        db.refresh(row)
        return _alert_out(row)

    @app.get("/statistics", response_model=Statistics)
    def get_statistics(db: DbDep, _: AuthDep) -> Statistics:
        events_total = db.scalar(select(func.count(EventRow.id))) or 0
        by_action: dict[str, int] = {}
        if events_total:
            rows = db.execute(select(EventRow.action, func.count()).group_by(EventRow.action)).all()
            by_action = {action: count for action, count in rows}
        alerts_total = db.scalar(select(func.count(AlertRow.id))) or 0
        sev_rows = db.execute(
            select(AlertRow.severity, func.count()).group_by(AlertRow.severity)
        ).all()
        status_rows = db.execute(
            select(AlertRow.status, func.count()).group_by(AlertRow.status)
        ).all()
        hosts = list(db.scalars(select(EventRow.host).distinct()).all())
        last = db.scalar(select(func.max(EventRow.timestamp)))
        return Statistics(
            events_total=events_total,
            events_by_action=by_action,
            alerts_total=alerts_total,
            alerts_by_severity={s: c for s, c in sev_rows},
            alerts_by_status={s: c for s, c in status_rows},
            hosts=sorted(hosts),
            last_event_at=_iso(last),
        )

    @app.get("/rules", response_model=list[RuleOut])
    def get_rules(db: DbDep, _: AuthDep) -> list[RuleOut]:
        rows = db.scalars(select(RuleRow).order_by(RuleRow.id)).all()
        return [
            RuleOut(
                rule_id=r.rule_id,
                title=r.title,
                status=r.status,
                severity=r.severity,
                severity_reason=r.severity_reason,
                attack=list(r.attack or []),
            )
            for r in rows
        ]

    # --- incidents --------------------------------------------------------

    @app.get("/incidents", response_model=list[IncidentOut])
    def get_incidents(db: DbDep, _: AuthDep) -> list[IncidentOut]:
        rows = db.scalars(select(IncidentRow).order_by(IncidentRow.id.desc())).all()
        out: list[IncidentOut] = []
        for row in rows:
            alert_ids = list(
                db.scalars(select(AlertRow.alert_id).where(AlertRow.incident_id == row.id)).all()
            )
            out.append(
                IncidentOut(
                    id=row.id,
                    title=row.title,
                    description=row.description,
                    status=row.status,
                    created_at=_iso(row.created_at) or "",
                    alert_ids=alert_ids,
                )
            )
        return out

    @app.post("/incidents", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
    def post_incident(body: IncidentCreate, db: DbDep, _: AuthDep) -> IncidentOut:
        row = IncidentRow(title=body.title, description=body.description)
        db.add(row)
        db.commit()
        db.refresh(row)
        return IncidentOut(
            id=row.id,
            title=row.title,
            description=row.description,
            status=row.status,
            created_at=_iso(row.created_at) or "",
            alert_ids=[],
        )

    return app


# Default ASGI entry point: `uvicorn server.api.app:app` (uses env DATABASE_URL).
app = create_app()
