"""Phase 7 API tests: auth, ingestion + detection, queries, status updates, migrations."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from server.api.app import create_app
from server.database.models import Base
from server.database.session import create_session_factory

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "test-token"


def _event(
    action: str = "process_exec",
    *,
    path: str | None = "/tmp/evil.sh",
    pid: int = 4321,
    ppid: int = 99,
    uid: int = 1000,
    name: str = "bash",
    port: int = 4444,
) -> dict[str, object]:
    """Build one valid collector event dict (schema_version 1)."""
    common: dict[str, object] = {
        "schema_version": 1,
        "event_id": str(uuid4()),
        "timestamp": "2026-12-26T12:00:00.000Z",
        "host": {"name": "linuxguard-vm"},
        "process": {"pid": pid, "ppid": ppid, "name": name, "parent": {"name": "sshd"}},
        "user": {"id": uid},
    }
    if action == "process_exec":
        common["event"] = {"category": "process", "action": action, "outcome": "success"}
        common["process"]["executable"] = path  # type: ignore[index]
    elif action in ("file_open", "file_delete"):
        common["event"] = {"category": "file", "action": action, "outcome": "unknown"}
        common["file"] = {"path": path, "flags": 0, "access": "read"}
    elif action == "net_connect":
        common["event"] = {
            "category": "network",
            "action": action,
            "outcome": "unknown",
        }
        common["destination"] = {"ip": "203.0.113.7", "port": port}
        common["network"] = {"family": "ipv4"}
    else:
        raise AssertionError(f"unsupported action {action}")
    return common


@pytest.fixture()
def client(tmp_path: Path) -> Iterator[TestClient]:
    """App bound to a fresh SQLite file with the schema created."""
    url = f"sqlite:///{tmp_path / 'api.db'}"
    app = create_app(database_url=url, api_token=TOKEN, create_tables=True)
    with TestClient(app) as test_client:
        yield test_client


def _auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKEN}"}


@contextmanager
def _database_url(url: str) -> Iterator[None]:
    """Point alembic's env.py at a temporary database for one test."""
    previous = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = url
    try:
        yield
    finally:
        if previous is None:
            del os.environ["DATABASE_URL"]
        else:
            os.environ["DATABASE_URL"] = previous


def _upgrade(url: str) -> None:
    from alembic import command
    from alembic.config import Config

    with _database_url(url):
        command.upgrade(Config(str(ROOT / "alembic.ini")), "head")


def test_health_needs_no_token(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_endpoints_reject_missing_or_wrong_token(client: TestClient) -> None:
    assert client.get("/events").status_code == 401
    assert client.get("/alerts").status_code == 401
    resp = client.get("/events", headers={"Authorization": "Bearer nope"})
    assert resp.status_code == 401
    resp = client.post("/events", json={"events": []})
    assert resp.status_code == 401


def test_post_events_stores_event_and_fires_r1(client: TestClient) -> None:
    resp = client.post("/events", json={"events": [_event()]}, headers=_auth())
    assert resp.status_code == 200
    assert resp.json() == {"accepted": 1, "rejected": 0, "alerts": 1}

    events = client.get("/events", headers=_auth()).json()
    assert len(events) == 1
    assert events[0]["payload"]["event"]["action"] == "process_exec"

    alerts = client.get("/alerts", headers=_auth()).json()
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "R1"
    assert alerts[0]["severity"] == "medium"
    assert alerts[0]["status"] == "new"


def test_post_events_root_exec_is_high_severity(client: TestClient) -> None:
    resp = client.post(
        "/events", json={"events": [_event(path="/tmp/root.sh", uid=0)]}, headers=_auth()
    )
    assert resp.json()["alerts"] == 1
    alerts = client.get("/alerts", headers=_auth(), params={"severity": "high"}).json()
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "high"


def test_post_events_rejects_unknown_action(client: TestClient) -> None:
    bad = _event()
    bad["event"]["action"] = "not_a_real_action"  # type: ignore[index]
    resp = client.post("/events", json={"events": [bad]}, headers=_auth())
    assert resp.status_code == 200
    assert resp.json() == {"accepted": 0, "rejected": 1, "alerts": 0}


def test_post_events_deduplicates_event_ids(client: TestClient) -> None:
    event = _event()
    client.post("/events", json={"events": [event]}, headers=_auth())
    resp = client.post("/events", json={"events": [event]}, headers=_auth())
    assert resp.json()["accepted"] == 0
    assert len(client.get("/events", headers=_auth()).json()) == 1


def test_get_events_filters_by_action(client: TestClient) -> None:
    batch = [_event(), _event(action="net_connect")]
    client.post("/events", json={"events": batch}, headers=_auth())
    net = client.get("/events", headers=_auth(), params={"action": "net_connect"}).json()
    assert len(net) == 1
    assert net[0]["payload"]["event"]["action"] == "net_connect"


def test_alert_detail_includes_related_events(client: TestClient) -> None:
    client.post("/events", json={"events": [_event()]}, headers=_auth())
    alerts = client.get("/alerts", headers=_auth()).json()
    detail = client.get(f"/alerts/{alerts[0]['alert_id']}", headers=_auth())
    assert detail.status_code == 200
    body = detail.json()
    assert len(body["related_events"]) == 1
    assert body["related_events"][0]["event"]["action"] == "process_exec"
    assert client.get("/alerts/LG-999999", headers=_auth()).status_code == 404


def test_patch_alert_status_updates_and_validates(client: TestClient) -> None:
    client.post("/events", json={"events": [_event()]}, headers=_auth())
    alert_id = client.get("/alerts", headers=_auth()).json()[0]["alert_id"]

    resp = client.patch(
        f"/alerts/{alert_id}/status",
        json={"status": "investigating"},
        headers=_auth(),
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "investigating"

    # invalid status -> 422, unknown alert -> 404
    resp = client.patch(f"/alerts/{alert_id}/status", json={"status": "bogus"}, headers=_auth())
    assert resp.status_code == 422
    resp = client.patch("/alerts/LG-000042/status", json={"status": "closed"}, headers=_auth())
    assert resp.status_code == 404


def test_statistics_counts_events_and_alerts(client: TestClient) -> None:
    # port 443 is allowlisted, so only the /tmp exec produces an alert.
    batch = [_event(), _event(action="net_connect", port=443)]
    client.post("/events", json={"events": batch}, headers=_auth())
    stats = client.get("/statistics", headers=_auth()).json()
    assert stats["events_total"] == 2
    assert stats["events_by_action"]["process_exec"] == 1
    assert stats["alerts_total"] == 1
    assert stats["alerts_by_severity"]["medium"] == 1
    assert stats["alerts_by_status"]["new"] == 1
    assert stats["hosts"] == ["linuxguard-vm"]
    assert stats["last_event_at"] is not None


def test_rules_synced_from_yaml(client: TestClient) -> None:
    rules = client.get("/rules", headers=_auth()).json()
    assert [r["rule_id"] for r in rules] == ["R1", "R2", "R3", "R4", "R5"]
    assert rules[4]["severity"] == "critical"


def test_incident_create_and_attach_to_alert(client: TestClient) -> None:
    client.post("/events", json={"events": [_event()]}, headers=_auth())
    alert_id = client.get("/alerts", headers=_auth()).json()[0]["alert_id"]

    resp = client.post(
        "/incidents",
        json={"title": "Suspicious temp execution", "description": "lab S1"},
        headers=_auth(),
    )
    assert resp.status_code == 201
    incident_id = resp.json()["id"]

    resp = client.patch(
        f"/alerts/{alert_id}/status",
        json={"status": "investigating", "incident_id": incident_id},
        headers=_auth(),
    )
    assert resp.status_code == 200
    assert resp.json()["incident_id"] == incident_id

    incidents = client.get("/incidents", headers=_auth()).json()
    assert incidents[0]["alert_ids"] == [alert_id]

    # unknown incident id -> 404
    resp = client.patch(
        f"/alerts/{alert_id}/status",
        json={"status": "closed", "incident_id": 9999},
        headers=_auth(),
    )
    assert resp.status_code == 404


def test_alembic_upgrade_creates_all_four_tables(tmp_path: Path) -> None:
    """The committed migration builds the same schema the models declare."""
    from sqlalchemy import inspect

    url = f"sqlite:///{tmp_path / 'migrated.db'}"
    _upgrade(url)

    engine, _ = create_session_factory(url)
    tables = set(inspect(engine).get_table_names())
    assert {"events", "alerts", "rules", "incidents"} <= tables
    columns = {c["name"] for c in inspect(engine).get_columns("alerts")}
    assert {"alert_id", "severity", "status", "incident_id"} <= columns
    engine.dispose()


def test_migration_matches_metadata(tmp_path: Path) -> None:
    """Migrated schema and SQLAlchemy metadata must not drift apart."""
    from sqlalchemy import inspect

    url = f"sqlite:///{tmp_path / 'drift.db'}"
    _upgrade(url)

    engine, _ = create_session_factory(url)
    inspector = inspect(engine)
    for table in ("events", "alerts", "rules", "incidents"):
        migrated = {c["name"] for c in inspector.get_columns(table)}
        declared = {c.name for c in Base.metadata.tables[table].columns}
        assert migrated == declared, f"{table}: migrated={migrated} declared={declared}"
    engine.dispose()
