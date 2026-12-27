"""Tests for the collector's EventSender batching/POST logic (Phase 7)."""

from __future__ import annotations

import json
from typing import Any

import pytest
import requests

from agent.collector import collector
from agent.collector.collector import EventSender
from agent.collector.schema import ProcessExecEvent


class _FakeResponse:
    """Minimal stand-in for requests.Response used by EventSender.flush."""

    def __init__(self, status_code: int = 200, text: str = "ok") -> None:
        self.status_code = status_code
        self.text = text

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400


def _event() -> ProcessExecEvent:
    return ProcessExecEvent(
        schema_version=1,
        event_id="6f9619ff-8b86-d011-b42d-00c04fc964ff",
        timestamp="2026-12-26T12:00:00.000Z",
        host={"name": "linuxguard-vm"},
        event={"category": "process", "action": "process_exec", "outcome": "success"},
        process={"pid": 1, "ppid": 0, "name": "init", "executable": "/sbin/init"},
        user={"id": 0},
    )


class _Recorder:
    """Records every requests.post call made during a test."""

    def __init__(self, response: _FakeResponse | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.response = response or _FakeResponse()

    def post(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append({"url": url, **kwargs})
        return self.response


@pytest.fixture()
def recorder(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    rec = _Recorder()
    monkeypatch.setattr(requests, "post", rec.post)
    monkeypatch.setattr(collector, "POST_BACKOFF_S", 0)
    return rec


def test_partial_batch_waits_for_interval(recorder: _Recorder) -> None:
    """No POST before the interval elapses, even when an event arrives."""
    sender = EventSender("http://server:8000", "tok")
    sender.add(_event())
    assert recorder.calls == []  # still inside the 1 s window
    sender.flush_if_due()
    assert recorder.calls == []  # ...and still inside it
    assert len(sender._batch) == 1  # noqa: SLF001 - white-box assertion


def test_flush_if_due_sends_after_interval(recorder: _Recorder) -> None:
    """The idle-loop hook POSTs a due batch without needing a new event."""
    sender = EventSender("http://server:8000", "tok")
    sender.add(_event())
    sender._last_flush -= collector.BATCH_INTERVAL_S + 1  # noqa: SLF001
    sender.flush_if_due()
    assert len(recorder.calls) == 1
    call = recorder.calls[0]
    assert call["url"] == "http://server:8000/events"
    body = json.loads(call["data"].decode("utf-8"))
    assert len(body["events"]) == 1
    assert body["events"][0]["event"]["action"] == "process_exec"
    assert len(sender._batch) == 0  # noqa: SLF001 - batch cleared


def test_authorization_header_only_with_token(recorder: _Recorder) -> None:
    """Bearer token is sent when configured and omitted when not."""
    sender = EventSender("http://server:8000", "sekret")
    sender.add(_event())
    sender.flush()
    assert recorder.calls[0]["headers"]["Authorization"] == "Bearer sekret"

    recorder.calls.clear()
    sender = EventSender("http://server:8000", None)
    sender.add(_event())
    sender.flush()
    assert "Authorization" not in recorder.calls[0]["headers"]


def test_batch_size_triggers_flush(recorder: _Recorder, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reaching BATCH_SIZE flushes immediately regardless of the interval."""
    monkeypatch.setattr(collector, "BATCH_SIZE", 2)
    sender = EventSender("http://server:8000", "tok")
    sender.add(_event())
    assert recorder.calls == []
    sender.add(_event())
    assert len(recorder.calls) == 1
    body = json.loads(recorder.calls[0]["data"].decode("utf-8"))
    assert len(body["events"]) == 2


def test_http_failure_logs_and_drops_batch(
    recorder: _Recorder, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A rejected POST is reported on stderr and the batch is dropped."""
    recorder.response = _FakeResponse(status_code=401, text="unauthorized")
    monkeypatch.setattr(collector, "POST_RETRIES", 1)
    sender = EventSender("http://server:8000", "bad-token")
    sender.add(_event())
    sender.flush()
    err = capsys.readouterr().err
    assert "POST http://server:8000/events failed" in err
    assert "401" in err
    assert len(sender._batch) == 0  # noqa: SLF001 - dropped, not retried forever
