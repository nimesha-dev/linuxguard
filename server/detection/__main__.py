"""Detection engine CLI: NDJSON events in, NDJSON alerts out.

Usage (live pipeline, repo root):

    python -m agent.collector.collector | python -m server.detection

Usage (offline replay):

    python -m server.detection < events.ndjson
    python -m server.detection --validate-only   # just load the rules

stdin carries the enriched events printed by the collector; stdout
receives one JSON alert per line. Diagnostics go to stderr so the two
streams never mix.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from pydantic import BaseModel

from agent.collector.schema import (
    FileDeleteEvent,
    FileOpenEvent,
    NetConnectEvent,
    ProcessExecEvent,
)
from server.detection.engine import DetectionEngine
from server.detection.rules import DEFAULT_RULES_DIR, load_rules

_EVENT_MODELS: dict[str, type[BaseModel]] = {
    "process_exec": ProcessExecEvent,
    "file_open": FileOpenEvent,
    "file_delete": FileDeleteEvent,
    "net_connect": NetConnectEvent,
}


def parse_event(line: str) -> BaseModel:
    """Dispatch one collector line to the right event model by action."""
    data = json.loads(line)
    action = data.get("event", {}).get("action")
    model = _EVENT_MODELS.get(action)
    if model is None:
        raise ValueError(f"unknown event.action: {action!r}")
    return model.model_validate(data)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    rules_dir = DEFAULT_RULES_DIR
    validate_only = False
    i = 0
    while i < len(argv):
        if argv[i] == "--rules-dir" and i + 1 < len(argv):
            rules_dir = Path(argv[i + 1])
            i += 2
        elif argv[i] == "--validate-only":
            validate_only = True
            i += 1
        else:
            sys.exit(f"server.detection: unknown argument: {argv[i]}")

    try:
        rules = load_rules(rules_dir)
    except Exception as exc:  # noqa: BLE001 - report and exit
        sys.exit(f"server.detection: cannot load rules: {exc}")

    summary = ", ".join(
        f"{r.id} ({r.severity}{', correlation' if r.correlation else ''})" for r in rules
    )
    print(f"server.detection: loaded {len(rules)} rules: {summary}", file=sys.stderr)
    if validate_only:
        return 0

    engine = DetectionEngine(rules)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            event = parse_event(line)
        except Exception as exc:  # noqa: BLE001 - report and continue
            print(f"server.detection: bad event ({exc}): {line[:200]}", file=sys.stderr)
            continue
        for alert in engine.process(event):
            print(alert.model_dump_json(exclude_none=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
