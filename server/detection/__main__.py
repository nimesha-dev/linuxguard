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

import sys
from pathlib import Path

from server.detection.engine import DetectionEngine
from server.detection.events import parse_event
from server.detection.rules import DEFAULT_RULES_DIR, load_rules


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
