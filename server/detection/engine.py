"""LinuxGuard detection engine: events in, alerts out (Phase 6).

Architecture (``docs/architecture.md`` 4.6): the engine sits between
validated events and the alert store. It is deliberately independent
of FastAPI and the database so it can be tested with pytest alone and
later imported by the Phase 7 server.

Pipeline:

1. ``load_rules()`` reads ``rules/*.yml`` (see ``rules.py``).
2. ``DetectionEngine.process(event)`` evaluates every single-event
   rule (R1 to R4) against one validated event and, when a rule
   matches, creates an ``Alert``.
3. Every alert is also fed to the correlation state (R5): alerts from
   the same **process tree** (walk of recorded pid→ppid links) within
   the rule's time window are counted; when ``min_distinct_rules``
   distinct source rules fire, one Critical R5 alert is emitted for
   that burst.

Alert ids are generated locally as ``LG-######`` with a per-engine
counter. Schema section 7 assigns id allocation to the server database
sequence — Phase 7 will move this there.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel

from server.detection.rules import Condition, Rule, load_rules

MAX_TREE_WALK = 64
_PLACEHOLDER = re.compile(r"\{([^{}]+)\}")


class AlertProcess(BaseModel):
    """Process block of an alert (schema section 7)."""

    pid: int
    ppid: int
    name: str
    executable: str | None = None
    user_id: int


class Alert(BaseModel):
    """One detection alert as emitted by the engine (schema section 7)."""

    alert_id: str
    timestamp: str
    rule_id: str
    rule_title: str
    severity: Literal["low", "medium", "high", "critical"]
    attack: list[str]
    description: str
    process: AlertProcess
    related_event_ids: list[str]
    recommended_action: str
    status: Literal["new"] = "new"


def resolve(data: dict[str, Any], dotted: str) -> Any:
    """Dotted-path lookup (``process.parent.name``); None if any hop is missing."""
    cur: Any = data
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def evaluate(cond: Condition, data: dict[str, Any]) -> bool:
    """Evaluate a rule condition against a dumped event.

    Missing fields (``None``) make every leaf ``False`` — unknown data
    never raises an alert (documented in docs/detection-rules.md).
    """
    if cond.all is not None:
        return all(evaluate(c, data) for c in cond.all)
    if cond.any is not None:
        return any(evaluate(c, data) for c in cond.any)
    if cond.not_ is not None:
        return not evaluate(cond.not_, data)

    value = resolve(data, cond.field or "")
    if value is None:
        return False
    if cond.in_ is not None:
        return value in cond.in_
    if cond.not_in is not None:
        return value not in cond.not_in
    if cond.starts_with is not None:
        return isinstance(value, str) and any(value.startswith(p) for p in cond.starts_with)
    if cond.ends_with is not None:
        return isinstance(value, str) and any(value.endswith(p) for p in cond.ends_with)
    if cond.equals is not None:
        return value == cond.equals
    return False


def _parse_ts(value: str) -> datetime:
    return (
        datetime.fromisoformat(value[:-1] + "+00:00")
        if value.endswith("Z")
        else (datetime.fromisoformat(value).astimezone(UTC))
    )


def _format(template: str, flat: dict[str, Any], extra: dict[str, Any]) -> str:
    """Fill ``{dotted.key}`` placeholders from a flattened event dict.

    A plain ``str.format_map`` would treat the dot as attribute access
    (``{process.name}`` -> ``mapping["process"].name``) and crash, so
    placeholders are substituted with a regex against dotted keys.
    """
    merged = {**flat, **extra}

    def repl(match: re.Match[str]) -> str:
        value = merged.get(match.group(1))
        return "" if value is None else str(value)

    return " ".join(_PLACEHOLDER.sub(repl, template).split())


def _flatten(data: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten nested dicts to dotted keys for description templates."""
    out: dict[str, Any] = {}
    for key, value in data.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_flatten(value, prefix=f"{name}."))
        else:
            out[name] = value
    return out


class _TreeState:
    """Correlation state for one process tree (R5)."""

    __slots__ = ("rules", "fired")

    def __init__(self) -> None:
        # rule_id -> list of (timestamp, event_id, description)
        self.rules: dict[str, list[tuple[datetime, str, str]]] = {}
        self.fired = False


class DetectionEngine:
    """Stateful engine: feed validated events, collect alerts."""

    def __init__(self, rules: list[Rule] | None = None) -> None:
        self.rules = rules if rules is not None else load_rules()
        self.single_rules = [r for r in self.rules if r.condition is not None]
        corr = [r for r in self.rules if r.correlation is not None]
        if len(corr) != 1:
            raise ValueError(f"expected exactly one correlation rule, got {len(corr)}")
        self.correlation_rule = corr[0]
        self._seq = 0
        self._parents: dict[int, int] = {}
        self._trees: dict[int, _TreeState] = {}

    # --- helpers --------------------------------------------------------

    def _next_id(self) -> str:
        self._seq += 1
        return f"LG-{self._seq:06d}"

    def _tree_root(self, pid: int) -> int:
        seen: set[int] = set()
        cur = pid
        while cur in self._parents and cur not in seen and len(seen) < MAX_TREE_WALK:
            seen.add(cur)
            nxt = self._parents[cur]
            if nxt <= 0:
                break
            cur = nxt
        return cur

    def _severity(self, rule: Rule, data: dict[str, Any]) -> str:
        severity = rule.severity
        for override in rule.severity_overrides:
            if all(resolve(data, field) == expected for field, expected in override.when.items()):
                severity = override.severity
                break
        return severity

    def _build_alert(self, rule: Rule, event: Any, data: dict[str, Any]) -> Alert:
        severity = self._severity(rule, data)
        flat = _flatten(data)
        description = (
            _format(rule.description_template, flat, {})
            if rule.description_template
            else rule.description
        )
        proc = data["process"]
        return Alert(
            alert_id=self._next_id(),
            timestamp=data["timestamp"],
            rule_id=rule.id,
            rule_title=rule.title,
            severity=severity,  # type: ignore[arg-type]
            attack=list(rule.attack),
            description=description,
            process=AlertProcess(
                pid=proc["pid"],
                ppid=proc["ppid"],
                name=proc["name"],
                executable=proc.get("executable"),
                user_id=data["user"]["id"],
            ),
            related_event_ids=[data["event_id"]],
            recommended_action=rule.recommended_action,
        )

    # --- correlation (R5) ----------------------------------------------

    def _correlate(self, source_rule: Rule, alert: Alert, data: dict[str, Any]) -> Alert | None:
        corr = self.correlation_rule.correlation
        if corr is None or source_rule.id not in corr.source_rules:
            return None

        ts = _parse_ts(data["timestamp"])
        root = self._tree_root(data["process"]["pid"])

        state = self._trees.get(root)
        if state is not None:
            # drop entries older than the window
            cutoff = ts.timestamp() - corr.window_seconds
            for rid in list(state.rules):
                state.rules[rid] = [
                    entry for entry in state.rules[rid] if entry[0].timestamp() >= cutoff
                ]
                if not state.rules[rid]:
                    del state.rules[rid]
            if not state.rules:
                # burst is over: forget the tree so a later burst can fire again
                del self._trees[root]
                state = None
        if state is None:
            state = _TreeState()
            self._trees[root] = state

        state.rules.setdefault(source_rule.id, []).append((ts, data["event_id"], alert.description))

        if len(state.rules) < corr.min_distinct_rules:
            return None
        if state.fired:
            return None
        state.fired = True

        rule_ids = sorted(state.rules, key=lambda r: int(r[1:]))
        all_entries = sorted(
            (entry for entries in state.rules.values() for entry in entries),
            key=lambda e: e[0],
        )
        related = [entry[1] for entry in all_entries]
        first_desc = all_entries[0][2]
        flat = _flatten(data)
        description = _format(
            self.correlation_rule.description_template or self.correlation_rule.description,
            flat,
            {
                "tree_root": root,
                "distinct_rules": len(rule_ids),
                "rule_ids": ", ".join(rule_ids),
                "window_seconds": corr.window_seconds,
                "first_description": first_desc,
            },
        )
        return Alert(
            alert_id=self._next_id(),
            timestamp=data["timestamp"],
            rule_id=self.correlation_rule.id,
            rule_title=self.correlation_rule.title,
            severity=self.correlation_rule.severity,
            attack=list(self.correlation_rule.attack),
            description=description,
            process=alert.process,
            related_event_ids=related,
            recommended_action=self.correlation_rule.recommended_action,
        )

    # --- main entry point ----------------------------------------------

    def process(self, event: Any) -> list[Alert]:
        """Evaluate one validated event; return the alerts it produced."""
        data = event.model_dump()
        proc = data["process"]
        self._parents[proc["pid"]] = proc["ppid"]

        alerts: list[Alert] = []
        for rule in self.single_rules:
            if rule.event_action != data["event"]["action"]:
                continue
            condition = rule.condition
            if condition is None or not evaluate(condition, data):
                continue
            # Narrow self-noise suppression: if ANY exception matches,
            # the rule does not fire (e.g. R4 exempting the collector's
            # own POSTs to the API port — see rules/r4.yml).
            if any(evaluate(exc, data) for exc in rule.exceptions):
                continue
            alert = self._build_alert(rule, event, data)
            alerts.append(alert)
            correlated = self._correlate(rule, alert, data)
            if correlated is not None:
                alerts.append(correlated)
        return alerts
