"""LinuxGuard detection rules: YAML loading and validation (Phase 6).

Rules live in ``rules/*.yml`` (one file per rule) so analysts can read
and edit them without changing Python code — the format follows
``docs/event-schema.md`` section 8 and ``docs/architecture.md`` 4.6.

Two shapes exist:

* single-event rules (R1 to R4): an ``event_action`` plus a boolean
  ``condition`` evaluated against one validated event;
* the correlation rule (R5): a ``correlation`` block (time window,
  minimum distinct rules, source rules) and no condition.

Everything is validated by pydantic — a rule missing a severity, with
an unknown id or with both ``condition`` and ``correlation`` fails to
load.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

Severity = Literal["low", "medium", "high", "critical"]
EventAction = Literal["process_exec", "file_open", "file_delete", "net_connect"]
RuleStatus = Literal["experimental", "test", "stable"]

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RULES_DIR = REPO_ROOT / "rules"


class Condition(BaseModel):
    """One boolean check, or a combinator over other checks.

    Leaf operators (exactly one per leaf):

    * ``in`` / ``not_in`` — value membership (lists may hold strings,
      integers or booleans);
    * ``starts_with`` / ``ends_with`` — string prefix/suffix lists;
    * ``equals`` — exact match (use ``in: [value]`` instead if unsure).

    Combinators (exactly one per node): ``all`` (AND), ``any`` (OR),
    ``not`` (negation).

    A missing field (``None`` after dotted-path lookup) makes every
    leaf evaluate to ``False`` — unknown data never raises an alert.
    """

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    all: list[Condition] | None = None
    any: list[Condition] | None = None
    not_: Condition | None = Field(default=None, alias="not")

    field: str | None = None
    in_: list[Any] | None = Field(default=None, alias="in")
    not_in: list[Any] | None = None
    starts_with: list[str] | None = None
    ends_with: list[str] | None = None
    equals: Any = None

    @model_validator(mode="after")
    def _exactly_one_shape(self) -> Condition:
        n_comb = sum(c is not None for c in (self.all, self.any, self.not_))
        n_ops = sum(
            o is not None
            for o in (self.in_, self.not_in, self.starts_with, self.ends_with, self.equals)
        )
        has_field = self.field is not None
        if n_comb == 1 and n_ops == 0 and not has_field:
            return self  # combinator node
        if n_comb == 0 and n_ops == 1 and has_field:
            return self  # leaf: field + exactly one operator
        raise ValueError(
            "condition must be exactly one combinator (all/any/not) "
            "or one leaf (field + one operator)"
        )


class SeverityOverride(BaseModel):
    """Adjust severity when a dotted field equals a value (R1 root)."""

    model_config = ConfigDict(extra="forbid")

    when: dict[str, Any]
    severity: Severity
    reason: str | None = None


class Correlation(BaseModel):
    """R5 settings: group alerts by process tree, count distinct rules."""

    model_config = ConfigDict(extra="forbid")

    window_seconds: int = Field(gt=0, le=3600)
    min_distinct_rules: int = Field(ge=2, le=10)
    source_rules: list[str] = Field(min_length=2)


class Rule(BaseModel):
    """One detection rule as stored in ``rules/<id>.yml``."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^R[1-9][0-9]*$")
    title: str
    description: str
    status: RuleStatus = "experimental"
    severity: Severity
    severity_reason: str = Field(min_length=10)
    attack: list[str] = Field(min_length=1)
    event_action: EventAction | None = None
    condition: Condition | None = None
    exceptions: list[Condition] = []
    severity_overrides: list[SeverityOverride] = []
    correlation: Correlation | None = None
    description_template: str | None = None
    recommended_action: str
    false_positives: list[str] = []

    @model_validator(mode="after")
    def _single_or_correlation(self) -> Rule:
        single = self.event_action is not None and self.condition is not None
        corr = self.correlation is not None
        if single == corr:
            raise ValueError(
                f"{self.id}: expected exactly one of (event_action + condition) or (correlation)"
            )
        if corr and self.exceptions:
            raise ValueError(f"{self.id}: exceptions are only valid on single-event rules")
        return self


def load_rule(path: Path) -> Rule:
    """Load and validate a single rule file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: rule file must contain a YAML mapping")
    return Rule.model_validate(raw)


def load_rules(rules_dir: Path | None = None) -> list[Rule]:
    """Load every ``*.yml`` in the rules directory, sorted by rule id."""
    directory = rules_dir or DEFAULT_RULES_DIR
    paths = sorted(directory.glob("*.yml"))
    if not paths:
        raise FileNotFoundError(f"no *.yml rules found in {directory}")
    rules = [load_rule(p) for p in paths]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError(f"duplicate rule ids in {directory}: {ids}")
    return sorted(rules, key=lambda r: int(r.id[1:]))
