"""Tests for the Phase 6 detection engine (server.detection).

Covers: rule loading/validation, condition evaluation, and for each
rule R1-R5 at least one **match** and one **near-miss** (no alert),
including the R5 correlation window and process-tree grouping.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from agent.collector.schema import (
    FileOpenEvent,
    NetConnectEvent,
    ProcessExecEvent,
)
from server.detection.engine import DetectionEngine, evaluate, resolve
from server.detection.rules import Condition, load_rule, load_rules

# --- helpers ---------------------------------------------------------------

_UUID = "5a1d0c7e-6e57-4a0b-9f0a-1f2f3c4d5e6f"


def _event_id(n: int) -> str:
    return f"00000000-0000-4000-8000-{n:012d}"


def make_exec(
    *,
    pid: int = 1001,
    ppid: int = 500,
    uid: int = 1000,
    name: str = "ls",
    executable: str = "/usr/bin/ls",
    parent_name: str | None = "bash",
    ts: str = "2026-12-26T10:00:00.000Z",
    eid: int = 1,
) -> ProcessExecEvent:
    return ProcessExecEvent(
        schema_version=1,
        event_id=_event_id(eid),
        timestamp=ts,
        host={"name": "linuxguard-vm"},
        event={"category": "process", "action": "process_exec", "outcome": "success"},
        process={
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "executable": executable,
            "parent": {"name": parent_name} if parent_name else None,
        },
        user={"id": uid},
    )


def make_file_open(
    *,
    pid: int = 1002,
    ppid: int = 1001,
    uid: int = 1000,
    name: str = "cat",
    path: str = "/etc/shadow",
    flags: int = 0,
    ts: str = "2026-12-26T10:00:10.000Z",
    eid: int = 2,
) -> FileOpenEvent:
    return FileOpenEvent(
        schema_version=1,
        event_id=_event_id(eid),
        timestamp=ts,
        host={"name": "linuxguard-vm"},
        event={"category": "file", "action": "file_open", "outcome": "unknown"},
        process={"pid": pid, "ppid": ppid, "name": name},
        user={"id": uid},
        file={"path": path, "flags": flags, "access": "read"},
    )


def make_net(
    *,
    pid: int = 1003,
    ppid: int = 1001,
    uid: int = 1000,
    name: str = "curl",
    ip: str = "127.0.0.1",
    port: int = 4444,
    ts: str = "2026-12-26T10:00:20.000Z",
    eid: int = 3,
) -> NetConnectEvent:
    return NetConnectEvent(
        schema_version=1,
        event_id=_event_id(eid),
        timestamp=ts,
        host={"name": "linuxguard-vm"},
        event={"category": "network", "action": "net_connect", "outcome": "unknown"},
        process={"pid": pid, "ppid": ppid, "name": name},
        user={"id": uid},
        destination={"ip": ip, "port": port},
        network={"family": "ipv4"},
    )


@pytest.fixture()
def engine() -> DetectionEngine:
    return DetectionEngine(load_rules())


# --- rule loading ----------------------------------------------------------


def test_loads_all_five_rules() -> None:
    rules = load_rules()
    assert [r.id for r in rules] == ["R1", "R2", "R3", "R4", "R5"]
    for rule in rules[:4]:
        assert rule.condition is not None
        assert rule.correlation is None
        assert rule.severity_reason
        assert rule.attack
    r5 = rules[4]
    assert r5.correlation is not None
    assert r5.condition is None
    assert r5.severity == "critical"


def test_rule_missing_severity_fails(tmp_path: Path) -> None:
    path = tmp_path / "rx.yml"
    path.write_text(
        "id: R9\ntitle: t\ndescription: d\nseverity_reason: long enough reason\n"
        "attack: [T1059]\nevent_action: process_exec\n"
        "condition:\n  field: process.name\n  in: [x]\n"
        "recommended_action: check\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_rule(path)


def test_rule_with_condition_and_correlation_fails(tmp_path: Path) -> None:
    path = tmp_path / "rx.yml"
    path.write_text(
        "id: R9\ntitle: t\ndescription: d\nseverity: low\n"
        "severity_reason: long enough reason\nattack: [T1059]\n"
        "event_action: process_exec\n"
        "condition:\n  field: process.name\n  in: [x]\n"
        "correlation:\n  window_seconds: 60\n  min_distinct_rules: 2\n"
        "  source_rules: [R1, R2]\nrecommended_action: check\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_rule(path)


def test_condition_rejects_two_leaves() -> None:
    with pytest.raises(ValidationError):
        Condition.model_validate({"field": "process.name", "in": ["bash"], "not_in": ["sh"]})


def test_condition_rejects_field_without_operator() -> None:
    with pytest.raises(ValidationError):
        Condition.model_validate({"field": "process.name"})


def test_resolve_missing_path_is_none() -> None:
    assert resolve({"process": {"name": "ls"}}, "process.parent.name") is None
    assert resolve({"process": {"name": "ls"}}, "process.name") == "ls"


def test_evaluate_missing_field_is_false() -> None:
    cond = Condition.model_validate({"field": "process.parent.name", "not_in": ["bash"]})
    assert evaluate(cond, {"process": {"name": "ls"}}) is False


# --- R1: temporary directory execution -------------------------------------


def test_r1_match_tmp_exec(engine: DetectionEngine) -> None:
    alerts = engine.process(make_exec(name="lg_test", executable="/tmp/lg_test"))
    assert [a.rule_id for a in alerts] == ["R1"]
    assert alerts[0].severity == "medium"
    assert "/tmp/lg_test" in alerts[0].description


def test_r1_root_execution_is_high(engine: DetectionEngine) -> None:
    alerts = engine.process(make_exec(name="lg_test", executable="/tmp/lg_test", uid=0))
    assert alerts[0].severity == "high"


def test_r1_near_miss_normal_binary(engine: DetectionEngine) -> None:
    assert engine.process(make_exec(name="ls", executable="/usr/bin/ls")) == []


def test_r1_near_miss_home_binary(engine: DetectionEngine) -> None:
    assert engine.process(make_exec(name="tool", executable="/home/ubuntu/bin/tool")) == []


# --- R2: shell with unexpected parent --------------------------------------


def test_r2_match_shell_from_python(engine: DetectionEngine) -> None:
    alerts = engine.process(make_exec(name="sh", executable="/bin/sh", parent_name="python3"))
    assert [a.rule_id for a in alerts] == ["R2"]
    assert alerts[0].severity == "high"
    assert "python3" in alerts[0].description


def test_r2_near_miss_shell_from_bash(engine: DetectionEngine) -> None:
    assert (
        engine.process(make_exec(name="bash", executable="/usr/bin/bash", parent_name="bash")) == []
    )


def test_r2_near_miss_shell_from_apt(engine: DetectionEngine) -> None:
    # N7 finding: apt legitimately spawns sh (allowlisted 2026-12-26)
    assert (
        engine.process(make_exec(name="sh", executable="/bin/sh", parent_name="apt", uid=0)) == []
    )


def test_r2_near_miss_shell_from_cron(engine: DetectionEngine) -> None:
    # Phase 8 finding: Ubuntu cron.d jobs legitimately spawn sh
    # (motd/e2scrub/sysstat; alert LG-000021 seen 2026-12-27)
    assert (
        engine.process(make_exec(name="sh", executable="/bin/sh", parent_name="cron", uid=0)) == []
    )


def test_r2_near_miss_unknown_parent(engine: DetectionEngine) -> None:
    # parent already exited -> parent is None -> never alert on unknown data
    assert engine.process(make_exec(name="sh", executable="/bin/sh", parent_name=None)) == []


def test_r2_near_miss_non_shell(engine: DetectionEngine) -> None:
    assert (
        engine.process(make_exec(name="python3", executable="/usr/bin/python3", parent_name="cron"))
        == []
    )


# --- R3: monitored sensitive file ------------------------------------------


def test_r3_match_real_shadow(engine: DetectionEngine) -> None:
    alerts = engine.process(make_file_open(path="/etc/shadow", name="cat"))
    assert [a.rule_id for a in alerts] == ["R3"]
    assert alerts[0].severity == "high"
    assert "/etc/shadow" in alerts[0].description


def test_r3_match_decoy_shadow(engine: DetectionEngine) -> None:
    alerts = engine.process(make_file_open(path="/home/ubuntu/linuxguard-lab/fake_shadow"))
    assert [a.rule_id for a in alerts] == ["R3"]


def test_r3_near_miss_allowlisted_helper(engine: DetectionEngine) -> None:
    assert engine.process(make_file_open(path="/etc/shadow", name="sudo")) == []
    assert engine.process(make_file_open(path="/etc/shadow", name="sshd")) == []


def test_r3_near_miss_ordinary_file(engine: DetectionEngine) -> None:
    assert engine.process(make_file_open(path="/home/ubuntu/linuxguard-lab/test.txt")) == []


# --- R4: port allowlist ----------------------------------------------------


def test_r4_match_unusual_port(engine: DetectionEngine) -> None:
    alerts = engine.process(make_net(port=4444, ip="127.0.0.1"))
    assert [a.rule_id for a in alerts] == ["R4"]
    assert alerts[0].severity == "medium"
    assert "4444" in alerts[0].description


@pytest.mark.parametrize("port", [22, 53, 80, 443])
def test_r4_near_miss_allowed_ports(engine: DetectionEngine, port: int) -> None:
    assert engine.process(make_net(port=port, ip="93.184.216.34")) == []


def test_r4_near_miss_port_zero_probe(engine: DetectionEngine) -> None:
    # Phase 8 finding: glib/fwupd probes connect() to port 0 before the
    # real :443 socket — not a service connection, must not alert.
    assert engine.process(make_net(port=0, ip="140.248.130.49")) == []


def test_r4_exception_collector_post_does_not_fire(engine: DetectionEngine) -> None:
    # The collector's own batch POST (Phase 7 self-noise): python -> API :8000.
    alerts = engine.process(make_net(name="python", ip="10.97.0.1", port=8000))
    assert alerts == []


def test_r4_exception_is_narrow_python_unusual_port_still_fires(
    engine: DetectionEngine,
) -> None:
    # Same process name, different port: NOT the collector's API traffic.
    alerts = engine.process(make_net(name="python", ip="198.51.100.9", port=4444))
    assert [a.rule_id for a in alerts] == ["R4"]


def test_r4_exception_is_narrow_other_process_api_port_still_fires(
    engine: DetectionEngine,
) -> None:
    # Port 8000 but not a python/loader process: still an unusual connection.
    alerts = engine.process(make_net(name="curl", ip="10.97.0.1", port=8000))
    assert [a.rule_id for a in alerts] == ["R4"]


# --- R5: correlation -------------------------------------------------------


def test_r5_match_two_rules_same_tree(engine: DetectionEngine) -> None:
    # R1: exec from /tmp (root of the tree: ppid 500, never seen before)
    first = engine.process(
        make_exec(pid=1001, ppid=500, name="lg_test", executable="/tmp/lg_test", eid=1)
    )
    assert [a.rule_id for a in first] == ["R1"]
    # R3: child of 1001 reads the decoy, 10 s later
    second = engine.process(
        make_file_open(
            pid=1002,
            ppid=1001,
            path="/home/ubuntu/linuxguard-lab/fake_shadow",
            eid=2,
        )
    )
    assert [a.rule_id for a in second] == ["R3", "R5"]
    r5 = second[1]
    assert r5.severity == "critical"
    assert r5.alert_id == "LG-000003"
    assert len(r5.related_event_ids) == 2
    assert "R1, R3" in r5.description


def test_r5_near_miss_same_rule_twice(engine: DetectionEngine) -> None:
    engine.process(make_exec(pid=1001, ppid=500, name="a", executable="/tmp/a", eid=1))
    second = engine.process(
        make_exec(
            pid=1002,
            ppid=1001,
            name="b",
            executable="/tmp/b",
            eid=2,
            ts="2026-12-26T10:00:10.000Z",
        )
    )
    assert [a.rule_id for a in second] == ["R1"]  # distinct rules == 1


def test_r5_near_miss_different_trees(engine: DetectionEngine) -> None:
    engine.process(make_exec(pid=1001, ppid=500, name="a", executable="/tmp/a", eid=1))
    second = engine.process(
        make_file_open(
            pid=2001,
            ppid=600,  # unrelated root
            path="/etc/shadow",
            eid=2,
        )
    )
    assert [a.rule_id for a in second] == ["R3"]  # different tree root


def test_r5_near_miss_outside_window(engine: DetectionEngine) -> None:
    engine.process(
        make_exec(
            pid=1001,
            ppid=500,
            name="lg_test",
            executable="/tmp/lg_test",
            ts="2026-12-26T10:00:00.000Z",
            eid=1,
        )
    )
    second = engine.process(
        make_file_open(
            pid=1002,
            ppid=1001,
            path="/etc/shadow",
            ts="2026-12-26T10:01:30.000Z",  # 90 s later > 60 s window
            eid=2,
        )
    )
    assert [a.rule_id for a in second] == ["R3"]  # R1 entry already expired


def test_r5_fires_once_per_burst(engine: DetectionEngine) -> None:
    engine.process(make_exec(pid=1001, ppid=500, name="a", executable="/tmp/a", eid=1))
    engine.process(make_file_open(pid=1002, ppid=1001, path="/etc/shadow", eid=2))
    third = engine.process(
        make_net(
            pid=1003,
            ppid=1001,
            port=31337,
            ts="2026-12-26T10:00:30.000Z",
            eid=3,
        )
    )
    # R4 fires, but the burst already produced R5 -> no second R5
    assert [a.rule_id for a in third] == ["R4"]


def test_alert_ids_are_sequential(engine: DetectionEngine) -> None:
    a1 = engine.process(make_exec(executable="/tmp/x", eid=1))[0]
    a2 = engine.process(make_exec(executable="/tmp/y", eid=2))[0]
    assert a1.alert_id == "LG-000001"
    assert a2.alert_id == "LG-000002"
    assert a1.model_dump()["status"] == "new"
