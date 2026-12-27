"""The six dashboard pages: Overview, Process, File, Network, Alerts, Investigation.

Every page fetches from the FastAPI endpoints through ``client`` and
renders with Streamlit primitives. Connection problems surface as a
visible error instead of a blank page.
"""

from __future__ import annotations

from typing import Any

import client
import pandas as pd
import requests
import streamlit as st

SEVERITY_ORDER = ["critical", "high", "medium", "low"]
STATUS_OPTIONS = ["new", "investigating", "closed"]


def _fetch(path: str, params: dict[str, Any] | None = None) -> Any:
    """Fetch from the API; on failure show an error and stop the page."""
    try:
        return client.get(path, params)
    except requests.RequestException as exc:
        st.error(f"Cannot reach the LinuxGuard API at {client.API_URL}: {exc}")
        st.stop()
    return None


def _send(method: str, path: str, body: dict[str, Any]) -> Any:
    """Call a mutating API endpoint; return the JSON or None after showing the error."""
    try:
        if method == "post":
            return client.post(path, body)
        return client.patch(path, body)
    except requests.RequestException as exc:
        st.error(f"API call failed: {exc}")
        return None


def _alert_frame(alerts: list[dict[str, Any]]) -> pd.DataFrame:
    """Flatten alerts into a table with the columns analysts scan first."""
    if not alerts:
        return pd.DataFrame(
            columns=[
                "alert_id",
                "severity",
                "rule_id",
                "rule_title",
                "status",
                "timestamp",
                "process",
            ]
        )
    rows = []
    for alert in alerts:
        process = alert.get("process", {})
        rows.append(
            {
                "alert_id": alert["alert_id"],
                "severity": alert["severity"],
                "rule_id": alert["rule_id"],
                "rule_title": alert["rule_title"],
                "status": alert["status"],
                "timestamp": alert["timestamp"],
                "process": f"{process.get('name', '?')} (pid {process.get('pid', '?')})",
            }
        )
    frame = pd.DataFrame(rows)
    frame["severity"] = pd.Categorical(frame["severity"], categories=SEVERITY_ORDER, ordered=True)
    return frame.sort_values("severity").reset_index(drop=True)


def _event_frame(events: list[dict[str, Any]], columns: list[str]) -> pd.DataFrame:
    """Flatten stored events (payload dicts) into a table of common fields."""
    rows = []
    for item in events:
        payload = item["payload"]
        process = payload.get("process", {})
        row: dict[str, Any] = {
            "timestamp": payload.get("timestamp", ""),
            "host": payload.get("host", {}).get("name", ""),
            "pid": process.get("pid"),
            "ppid": process.get("ppid"),
            "process": process.get("name"),
            "user_id": payload.get("user", {}).get("id"),
        }
        if "file" in payload:
            row["path"] = payload["file"].get("path")
            row["access"] = payload["file"].get("access")
        if "destination" in payload:
            row["ip"] = payload["destination"].get("ip")
            row["port"] = payload["destination"].get("port")
            row["family"] = payload.get("network", {}).get("family")
        if process.get("executable"):
            row["executable"] = process.get("executable")
        rows.append(row)
    frame = pd.DataFrame(rows)
    ordered = [c for c in columns if c in frame.columns]
    extra = [c for c in frame.columns if c not in ordered]
    return frame[ordered + extra] if not frame.empty else frame


# --- page 1: Overview -------------------------------------------------------


def overview() -> None:
    """Totals, severity mix and the newest alerts."""
    st.title("Overview")
    stats = _fetch("/statistics")
    if stats is None:
        return
    high_plus = stats["alerts_by_severity"].get("high", 0) + stats["alerts_by_severity"].get(
        "critical", 0
    )
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Events", stats["events_total"])
    col2.metric("Alerts", stats["alerts_total"])
    col3.metric("High / Critical", high_plus)
    col4.metric("Hosts", len(stats["hosts"]))
    col5.metric("Last event", stats["last_event_at"] or "none yet")

    left, right = st.columns(2)
    with left:
        st.subheader("Alerts by severity")
        sev = stats["alerts_by_severity"]
        if sev:
            ordered = {s: sev[s] for s in SEVERITY_ORDER if s in sev}
            st.bar_chart(pd.DataFrame({"alerts": ordered}))
        else:
            st.caption("No alerts yet.")
    with right:
        st.subheader("Events by action")
        by_action = stats["events_by_action"]
        if by_action:
            st.bar_chart(pd.DataFrame({"events": by_action}))
        else:
            st.caption("No events yet.")

    st.subheader("Recent alerts")
    alerts = _fetch("/alerts", {"limit": 10})
    st.dataframe(_alert_frame(alerts), use_container_width=True, hide_index=True)

    st.subheader("Active rules")
    rules = _fetch("/rules")
    if rules:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "rule": r["rule_id"],
                        "title": r["title"],
                        "severity": r["severity"],
                        "status": r["status"],
                        "attack": ", ".join(r["attack"]),
                    }
                    for r in rules
                ]
            ),
            hide_index=True,
        )


# --- page 2: Process activity ------------------------------------------------


def process_activity() -> None:
    """Recent process_exec events and the busiest executables."""
    st.title("Process activity")
    events = _fetch("/events", {"action": "process_exec", "limit": 200})
    if not events:
        st.info("No process events yet.")
        return
    frame = _event_frame(
        events,
        ["timestamp", "process", "executable", "pid", "ppid", "user_id", "host"],
    )
    st.subheader(f"Last {len(frame)} executions")
    st.dataframe(frame, use_container_width=True, hide_index=True)
    if "executable" in frame.columns:
        st.subheader("Top executables")
        top = frame["executable"].dropna().value_counts().head(10)
        st.bar_chart(top)


# --- page 3: File activity ---------------------------------------------------


def file_activity() -> None:
    """Recent file_open and file_delete events with access-mode counts."""
    st.title("File activity")
    opens = _fetch("/events", {"action": "file_open", "limit": 200})
    deletes = _fetch("/events", {"action": "file_delete", "limit": 200})
    if not opens and not deletes:
        st.info("No file events yet.")
        return

    left, right = st.columns(2)
    with left:
        st.subheader("Opens")
        if opens:
            st.dataframe(
                _event_frame(opens, ["timestamp", "path", "access", "process", "user_id"]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("None.")
    with right:
        st.subheader("Deletes")
        if deletes:
            st.dataframe(
                _event_frame(deletes, ["timestamp", "path", "process", "user_id"]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("None.")

    if opens:
        st.subheader("Open access modes")
        modes = [o["payload"].get("file", {}).get("access") for o in opens]
        st.bar_chart(pd.Series(modes).value_counts())


# --- page 4: Network activity -------------------------------------------------


def network_activity() -> None:
    """Recent net_connect events and the busiest destinations."""
    st.title("Network activity")
    events = _fetch("/events", {"action": "net_connect", "limit": 200})
    if not events:
        st.info("No network events yet.")
        return
    frame = _event_frame(events, ["timestamp", "ip", "port", "family", "process", "user_id"])
    st.subheader(f"Last {len(frame)} connections")
    st.dataframe(frame, use_container_width=True, hide_index=True)
    if {"ip", "port"} <= set(frame.columns):
        st.subheader("Top destinations")
        top = (
            frame.groupby(["ip", "port"], observed=True)
            .size()
            .sort_values(ascending=False)
            .head(10)
        )
        st.bar_chart(top)


# --- page 5: Alerts ------------------------------------------------------------


def alerts() -> None:
    """Browse alerts with severity/status filters and read the detail."""
    st.title("Alerts")
    severities = st.multiselect("Severity", SEVERITY_ORDER, default=[])
    statuses = st.multiselect("Status", STATUS_OPTIONS, default=[])
    params: dict[str, Any] = {"limit": 200}
    if len(severities) == 1:
        params["severity"] = severities[0]
    if len(statuses) == 1:
        params["status"] = statuses[0]

    rows = _fetch("/alerts", params)
    if severities and len(severities) > 1:
        rows = [a for a in rows if a["severity"] in severities]
    if statuses and len(statuses) > 1:
        rows = [a for a in rows if a["status"] in statuses]

    if not rows:
        st.info("No alerts match the current filters.")
        return

    st.dataframe(_alert_frame(rows), use_container_width=True, hide_index=True)

    st.subheader("Alert detail")
    labels = {f"{a['alert_id']} · {a['rule_id']} · {a['severity']}": a["alert_id"] for a in rows}
    choice = st.selectbox("Inspect", list(labels))
    detail = _fetch(f"/alerts/{labels[choice]}")
    if detail is None:
        return
    col1, col2 = st.columns(2)
    with col1:
        st.markdown(f"**{detail['rule_title']}**")
        st.write(detail["description"])
        st.markdown(f"Recommended action: {detail['recommended_action']}")
    with col2:
        st.json(
            {
                "alert_id": detail["alert_id"],
                "rule_id": detail["rule_id"],
                "severity": detail["severity"],
                "attack": detail["attack"],
                "status": detail["status"],
                "process": detail["process"],
                "related_event_ids": detail["related_event_ids"],
            }
        )
    if detail["related_events"]:
        st.markdown("**Related events**")
        st.json(detail["related_events"])


# --- page 6: Investigation ------------------------------------------------------


def investigation() -> None:
    """Update alert status, attach alerts to incidents, open new incidents."""
    st.title("Investigation")

    alerts = _fetch("/alerts", {"limit": 200})
    if not alerts:
        st.info("No alerts to investigate yet.")
        return

    labels = {
        f"{a['alert_id']} · {a['rule_id']} · {a['severity']} · {a['status']}": a["alert_id"]
        for a in alerts
    }
    choice = st.selectbox("Alert", list(labels))
    alert_id = labels[choice]
    detail = _fetch(f"/alerts/{alert_id}")
    if detail is None:
        return

    st.markdown(f"**{detail['rule_title']}** — {detail['description']}")
    st.json(
        {
            "alert_id": detail["alert_id"],
            "severity": detail["severity"],
            "status": detail["status"],
            "incident_id": detail["incident_id"],
            "process": detail["process"],
        }
    )
    if detail["related_events"]:
        st.markdown("**Related events**")
        st.json(detail["related_events"])

    incidents = _fetch("/incidents")
    incident_options = ["(none)"] + [f"{i['id']}: {i['title']}" for i in incidents]

    with st.form("update_alert"):
        new_status = st.selectbox(
            "New status",
            STATUS_OPTIONS,
            index=STATUS_OPTIONS.index(detail["status"]),
        )
        incident_choice = st.selectbox("Incident", incident_options)
        submitted = st.form_submit_button("Update alert")
        if submitted:
            incident_id = None
            if incident_choice != "(none)":
                incident_id = int(incident_choice.split(":", 1)[0])
            result = _send(
                "patch",
                f"/alerts/{alert_id}/status",
                {"status": new_status, "incident_id": incident_id},
            )
            if result is not None:
                st.success(
                    f"{alert_id} -> status {result['status']}"
                    + (f", incident {result['incident_id']}" if result["incident_id"] else "")
                )
                st.rerun()

    st.subheader("Incidents")
    for incident in incidents:
        st.markdown(
            f"**#{incident['id']} {incident['title']}** — {incident['status']} "
            f"({len(incident['alert_ids'])} alerts)"
        )

    with st.form("create_incident"):
        title = st.text_input("Title", max_chars=200)
        description = st.text_area("Description (optional)", max_chars=4000)
        created = st.form_submit_button("Open incident")
        if created:
            if not title.strip():
                st.warning("A title is required.")
            else:
                body: dict[str, Any] = {"title": title.strip()}
                if description.strip():
                    body["description"] = description.strip()
                result = _send("post", "/incidents", body)
                if result is not None:
                    st.success(f"Incident #{result['id']} created.")
                    st.rerun()
