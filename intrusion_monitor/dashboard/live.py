"""Streamlit views for the local collector."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import time
from http.client import HTTPException
from urllib.request import urlopen
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import altair as alt
import pandas as pd
import streamlit as st

from intrusion_monitor.dashboard.review import show_outcomes, show_trial, verdict_form
from intrusion_monitor.prediction import MODEL_LABELS
from intrusion_monitor.store import DB_PATH, RETENTION, connect, initialize

HEALTH_URL = "http://127.0.0.1:8510/health"


@st.cache_resource
def ensure_review_schema(path):
    initialize(path)
    return True


def collector_health():
    try:
        with urlopen(HEALTH_URL, timeout=1) as response:
            data = json.loads(response.read(65536))
        if isinstance(data,dict) and data.get("service") == "flow-collector":
            return data
    except (OSError, HTTPException, ValueError):
        pass
    return {}


def dashboard_timezone():
    """Use the browser's timezone, falling back to the host's local zone."""
    try:
        name = st.context.timezone
    except Exception:
        name = None
    if name:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    try:
        offset = st.context.timezone_offset
    except Exception:
        offset = None
    if offset is not None:
        return timezone(-timedelta(minutes=offset))
    return datetime.now().astimezone().tzinfo or timezone.utc


def zone_label(tz):
    return datetime.now(tz).tzname() or str(tz)


def activity_counts(buckets, now, tz):
    """Bucket the last hour by minute and convert the index to display time."""
    minutes = pd.RangeIndex(int(now // 60) - 59, int(now // 60) + 1, name="minute")
    counts = pd.DataFrame(0, index=minutes, columns=["Host", "Model", "Pattern"])
    for item in buckets:
        if item["minute"] in counts.index:
            counts.loc[item["minute"], item["kind"]] = item["n"]
    counts.index = pd.to_datetime(counts.index * 60, unit="s", utc=True).tz_convert(tz)
    return counts


def event_table(rows, tz=None):
    tz = tz or dashboard_timezone()
    zone = zone_label(tz)
    received_column = f"Received ({zone})"
    observed_column = f"Observed ({zone})"
    frame = pd.DataFrame.from_records([dict(row) for row in rows])
    frame["Model"] = frame.get("model_name")
    received = pd.to_datetime(frame.pop("received"), unit="s", utc=True).dt.tz_convert(tz)
    frame[received_column] = received.dt.strftime("%Y-%m-%d %H:%M:%S")
    frame["Status"] = [
        "Reviewed" if pd.notna(reviewed) else "Open" if pd.notna(finding) else "Observed"
        for finding, reviewed in zip(frame["finding"], frame["reviewed"])
    ]
    observed = pd.to_datetime(frame["observed"], unit="s", utc=True).dt.tz_convert(tz)
    frame[observed_column] = observed.dt.strftime("%Y-%m-%d %H:%M:%S")
    return frame.rename(columns={"id": "ID", "kind": "Detector", "source": "Sensor / process",
                                 "remote_ip": "Peer IP", "port": "Port", "score": "Attack score",
                                 "source_ip":"Source IP","distinct_ports":"Ports / 60s","peer_flows":"Peer flows / 60s",
                                 "finding": "Finding","verdict":"Verdict","cutoff":"Cutoff"})[
        ["ID", received_column, "Status", "Verdict","Detector", "Model", "Sensor / process",
         "Source IP","Peer IP", "Port", observed_column, "Ports / 60s","Peer flows / 60s",
         "Attack score","Cutoff","Finding"]
    ]


@st.fragment(run_every="3s")
def live_view():
    if not DB_PATH.is_file():
        st.info("Waiting for the local collector. Start it from the project folder.")
        st.code("python live_collector.py", language="powershell")
        return
    now = time.time()
    since = now - RETENTION
    tz = dashboard_timezone()
    zone = zone_label(tz)
    ensure_review_schema(DB_PATH)
    view = st.segmented_control("Event feed", ["Activity", "Open alerts", "Reviewed","Review outcomes","Extra Trees trial"],
                                default="Activity", required=True, key="live_feed")
    if view == "Review outcomes":
        show_outcomes(since)
        return
    if view == "Extra Trees trial":
        show_trial(since, now)
        return
    where = {"Activity": "", "Open alerts": "AND finding IS NOT NULL AND reviewed IS NULL",
             "Reviewed": "AND reviewed IS NOT NULL"}[view]
    with closing(connect()) as db:
        db.execute("BEGIN")
        state = db.execute("SELECT * FROM collector LIMIT 1").fetchone()
        totals = db.execute("""
            SELECT COUNT(CASE WHEN kind='Model' THEN 1 END) AS scored,
                   COUNT(CASE WHEN finding IS NOT NULL AND reviewed IS NULL THEN 1 END) AS pending,
                   MAX(CASE WHEN kind='Model' THEN received END) AS last_flow
            FROM events WHERE received>=?
        """, (since,)).fetchone()
        rows = db.execute(f"SELECT * FROM events WHERE received>=? {where} ORDER BY id DESC LIMIT 200",
                          (since,)).fetchall()
        buckets = db.execute("""
            SELECT CAST(received / 60 AS INTEGER) AS minute, kind, COUNT(*) AS n
            FROM events WHERE received>=? GROUP BY minute, kind
        """, (60 * (int(now // 60) - 59),)).fetchall()

    if state is None or now - state["heartbeat"] > 12:
        st.warning("Collector offline or starting. History is available. Start live_collector.py to resume collection.")
    elif state["status"] != "Monitoring":
        st.warning(state["status"])
    else:
        stamp = datetime.fromtimestamp(state["heartbeat"], tz).strftime("%H:%M:%S")
        st.caption(f":green[●] Host sensor online · Last poll {stamp} {zone} · Dashboard refreshes every 3 seconds")
    last_flow = totals["last_flow"]
    if last_flow:
        st.caption(f"Latest model flow · {datetime.fromtimestamp(last_flow, tz).strftime('%Y-%m-%d %H:%M:%S')} {zone}")
    else:
        st.caption("Latest model flow · Waiting for a flow exporter")
    metrics = st.columns(3)
    active = state["connections"] if state and now - state["heartbeat"] <= 12 else None
    metrics[0].metric("Established TCP connections", "—" if active is None else active, border=True)
    metrics[1].metric("Flows scored · 24h", f"{totals['scored']:,}", border=True)
    metrics[2].metric("Open alerts · 24h", f"{totals['pending']:,}", border=True)

    st.subheader("Activity over the last hour")
    counts = activity_counts(buckets, now, tz)
    data = counts.rename_axis("Minute").reset_index().melt("Minute", var_name="Detector", value_name="Events")
    chart = alt.Chart(data).mark_bar().encode(
        x=alt.X("Minute:T", scale=alt.Scale(type="time"), title=f"Time ({zone})",
                axis=alt.Axis(format="%H:%M")),
        y=alt.Y("Events:Q", stack="zero", title="Events"),
        color=alt.Color("Detector:N", scale=alt.Scale(domain=["Host", "Model","Pattern"], range=["#267974", "#B65930","#5253A3"]),
                        legend=alt.Legend(orient="top")),
        tooltip=["Detector:N", "Events:Q", alt.Tooltip("Minute:T", format="%Y-%m-%d %H:%M")],
    )
    st.altair_chart(chart.properties(height=165), width="stretch")
    st.subheader({"Activity": "Recent activity", "Open alerts": "Alerts awaiting review",
                  "Reviewed": "Reviewed alerts"}[view])
    if not rows:
        st.info({"Activity": "Waiting for events.", "Open alerts": "No open alerts in the last 24 hours.",
                 "Reviewed": "No alerts have been reviewed in the last 24 hours."}[view])
        return
    table = event_table(rows, tz)
    st.dataframe(table, hide_index=True, width="stretch", height=350,
                 column_config={"Attack score": st.column_config.NumberColumn(format="%.5f"),
                                "Port": st.column_config.NumberColumn(format="%d")})
    st.caption(f"Latest 200 matching events · 24-hour retention · Times shown in {zone}")
    if view in ("Open alerts","Reviewed"):
        options = {row["id"]: f"#{row['id']} · {row['source']} · {row['finding']}" for row in rows
                   if row["finding"] and row["verdict"] is None}
        if options:
            verdict_form(options)


@st.fragment(run_every="5s")
def sensor_setup():
    health = collector_health()
    advertised = health.get("available_models")
    if advertised is None and health.get("model") == "Random Forest":
        advertised = ["random_forest"]
    active = [key for key in MODEL_LABELS if isinstance(advertised,list) and key in advertised]
    if not active:
        st.warning("No live scoring model advertised by the collector. CSV scoring is available in the sidebar.")
        return
    rules = health.get("rules") or {}
    port_limit = rules.get("port_limit", 12)
    peer_limit = rules.get("peer_limit", 20)
    window = rules.get("window", 60)
    st.caption("Live scoring · " + ", ".join(MODEL_LABELS[k] for k in active)
               + (" · Extra Trees trial active" if health.get("shadow_trial") else " · Extra Trees trial offline"))
    with st.expander("Sensors and collection"):
        st.markdown("**Windows host sensor**")
        st.write(f"Every two seconds the collector samples established TCP connections with a non-loopback peer. "
                 f"It records the initial snapshot and newly observed sockets. A host alert opens when one process "
                 f"contacts {port_limit} distinct ports on the same peer in {window} seconds. "
                 "Short-lived connections may fall between polls.")
        st.markdown("**Model flow receiver**")
        st.caption(f"Pattern rules · {port_limit} distinct destination ports or {peer_limit} flows "
                   f"to one peer within {window} seconds.")
        model_key = st.selectbox("Live model for this sensor", active,format_func=MODEL_LABELS.get)
        details = health.get("model_details",{}).get(model_key,{})
        st.write("To follow an active CICFlowMeter CSV, run the forwarder in the project folder. "
                 "It sends new, completed rows appended after attachment.")
        st.code(f'python forward_flows.py "C:\\flows\\active.csv" --sensor workstation --model {model_key}',
                language="powershell")
        st.write("Submit completed flow measurements from a local sensor. Each flow is scored immediately using "
                 "the saved model cutoff. Reusing the same sensor and flow ID within the retention window prevents duplicate events.")
        suffix = "/xgboost" if model_key == "xgboost" else ""
        st.code(f"POST http://127.0.0.1:8510/v1/flows{suffix}\nContent-Type: application/json", language="text")
        if health.get("flow_context"):
            st.caption(f"Include source_ip and observed_at (ISO 8601 with offset) "
                       f"for per-source {window}-second windows.")
        if details.get("features"):
            cutoff, budget = details["cutoff"], details.get("budget")
            note = (f"Live cutoff · {cutoff:.5f} at {budget:g} false alerts / 1,000 benign on validation data."
                    if budget is not None else f"Live cutoff · {cutoff:.5f}.")
            st.caption(note + " Replace the placeholders with measured values.")
            st.json({"sensor":"sensor-name","model":model_key,"flows":[{"id":"unique-flow-id",
                     "source_ip":"192.0.2.10","destination_ip":"192.0.2.1","observed_at":"2026-01-01T12:00:00Z",
                     "features":{name:None for name in details["features"]}}]},expanded=False)


def show_live():
    sensor_setup()
    live_view()
