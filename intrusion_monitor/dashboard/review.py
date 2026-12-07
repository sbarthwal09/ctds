"""Analyst outcomes and a daily background-model sample for the live dashboard."""

from contextlib import closing
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from intrusion_monitor.store import VERDICTS, connect, record_verdict


def verdict_form(options, *, trial=False):
    prefix = "trial" if trial else "alert"
    with st.form(f"{prefix}_verdict"):
        event_id = st.selectbox("Flow to review" if trial else "Alert to review", list(options),
                                format_func=options.get, index=None)
        verdict = st.radio("Analyst verdict", VERDICTS, index=None, horizontal=True)
        if st.form_submit_button("Save verdict"):
            if event_id is None or verdict is None:
                st.info("Select an event and a verdict.")
            elif record_verdict(event_id, verdict, trial=trial):
                st.rerun()
            else:
                st.warning("This event was already reviewed or has expired.")


def show_outcomes(since):
    st.subheader("Analyst outcomes")
    with closing(connect()) as db:
        frame = pd.read_sql_query("""
            SELECT kind AS Detector, COALESCE(model_name,'—') AS Model, cutoff AS Cutoff,
                COUNT(*) AS Alerts, COUNT(verdict) AS Adjudicated,
                SUM(verdict='Confirmed threat') AS Confirmed,
                SUM(verdict='False alarm') AS "False alarms",
                SUM(verdict='Inconclusive') AS Inconclusive,
                COUNT(CASE WHEN reviewed IS NOT NULL AND verdict IS NULL THEN 1 END) AS "Legacy reviews"
            FROM events WHERE received>=? AND finding IS NOT NULL
            GROUP BY kind,model_name,cutoff ORDER BY kind,model_name,cutoff
        """,db,params=[since])
    if frame.empty:
        st.info("No alerts in the retention window.")
        return
    counts = ["Confirmed","False alarms","Inconclusive"]
    frame[counts] = frame[counts].fillna(0).astype(int)
    st.dataframe(frame, hide_index=True, width="stretch")
    st.caption("Counts describe reviewed alerts at the recorded cutoff. Missed attacks require independently labeled flows.")


def show_trial(since, now):
    st.subheader("Extra Trees background trial")
    today = datetime.fromtimestamp(now, timezone.utc).date()
    yesterday = datetime.fromtimestamp(since, timezone.utc).date()
    day = st.selectbox("Receipt day (UTC)", [today, yesterday])
    start = datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc).timestamp()
    args = (max(since,start),start+86400)
    cohort = "kind='Model' AND received>=? AND received<? AND extra_score IS NOT NULL"
    only = "extra_score>=extra_cutoff AND xgb_score<xgb_cutoff"
    with closing(connect()) as db:
        totals = db.execute(f"""SELECT COUNT(*), COUNT(CASE WHEN {only} THEN 1 END),
            COUNT(trial_verdict) FROM events WHERE {cohort}""",args).fetchone()
        sample = pd.read_sql_query(f"""
            SELECT id AS ID,source AS Sensor,external_id AS "Sensor flow ID",
                datetime(observed,'unixepoch') AS "Observed (UTC)",source_ip AS Source,remote_ip AS Peer,port AS Port,
                score AS "Primary score", model_name AS "Primary model", extra_score AS "Extra Trees",
                xgb_score AS XGBoost,extra_cutoff AS "Extra Trees cutoff",xgb_cutoff AS "XGBoost cutoff",
                trial_verdict AS Verdict
            FROM events WHERE {cohort} AND {only} ORDER BY sample_rank,id LIMIT 20
        """,db,params=args)
        decisions = db.execute(f"""SELECT trial_verdict,COUNT(*) FROM events WHERE {cohort}
            AND trial_verdict IS NOT NULL GROUP BY trial_verdict""",args).fetchall()
    st.write(f"{totals[0]:,} compared flows · {totals[1]:,} flagged only by Extra Trees versus XGBoost · {totals[2]:,} trial verdicts")
    if decisions:
        st.caption(" · ".join(f"{row[0]}: {row[1]}" for row in decisions))
    if sample.empty:
        st.info("No Extra Trees-only flows to review for this day.")
        return
    st.caption("Up to 20 flows sampled by a stable hash of sensor and flow ID. Membership can change as new flows arrive. Trial verdicts stay separate from primary alerts.")
    st.dataframe(sample, hide_index=True, width="stretch")
    pending = sample[sample["Verdict"].isna()]
    if not pending.empty:
        verdict_form({int(row.ID):f"#{row.ID} · {row.Sensor}" for row in pending.itertuples()},trial=True)
