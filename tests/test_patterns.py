"""Boundary checks for the observation-time pattern rules."""

from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

from intrusion_monitor import patterns, store

SOURCE = "192.0.2.10"
PEER = "198.51.100.5"
T = 1_000_000.0


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "events.sqlite3"
    store.initialize(path)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


def add_flow(db, *, port=80, peer=PEER, observed=T, source=SOURCE, suffix="0"):
    db.execute("""
        INSERT INTO events(received,kind,source,external_id,source_ip,observed,remote_ip,port)
        VALUES(?,'Model','sensor',?,?,?,?,?)
    """, (observed, f"{source}-{observed}-{port}-{suffix}", source, observed, peer, port))


def findings(db):
    return db.execute("SELECT * FROM events WHERE kind='Pattern'").fetchall()


def test_port_limit_opens_one_finding(db):
    for index in range(12):
        add_flow(db, port=1000 + index, suffix=str(index))
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T)
    db.commit()
    rows = findings(db)
    assert len(rows) == 1
    assert rows[0]["finding"] == "12 distinct destination ports in 60s"
    assert rows[0]["distinct_ports"] == 12


def test_below_port_limit_stays_open(db):
    for index in range(11):
        add_flow(db, port=1000 + index, suffix=str(index))
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T)
    db.commit()
    assert findings(db) == []
    assert db.execute("SELECT MAX(distinct_ports) FROM events").fetchone()[0] == 11


def test_peer_limit_opens_finding(db):
    for index in range(20):
        add_flow(db, port=80, suffix=str(index))
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T)
    db.commit()
    rows = findings(db)
    assert len(rows) == 1
    assert rows[0]["finding"] == "20 flows to the same peer in 60s"
    assert rows[0]["peer_flows"] == 20


def test_below_peer_limit_stays_open(db):
    for index in range(19):
        add_flow(db, port=80, suffix=str(index))
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T)
    db.commit()
    assert findings(db) == []


def test_window_excludes_observations_older_than_the_window(db):
    add_flow(db, port=80, observed=T - 60, suffix="old")
    for index in range(11):
        add_flow(db, port=1000 + index, suffix=str(index))
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T)
    db.commit()
    assert findings(db) == []


def test_late_observation_recomputes_the_window(db):
    for index in range(11):
        add_flow(db, port=1000 + index, suffix=str(index))
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T)
    db.commit()
    assert findings(db) == []

    add_flow(db, port=1011, suffix="late")
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T + 5)
    db.commit()
    rows = findings(db)
    assert len(rows) == 1
    assert rows[0]["distinct_ports"] == 12


def test_findings_are_coalesced_per_source_and_minute(db):
    for index in range(12):
        add_flow(db, port=1000 + index, suffix=str(index))
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T)
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T + 1)
    db.commit()
    assert len(findings(db)) == 1


def test_sources_do_not_share_windows(db):
    for index in range(6):
        add_flow(db, port=1000 + index, source="192.0.2.10", suffix=f"a{index}")
        add_flow(db, port=1000 + index, source="192.0.2.11", suffix=f"b{index}")
    db.commit()
    patterns.update_windows(db, "sensor", {"192.0.2.10": [T], "192.0.2.11": [T]}, T)
    db.commit()
    assert findings(db) == []


def test_custom_thresholds_are_used(db):
    for index in range(3):
        add_flow(db, port=1000 + index, suffix=str(index))
    db.commit()
    patterns.update_windows(db, "sensor", {SOURCE: [T]}, T,
                            port_limit=3, peer_limit=99, window=30)
    db.commit()
    rows = findings(db)
    assert len(rows) == 1
    assert rows[0]["finding"] == "3 distinct destination ports in 30s"


def test_flow_context_parses_aware_timestamp():
    source, observed = patterns.flow_context(
        {"source_ip": "192.0.2.10", "observed_at": "2026-12-07T12:00:00+05:30"})
    expected = datetime(2026, 12, 7, 12, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert source == "192.0.2.10"
    assert observed == expected.timestamp()


def test_flow_context_without_metadata():
    assert patterns.flow_context({}) == (None, None)


@pytest.mark.parametrize("flow,message", [
    ({"source_ip": "not-an-ip"}, "source_ip"),
    ({"source_ip": 5}, "source_ip"),
    ({"observed_at": "2026-12-07T12:00:00"}, "timezone"),
    ({"observed_at": 5}, "observed_at"),
])
def test_flow_context_rejects_invalid_metadata(flow, message):
    with pytest.raises(ValueError, match=message):
        patterns.flow_context(flow)
