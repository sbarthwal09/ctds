"""Verdict, migration, and retention behaviour of the event store."""

from contextlib import closing
import sqlite3
import time

import pytest

from intrusion_monitor import store


def insert_event(path, **values):
    with closing(store.connect(path)) as db, db:
        columns = ", ".join(values)
        marks = ", ".join("?" for _ in values)
        cursor = db.execute(f"INSERT INTO events({columns}) VALUES({marks})", tuple(values.values()))
        return cursor.lastrowid


def test_first_verdict_wins(tmp_path):
    path = tmp_path / "events.sqlite3"
    store.initialize(path)
    event_id = insert_event(path, received=0.0, kind="Pattern", source="sensor",
                            external_id="p1", finding="12 ports")
    assert store.record_verdict(event_id, "Confirmed threat", path=path) is True
    assert store.record_verdict(event_id, "False alarm", path=path) is False


def test_unsupported_verdict_is_rejected(tmp_path):
    path = tmp_path / "events.sqlite3"
    store.initialize(path)
    event_id = insert_event(path, received=0.0, kind="Pattern", source="sensor",
                            external_id="p1", finding="12 ports")
    with pytest.raises(ValueError, match="supported"):
        store.record_verdict(event_id, "Ignore", path=path)


def test_trial_verdict_requires_extra_trees_only_row(tmp_path):
    path = tmp_path / "events.sqlite3"
    store.initialize(path)
    event_id = insert_event(path, received=1.0, kind="Model", source="sensor", external_id="m1",
                            extra_score=0.9, extra_cutoff=0.5, xgb_score=0.1, xgb_cutoff=0.2)
    assert store.record_verdict(event_id, "Confirmed threat", trial=True, path=path) is True
    assert store.record_verdict(event_id, "False alarm", trial=True, path=path) is False


def test_trial_verdict_rejects_shared_flags(tmp_path):
    path = tmp_path / "events.sqlite3"
    store.initialize(path)
    event_id = insert_event(path, received=1.0, kind="Model", source="sensor", external_id="m1",
                            extra_score=0.9, extra_cutoff=0.5, xgb_score=0.9, xgb_cutoff=0.2)
    assert store.record_verdict(event_id, "Confirmed threat", trial=True, path=path) is False


def test_initialize_migrates_a_legacy_schema(tmp_path):
    path = tmp_path / "events.sqlite3"
    legacy = sqlite3.connect(path)
    legacy.executescript("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, received REAL NOT NULL,
            kind TEXT NOT NULL, source TEXT NOT NULL, external_id TEXT,
            remote_ip TEXT, port INTEGER, score REAL, cutoff REAL,
            finding TEXT, reviewed REAL,
            UNIQUE(kind, source, external_id)
        );
        INSERT INTO events(received,kind,source,external_id) VALUES(0,'Host','proc','old');
    """)
    legacy.commit()
    legacy.close()

    store.initialize(path)

    with closing(store.connect(path)) as db:
        columns = {row["name"] for row in db.execute("PRAGMA table_info(events)")}
        assert {"model_name", "verdict", "source_ip", "sample_rank", "trial_verdict"} <= columns
        assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


def test_retention_prune_removes_old_rows(tmp_path):
    path = tmp_path / "events.sqlite3"
    store.initialize(path)
    now = time.time()
    insert_event(path, received=now - store.RETENTION - 10, kind="Host", source="proc", external_id="old")
    insert_event(path, received=now, kind="Host", source="proc", external_id="new")

    store.host_update(path, [], "Monitoring", 4, prune=True)

    with closing(store.connect(path)) as db:
        ids = [row["external_id"] for row in db.execute("SELECT external_id FROM events")]
        state = db.execute("SELECT * FROM collector").fetchone()
    assert ids == ["new"]
    assert state["status"] == "Monitoring"
    assert state["connections"] == 4


def test_host_update_records_snapshot(tmp_path):
    path = tmp_path / "events.sqlite3"
    store.initialize(path)
    rows = [(1.0, "Host", "proc (1)", None, "198.51.100.5", 443, None, None, None)]
    store.host_update(path, rows, "Monitoring", 7)
    with closing(store.connect(path)) as db:
        event = db.execute("SELECT * FROM events").fetchone()
    assert event["kind"] == "Host"
    assert event["port"] == 443
