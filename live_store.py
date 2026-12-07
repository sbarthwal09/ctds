"""Local event storage shared by the collector and the dashboard."""

from contextlib import closing
from pathlib import Path
import os
import sqlite3
import time

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("FLOW_MONITOR_DIR", ROOT / ".runtime")) / "events.sqlite3"
RETENTION = 24 * 3600
VERDICTS = ("Confirmed threat", "False alarm", "Inconclusive")


def connect(path=DB_PATH):
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    return db


def initialize(path=DB_PATH):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(connect(path)) as db:
        db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, received REAL NOT NULL,
                kind TEXT NOT NULL, source TEXT NOT NULL, external_id TEXT,
                remote_ip TEXT, port INTEGER, score REAL, cutoff REAL,
                finding TEXT, reviewed REAL,
                UNIQUE(kind, source, external_id)
            );
            CREATE INDEX IF NOT EXISTS events_time ON events(received);
            CREATE INDEX IF NOT EXISTS open_findings ON events(id)
                WHERE finding IS NOT NULL AND reviewed IS NULL;
            CREATE TABLE IF NOT EXISTS collector (
                id INTEGER PRIMARY KEY CHECK(id=1), heartbeat REAL, status TEXT,
                connections INTEGER
            );
        """)
        db.execute("BEGIN IMMEDIATE")
        existing = {row["name"] for row in db.execute("PRAGMA table_info(events)")}
        fields = {"model_name":"TEXT", "verdict":"TEXT", "source_ip":"TEXT", "observed":"REAL",
                  "distinct_ports":"INTEGER", "peer_flows":"INTEGER", "extra_score":"REAL",
                  "extra_cutoff":"REAL", "xgb_score":"REAL", "xgb_cutoff":"REAL",
                  "sample_rank":"TEXT", "trial_verdict":"TEXT", "trial_reviewed":"REAL"}
        for name, dtype in fields.items():
            if name not in existing:
                db.execute(f"ALTER TABLE events ADD COLUMN {name} {dtype}")
        db.execute("CREATE INDEX IF NOT EXISTS source_time ON events(source,source_ip,observed) WHERE kind='Model'")
        db.commit()


def save_events(db, rows, model_name=None):
    return db.executemany("""
        INSERT INTO events(received,kind,source,external_id,remote_ip,port,score,cutoff,finding,model_name)
        VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(kind,source,external_id) DO NOTHING
    """, ((*row, model_name) for row in rows)).rowcount


def host_update(path, rows, status, count, prune=False):
    now = time.time()
    with closing(connect(path)) as db, db:
        save_events(db, rows)
        db.execute("INSERT OR REPLACE INTO collector VALUES(1,?,?,?)", (now, status, count))
        if prune:
            db.execute("DELETE FROM events WHERE received < ?", (now - RETENTION,))


def mark_reviewed(ids, path=DB_PATH):
    with closing(connect(path)) as db, db:
        db.executemany("UPDATE events SET reviewed=? WHERE id=? AND finding IS NOT NULL AND reviewed IS NULL",
                       [(time.time(), int(event_id)) for event_id in ids])


def record_verdict(event_id, verdict, *, trial=False, path=DB_PATH):
    if verdict not in VERDICTS:
        raise ValueError("Choose a supported analyst verdict.")
    if trial:
        condition = "extra_score >= extra_cutoff AND xgb_score < xgb_cutoff AND trial_verdict IS NULL"
        assignment = "trial_verdict=?, trial_reviewed=?"
    else:
        condition = "finding IS NOT NULL AND verdict IS NULL"
        assignment = "verdict=?, reviewed=?"
    with closing(connect(path)) as db, db:
        return db.execute(f"UPDATE events SET {assignment} WHERE id=? AND {condition}",
                          (verdict, time.time(), event_id)).rowcount == 1
