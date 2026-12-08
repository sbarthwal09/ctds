"""Timezone-aware rendering for the live activity views."""

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pandas as pd

from intrusion_monitor.dashboard import live

TZ = ZoneInfo("Asia/Calcutta")
RECEIVED = 1_796_716_956.0  # 2026-12-08 08:02:36 UTC / 13:32:36 IST


def event_row(**overrides):
    row = {
        "id": 1, "received": RECEIVED, "kind": "Host", "source": "proc (1)",
        "remote_ip": "198.51.100.5", "port": 443, "score": None, "cutoff": None,
        "finding": None, "reviewed": None, "model_name": None, "verdict": None,
        "source_ip": None, "observed": None, "distinct_ports": None, "peer_flows": None,
    }
    row.update(overrides)
    return row


def test_event_table_formats_received_in_the_requested_zone():
    table = live.event_table([event_row()], TZ)
    assert table.loc[0, "Received (IST)"] == "2026-12-08 13:32:36"
    assert pd.isna(table.loc[0, "Observed (IST)"])


def test_event_table_formats_observed_in_the_requested_zone():
    table = live.event_table([event_row(observed=RECEIVED - 60)], TZ)
    assert table.loc[0, "Observed (IST)"] == "2026-12-08 13:31:36"


def test_activity_counts_use_local_minute_buckets():
    now = RECEIVED
    minute = int(now // 60)
    buckets = [
        {"minute": minute, "kind": "Host", "n": 3},
        {"minute": minute - 1, "kind": "Model", "n": 2},
    ]
    counts = live.activity_counts(buckets, now, TZ)
    assert str(counts.index.tz) == "Asia/Calcutta"
    assert counts.loc[counts.index[-1], "Host"] == 3
    assert counts.loc[counts.index[-2], "Model"] == 2
    expected_start = datetime.fromtimestamp((minute - 59) * 60, tz=timezone.utc).astimezone(TZ)
    assert counts.index[0].to_pydatetime() == expected_start


def test_zone_label_uses_the_abbreviation():
    assert live.zone_label(TZ) == "IST"


def test_dashboard_timezone_prefers_the_browser_zone(monkeypatch):
    class Context:
        timezone = "Asia/Calcutta"
        timezone_offset = -330

    monkeypatch.setattr(live.st, "context", Context())
    assert live.dashboard_timezone() == TZ


def test_dashboard_timezone_falls_back_to_the_browser_offset(monkeypatch):
    class Context:
        timezone = "Not/AZone"
        timezone_offset = -330

    monkeypatch.setattr(live.st, "context", Context())
    tz = live.dashboard_timezone()
    assert datetime(2026, 1, 1, tzinfo=tz).utcoffset() == timedelta(hours=5, minutes=30)
