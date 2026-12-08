"""CSV row parsing, offset discovery, and checkpointing in the forwarder."""

from hashlib import sha256
from io import BytesIO
import json
from zoneinfo import ZoneInfo

import pytest

from intrusion_monitor import forwarder

COLUMNS = ["Destination Port", "Flow Duration", "Source IP", "Destination IP", "Timestamp"]
FEATURES = ["Destination Port", "Flow Duration"]


def make(raw, **options):
    return forwarder.make_flow(raw, COLUMNS, FEATURES, b"file:", 0, **options)


def test_last_complete_offset_stops_at_the_last_newline():
    payload = b"one\ntwo\nthree"
    assert forwarder.last_complete_offset(BytesIO(payload), len(payload)) == len(b"one\ntwo\n")


def test_last_complete_offset_handles_empty_files():
    assert forwarder.last_complete_offset(BytesIO(b""), 0) == 0


def test_last_complete_offset_without_newline_returns_zero():
    payload = b"unfinished"
    assert forwarder.last_complete_offset(BytesIO(payload), len(payload)) == 0


def test_last_complete_offset_scans_past_the_first_chunk():
    payload = b"x" * 20_000 + b"\n" + b"tail"
    assert forwarder.last_complete_offset(BytesIO(payload), len(payload)) == 20_001


def test_make_flow_reads_measurements_and_context():
    raw = b"443,10.5,192.0.2.10,198.51.100.5,2026-12-07T12:00:00+05:30\n"
    flow = make(raw)
    assert flow["id"] == sha256(b"file:" + b"0" + raw).hexdigest()
    assert flow["features"] == {"Destination Port": 443.0, "Flow Duration": 10.5}
    assert flow["source_ip"] == "192.0.2.10"
    assert flow["destination_ip"] == "198.51.100.5"
    assert flow["observed_at"] == "2026-12-07T12:00:00+05:30"


def test_make_flow_maps_invalid_numbers_to_none():
    flow = make(b"443,not-a-number,,,\n")
    assert flow["features"] == {"Destination Port": 443.0, "Flow Duration": None}


def test_make_flow_applies_timestamp_format_and_timezone():
    raw = b"443,10,192.0.2.10,198.51.100.5,07/12/2026 12:00:00\n"
    flow = make(raw, timestamp_format="%d/%m/%Y %H:%M:%S", timezone=ZoneInfo("Asia/Kolkata"))
    assert flow["observed_at"] == "2026-12-07T12:00:00+05:30"


def test_make_flow_omits_naive_timestamp_without_timezone():
    raw = b"443,10,192.0.2.10,198.51.100.5,07/12/2026 12:00:00\n"
    with pytest.warns(UserWarning, match="timestamp"):
        flow = make(raw, timestamp_format="%d/%m/%Y %H:%M:%S")
    assert "observed_at" not in flow


def test_make_flow_omits_unparseable_timestamp():
    with pytest.warns(UserWarning, match="timestamp"):
        flow = make(b"443,10,,,not-a-date\n")
    assert "observed_at" not in flow


def test_make_flow_rejects_wrong_field_count():
    with pytest.raises(ValueError, match="field count"):
        make(b"443,10\n")


def test_checkpoint_round_trips(tmp_path):
    target = tmp_path / "cursors" / "cursor.json"
    forwarder.checkpoint(target, (11, 22), 128)
    assert json.loads(target.read_text()) == [[11, 22], 128]
    assert [path.name for path in target.parent.iterdir()] == [target.name]
