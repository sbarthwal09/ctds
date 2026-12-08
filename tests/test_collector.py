"""Ingest validation, receiver endpoints, and dashboard launch helpers."""

from contextlib import closing
import http.client
import json
import sqlite3
import threading

import pandas as pd
import pytest

from intrusion_monitor import collector, store

FEATURES = ["Destination Port", "Flow Duration"]
BUNDLE = {"pipeline": None, "features": FEATURES, "threshold": 0.5, "model_name": "Fake"}


def flow(**fields):
    data = {"id": "flow-1", "features": {"Destination Port": 443, "Flow Duration": 10.0}}
    data.update(fields)
    return data


def payload(**overrides):
    data = {"sensor": "sensor-a", "flows": [flow()]}
    data.update(overrides)
    return data


def make_db(tmp_path):
    path = tmp_path / "events.sqlite3"
    store.initialize(path)
    return path


@pytest.fixture
def fake_scoring(monkeypatch):
    def score_features(frame, bundle):
        return pd.DataFrame({"Attack score": [0.9] * len(frame)}, index=frame.index)
    monkeypatch.setattr(collector, "score_features", score_features)


def test_ingest_scores_and_flags(tmp_path, fake_scoring):
    path = make_db(tmp_path)
    assert collector.ingest(payload(), BUNDLE, path) == {"accepted": 1, "duplicates": 0}
    with closing(store.connect(path)) as db:
        row = db.execute("SELECT * FROM events").fetchone()
    assert (row["kind"], row["score"], row["finding"]) == ("Model", 0.9, "Model flagged flow")


def test_ingest_accepts_duplicate_ids_once(tmp_path, fake_scoring):
    path = make_db(tmp_path)
    collector.ingest(payload(), BUNDLE, path)
    assert collector.ingest(payload(), BUNDLE, path) == {"accepted": 0, "duplicates": 1}


def test_ingest_below_cutoff_is_not_flagged(tmp_path, monkeypatch):
    path = make_db(tmp_path)

    def score_features(frame, bundle):
        return pd.DataFrame({"Attack score": [0.1] * len(frame)}, index=frame.index)

    monkeypatch.setattr(collector, "score_features", score_features)
    collector.ingest(payload(), BUNDLE, path)
    with closing(store.connect(path)) as db:
        row = db.execute("SELECT * FROM events").fetchone()
    assert row["finding"] is None


def test_ingest_records_shadow_scores(tmp_path, monkeypatch):
    def score_features(frame, bundle):
        value = 0.9 if bundle["model_name"] == "Fake" else 0.4
        return pd.DataFrame({"Attack score": [value] * len(frame)}, index=frame.index)

    monkeypatch.setattr(collector, "score_features", score_features)
    path = make_db(tmp_path)
    extra = {"pipeline": None, "features": FEATURES, "threshold": 0.6, "model_name": "Extra"}
    collector.ingest(payload(), BUNDLE, path, shadow=(extra, BUNDLE))
    with closing(store.connect(path)) as db:
        row = db.execute("SELECT * FROM events").fetchone()
    assert (row["extra_score"], row["extra_cutoff"]) == (0.4, 0.6)
    assert (row["xgb_score"], row["xgb_cutoff"]) == (0.9, 0.5)
    assert len(row["sample_rank"]) == 64


@pytest.mark.parametrize("invalid", [
    [],
    {"flows": [flow()]},
    {"sensor": "s", "flows": []},
    {"sensor": "s", "flows": [flow() for _ in range(257)]},
    {"sensor": "s", "flows": ["not-a-flow"]},
    {"sensor": "s", "flows": [flow(id="")]},
    {"sensor": "s", "flows": [flow(id="x" * 129)]},
    {"sensor": "s", "flows": [flow(destination_ip=5)]},
    {"sensor": "s", "flows": [flow(destination_ip="not-an-ip")]},
    {"sensor": "s", "flows": [flow(features={"Destination Port": 443})]},
    {"sensor": "s", "flows": [flow(features={"Destination Port": 443,
                                              "Flow Duration": float("inf")})]},
    {"sensor": "s", "flows": [flow(features={"Destination Port": None, "Flow Duration": None})]},
    {"sensor": "s", "flows": [flow(features={"Destination Port": 70000, "Flow Duration": 1})]},
    {"sensor": "s", "flows": [flow(features={"Destination Port": 1.5, "Flow Duration": 1})]},
    {"sensor": "s", "flows": [flow(source_ip="not-an-ip")]},
    {"sensor": "s", "flows": [flow(observed_at="2026-12-07T12:00:00")]},
])
def test_ingest_rejects_invalid_payloads(tmp_path, invalid):
    with pytest.raises(ValueError):
        collector.ingest(invalid, BUNDLE, make_db(tmp_path))


@pytest.fixture
def receiver(tmp_path, fake_scoring):
    path = make_db(tmp_path)
    server = collector.ThreadingHTTPServer(("127.0.0.1", 0), collector.Receiver)
    server.models = {"random_forest": BUNDLE}
    server.db_path = path
    server.rules = {"port_limit": 12, "peer_limit": 20, "window": 60}
    server.shadow = None
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def request(server, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        return response.status, (json.loads(data) if data else None)
    finally:
        connection.close()


def test_health_describes_models_and_rules(receiver):
    status, body = request(receiver, "GET", "/health")
    assert status == 200
    assert body["service"] == "flow-collector"
    assert body["available_models"] == ["random_forest"]
    assert body["rules"] == {"port_limit": 12, "peer_limit": 20, "window": 60}
    assert body["model_details"]["random_forest"]["cutoff"] == 0.5
    assert body["flow_context"] is True


def test_unknown_routes_are_rejected(receiver):
    assert request(receiver, "GET", "/nope") == (404, {"error": "Unknown route"})
    assert request(receiver, "POST", "/nope") == (404, {"error": "Unknown route"})


def test_browser_origins_are_rejected(receiver):
    status, body = request(receiver, "POST", "/v1/flows", body=json.dumps(payload()),
                            headers={"Content-Type": "application/json",
                                     "Origin": "http://example.test"})
    assert status == 403
    assert "local sensor" in body["error"]


def test_non_json_content_type_is_rejected(receiver):
    status, body = request(receiver, "POST", "/v1/flows", body="{}",
                            headers={"Content-Type": "text/plain"})
    assert status == 415
    assert "application/json" in body["error"]


def test_oversized_bodies_are_rejected(receiver):
    status, body = request(receiver, "POST", "/v1/flows", body=b"",
                            headers={"Content-Type": "application/json",
                                     "Content-Length": str(collector.MAX_BODY + 1)})
    assert status == 413
    assert "1 MiB" in body["error"]


def test_invalid_json_is_rejected(receiver):
    status, body = request(receiver, "POST", "/v1/flows", body="{broken",
                            headers={"Content-Type": "application/json"})
    assert status == 400


def test_model_must_match_the_endpoint(receiver):
    body = payload(model="xgboost")
    status, data = request(receiver, "POST", "/v1/flows", body=json.dumps(body),
                           headers={"Content-Type": "application/json"})
    assert status == 400
    assert "match" in data["error"]


def test_missing_model_is_reported(receiver):
    body = payload(model="xgboost")
    status, data = request(receiver, "POST", "/v1/flows/xgboost", body=json.dumps(body),
                           headers={"Content-Type": "application/json"})
    assert status == 400
    assert "Available models" in data["error"]


def test_valid_flows_are_accepted(receiver):
    body = json.dumps(payload())
    headers = {"Content-Type": "application/json"}
    assert request(receiver, "POST", "/v1/flows", body=body, headers=headers) == (
        200, {"accepted": 1, "duplicates": 0})
    assert request(receiver, "POST", "/v1/flows", body=body, headers=headers) == (
        200, {"accepted": 0, "duplicates": 1})


def test_store_failures_report_service_unavailable(receiver, monkeypatch):
    def locked(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(collector, "ingest", locked)
    status, body = request(receiver, "POST", "/v1/flows", body=json.dumps(payload()),
                            headers={"Content-Type": "application/json"})
    assert status == 503
    assert "busy" in body["error"]


def test_unexpected_failures_report_internal_error(receiver, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom")
    monkeypatch.setattr(collector, "ingest", broken)
    status, body = request(receiver, "POST", "/v1/flows", body=json.dumps(payload()),
                            headers={"Content-Type": "application/json"})
    assert status == 500
    assert "could not process" in body["error"]


def test_start_dashboard_reuses_a_running_instance(monkeypatch):
    monkeypatch.setattr(collector, "dashboard_health", lambda port=collector.DASHBOARD_PORT: True)
    assert collector.start_dashboard() is None


def test_start_dashboard_skips_when_no_port_is_free(monkeypatch):
    monkeypatch.setattr(collector, "dashboard_health", lambda port=collector.DASHBOARD_PORT: False)
    monkeypatch.setattr(collector, "available_dashboard_port", lambda: None)
    assert collector.start_dashboard() is None


def test_start_dashboard_uses_the_next_free_port(monkeypatch):
    seen = {}

    def fake_popen(command, cwd):
        seen["command"] = command
        return "process"

    monkeypatch.setattr(collector, "dashboard_health", lambda port=collector.DASHBOARD_PORT: False)
    monkeypatch.setattr(collector, "available_dashboard_port", lambda: 8502)
    monkeypatch.setattr(collector.subprocess, "Popen", fake_popen)
    assert collector.start_dashboard() == ("process", 8502)
    assert "--server.port=8502" in seen["command"]
    assert "--server.address=127.0.0.1" in seen["command"]
