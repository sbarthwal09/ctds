"""Receive flow exports and monitor established TCP connections on this host."""

import argparse
from collections import defaultdict, deque
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address
import json
import hashlib
import math
import socket
import subprocess
import sys
from threading import Event, Thread
import time

import joblib
import pandas as pd
import psutil

from intrusion_monitor.prediction import MODEL_FILES, prepare_features, score_features
from intrusion_monitor.paths import EXTRA_TREES_PATH, MODEL_DIR, PROJECT_ROOT
from intrusion_monitor.patterns import flow_context, update_windows
from intrusion_monitor.store import DB_PATH, connect, host_update, initialize

PORT = 8510
MAX_BODY = 1024 * 1024
MAX_BATCH = 256
PORT_LIMIT = 12
WINDOW = 60


class HostMonitor:
    def __init__(self):
        self.previous = None
        self.recent = defaultdict(deque)
        self.last_alert = {}

    def sample(self, sockets, now):
        listeners = {c.laddr.port for c in sockets if c.status == psutil.CONN_LISTEN and c.laddr}
        current = {
            (c.pid, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port)
            for c in sockets if c.laddr and c.raddr and c.status == psutil.CONN_ESTABLISHED
            and not ip_address(c.raddr.ip.split("%")[0]).is_loopback
        }
        baseline = self.previous is None
        observed = current if baseline else current - self.previous
        self.previous = current
        for key, history in list(self.recent.items()):
            while history and history[0][0] <= now - WINDOW:
                history.popleft()
            if not history:
                del self.recent[key]
        self.last_alert = {key: ts for key, ts in self.last_alert.items() if ts > now - WINDOW}
        names = {}
        records = []
        for pid, _, local_port, remote, port in observed:
            if pid not in names:
                try:
                    names[pid] = psutil.Process(pid).name() if pid else "Unknown process"
                except psutil.Error:
                    names[pid] = "Unknown process"
            finding = None
            if not baseline and pid and local_port not in listeners:
                key = (pid, remote)
                history = self.recent[key]
                history.append((now, port))
                if key not in self.last_alert and len({p for _, p in history}) >= PORT_LIMIT:
                    finding = f"{PORT_LIMIT} distinct remote ports in {WINDOW}s"
                    self.last_alert[key] = now
            source = f"{names[pid]} ({pid})" if pid else names[pid]
            records.append((now, "Host", source, None, remote, port, None, None, finding))
        return records, len(current)


def monitor_host(stop, path):
    monitor = HostMonitor()
    next_prune = 0
    while not stop.is_set():
        now = time.time()
        try:
            records, count = monitor.sample(psutil.net_connections(kind="tcp"), now)
            status = "Monitoring"
        except (psutil.Error, OSError) as exc:
            records, count, status = [], None, f"Host sensor unavailable ({type(exc).__name__})"
            monitor = HostMonitor()
        prune = now >= next_prune
        host_update(path, records, status, count, prune)
        if prune:
            next_prune = now + 60
        stop.wait(2)


def identifier(value, field):
    if not isinstance(value, str) or not value.strip() or len(value) > 128:
        raise ValueError(f"{field} requires 1 to 128 characters.")
    return value.strip()


def ingest(payload, bundle, path, shadow=None):
    if not isinstance(payload, dict):
        raise ValueError("Expected an object with sensor and flows.")
    sensor = identifier(payload.get("sensor"), "sensor")
    flows = payload.get("flows")
    if not isinstance(flows, list) or not 1 <= len(flows) <= MAX_BATCH:
        raise ValueError(f"Send between 1 and {MAX_BATCH} flows.")
    features = bundle["features"]
    ids, addresses, measurements, contexts = [], [], [], []
    for flow in flows:
        if not isinstance(flow, dict):
            raise ValueError("Each flow must be an object.")
        ids.append(identifier(flow.get("id"), "flow id"))
        contexts.append(flow_context(flow))
        address = flow.get("destination_ip")
        addresses.append(str(ip_address(address)) if isinstance(address, str) else None)
        if address is not None and not isinstance(address, str):
            raise ValueError("destination_ip must be an IP address string.")
        values = flow.get("features")
        if not isinstance(values, dict) or any(name not in values for name in features):
            raise ValueError("Include all 16 model measurements in features.")
        row = [values[name] for name in features]
        if any(value is not None and (type(value) not in (int, float) or
               abs(value) > 3.4e38 or not math.isfinite(value)) for value in row):
            raise ValueError("Measurements must be finite numbers or null.")
        if all(v is None for v in row):
            raise ValueError("The flow has no measurements.")
        port = values["Destination Port"]
        if port is not None and (not 0 <= port <= 65535 or port != int(port)):
            raise ValueError("Destination Port must be an integer from 0 to 65535.")
        measurements.append(row)
    frame = prepare_features(pd.DataFrame(measurements, columns=features), features)
    scores = score_features(frame, bundle)["Attack score"]
    now, cutoff = time.time(), float(bundle["threshold"])
    if shadow:
        extra, xgb = shadow
        extra_scores = score_features(frame, extra)["Attack score"]
        xgb_scores = scores if xgb is bundle else score_features(frame, xgb)["Attack score"]
    inserted = 0
    affected = defaultdict(list)
    with closing(connect(path)) as db, db:
        for i, (flow_id, port, score) in enumerate(zip(ids, frame["Destination Port"], scores)):
            source, observed = contexts[i]
            trial = (None,) * 5
            if shadow:
                rank = hashlib.sha256(json.dumps([sensor, flow_id]).encode()).hexdigest()
                trial = (float(extra_scores.iat[i]), float(extra["threshold"]),
                         float(xgb_scores.iat[i]), float(xgb["threshold"]), rank)
            result = db.execute("""
                INSERT INTO events(received,kind,source,external_id,remote_ip,port,score,cutoff,finding,
                    model_name,source_ip,observed,extra_score,extra_cutoff,xgb_score,xgb_cutoff,sample_rank)
                VALUES(?,'Model',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(kind,source,external_id) DO NOTHING
            """, (now,sensor,flow_id,addresses[i],None if pd.isna(port) else int(port),float(score),cutoff,
                  "Model flagged flow" if score >= cutoff else None,bundle["model_name"],source,observed,*trial))
            inserted += result.rowcount
            if result.rowcount and source is not None and observed is not None:
                affected[source].append(observed)
        update_windows(db, sensor, affected, now)
    return {"accepted": inserted, "duplicates": len(flows) - inserted}


class Receiver(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def reply(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"service": "flow-collector", "model": self.server.models["random_forest"]["model_name"],
                             "available_models": list(self.server.models),
                             "model_details": {key: {"features": b["features"], "cutoff": b["threshold"]}
                                               for key,b in self.server.models.items()},
                             "flow_context": True, "shadow_trial": bool(getattr(self.server,"shadow",None))})
        else:
            self.reply(404, {"error": "Unknown route"})

    def do_POST(self):
        if self.path not in ("/v1/flows", "/v1/flows/xgboost"):
            return self.reply(404, {"error": "Unknown route"})
        if self.headers.get("Origin") or self.headers.get("Host", "").split(":")[0] not in ("127.0.0.1", "localhost"):
            return self.reply(403, {"error": "Use a local sensor client"})
        if self.headers.get_content_type() != "application/json":
            return self.reply(415, {"error": "Expected application/json"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= MAX_BODY:
                return self.reply(413, {"error": "Request must fit within 1 MiB"})
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("Expected an object with sensor and flows.")
            key = "xgboost" if self.path.endswith("/xgboost") else "random_forest"
            if payload.get("model", key) != key:
                raise ValueError("The model in the request must match the scoring endpoint.")
            if key not in self.server.models:
                raise ValueError("Available models: " + ", ".join(self.server.models))
            result = ingest(payload, self.server.models[key], self.server.db_path, getattr(self.server,"shadow",None))
        except (ValueError, RecursionError) as exc:
            return self.reply(400, {"error": str(exc)})
        except socket.timeout:
            return self.reply(408, {"error": "Request timed out"})
        self.reply(200, result)

    def log_message(self, *args):
        pass


def serve(with_dashboard):
    models = {key: joblib.load(MODEL_DIR / filename) for key, filename in MODEL_FILES.items()
              if key == "random_forest" or (MODEL_DIR / filename).is_file()}
    with HTTPServer(("127.0.0.1", PORT), Receiver) as server:
        server.models, server.db_path = models, DB_PATH
        server.shadow = None
        if EXTRA_TREES_PATH.is_file() and "xgboost" in models:
            extra = joblib.load(EXTRA_TREES_PATH)
            if any(b["features"] != extra["features"] for b in models.values()):
                raise ValueError("The trial and primary models require matching feature schemas.")
            server.shadow = (extra, models["xgboost"])
        initialize()
        stop = Event()
        worker = Thread(target=monitor_host, args=(stop, DB_PATH), daemon=True)
        worker.start()
        dashboard = None
        try:
            if with_dashboard:
                dashboard = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "app.py",
                                              "--server.address=127.0.0.1", "--server.port=8501",
                                              "--server.headless=true"], cwd=PROJECT_ROOT)
            server.timeout = 0.5
            print(f"Receiving flow exports at http://127.0.0.1:{PORT}/v1/flows", flush=True)
            while worker.is_alive() and (dashboard is None or dashboard.poll() is None):
                server.handle_request()
            if not worker.is_alive():
                raise RuntimeError("Host monitoring stopped unexpectedly.")
        finally:
            stop.set()
            worker.join(timeout=5)
            if dashboard is not None and dashboard.poll() is None:
                dashboard.terminate()
                dashboard.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dashboard", action="store_true", help="Start the Streamlit app as well")
    try:
        serve(parser.parse_args().dashboard)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
