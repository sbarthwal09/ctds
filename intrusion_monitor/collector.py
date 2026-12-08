"""Receive flow exports and monitor established TCP connections on this host."""

import argparse
from collections import defaultdict, deque
from contextlib import closing
from http.client import HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import hashlib
import logging
from logging.handlers import RotatingFileHandler
import math
import os
import socket
import sqlite3
import subprocess
import sys
from threading import Event, Thread
import time
from urllib.request import urlopen

import pandas as pd
import psutil

from intrusion_monitor.prediction import (
    MODEL_FILES, bundle_warnings, load_bundle, prepare_features, score_features,
)
from intrusion_monitor.paths import EXTRA_TREES_PATH, MODEL_DIR, PROJECT_ROOT
from intrusion_monitor.patterns import flow_context, update_windows
from intrusion_monitor.store import DB_PATH, connect, host_update, initialize

PORT = 8510
MAX_BODY = 1024 * 1024
MAX_BATCH = 256
PORT_LIMIT = 12
PEER_LIMIT = 20
WINDOW = 60
DASHBOARD_PORT = 8501
DASHBOARD_PORTS = range(DASHBOARD_PORT, DASHBOARD_PORT + 10)

LOG = logging.getLogger("intrusion_monitor.collector")


def configure_logging():
    """Write collector diagnostics beside the event history, once per process."""
    if LOG.handlers:
        return
    directory = DB_PATH.parent / "logs"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(directory / "collector.log", maxBytes=1_000_000,
                                      backupCount=3, encoding="utf-8")
    except OSError:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        return
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    LOG.addHandler(handler)
    LOG.setLevel(logging.INFO)
    LOG.propagate = False


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Use a positive whole number.")
    return number


def env_int(name, default):
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return positive(raw)
    except (TypeError, ValueError, argparse.ArgumentTypeError):
        raise SystemExit(f"{name} must be a positive whole number.") from None


class HostMonitor:
    def __init__(self, port_limit=PORT_LIMIT, window=WINDOW):
        self.port_limit = port_limit
        self.window = window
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
            while history and history[0][0] <= now - self.window:
                history.popleft()
            if not history:
                del self.recent[key]
        self.last_alert = {key: ts for key, ts in self.last_alert.items() if ts > now - self.window}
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
                if key not in self.last_alert and len({p for _, p in history}) >= self.port_limit:
                    finding = f"{self.port_limit} distinct remote ports in {self.window}s"
                    self.last_alert[key] = now
            source = f"{names[pid]} ({pid})" if pid else names[pid]
            records.append((now, "Host", source, None, remote, port, None, None, finding))
        return records, len(current)


def monitor_host(stop, path, rules):
    monitor = HostMonitor(rules["port_limit"], rules["window"])
    next_prune = 0
    while not stop.is_set():
        now = time.time()
        try:
            records, count = monitor.sample(psutil.net_connections(kind="tcp"), now)
            status = "Monitoring"
        except (psutil.Error, OSError) as exc:
            records, count, status = [], None, f"Host sensor unavailable ({type(exc).__name__})"
            monitor = HostMonitor(rules["port_limit"], rules["window"])
        prune = now >= next_prune
        host_update(path, records, status, count, prune)
        if prune:
            next_prune = now + 60
        stop.wait(2)


def identifier(value, field):
    if not isinstance(value, str) or not value.strip() or len(value) > 128:
        raise ValueError(f"{field} requires 1 to 128 characters.")
    return value.strip()


def ingest(payload, bundle, path, shadow=None, rules=None):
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
        if address is not None and not isinstance(address, str):
            raise ValueError("destination_ip must be an IP address string.")
        try:
            addresses.append(str(ip_address(address)) if address is not None else None)
        except ValueError:
            raise ValueError("destination_ip must be an IP address string.") from None
        values = flow.get("features")
        if not isinstance(values, dict) or any(name not in values for name in features):
            raise ValueError("Include all model measurements in features.")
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
        update_windows(db, sensor, affected, now, **(rules or {}))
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
            details = {key: {"features": b["features"], "cutoff": b["threshold"],
                             "budget": b.get("validation_budget")}
                       for key, b in self.server.models.items()}
            self.reply(200, {"service": "flow-collector", "model": self.server.models["random_forest"]["model_name"],
                             "available_models": list(self.server.models),
                             "model_details": details,
                             "rules": self.server.rules,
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
            result = ingest(payload, self.server.models[key], self.server.db_path,
                            getattr(self.server,"shadow",None), self.server.rules)
        except (ValueError, RecursionError) as exc:
            return self.reply(400, {"error": str(exc)})
        except sqlite3.Error as exc:
            LOG.warning("Event store unavailable: %s", exc)
            return self.reply(503, {"error": "Event store busy; retry the batch."})
        except socket.timeout:
            return self.reply(408, {"error": "Request timed out"})
        except Exception:
            LOG.exception("Unhandled ingest failure")
            return self.reply(500, {"error": "Collector could not process the batch."})
        self.reply(200, result)

    def log_message(self, *args):
        pass


def dashboard_health(port=DASHBOARD_PORT):
    """Return True when a Streamlit server already answers on the loopback port."""
    try:
        with urlopen(f"http://127.0.0.1:{port}/_stcore/health", timeout=1) as response:
            return response.status == 200 and response.read(16).strip() == b"ok"
    except (OSError, HTTPException, ValueError):
        return False


def available_dashboard_port():
    for port in DASHBOARD_PORTS:
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    return None


def start_dashboard():
    """Start Streamlit on a free loopback port, reusing an instance already running."""
    if dashboard_health():
        print(f"Dashboard already running at http://127.0.0.1:{DASHBOARD_PORT}", flush=True)
        return None
    port = available_dashboard_port()
    if port is None:
        print("No free dashboard port near 8501. Collection continues without a dashboard.", flush=True)
        return None
    process = subprocess.Popen(
        [sys.executable, "-m", "streamlit", "run", "app.py",
         "--server.address=127.0.0.1", f"--server.port={port}", "--server.headless=true"],
        cwd=PROJECT_ROOT,
    )
    return process, port


def serve(with_dashboard, rules=None):
    rules = {"port_limit": PORT_LIMIT, "peer_limit": PEER_LIMIT, "window": WINDOW, **(rules or {})}
    models = {}
    for key, filename in MODEL_FILES.items():
        path = MODEL_DIR / filename
        if not path.is_file():
            if key == "random_forest":
                raise ValueError(f"Missing model bundle: {path}. Run the export cells in notebooks/model.ipynb.")
            continue
        bundle = load_bundle(path)
        for message in bundle_warnings(bundle):
            LOG.warning(message)
        models[key] = bundle
    with ThreadingHTTPServer(("127.0.0.1", PORT), Receiver) as server:
        server.models, server.db_path = models, DB_PATH
        server.rules = rules
        server.shadow = None
        if EXTRA_TREES_PATH.is_file() and "xgboost" in models:
            extra = load_bundle(EXTRA_TREES_PATH)
            for message in bundle_warnings(extra):
                LOG.warning(message)
            if any(b["features"] != extra["features"] for b in models.values()):
                raise ValueError("The trial and primary models require matching feature schemas.")
            server.shadow = (extra, models["xgboost"])
        initialize()
        stop = Event()
        worker = Thread(target=monitor_host, args=(stop, DB_PATH, rules), daemon=True)
        worker.start()
        dashboard = None
        try:
            if with_dashboard:
                started = start_dashboard()
                if started is not None:
                    dashboard, dashboard_port = started
                    print(f"Dashboard at http://127.0.0.1:{dashboard_port}", flush=True)
            server.timeout = 0.5
            print(f"Receiving flow exports at http://127.0.0.1:{PORT}/v1/flows", flush=True)
            LOG.info("Collector listening on 127.0.0.1:%s with rules %s", PORT, rules)
            while worker.is_alive():
                server.handle_request()
                if dashboard is not None and dashboard.poll() is not None:
                    print(f"Dashboard exited ({dashboard.returncode}); collection continues.", flush=True)
                    dashboard = None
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
    parser.add_argument("--port-limit", type=positive,
                        default=env_int("FLOW_PORT_LIMIT", PORT_LIMIT),
                        help=f"Distinct destination ports that open a host finding (default {PORT_LIMIT})")
    parser.add_argument("--peer-limit", type=positive,
                        default=env_int("FLOW_PEER_LIMIT", PEER_LIMIT),
                        help=f"Flows to one peer that open a pattern finding (default {PEER_LIMIT})")
    parser.add_argument("--window", type=positive,
                        default=env_int("FLOW_WINDOW", WINDOW),
                        help=f"Detection window in seconds (default {WINDOW})")
    args = parser.parse_args()
    configure_logging()
    rules = {"port_limit": args.port_limit, "peer_limit": args.peer_limit, "window": args.window}
    try:
        serve(args.dashboard, rules)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
