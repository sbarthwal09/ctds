"""Forward newly appended, newline-terminated CICFlowMeter CSV rows to the local collector."""

import argparse
import csv
from datetime import datetime
from hashlib import sha256
import json
import math
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import time
from zoneinfo import ZoneInfo
import warnings
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from intrusion_monitor.prediction import MODEL_FILES, bundle_warnings, load_bundle
from intrusion_monitor.paths import MODEL_DIR
from intrusion_monitor.store import DB_PATH

INGEST_URL = "http://127.0.0.1:8510/v1/flows"


def csv_row(raw):
    return next(csv.reader([raw.decode("utf-8-sig", errors="replace")], strict=True))


def make_flow(raw, columns, features, file_id, offset, timestamp_format=None, timezone=None):
    fields = csv_row(raw)
    if len(fields) != len(columns):
        raise ValueError("Unexpected field count")
    row = dict(zip(columns, fields))
    values = {}
    for name in features:
        try:
            number = float(row[name])
        except ValueError:
            number = math.nan
        values[name] = number if math.isfinite(number) else None
    fingerprint = sha256(file_id + str(offset).encode() + raw).hexdigest()
    flow = {"id": fingerprint, "destination_ip": row.get("Destination IP") or row.get("Dst IP") or None,
            "source_ip": row.get("Source IP") or row.get("Src IP") or None, "features": values}
    stamp = row.get("Timestamp") or row.get("observed_at")
    if stamp:
        try:
            dt = datetime.strptime(stamp.strip(), timestamp_format) if timestamp_format else datetime.fromisoformat(stamp.strip())
            if dt.tzinfo is None:
                if timezone is None:
                    raise ValueError("Timezone required")
                dt = dt.replace(tzinfo=timezone)
            flow["observed_at"] = dt.isoformat()
        except ValueError:
            warnings.warn("Flow timestamp omitted. Set --timestamp-format and --timezone for this exporter.")
    return flow


def post(sensor, flows, model="random_forest"):
    url = INGEST_URL if model == "random_forest" else f"{INGEST_URL}/{model}"
    request = Request(url,
                      data=json.dumps({"sensor": sensor, "model": model, "flows": flows}, allow_nan=False).encode(),
                      headers={"Content-Type": "application/json"})
    while True:
        try:
            with urlopen(request, timeout=10) as response:
                return json.load(response)
        except HTTPError as exc:
            if exc.code < 500:
                raise ValueError(exc.read().decode(errors="replace")) from exc
        except (URLError, TimeoutError, ConnectionError):
            pass
        print("Collector unavailable. Retrying the same batch in 2 seconds.", flush=True)
        time.sleep(2)


def last_complete_offset(stream, end):
    while end:
        start = max(0, end - 8192)
        stream.seek(start)
        newline = stream.read(end - start).rfind(b"\n")
        if newline >= 0:
            return start + newline + 1
        end = start
    return 0


def checkpoint(target, identity, offset):
    target.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", dir=target.parent, delete=False) as tmp:
        json.dump([identity, offset], tmp)
    temp_path = Path(tmp.name)
    try:
        temp_path.replace(target)
    finally:
        temp_path.unlink(missing_ok=True)


def follow(path, sensor, model="random_forest", timestamp_format=None, timezone=None):
    bundle = load_bundle(MODEL_DIR / MODEL_FILES[model])
    features = bundle["features"]
    for message in bundle_warnings(bundle):
        warnings.warn(message)
    cursor_key = sha256(f"{sensor}\n{path.resolve()}".encode()).hexdigest()
    cursor = DB_PATH.parent / "cursors" / f"{cursor_key}.json"
    saved = json.loads(cursor.read_text()) if cursor.is_file() else None
    skip_existing = path.exists() and saved is None
    identity = None
    offset = 0
    print(f"Watching {path} for completed flow records. Press Ctrl+C to stop.", flush=True)
    while True:
        try:
            stream = path.open("rb")
        except FileNotFoundError:
            time.sleep(1)
            continue
        flows = []
        with stream:
            stat = os.fstat(stream.fileno())
            this_file = (stat.st_dev, stat.st_ino)
            if this_file != identity or stat.st_size < offset:
                header = stream.readline()
                if not header.endswith(b"\n"):
                    time.sleep(0.5)
                    continue
                columns = [value.strip() for value in csv_row(header)]
                if any(columns.count(name) != 1 for name in features):
                    raise ValueError("The CSV must include each of the 16 model features exactly once.")
                offset = stream.tell()
                if identity is None and saved and tuple(saved[0]) == this_file and saved[1] <= stat.st_size:
                    offset = saved[1]
                elif identity is None and skip_existing:
                    offset = last_complete_offset(stream, stat.st_size)
                identity = this_file
                file_id = f"{path.resolve()}:{identity}:".encode()
                checkpoint(cursor, identity, offset)
                print("Sensor attached.", flush=True)
            stream.seek(offset)
            for _ in range(128):
                position = stream.tell()
                raw = stream.readline()
                if not raw.endswith(b"\n"):
                    break
                if raw.strip():
                    flows.append(make_flow(raw, columns, features, file_id, position, timestamp_format, timezone))
                offset = stream.tell()
        if flows:
            print(post(sensor, flows, model), flush=True)
            checkpoint(cursor, identity, offset)
        else:
            time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="Append-only CSV written by the local flow exporter")
    parser.add_argument("--sensor", required=True, help="Stable name for this export source")
    parser.add_argument("--model", choices=MODEL_FILES, default="random_forest")
    parser.add_argument("--timestamp-format", help="Timestamp format for non-ISO exporter dates")
    parser.add_argument("--timezone", type=ZoneInfo, help="IANA timezone for timestamps without an offset")
    args = parser.parse_args()
    try:
        follow(args.csv, args.sensor, args.model, args.timestamp_format, args.timezone)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
