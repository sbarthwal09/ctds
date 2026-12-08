"""Observation-time evidence for completed flows from an identified source."""

from datetime import datetime
from ipaddress import ip_address
from collections import Counter, deque
from itertools import groupby
from operator import itemgetter
import hashlib
import json

DEFAULT_PORT_LIMIT = 12
DEFAULT_PEER_LIMIT = 20
DEFAULT_WINDOW = 60


def flow_context(flow):
    source = flow.get("source_ip")
    if source is not None:
        if not isinstance(source, str):
            raise ValueError("source_ip must be an IP address string.")
        try:
            source = str(ip_address(source))
        except ValueError:
            raise ValueError("source_ip must be an IP address string.") from None
    timestamp = flow.get("observed_at")
    if timestamp is None:
        return source, None
    if not isinstance(timestamp, str):
        raise ValueError("observed_at must be an ISO 8601 timestamp with timezone.")
    dt = datetime.fromisoformat(timestamp)
    if dt.tzinfo is None:
        raise ValueError("observed_at requires a timezone offset.")
    return source, dt.timestamp()


def update_windows(db, sensor, affected, received, *, port_limit=DEFAULT_PORT_LIMIT,
                   peer_limit=DEFAULT_PEER_LIMIT, window=DEFAULT_WINDOW):
    # A late observation can change windows ending up to `window` seconds later.
    for source, times in affected.items():
        ranges = []
        for start in sorted(set(times)):
            if ranges and start <= ranges[-1][1]:
                ranges[-1][1] = start + window
            else:
                ranges.append([start, start + window])
        for start, end in ranges:
            history = db.execute("""
                SELECT id,observed,remote_ip,port FROM events WHERE kind='Model'
                AND source=? AND source_ip=? AND observed>? AND observed<? ORDER BY observed,id
            """, (sensor, source, start - window, end))
            for event, ports, repeats in window_counts(history, start, window):
                at, peer = event["observed"], event["remote_ip"]
                db.execute("UPDATE events SET distinct_ports=?,peer_flows=? WHERE id=?",
                           (ports, repeats, event["id"]))
                rules = []
                if ports >= port_limit:
                    rules.append(("ports", None, f"{ports} distinct destination ports in {window}s"))
                if peer and repeats >= peer_limit:
                    rules.append(("peer", peer, f"{repeats} flows to the same peer in {window}s"))
                for rule, destination, finding in rules:
                    # Coalesce each rule per source and UTC minute, including batch retries.
                    identity = hashlib.sha256(json.dumps([rule,source,destination,int(at//60)]).encode()).hexdigest()
                    db.execute("""
                        INSERT INTO events(received,kind,source,external_id,source_ip,observed,remote_ip,finding,
                                           distinct_ports,peer_flows)
                        VALUES(?,'Pattern',?,?,?,?,?,?,?,?)
                        ON CONFLICT(kind,source,external_id) DO NOTHING
                    """,(received,sensor,identity,source,at,destination,finding,ports,repeats if peer else None))


def window_counts(history, start, window=DEFAULT_WINDOW):
    """Count retained observations in (t - window, t], including all events tied at t."""
    queue = deque()
    ports, peers = Counter(), Counter()
    for at, rows in groupby(history, key=itemgetter("observed")):
        group = list(rows)
        while queue and queue[0]["observed"] <= at - window:
            old = queue.popleft()
            for counts, key in ((ports,old["port"]),(peers,old["remote_ip"])):
                if key is not None:
                    counts[key] -= 1
                    if counts[key] == 0:
                        del counts[key]
        for row in group:
            if row["port"] is not None:
                ports[row["port"]] += 1
            if row["remote_ip"] is not None:
                peers[row["remote_ip"]] += 1
            queue.append(row)
        if at >= start:
            for row in group:
                yield row, len(ports), peers[row["remote_ip"]] if row["remote_ip"] is not None else None
