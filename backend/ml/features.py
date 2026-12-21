from collections import defaultdict
from typing import Dict, List, Tuple

import numpy as np

from backend.parsers.linux_auth_parser import parse_timestamp_to_dt

FEATURE_NAMES: List[str] = [
    "total_events",
    "failed_logins",
    "successful_logins",
    "failure_ratio",
    "distinct_users",
    "invalid_user_events",
    "preauth_disconnects",
    "web_payload_hits",
    "requests_per_minute",
    "targeted_root",
    "off_hours_ratio",
]

WEB_MARKERS = ("or 1=1", "union select", "select ", "<script", "../", "/etc/passwd", "drop table")


def extract_ip_features(events: List[dict]) -> Tuple[List[str], np.ndarray, List[Dict[str, float]]]:
    """
    Aggregate parsed syslog events into behavioral feature vectors per source IP.
    Handles missing timestamps or optional fields safely (imputes defaults instead of dropping).
    """
    by_ip: Dict[str, List[dict]] = defaultdict(list)
    for event in events:
        ip = event.get("ip")
        if ip:
            by_ip[ip].append(event)

    ips = sorted(by_ip.keys())
    if not ips:
        return [], np.empty((0, len(FEATURE_NAMES)), dtype=float), []

    rows: List[List[float]] = []
    feature_dicts: List[Dict[str, float]] = []

    for ip in ips:
        ev_list = by_ip[ip]
        total = float(len(ev_list))
        failed = 0.0
        success = 0.0
        invalid_user = 0.0
        preauth = 0.0
        web_hits = 0.0
        targeted_root = 0.0
        off_hours = 0.0
        known_ts = []
        users = set()

        for ev in ev_list:
            etype = ev.get("event", "")
            user = ev.get("user")
            msg_lower = (ev.get("message") or "").lower()

            if user:
                users.add(user)
                if user.lower() == "root":
                    targeted_root = 1.0

            if etype == "failed_login":
                failed += 1.0
            elif etype == "successful_login":
                success += 1.0
            elif etype == "invalid_user":
                invalid_user += 1.0
            elif etype == "preauth_disconnect":
                preauth += 1.0

            if any(marker in msg_lower for marker in WEB_MARKERS):
                web_hits += 1.0

            dt = parse_timestamp_to_dt(ev.get("timestamp", ""))
            if dt is not None:
                known_ts.append(dt)
                if dt.hour < 7 or dt.hour >= 20:
                    off_hours += 1.0

        auth_total = failed + success
        failure_ratio = failed / auth_total if auth_total > 0 else 0.0

        if len(known_ts) >= 2:
            span_minutes = max((max(known_ts) - min(known_ts)).total_seconds() / 60.0, 1.0 / 6.0)
            req_per_min = total / span_minutes
        else:
            req_per_min = total

        off_hours_ratio = off_hours / len(known_ts) if known_ts else 0.0

        row = [
            total,
            failed,
            success,
            failure_ratio,
            float(len(users)),
            invalid_user,
            preauth,
            web_hits,
            min(req_per_min, 200.0),
            targeted_root,
            off_hours_ratio,
        ]
        rows.append(row)
        feature_dicts.append(dict(zip(FEATURE_NAMES, row)))

    return ips, np.asarray(rows, dtype=float), feature_dicts
