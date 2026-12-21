from collections import Counter, defaultdict
from typing import List

from backend.parsers.linux_auth_parser import parse_timestamp_to_dt


def detect_service_abuse(
    events: List[dict],
    ftp_total_threshold: int = 10,
    ftp_burst_per_sec: int = 5,
    kerberos_threshold: int = 3,
) -> List[dict]:
    """
    Detect non-SSH protocol abuse:
      - FTP connection floods (ftpd / vsftpd / proftpd) — flags volume or high-rate per-second bursts.
        Explicitly notes when FTP login outcomes are absent so compromise is never over-claimed.
      - FTP authentication failure bursts (vsftpd FAIL LOGIN).
      - Kerberos (klogind) authentication failure bursts.
    """
    threats: List[dict] = []

    ftp_conns_by_ip = defaultdict(list)
    ftp_fails_by_ip = defaultdict(list)
    krb_fails_by_ip = defaultdict(list)

    for ev in events:
        etype = ev.get("event")
        src = ev.get("ip")
        if not src:
            continue
        if etype == "ftp_connection":
            ftp_conns_by_ip[src].append(ev)
        elif etype == "ftp_auth_failure":
            ftp_fails_by_ip[src].append(ev)
        elif etype == "kerberos_auth_failure":
            krb_fails_by_ip[src].append(ev)

    # 1. FTP connection floods (no login outcome inferred unless logged)
    for src, conns in ftp_conns_by_ip.items():
        per_sec = Counter(c.get("timestamp", "Unknown") for c in conns)
        peak_per_sec = max(per_sec.values()) if per_sec else 0
        if len(conns) < ftp_total_threshold and peak_per_sec < ftp_burst_per_sec:
            continue

        ts_list = [c.get("timestamp") for c in conns if c.get("timestamp") and c.get("timestamp") != "Unknown"]
        first_seen = min(ts_list) if ts_list else conns[0].get("timestamp", "Unknown")
        last_seen = max(ts_list) if ts_list else first_seen
        has_outcomes = src in ftp_fails_by_ip
        outcome_note = (
            ""
            if has_outcomes
            else " (FTP login outcomes not recorded in log — suspicious connection volume, not confirmed compromise)."
        )
        threats.append({
            "threat": "FTP Connection Flood",
            "ip": src,
            "timestamp": first_seen,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "confidence": "high" if peak_per_sec >= 10 else "medium",
            "details": (
                f"FTP connection flood from {src}: {len(conns)} connections "
                f"(peak {peak_per_sec} conn/sec){outcome_note}"
            ),
            "evidence": [c.get("raw_line", "") for c in conns[:4]],
            "event_count": len(conns),
            "peak_per_sec": peak_per_sec,
        })

    # 2. FTP explicit auth failures
    for src, fails in ftp_fails_by_ip.items():
        if len(fails) < 3:
            continue
        ts_list = [f.get("timestamp") for f in fails if f.get("timestamp") and f.get("timestamp") != "Unknown"]
        first_seen = min(ts_list) if ts_list else fails[0].get("timestamp", "Unknown")
        last_seen = max(ts_list) if ts_list else first_seen
        threats.append({
            "threat": "FTP Brute Force",
            "ip": src,
            "failed_attempts": len(fails),
            "timestamp": first_seen,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "confidence": "high",
            "details": f"FTP authentication failures from {src}: {len(fails)} failed login attempts.",
            "evidence": [f.get("raw_line", "") for f in fails[:4]],
        })

    # 3. Kerberos (klogind) auth failures
    for src, fails in krb_fails_by_ip.items():
        if len(fails) < kerberos_threshold:
            continue
        ts_list = [f.get("timestamp") for f in fails if f.get("timestamp") and f.get("timestamp") != "Unknown"]
        first_seen = min(ts_list) if ts_list else fails[0].get("timestamp", "Unknown")
        last_seen = max(ts_list) if ts_list else first_seen
        threats.append({
            "threat": "Kerberos Auth Failure Burst",
            "ip": src,
            "failed_attempts": len(fails),
            "timestamp": first_seen,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "confidence": "high",
            "details": (
                f"Kerberos (klogind) authentication failures from {src}: "
                f"{len(fails)} failed attempts."
            ),
            "evidence": [f.get("raw_line", "") for f in fails[:4]],
        })

    return threats
