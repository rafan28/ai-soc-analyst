from collections import defaultdict
from typing import Dict, List, Optional, Tuple

from backend.parsers.linux_auth_parser import parse_timestamp_to_dt

HIGH_RISK_ACCOUNTS = {
    "root", "test", "guest", "admin", "administrator", "ubuntu", "oracle",
    "postgres", "support", "user", "ftp", "ftpuser", "pi", "demo",
}


def _format_duration(seconds: float) -> str:
    secs = max(0, int(round(seconds)))
    if secs < 60:
        return f"{secs}s"
    mins, rem = divmod(secs, 60)
    return f"{mins}m {rem}s" if rem else f"{mins}m"


def detect_session_anomalies(events: List[dict], burst_window_seconds: int = 10) -> List[dict]:
    """
    Detect suspicious PAM 'session opened' logins (where no source IP is logged)
    and console root logins:
      - Rapid-fire session bursts (>= 3 sessions within `burst_window_seconds`)
      - Isolated sessions on targeted or high-risk accounts (e.g. 'test', 'root', 'guest')
      - Local console root logins (ROOT LOGIN ON tty*)
    """
    threats: List[dict] = []

    # Track users targeted by failed logins so we highlight when those accounts succeed
    targeted_users = {
        e["user"].lower()
        for e in events
        if e.get("event") in {"failed_login", "invalid_user"} and e.get("user")
    }

    # Index session close timestamps by (host, pid, user) for duration calculation
    close_by_pid: Dict[Tuple[str, str, str], List] = defaultdict(list)
    for ev in events:
        if ev.get("event") == "pam_session_closed" and ev.get("pid") and ev.get("user"):
            dt = parse_timestamp_to_dt(ev.get("timestamp", ""))
            if dt is not None:
                key = (ev.get("host", "unknown"), str(ev["pid"]), ev["user"])
                close_by_pid[key].append(dt)

    # Group source-unknown PAM sshd successful logins by user
    pam_opens_by_user: Dict[str, List[dict]] = defaultdict(list)
    for ev in events:
        if ev.get("event") == "console_login":
            threats.append({
                "threat": "Root Console Login",
                "timestamp": ev.get("timestamp", "Unknown"),
                "first_seen": ev.get("timestamp", "Unknown"),
                "last_seen": ev.get("timestamp", "Unknown"),
                "user": ev.get("user") or "root",
                "ip": None,
                "confidence": "medium",
                "details": f"Local console root login detected: {ev.get('message', '')}. Verify authorized physical/KVM access.",
                "evidence": [ev.get("raw_line", ev.get("message", ""))],
            })
        elif ev.get("event") == "successful_login" and ev.get("auth_source") == "pam_session" and not ev.get("ip"):
            if ev.get("user"):
                pam_opens_by_user[ev["user"]].append(ev)

    for user, opens in pam_opens_by_user.items():
        # Sort chronologically
        items = []
        for ev in opens:
            dt = parse_timestamp_to_dt(ev.get("timestamp", ""))
            if dt is not None:
                duration_s: Optional[float] = None
                pid = ev.get("pid")
                if pid:
                    closes = close_by_pid.get((ev.get("host", "unknown"), str(pid), user)) or []
                    valid_closes = [c for c in closes if c >= dt]
                    if valid_closes:
                        duration_s = (min(valid_closes) - dt).total_seconds()
                items.append((dt, ev, duration_s))

        if not items:
            continue
        items.sort(key=lambda x: x[0])

        # Cluster into bursts (events separated by <= burst_window_seconds)
        clusters: List[List[Tuple]] = [[items[0]]]
        for entry in items[1:]:
            if (entry[0] - clusters[-1][-1][0]).total_seconds() <= burst_window_seconds:
                clusters[-1].append(entry)
            else:
                clusters.append([entry])

        burst_clusters = [c for c in clusters if len(c) >= 3]
        isolated_sessions = [c[0] for c in clusters if len(c) < 3]
        was_targeted = user.lower() in targeted_users
        is_high_risk = user.lower() in HIGH_RISK_ACCOUNTS

        if burst_clusters:
            total_burst_sessions = sum(len(c) for c in burst_clusters)
            first_seen = burst_clusters[0][0][1].get("timestamp", "Unknown")
            last_seen = burst_clusters[-1][-1][1].get("timestamp", "Unknown")
            burst_sizes = [len(c) for c in burst_clusters]
            target_note = f" Account '{user}' was also targeted by failed logins in this log." if was_targeted else ""
            threats.append({
                "threat": "Suspicious Session Burst",
                "timestamp": first_seen,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "user": user,
                "ip": None,
                "confidence": "high" if was_targeted or len(burst_clusters) >= 2 else "medium",
                "details": (
                    f"{total_burst_sessions} sshd PAM session(s) opened for '{user}' across "
                    f"{len(burst_clusters)} rapid burst(s) (sizes: {burst_sizes}; source IP not logged by PAM)."
                    f"{target_note}"
                ),
                "evidence": [c[0][1].get("raw_line", "") for c in burst_clusters[:4]],
            })

        if isolated_sessions and (was_targeted or is_high_risk):
            for dt, ev, dur in isolated_sessions:
                dur_text = f" (duration: {_format_duration(dur)})" if dur is not None else ""
                target_note = f" Account '{user}' was also targeted by failed logins." if was_targeted else ""
                threats.append({
                    "threat": "Unverified Successful Login",
                    "timestamp": ev.get("timestamp", "Unknown"),
                    "first_seen": ev.get("timestamp", "Unknown"),
                    "last_seen": ev.get("timestamp", "Unknown"),
                    "user": user,
                    "ip": None,
                    "confidence": "medium",
                    "details": (
                        f"Successful sshd PAM session opened for '{user}'{dur_text}; "
                        f"source IP not logged by PAM — verify with account owner.{target_note}"
                    ),
                    "evidence": [ev.get("raw_line", "")],
                })

    return threats
