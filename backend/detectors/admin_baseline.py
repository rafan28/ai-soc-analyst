from collections import Counter, defaultdict
from typing import Dict, List, Set


def analyze_admin_baseline(events: List[dict]) -> Dict[str, dict]:
    """
    Identify likely legitimate administrator IPs from SSH public-key logins and host sudo usage.
    An IP qualifies ONLY when it establishes public-key auth as its primary pattern:
      - >= 2 publickey logins strictly outnumbering failed logins from that IP, OR
      - == 1 publickey login with 0 failed logins.
    Returns {ip: {"users": [...], "publickey_logins": int, "failed_logins": int, "has_sudo": bool}}.
    """
    pk_by_ip: Dict[str, List[dict]] = defaultdict(list)
    failed_by_ip: Counter = Counter()
    sudo_users: Set[str] = set()

    for ev in events:
        etype = ev.get("event")
        ip = ev.get("ip")
        user = ev.get("user")
        if etype in ("sudo_command", "sudo_event", "su_session_opened") and user:
            sudo_users.add(user)
        if not ip:
            continue
        if etype == "successful_login" and ev.get("auth_method") == "publickey":
            pk_by_ip[ip].append(ev)
        elif etype in ("failed_login", "kerberos_auth_failure", "ftp_auth_failure"):
            failed_by_ip[ip] += 1

    baseline: Dict[str, dict] = {}
    for ip, pk_events in pk_by_ip.items():
        pk_count = len(pk_events)
        fail_count = failed_by_ip[ip]
        if (pk_count >= 2 and pk_count > fail_count) or (pk_count == 1 and fail_count == 0):
            users = sorted({e.get("user") for e in pk_events if e.get("user")})
            baseline[ip] = {
                "users": users,
                "publickey_logins": pk_count,
                "failed_logins": fail_count,
                "has_sudo": any(u in sudo_users for u in users),
            }

    return baseline


def identify_admin_ips(events: List[dict]) -> Set[str]:
    """Convenience helper returning the set of likely administrator source IPs."""
    return set(analyze_admin_baseline(events).keys())
