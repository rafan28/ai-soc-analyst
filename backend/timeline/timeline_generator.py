from collections import defaultdict
from typing import List

from backend.parsers.linux_auth_parser import parse_timestamp_to_dt


def generate_timeline(events: List[dict]) -> List[dict]:
    """
    Build a chronological security timeline covering logins, privilege escalation,
    persistence, SSH key tampering, web exploit probes, scanning, and log clearing.
    """
    timeline: List[dict] = []
    failed_count_by_ip = defaultdict(int)

    for event in events:
        etype = event.get("event")
        ts = event.get("timestamp", "Unknown")
        user = event.get("user")
        ip = event.get("ip")
        service = event.get("service")
        msg = event.get("message", "")
        msg_lower = msg.lower()

        if etype == "failed_login":
            if ip:
                failed_count_by_ip[ip] += 1
            timeline.append({
                "timestamp": ts,
                "description": f"Failed SSH login for '{user or 'unknown'}'",
                "service": service,
                "severity": "Medium",
                "user": user,
                "ip": ip,
                "mitre_id": "T1110",
            })
        elif etype == "kerberos_auth_failure":
            timeline.append({
                "timestamp": ts,
                "description": f"Kerberos (klogind) authentication failure from '{ip or 'unknown'}'",
                "service": service,
                "severity": "High",
                "user": user,
                "ip": ip,
                "mitre_id": "T1110",
            })
        elif etype == "ftp_auth_failure":
            timeline.append({
                "timestamp": ts,
                "description": f"FTP authentication failure from '{ip or 'unknown'}'",
                "service": service,
                "severity": "Medium",
                "user": user,
                "ip": ip,
                "mitre_id": "T1110.001",
            })
        elif etype == "console_login":
            timeline.append({
                "timestamp": ts,
                "description": f"Local console root login ({msg[:60]})",
                "service": service,
                "severity": "Medium",
                "user": user or "root",
                "ip": None,
                "mitre_id": "T1078",
            })
        elif etype == "successful_login":
            prior_failures = failed_count_by_ip.get(ip, 0) if ip else 0
            if prior_failures >= 3:
                timeline.append({
                    "timestamp": ts,
                    "description": (
                        f"Successful login for '{user or 'unknown'}' after "
                        f"{prior_failures} prior failures (potential compromise)"
                    ),
                    "service": service,
                    "severity": "Critical",
                    "user": user,
                    "ip": ip,
                    "mitre_id": "T1078",
                })
            elif event.get("auth_source") == "pam_session":
                timeline.append({
                    "timestamp": ts,
                    "description": f"PAM sshd session opened for '{user or 'unknown'}' (source IP not logged)",
                    "service": service,
                    "severity": "Medium",
                    "user": user,
                    "ip": None,
                    "mitre_id": "T1078",
                })
            else:
                timeline.append({
                    "timestamp": ts,
                    "description": f"Successful SSH login for '{user or 'unknown'}'",
                    "service": service,
                    "severity": "Low",
                    "user": user,
                    "ip": ip,
                    "mitre_id": None,
                })
        elif etype == "invalid_user":
            if any(tok in msg_lower for tok in ("or 1=1", "<script", "../", "/etc/passwd", "union select")):
                desc = f"Suspicious payload in SSH invalid user probe: {user or msg[:60]}"
                sev = "High"
                mitre = "T1190"
            else:
                desc = f"Invalid user login probe for '{user or 'unknown'}'"
                sev = "Low"
                mitre = "T1110"
            timeline.append({
                "timestamp": ts,
                "description": desc,
                "service": service,
                "severity": sev,
                "user": user,
                "ip": ip,
                "mitre_id": mitre,
            })
        elif etype == "sudo_failure" or etype == "su_failure":
            timeline.append({
                "timestamp": ts,
                "description": f"Unauthorized privilege escalation attempt ({etype.replace('_', ' ')})",
                "service": service,
                "severity": "High",
                "user": user,
                "ip": ip,
                "mitre_id": "T1548.003",
            })
        elif etype == "su_success":
            timeline.append({
                "timestamp": ts,
                "description": f"Root/privileged session opened via su ({msg[:80]})",
                "service": service,
                "severity": "High",
                "user": user,
                "ip": ip,
                "mitre_id": "T1548.003",
            })
        elif "authorized_keys" in msg_lower:
            timeline.append({
                "timestamp": ts,
                "description": "SSH authorized_keys file modified",
                "service": service,
                "severity": "Critical",
                "user": user,
                "ip": ip,
                "mitre_id": "T1098.004",
            })
        elif any(tok in msg_lower for tok in ("/var/log", ".bash_history")) and any(
            cmd in msg_lower for cmd in ("rm ", "truncate", "/dev/null", "shred")
        ):
            timeline.append({
                "timestamp": ts,
                "description": f"Log clearing / indicator removal: {msg[:90]}",
                "service": service,
                "severity": "Critical",
                "user": user,
                "ip": ip,
                "mitre_id": "T1070.002",
            })
        elif etype == "crontab_event" and ("replace" in msg_lower or "begin edit" in msg_lower):
            timeline.append({
                "timestamp": ts,
                "description": f"Crontab modified: {msg[:80]}",
                "service": service,
                "severity": "High",
                "user": user,
                "ip": ip,
                "mitre_id": "T1053.003",
            })
        elif etype == "cron_command" and any(
            tok in msg_lower for tok in ("wget", "curl", "/tmp/", "bash -i", "nc ")
        ):
            timeline.append({
                "timestamp": ts,
                "description": f"Suspicious cron command executed: {msg[:90]}",
                "service": service,
                "severity": "Critical",
                "user": user,
                "ip": ip,
                "mitre_id": "T1053.003",
            })

    # Keep chronological order when timestamps are parseable
    def _sort_key(item: dict):
        dt = parse_timestamp_to_dt(item.get("timestamp", ""))
        return (dt is None, dt or parse_timestamp_to_dt("2099-12-31 23:59:59"))

    timeline.sort(key=_sort_key)
    return timeline
