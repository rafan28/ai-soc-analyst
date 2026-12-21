from collections import defaultdict
from typing import List


def detect_bruteforce(events: List[dict], threshold: int = 3) -> List[dict]:
    """
    Detect SSH brute force / password spraying and flag post-brute-force successful logins.
    Uses a single pass per IP while preserving evidence lines and targeted usernames.
    """
    failed_by_ip = defaultdict(list)
    success_by_ip = defaultdict(list)

    for event in events:
        ip = event.get("ip")
        if not ip:
            continue
        if event.get("event") == "failed_login":
            failed_by_ip[ip].append(event)
        elif event.get("event") == "successful_login":
            success_by_ip[ip].append(event)

    detected_threats: List[dict] = []

    for ip, failures in failed_by_ip.items():
        count = len(failures)
        if count < threshold:
            continue

        users = sorted({e["user"] for e in failures if e.get("user")})
        attack_label = "Password Spraying" if len(users) >= 3 else "Brute Force Attack"
        evidence = [e.get("raw_line") or e.get("message", "") for e in failures[:5]]
        first_ts = failures[0].get("timestamp", "Unknown")

        detected_threats.append({
            "threat": "Brute Force Attack",
            "ip": ip,
            "user": users[0] if len(users) == 1 else None,
            "users": users,
            "failed_attempts": count,
            "timestamp": first_ts,
            "confidence": "high",
            "details": (
                f"{attack_label} from {ip}: {count} failed login attempts "
                f"targeting {', '.join(users) if users else 'unknown users'}."
            ),
            "evidence": evidence,
        })

        # Flag likely account compromise if a successful login came from the same attacking IP
        successes = success_by_ip.get(ip, [])
        if successes:
            compromised_users = sorted({e["user"] for e in successes if e.get("user")})
            detected_threats.append({
                "threat": "Brute Force Compromise",
                "ip": ip,
                "user": compromised_users[0] if compromised_users else None,
                "users": compromised_users,
                "failed_attempts": count,
                "timestamp": successes[0].get("timestamp", "Unknown"),
                "confidence": "high",
                "details": (
                    f"Successful login from {ip} after {count} failed attempts "
                    f"(compromised account: {', '.join(compromised_users) or 'unknown'})."
                ),
                "evidence": [s.get("raw_line") or s.get("message", "") for s in successes[:3]],
            })

    return detected_threats
