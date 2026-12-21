from collections import Counter, defaultdict
from typing import List


def detect_bruteforce(events: List[dict], threshold: int = 3) -> List[dict]:
    """
    Detect SSH brute force / password guessing / password spraying and flag
    post-brute-force successful logins. Records first_seen and last_seen timestamps.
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

        user_counts = Counter(e["user"] for e in failures if e.get("user"))
        users = sorted(user_counts.keys())
        top_user, top_count = user_counts.most_common(1)[0] if user_counts else (None, 0)
        dominant_ratio = (top_count / count) if count > 0 else 0.0

        # Distinguish Password Guessing (one dominant account) vs Password Spraying (spread out)
        if top_user and dominant_ratio >= 0.6:
            attack_label = "Password Guessing"
            threat_name = "Brute Force Attack"
            target_summary = f"{top_count}/{count} targeting '{top_user}'"
            primary_user = top_user
        elif len(users) >= 3:
            attack_label = "Password Spraying"
            threat_name = "Password Spraying"
            target_summary = f"targeting {len(users)} distinct accounts ({', '.join(users[:5])})"
            primary_user = None
        else:
            attack_label = "Brute Force Attack"
            threat_name = "Brute Force Attack"
            target_summary = f"targeting {', '.join(users) if users else 'unknown users'}"
            primary_user = users[0] if len(users) == 1 else None

        timestamps = [e.get("timestamp") for e in failures if e.get("timestamp") and e.get("timestamp") != "Unknown"]
        first_seen = min(timestamps) if timestamps else failures[0].get("timestamp", "Unknown")
        last_seen = max(timestamps) if timestamps else first_seen
        evidence = [e.get("raw_line") or e.get("message", "") for e in failures[:4]]

        detected_threats.append({
            "threat": threat_name,
            "ip": ip,
            "user": primary_user,
            "users": users,
            "failed_attempts": count,
            "timestamp": first_seen,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "confidence": "high",
            "details": f"{attack_label} from {ip}: {count} failed attempts ({target_summary}).",
            "evidence": evidence,
        })

        successes = success_by_ip.get(ip, [])
        if successes:
            compromised_users = sorted({e["user"] for e in successes if e.get("user")})
            s_ts = [e.get("timestamp") for e in successes if e.get("timestamp") and e.get("timestamp") != "Unknown"]
            detected_threats.append({
                "threat": "Brute Force Compromise",
                "ip": ip,
                "user": compromised_users[0] if compromised_users else None,
                "users": compromised_users,
                "failed_attempts": count,
                "timestamp": min(s_ts) if s_ts else successes[0].get("timestamp", "Unknown"),
                "first_seen": min(s_ts) if s_ts else "Unknown",
                "last_seen": max(s_ts) if s_ts else "Unknown",
                "confidence": "high",
                "details": (
                    f"Successful login from {ip} after {count} failed attempts "
                    f"(compromised account: {', '.join(compromised_users) or 'unknown'})."
                ),
                "evidence": [s.get("raw_line") or s.get("message", "") for s in successes[:3]],
            })

    return detected_threats
