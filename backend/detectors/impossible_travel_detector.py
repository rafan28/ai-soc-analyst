import ipaddress
from collections import defaultdict
from typing import List

from backend.parsers.linux_auth_parser import parse_timestamp_to_dt


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast)
    except ValueError:
        return False


def detect_impossible_travel(events: List[dict], window_minutes: int = 60) -> List[dict]:
    """
    Detect impossible travel when country metadata is available, and safely fall back
    to detecting rapid multi-IP logins (distinct IPs within `window_minutes`) when
    GeoIP enrichment is not configured. Never crashes on missing fields or unknown timestamps.
    """
    threats: List[dict] = []
    user_logins = defaultdict(list)

    for event in events:
        if event.get("event") != "successful_login":
            continue
        user = event.get("user")
        dt = parse_timestamp_to_dt(event.get("timestamp", ""))
        if not user or dt is None:
            continue
        user_logins[user].append((dt, event))

    for user, logins in user_logins.items():
        logins.sort(key=lambda item: item[0])

        for i in range(1, len(logins)):
            prev_dt, prev = logins[i - 1]
            curr_dt, curr = logins[i]
            minutes = (curr_dt - prev_dt).total_seconds() / 60.0
            if minutes > window_minutes:
                continue

            prev_country = prev.get("country")
            curr_country = curr.get("country")
            prev_ip = prev.get("ip")
            curr_ip = curr.get("ip")

            # True impossible travel if country metadata is present
            if prev_country and curr_country and prev_country != curr_country:
                threats.append({
                    "threat": "Impossible Travel",
                    "user": user,
                    "ip": curr_ip,
                    "from_country": prev_country,
                    "to_country": curr_country,
                    "timestamp": curr.get("timestamp", "Unknown"),
                    "confidence": "high",
                    "details": (
                        f"User '{user}' logged in from {prev_country} ({prev_ip}) and then "
                        f"{curr_country} ({curr_ip}) within {minutes:.1f} minutes."
                    ),
                    "evidence": [
                        prev.get("raw_line") or prev.get("message", ""),
                        curr.get("raw_line") or curr.get("message", ""),
                    ],
                })
                continue

            # Fallback heuristic: rapid login shift from two distinct IPs involving at least one public IP
            if prev_ip and curr_ip and prev_ip != curr_ip and (_is_public_ip(prev_ip) or _is_public_ip(curr_ip)):
                threats.append({
                    "threat": "Impossible Travel",
                    "user": user,
                    "ip": curr_ip,
                    "timestamp": curr.get("timestamp", "Unknown"),
                    "confidence": "medium",
                    "details": (
                        f"User '{user}' authenticated from two distinct IPs "
                        f"({prev_ip} -> {curr_ip}) within {minutes:.1f} minutes "
                        f"(GeoIP database not configured; flagged as rapid IP change)."
                    ),
                    "evidence": [
                        prev.get("raw_line") or prev.get("message", ""),
                        curr.get("raw_line") or curr.get("message", ""),
                    ],
                })

    return threats
