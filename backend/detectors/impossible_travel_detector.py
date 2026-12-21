from collections import defaultdict
from typing import List

from backend.parsers.linux_auth_parser import parse_timestamp_to_dt


def detect_impossible_travel(events: List[dict], window_minutes: int = 60) -> List[dict]:
    """
    Detect impossible travel strictly when GeoIP country metadata is available and
    differs across rapid logins within `window_minutes`. Never guesses travel from
    raw IP changes alone when GeoIP is not configured.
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

            # Require actual GeoIP country evidence before claiming impossible travel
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

    return threats
