import re
from typing import List

LOG_CLEARING_RE = re.compile(
    r"(?:"
    r"\brm\b\s+(?:-[a-zA-Z]+\s+)*(?:.*/)?(?:/var/log|\.bash_history|auth\.log|syslog|wtmp|btmp|lastlog)"
    r"|\btruncate\b.*(?:-s\s*0|--size[=\s]*0).*(?:/var/log|auth\.log|syslog|wtmp|btmp)"
    r"|(?:/dev/null|echo\s+['\"]?['\"]?)\s*>\s*(?:/var/log|\.bash_history|auth\.log|syslog|wtmp)"
    r"|\bshred\b.*(?:/var/log|\.bash_history)"
    r"|\bhistory\s+-c\b"
    r"|\bunset\s+histfile\b"
    r")",
    re.IGNORECASE,
)


def detect_log_clearing(events: List[dict]) -> List[dict]:
    threats: List[dict] = []

    for event in events:
        message = event.get("message", "")
        if LOG_CLEARING_RE.search(message):
            threats.append({
                "threat": "Log Clearing",
                "timestamp": event.get("timestamp", "Unknown"),
                "user": event.get("user"),
                "ip": event.get("ip"),
                "confidence": "high",
                "details": f"Indicator removal / log clearing attempt detected: {message}",
                "evidence": [event.get("raw_line", message)],
            })

    return threats
