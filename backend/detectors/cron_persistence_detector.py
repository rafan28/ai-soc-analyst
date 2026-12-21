import re
from typing import List

CRON_EDIT_RE = re.compile(
    r"(?:crontab\s+-e|\(root\)\s+(?:replace|begin edit)|\bcrontab\[\d+\]:.*(?:replace|begin edit)|/etc/cron)",
    re.IGNORECASE,
)
SUSPICIOUS_CRON_CMD_RE = re.compile(
    r"cmd\s*\(.*(?:wget|curl|nc\s|ncat|bash\s+-i|/dev/tcp|/tmp/|python\d?\s+-c|chmod\s+\+x)",
    re.IGNORECASE,
)


def detect_cron_persistence(events: List[dict]) -> List[dict]:
    threats: List[dict] = []

    for event in events:
        message = event.get("message", "")
        raw_line = event.get("raw_line", message)
        service = event.get("service", "").lower()

        if SUSPICIOUS_CRON_CMD_RE.search(message):
            threats.append({
                "threat": "Persistence via Cron Job",
                "timestamp": event.get("timestamp", "Unknown"),
                "user": event.get("user"),
                "ip": event.get("ip"),
                "confidence": "high",
                "details": f"Suspicious cron command execution detected: {message}",
                "evidence": [raw_line],
            })
        elif (
            "crontab" in service
            and ("replace" in message.lower() or "begin edit" in message.lower())
        ) or CRON_EDIT_RE.search(message):
            threats.append({
                "threat": "Persistence via Cron Job",
                "timestamp": event.get("timestamp", "Unknown"),
                "user": event.get("user"),
                "ip": event.get("ip"),
                "confidence": "medium",
                "details": f"Cron job modification detected: {message}",
                "evidence": [raw_line],
            })

    return threats
