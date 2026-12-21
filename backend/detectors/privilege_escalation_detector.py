import re
from typing import List

PRIV_ESC_RE = re.compile(
    r"(?:"
    r"incorrect password attempt"
    r"|not in the sudoers file"
    r"|pam_unix\(sudo:auth\):\s*authentication failure"
    r"|pam_unix\(su:auth\):\s*authentication failure"
    r"|successful su for root by (?!root\b)"
    r"|command=(?:/usr)?/bin/(?:su|bash|sh)\b(?!\s+-c\s)"
    r")",
    re.IGNORECASE,
)


def detect_privilege_escalation(events: List[dict]) -> List[dict]:
    threats: List[dict] = []

    for event in events:
        message = event.get("message", "")
        service = event.get("service", "").lower()
        combined = f"{service}: {message}"

        if PRIV_ESC_RE.search(combined):
            is_su_root = "successful su for root" in message.lower() or "command=/bin/su" in message.lower()
            threats.append({
                "threat": "Privilege Escalation",
                "timestamp": event.get("timestamp", "Unknown"),
                "user": event.get("user"),
                "ip": event.get("ip"),
                "confidence": "high" if is_su_root else "medium",
                "details": f"Privilege escalation activity detected: {message}",
                "evidence": [event.get("raw_line", message)],
            })

    return threats
