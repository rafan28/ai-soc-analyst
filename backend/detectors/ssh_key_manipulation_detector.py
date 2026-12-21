import re
from typing import List

SSH_KEY_TAMPER_RE = re.compile(
    r"(?:authorized_keys.*(?:echo|>>|>|chmod|tee|cp|curl|wget|ssh-copy-id)|(?:echo|>>|>|chmod|tee|cp|curl|wget|ssh-copy-id).*authorized_keys)",
    re.IGNORECASE,
)


def detect_ssh_key_manipulation(events: List[dict]) -> List[dict]:
    threats: List[dict] = []

    for event in events:
        message = event.get("message", "")
        if SSH_KEY_TAMPER_RE.search(message):
            threats.append({
                "threat": "SSH Key Manipulation",
                "timestamp": event.get("timestamp", "Unknown"),
                "user": event.get("user"),
                "ip": event.get("ip"),
                "confidence": "high",
                "details": f"Modification of SSH authorized_keys detected: {message}",
                "evidence": [event.get("raw_line", message)],
            })

    return threats
