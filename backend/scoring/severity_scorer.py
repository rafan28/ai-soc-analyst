from typing import List

# Base risk score (0-100) by threat category
BASE_RISK_SCORES = {
    "Brute Force Compromise": 92,
    "Log Clearing": 90,
    "SSH Key Manipulation": 88,
    "Impossible Travel": 78,
    "Persistence via Cron Job": 76,
    "Privilege Escalation": 72,
    "Web Application Exploit": 68,
    "Brute Force Attack": 48,
    "Vulnerability Scanning": 42,
    "Anomalous IP Behavior": 60,
}


def _score_to_severity(score: int) -> str:
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def score_severity(threats: List[dict]) -> List[dict]:
    """
    Assign a normalized 0-100 `risk_score` and `severity` label to every threat,
    without assuming any threat-specific key like `failed_attempts` exists.
    """
    for threat in threats:
        attack_type = threat.get("threat", "")
        score = BASE_RISK_SCORES.get(attack_type, 35)

        if attack_type == "Anomalous IP Behavior" and isinstance(threat.get("anomaly_score"), (int, float)):
            score = int(round(max(45.0, min(92.0, float(threat["anomaly_score"])))))

        failed_attempts = threat.get("failed_attempts")
        if isinstance(failed_attempts, int):
            if failed_attempts >= 10:
                score += 25
            elif failed_attempts >= 6:
                score += 18
            elif failed_attempts >= 3:
                score += 8

        # Escalate if targeting root or executed as root
        user = (threat.get("user") or "").lower()
        users = [u.lower() for u in (threat.get("users") or []) if isinstance(u, str)]
        if user == "root" or "root" in users:
            score += 5

        details = (threat.get("details") or "").lower()
        if "wget" in details or "curl" in details or "malware" in details:
            score += 12
        if "successful su for root" in details:
            score += 15
        if "rapid ip change" in details:
            score -= 8

        risk_score = max(5, min(100, score))
        threat["risk_score"] = risk_score
        threat["severity"] = _score_to_severity(risk_score)

    # Sort highest risk first for triage usability
    threats.sort(key=lambda t: t.get("risk_score", 0), reverse=True)
    return threats
