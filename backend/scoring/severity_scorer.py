from typing import List

# Base risk score (0-100) by threat category
BASE_RISK_SCORES = {
    "Brute Force Compromise": 92,
    "Log Clearing": 90,
    "SSH Key Manipulation": 88,
    "Impossible Travel": 76,
    "Persistence via Cron Job": 76,
    "Privilege Escalation": 72,
    "Web Application Exploit": 68,
    "Brute Force Attack": 45,
    "Password Spraying": 48,
    "Vulnerability Scanning": 42,
    "SSH Pre-Auth Probing": 32,
    "Anomalous IP Behavior": 30,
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
    Score severity primarily on real security impact (attempt volume, root targeting,
    post-failure compromise, evasion/persistence), NOT raw ML baseline deviation alone.
    """
    for threat in threats:
        attack_type = threat.get("threat", "")
        score = BASE_RISK_SCORES.get(attack_type, 35)
        failed_attempts = threat.get("failed_attempts")
        user = (threat.get("user") or "").lower()
        users = [u.lower() for u in (threat.get("users") or []) if isinstance(u, str)]
        targets_root = user == "root" or "root" in users

        if attack_type == "Anomalous IP Behavior":
            # Strictly cap ML-only findings by actual observed failure volume & impact
            fails = failed_attempts if isinstance(failed_attempts, int) else 0
            if fails >= 100:
                score = 72 if targets_root else 65
            elif fails >= 20:
                score = 58 if targets_root else 52
            elif fails >= 5:
                score = 45
            elif fails >= 3:
                score = 38
            else:
                # 0-2 failed attempts: never Critical/High from ML outlier score alone
                score = 25
        elif isinstance(failed_attempts, int):
            if failed_attempts >= 100:
                score += 42
            elif failed_attempts >= 50:
                score += 32
            elif failed_attempts >= 20:
                score += 24
            elif failed_attempts >= 10:
                score += 18
            elif failed_attempts >= 6:
                score += 12
            elif failed_attempts >= 3:
                score += 6

        if targets_root and attack_type not in {"Anomalous IP Behavior", "SSH Pre-Auth Probing"}:
            score += 5

        details = (threat.get("details") or "").lower()
        if "wget" in details or "curl" in details or "malware" in details:
            score += 12
        if "successful su for root" in details:
            score += 15
        if "rapid ip change" in details:
            score -= 8

        risk_score = max(5, min(100, int(round(score))))
        threat["risk_score"] = risk_score
        threat["severity"] = _score_to_severity(risk_score)

    threats.sort(key=lambda t: (t.get("risk_score", 0), t.get("failed_attempts") or 0), reverse=True)
    return threats
