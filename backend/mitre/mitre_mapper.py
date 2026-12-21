from typing import List

MITRE_MAPPING = {
    "Brute Force Attack": {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
    },
    "Password Spraying": {
        "id": "T1110.003",
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
    },
    "FTP Brute Force": {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing (FTP)",
        "tactic": "Credential Access",
    },
    "Kerberos Auth Failure Burst": {
        "id": "T1110",
        "name": "Brute Force (Kerberos / klogind)",
        "tactic": "Credential Access",
    },
    "FTP Connection Flood": {
        "id": "T1498",
        "name": "Network Denial of Service / Connection Flood (FTP)",
        "tactic": "Impact",
    },
    "Brute Force Compromise": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
    },
    "Suspicious Session Burst": {
        "id": "T1078",
        "name": "Valid Accounts (Rapid PAM Session Burst)",
        "tactic": "Initial Access",
    },
    "Unverified Successful Login": {
        "id": "T1078",
        "name": "Valid Accounts (Source IP Unknown)",
        "tactic": "Initial Access",
    },
    "Root Console Login": {
        "id": "T1078",
        "name": "Valid Accounts (Local Console Root Login)",
        "tactic": "Initial Access",
    },
    "Impossible Travel": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Defense Evasion / Initial Access",
    },
    "Privilege Escalation": {
        "id": "T1548.003",
        "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
    },
    "Log Clearing": {
        "id": "T1070.002",
        "name": "Indicator Removal: Clear Linux or Mac System Logs",
        "tactic": "Defense Evasion",
    },
    "Web Application Exploit": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
    },
    "Vulnerability Scanning": {
        "id": "T1595.002",
        "name": "Active Scanning: Vulnerability Scanning",
        "tactic": "Reconnaissance",
    },
    "SSH Pre-Auth Probing": {
        "id": "T1595",
        "name": "Active Scanning (Pre-Auth Probing)",
        "tactic": "Reconnaissance",
    },
    "Persistence via Cron Job": {
        "id": "T1053.003",
        "name": "Scheduled Task/Job: Cron",
        "tactic": "Persistence",
    },
    "SSH Key Manipulation": {
        "id": "T1098.004",
        "name": "Account Manipulation: SSH Authorized Keys",
        "tactic": "Persistence",
    },
    "Anomalous IP Behavior": {
        "id": "Unknown",
        "name": "Unsupervised Behavioral Anomaly (IsolationForest)",
        "tactic": "Behavioral Anomaly",
    },
}


def map_mitre(threats: List[dict]) -> List[dict]:
    """Safely maps detected threats to MITRE ATT&CK technique IDs, names, and tactics."""
    if not threats:
        return []

    for idx, threat in enumerate(threats):
        attack_type = threat.get("threat", "Unknown")
        mapping = MITRE_MAPPING.get(
            attack_type,
            {"id": "Unknown", "name": "Unknown", "tactic": "Unknown"},
        )
        threat["mitre_id"] = mapping["id"]
        threat["mitre_name"] = mapping["name"]
        threat["mitre_tactic"] = mapping["tactic"]
        if not threat.get("id"):
            slug = attack_type.lower().replace(" ", "-")
            threat["id"] = f"{slug}-{idx + 1}"

    return threats
