from typing import List, Optional


def generate_report(threats: List[dict], timeline: Optional[List[dict]] = None) -> str:
    """Generate a safe plain-text incident report without assuming optional keys exist."""
    timeline = timeline or []
    report = "=== INCIDENT REPORT ===\n\n"

    if not threats:
        report += "No threats detected.\n"
        return report

    report += "THREATS DETECTED\n"
    report += "=================\n\n"

    for threat in threats:
        report += f"Threat: {threat.get('threat', 'Unknown')}\n"
        report += f"MITRE Technique: {threat.get('mitre_id', 'Unknown')} ({threat.get('mitre_name', 'Unknown')})\n"
        report += f"Severity: {threat.get('severity', 'Unknown')} (Risk Score: {threat.get('risk_score', 'N/A')}/100)\n"
        if threat.get("ip"):
            report += f"Source IP: {threat['ip']}\n"
        if threat.get("user"):
            report += f"User: {threat['user']}\n"
        if threat.get("failed_attempts") is not None:
            report += f"Failed Attempts: {threat['failed_attempts']}\n"
        if threat.get("details"):
            report += f"Details: {threat['details']}\n"
        report += "\n------------------------\n\n"

    if timeline:
        report += "\nATTACK TIMELINE\n"
        report += "=================\n\n"
        for step in timeline:
            ts = step.get("timestamp", "Unknown")
            desc = step.get("description", "Event")
            report += f"{ts} - {desc}\n"

    return report
