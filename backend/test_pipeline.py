from pathlib import Path

from backend.detectors.bruteforce_detector import detect_bruteforce
from backend.mitre.mitre_mapper import map_mitre
from backend.parsers.linux_auth_parser import parse_linux_auth_log
from backend.reports.incident_report import generate_report
from backend.scoring.severity_scorer import score_severity
from backend.timeline.timeline_generator import generate_timeline

if __name__ == "__main__":
    sample_path = Path(__file__).resolve().parents[1] / "sample_logs" / "linux_auth.log"
    events = parse_linux_auth_log(str(sample_path))
    threats = map_mitre(score_severity(detect_bruteforce(events)))
    timeline = generate_timeline(events)
    print(generate_report(threats, timeline))
