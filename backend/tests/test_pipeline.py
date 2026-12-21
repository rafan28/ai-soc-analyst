from pathlib import Path

from fastapi.testclient import TestClient

from backend.api.main import app
from backend.detectors.bruteforce_detector import detect_bruteforce
from backend.detectors.cron_persistence_detector import detect_cron_persistence
from backend.detectors.impossible_travel_detector import detect_impossible_travel
from backend.detectors.log_clearing_detector import detect_log_clearing
from backend.detectors.privilege_escalation_detector import detect_privilege_escalation
from backend.detectors.ssh_key_manipulation_detector import detect_ssh_key_manipulation
from backend.detectors.vulnerability_scanning_detector import detect_vulnerability_scanning
from backend.detectors.web_exploit_detector import detect_web_exploit
from backend.mitre.mitre_mapper import map_mitre
from backend.parsers.linux_auth_parser import parse_linux_auth_log, parse_linux_auth_lines
from backend.reports.incident_report import generate_report
from backend.scoring.severity_scorer import score_severity
from backend.timeline.timeline_generator import generate_timeline

SAMPLE_DIR = Path(__file__).resolve().parents[2] / "sample_logs"
client = TestClient(app)


def test_parser_handles_iso_and_classic_syslog_timestamps():
    lines = [
        "2024-06-10 08:15:10 web sshd[100]: Failed password for invalid user admin from 203.0.113.50 port 50001 ssh2",
        "Jun 18 15:20:25 web sshd[101]: Failed password for root from 185.220.101.5 port 49164 ssh2",
        "Jun 18 15:20:31 web sshd[102]: Accepted password for root from 185.220.101.5 port 49168 ssh2",
    ]
    events = parse_linux_auth_lines(lines, default_year=2025)
    assert len(events) == 3
    assert events[0]["timestamp"] == "2024-06-10 08:15:10"
    assert events[0]["event"] == "failed_login"
    assert events[0]["user"] == "admin"
    assert events[0]["message"]
    assert events[1]["timestamp"] == "2025-06-18 15:20:25"
    assert events[2]["event"] == "successful_login"


def test_attack_log_triggers_all_expected_threat_categories():
    events = parse_linux_auth_log(str(SAMPLE_DIR / "attack.log"))
    threats = []
    for detector in (
        detect_bruteforce,
        detect_cron_persistence,
        detect_impossible_travel,
        detect_log_clearing,
        detect_privilege_escalation,
        detect_ssh_key_manipulation,
        detect_vulnerability_scanning,
        detect_web_exploit,
    ):
        threats.extend(detector(events))

    threats = map_mitre(score_severity(threats))
    names = {t["threat"] for t in threats}

    assert "Brute Force Attack" in names
    assert "Brute Force Compromise" in names
    assert "Web Application Exploit" in names
    assert "Privilege Escalation" in names
    assert "SSH Key Manipulation" in names
    assert "Persistence via Cron Job" in names
    assert "Log Clearing" in names
    assert "SSH Pre-Auth Probing" in names
    # GeoIP is not configured in attack.log, so Impossible Travel must NOT fire blindly on raw IPs
    assert "Impossible Travel" not in names

    # Every threat must have risk score, severity, and MITRE mapping
    for threat in threats:
        assert 0 <= threat["risk_score"] <= 100
        assert threat["severity"] in {"Critical", "High", "Medium", "Low"}
        assert threat["mitre_id"] != "Unknown"
        assert threat["mitre_tactic"] != "Unknown"


def test_impossible_travel_handles_country_fields_and_unknown_timestamps():
    events = [
        {"timestamp": "Unknown", "event": "successful_login", "user": "alice", "ip": "1.1.1.1"},
        {"timestamp": "2024-06-10 08:00:00", "event": "successful_login", "user": "alice", "ip": "1.1.1.1", "country": "US"},
        {"timestamp": "2024-06-10 08:15:00", "event": "successful_login", "user": "alice", "ip": "2.2.2.2", "country": "RU"},
    ]
    threats = detect_impossible_travel(events)
    assert len(threats) == 1
    assert threats[0]["from_country"] == "US"
    assert threats[0]["to_country"] == "RU"


def test_test_logs_catches_invalid_user_bruteforce_and_compromise():
    events = parse_linux_auth_log(str(SAMPLE_DIR / "test_logs.log"))
    threats = detect_bruteforce(events)
    names = {t["threat"] for t in threats}
    assert "Password Spraying" in names
    assert "Brute Force Compromise" in names
    bf = next(t for t in threats if t["threat"] == "Password Spraying")
    assert bf["failed_attempts"] == 8


def test_incident_report_handles_non_bruteforce_threats():
    threats = map_mitre(score_severity([{"threat": "Log Clearing", "details": "rm -rf /var/log/auth.log"}]))
    timeline = [{"timestamp": "2024-06-10 08:35:10", "description": "Log clearing"}]
    report = generate_report(threats, timeline)
    assert "Log Clearing" in report
    assert "T1070.002" in report


def test_timeline_contains_multi_stage_events():
    events = parse_linux_auth_log(str(SAMPLE_DIR / "attack.log"))
    timeline = generate_timeline(events)
    descriptions = " ".join(item["description"] for item in timeline).lower()
    assert "authorized_keys" in descriptions
    assert "crontab" in descriptions
    assert "log clearing" in descriptions
    assert "potential compromise" in descriptions


def test_api_analyze_all_samples_with_fallback_report(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "none")

    assert client.get("/health").status_code == 200
    samples = client.get("/samples")
    assert samples.status_code == 200
    sample_names = [s["name"] for s in samples.json()]
    assert "attack.log" in sample_names

    for name in sample_names:
        resp = client.post(f"/analyze/sample/{name}")
        assert resp.status_code == 200, f"{name} failed: {resp.text}"
        data = resp.json()
        assert data["success"] is True
        assert data["report_source"] == "deterministic_fallback"
        assert data["summary"]["total_threats"] == len(data["threats"])
        assert "## Executive Summary" in data["ai_report"]


def test_api_upload_validation_and_non_utf8():
    # Empty file -> 400
    resp = client.post("/analyze", files={"file": ("empty.log", b"   \n", "text/plain")})
    assert resp.status_code == 400

    # Non-UTF8 bytes should not crash with 500
    payload = b"\xff\xfe2024-06-10 08:00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2\n"
    resp = client.post("/analyze", files={"file": ("bad.log", payload, "text/plain")})
    assert resp.status_code == 200

    # Path traversal blocked -> 400
    resp = client.post("/analyze/sample/..%2FREADME.md")
    assert resp.status_code in (400, 404)


def test_parser_expands_message_repeated_lines():
    lines = [
        "Dec 10 07:13:43 LabSZ sshd[24227]: Failed password for root from 5.36.59.76 port 42393 ssh2",
        "Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]",
    ]
    events = parse_linux_auth_lines(lines, default_year=2026)
    failed = [e for e in events if e["event"] == "failed_login" and e["ip"] == "5.36.59.76"]
    assert len(failed) == 6
    assert events[0]["year_assumed"] is True


def test_parser_handles_leading_spaces_in_username():
    lines = [
        "Dec 10 08:24:32 LabSZ sshd[24361]: Invalid user  0101 from 5.188.10.180",
        "Dec 10 08:24:35 LabSZ sshd[24361]: Failed password for invalid user  0101 from 5.188.10.180 port 36279 ssh2",
    ]
    events = parse_linux_auth_lines(lines, default_year=2026)
    assert events[0]["event"] == "invalid_user"
    assert events[0]["user"] == "0101"
    assert events[1]["event"] == "failed_login"
    assert events[1]["user"] == "0101"
    assert events[1]["ip"] == "5.188.10.180"


def test_preauth_close_ignored_when_same_pid_logged_auth():
    lines = [
        # 5 auth-attempt PIDs followed by their own [preauth] closes -> NOT probing!
        *[
            line
            for i in range(5)
            for line in (
                f"Dec 10 08:24:3{i} LabSZ sshd[{100 + i}]: Failed password for invalid user admin from 5.188.10.180 port 4000{i} ssh2",
                f"Dec 10 08:24:3{i} LabSZ sshd[{100 + i}]: Connection closed by 5.188.10.180 [preauth]",
            )
        ],
        # 5 pure unauthenticated [preauth] disconnects with unique PIDs -> IS probing!
        *[
            f"Dec 10 09:00:0{i} LabSZ sshd[{200 + i}]: Connection closed by 198.51.100.77 [preauth]"
            for i in range(5)
        ],
    ]
    events = parse_linux_auth_lines(lines, default_year=2026)
    probing = detect_vulnerability_scanning(events)
    probing_ips = {t["ip"] for t in probing}
    assert "5.188.10.180" not in probing_ips
    assert "198.51.100.77" in probing_ips


def test_report_verdict_flags_likely_compromise_when_bruteforce_succeeds(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "none")
    resp = client.post("/analyze/sample/test_logs.log")
    assert resp.status_code == 200
    data = resp.json()
    assert "LIKELY COMPROMISE" in data["ai_report"]
    assert "185.220.101.5" in data["ai_report"]
    assert "root" in data["ai_report"]
    assert any(t["threat"] == "Brute Force Compromise" for t in data["threats"])
