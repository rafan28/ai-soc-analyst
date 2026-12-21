from pathlib import Path

from fastapi.testclient import TestClient

from backend.api.main import app
from backend.correlation.correlator import correlate_incidents
from backend.ml.anomaly_detector import detect_anomalies_ml
from backend.ml.evaluate import run_benchmark
from backend.ml.features import FEATURE_NAMES, extract_ip_features
from backend.parsers.linux_auth_parser import parse_linux_auth_log
from backend.rag.retriever import retrieve_playbooks

SAMPLE_DIR = Path(__file__).resolve().parents[2] / "sample_logs"
client = TestClient(app)


def test_ml_feature_extraction_and_anomaly_detection():
    events = parse_linux_auth_log(str(SAMPLE_DIR / "attack.log"))
    ips, X, _ = extract_ip_features(events)
    assert "203.0.113.50" in ips
    assert X.shape == (len(ips), len(FEATURE_NAMES))

    anomalies = detect_anomalies_ml(events)
    flagged_ips = {a["ip"] for a in anomalies}
    assert "203.0.113.50" in flagged_ips
    assert all(a["detection_source"] == "ml_isolation_forest" for a in anomalies)


def test_ml_benchmark_beats_naive_baseline_on_recall():
    results = run_benchmark()
    naive = results["naive_failed_login_baseline"]
    hybrid = results["hybrid_rules_plus_ml"]
    assert hybrid["recall"] > naive["recall"]
    assert hybrid["f1"] > naive["f1"]


def test_rag_retriever_returns_relevant_playbooks():
    threats = [
        {
            "threat": "Log Clearing",
            "mitre_id": "T1070.002",
            "mitre_name": "Clear Linux System Logs",
            "mitre_tactic": "Defense Evasion",
            "details": "rm -rf /var/log/auth.log",
        },
        {
            "threat": "SSH Key Manipulation",
            "mitre_id": "T1098.004",
            "mitre_name": "SSH Authorized Keys",
            "mitre_tactic": "Persistence",
            "details": "authorized_keys modified",
        },
    ]
    sources = retrieve_playbooks(threats, top_k=3)
    assert len(sources) >= 2
    files = {s["source_file"] for s in sources}
    assert "t1070_002_log_clearing.md" in files
    assert "t1098_004_ssh_keys.md" in files


def test_correlator_groups_attack_chain_stages():
    threats = [
        {"id": "1", "threat": "Vulnerability Scanning", "ip": "203.0.113.50", "mitre_id": "T1595.002", "mitre_tactic": "Reconnaissance", "severity": "Medium", "risk_score": 42},
        {"id": "2", "threat": "Brute Force Compromise", "ip": "203.0.113.50", "user": "ubuntu", "mitre_id": "T1078", "mitre_tactic": "Initial Access", "severity": "Critical", "risk_score": 100},
        {"id": "3", "threat": "Log Clearing", "user": "root", "mitre_id": "T1070.002", "mitre_tactic": "Defense Evasion", "severity": "Critical", "risk_score": 95},
    ]
    incidents = correlate_incidents(threats)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["risk_score"] == 100
    assert inc["threat_count"] == 3
    assert "Reconnaissance" in inc["kill_chain_stages"]
    assert "Defense Evasion" in inc["kill_chain_stages"]


def test_api_attack_log_includes_ml_rag_and_incidents(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "none")
    resp = client.post("/analyze/sample/attack.log")
    assert resp.status_code == 200
    data = resp.json()

    assert data["summary"]["ml_anomalies_count"] >= 1
    assert data["summary"]["incidents_count"] >= 1
    assert len(data["incidents"]) >= 1
    assert len(data["rag_sources"]) >= 2
    assert "Referenced Playbooks (RAG):" in data["ai_report"]
