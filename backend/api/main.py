import os
from pathlib import Path
from typing import List

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from backend.correlation.correlator import build_campaigns, correlate_incidents
from backend.db.database import (
    delete_analysis_run,
    get_analysis_run,
    init_db,
    list_analysis_runs,
    save_analysis_run,
    update_analysis_triage,
)
from backend.detectors.bruteforce_detector import detect_bruteforce
from backend.detectors.cron_persistence_detector import detect_cron_persistence
from backend.detectors.impossible_travel_detector import detect_impossible_travel
from backend.detectors.log_clearing_detector import detect_log_clearing
from backend.detectors.privilege_escalation_detector import detect_privilege_escalation
from backend.detectors.service_abuse_detector import detect_service_abuse
from backend.detectors.session_anomaly_detector import detect_session_anomalies
from backend.detectors.ssh_key_manipulation_detector import detect_ssh_key_manipulation
from backend.detectors.vulnerability_scanning_detector import detect_vulnerability_scanning
from backend.detectors.web_exploit_detector import detect_web_exploit
from backend.llm.investigator import investigate_incident
from backend.mitre.mitre_mapper import map_mitre
from backend.ml.anomaly_detector import detect_anomalies_ml
from backend.models import (
    AnalysisSummary,
    AnalyzeResponse,
    HistoryRecordDetail,
    HistoryRecordSummary,
    SampleLogInfo,
    UpdateTriageRequest,
)
from backend.parsers.linux_auth_parser import parse_linux_auth_lines
from backend.rag.retriever import retrieve_playbooks
from backend.scoring.severity_scorer import score_severity
from backend.timeline.timeline_generator import generate_timeline

SAMPLE_LOGS_DIR = Path(__file__).resolve().parents[2] / "sample_logs"
SAMPLE_DESCRIPTIONS = {
    "attack.log": "Multi-stage attack: preauth scan, SQLi/XSS/traversal probes, SSH brute force + compromise, su/sudo escalation, authorized_keys backdoor, cron persistence, rapid IP shift, log clearing.",
    "linux_auth.log": "Minimal SSH brute-force scenario followed by root login.",
    "test_logs.log": "Mixed valid login and invalid-user brute-force attempt from an external IP.",
}

MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))
DEFAULT_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
]
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", ",".join(DEFAULT_ORIGINS)).split(",")
    if origin.strip()
]

DETECTORS = (
    detect_bruteforce,
    detect_session_anomalies,
    detect_service_abuse,
    detect_cron_persistence,
    detect_impossible_travel,
    detect_log_clearing,
    detect_privilege_escalation,
    detect_ssh_key_manipulation,
    detect_vulnerability_scanning,
    detect_web_exploit,
)

app = FastAPI(title="AI SOC Analyst Engine", version="2.1.0")
init_db()

CORS_ORIGIN_REGEX = os.getenv(
    "CORS_ORIGIN_REGEX",
    r"^https?://(localhost|127\.0\.0\.1|169\.254\.\d+\.\d+)(:\d+)?$",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=CORS_ORIGIN_REGEX,
    allow_credentials="*" not in ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


def _build_summary(
    total_lines: int,
    events: List[dict],
    threats: List[dict],
    incidents: List[dict],
) -> AnalysisSummary:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    ml_count = 0
    for t in threats:
        sev = t.get("severity", "Low")
        if sev in counts:
            counts[sev] += 1
        if t.get("detection_source") == "ml_isolation_forest":
            ml_count += 1

    unique_ips = sorted({t["ip"] for t in threats if t.get("ip")})
    mitre_ids = sorted({t["mitre_id"] for t in threats if t.get("mitre_id") and t["mitre_id"] != "Unknown"})

    return AnalysisSummary(
        total_lines=total_lines,
        parsed_events=len(events),
        total_threats=len(threats),
        ml_anomalies_count=ml_count,
        incidents_count=len(incidents),
        critical_count=counts["Critical"],
        high_count=counts["High"],
        medium_count=counts["Medium"],
        low_count=counts["Low"],
        max_risk_score=max((t.get("risk_score", 0) for t in threats), default=0),
        unique_source_ips=unique_ips,
        mitre_techniques=mitre_ids,
    )


async def _run_analysis(text: str, filename: str) -> AnalyzeResponse:
    lines = text.splitlines()
    if not any(line.strip() for line in lines):
        raise HTTPException(status_code=400, detail="Uploaded log file is empty.")

    events = parse_linux_auth_lines(lines)

    # 1. Deterministic rule engine (8 MITRE detectors)
    threats: List[dict] = []
    for detector in DETECTORS:
        threats.extend(detector(events))

    # 2. Hybrid ML behavioral anomaly layer (IsolationForest)
    threats.extend(detect_anomalies_ml(events))

    # 3. Score risk, map MITRE ATT&CK, reconstruct timeline, correlate incidents & campaigns
    threats = score_severity(threats)
    threats = map_mitre(threats)
    timeline = generate_timeline(events)
    incidents = correlate_incidents(threats)
    campaigns = build_campaigns(threats, events=events)
    summary = _build_summary(len(lines), events, threats, incidents)

    # 4. RAG playbook retrieval & investigation report generation
    rag_sources = retrieve_playbooks(threats, top_k=5)
    ai_report, report_source, ai_warning = await investigate_incident(
        threats,
        timeline,
        incidents=incidents,
        rag_sources=rag_sources,
        events=events,
        campaigns=campaigns,
    )

    response = AnalyzeResponse(
        success=True,
        filename=filename,
        summary=summary,
        threats=threats,
        incidents=incidents,
        rag_sources=rag_sources,
        timeline=timeline,
        ai_report=ai_report,
        report_source=report_source,
        ai_warning=ai_warning,
    )
    response.run_id = save_analysis_run(response.model_dump())
    return response


@app.get("/")
def home():
    return {"message": "AI SOC Analyst API Running", "version": "2.1.0"}


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "version": "2.1.0",
        "llm_provider": os.getenv("LLM_PROVIDER", "ollama"),
        "detectors": len(DETECTORS),
        "ml_enabled": True,
        "rag_enabled": True,
        "history_enabled": True,
    }


@app.get("/history", response_model=List[HistoryRecordSummary])
def get_history(limit: int = 50):
    return list_analysis_runs(limit=limit)


@app.get("/history/{run_id}", response_model=HistoryRecordDetail)
def get_history_item(run_id: str):
    record = get_analysis_run(run_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Analysis run '{run_id}' not found.")
    return record


@app.patch("/history/{run_id}", response_model=HistoryRecordDetail)
def update_history_item(run_id: str, body: UpdateTriageRequest):
    updated = update_analysis_triage(run_id, status=body.status, notes=body.notes)
    if not updated:
        raise HTTPException(status_code=404, detail=f"Analysis run '{run_id}' not found.")
    return updated


@app.delete("/history/{run_id}")
def delete_history_item(run_id: str):
    deleted = delete_analysis_run(run_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Analysis run '{run_id}' not found.")
    return {"deleted": True, "id": run_id}


@app.get("/samples", response_model=List[SampleLogInfo])
def list_samples():
    if not SAMPLE_LOGS_DIR.exists():
        return []
    samples: List[SampleLogInfo] = []
    for path in sorted(SAMPLE_LOGS_DIR.glob("*.log")):
        samples.append(
            SampleLogInfo(
                name=path.name,
                size_bytes=path.stat().st_size,
                description=SAMPLE_DESCRIPTIONS.get(path.name, "Sample Linux auth log."),
            )
        )
    return samples


@app.post("/analyze/sample/{sample_name}", response_model=AnalyzeResponse)
async def analyze_sample(sample_name: str):
    if "/" in sample_name or "\\" in sample_name or ".." in sample_name or not sample_name.endswith(".log"):
        raise HTTPException(status_code=400, detail="Invalid sample log name.")

    sample_path = (SAMPLE_LOGS_DIR / sample_name).resolve()
    if sample_path.parent != SAMPLE_LOGS_DIR.resolve() or not sample_path.is_file():
        raise HTTPException(status_code=404, detail=f"Sample log '{sample_name}' not found.")

    text = sample_path.read_text(encoding="utf-8", errors="replace")
    return await _run_analysis(text, sample_name)


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze_log(file: UploadFile = File(...)):
    contents = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(contents) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.",
        )

    text = contents.decode("utf-8", errors="replace")
    filename = Path(file.filename or "uploaded.log").name
    return await _run_analysis(text, filename)
