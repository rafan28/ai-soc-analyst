import os
from pathlib import Path
from typing import List

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from backend.detectors.bruteforce_detector import detect_bruteforce
from backend.detectors.cron_persistence_detector import detect_cron_persistence
from backend.detectors.impossible_travel_detector import detect_impossible_travel
from backend.detectors.log_clearing_detector import detect_log_clearing
from backend.detectors.privilege_escalation_detector import detect_privilege_escalation
from backend.detectors.ssh_key_manipulation_detector import detect_ssh_key_manipulation
from backend.detectors.vulnerability_scanning_detector import detect_vulnerability_scanning
from backend.detectors.web_exploit_detector import detect_web_exploit
from backend.llm.investigator import investigate_incident
from backend.mitre.mitre_mapper import map_mitre
from backend.models import AnalysisSummary, AnalyzeResponse, SampleLogInfo
from backend.parsers.linux_auth_parser import parse_linux_auth_lines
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
]
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", ",".join(DEFAULT_ORIGINS)).split(",")
    if origin.strip()
]

DETECTORS = (
    detect_bruteforce,
    detect_cron_persistence,
    detect_impossible_travel,
    detect_log_clearing,
    detect_privilege_escalation,
    detect_ssh_key_manipulation,
    detect_vulnerability_scanning,
    detect_web_exploit,
)

app = FastAPI(title="AI SOC Analyst Engine", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials="*" not in ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def _build_summary(total_lines: int, events: List[dict], threats: List[dict]) -> AnalysisSummary:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for t in threats:
        sev = t.get("severity", "Low")
        if sev in counts:
            counts[sev] += 1

    unique_ips = sorted({t["ip"] for t in threats if t.get("ip")})
    mitre_ids = sorted({t["mitre_id"] for t in threats if t.get("mitre_id") and t["mitre_id"] != "Unknown"})

    return AnalysisSummary(
        total_lines=total_lines,
        parsed_events=len(events),
        total_threats=len(threats),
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

    threats: List[dict] = []
    for detector in DETECTORS:
        threats.extend(detector(events))

    threats = score_severity(threats)
    threats = map_mitre(threats)
    timeline = generate_timeline(events)
    summary = _build_summary(len(lines), events, threats)

    ai_report, report_source, ai_warning = await investigate_incident(threats, timeline)

    return AnalyzeResponse(
        success=True,
        filename=filename,
        summary=summary,
        threats=threats,
        timeline=timeline,
        ai_report=ai_report,
        report_source=report_source,
        ai_warning=ai_warning,
    )


@app.get("/")
def home():
    return {"message": "AI SOC Analyst API Running", "version": "1.1.0"}


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "llm_provider": os.getenv("LLM_PROVIDER", "ollama"),
        "detectors": len(DETECTORS),
    }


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
    # Prevent path traversal by matching exact filename in SAMPLE_LOGS_DIR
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
