from typing import List, Literal, Optional
from pydantic import BaseModel, Field

SeverityLevel = Literal["Critical", "High", "Medium", "Low"]
TriageStatus = Literal["open", "investigating", "resolved", "false_positive"]


class ParsedEvent(BaseModel):
    timestamp: str
    raw_timestamp: str = "Unknown"
    host: str = "unknown"
    service: str = "syslog"
    event: str
    user: Optional[str] = None
    ip: Optional[str] = None
    country: Optional[str] = None
    message: str = ""
    raw_line: str = ""


class ThreatFinding(BaseModel):
    id: str
    threat: str
    severity: SeverityLevel = "Low"
    risk_score: int = Field(default=0, ge=0, le=100)
    confidence: Literal["high", "medium", "low"] = "medium"
    detection_source: Literal["rule_engine", "ml_isolation_forest"] = "rule_engine"
    anomaly_score: Optional[float] = Field(default=None, ge=0, le=100)
    ip: Optional[str] = None
    user: Optional[str] = None
    users: Optional[List[str]] = None
    failed_attempts: Optional[int] = None
    from_country: Optional[str] = None
    to_country: Optional[str] = None
    timestamp: str = "Unknown"
    details: str = ""
    evidence: List[str] = Field(default_factory=list)
    mitre_id: str = "Unknown"
    mitre_name: str = "Unknown"
    mitre_tactic: str = "Unknown"


class TimelineEvent(BaseModel):
    timestamp: str
    description: str
    service: Optional[str] = None
    severity: SeverityLevel = "Low"
    user: Optional[str] = None
    ip: Optional[str] = None
    mitre_id: Optional[str] = None


class RagSource(BaseModel):
    source_file: str
    title: str
    mitre_id: Optional[str] = None
    relevance_score: float = 0.0
    excerpt: str = ""


class IncidentGroup(BaseModel):
    id: str
    title: str
    severity: SeverityLevel = "Low"
    risk_score: int = Field(default=0, ge=0, le=100)
    threat_count: int = 0
    kill_chain_stages: List[str] = Field(default_factory=list)
    source_ips: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    threat_ids: List[str] = Field(default_factory=list)
    summary: str = ""


class AnalysisSummary(BaseModel):
    total_lines: int = 0
    parsed_events: int = 0
    total_threats: int = 0
    ml_anomalies_count: int = 0
    incidents_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    max_risk_score: int = 0
    unique_source_ips: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)


class AnalyzeResponse(BaseModel):
    success: bool = True
    run_id: Optional[str] = None
    filename: str
    summary: AnalysisSummary
    threats: List[ThreatFinding]
    incidents: List[IncidentGroup] = Field(default_factory=list)
    rag_sources: List[RagSource] = Field(default_factory=list)
    timeline: List[TimelineEvent]
    ai_report: str
    report_source: Literal["ollama", "gemini", "deterministic_fallback"] = "deterministic_fallback"
    ai_warning: Optional[str] = None


class HistoryRecordSummary(BaseModel):
    id: str
    filename: str
    created_at: str
    status: TriageStatus = "open"
    notes: str = ""
    total_threats: int = 0
    ml_anomalies_count: int = 0
    incidents_count: int = 0
    max_risk_score: int = 0
    report_source: str = "deterministic_fallback"


class HistoryRecordDetail(HistoryRecordSummary):
    payload: AnalyzeResponse


class UpdateTriageRequest(BaseModel):
    status: Optional[TriageStatus] = None
    notes: Optional[str] = Field(default=None, max_length=2000)


class SampleLogInfo(BaseModel):
    name: str
    size_bytes: int
    description: str
