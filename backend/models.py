from typing import List, Literal, Optional
from pydantic import BaseModel, Field

SeverityLevel = Literal["Critical", "High", "Medium", "Low"]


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


class AnalysisSummary(BaseModel):
    total_lines: int = 0
    parsed_events: int = 0
    total_threats: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    max_risk_score: int = 0
    unique_source_ips: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)


class AnalyzeResponse(BaseModel):
    success: bool = True
    filename: str
    summary: AnalysisSummary
    threats: List[ThreatFinding]
    timeline: List[TimelineEvent]
    ai_report: str
    report_source: Literal["ollama", "gemini", "deterministic_fallback"] = "deterministic_fallback"
    ai_warning: Optional[str] = None


class SampleLogInfo(BaseModel):
    name: str
    size_bytes: int
    description: str
