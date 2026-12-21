export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

export type ReportSource = "ollama" | "gemini" | "deterministic_fallback";

export type DetectionSource = "rule_engine" | "ml_isolation_forest";

export type TriageStatus = "open" | "investigating" | "resolved" | "false_positive";

export interface HistoryRecordSummary {
  id: string;
  filename: string;
  createdAt: string;
  status: TriageStatus;
  notes: string;
  totalThreats: number;
  mlAnomaliesCount: number;
  incidentsCount: number;
  maxRiskScore: number;
  reportSource: string;
}

export interface Threat {
  id: string;
  name: string;
  severity: Severity;
  riskScore?: number;
  confidence?: "high" | "medium" | "low";
  detectionSource?: DetectionSource;
  anomalyScore?: number;
  sourceIp?: string;
  user?: string;
  users?: string[];
  failedAttempts?: number;
  fromCountry?: string;
  toCountry?: string;
  mitreId?: string;
  mitreName?: string;
  mitreTactic?: string;
  description?: string;
  evidence: string[];
  timestamp?: string;
}

export interface TimelineEvent {
  timestamp?: string;
  description: string;
  service?: string;
  severity?: Severity;
  user?: string;
  ip?: string;
  mitreId?: string;
}

export interface RagSource {
  sourceFile: string;
  title: string;
  mitreId?: string;
  relevanceScore: number;
  excerpt: string;
}

export interface IncidentGroup {
  id: string;
  title: string;
  severity: Severity;
  riskScore: number;
  threatCount: number;
  killChainStages: string[];
  sourceIps: string[];
  affectedUsers: string[];
  mitreTechniques: string[];
  threatIds: string[];
  summary: string;
}

export interface MitreTechnique {
  id: string;
  name?: string;
  tactic?: string;
  severity: Severity;
  relatedThreatIds: string[];
}

export interface AnalysisSummary {
  totalLines: number;
  parsedEvents: number;
  totalThreats: number;
  mlAnomaliesCount: number;
  incidentsCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  maxRiskScore: number;
  uniqueSourceIps: string[];
  mitreTechniques: string[];
}

export interface AnalyzeResponse {
  runId?: string;
  threats: Threat[];
  incidents: IncidentGroup[];
  ragSources: RagSource[];
  timeline: TimelineEvent[];
  aiReport: string;
  reportSource?: ReportSource;
  aiWarning?: string;
  summary?: AnalysisSummary;
  filename?: string;
}

export interface SampleLogInfo {
  name: string;
  sizeBytes: number;
  description: string;
}
