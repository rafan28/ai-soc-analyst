export type Severity = "critical" | "high" | "medium" | "low" | "unknown";

export type ReportSource = "ollama" | "gemini" | "deterministic_fallback";

export interface Threat {
  id: string;
  name: string;
  severity: Severity;
  riskScore?: number;
  confidence?: "high" | "medium" | "low";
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
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  maxRiskScore: number;
  uniqueSourceIps: string[];
  mitreTechniques: string[];
}

export interface AnalyzeResponse {
  threats: Threat[];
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
