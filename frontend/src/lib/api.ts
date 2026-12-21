import type {
  AnalysisSummary,
  AnalyzeResponse,
  DetectionSource,
  HistoryRecordSummary,
  IncidentGroup,
  RagSource,
  ReportSource,
  SampleLogInfo,
  Severity,
  Threat,
  TimelineEvent,
  TriageStatus,
} from "./types";

const API_URL = (import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000").replace(/\/+$/, "");
const REQUEST_TIMEOUT_MS = 45_000;

function object(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function text(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function num(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    : [];
}

function severity(value: unknown): Severity {
  const normalized = text(value)?.toLowerCase();
  return normalized === "critical" ||
    normalized === "high" ||
    normalized === "medium" ||
    normalized === "low"
    ? normalized
    : "unknown";
}

function reportSource(value: unknown): ReportSource | undefined {
  if (value === "ollama" || value === "gemini" || value === "deterministic_fallback") {
    return value;
  }
  return undefined;
}

function detectionSource(value: unknown): DetectionSource | undefined {
  if (value === "rule_engine" || value === "ml_isolation_forest") {
    return value;
  }
  return undefined;
}

function normalizeThreat(value: unknown, index: number): Threat {
  const raw = object(value);
  const name = text(raw.threat) ?? text(raw.name) ?? "Unnamed detection";
  const sourceIp = text(raw.ip) ?? text(raw.sourceIp);
  const mitreId = text(raw.mitre_id) ?? text(raw.mitreId) ?? text(raw.mitre);
  const mitreTactic = text(raw.mitre_tactic) ?? text(raw.mitreTactic);
  const confidenceRaw = text(raw.confidence)?.toLowerCase();
  const confidence =
    confidenceRaw === "high" || confidenceRaw === "medium" || confidenceRaw === "low"
      ? confidenceRaw
      : undefined;

  return {
    id: text(raw.id) ?? `${name}-${sourceIp ?? "source"}-${index}`,
    name,
    severity: severity(raw.severity),
    riskScore: num(raw.risk_score) ?? num(raw.riskScore),
    confidence,
    detectionSource: detectionSource(raw.detection_source ?? raw.detectionSource),
    anomalyScore: num(raw.anomaly_score ?? raw.anomalyScore),
    sourceIp,
    user: text(raw.user),
    users: stringList(raw.users),
    failedAttempts: num(raw.failed_attempts) ?? num(raw.failedAttempts),
    fromCountry: text(raw.from_country) ?? text(raw.fromCountry),
    toCountry: text(raw.to_country) ?? text(raw.toCountry),
    mitreId: mitreId === "Unknown" ? undefined : mitreId,
    mitreName: text(raw.mitre_name) ?? text(raw.mitreName),
    mitreTactic: mitreTactic === "Unknown" ? undefined : mitreTactic,
    description: text(raw.details) ?? text(raw.description),
    evidence: stringList(raw.evidence),
    timestamp: text(raw.timestamp),
  };
}

function normalizeIncident(value: unknown, index: number): IncidentGroup {
  const raw = object(value);
  return {
    id: text(raw.id) ?? `INC-${String(index + 1).padStart(3, "0")}`,
    title: text(raw.title) ?? "Security Incident",
    severity: severity(raw.severity),
    riskScore: num(raw.risk_score) ?? 0,
    threatCount: num(raw.threat_count) ?? 0,
    killChainStages: stringList(raw.kill_chain_stages),
    sourceIps: stringList(raw.source_ips),
    affectedUsers: stringList(raw.affected_users),
    mitreTechniques: stringList(raw.mitre_techniques),
    threatIds: stringList(raw.threat_ids),
    summary: text(raw.summary) ?? "",
  };
}

function normalizeRagSource(value: unknown): RagSource | null {
  const raw = object(value);
  const sourceFile = text(raw.source_file);
  const title = text(raw.title);
  if (!sourceFile || !title) return null;
  return {
    sourceFile,
    title,
    mitreId: text(raw.mitre_id),
    relevanceScore: num(raw.relevance_score) ?? 0,
    excerpt: text(raw.excerpt) ?? "",
  };
}

function normalizeTimelineEvent(value: unknown): TimelineEvent | null {
  const raw = object(value);
  const description = text(raw.description) ?? text(raw.event);
  if (!description) return null;
  const mitreId = text(raw.mitre_id) ?? text(raw.mitreId);
  return {
    description,
    timestamp: text(raw.timestamp),
    service: text(raw.service),
    severity: severity(raw.severity),
    user: text(raw.user),
    ip: text(raw.ip),
    mitreId: mitreId === "Unknown" ? undefined : mitreId,
  };
}

function normalizeSummary(value: unknown): AnalysisSummary | undefined {
  const raw = object(value);
  const totalLines = num(raw.total_lines);
  if (totalLines === undefined) return undefined;
  return {
    totalLines,
    parsedEvents: num(raw.parsed_events) ?? 0,
    totalThreats: num(raw.total_threats) ?? 0,
    mlAnomaliesCount: num(raw.ml_anomalies_count) ?? 0,
    incidentsCount: num(raw.incidents_count) ?? 0,
    criticalCount: num(raw.critical_count) ?? 0,
    highCount: num(raw.high_count) ?? 0,
    mediumCount: num(raw.medium_count) ?? 0,
    lowCount: num(raw.low_count) ?? 0,
    maxRiskScore: num(raw.max_risk_score) ?? 0,
    uniqueSourceIps: stringList(raw.unique_source_ips),
    mitreTechniques: stringList(raw.mitre_techniques),
  };
}

async function parseAnalyzeResponse(
  response: Response,
  fallbackFilename: string,
): Promise<AnalyzeResponse> {
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new Error(
      response.ok
        ? "The backend returned an invalid response."
        : `Analysis failed (HTTP ${response.status}).`,
    );
  }

  const raw = object(payload);
  if (!response.ok) {
    throw new Error(text(raw.detail) ?? `Analysis failed (HTTP ${response.status}).`);
  }
  if (!Array.isArray(raw.threats) || !Array.isArray(raw.timeline)) {
    throw new Error("The backend response is missing threats or timeline data.");
  }

  return {
    runId: text(raw.run_id) ?? text(raw.runId),
    threats: raw.threats.map(normalizeThreat),
    incidents: Array.isArray(raw.incidents) ? raw.incidents.map(normalizeIncident) : [],
    ragSources: Array.isArray(raw.rag_sources)
      ? raw.rag_sources.map(normalizeRagSource).filter((s): s is RagSource => s !== null)
      : [],
    timeline: raw.timeline
      .map(normalizeTimelineEvent)
      .filter((event): event is TimelineEvent => event !== null),
    aiReport: text(raw.ai_report) ?? "",
    reportSource: reportSource(raw.report_source),
    aiWarning: text(raw.ai_warning),
    summary: normalizeSummary(raw.summary),
    filename: text(raw.filename) ?? fallbackFilename,
  };
}

async function fetchWithTimeout(
  input: string,
  init: RequestInit = {},
  externalSignal?: AbortSignal,
): Promise<Response> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  const onExternalAbort = () => controller.abort();
  externalSignal?.addEventListener("abort", onExternalAbort);

  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      if (externalSignal?.aborted) throw error;
      throw new Error("The analysis request timed out. Please try again.");
    }
    throw new Error(
      `Cannot reach the analysis backend (${API_URL}). Confirm FastAPI is running and try again.`,
    );
  } finally {
    window.clearTimeout(timer);
    externalSignal?.removeEventListener("abort", onExternalAbort);
  }
}

export async function analyzeLog(file: File, signal?: AbortSignal): Promise<AnalyzeResponse> {
  const formData = new FormData();
  formData.append("file", file);
  const response = await fetchWithTimeout(
    `${API_URL}/analyze`,
    { method: "POST", body: formData },
    signal,
  );
  return parseAnalyzeResponse(response, file.name);
}

export async function fetchSampleLogs(): Promise<SampleLogInfo[]> {
  try {
    const response = await fetch(`${API_URL}/samples`);
    if (!response.ok) return [];
    const data: unknown = await response.json();
    if (!Array.isArray(data)) return [];
    return data
      .map((item) => {
        const raw = object(item);
        const name = text(raw.name);
        if (!name) return null;
        return {
          name,
          sizeBytes: num(raw.size_bytes) ?? 0,
          description: text(raw.description) ?? "Sample Linux auth log.",
        };
      })
      .filter((item): item is SampleLogInfo => item !== null);
  } catch {
    return [];
  }
}

export async function analyzeSampleLog(
  sampleName: string,
  signal?: AbortSignal,
): Promise<AnalyzeResponse> {
  const response = await fetchWithTimeout(
    `${API_URL}/analyze/sample/${encodeURIComponent(sampleName)}`,
    { method: "POST" },
    signal,
  );
  return parseAnalyzeResponse(response, sampleName);
}

function triageStatus(value: unknown): TriageStatus {
  if (
    value === "open" ||
    value === "investigating" ||
    value === "resolved" ||
    value === "false_positive"
  ) {
    return value;
  }
  return "open";
}

function normalizeHistoryItem(value: unknown): HistoryRecordSummary | null {
  const raw = object(value);
  const id = text(raw.id);
  const filename = text(raw.filename);
  if (!id || !filename) return null;
  return {
    id,
    filename,
    createdAt: text(raw.created_at) ?? "",
    status: triageStatus(raw.status),
    notes: text(raw.notes) ?? "",
    totalThreats: num(raw.total_threats) ?? 0,
    mlAnomaliesCount: num(raw.ml_anomalies_count) ?? 0,
    incidentsCount: num(raw.incidents_count) ?? 0,
    maxRiskScore: num(raw.max_risk_score) ?? 0,
    reportSource: text(raw.report_source) ?? "deterministic_fallback",
  };
}

export async function fetchHistory(): Promise<HistoryRecordSummary[]> {
  const response = await fetchWithTimeout(`${API_URL}/history`);
  if (!response.ok) {
    throw new Error(`Failed to load analysis history (HTTP ${response.status}).`);
  }
  const data: unknown = await response.json();
  if (!Array.isArray(data)) return [];
  return data
    .map(normalizeHistoryItem)
    .filter((item): item is HistoryRecordSummary => item !== null);
}

export async function loadHistoryRun(runId: string): Promise<AnalyzeResponse> {
  const response = await fetchWithTimeout(`${API_URL}/history/${encodeURIComponent(runId)}`);
  if (!response.ok) {
    throw new Error(`Failed to load run ${runId} (HTTP ${response.status}).`);
  }
  const raw = object(await response.json());
  const payload = object(raw.payload);
  return {
    runId: text(payload.run_id) ?? runId,
    threats: Array.isArray(payload.threats) ? payload.threats.map(normalizeThreat) : [],
    incidents: Array.isArray(payload.incidents) ? payload.incidents.map(normalizeIncident) : [],
    ragSources: Array.isArray(payload.rag_sources)
      ? payload.rag_sources.map(normalizeRagSource).filter((s): s is RagSource => s !== null)
      : [],
    timeline: Array.isArray(payload.timeline)
      ? payload.timeline
          .map(normalizeTimelineEvent)
          .filter((e): e is TimelineEvent => e !== null)
      : [],
    aiReport: text(payload.ai_report) ?? "",
    reportSource: reportSource(payload.report_source),
    aiWarning: text(payload.ai_warning),
    summary: normalizeSummary(payload.summary),
    filename: text(payload.filename) ?? text(raw.filename) ?? "saved.log",
  };
}

export async function updateHistoryTriage(
  runId: string,
  status: TriageStatus,
): Promise<HistoryRecordSummary> {
  const response = await fetchWithTimeout(`${API_URL}/history/${encodeURIComponent(runId)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  if (!response.ok) {
    throw new Error(`Failed to update status (HTTP ${response.status}).`);
  }
  const normalized = normalizeHistoryItem(await response.json());
  if (!normalized) throw new Error("Invalid history response.");
  return normalized;
}

export async function deleteHistoryRun(runId: string): Promise<void> {
  const response = await fetchWithTimeout(`${API_URL}/history/${encodeURIComponent(runId)}`, {
    method: "DELETE",
  });
  if (!response.ok) {
    throw new Error(`Failed to delete run ${runId} (HTTP ${response.status}).`);
  }
}
