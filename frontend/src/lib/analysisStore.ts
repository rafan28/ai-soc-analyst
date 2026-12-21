import { create } from "zustand";
import { createJSONStorage, persist } from "zustand/middleware";
import type {
  AnalysisSummary,
  AnalyzeResponse,
  IncidentGroup,
  MitreTechnique,
  RagSource,
  ReportSource,
  Severity,
  Threat,
  TimelineEvent,
} from "./types";

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  unknown: 0,
};

type AnalysisState = {
  threats: Threat[];
  incidents: IncidentGroup[];
  ragSources: RagSource[];
  timeline: TimelineEvent[];
  aiReport: string;
  reportSource?: ReportSource;
  aiWarning?: string;
  summary?: AnalysisSummary;
  filename?: string;
  hasAnalyzed: boolean;
  isAnalyzing: boolean;
  error: string | null;
  setAnalyzing: () => void;
  setResults: (data: AnalyzeResponse) => void;
  setError: (message: string) => void;
  clearError: () => void;
};

export const selectMitreTechniques = (state: AnalysisState): MitreTechnique[] => {
  const techniques = new Map<string, MitreTechnique>();
  for (const threat of state.threats) {
    if (!threat.mitreId) continue;
    const current = techniques.get(threat.mitreId);
    if (current) {
      current.relatedThreatIds.push(threat.id);
      if (SEVERITY_RANK[threat.severity] > SEVERITY_RANK[current.severity]) {
        current.severity = threat.severity;
      }
      if (!current.tactic && threat.mitreTactic) {
        current.tactic = threat.mitreTactic;
      }
      continue;
    }
    techniques.set(threat.mitreId, {
      id: threat.mitreId,
      name: threat.mitreName,
      tactic: threat.mitreTactic,
      severity: threat.severity,
      relatedThreatIds: [threat.id],
    });
  }
  return [...techniques.values()].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity],
  );
};

export const useAnalysisStore = create<AnalysisState>()(
  persist(
    (set) => ({
      threats: [],
      incidents: [],
      ragSources: [],
      timeline: [],
      aiReport: "",
      hasAnalyzed: false,
      isAnalyzing: false,
      error: null,
      setAnalyzing: () => set({ isAnalyzing: true, error: null }),
      setResults: (data) =>
        set({
          ...data,
          hasAnalyzed: true,
          isAnalyzing: false,
          error: null,
        }),
      setError: (message) => set({ error: message, isAnalyzing: false }),
      clearError: () => set({ error: null }),
    }),
    {
      name: "ai-soc-analyst-state",
      storage: createJSONStorage(() =>
        typeof window !== "undefined" ? window.sessionStorage : (undefined as unknown as Storage),
      ),
      partialize: (state) => ({
        threats: state.threats,
        incidents: state.incidents,
        ragSources: state.ragSources,
        timeline: state.timeline,
        aiReport: state.aiReport,
        reportSource: state.reportSource,
        aiWarning: state.aiWarning,
        summary: state.summary,
        filename: state.filename,
        hasAnalyzed: state.hasAnalyzed,
      }),
    },
  ),
);
