import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { AlertTriangle, ExternalLink, History, Loader2, RefreshCw, Trash2 } from "lucide-react";
import { PageHeader } from "@/components/dashboard/PageHeader";
import { Button } from "@/components/ui/button";
import { deleteHistoryRun, fetchHistory, loadHistoryRun, updateHistoryTriage } from "@/lib/api";
import { useAnalysisStore } from "@/lib/analysisStore";
import type { HistoryRecordSummary, TriageStatus } from "@/lib/types";

export const Route = createFileRoute("/dashboard/history")({ component: HistoryPage });

const STATUS_LABELS: Record<TriageStatus, string> = {
  open: "Open",
  investigating: "Investigating",
  resolved: "Resolved",
  false_positive: "False Positive",
};

function HistoryPage() {
  const [items, setItems] = useState<HistoryRecordSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const setResults = useAnalysisStore((s) => s.setResults);
  const navigate = useNavigate();

  async function refresh() {
    setLoading(true);
    setError(null);
    try {
      setItems(await fetchHistory());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load saved history.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function openRun(runId: string) {
    setBusyId(runId);
    setError(null);
    try {
      const data = await loadHistoryRun(runId);
      setResults(data);
      void navigate({ to: "/dashboard" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open saved run.");
    } finally {
      setBusyId(null);
    }
  }

  async function changeStatus(runId: string, status: TriageStatus) {
    setBusyId(runId);
    setError(null);
    try {
      const updated = await updateHistoryTriage(runId, status);
      setItems((prev) => prev.map((item) => (item.id === runId ? updated : item)));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update triage status.");
    } finally {
      setBusyId(null);
    }
  }

  async function removeRun(runId: string) {
    setBusyId(runId);
    setError(null);
    try {
      await deleteHistoryRun(runId);
      setItems((prev) => prev.filter((item) => item.id !== runId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete saved run.");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <PageHeader
        title="Analysis History"
        description="Saved investigations persisted in SQLite with analyst triage status."
        actions={
          <Button variant="outline" size="sm" onClick={refresh} disabled={loading}>
            <RefreshCw className={`mr-1.5 h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        }
      />
      <div className="space-y-5 p-6">
        {error && (
          <div
            role="alert"
            className="flex items-start gap-3 rounded-xl border border-destructive/30 bg-destructive/10 p-4 text-sm"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
            <p className="text-muted-foreground">{error}</p>
          </div>
        )}

        {loading ? (
          <div className="glass-panel flex items-center justify-center gap-3 rounded-xl p-12 text-sm text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin text-primary" />
            Loading saved investigations…
          </div>
        ) : items.length === 0 ? (
          <div className="glass-panel rounded-xl p-12 text-center">
            <History className="mx-auto h-7 w-7 text-muted-foreground" />
            <h2 className="mt-3 text-base font-semibold">No saved runs yet</h2>
            <p className="mt-1 text-sm text-muted-foreground">
              Analyze a log file or demo sample to save it to your investigation history.
            </p>
          </div>
        ) : (
          <div className="glass-panel overflow-x-auto rounded-xl">
            <table className="w-full min-w-[760px] text-left text-sm">
              <thead className="border-b border-border text-[11px] uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-4 py-3">Run ID</th>
                  <th className="px-4 py-3">File</th>
                  <th className="px-4 py-3">Threats</th>
                  <th className="px-4 py-3">ML</th>
                  <th className="px-4 py-3">Peak Risk</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {items.map((item) => (
                  <tr key={item.id} className="hover:bg-card/50">
                    <td className="px-4 py-3 font-mono text-xs font-semibold text-primary">
                      {item.id}
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-medium">{item.filename}</p>
                      <p className="text-[11px] text-muted-foreground">
                        {item.createdAt ? new Date(item.createdAt).toLocaleString() : ""}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono">{item.totalThreats}</td>
                    <td className="px-4 py-3 font-mono text-accent">{item.mlAnomaliesCount}</td>
                    <td className="px-4 py-3 font-mono font-semibold">{item.maxRiskScore}/100</td>
                    <td className="px-4 py-3">
                      <select
                        value={item.status}
                        disabled={busyId === item.id}
                        onChange={(e) => changeStatus(item.id, e.target.value as TriageStatus)}
                        className="rounded-md border border-border bg-card px-2 py-1 text-xs outline-none focus:border-primary"
                      >
                        {(Object.keys(STATUS_LABELS) as TriageStatus[]).map((statusKey) => (
                          <option key={statusKey} value={statusKey}>
                            {STATUS_LABELS[statusKey]}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={busyId === item.id}
                          onClick={() => openRun(item.id)}
                        >
                          <ExternalLink className="mr-1 h-3 w-3" />
                          Open
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Delete ${item.id}`}
                          disabled={busyId === item.id}
                          onClick={() => removeRun(item.id)}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-destructive" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
