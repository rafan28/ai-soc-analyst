import { createFileRoute, Link } from "@tanstack/react-router";
import {
  AlertOctagon,
  ArrowRight,
  Cpu,
  GitBranch,
  ShieldAlert,
  Target,
  TrendingUp,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { PageHeader } from "@/components/dashboard/PageHeader";
import { EmptyState } from "@/components/dashboard/EmptyState";
import { SeverityBadge } from "@/components/dashboard/SeverityBadge";
import { Button } from "@/components/ui/button";
import { selectMitreTechniques, useAnalysisStore } from "@/lib/analysisStore";

export const Route = createFileRoute("/dashboard/")({ component: DashboardOverview });

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
};

function DashboardOverview() {
  const state = useAnalysisStore();
  const techniques = selectMitreTechniques(state);
  if (!state.hasAnalyzed)
    return (
      <>
        <PageHeader
          title="Security Overview"
          description="Metrics from your latest log analysis."
        />
        <div className="p-6">
          <EmptyState />
        </div>
      </>
    );

  const mlCount =
    state.summary?.mlAnomaliesCount ??
    state.threats.filter((t) => t.detectionSource === "ml_isolation_forest").length;

  const stats = [
    {
      label: "Total Threats",
      value: state.threats.length,
      icon: ShieldAlert,
      tone: "text-primary",
    },
    {
      label: "Critical Threats",
      value: state.threats.filter((t) => t.severity === "critical").length,
      icon: AlertOctagon,
      tone: "text-severity-critical",
    },
    {
      label: "Attack Chains",
      value: state.incidents.length,
      icon: GitBranch,
      tone: "text-severity-high",
    },
    {
      label: "ML Anomalies",
      value: mlCount,
      icon: Cpu,
      tone: "text-accent",
    },
    {
      label: "MITRE Techniques",
      value: techniques.length,
      icon: Target,
      tone: "text-primary",
    },
    {
      label: "Peak Risk",
      value: `${state.summary?.maxRiskScore ?? 0}`,
      icon: TrendingUp,
      tone: "text-severity-critical",
    },
  ];

  const distribution = (["critical", "high", "medium", "low"] as const).map((severity) => ({
    severity,
    label: severity.charAt(0).toUpperCase() + severity.slice(1),
    count: state.threats.filter((t) => t.severity === severity).length,
    fill: SEVERITY_COLORS[severity],
  }));

  const topRiskData = state.threats.slice(0, 6).map((t) => ({
    name: t.name.length > 18 ? `${t.name.slice(0, 16)}…` : t.name,
    riskScore: t.riskScore ?? 0,
    fill: SEVERITY_COLORS[t.severity] ?? "#38bdf8",
  }));

  return (
    <>
      <PageHeader
        title="Security Overview"
        description={
          state.filename ? `Latest analysis: ${state.filename}` : "Latest completed analysis"
        }
        actions={
          <Button asChild size="sm" variant="outline">
            <Link to="/dashboard/analysis">New analysis</Link>
          </Button>
        }
      />
      <div className="space-y-6 p-6">
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
          {stats.map((stat) => (
            <div key={stat.label} className="glass-panel rounded-xl p-5">
              <div className="flex items-center justify-between">
                <p className="text-[11px] uppercase tracking-wider text-muted-foreground">
                  {stat.label}
                </p>
                <stat.icon className={`h-4 w-4 ${stat.tone}`} />
              </div>
              <p className="mt-3 text-3xl font-bold tracking-tight">{stat.value}</p>
            </div>
          ))}
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <div className="glass-panel rounded-xl p-5">
            <h2 className="text-sm font-semibold">Severity distribution</h2>
            <p className="text-xs text-muted-foreground">
              Rule-engine and ML detections grouped by severity
            </p>
            <div className="mt-4 h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={distribution} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                  <XAxis dataKey="label" tick={{ fill: "#94a3b8", fontSize: 12 }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 12 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      border: "1px solid rgba(148,163,184,0.25)",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {distribution.map((entry) => (
                      <Cell key={entry.severity} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="glass-panel rounded-xl p-5">
            <h2 className="text-sm font-semibold">Top threat risk scores</h2>
            <p className="text-xs text-muted-foreground">Highest-priority findings (0–100 scale)</p>
            <div className="mt-4 h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topRiskData}
                  layout="vertical"
                  margin={{ top: 8, right: 18, left: 10, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                  <XAxis type="number" domain={[0, 100]} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={120}
                    tick={{ fill: "#cbd5e1", fontSize: 11 }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f172a",
                      border: "1px solid rgba(148,163,184,0.25)",
                      borderRadius: "8px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="riskScore" radius={[0, 6, 6, 0]}>
                    {topRiskData.map((entry, idx) => (
                      <Cell key={`${entry.name}-${idx}`} fill={entry.fill} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {state.incidents.length > 0 && (
          <div className="glass-panel rounded-xl p-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold">Correlated attack chains</h2>
                <p className="text-xs text-muted-foreground">
                  Related alerts grouped by shared IP, user, and post-exploitation behavior
                </p>
              </div>
              <GitBranch className="h-4 w-4 text-primary" />
            </div>
            <div className="mt-4 space-y-3">
              {state.incidents.map((inc) => (
                <div
                  key={inc.id}
                  className="rounded-lg border border-border bg-card/50 p-4 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono text-xs font-bold text-primary">{inc.id}</span>
                      <h3 className="text-sm font-semibold">{inc.title}</h3>
                    </div>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={inc.severity} />
                      <span className="font-mono text-xs font-bold">{inc.riskScore}/100</span>
                    </div>
                  </div>
                  <p className="text-xs text-muted-foreground">{inc.summary}</p>
                  {inc.killChainStages.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {inc.killChainStages.map((stage, idx) => (
                        <span key={stage} className="inline-flex items-center gap-1.5">
                          <span className="rounded-md border border-primary/30 bg-primary/10 px-2 py-0.5 text-[11px] font-medium text-primary">
                            {stage}
                          </span>
                          {idx < inc.killChainStages.length - 1 && (
                            <ArrowRight className="h-3 w-3 text-muted-foreground" />
                          )}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="glass-panel rounded-xl">
          <div className="flex items-center justify-between border-b border-border p-5">
            <div>
              <h2 className="text-sm font-semibold">Detected threats</h2>
              <p className="text-xs text-muted-foreground">
                Top findings sorted by risk score
              </p>
            </div>
            <Button asChild variant="ghost" size="sm">
              <Link to="/dashboard/threats">View all</Link>
            </Button>
          </div>
          {state.threats.length ? (
            <div className="divide-y divide-border">
              {state.threats.slice(0, 6).map((threat) => (
                <div key={threat.id} className="flex items-center gap-3 px-5 py-3">
                  <SeverityBadge severity={threat.severity} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <p className="truncate text-sm font-medium">{threat.name}</p>
                      {threat.detectionSource === "ml_isolation_forest" && (
                        <span className="rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-accent">
                          ML
                        </span>
                      )}
                    </div>
                    <p className="truncate text-xs text-muted-foreground">
                      {[threat.mitreId, threat.sourceIp, threat.user].filter(Boolean).join(" · ")}
                    </p>
                  </div>
                  {threat.riskScore !== undefined && (
                    <span className="font-mono text-sm font-bold">{threat.riskScore}/100</span>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="p-8 text-center text-sm text-muted-foreground">
              Analysis completed with no threats detected.
            </p>
          )}
        </div>
      </div>
    </>
  );
}
