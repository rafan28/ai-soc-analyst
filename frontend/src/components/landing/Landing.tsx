import { Link } from "@tanstack/react-router";
import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Bot,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Database,
  FileSearch,
  GitBranch,
  History,
  Layers,
  ShieldAlert,
  Sparkles,
  Terminal,
  Zap,
} from "lucide-react";
import { Logo } from "@/components/brand/Logo";
import { Button } from "@/components/ui/button";

/* -------------------------------------------------------------------------- */
/* Generic Capability Preview Tabs (no past log files or specific IPs cited)  */
/* -------------------------------------------------------------------------- */

const HERO_PREVIEWS = [
  {
    id: "guessing",
    label: "Password Guessing",
    badge: "CREDENTIAL ACCESS",
    verdictTone: "warn" as const,
    verdict: "Separates guessing from spraying and highlights any login that needs verification.",
    risk: "High",
    lines: [
      "Detects repeated failed SSH logins targeting a single privileged account",
      "Expands compressed rsyslog repeat lines so no attempts are missed",
      "Lists every source IP, targeted username, and first/last-seen window",
    ],
    tags: ["T1110.001 Guessing", "T1110.003 Spraying", "Full IOC List"],
    stats: [
      { label: "Timestamps", value: "ISO & Syslog" },
      { label: "IP Support", value: "IPv4 & IPv6" },
      { label: "Noise Filter", value: "PID-tracked" },
    ],
  },
  {
    id: "compromise",
    label: "Account Compromise",
    badge: "VERDICT FIRST",
    verdictTone: "critical" as const,
    verdict: "Answers 'did anyone get in?' in the very first line of every report.",
    risk: "Critical",
    lines: [
      "Always extracts successful Accepted logins deterministically",
      "Flags any successful login coming from a prior attacking source IP",
      "Prompts owner verification for unexpected successful logins",
    ],
    tags: ["T1078 Valid Accounts", "Session Correlation", "Priority Alert"],
    stats: [
      { label: "Detection", value: "Deterministic" },
      { label: "Context", value: "Time Window" },
      { label: "Response", value: "Blocklist Ready" },
    ],
  },
  {
    id: "multistage",
    label: "Post-Exploitation",
    badge: "KILL CHAIN",
    verdictTone: "critical" as const,
    verdict: "Links related events into one coherent attack chain instead of flat alert noise.",
    risk: "Critical",
    lines: [
      "Detects unauthorized sudo/su privilege escalation attempts",
      "Flags SSH authorized_keys tampering and suspicious cron persistence",
      "Catches log clearing (rm, truncate, /dev/null, shred, history -c)",
    ],
    tags: ["T1548.003 Sudo", "T1098.004 SSH Keys", "T1070.002 Log Clear"],
    stats: [
      { label: "Correlation", value: "Union-Find" },
      { label: "Playbooks", value: "Offline RAG" },
      { label: "Storage", value: "SQLite History" },
    ],
  },
];

/* -------------------------------------------------------------------------- */
/* Interactive Sliding Feature Deck (6 Core Modules)                          */
/* -------------------------------------------------------------------------- */

const FEATURE_SLIDES = [
  {
    id: "parser",
    step: "01",
    icon: FileSearch,
    label: "Log Parser",
    title: "Real-World Linux Log Parsing",
    tagline: "Turn inconsistent syslog files into clean, structured events.",
    problem:
      "Production Linux logs mix ISO-8601 and yearless RFC 3164 timestamps, compress bursts with repeated-message notices, and contain irregular whitespace in usernames. Simple regex parsers silently drop real attacks.",
    solution:
      "Protecto parses both timestamp formats, expands rsyslog compression lines so every repeated attempt is counted, trims irregular whitespace safely, preserves process IDs for accurate teardown tracking, and keeps raw evidence lines.",
    metricLabel: "Format Coverage",
    metricValue: "Dual",
    metricSub: "ISO-8601 & RFC 3164 syslog with automatic UTF-8 safety",
    bullets: [
      "Expands repeated-message log compression automatically",
      "Supports IPv4, IPv6, sudo, su, crontab, and CRON",
      "Tracks host and PID to prevent false recon alerts",
    ],
  },
  {
    id: "detectors",
    step: "02",
    icon: ShieldAlert,
    label: "8 MITRE Rules",
    title: "Precision MITRE ATT&CK Detection",
    tagline: "Go beyond failed-password counting across the entire Linux lifecycle.",
    problem:
      "Basic scripts only flag repeated failed logins and miss high-impact post-compromise danger — sudo abuse, SSH backdoors, malicious cron jobs, log wiping, injection payloads, and spraying vs. guessing.",
    solution:
      "Eight specialized detectors map every finding to accurate MITRE ATT&CK techniques: Password Guessing, Password Spraying, Account Compromise, Privilege Escalation, SSH Keys, Cron Persistence, Log Clearing, and Web Exploits.",
    metricLabel: "Rule Detectors",
    metricValue: "8 Rules",
    metricSub: "Mapped with accurate MITRE technique IDs and tactics",
    bullets: [
      "Separates Password Guessing from Password Spraying",
      "Flags post-failure successful logins as likely compromise",
      "Detects rm, truncate, /dev/null, and shred log clearing",
    ],
  },
  {
    id: "ml",
    step: "03",
    icon: Cpu,
    label: "ML Anomaly",
    title: "Explainable IsolationForest ML",
    tagline: "Catch unusual IP behavior that fixed rules miss — grounded in impact.",
    problem:
      "Static rules miss novel scanning bursts and multi-feature anomalies. Worse, raw ML outlier scores can trigger false Critical alerts on tiny low-volume quirks while burying high-volume attackers.",
    solution:
      "Protecto extracts 11 behavioral features per IP, trains StandardScaler + IsolationForest on benign baseline traffic, calibrates its cutoff from the training distribution, and caps severity by actual security impact.",
    metricLabel: "ML ROC-AUC",
    metricValue: "0.979",
    metricSub: "Strong recall gain when paired with deterministic rules",
    bullets: [
      "Plain-English baseline comparisons instead of cryptic scores",
      "Low-volume outliers capped to prevent alert fatigue",
      "Reproducible benchmark script built into CI",
    ],
  },
  {
    id: "correlator",
    step: "04",
    icon: GitBranch,
    label: "Attack Chains",
    title: "Union-Find Kill-Chain Correlation",
    tagline: "Replace dozens of noisy alerts with clear incident stories.",
    problem:
      "Alert fatigue buries analysts under flat lists of disconnected alerts — while loose correlation wrongly merges completely unrelated attackers just because both targeted common account names.",
    solution:
      "Protecto uses Union-Find graph correlation to link alerts only on concrete shared evidence (same source IP, non-generic compromised account, or host-level post-exploitation) ordered along real MITRE kill-chain stages.",
    metricLabel: "Kill-Chain Stages",
    metricValue: "6 Stages",
    metricSub: "Recon → Initial → Credential → PrivEsc → Persistence → Evasion",
    bullets: [
      "No false merging on generic names like root or admin",
      "Clean incident titles with clear link reasoning",
      "Incident-level risk scores and affected user scope",
    ],
  },
  {
    id: "rag",
    step: "05",
    icon: BookOpen,
    label: "Offline RAG",
    title: "Evidence-Grounded IR Playbooks",
    tagline: "Every recommendation backed by curated security runbooks.",
    problem:
      "Unconstrained AI summaries can hallucinate generic advice or cite playbooks for attack techniques that never actually occurred in the uploaded log.",
    solution:
      "Nine curated Markdown incident-response playbooks are indexed offline with TF-IDF cosine similarity. Citations are strictly filtered so only playbooks matching observed MITRE techniques (plus general NIST triage) are referenced.",
    metricLabel: "Retrieval Mode",
    metricValue: "Offline",
    metricSub: "Fast local retrieval — no GPU or cloud vector DB required",
    bullets: [
      "9 curated Markdown runbooks in knowledge_base/",
      "Displays source filename and relevance % in the UI",
      "Grounds both LLM and deterministic fallback reports",
    ],
  },
  {
    id: "reports",
    step: "06",
    icon: History,
    label: "Verdict & History",
    title: "Verdict-First Reports & Triage DB",
    tagline: "Clear answers up front — and every investigation saved.",
    problem:
      "If a local LLM is offline, typical AI apps fail completely. And without a database, closing your browser wipes every investigation and leaves no way to track triage progress.",
    solution:
      "Protecto starts every report with a Compromise Verdict, time window, ongoing-activity warning, priority block list, complete IOCs, and a full findings appendix — persisted in SQLite with analyst status tracking.",
    metricLabel: "Triage Persistence",
    metricValue: "SQLite",
    metricSub: "Open, Investigating, Resolved & False Positive statuses",
    bullets: [
      "Supports Ollama, Gemini API, or instant Fallback",
      "Prompt-injection boundaries around untrusted logs",
      "Full history page to reload, triage, or delete runs",
    ],
  },
];

/* -------------------------------------------------------------------------- */
/* Interactive 6-Stage Pipeline Explorer                                      */
/* -------------------------------------------------------------------------- */

const PIPELINE_STAGES = [
  {
    id: "parse",
    title: "Parse",
    icon: Terminal,
    input: "Raw .log / .txt (ISO or RFC 3164)",
    output: "Structured events with PID, host, message & expanded repeats",
    detail:
      "Handles rsyslog repeat compression, irregular whitespace in usernames, IPv4/IPv6, sudo/su, and cron entries safely with UTF-8 fallback.",
  },
  {
    id: "detect",
    title: "Detect",
    icon: ShieldAlert,
    input: "Normalized event stream",
    output: "Rule alerts (8 MITRE detectors) + compromise flags",
    detail:
      "Runs Guessing (T1110.001), Spraying (T1110.003), Compromise (T1078), PrivEsc (T1548.003), SSH Keys (T1098.004), Cron (T1053.003), Log Clearing (T1070.002), and Web Exploits (T1190).",
  },
  {
    id: "ml",
    title: "ML Score",
    icon: Cpu,
    input: "11 behavioral features per IP",
    output: "Calibrated IsolationForest anomalies + impact-capped 0–100 risk",
    detail:
      "Trained on benign baseline sessions with zero evaluation leakage (0.979 ROC-AUC). Impact rules prevent low-volume outliers from eclipsing major attackers.",
  },
  {
    id: "correlate",
    title: "Correlate",
    icon: GitBranch,
    input: "Scored rule + ML findings",
    output: "Incident groups ordered by MITRE kill-chain stage",
    detail:
      "Union-Find merges only alerts sharing concrete evidence — same source IP, non-generic compromised user, or host-level post-exploitation.",
  },
  {
    id: "rag",
    title: "Retrieve",
    icon: BookOpen,
    input: "Detected MITRE IDs & context",
    output: "Filtered IR playbook citations (relevance %)",
    detail:
      "Offline TF-IDF cosine-similarity search across 9 Markdown runbooks. Drops unrelated citations so recommendations always match observed evidence.",
  },
  {
    id: "report",
    title: "Report & Save",
    icon: Database,
    input: "Telemetry facts + Incidents + RAG",
    output: "Verdict-first Markdown report + SQLite ticket record",
    detail:
      "Generates an analyst-ready report via Ollama, Gemini API, or deterministic fallback, lists all IOCs & findings in an appendix, and persists to SQLite.",
  },
];

/* -------------------------------------------------------------------------- */
/* Real Benchmark Data (from python -m backend.ml.evaluate)                   */
/* -------------------------------------------------------------------------- */

const BENCHMARK_ROWS = [
  { name: "Naive Baseline (≥3 fails)", recall: 53.6, f1: 69.8, precision: 100, note: "Misses scans & web probes" },
  { name: "IsolationForest ML", recall: 79.3, f1: 86.4, precision: 94.9, note: "0.979 ROC-AUC" },
  { name: "Hybrid (Rules + ML)", recall: 81.4, f1: 87.7, precision: 95.0, note: "+27.9% recall vs baseline", highlight: true },
];

/* -------------------------------------------------------------------------- */
/* Component                                                                  */
/* -------------------------------------------------------------------------- */

export function Landing() {
  const [previewIdx, setPreviewIdx] = useState(0);
  const [slideIdx, setSlideIdx] = useState(0);
  const [stageIdx, setStageIdx] = useState(0);

  const sliderRef = useRef<HTMLDivElement>(null);
  const dragStartX = useRef<number | null>(null);
  const wheelAccumRef = useRef(0);

  const preview = HERO_PREVIEWS[previewIdx];
  const activeStage = PIPELINE_STAGES[stageIdx];
  const slideCount = FEATURE_SLIDES.length;

  function prevSlide() {
    setSlideIdx((i) => (i - 1 + slideCount) % slideCount);
  }
  function nextSlide() {
    setSlideIdx((i) => (i + 1) % slideCount);
  }
  function handleSliderKey(e: KeyboardEvent<HTMLDivElement>) {
    if (e.key === "ArrowLeft") prevSlide();
    if (e.key === "ArrowRight") nextSlide();
  }

  // Native non-passive wheel listener with silence-based gesture locking:
  // a single touchpad swipe (even a long one with OS momentum/inertia) strictly
  // advances EXACTLY one module and stays locked until wheel events pause.
  useEffect(() => {
    const el = sliderRef.current;
    if (!el) return;

    let silenceTimer: number | null = null;
    let hasTriggeredForGesture = false;
    let lastAbsDelta = 0;

    const scheduleUnlock = () => {
      if (silenceTimer !== null) window.clearTimeout(silenceTimer);
      silenceTimer = window.setTimeout(() => {
        hasTriggeredForGesture = false;
        wheelAccumRef.current = 0;
        lastAbsDelta = 0;
        silenceTimer = null;
      }, 180);
    };

    const onWheel = (e: WheelEvent) => {
      const absX = Math.abs(e.deltaX);
      const absY = Math.abs(e.deltaY);
      // Let normal vertical scrolling pass straight through
      if (absX <= absY || absX < 2) return;

      e.preventDefault();
      e.stopPropagation();

      // Keep resetting the silence timer while the current swipe's momentum tail continues
      scheduleUnlock();

      // Allow a brand-new swipe only if delta spikes sharply upward after decaying
      if (hasTriggeredForGesture) {
        if (absX > lastAbsDelta * 2.2 && absX >= 25 && lastAbsDelta < 12) {
          hasTriggeredForGesture = false;
          wheelAccumRef.current = 0;
        } else {
          lastAbsDelta = absX;
          return;
        }
      }

      lastAbsDelta = absX;
      wheelAccumRef.current += e.deltaX;
      if (Math.abs(wheelAccumRef.current) >= 30) {
        if (wheelAccumRef.current > 0) {
          setSlideIdx((i) => (i + 1) % slideCount);
        } else {
          setSlideIdx((i) => (i - 1 + slideCount) % slideCount);
        }
        wheelAccumRef.current = 0;
        hasTriggeredForGesture = true;
      }
    };

    el.addEventListener("wheel", onWheel, { passive: false });
    return () => {
      el.removeEventListener("wheel", onWheel);
      if (silenceTimer !== null) window.clearTimeout(silenceTimer);
    };
  }, [slideCount]);

  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return;
      if (e.key === "[") setSlideIdx((i) => (i - 1 + slideCount) % slideCount);
      if (e.key === "]") setSlideIdx((i) => (i + 1) % slideCount);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [slideCount]);

  return (
    <div className="relative min-h-screen overflow-x-clip bg-background text-foreground">
      {/* Tactical ambient backdrop */}
      <div className="pointer-events-none fixed inset-0 grid-bg opacity-55" />
      <div className="pointer-events-none fixed -top-48 left-1/4 h-[520px] w-[720px] rounded-full bg-primary/10 blur-[150px]" />
      <div className="pointer-events-none fixed bottom-0 right-0 h-[420px] w-[520px] rounded-full bg-accent/8 blur-[150px]" />

      {/* Top navigation */}
      <header className="sticky top-0 z-40 border-b border-border/70 bg-background/75 backdrop-blur-xl">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-6">
          <Logo />
          <nav className="hidden items-center gap-7 text-xs font-medium text-muted-foreground md:flex">
            <a href="#features" className="transition-colors hover:text-foreground">
              Interactive Tour
            </a>
            <a href="#pipeline" className="transition-colors hover:text-foreground">
              Pipeline
            </a>
            <a href="#benchmark" className="transition-colors hover:text-foreground">
              Benchmarks
            </a>
          </nav>
          <div className="flex items-center gap-2.5">
            <Button asChild variant="ghost" size="sm" className="hidden sm:inline-flex">
              <Link to="/dashboard/history">History</Link>
            </Button>
            <Button
              asChild
              size="sm"
              className="bg-primary text-primary-foreground shadow-[0_0_24px_-8px_var(--color-primary)] hover:bg-primary/90"
            >
              <Link to="/dashboard/analysis">
                Launch Console <ArrowRight className="ml-1 h-3.5 w-3.5" />
              </Link>
            </Button>
          </div>
        </div>
      </header>

      <main className="relative z-10">
        {/* ================================================================ */}
        {/* HERO — Split layout with generic interactive capability preview   */}
        {/* ================================================================ */}
        <section className="mx-auto max-w-7xl px-6 pb-20 pt-14 lg:pb-24 lg:pt-20">
          <div className="grid items-center gap-12 lg:grid-cols-[1.05fr_0.95fr]">
            <div>
              <div className="inline-flex items-center gap-2 rounded-full border border-primary/30 bg-primary/10 px-3 py-1 font-mono text-[11px] font-medium text-primary">
                <span className="h-1.5 w-1.5 rounded-full bg-primary animate-pulse-dot" />
                HYBRID RULES + ISOLATION FOREST · OFFLINE RAG
              </div>

              <h1 className="mt-6 text-balance text-5xl font-extrabold leading-[1.05] tracking-tight sm:text-6xl">
                Stop drowning in logs.{" "}
                <span className="text-gradient">Know if someone got in.</span>
              </h1>

              <p className="mt-5 max-w-xl text-base leading-7 text-muted-foreground sm:text-lg">
                Protecto turns raw Linux authentication logs into verdict-first investigations —
                combining 8 MITRE ATT&amp;CK detectors, explainable ML anomaly scoring,
                attack-chain correlation, offline RAG playbooks, and SQLite triage history.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-3">
                <Button
                  asChild
                  size="lg"
                  className="bg-primary text-primary-foreground shadow-[var(--shadow-glow)] hover:bg-primary/90"
                >
                  <Link to="/dashboard/analysis">
                    <Zap className="mr-2 h-4 w-4" />
                    Analyze a Log File
                  </Link>
                </Button>
                <Button asChild size="lg" variant="outline">
                  <a href="#features">
                    Explore Functions <ChevronRight className="ml-1 h-4 w-4" />
                  </a>
                </Button>
              </div>

              <dl className="mt-10 grid max-w-lg grid-cols-3 gap-4 border-t border-border/70 pt-6">
                {[
                  { value: "0.979", label: "ML ROC-AUC" },
                  { value: "8 Rules", label: "MITRE Detectors" },
                  { value: "9 Guides", label: "RAG Playbooks" },
                ].map((stat) => (
                  <div key={stat.label}>
                    <dt className="font-mono text-2xl font-bold tracking-tight text-foreground">
                      {stat.value}
                    </dt>
                    <dd className="mt-0.5 text-[11px] uppercase tracking-wider text-muted-foreground">
                      {stat.label}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>

            {/* Interactive Capability Preview */}
            <div className="glass-panel rounded-2xl p-4 sm:p-5">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
                <div className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-full bg-severity-critical/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-accent/80" />
                  <span className="h-2.5 w-2.5 rounded-full bg-primary/80" />
                  <span className="ml-2 font-mono text-[11px] text-muted-foreground">
                    capability-preview
                  </span>
                </div>
                <span className="rounded bg-primary/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-primary">
                  {preview.badge}
                </span>
              </div>

              <div className="mt-3 flex flex-wrap gap-1.5">
                {HERO_PREVIEWS.map((item, idx) => {
                  const active = idx === previewIdx;
                  return (
                    <button
                      key={item.id}
                      onClick={() => setPreviewIdx(idx)}
                      className={`rounded-md border px-2.5 py-1 font-mono text-[11px] transition-all ${
                        active
                          ? "border-primary bg-primary/15 text-primary"
                          : "border-border bg-card/50 text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {item.label}
                    </button>
                  );
                })}
              </div>

              <div key={preview.id} className="animate-slide-fade mt-4 space-y-3">
                <div
                  className={`flex items-start gap-2.5 rounded-lg border p-3 text-xs ${
                    preview.verdictTone === "critical"
                      ? "border-severity-critical/40 bg-severity-critical/10 text-foreground"
                      : "border-accent/40 bg-accent/10 text-foreground"
                  }`}
                >
                  <AlertTriangle
                    className={`mt-0.5 h-4 w-4 shrink-0 ${
                      preview.verdictTone === "critical"
                        ? "text-severity-critical"
                        : "text-accent"
                    }`}
                  />
                  <div>
                    <span className="font-mono text-[10px] font-bold uppercase tracking-wider opacity-80">
                      Outcome · {preview.risk} Priority
                    </span>
                    <p className="mt-0.5 font-medium leading-relaxed">{preview.verdict}</p>
                  </div>
                </div>

                <div className="rounded-lg border border-border bg-background/80 p-3 font-mono text-[11px] leading-6 text-muted-foreground">
                  {preview.lines.map((line, i) => (
                    <p key={i} className="flex items-start gap-2">
                      <span className="select-none text-primary/70">›</span>
                      <span>{line}</span>
                    </p>
                  ))}
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {preview.tags.map((tag) => (
                    <span
                      key={tag}
                      className="rounded-md border border-border bg-secondary px-2 py-0.5 font-mono text-[10px] text-foreground"
                    >
                      {tag}
                    </span>
                  ))}
                </div>

                <div className="grid grid-cols-3 gap-2 pt-1">
                  {preview.stats.map((s) => (
                    <div
                      key={s.label}
                      className="rounded-lg border border-border bg-card/60 px-2.5 py-2"
                    >
                      <p className="text-[9.5px] uppercase tracking-wider text-muted-foreground">
                        {s.label}
                      </p>
                      <p className="mt-0.5 truncate font-mono text-xs font-semibold text-foreground">
                        {s.value}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ================================================================ */}
        {/* INTERACTIVE SLIDER — Touchpad-Swipeable Feature Deck              */}
        {/* ================================================================ */}
        <section id="features" className="border-t border-border/60 bg-card/20 py-20">
          <div className="mx-auto max-w-7xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="max-w-2xl">
                <p className="font-mono text-xs font-semibold uppercase tracking-[0.2em] text-primary">
                  Interactive Tour · Slide to Explore
                </p>
                <h2 className="mt-2 text-3xl font-bold tracking-tight sm:text-4xl">
                  Every function &amp; the real problem it solves
                </h2>
                <p className="mt-2 text-sm text-muted-foreground">
                  Swipe left or right on your touchpad, drag, click the tabs, use the arrows, or
                  press{" "}
                  <kbd className="rounded border border-border bg-secondary px-1.5 py-0.5 font-mono text-[10px]">
                    ←
                  </kbd>{" "}
                  <kbd className="rounded border border-border bg-secondary px-1.5 py-0.5 font-mono text-[10px]">
                    →
                  </kbd>{" "}
                  to slide through all 6 modules.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <Button
                  variant="outline"
                  size="icon"
                  onClick={prevSlide}
                  aria-label="Previous feature slide"
                >
                  <ArrowLeft className="h-4 w-4" />
                </Button>
                <span className="min-w-14 text-center font-mono text-xs text-muted-foreground">
                  {String(slideIdx + 1).padStart(2, "0")} / {String(slideCount).padStart(2, "0")}
                </span>
                <Button
                  variant="outline"
                  size="icon"
                  onClick={nextSlide}
                  aria-label="Next feature slide"
                >
                  <ArrowRight className="h-4 w-4" />
                </Button>
              </div>
            </div>

            <div className="no-scrollbar mt-7 flex gap-2 overflow-x-auto pb-1">
              {FEATURE_SLIDES.map((s, idx) => {
                const active = idx === slideIdx;
                return (
                  <button
                    key={s.id}
                    onClick={() => setSlideIdx(idx)}
                    className={`flex shrink-0 items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition-all ${
                      active
                        ? "border-primary bg-primary/15 text-primary shadow-[0_0_20px_-10px_var(--color-primary)]"
                        : "border-border bg-card/50 text-muted-foreground hover:border-border hover:text-foreground"
                    }`}
                  >
                    <s.icon className="h-3.5 w-3.5" />
                    <span className="font-mono text-[10px] opacity-70">{s.step}</span>
                    <span>{s.label}</span>
                  </button>
                );
              })}
            </div>

            {/* Sliding viewport — supports two-finger touchpad horizontal swipe! */}
            <div
              ref={sliderRef}
              tabIndex={0}
              onKeyDown={handleSliderKey}
              onPointerDown={(e) => {
                dragStartX.current = e.clientX;
              }}
              onPointerUp={(e) => {
                if (dragStartX.current === null) return;
                const delta = e.clientX - dragStartX.current;
                if (delta < -50) nextSlide();
                else if (delta > 50) prevSlide();
                dragStartX.current = null;
              }}
              className="mt-5 cursor-grab touch-pan-y overscroll-x-contain overflow-hidden rounded-2xl border border-border bg-card/40 outline-none focus-visible:ring-2 focus-visible:ring-primary active:cursor-grabbing"
            >
              <div
                className="flex transition-transform duration-500 ease-out"
                style={{ transform: `translateX(-${slideIdx * 100}%)` }}
              >
                {FEATURE_SLIDES.map((slide) => (
                  <article key={slide.id} className="w-full shrink-0 p-6 sm:p-10">
                    <div className="grid items-stretch gap-8 lg:grid-cols-[1.25fr_0.75fr]">
                      <div className="flex flex-col justify-between space-y-6">
                        <div>
                          <div className="inline-flex items-center gap-2 font-mono text-xs text-primary">
                            <slide.icon className="h-4 w-4" />
                            <span>MODULE {slide.step}</span>
                          </div>
                          <h3 className="mt-3 text-2xl font-bold tracking-tight sm:text-3xl">
                            {slide.title}
                          </h3>
                          <p className="mt-1.5 text-sm text-muted-foreground">{slide.tagline}</p>
                        </div>

                        <div className="grid gap-4 sm:grid-cols-2">
                          <div className="rounded-xl border border-severity-critical/25 bg-severity-critical/5 p-4">
                            <p className="font-mono text-[10px] font-bold uppercase tracking-wider text-severity-critical">
                              The Problem
                            </p>
                            <p className="mt-2 text-xs leading-6 text-muted-foreground">
                              {slide.problem}
                            </p>
                          </div>
                          <div className="rounded-xl border border-primary/30 bg-primary/5 p-4">
                            <p className="font-mono text-[10px] font-bold uppercase tracking-wider text-primary">
                              How Protecto Solves It
                            </p>
                            <p className="mt-2 text-xs leading-6 text-muted-foreground">
                              {slide.solution}
                            </p>
                          </div>
                        </div>

                        <ul className="grid gap-2 sm:grid-cols-3">
                          {slide.bullets.map((b) => (
                            <li
                              key={b}
                              className="flex items-start gap-2 rounded-lg border border-border bg-background/50 p-3 text-xs leading-5 text-foreground/90"
                            >
                              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
                              <span>{b}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div className="dot-bg flex flex-col justify-between rounded-2xl border border-border bg-background/70 p-6">
                        <div>
                          <p className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
                            {slide.metricLabel}
                          </p>
                          <p className="mt-3 font-mono text-5xl font-extrabold tracking-tight text-gradient">
                            {slide.metricValue}
                          </p>
                          <p className="mt-2 text-xs leading-6 text-muted-foreground">
                            {slide.metricSub}
                          </p>
                        </div>

                        <div className="mt-8 space-y-2 border-t border-border pt-4">
                          <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                            <span>Explore live in console</span>
                            <Sparkles className="h-3.5 w-3.5 text-accent" />
                          </div>
                          <Button asChild size="sm" variant="outline" className="w-full">
                            <Link to="/dashboard/analysis">
                              Open log analyzer <ArrowRight className="ml-1.5 h-3.5 w-3.5" />
                            </Link>
                          </Button>
                        </div>
                      </div>
                    </div>
                  </article>
                ))}
              </div>
            </div>

            <div className="mt-5 flex justify-center gap-2">
              {FEATURE_SLIDES.map((s, idx) => (
                <button
                  key={s.id}
                  onClick={() => setSlideIdx(idx)}
                  aria-label={`Go to slide ${idx + 1}: ${s.label}`}
                  className={`h-1.5 rounded-full transition-all ${
                    idx === slideIdx ? "w-8 bg-primary" : "w-2 bg-border hover:bg-muted-foreground"
                  }`}
                />
              ))}
            </div>
          </div>
        </section>

        {/* ================================================================ */}
        {/* INTERACTIVE PIPELINE STEPPER                                      */}
        {/* ================================================================ */}
        <section id="pipeline" className="border-t border-border/60 py-20">
          <div className="mx-auto max-w-7xl px-6">
            <div className="max-w-2xl">
              <p className="font-mono text-xs font-semibold uppercase tracking-[0.2em] text-accent">
                Under the Hood
              </p>
              <h2 className="mt-2 text-3xl font-bold tracking-tight sm:text-4xl">
                6-stage investigation pipeline
              </h2>
              <p className="mt-2 text-sm text-muted-foreground">
                Click any stage to inspect what enters, what happens, and what comes out.
              </p>
            </div>

            <div className="mt-8 grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {PIPELINE_STAGES.map((stage, idx) => {
                const active = idx === stageIdx;
                return (
                  <button
                    key={stage.id}
                    onClick={() => setStageIdx(idx)}
                    className={`flex flex-col items-start gap-2 rounded-xl border p-4 text-left transition-all ${
                      active
                        ? "border-primary bg-primary/10 text-foreground shadow-[0_0_24px_-12px_var(--color-primary)]"
                        : "border-border bg-card/40 text-muted-foreground hover:border-border hover:text-foreground"
                    }`}
                  >
                    <div className="flex w-full items-center justify-between">
                      <stage.icon className={`h-4 w-4 ${active ? "text-primary" : ""}`} />
                      <span className="font-mono text-[10px] opacity-60">0{idx + 1}</span>
                    </div>
                    <span className="text-sm font-semibold">{stage.title}</span>
                  </button>
                );
              })}
            </div>

            <div
              key={activeStage.id}
              className="glass-panel animate-slide-fade mt-5 grid gap-6 rounded-2xl p-6 md:grid-cols-3"
            >
              <div>
                <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                  Input
                </p>
                <p className="mt-2 text-sm font-medium">{activeStage.input}</p>
              </div>
              <div>
                <p className="font-mono text-[10px] uppercase tracking-wider text-primary">
                  What Happens ({activeStage.title})
                </p>
                <p className="mt-2 text-xs leading-6 text-muted-foreground">{activeStage.detail}</p>
              </div>
              <div>
                <p className="font-mono text-[10px] uppercase tracking-wider text-accent">Output</p>
                <p className="mt-2 text-sm font-medium">{activeStage.output}</p>
              </div>
            </div>
          </div>
        </section>

        {/* ================================================================ */}
        {/* BENCHMARK                                                         */}
        {/* ================================================================ */}
        <section id="benchmark" className="border-t border-border/60 bg-card/20 py-20">
          <div className="mx-auto max-w-4xl px-6">
            <div className="glass-panel rounded-2xl p-6 sm:p-8">
              <div className="flex items-center justify-between">
                <div>
                  <p className="font-mono text-[10px] uppercase tracking-widest text-primary">
                    Reproducible ML Benchmark
                  </p>
                  <h3 className="mt-1 text-xl font-bold">Rules vs. ML vs. Hybrid</h3>
                </div>
                <Activity className="h-5 w-5 text-primary" />
              </div>
              <p className="mt-2 text-xs text-muted-foreground">
                Evaluated on a held-out synthetic benchmark (250 benign sessions + 140 attacks
                across 4 archetypes via <code className="font-mono text-primary">backend.ml.evaluate</code>).
              </p>

              <div className="mt-6 space-y-5">
                {BENCHMARK_ROWS.map((row) => (
                  <div key={row.name}>
                    <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                      <span className={row.highlight ? "font-semibold text-primary" : "font-medium"}>
                        {row.name}
                      </span>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        Recall <strong className="text-foreground">{row.recall}%</strong> · F1{" "}
                        <strong className="text-foreground">{row.f1}%</strong> · Precision{" "}
                        <strong className="text-foreground">{row.precision}%</strong>
                      </span>
                    </div>
                    <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-background">
                      <div
                        className={`h-full rounded-full transition-all duration-700 ${
                          row.highlight ? "bg-primary" : "bg-muted-foreground/50"
                        }`}
                        style={{ width: `${row.recall}%` }}
                      />
                    </div>
                    <p className="mt-1 text-[11px] text-muted-foreground">{row.note}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* ================================================================ */}
        {/* FINAL CTA                                                         */}
        {/* ================================================================ */}
        <section className="border-t border-border/60 py-20">
          <div className="mx-auto max-w-4xl px-6 text-center">
            <div className="mx-auto inline-flex h-12 w-12 items-center justify-center rounded-2xl border border-primary/30 bg-primary/10 text-primary">
              <Layers className="h-6 w-6" />
            </div>
            <h2 className="mt-5 text-3xl font-extrabold tracking-tight sm:text-4xl">
              Ready to run a real investigation?
            </h2>
            <p className="mx-auto mt-3 max-w-xl text-sm leading-6 text-muted-foreground">
              Upload any Linux authentication log to receive MITRE ATT&amp;CK mappings, ML
              anomalies, grounded RAG playbooks, and saved SQLite history.
            </p>
            <div className="mt-8 flex flex-wrap justify-center gap-3">
              <Button
                asChild
                size="lg"
                className="bg-primary text-primary-foreground shadow-[var(--shadow-glow)] hover:bg-primary/90"
              >
                <Link to="/dashboard/analysis">
                  <Bot className="mr-2 h-4 w-4" />
                  Open Analysis Console
                </Link>
              </Button>
              <Button asChild size="lg" variant="outline">
                <Link to="/dashboard/history">
                  <History className="mr-2 h-4 w-4" />
                  View Saved History
                </Link>
              </Button>
            </div>
          </div>
        </section>
      </main>

      <footer className="relative z-10 border-t border-border/60 py-8">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6">
          <Logo />
          <p className="font-mono text-[11px] text-muted-foreground">
            Protecto AI · FastAPI · IsolationForest · Offline RAG · SQLite
          </p>
        </div>
      </footer>
    </div>
  );
}
