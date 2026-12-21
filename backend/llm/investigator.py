import asyncio
import os
from typing import List, Optional, Tuple

import httpx

from backend.llm.prompts import INVESTIGATION_PROMPT

MITRE_REMEDIATIONS = {
    "T1110": "Block offending source IPs via firewall/fail2ban, enforce SSH key-only auth, and disable direct root password login (`PermitRootLogin no`).",
    "T1078": "Reset credentials for affected accounts, terminate active SSH sessions (`pkill -u <user>`), review login history (`last`), and enforce MFA/bastion access.",
    "T1548.003": "Audit `/etc/sudoers` and `/etc/sudoers.d/`, verify unauthorized privilege transitions, and restrict `sudo` permissions to least privilege.",
    "T1070.002": "Preserve remaining logs immediately, forward logs to an immutable remote SIEM/syslog server, and inspect filesystem metadata for tampering.",
    "T1190": "Inspect web/SSH ingress for exposed services, patch vulnerable applications, and deploy WAF / strict input validation rules.",
    "T1595.002": "Rate-limit and geo/IP-filter SSH/exposed ports, consider changing default management exposure behind a VPN.",
    "T1053.003": "Inspect user and system crontabs (`crontab -l -u <user>`, `/etc/cron.*`), quarantine downloaded scripts, and remove unauthorized scheduled jobs.",
    "T1098.004": "Inspect `~/.ssh/authorized_keys` across all accounts (especially root), remove unrecognized public keys, and enforce file integrity monitoring.",
}


def _build_incident_context(
    threats: List[dict],
    timeline: List[dict],
    incidents: Optional[List[dict]] = None,
) -> str:
    lines: List[str] = []

    if incidents:
        lines.append("CORRELATED INCIDENTS")
        for inc in incidents[:5]:
            stages = " -> ".join(inc.get("kill_chain_stages") or [])
            lines.append(
                f"- {inc.get('id')}: {inc.get('title')} | {inc.get('severity')} ({inc.get('risk_score')}/100) | stages={stages}"
            )
        lines.append("")

    lines.append("THREATS")
    if not threats:
        lines.append("No threats detected.")
    else:
        for threat in threats:
            src_tag = threat.get("detection_source", "rule_engine")
            lines.append(
                f"- Threat: {threat.get('threat', 'Unknown')} [{src_tag}] | "
                f"Severity: {threat.get('severity', 'Unknown')} | "
                f"Risk Score: {threat.get('risk_score', 0)}/100 | "
                f"MITRE: {threat.get('mitre_id', 'Unknown')} ({threat.get('mitre_name', 'Unknown')}, {threat.get('mitre_tactic', 'Unknown')})"
            )
            if threat.get("ip"):
                lines.append(f"  Source IP: {threat['ip']}")
            if threat.get("user"):
                lines.append(f"  User: {threat['user']}")
            if threat.get("failed_attempts") is not None:
                lines.append(f"  Failed Attempts: {threat['failed_attempts']}")
            if threat.get("details"):
                lines.append(f"  Details: {threat['details'][:300]}")
            for ev in (threat.get("evidence") or [])[:2]:
                lines.append(f"  Evidence: {str(ev)[:240]}")

    lines.append("\nTIMELINE (up to 40 key events)")
    for step in timeline[:40]:
        actor = f" user={step['user']}" if step.get("user") else ""
        src = f" ip={step['ip']}" if step.get("ip") else ""
        lines.append(f"- {step.get('timestamp', 'Unknown')} [{step.get('severity', 'Low')}]{actor}{src}: {step.get('description', '')}")

    return "\n".join(lines)


def _build_playbook_context(rag_sources: Optional[List[dict]]) -> str:
    if not rag_sources:
        return "No playbook excerpts retrieved."
    blocks = []
    for src in rag_sources:
        blocks.append(f"[{src.get('source_file')}] {src.get('title')}\n{src.get('excerpt', '')}")
    return "\n\n".join(blocks)


def build_deterministic_report(
    threats: List[dict],
    timeline: List[dict],
    incidents: Optional[List[dict]] = None,
    rag_sources: Optional[List[dict]] = None,
) -> str:
    """Structured fallback investigation report grounded in correlated incidents and RAG playbooks."""
    if not threats:
        return (
            "## Executive Summary\n\n"
            "Automated analysis completed with **no security threats or ML anomalies detected** in the uploaded log file. "
            "Continue monitoring authentication logs and ensure centralized logging is active.\n\n"
            "## Threat Assessment\n\n"
            "No detections exceeded rule thresholds or IsolationForest anomaly boundaries.\n\n"
            "## Recommended Actions\n\n"
            "- Maintain regular log review schedules and automated alerting.\n"
            "- Verify SSH hardening (`PasswordAuthentication no`, `PermitRootLogin no`).\n"
        )

    critical = [t for t in threats if t.get("severity") == "Critical"]
    high = [t for t in threats if t.get("severity") == "High"]
    ml_count = sum(1 for t in threats if t.get("detection_source") == "ml_isolation_forest")
    max_risk = max((t.get("risk_score", 0) for t in threats), default=0)
    source_ips = sorted({t["ip"] for t in threats if t.get("ip")})
    users = sorted(
        {
            u
            for t in threats
            for u in ([t["user"]] if t.get("user") else []) + (t.get("users") or [])
            if u
        }
    )
    techniques = []
    seen_ids = set()
    for t in threats:
        mid = t.get("mitre_id", "Unknown")
        if mid != "Unknown" and mid not in seen_ids:
            seen_ids.add(mid)
            techniques.append((mid, t.get("mitre_name", "Unknown"), t.get("mitre_tactic", "Unknown")))

    compromise = any(t.get("threat") == "Brute Force Compromise" for t in threats)
    compromise_note = (
        "Evidence indicates **likely account compromise** (successful login following brute-force attempts) "
        "alongside post-exploitation activity."
        if compromise
        else "Review the prioritized findings below to confirm whether attacker access succeeded."
    )

    out: List[str] = [
        "## Executive Summary",
        "",
        f"Detected **{len(threats)} threat finding(s)** ({ml_count} ML anomaly alert(s)) across "
        f"**{len(incidents or [])} correlated incident(s)** and **{len(timeline)} timeline event(s)** "
        f"(**{len(critical)} Critical**, **{len(high)} High**; peak risk score **{max_risk}/100**). "
        f"{compromise_note}",
        "",
        "## Threat Assessment",
        "",
    ]

    if incidents:
        for inc in incidents[:3]:
            stages = " → ".join(inc.get("kill_chain_stages") or [])
            out.append(
                f"- **{inc.get('id')} — {inc.get('title')}** (`{inc.get('severity')}`, {inc.get('risk_score')}/100): "
                f"{inc.get('summary', '')}" + (f" Stages: *{stages}*." if stages else "")
            )
        out.append("")

    for t in threats[:12]:
        parts = [
            f"**{t.get('threat', 'Unknown')}** — `{t.get('severity', 'Unknown')}` ({t.get('risk_score', 0)}/100)",
        ]
        if t.get("detection_source") == "ml_isolation_forest":
            parts.append("`ML`")
        if t.get("ip"):
            parts.append(f"IP: `{t['ip']}`")
        if t.get("user"):
            parts.append(f"User: `{t['user']}`")
        out.append(f"- {' | '.join(parts)}: {t.get('details', '')}")

    out.extend(["", "## MITRE ATT&CK Analysis", ""])
    for mid, mname, tactic in techniques:
        out.append(f"- **`{mid}` — {mname}** (*{tactic}*)")
    if ml_count:
        out.append(f"- **ML Behavioral Layer**: `IsolationForest` flagged **{ml_count}** anomalous IP profile(s) based on multi-feature z-score deviation.")

    out.extend(["", "## Recommended Actions", ""])
    added_recs = set()
    for mid, _, _ in techniques:
        rec = MITRE_REMEDIATIONS.get(mid)
        if rec and rec not in added_recs:
            added_recs.add(rec)
            out.append(f"- **`{mid}`**: {rec}")
    if rag_sources:
        out.append("")
        out.append("**Referenced Playbooks (RAG):** " + ", ".join(f"`{s['source_file']}`" for s in rag_sources))
    if not added_recs:
        out.append("- Investigate flagged hosts, rotate exposed credentials, and preserve forensic logs.")

    out.extend(["", "## Indicators of Compromise", ""])
    if source_ips:
        out.append(f"- **Source IPs:** {', '.join(f'`{ip}`' for ip in source_ips)}")
    if users:
        out.append(f"- **Targeted / Affected Users:** {', '.join(f'`{u}`' for u in users)}")
    if not source_ips and not users:
        out.append("- No IP or username IOCs extracted.")

    return "\n".join(out)


async def _call_ollama(prompt: str, timeout_s: float) -> str:
    import ollama

    model = os.getenv("OLLAMA_MODEL", "llama3.2")
    host = os.getenv("OLLAMA_HOST")

    def _run():
        client = ollama.Client(host=host, timeout=timeout_s) if host else ollama.Client(timeout=timeout_s)
        response = client.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
        )
        return response["message"]["content"]

    return await asyncio.wait_for(asyncio.to_thread(_run), timeout=timeout_s + 2.0)


async def _call_gemini(prompt: str, timeout_s: float) -> str:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is not set.")

    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2},
    }

    async with httpx.AsyncClient(timeout=timeout_s) as client:
        resp = await client.post(url, params={"key": api_key}, json=payload)
        resp.raise_for_status()
        data = resp.json()

    candidates = data.get("candidates") or []
    parts = (candidates[0].get("content") or {}).get("parts") or [] if candidates else []
    text = "".join(p.get("text", "") for p in parts if isinstance(p, dict)).strip()
    if not text:
        raise RuntimeError("Gemini returned an empty response.")
    return text


async def investigate_incident(
    threats: List[dict],
    timeline: List[dict],
    incidents: Optional[List[dict]] = None,
    rag_sources: Optional[List[dict]] = None,
) -> Tuple[str, str, Optional[str]]:
    """
    Generate an incident investigation report grounded in retrieved RAG playbooks.
    Returns `(report_markdown, report_source, warning_message)`.
    """
    provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()
    timeout_s = float(os.getenv("LLM_TIMEOUT_SECONDS", "25"))

    if provider == "none":
        return (
            build_deterministic_report(threats, timeline, incidents=incidents, rag_sources=rag_sources),
            "deterministic_fallback",
            None,
        )

    prompt = INVESTIGATION_PROMPT.format(
        playbook_context=_build_playbook_context(rag_sources),
        incident_data=_build_incident_context(threats, timeline, incidents=incidents),
    )

    try:
        if provider == "gemini":
            report = await _call_gemini(prompt, timeout_s)
            return report, "gemini", None
        if provider == "ollama":
            report = await _call_ollama(prompt, timeout_s)
            return report, "ollama", None
        return (
            build_deterministic_report(threats, timeline, incidents=incidents, rag_sources=rag_sources),
            "deterministic_fallback",
            f"Unknown LLM_PROVIDER '{provider}'; used structured fallback report.",
        )
    except Exception as exc:
        return (
            build_deterministic_report(threats, timeline, incidents=incidents, rag_sources=rag_sources),
            "deterministic_fallback",
            f"AI provider ({provider}) unavailable ({type(exc).__name__}: {exc}). Returned structured fallback report.",
        )
