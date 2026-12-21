import asyncio
import os
from collections import Counter
from typing import List, Optional, Tuple

import httpx

from backend.llm.prompts import INVESTIGATION_PROMPT
from backend.parsers.linux_auth_parser import parse_timestamp_to_dt

MITRE_REMEDIATIONS = {
    "T1110": "Block offending source IPs via firewall/fail2ban, enforce SSH key-only auth, and disable direct root password login (`PermitRootLogin no`).",
    "T1110.001": "Password Guessing: block top offending IPs, enforce SSH key-only authentication, and set `PermitRootLogin no`.",
    "T1110.003": "Password Spraying: enforce account lockout/rate limiting (`fail2ban`), MFA, and audit weak passwords across all targeted accounts.",
    "T1078": "Reset credentials for affected accounts, terminate active SSH sessions (`pkill -u <user>`), review login history (`last`), and enforce MFA/bastion access.",
    "T1548.003": "Audit `/etc/sudoers` and `/etc/sudoers.d/`, verify unauthorized privilege transitions, and restrict `sudo` permissions to least privilege.",
    "T1070.002": "Preserve remaining logs immediately, forward logs to an immutable remote SIEM/syslog server, and inspect filesystem metadata for tampering.",
    "T1190": "Inspect web/SSH ingress for exposed services, patch vulnerable applications, and deploy WAF / strict input validation rules.",
    "T1595": "Pre-auth probing detected: rate-limit SSH (`ufw limit ssh`) and restrict port 22 to a VPN or IP allowlist.",
    "T1595.002": "Rate-limit and geo/IP-filter SSH/exposed ports, consider changing default management exposure behind a VPN.",
    "T1053.003": "Inspect user and system crontabs (`crontab -l -u <user>`, `/etc/cron.*`), quarantine downloaded scripts, and remove unauthorized scheduled jobs.",
    "T1098.004": "Inspect `~/.ssh/authorized_keys` across all accounts (especially root), remove unrecognized public keys, and enforce file integrity monitoring.",
}


def _extract_telemetry_facts(events: Optional[List[dict]]) -> dict:
    """Deterministically extract time window, hosts, Accepted logins, active attackers, and ALL IOCs."""
    facts = {
        "first_ts": "Unknown",
        "last_ts": "Unknown",
        "year_assumed": False,
        "assumed_year": None,
        "hosts": [],
        "accepted_logins": [],
        "all_failed_ips": [],
        "all_failed_users": [],
        "active_ips": [],
        "failed_counts": Counter(),
    }
    if not events:
        return facts

    hosts = set()
    parsed_dts = []
    failed_ips = set()
    failed_users = set()
    accepted = []

    for ev in events:
        host = ev.get("host")
        if host and host != "unknown":
            hosts.add(host)
        if ev.get("year_assumed"):
            facts["year_assumed"] = True
        ts = ev.get("timestamp", "Unknown")
        dt = parse_timestamp_to_dt(ts)
        if dt is not None:
            parsed_dts.append((dt, ts, ev))
            if ev.get("year_assumed") and facts["assumed_year"] is None:
                facts["assumed_year"] = dt.year

        etype = ev.get("event")
        ip = ev.get("ip")
        user = ev.get("user")
        if etype in ("failed_login", "invalid_user"):
            if ip:
                failed_ips.add(ip)
                if etype == "failed_login":
                    facts["failed_counts"][ip] += 1
            if user:
                failed_users.add(user)
        elif etype == "successful_login":
            accepted.append({
                "timestamp": ts,
                "user": user or "unknown",
                "ip": ip or "unknown",
                "raw_line": ev.get("raw_line", ev.get("message", "")),
            })

    if parsed_dts:
        parsed_dts.sort(key=lambda item: item[0])
        facts["first_ts"] = parsed_dts[0][1]
        facts["last_ts"] = parsed_dts[-1][1]
        end_dt = parsed_dts[-1][0]
        # Flag attacking IPs still active within the last 5 minutes of the log
        recent_ips = {
            ev["ip"]
            for dt, _, ev in parsed_dts
            if ev.get("event") == "failed_login"
            and ev.get("ip")
            and (end_dt - dt).total_seconds() <= 300
        }
        facts["active_ips"] = sorted(recent_ips, key=lambda ip: facts["failed_counts"][ip], reverse=True)

    facts["hosts"] = sorted(hosts)
    facts["accepted_logins"] = accepted
    facts["all_failed_ips"] = sorted(failed_ips, key=lambda ip: facts["failed_counts"][ip], reverse=True)
    facts["all_failed_users"] = sorted(failed_users)
    return facts


def _build_verdict(threats: List[dict], facts: dict) -> str:
    compromise_threats = [t for t in threats if t.get("threat") == "Brute Force Compromise"]
    accepted = facts["accepted_logins"]
    failed_ip_set = set(facts["all_failed_ips"])

    if compromise_threats:
        c = compromise_threats[0]
        return (
            f"**LIKELY COMPROMISE:** Account `{c.get('user') or 'unknown'}` logged in from attacking IP "
            f"`{c.get('ip') or 'unknown'}` after {c.get('failed_attempts') or 0} failed attempts."
        )

    if accepted:
        legit_candidates = [a for a in accepted if a["ip"] not in failed_ip_set]
        if legit_candidates:
            details = "; ".join(
                f"`{a['user']}` from `{a['ip']}` at `{a['timestamp']}` (0 prior failed attempts)"
                for a in legit_candidates[:5]
            )
            return (
                f"**No successful login seen from the brute-force sources.** "
                f"{len(legit_candidates)} successful login(s) need owner verification: {details}."
            )

    return "**No successful login observed** in this log file."


def _build_incident_context(
    threats: List[dict],
    timeline: List[dict],
    incidents: Optional[List[dict]] = None,
    events: Optional[List[dict]] = None,
) -> str:
    facts = _extract_telemetry_facts(events)
    lines: List[str] = [
        f"VERDICT: {_build_verdict(threats, facts)}",
        f"TIME WINDOW: {facts['first_ts']} to {facts['last_ts']}",
        f"TARGET HOST(S): {', '.join(facts['hosts']) or 'Unknown'}",
    ]
    if facts["active_ips"]:
        lines.append(f"ONGOING ACTIVITY AT LOG END (last 5 min): {', '.join(facts['active_ips'][:5])}")
    lines.append("")

    if incidents:
        lines.append("CORRELATED INCIDENTS")
        for inc in incidents[:8]:
            stages = " -> ".join(inc.get("kill_chain_stages") or [])
            lines.append(
                f"- {inc.get('id')}: {inc.get('title')} | {inc.get('severity')} ({inc.get('risk_score')}/100) | {inc.get('summary', '')}"
                + (f" | stages={stages}" if stages else "")
            )
        lines.append("")

    lines.append("THREATS")
    for threat in threats:
        src_tag = threat.get("detection_source", "rule_engine")
        lines.append(
            f"- {threat.get('threat', 'Unknown')} [{src_tag}] | {threat.get('severity')} ({threat.get('risk_score')}/100) | "
            f"MITRE={threat.get('mitre_id')} | IP={threat.get('ip')} | User={threat.get('user')} | {threat.get('details', '')[:220]}"
        )

    lines.append("\nTIMELINE (up to 40 key events)")
    for step in timeline[:40]:
        actor = f" user={step['user']}" if step.get("user") else ""
        src = f" ip={step['ip']}" if step.get("ip") else ""
        lines.append(f"- {step.get('timestamp', 'Unknown')} [{step.get('severity', 'Low')}]{actor}{src}: {step.get('description', '')}")

    return "\n".join(lines)


def _build_playbook_context(rag_sources: Optional[List[dict]]) -> str:
    if not rag_sources:
        return "No playbook excerpts retrieved."
    return "\n\n".join(
        f"[{src.get('source_file')}] {src.get('title')}\n{src.get('excerpt', '')}"
        for src in rag_sources
    )


def build_deterministic_report(
    threats: List[dict],
    timeline: List[dict],
    incidents: Optional[List[dict]] = None,
    rag_sources: Optional[List[dict]] = None,
    events: Optional[List[dict]] = None,
) -> str:
    """Analyst-grade structured report with compromise verdict, complete IOCs, and full findings appendix."""
    facts = _extract_telemetry_facts(events)
    verdict = _build_verdict(threats, facts)

    if not threats and not facts["accepted_logins"]:
        return (
            "## Executive Summary\n\n"
            f"**Verdict:** {verdict}\n\n"
            "Automated analysis completed with **no security threats or ML anomalies detected**.\n"
        )

    critical = [t for t in threats if t.get("severity") == "Critical"]
    high = [t for t in threats if t.get("severity") == "High"]
    ml_count = sum(1 for t in threats if t.get("detection_source") == "ml_isolation_forest")
    max_risk = max((t.get("risk_score", 0) for t in threats), default=0)

    year_note = (
        f" *(year `{facts['assumed_year']}` assumed — syslog timestamps omit the year)*"
        if facts["year_assumed"] and facts["assumed_year"]
        else ""
    )
    out: List[str] = [
        "## Executive Summary",
        "",
        f"**Verdict:** {verdict}",
        "",
        f"- **Time Window:** `{facts['first_ts']}` → `{facts['last_ts']}`{year_note}",
        f"- **Target Host(s):** {', '.join(f'`{h}`' for h in facts['hosts']) if facts['hosts'] else '`Unknown`'}",
        f"- **Summary:** **{len(threats)} finding(s)** ({ml_count} ML anomaly alert(s)) across "
        f"**{len(incidents or [])} incident(s)** and **{len(timeline)} timeline event(s)** "
        f"(**{len(critical)} Critical**, **{len(high)} High**; peak risk **{max_risk}/100**).",
    ]
    if facts["active_ips"]:
        out.append(
            f"- **Ongoing Activity Warning:** Attacks were still arriving in the final 5 minutes of the log from "
            + ", ".join(f"`{ip}` ({facts['failed_counts'][ip]} total failures)" for ip in facts["active_ips"][:5])
            + "."
        )

    out.extend(["", "## Threat Assessment", ""])
    if incidents:
        shown_incidents = incidents[:6]
        for inc in shown_incidents:
            stages = " → ".join(inc.get("kill_chain_stages") or [])
            out.append(
                f"- **{inc.get('id')} — {inc.get('title')}** (`{inc.get('severity')}`, {inc.get('risk_score')}/100): "
                f"{inc.get('summary', '')}" + (f" Kill chain: *{stages}*." if stages else "")
            )
        if len(incidents) > len(shown_incidents):
            out.append(
                f"- *Showing top {len(shown_incidents)} of {len(incidents)} correlated incidents — see Appendix below for all {len(threats)} findings.*"
            )
        out.append("")

    # Show top 10 highest-risk findings inline; ALL findings appear in the Appendix below
    for t in threats[:10]:
        parts = [f"**{t.get('threat', 'Unknown')}** — `{t.get('severity')}` ({t.get('risk_score', 0)}/100)"]
        if t.get("detection_source") == "ml_isolation_forest":
            parts.append("`ML`")
        if t.get("ip"):
            parts.append(f"IP: `{t['ip']}`")
        if t.get("user"):
            parts.append(f"User: `{t['user']}`")
        out.append(f"- {' | '.join(parts)}: {t.get('details', '')}")

    # MITRE section
    techniques = []
    seen_ids = set()
    for t in threats:
        mid = t.get("mitre_id", "Unknown")
        if mid != "Unknown" and mid not in seen_ids:
            seen_ids.add(mid)
            techniques.append((mid, t.get("mitre_name", "Unknown"), t.get("mitre_tactic", "Unknown")))

    out.extend(["", "## MITRE ATT&CK Analysis", ""])
    for mid, mname, tactic in techniques:
        out.append(f"- **`{mid}` — {mname}** (*{tactic}*)")
    if ml_count:
        out.append(f"- **ML Behavioral Layer**: `IsolationForest` flagged **{ml_count}** IP profile(s) for review (severity capped by actual failure volume).")

    out.extend(["", "## Recommended Actions", ""])
    # Prioritize concrete immediate block list naming top/ongoing IPs first
    priority_ips = []
    for ip in facts["active_ips"] + facts["all_failed_ips"]:
        if ip not in priority_ips and facts["failed_counts"][ip] >= 5:
            priority_ips.append(ip)
    if priority_ips:
        block_list = ", ".join(
            f"`{ip}` ({facts['failed_counts'][ip]} fails{' — ongoing' if ip in facts['active_ips'] else ''})"
            for ip in priority_ips[:5]
        )
        out.append(f"- **Block Immediately:** Add firewall/fail2ban blocks starting with {block_list}.")

    added_recs = set()
    for mid, _, _ in techniques:
        rec = MITRE_REMEDIATIONS.get(mid)
        if rec and rec not in added_recs:
            added_recs.add(rec)
            out.append(f"- **`{mid}`**: {rec}")
    if facts["accepted_logins"]:
        for a in facts["accepted_logins"][:3]:
            out.append(f"- **Verify Login**: Confirm with `{a['user']}` whether the login from `{a['ip']}` at `{a['timestamp']}` was authorized.")
    if rag_sources:
        out.append("")
        out.append("**Referenced Playbooks (RAG):** " + ", ".join(f"`{s['source_file']}`" for s in rag_sources))

    # Complete IOCs extracted directly from ALL parsed events (never drops low-count IPs or users!)
    threat_ips = {t["ip"] for t in threats if t.get("ip")}
    all_ips = sorted(threat_ips | set(facts["all_failed_ips"]), key=lambda ip: facts["failed_counts"][ip], reverse=True)
    threat_users = {
        u
        for t in threats
        for u in ([t["user"]] if t.get("user") else []) + (t.get("users") or [])
        if u
    }
    all_users = sorted(threat_users | set(facts["all_failed_users"]))

    out.extend(["", "## Indicators of Compromise", ""])
    if all_ips:
        out.append(f"- **Source IPs ({len(all_ips)}):** {', '.join(f'`{ip}`' for ip in all_ips)}")
    if all_users:
        out.append(f"- **Targeted / Affected Users ({len(all_users)}):** {', '.join(f'`{u}`' for u in all_users)}")
    if not all_ips and not all_users:
        out.append("- No IP or username IOCs extracted.")

    # Full Appendix listing EVERY finding (no truncation)
    out.extend([
        "",
        f"## Appendix — All Findings ({len(threats)})",
        "",
    ])
    for idx, t in enumerate(threats, start=1):
        fs = t.get("first_seen") or t.get("timestamp") or "Unknown"
        ls = t.get("last_seen") or fs
        window = fs if fs == ls else f"{fs} → {ls}"
        out.append(
            f"{idx}. **[{t.get('severity', 'Low')} {t.get('risk_score', 0)}/100] {t.get('threat', 'Unknown')}** "
            f"| IP: `{t.get('ip') or 'host'}` | User: `{t.get('user') or '—'}` | Window: `{window}` — {t.get('details', '')}"
        )

    return "\n".join(out)


async def _call_ollama(prompt: str, timeout_s: float) -> str:
    import ollama

    model = os.getenv("OLLAMA_MODEL", "llama3.2")
    host = os.getenv("OLLAMA_HOST")

    def _run():
        client = ollama.Client(host=host, timeout=timeout_s) if host else ollama.Client(timeout=timeout_s)
        response = client.chat(model=model, messages=[{"role": "user", "content": prompt}])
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
    events: Optional[List[dict]] = None,
) -> Tuple[str, str, Optional[str]]:
    """
    Generate an incident investigation report grounded in retrieved RAG playbooks
    and deterministic telemetry facts (verdict, time window, host, all IOCs, appendix).
    """
    provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()
    timeout_s = float(os.getenv("LLM_TIMEOUT_SECONDS", "25"))

    if provider == "none":
        return (
            build_deterministic_report(
                threats, timeline, incidents=incidents, rag_sources=rag_sources, events=events
            ),
            "deterministic_fallback",
            None,
        )

    prompt = INVESTIGATION_PROMPT.format(
        playbook_context=_build_playbook_context(rag_sources),
        incident_data=_build_incident_context(threats, timeline, incidents=incidents, events=events),
    )

    try:
        if provider == "gemini":
            return await _call_gemini(prompt, timeout_s), "gemini", None
        if provider == "ollama":
            return await _call_ollama(prompt, timeout_s), "ollama", None
        return (
            build_deterministic_report(
                threats, timeline, incidents=incidents, rag_sources=rag_sources, events=events
            ),
            "deterministic_fallback",
            f"Unknown LLM_PROVIDER '{provider}'; used structured fallback report.",
        )
    except Exception as exc:
        return (
            build_deterministic_report(
                threats, timeline, incidents=incidents, rag_sources=rag_sources, events=events
            ),
            "deterministic_fallback",
            f"AI provider ({provider}) unavailable ({type(exc).__name__}: {exc}). Returned structured fallback report.",
        )
