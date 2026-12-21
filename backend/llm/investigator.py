import asyncio
import os
import re
from collections import Counter
from typing import List, Optional, Tuple

import httpx

from backend.detectors.admin_baseline import analyze_admin_baseline
from backend.llm.prompts import INVESTIGATION_PROMPT
from backend.parsers.linux_auth_parser import is_ip_address, parse_timestamp_to_dt

MITRE_REMEDIATIONS = {
    "T1110": "Block offending source IPs via firewall/fail2ban, enforce SSH key-only/strong auth, and review Kerberos/SSH logs.",
    "T1110.001": "Password Guessing: block top offending numeric IPs, enforce SSH key-only authentication, and set `PermitRootLogin no`.",
    "T1110.003": "Password Spraying: enforce account lockout/rate limiting (`fail2ban`), MFA, and audit weak passwords across all targeted accounts.",
    "T1498": "FTP Connection Flood: rate-limit port 21, disable anonymous/unused FTP in favor of SFTP, and monitor for denial-of-service impact.",
    "T1078": "Reset credentials for affected accounts, terminate unexpected sessions (`pkill -u <user>`), review login history (`last`), and enforce MFA/bastion access.",
    "T1548.003": "Audit `/etc/sudoers` and `/etc/sudoers.d/`, verify unauthorized privilege transitions, and restrict `sudo` permissions to least privilege.",
    "T1070.002": "Preserve remaining logs immediately, forward logs to an immutable remote SIEM/syslog server, and inspect filesystem metadata for tampering.",
    "T1190": "Inspect web/SSH ingress for exposed services, patch vulnerable applications, and deploy WAF / strict input validation rules.",
    "T1595": "Pre-auth probing detected: rate-limit SSH (`ufw limit ssh`) and restrict port 22 to a VPN or IP allowlist.",
    "T1595.002": "Rate-limit and geo/IP-filter SSH/exposed ports, consider changing default management exposure behind a VPN.",
    "T1053.003": "Inspect user and system crontabs (`crontab -l -u <user>`, `/etc/cron.*`), quarantine downloaded scripts, and remove unauthorized scheduled jobs.",
    "T1098.004": "Inspect `~/.ssh/authorized_keys` across all accounts (especially root), remove unrecognized public keys, and enforce file integrity monitoring.",
}


def _extract_telemetry_facts(events: Optional[List[dict]]) -> dict:
    """
    Deterministically extract time window, year source, target hosts, ALL successful logins
    (OpenSSH Accepted + PAM session opened + console logins), admin baseline IPs,
    account creation / host script context, empty-username probes, Kerberos/FTP/SSH IOCs,
    separated numeric IPs vs hostnames, active attackers, and operational notes.
    """
    facts = {
        "first_ts": "Unknown",
        "last_ts": "Unknown",
        "year_assumed": False,
        "year_inferred": False,
        "year_value": None,
        "hosts": [],
        "accepted_with_ip": [],
        "pam_sessions_no_ip": [],
        "console_logins": [],
        "all_failed_sources": [],
        "failed_counts": Counter(),
        "empty_username_counts": Counter(),
        "krb_failed_sources": set(),
        "ftp_sources": set(),
        "all_failed_users": [],
        "active_ips": [],
        "service_counts": Counter(),
        "su_cron_users": Counter(),
        "syslog_restarts": 0,
        "kernel_boots": 0,
        "last_kernel_boot": None,
        "admin_baseline": {},
        "accounts_created": [],
        "chpasswd_errors": Counter(),
        "sudo_scripts": Counter(),
        "host_agents": set(),
    }
    if not events:
        return facts

    admin_baseline = analyze_admin_baseline(events)
    admin_ips = set(admin_baseline.keys())
    facts["admin_baseline"] = admin_baseline

    hosts = set()
    parsed_dts = []
    failed_sources = set()
    failed_users = set()

    for ev in events:
        svc = ev.get("service") or "unknown"
        facts["service_counts"][svc.split("(")[0].split()[0]] += 1

        host = ev.get("host")
        if host and host != "unknown":
            hosts.add(host)

        ts = ev.get("timestamp", "Unknown")
        dt = parse_timestamp_to_dt(ts)
        if dt is not None:
            parsed_dts.append((dt, ts, ev))
            if ev.get("year_inferred"):
                facts["year_inferred"] = True
                facts["year_value"] = dt.year
            elif ev.get("year_assumed") and not facts["year_inferred"]:
                facts["year_assumed"] = True
                facts["year_value"] = dt.year

        etype = ev.get("event")
        src = ev.get("ip")
        user = ev.get("user")

        if etype in ("failed_login", "invalid_user", "ftp_auth_failure"):
            is_admin = bool(src and src in admin_ips)
            if src and not is_admin:
                failed_sources.add(src)
                if etype in ("failed_login", "ftp_auth_failure"):
                    facts["failed_counts"][src] += 1
                    if ev.get("empty_username"):
                        facts["empty_username_counts"][src] += 1
            if user and not is_admin:
                failed_users.add(user)
        elif etype == "kerberos_auth_failure":
            if src and src not in admin_ips:
                failed_sources.add(src)
                facts["krb_failed_sources"].add(src)
                facts["failed_counts"][src] += 1
        elif etype == "ftp_connection":
            if src:
                facts["ftp_sources"].add(src)
        elif etype == "successful_login":
            if src:
                if src not in admin_ips:
                    facts["accepted_with_ip"].append({
                        "timestamp": ts,
                        "user": user or "unknown",
                        "ip": src,
                        "auth_method": ev.get("auth_method"),
                    })
            elif ev.get("auth_source") == "pam_session":
                facts["pam_sessions_no_ip"].append({
                    "timestamp": ts,
                    "user": user or "unknown",
                })
        elif etype == "console_login":
            facts["console_logins"].append({
                "timestamp": ts,
                "user": user or "root",
                "message": ev.get("message", ""),
            })
        elif etype == "account_created":
            if user:
                facts["accounts_created"].append({"user": user, "timestamp": ts})
        elif etype == "account_mgmt_error":
            if user:
                facts["chpasswd_errors"][user] += 1
        elif etype == "sudo_command":
            cmd = (ev.get("command") or ev.get("message") or "").strip()
            cmd_lower = cmd.lower()
            for agent_name in ("filebeat", "packetbeat", "metricbeat", "auditbeat", "auditd", "splunk", "wazuh", "osquery"):
                if agent_name in cmd_lower:
                    facts["host_agents"].add(agent_name)
            script_match = re.search(r"(?:^|\s)((?:\./\S+|/(?:home|root|tmp|opt|usr/local)/\S+|[\w.-]+\.(?:sh|py)))", cmd)
            if script_match:
                facts["sudo_scripts"][script_match.group(1)] += 1
        elif etype == "su_session_opened":
            if user:
                facts["su_cron_users"][user] += 1
        elif etype == "service_restart":
            facts["syslog_restarts"] += 1
        elif etype == "kernel_boot":
            facts["kernel_boots"] += 1
            facts["last_kernel_boot"] = ts

    if parsed_dts:
        parsed_dts.sort(key=lambda item: item[0])
        facts["first_ts"] = parsed_dts[0][1]
        facts["last_ts"] = parsed_dts[-1][1]
        end_dt = parsed_dts[-1][0]
        recent_sources = {
            ev["ip"]
            for dt, _, ev in parsed_dts
            if ev.get("event") in ("failed_login", "kerberos_auth_failure", "ftp_auth_failure")
            and ev.get("ip")
            and ev.get("ip") not in admin_ips
            and (end_dt - dt).total_seconds() <= 300
        }
        facts["active_ips"] = sorted(recent_sources, key=lambda ip: facts["failed_counts"][ip], reverse=True)

    facts["hosts"] = sorted(hosts)
    facts["all_failed_sources"] = sorted(failed_sources, key=lambda ip: facts["failed_counts"][ip], reverse=True)
    facts["all_failed_users"] = sorted(failed_users)
    return facts


def _build_verdict(threats: List[dict], facts: dict) -> str:
    compromise_threats = [t for t in threats if t.get("threat") == "Brute Force Compromise"]
    accepted_ip = facts["accepted_with_ip"]
    pam_no_ip = facts["pam_sessions_no_ip"]
    console = facts["console_logins"]
    failed_set = set(facts["all_failed_sources"])
    failed_user_set = {u.lower() for u in facts["all_failed_users"]}
    created_users_lower = {a["user"].lower() for a in facts["accounts_created"]}

    if compromise_threats:
        c = compromise_threats[0]
        compromised_accounts = sorted(
            {
                u
                for ct in compromise_threats
                for u in ([ct.get("user")] if ct.get("user") else []) + (ct.get("users") or [])
                if u
            }
        )
        matched_created = [u for u in compromised_accounts if u.lower() in created_users_lower]
        if matched_created:
            sample_accts = ", ".join(f"`{u}`" for u in compromised_accounts[:5])
            if len(compromised_accounts) > 5:
                sample_accts += f" *(+{len(compromised_accounts) - 5} more)*"
            context_notes = [f"{len(facts['accounts_created'])} account(s) created on-host via `useradd`"]
            if facts["sudo_scripts"]:
                scripts = ", ".join(f"`{s}`" for s in list(facts["sudo_scripts"].keys())[:3])
                context_notes.append(f"admin scripts run via `sudo` ({scripts})")
            if facts["host_agents"]:
                agents = ", ".join(f"`{a}`" for a in sorted(facts["host_agents"]))
                context_notes.append(f"telemetry setup ({agents})")
            return (
                f"**POSSIBLE COMPROMISE (Needs Verification — likely lab/scripted test activity):** "
                f"Account(s) {sample_accts} logged in from `{c.get('ip') or 'unknown'}` after "
                f"{c.get('failed_attempts') or 0} failed attempts. **However**, host logs show "
                f"{'; '.join(context_notes)}, indicating these logins may be intentional test/lab traffic "
                f"rather than an external breach — verify with the host owner."
            )
        return (
            f"**LIKELY COMPROMISE (High Confidence):** Account `{c.get('user') or 'unknown'}` logged in from attacking source "
            f"`{c.get('ip') or 'unknown'}` after {c.get('failed_attempts') or 0} failed attempts."
        )

    parts = []
    if accepted_ip:
        legit = [a for a in accepted_ip if a["ip"] not in failed_set]
        if legit:
            details = "; ".join(
                f"`{a['user']}` from `{a['ip']}` at `{a['timestamp']}` (0 prior failed attempts)"
                for a in legit[:5]
            )
            parts.append(
                f"No successful login seen from the brute-force sources. "
                f"{len(legit)} successful login(s) need owner verification: {details}."
            )

    if pam_no_ip:
        by_user = Counter(s["user"] for s in pam_no_ip)
        desc = ", ".join(
            f"`{u}` ({cnt} session{'s' if cnt != 1 else ''}"
            f"{' — also targeted by failed logins' if u.lower() in failed_user_set else ''})"
            for u, cnt in by_user.most_common(5)
        )
        parts.append(
            f"**{len(pam_no_ip)} successful sshd PAM login session(s) observed (source IP NOT logged — needs verification):** "
            f"{desc}. Cannot determine whether malicious without source IPs."
        )

    if console:
        c_desc = ", ".join(f"`{c['user']}` at `{c['timestamp']}`" for c in console[:3])
        parts.append(f"{len(console)} local console login(s) observed ({c_desc}).")

    if facts["admin_baseline"]:
        admin_desc = ", ".join(
            f"`{ip}` (`{'/'.join(info['users']) or 'admin'}` via publickey, {info['publickey_logins']} logins)"
            for ip, info in list(facts["admin_baseline"].items())[:3]
        )
        parts.append(f"Public-key administrator activity observed from {admin_desc}.")

    if parts:
        return " ".join(parts)

    return "**No successful login observed** in this log file."


def _build_incident_context(
    threats: List[dict],
    timeline: List[dict],
    incidents: Optional[List[dict]] = None,
    events: Optional[List[dict]] = None,
    campaigns: Optional[List[dict]] = None,
) -> str:
    facts = _extract_telemetry_facts(events)
    lines: List[str] = [
        f"VERDICT: {_build_verdict(threats, facts)}",
        f"TIME WINDOW: {facts['first_ts']} to {facts['last_ts']}",
        f"TARGET HOST(S): {', '.join(facts['hosts']) or 'Unknown'}",
    ]
    if facts["active_ips"]:
        lines.append(f"ONGOING ACTIVITY AT LOG END (last 5 min): {', '.join(facts['active_ips'][:5])}")
    if facts["admin_baseline"]:
        admin_lines = [
            f"{ip} (users={','.join(info['users'])}, publickey_logins={info['publickey_logins']}, failed={info['failed_logins']}, sudo={info['has_sudo']})"
            for ip, info in facts["admin_baseline"].items()
        ]
        lines.append(f"LIKELY ADMIN BASELINE (excluded from attacker lists): {'; '.join(admin_lines)}")
    if facts["accounts_created"] or facts["sudo_scripts"] or facts["host_agents"] or facts["chpasswd_errors"]:
        lines.append("\nHOST CONTEXT & ACCOUNT ACTIVITY")
        if facts["accounts_created"]:
            names = ", ".join(a["user"] for a in facts["accounts_created"][:12])
            lines.append(f"- Accounts created via useradd ({len(facts['accounts_created'])}): {names}")
        if facts["sudo_scripts"]:
            scripts = ", ".join(f"{s} ({c}x)" for s, c in facts["sudo_scripts"].most_common(5))
            lines.append(f"- Admin sudo script runs: {scripts}")
        if facts["host_agents"]:
            lines.append(f"- Telemetry/host agent tooling observed: {', '.join(sorted(facts['host_agents']))}")
        if facts["chpasswd_errors"]:
            errs = ", ".join(f"{u} ({c}x)" for u, c in facts["chpasswd_errors"].most_common(3))
            lines.append(f"- chpasswd missing-user errors (benign script bug, NOT exploit): {errs}")
    if facts["empty_username_counts"]:
        empty_desc = ", ".join(f"{ip} ({cnt}x)" for ip, cnt in facts["empty_username_counts"].most_common(5))
        lines.append(f"EMPTY USERNAME SSH PROBES: {empty_desc}")
    if campaigns:
        lines.append("\nCAMPAIGNS")
        for camp in campaigns:
            lines.append(f"- {camp['name']}: {camp['summary']}")
    lines.append("\nTHREATS")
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
    campaigns: Optional[List[dict]] = None,
) -> str:
    """Universal, multi-protocol SOC report with honest verdict, campaign view, separated IPs/hostnames, and full appendix."""
    facts = _extract_telemetry_facts(events)
    verdict = _build_verdict(threats, facts)

    if facts["year_inferred"] and facts["year_value"]:
        year_note = f" *(year `{facts['year_value']}` inferred from embedded log timestamps)*"
    elif facts["year_assumed"] and facts["year_value"]:
        year_note = f" *(year `{facts['year_value']}` assumed — no year present in log)*"
    else:
        year_note = ""

    if not threats and not facts["accepted_with_ip"] and not facts["pam_sessions_no_ip"] and not facts["console_logins"]:
        return (
            "## Executive Summary\n\n"
            f"**Verdict:** {verdict}\n\n"
            f"- **Time Window:** `{facts['first_ts']}` → `{facts['last_ts']}`{year_note}\n"
            "Automated analysis completed with **no security threats or ML anomalies detected**.\n"
        )

    critical = [t for t in threats if t.get("severity") == "Critical"]
    high = [t for t in threats if t.get("severity") == "High"]
    ml_count = sum(1 for t in threats if t.get("detection_source") == "ml_isolation_forest")
    max_risk = max((t.get("risk_score", 0) for t in threats), default=0)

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
            "- **Ongoing Activity Warning:** Failures were still arriving in the final 5 minutes of the log from "
            + ", ".join(f"`{ip}` ({facts['failed_counts'][ip]} total failures)" for ip in facts["active_ips"][:5])
            + "."
        )
    if facts["admin_baseline"]:
        admin_parts = [
            f"`{ip}` (`{'/'.join(info['users']) or 'admin'}` — {info['publickey_logins']} public-key login(s)"
            + (", `sudo` activity" if info["has_sudo"] else "")
            + (f", {info['failed_logins']} minor failure(s)" if info["failed_logins"] else "")
            + ")"
            for ip, info in facts["admin_baseline"].items()
        ]
        out.append(
            "- **Likely Administrator Baseline (Excluded From Attackers):** " + ", ".join(admin_parts) + "."
        )

    # Host context: account creation, admin scripts, agent setup
    if facts["accounts_created"] or facts["sudo_scripts"] or facts["host_agents"]:
        out.extend(["", "## Host Context & Account Activity", ""])
        if facts["accounts_created"]:
            created_names = [a["user"] for a in facts["accounts_created"]]
            first_c = facts["accounts_created"][0]["timestamp"]
            last_c = facts["accounts_created"][-1]["timestamp"]
            preview = ", ".join(f"`{u}`" for u in created_names[:10])
            more = f" *(+{len(created_names) - 10} more)*" if len(created_names) > 10 else ""
            out.append(
                f"- **On-Host Account Creation (`useradd`):** **{len(created_names)}** account(s) created "
                f"(`{first_c}` → `{last_c}`): {preview}{more}."
            )
        if facts["sudo_scripts"]:
            scripts = ", ".join(f"`{s}` ({cnt}x)" for s, cnt in facts["sudo_scripts"].most_common(5))
            out.append(f"- **Administrator Scripts (`sudo`):** Executed {scripts}.")
        if facts["host_agents"]:
            agents = ", ".join(f"`{a}`" for a in sorted(facts["host_agents"]))
            out.append(f"- **Host Role / Agent Tooling:** Observed `sudo` installation/configuration for {agents}.")

    # Campaign-level view
    if campaigns:
        out.extend(["", "## Campaign Overview", ""])
        for camp in campaigns:
            out.append(f"- **{camp['name']}**: {camp['summary']}")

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

    for t in threats[:10]:
        parts = [f"**{t.get('threat', 'Unknown')}** — `{t.get('severity')}` ({t.get('risk_score', 0)}/100)"]
        if t.get("detection_source") == "ml_isolation_forest":
            parts.append("`ML`")
        if t.get("ip"):
            lbl = "IP" if is_ip_address(t["ip"]) else "rhost"
            parts.append(f"{lbl}: `{t['ip']}`")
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
        out.append(f"- **ML Behavioral Layer**: `IsolationForest` flagged **{ml_count}** source profile(s) for review (severity capped by actual volume/impact).")

    # Recommended Actions (numeric IPs ONLY under firewall block list!)
    out.extend(["", "## Recommended Actions", ""])
    priority_numeric_ips = []
    priority_hostnames = []
    for src in facts["active_ips"] + facts["all_failed_sources"]:
        if facts["failed_counts"][src] < 5:
            continue
        if is_ip_address(src):
            if src not in priority_numeric_ips:
                priority_numeric_ips.append(src)
        else:
            if src not in priority_hostnames:
                priority_hostnames.append(src)

    if priority_numeric_ips:
        block_list = ", ".join(
            f"`{ip}` ({facts['failed_counts'][ip]} fails{' — ongoing' if ip in facts['active_ips'] else ''})"
            for ip in priority_numeric_ips[:6]
        )
        out.append(f"- **Block Immediately (Numeric IPs):** Add firewall/fail2ban blocks starting with {block_list}.")
    if priority_hostnames:
        host_list = ", ".join(
            f"`{h}` ({facts['failed_counts'][h]} fails)" for h in priority_hostnames[:5]
        )
        out.append(f"- **Resolve Before Blocking (DNS Hostnames):** Resolve to numeric IPs before adding firewall rules: {host_list}.")

    added_recs = set()
    for mid, _, _ in techniques:
        rec = MITRE_REMEDIATIONS.get(mid)
        if rec and rec not in added_recs:
            added_recs.add(rec)
            out.append(f"- **`{mid}`**: {rec}")
    if facts["pam_sessions_no_ip"]:
        pam_users = sorted({s["user"] for s in facts["pam_sessions_no_ip"]})
        out.append(
            f"- **Verify PAM Sessions**: Audit {', '.join(f'`{u}`' for u in pam_users)} "
            f"(`last`, shell history, authorized keys) and enable OpenSSH `LogLevel VERBOSE` so source IPs are recorded."
        )
    elif facts["accepted_with_ip"]:
        for a in facts["accepted_with_ip"][:3]:
            out.append(f"- **Verify Login**: Confirm with `{a['user']}` whether the login from `{a['ip']}` at `{a['timestamp']}` was authorized.")
    if facts["accounts_created"] and any(t.get("threat") == "Brute Force Compromise" for t in threats):
        out.append(
            "- **Audit Newly Created Accounts:** Verify whether `useradd` accounts created during this window were intentional lab/test accounts, and lock/remove any unused accounts."
        )

    if rag_sources:
        out.append("")
        out.append("**Referenced Playbooks (RAG):** " + ", ".join(f"`{s['source_file']}`" for s in rag_sources))

    # Complete IOCs — cleanly separated Numeric IPs vs Reverse-DNS Hostnames across ALL protocols
    admin_ips = set(facts["admin_baseline"].keys())
    threat_sources = {t["ip"] for t in threats if t.get("ip") and t["ip"] not in admin_ips}
    all_sources = (threat_sources | set(facts["all_failed_sources"]) | facts["krb_failed_sources"]) - admin_ips
    numeric_ips = sorted(
        (s for s in all_sources if is_ip_address(s)),
        key=lambda s: facts["failed_counts"][s],
        reverse=True,
    )
    hostnames = sorted(
        (s for s in all_sources if not is_ip_address(s)),
        key=lambda s: facts["failed_counts"][s],
        reverse=True,
    )
    ftp_only_ips = sorted(facts["ftp_sources"] - all_sources)

    threat_users = {
        u
        for t in threats
        for u in ([t["user"]] if t.get("user") else []) + (t.get("users") or [])
        if u
    }
    all_users = sorted(threat_users | set(facts["all_failed_users"]))

    out.extend(["", "## Indicators of Compromise", ""])
    if numeric_ips:
        out.append(f"- **Source IPs ({len(numeric_ips)}):** {', '.join(f'`{ip}`' for ip in numeric_ips)}")
    if hostnames:
        out.append(f"- **Unresolved Remote Hostnames ({len(hostnames)} — raw `rhost`):** {', '.join(f'`{h}`' for h in hostnames)}")
    if ftp_only_ips:
        out.append(f"- **Additional FTP Flood Sources ({len(ftp_only_ips)} — no auth outcome logged):** {', '.join(f'`{ip}`' for ip in ftp_only_ips[:15])}" + (f" *(+{len(ftp_only_ips)-15} more)*" if len(ftp_only_ips) > 15 else ""))
    if all_users:
        out.append(f"- **Targeted / Affected Users ({len(all_users)}):** {', '.join(f'`{u}`' for u in all_users)}")
    if not numeric_ips and not hostnames and not all_users:
        out.append("- No IP, hostname, or username IOCs extracted.")

    # Operational / Coverage Notes (service mix, routine su cron, syslogd restarts, kernel boots)
    out.extend(["", "## Operational & Coverage Notes", ""])
    if facts["service_counts"]:
        top_svcs = ", ".join(f"`{svc}` ({cnt})" for svc, cnt in facts["service_counts"].most_common(8))
        out.append(f"- **Parsed Service Breakdown:** {top_svcs}.")
    if facts["su_cron_users"]:
        su_desc = ", ".join(f"`{u}` ({cnt} sessions)" for u, cnt in facts["su_cron_users"].most_common(5))
        out.append(f"- **Routine Local `su` Sessions Excluded From Threat Verdict:** {su_desc} (consistent with scheduled cron jobs).")
    if facts["empty_username_counts"]:
        empty_desc = ", ".join(f"`{ip}` ({cnt} attempts)" for ip, cnt in facts["empty_username_counts"].most_common(5))
        out.append(f"- **Empty-Username SSH Attempts (Tracked Separately):** {empty_desc} sent SSH `Invalid user` / failed password attempts with a blank username.")
    if facts["chpasswd_errors"]:
        err_desc = ", ".join(f"`{u}` ({cnt}x)" for u, cnt in facts["chpasswd_errors"].most_common(3))
        out.append(f"- **Benign `chpasswd` Script Errors Excluded From Web Exploits:** Missing-user references to `/etc/passwd` ({err_desc}) reflect local script/variable failures rather than web path traversal.")
    if facts["syslog_restarts"]:
        out.append(f"- **`syslogd` Restarts:** {facts['syslog_restarts']} restart event(s) observed (typically routine log rotation unless unexpected).")
    if facts["kernel_boots"]:
        out.append(f"- **Kernel Boot Events:** {facts['kernel_boots']} boot/version line(s) logged (last seen `{facts['last_kernel_boot']}`).")

    # Full Appendix — every single finding
    out.extend(["", f"## Appendix — All Findings ({len(threats)})", ""])
    for idx, t in enumerate(threats, start=1):
        fs = t.get("first_seen") or t.get("timestamp") or "Unknown"
        ls = t.get("last_seen") or fs
        window = fs if fs == ls else f"{fs} → {ls}"
        out.append(
            f"{idx}. **[{t.get('severity', 'Low')} {t.get('risk_score', 0)}/100] {t.get('threat', 'Unknown')}** "
            f"| Source: `{t.get('ip') or 'host'}` | User: `{t.get('user') or '—'}` | Window: `{window}` — {t.get('details', '')}"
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
    campaigns: Optional[List[dict]] = None,
) -> Tuple[str, str, Optional[str]]:
    provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()
    timeout_s = float(os.getenv("LLM_TIMEOUT_SECONDS", "25"))

    if provider == "none":
        return (
            build_deterministic_report(
                threats,
                timeline,
                incidents=incidents,
                rag_sources=rag_sources,
                events=events,
                campaigns=campaigns,
            ),
            "deterministic_fallback",
            None,
        )

    prompt = INVESTIGATION_PROMPT.format(
        playbook_context=_build_playbook_context(rag_sources),
        incident_data=_build_incident_context(
            threats, timeline, incidents=incidents, events=events, campaigns=campaigns
        ),
    )

    try:
        if provider == "gemini":
            return await _call_gemini(prompt, timeout_s), "gemini", None
        if provider == "ollama":
            return await _call_ollama(prompt, timeout_s), "ollama", None
        return (
            build_deterministic_report(
                threats, timeline, incidents=incidents, rag_sources=rag_sources, events=events, campaigns=campaigns
            ),
            "deterministic_fallback",
            f"Unknown LLM_PROVIDER '{provider}'; used structured fallback report.",
        )
    except Exception as exc:
        return (
            build_deterministic_report(
                threats, timeline, incidents=incidents, rag_sources=rag_sources, events=events, campaigns=campaigns
            ),
            "deterministic_fallback",
            f"AI provider ({provider}) unavailable ({type(exc).__name__}: {exc}). Returned structured fallback report.",
        )
