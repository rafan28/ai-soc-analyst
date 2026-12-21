from collections import defaultdict
from typing import Dict, List, Set

# Real MITRE ATT&CK kill-chain stages only (ML "Behavioral Anomaly" is a detection method, not a stage)
KILL_CHAIN_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Credential Access",
    "Privilege Escalation",
    "Persistence",
    "Defense Evasion",
    "Impact",
]

GENERIC_USERNAMES = {
    "root", "admin", "administrator", "guest", "test", "user", "user1",
    "ubuntu", "debian", "centos", "oracle", "postgres", "mysql", "ftp",
    "support", "backup", "pi", "www-data", "nobody",
}

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def _normalize_stages(tactic: str) -> List[str]:
    if not tactic or tactic == "Unknown":
        return []
    parts = [p.strip() for p in tactic.split("/")]
    return [p for p in parts if p in KILL_CHAIN_ORDER]


def correlate_incidents(threats: List[dict]) -> List[dict]:
    """
    Correlate alerts into Incident groups ONLY when there is concrete shared evidence:
      - Same source IP/rhost, OR
      - Post-exploitation host activity (no IP) following a confirmed compromise, OR
      - Same specific non-generic compromised account.
    """
    if not threats:
        return []

    n = len(threats)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    ip_to_idx: Dict[str, int] = {}
    user_to_idx: Dict[str, int] = {}
    compromise_indices: List[int] = []

    for i, t in enumerate(threats):
        ip = t.get("ip")
        if ip:
            if ip in ip_to_idx:
                union(i, ip_to_idx[ip])
            else:
                ip_to_idx[ip] = i

        user = (t.get("user") or "").strip()
        if user and user.lower() not in GENERIC_USERNAMES and t.get("threat") in {
            "Brute Force Compromise", "Impossible Travel", "Privilege Escalation"
        }:
            ukey = user.lower()
            if ukey in user_to_idx:
                union(i, user_to_idx[ukey])
            else:
                user_to_idx[ukey] = i

        if t.get("threat") in {"Brute Force Compromise"}:
            compromise_indices.append(i)

    if compromise_indices:
        anchor = compromise_indices[0]
        for i, t in enumerate(threats):
            if not t.get("ip") and t.get("mitre_tactic") in {
                "Privilege Escalation",
                "Persistence",
                "Defense Evasion",
            }:
                union(i, anchor)

    groups: Dict[int, List[dict]] = {}
    for i, t in enumerate(threats):
        groups.setdefault(find(i), []).append(t)

    incidents: List[dict] = []
    for idx, members in enumerate(groups.values(), start=1):
        max_risk = max((m.get("risk_score", 0) for m in members), default=0)
        max_sev = max(
            (m.get("severity", "Low") for m in members),
            key=lambda s: SEVERITY_RANK.get(s, 0),
        )
        stage_set: Set[str] = set()
        for m in members:
            for st in _normalize_stages(m.get("mitre_tactic", "")):
                stage_set.add(st)

        kill_chain = sorted(stage_set, key=lambda s: KILL_CHAIN_ORDER.index(s))
        source_ips = sorted({m["ip"] for m in members if m.get("ip")})
        users = sorted(
            {
                u
                for m in members
                for u in ([m["user"]] if m.get("user") else []) + (m.get("users") or [])
                if u
            }
        )
        mitre_ids = sorted(
            {m["mitre_id"] for m in members if m.get("mitre_id") and m.get("mitre_id") != "Unknown"}
        )

        if len(kill_chain) >= 3:
            title = f"Multi-Stage Attack Chain ({len(kill_chain)} kill-chain stages)"
        elif any(m.get("threat") == "Brute Force Compromise" for m in members):
            title = "Credential Compromise & Follow-On Activity"
        elif source_ips:
            title = f"Suspicious Activity from {source_ips[0]}"
        else:
            title = members[0].get("threat", "Security Incident")

        link_basis = (
            f"Shared source {source_ips[0]}"
            if len(source_ips) == 1
            else (f"Linked sources {', '.join(source_ips[:3])}" if source_ips else "Host-level events")
        )
        summary = (
            f"{link_basis} — {len(members)} finding(s)"
            + (f" across {' → '.join(kill_chain)}" if kill_chain else "")
            + "."
        )

        incidents.append({
            "id": f"INC-{idx:03d}",
            "title": title,
            "severity": max_sev,
            "risk_score": max_risk,
            "threat_count": len(members),
            "kill_chain_stages": kill_chain,
            "source_ips": source_ips,
            "affected_users": users,
            "mitre_techniques": mitre_ids,
            "threat_ids": [m.get("id", "") for m in members if m.get("id")],
            "summary": summary,
        })

    incidents.sort(key=lambda inc: (inc["risk_score"], inc["threat_count"]), reverse=True)
    return incidents


def build_campaigns(threats: List[dict]) -> List[dict]:
    """
    Aggregate distributed campaign-level patterns across multiple sources
    (without falsely claiming individual attackers are linked to one operator).
    """
    campaigns: List[dict] = []

    # 1. Distributed account-targeting campaigns (>= 3 distinct sources hitting same user)
    by_user_sources: Dict[str, Set[str]] = defaultdict(set)
    by_user_fails: Dict[str, int] = defaultdict(int)
    for t in threats:
        if t.get("threat") in {"Brute Force Attack", "FTP Brute Force"} and t.get("ip") and t.get("user"):
            u = t["user"]
            by_user_sources[u].add(t["ip"])
            by_user_fails[u] += int(t.get("failed_attempts") or 0)

    for user, srcs in sorted(by_user_sources.items(), key=lambda x: len(x[1]), reverse=True):
        if len(srcs) >= 3:
            campaigns.append({
                "name": f"Distributed '{user}' Password Guessing",
                "pattern": "credential_campaign",
                "source_count": len(srcs),
                "total_events": by_user_fails[user],
                "target": user,
                "summary": (
                    f"{len(srcs)} distinct source(s) independently targeted '{user}' "
                    f"with {by_user_fails[user]} failed attempts (campaign view — not assumed same operator)."
                ),
            })

    # 2. Multi-source FTP flood campaign
    ftp_sources = [t for t in threats if t.get("threat") == "FTP Connection Flood"]
    if len(ftp_sources) >= 2:
        total_conns = sum(int(t.get("event_count") or 0) for t in ftp_sources)
        campaigns.append({
            "name": "Multi-Source FTP Connection Flooding",
            "pattern": "ftp_flood_campaign",
            "source_count": len(ftp_sources),
            "total_events": total_conns,
            "target": "ftpd",
            "summary": (
                f"{len(ftp_sources)} source(s) generated {total_conns} FTP connections "
                f"(login outcomes not logged)."
            ),
        })

    # 3. Kerberos auth campaign
    krb_sources = [t for t in threats if t.get("threat") == "Kerberos Auth Failure Burst"]
    if krb_sources:
        total_krb = sum(int(t.get("failed_attempts") or 0) for t in krb_sources)
        campaigns.append({
            "name": "Kerberos (klogind) Authentication Failures",
            "pattern": "kerberos_campaign",
            "source_count": len(krb_sources),
            "total_events": total_krb,
            "target": "klogind",
            "summary": f"{len(krb_sources)} source(s) generated {total_krb} Kerberos authentication failures.",
        })

    return campaigns
