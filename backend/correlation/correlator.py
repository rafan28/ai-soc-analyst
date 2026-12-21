from typing import Dict, List, Set

# Real MITRE ATT&CK kill-chain stages only (ML "Behavioral Anomaly" is a detection method, not a stage)
KILL_CHAIN_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Credential Access",
    "Privilege Escalation",
    "Persistence",
    "Defense Evasion",
]

# Never merge two unrelated source IPs simply because both tried a common username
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
      - Same source IP, OR
      - Post-exploitation host activity (no IP) following a confirmed compromise.
    Unrelated IPs are never merged just because both guessed common accounts like 'root'.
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

        # Only merge by username if it's a specific non-generic compromised account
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

    # Link host-level post-exploitation events (no IP) to the primary compromise chain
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
            f"Shared IP {', '.join(source_ips)}"
            if len(source_ips) == 1
            else (f"Linked IPs {', '.join(source_ips[:3])}" if source_ips else "Host-level events")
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
