from typing import Dict, List, Set

KILL_CHAIN_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Credential Access",
    "Privilege Escalation",
    "Persistence",
    "Defense Evasion",
    "Behavioral Anomaly",
]

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def _normalize_stages(tactic: str) -> List[str]:
    if not tactic or tactic == "Unknown":
        return []
    parts = [p.strip() for p in tactic.split("/")]
    return [p for p in parts if p in KILL_CHAIN_ORDER]


def correlate_incidents(threats: List[dict]) -> List[dict]:
    """
    Correlate individual alerts into cohesive Incident attack chains.
    Links alerts sharing source IPs, compromised users, or post-compromise root
    host actions (privilege escalation, SSH key tampering, cron persistence, log clearing).
    """
    if not threats:
        return []

    # Build connected components via union-find on shared IPs / users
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

    entity_to_idx: Dict[str, int] = {}
    compromise_indices: List[int] = []

    for i, t in enumerate(threats):
        keys: Set[str] = set()
        if t.get("ip"):
            keys.add(f"ip:{t['ip']}")
        if t.get("user"):
            keys.add(f"user:{t['user']}")
        for u in t.get("users") or []:
            if u:
                keys.add(f"user:{u}")

        for key in keys:
            if key in entity_to_idx:
                union(i, entity_to_idx[key])
            else:
                entity_to_idx[key] = i

        if t.get("threat") in {"Brute Force Compromise", "Privilege Escalation"}:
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
        root = find(i)
        groups.setdefault(root, []).append(t)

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
            {m["mitre_id"] for m in members if m.get("mitre_id") and m["mitre_id"] != "Unknown"}
        )

        # Boost narrative title if multi-stage attack detected
        if len(kill_chain) >= 3:
            title = f"Multi-Stage Attack Chain ({len(kill_chain)} kill-chain stages)"
        elif any(m.get("threat") == "Brute Force Compromise" for m in members):
            title = "Credential Compromise & Follow-On Activity"
        elif source_ips:
            title = f"Suspicious Activity from {source_ips[0]}"
        else:
            title = members[0].get("threat", "Security Incident")

        summary = (
            f"Correlated {len(members)} finding(s) across "
            f"{' → '.join(kill_chain) if kill_chain else 'security events'}"
            + (f" involving IP(s) {', '.join(source_ips[:3])}" if source_ips else "")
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
