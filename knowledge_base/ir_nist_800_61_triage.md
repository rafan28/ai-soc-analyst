# NIST SP 800-61 — Linux Auth Incident Triage & Behavioral Anomaly Playbook

**Tactic:** General Incident Response / Behavioral Anomaly
**Scope:** Multi-stage compromises, ML behavioral anomalies (`IsolationForest`), and post-incident recovery.

## Triage Workflow
1. **Verify Compromise:** Prioritize findings with `Brute Force Compromise` (`T1078`), `Log Clearing` (`T1070.002`), `SSH Key Manipulation` (`T1098.004`), or high `IsolationForest` anomaly scores.
2. **Scope the Incident:** Correlate all alerts sharing the same source IP or compromised user account across the entire kill chain (Reconnaissance → Initial Access → Credential Access → Privilege Escalation → Persistence → Defense Evasion).
3. **Contain Before Eradicating:** Preserve evidence (volatile state, unlinked logs, downloaded scripts) before wiping or re-imaging affected hosts.
4. **Rebuild & Monitor:** On confirmed root compromise, prefer clean host rebuild from trusted images over manual cleanup, then monitor for re-entry for 30 days.
