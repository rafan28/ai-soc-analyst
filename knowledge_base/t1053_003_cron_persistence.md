# MITRE T1053.003 — Scheduled Task/Job: Cron Persistence

**Tactic:** Persistence
**Log indicators:** `crontab -e`, `(root) BEGIN EDIT`, `(root) REPLACE`, or `CRON ... CMD` invoking `wget`, `curl`, `/tmp/` scripts, `bash -i`, or netcat reverse shells.

## Containment
- Inspect and disable malicious cron jobs immediately (`crontab -l -u <user>`, `/etc/crontab`, `/etc/cron.*/*`).
- Quarantine and preserve any downloaded payloads (e.g., `/tmp/m.sh`) for forensic hashing before removal.

## Investigation
- Check `systemctl list-timers` as well — attackers often combine cron with systemd timer persistence.
- Search for outbound connections to the payload URL/IP in firewall or proxy logs.

## Hardening
- Restrict cron access via `/etc/cron.allow` and monitor `/var/spool/cron/` with `auditd` or file integrity monitoring.
- Block unnecessary outbound HTTP/S downloads (`wget`/`curl`) from production servers where feasible.
