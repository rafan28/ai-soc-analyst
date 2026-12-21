# MITRE T1070.002 — Indicator Removal: Clear Linux System Logs

**Tactic:** Defense Evasion
**Log indicators:** `rm -rf /var/log/auth.log`, `truncate -s 0 /var/log/syslog`, `cat /dev/null > /var/log/wtmp`, `shred`, `history -c`, `unset HISTFILE`.

## Containment
- Isolate the host immediately — log clearing strongly indicates late-stage post-exploitation.
- Capture volatile memory and open file handles before restarting services (`lsof +L1 /var/log` may still reveal unlinked logs!).

## Investigation
- Check immutable centralized logs / SIEM copies that the attacker could not delete locally.
- Correlate `last`, `journalctl`, and filesystem timestamps (`stat /var/log/*`) to identify the tampering window.

## Hardening
- Ship all auth/syslog events off-host in real time (`rsyslog` / `fluent-bit` / SIEM) over TLS.
- Restrict log deletion permissions and enable append-only attributes (`chattr +a`) where appropriate.
