# MITRE T1595.002 — Active Scanning: Vulnerability Scanning

**Tactic:** Reconnaissance
**Log indicators:** Scanner signatures (`nmap`, `nikto`, `masscan`, `zmap`, `sqlmap`, `hydra`) or bursts of `Connection closed ... [preauth]` SSH disconnects from a single IP.

## Containment
- Rate-limit inbound connections and block persistent scanners at the perimeter firewall or fail2ban.
- Confirm whether the scan preceded brute-force or exploitation attempts from the same IP.

## Investigation
- Enumerate all open ports and exposed banners visible from the internet (`ss -tulpn`).
- Check if the same source IP appears in later attack stages (Initial Access / Credential Access).

## Hardening
- Minimize attack surface: close unused ports and restrict SSH (port 22) via VPN or IP allowlist.
- Use connection rate limiting (`ufw limit ssh`).
