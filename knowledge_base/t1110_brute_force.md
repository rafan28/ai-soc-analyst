# MITRE T1110 — Brute Force & Password Spraying

**Tactic:** Credential Access
**Log indicators:** Repeated `Failed password for` or `Invalid user` entries from a single source IP targeting one account (brute force) or multiple accounts (password spraying).

## Containment
- Block offending source IPs immediately at the host firewall or perimeter (`ufw deny from <ip> to any` or `iptables -A INPUT -s <ip> -j DROP`).
- Deploy `fail2ban` with an aggressive SSH jail (`maxretry = 3`, `bantime = 3600`).

## Investigation
- Check whether the attacking IP later logged in successfully (`grep <ip> /var/log/auth.log | grep Accepted`).
- Check targeted usernames for service or root accounts that may have weak passwords.

## Hardening
- Disable password-based SSH authentication (`PasswordAuthentication no`).
- Disable direct root login (`PermitRootLogin no`).
- Require SSH keys + MFA / bastion host for administrative access.
