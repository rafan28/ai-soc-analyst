# MITRE T1078 — Valid Accounts (Compromise & Impossible Travel)

**Tactic:** Initial Access / Defense Evasion
**Log indicators:** Successful login immediately after repeated failed attempts from the same IP, or logins for the same account from geographically impossible locations / rapid distinct IPs.

## Containment
- Treat the account as compromised: lock the account (`usermod -L <user>`) or force an immediate password/key rotation.
- Terminate active SSH sessions for the user (`pkill -KILL -u <user>`).

## Investigation
- Review `last -a`, `lastb`, and `/var/log/auth.log` for all commands and privilege transitions after the login timestamp.
- Verify source IP reputation and whether the user was on a VPN or corporate bastion.

## Hardening
- Enforce MFA on privileged and remote accounts.
- Alert on anomalous login locations, off-hours access, and impossible travel.
