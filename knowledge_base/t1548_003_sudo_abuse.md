# MITRE T1548.003 — Abuse Elevation Control Mechanism: Sudo and Su

**Tactic:** Privilege Escalation
**Log indicators:** `pam_unix(sudo:auth): authentication failure`, `not in the sudoers file`, `pam_unix(su:auth): authentication failure`, `Successful su for root by <non-root>`.

## Containment
- Revoke unauthorized sudo privileges and review `/etc/sudoers` and `/etc/sudoers.d/*`.
- If root escalation succeeded from a compromised session, isolate the host from the network immediately.

## Investigation
- Audit all commands executed via `sudo` (`grep sudo /var/log/auth.log`) and check for spawned shells (`/bin/su`, `/bin/bash`, `/bin/sh`).
- Inspect recently created users or UID-0 accounts (`awk -F: '$3 == 0 {print $1}' /etc/passwd`).

## Hardening
- Follow least privilege: grant explicit command paths instead of `ALL=(ALL) ALL`.
- Require re-authentication for sudo and remove `NOPASSWD` rules where unnecessary.
