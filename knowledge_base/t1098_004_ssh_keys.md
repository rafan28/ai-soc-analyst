# MITRE T1098.004 — Account Manipulation: SSH Authorized Keys

**Tactic:** Persistence
**Log indicators:** `echo ... >> /root/.ssh/authorized_keys`, `chmod` on `.ssh/authorized_keys`, `tee`/`cp`/`ssh-copy-id` modifying authorized keys.

## Containment
- Inspect `~/.ssh/authorized_keys` across all users (especially `/root/.ssh/authorized_keys`) and remove unrecognized public keys.
- Rotate compromised credentials and invalidate active SSH sessions immediately.

## Investigation
- Check key comments and fingerprints (`ssh-keygen -lf ~/.ssh/authorized_keys`) against approved team inventories.
- Check file modification timestamps and search for additional copies in `/etc/ssh/` or alternate `AuthorizedKeysFile` paths.

## Hardening
- Monitor `~/.ssh/` with `auditd` (`-w /root/.ssh/authorized_keys -p wa -k ssh_keys`).
- Manage authorized SSH keys centrally (e.g., SSH certificates, configuration management).
