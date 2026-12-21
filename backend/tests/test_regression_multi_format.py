from fastapi.testclient import TestClient

from backend.api.main import app
from backend.parsers.linux_auth_parser import parse_linux_auth_lines

client = TestClient(app)


def test_rhel_pam_ftp_kerberos_console_regression(monkeypatch):
    """
    Multi-protocol regression covering RHEL/CentOS-style logs:
      - Embedded year inference (2005 from ftpd lines, NOT assumed 2026)
      - sshd(pam_unix) failures + source-unknown 'session opened' logins & bursts
      - Isolated session duration calculation (5m 31s)
      - Routine su(pam_unix) cron sessions excluded from compromise verdict
      - ftpd connection flood (noting login outcomes are absent)
      - klogind Kerberos auth failures (included in IOCs)
      - ROOT LOGIN ON tty2 console login
      - syslogd restart & kernel boot operational notes
      - Hostnames separated from numeric IPv4 block list
    """
    monkeypatch.setenv("LLM_PROVIDER", "none")

    lines = [
        # Embedded year inside ftpd line + 6 connections in 1 second (FTP flood)
        *[
            f"Jun 17 07:07:00 combo ftpd[{1000 + i}]: connection from 203.101.45.59 (host.example.com) at Fri Jun 17 07:07:00 2005"
            for i in range(6)
        ],
        # SSH PAM failures from numeric IP + hostname
        *[
            f"Jun 15 02:04:59 combo sshd(pam_unix)[{2000 + i}]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=150.183.249.110  user=root"
            for i in range(6)
        ],
        *[
            f"Jun 22 03:17:26 combo sshd(pam_unix)[{2100 + i}]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=n219076184117.netvigator.com  user=root"
            for i in range(6)
        ],
        *[
            f"Jul  8 20:14:55 combo sshd(pam_unix)[{2200 + i}]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=212.0.132.20  user=test"
            for i in range(4)
        ],
        # Isolated sshd PAM session for 'test' (5m 31s duration)
        "Jun 17 20:29:26 combo sshd(pam_unix)[30631]: session opened for user test by (uid=509)",
        "Jun 17 20:34:57 combo sshd(pam_unix)[30631]: session closed for user test",
        # Rapid-fire burst of 4 sshd PAM sessions for 'test' in same second
        *[
            f"Jun 30 22:16:32 combo sshd(pam_unix)[{3100 + i}]: session opened for user test by (uid=509)"
            for i in range(4)
        ],
        *[
            f"Jun 30 22:16:32 combo sshd(pam_unix)[{3100 + i}]: session closed for user test"
            for i in range(4)
        ],
        # Routine su(pam_unix) cron sessions (must NOT pollute verdict)
        "Jun 15 04:06:18 combo su(pam_unix)[21416]: session opened for user cyrus by (uid=0)",
        "Jun 15 04:06:19 combo su(pam_unix)[21416]: session closed for user cyrus",
        # Kerberos klogind failure burst
        *[
            f"Jun 30 20:53:04 combo klogind[{4000 + i}]: Authentication failed from 163.27.187.39 (163.27.187.39): Permission denied in replay cache code"
            for i in range(5)
        ],
        # Console root login + syslogd restart + kernel boot
        "Jul  7 08:06:15 combo  -- root[2421]: ROOT LOGIN ON tty2",
        "Jun 19 04:09:11 combo syslogd 1.4.1: restart.",
        "Jul 27 14:41:57 combo kernel: Linux version 2.6.5-1.358",
    ]

    resp = client.post("/analyze", files={"file": ("rhel_test.log", "\n".join(lines).encode("utf-8"), "text/plain")})
    assert resp.status_code == 200
    data = resp.json()
    report = data["ai_report"]
    names = {t["threat"] for t in data["threats"]}

    # Year inferred as 2005 (NOT 2026!)
    assert "year `2005` inferred" in report
    assert "2005-06-15" in report

    # Honest verdict: must NOT say "No successful login observed"
    assert "No successful login observed" not in report
    assert "5 successful sshd PAM login session(s) observed" in report
    assert "source IP NOT logged" in report
    assert "cyrus" not in report.split("## Executive Summary")[1].split("##")[0]

    # Multi-protocol detections
    assert "Suspicious Session Burst" in names
    assert "Unverified Successful Login" in names
    assert "FTP Connection Flood" in names
    assert "Kerberos Auth Failure Burst" in names
    assert "Root Console Login" in names
    assert "163.27.187.39" in report
    assert "duration: 5m 31s" in report

    # Firewall block list separates numeric IPs from DNS hostnames
    assert "**Block Immediately (Numeric IPs):**" in report
    assert "**Resolve Before Blocking (DNS Hostnames):**" in report
    block_line = next(l for l in report.splitlines() if "Block Immediately (Numeric IPs):" in l)
    assert "n219076184117.netvigator.com" not in block_line

    # Operational notes mention routine su, syslogd restarts, kernel boot
    assert "Routine Local `su` Sessions" in report
    assert "`syslogd` Restarts:" in report
    assert "Kernel Boot Events:" in report


def test_openssh_accepted_does_not_double_count_pam_session():
    lines = [
        "Dec 10 09:32:20 LabSZ sshd[24501]: Accepted password for fztu from 119.137.62.142 port 49567 ssh2",
        "Dec 10 09:32:20 LabSZ sshd[24501]: pam_unix(sshd:session): session opened for user fztu by (uid=0)",
        "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=173.234.31.186",
        "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2",
    ]
    events = parse_linux_auth_lines(lines, default_year=2026)
    successes = [e for e in events if e["event"] == "successful_login"]
    failures = [e for e in events if e["event"] == "failed_login"]
    # Must be exactly 1 login AND 1 failure (no PAM + OpenSSH double-counting!)
    assert len(successes) == 1
    assert successes[0]["ip"] == "119.137.62.142"
    assert len(failures) == 1
    assert failures[0]["ip"] == "173.234.31.186"
