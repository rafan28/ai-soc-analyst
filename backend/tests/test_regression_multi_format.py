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


def test_host_context_admin_baseline_chpasswd_empty_user_and_campaigns(monkeypatch):
    """
    Regression test covering context-awareness and false-positive elimination:
      - chpasswd '/etc/passwd' missing-user script bug does NOT trigger Web Application Exploit
      - Empty username in 'Invalid user  from ...' / 'Failed password for invalid user  from ...'
        never creates a fake user named 'invalid user'
      - Public-key admin IP (+ minor typos + sudo) is excluded from attacker IOCs / compromise
      - On-host useradd + sudo script correlates with logins on newly created accounts to produce
        a calibrated 'POSSIBLE COMPROMISE (Needs Verification)' verdict instead of overconfident compromise
      - Campaign totals count all raw failed attempts including <3 sources & spray sources
      - Temporal correlation does not link pre-compromise sudo to a later attacker IP
    """
    monkeypatch.setenv("LLM_PROVIDER", "none")

    lines = [
        # Pre-compromise admin setup + publickey logins + sudo (Mar 27)
        *[
            f"Mar 27 13:0{i}:10 test-host sshd[{100 + i}]: Accepted publickey for ubuntu from 85.245.107.41 port {40000 + i} ssh2"
            for i in range(6)
        ],
        "Mar 27 13:10:00 test-host sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/apt-get install filebeat",
        "Mar 27 16:16:42 test-host sudo:   ubuntu : TTY=pts/0 ; PWD=/etc/filebeat ; USER=root ; COMMAND=/bin/su",
        # Admin minor failure on test account (must remain excluded due to 6 publickey logins vs 3 failures)
        *[
            f"Mar 29 10:30:0{i} test-host sshd[{150 + i}]: Failed password for elastic_user_0 from 85.245.107.41 port {41000 + i} ssh2"
            for i in range(3)
        ],
        # Benign chpasswd script bug referencing /etc/passwd (must NOT become T1190 Web Application Exploit)
        *[
            f'Mar 29 10:32:5{i} test-host chpasswd[{200 + i}]: pam_unix(chpasswd:chauthtok): user "elastic_user_$login_count" does not exist in /etc/passwd'
            for i in range(5)
        ],
        # Admin runs user creation script -> useradd creates elastic_user_0
        "Mar 29 10:36:43 test-host sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu/misc_scripts ; USER=root ; COMMAND=./create_n_users.sh",
        "Mar 29 10:36:43 test-host useradd[750]: new user: name=elastic_user_0, UID=1001, GID=1001, home=/home/elastic_user_0, shell=/bin/bash",
        # External IP brute forces elastic_user_0 then logs in with password
        *[
            f"Mar 29 14:15:0{i} test-host sshd[{300 + i}]: Failed password for elastic_user_0 from 24.151.103.17 port {50000 + i} ssh2"
            for i in range(5)
        ],
        "Mar 29 14:16:10 test-host sshd[310]: Accepted password for elastic_user_0 from 24.151.103.17 port 50010 ssh2",
        # Empty username attempts (must NOT create user "invalid user")
        *[
            line
            for i in range(4)
            for line in (
                f"Apr  6 20:48:2{i} test-host sshd[{400 + i}]: Invalid user  from 34.204.227.175",
                f"Apr  6 20:48:2{i} test-host sshd[{400 + i}]: Failed password for invalid user  from 34.204.227.175 port {19070 + i} ssh2",
            )
        ],
        # Distributed 'root' campaign: two >=3 IPs + one <3-attempt IP = 3 sources, 9 total attempts
        *[
            f"Apr  6 21:00:0{i} test-host sshd[{500 + i}]: Failed password for root from 49.4.143.105 port {51000 + i} ssh2"
            for i in range(4)
        ],
        *[
            f"Apr  6 21:01:0{i} test-host sshd[{510 + i}]: Failed password for root from 201.178.81.113 port {52000 + i} ssh2"
            for i in range(3)
        ],
        *[
            f"Apr  6 21:02:0{i} test-host sshd[{520 + i}]: Failed password for root from 198.51.100.88 port {53000 + i} ssh2"
            for i in range(2)
        ],
    ]

    resp = client.post("/analyze", files={"file": ("elastic_reg.log", "\n".join(lines).encode("utf-8"), "text/plain")})
    assert resp.status_code == 200
    data = resp.json()
    report = data["ai_report"]
    threat_names = {t["threat"] for t in data["threats"]}

    # Zero false-positive Web Exploit / Impossible Travel / Phantom Defense Evasion
    assert "Web Application Exploit" not in threat_names
    assert "Impossible Travel" not in threat_names
    assert "Defense Evasion" not in report

    # Empty username bug is gone from IOCs and threat user fields
    ioc_section = report.split("## Indicators of Compromise")[1].split("##")[0].lower()
    assert "`invalid user`" not in ioc_section
    assert "Empty-Username SSH Attempts" in report

    # Admin IP excluded from attacker threats and IOCs, surfaced in baseline
    assert "85.245.107.41" not in data["summary"]["unique_source_ips"]
    assert "Likely Administrator Baseline" in report
    assert "85.245.107.41" in report

    # Nuanced compromise verdict + host context
    assert "POSSIBLE COMPROMISE (Needs Verification" in report
    assert "./create_n_users.sh" in report
    assert "filebeat" in report
    assert "elastic_user_0" in report

    # Exact event-level campaign aggregation (3 sources, 9 attempts on root)
    assert "3 distinct source(s) independently targeted 'root' with 9 failed attempts" in report

    # Pre-compromise Mar 27 ubuntu sudo is NOT falsely chained into Mar 29 24.151.103.17 INC-001
    inc_24 = next(inc for inc in data["incidents"] if "24.151.103.17" in inc["source_ips"])
    assert "Privilege Escalation" not in inc_24["kill_chain_stages"]
