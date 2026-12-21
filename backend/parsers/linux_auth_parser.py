import ipaddress
import os
import re
from datetime import datetime
from typing import Iterable, List, Optional, Tuple

# ISO-8601 style: 2024-06-10 08:15:14 host service[123]: message
ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<host>\S+)\s+(?P<service>[\w./()-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

# Classic RFC 3164 syslog (supports optional "--", versioned services like "syslogd 1.4.1", and PAM parens)
CLASSIC_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>\S+)(?:\s+--)?\s+(?P<service>[\w./()-]+(?:\s+\d+\.\d+(?:\.\d+)?)?)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

# rsyslog compression: "message repeated 5 times: [ Failed password for root from ... ]"
REPEATED_MSG_RE = re.compile(
    r"^message repeated\s+(?P<count>\d+)\s+times?:\s*\[\s*(?P<inner>.+?)\s*\]$",
    re.IGNORECASE,
)

# Safe embedded 4-digit year patterns (e.g. ftpd "at Fri Jun 17 07:07:00 2005" or ISO dates)
EMBEDDED_CTIME_YEAR_RE = re.compile(
    r"\b[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<year>19\d{2}|20\d{2})\b"
)
EMBEDDED_ISO_YEAR_RE = re.compile(r"\b(?P<year>19\d{2}|20\d{2})-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}\b")

# Matches IPv4 or IPv6 addresses
IP_PATTERN = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,})"

# OpenSSH / SSH auth patterns (allow leading/repeated spaces and empty invalid-user names)
FAILED_PASSWORD_RE = re.compile(
    rf"Failed password for\s+(?:invalid user(?:\s+(?P<inv_user>.*?))?\s+from|(?P<user>.+?)\s+from)\s+(?P<ip>{IP_PATTERN})",
    re.IGNORECASE,
)
INVALID_USER_RE = re.compile(
    rf"Invalid user(?:\s+(?P<user>.*?))?\s+from\s+(?P<ip>{IP_PATTERN})(?:\s+port\s+\d+)?",
    re.IGNORECASE,
)
ACCEPTED_LOGIN_RE = re.compile(
    rf"Accepted\s+(?P<method>password|publickey|keyboard-interactive\S*)\s+for\s+(?P<user>.+?)\s+from\s+(?P<ip>{IP_PATTERN})",
    re.IGNORECASE,
)
PREAUTH_CLOSE_RE = re.compile(
    rf"(?:Connection closed|Disconnected) by (?:(?:invalid|authenticating) user\s+.+?\s+)?(?P<ip>{IP_PATTERN}).*\[preauth\]",
    re.IGNORECASE,
)

# PAM authentication failures (RHEL/CentOS/Debian)
PAM_AUTH_FAIL_RE = re.compile(
    r"authentication failure;.*rhost=(?P<rhost>\S+)(?:\s+user=(?P<user>\S+))?",
    re.IGNORECASE,
)
PAM_SESSION_OPEN_RE = re.compile(
    r"session opened for user\s+(?P<user>[\w.-]+)(?:\s+by\s+(?P<by>[\w.-]*)\(uid=(?P<uid>\d+)\))?",
    re.IGNORECASE,
)
PAM_SESSION_CLOSE_RE = re.compile(
    r"session closed for user\s+(?P<user>[\w.-]+)",
    re.IGNORECASE,
)

# FTP (wu-ftpd, vsftpd, proftpd)
FTPD_CONN_RE = re.compile(
    r"connection from\s+(?P<src>\S+)(?:\s+\((?P<rdns>[^)]*)\))?",
    re.IGNORECASE,
)
VSFTPD_FAIL_RE = re.compile(
    rf"FAIL LOGIN:.*Client\s+\"(?P<ip>{IP_PATTERN})\"",
    re.IGNORECASE,
)
VSFTPD_OK_RE = re.compile(
    rf"\[(?P<user>[^\]]+)\]\s+OK LOGIN:.*Client\s+\"(?P<ip>{IP_PATTERN})\"",
    re.IGNORECASE,
)

# Kerberos (klogind)
KLOGIND_FAIL_RE = re.compile(
    r"Authentication failed from\s+(?P<src>\S+)(?:\s+\((?P<rdns>[^)]*)\))?(?::\s*(?P<reason>.*))?",
    re.IGNORECASE,
)

# Console root login (RHEL/CentOS: "-- root[2421]: ROOT LOGIN ON tty2")
CONSOLE_LOGIN_RE = re.compile(r"ROOT LOGIN ON\s+(?P<tty>\S+)", re.IGNORECASE)

# sudo / su / cron
SUDO_USER_RE = re.compile(
    r"(?:^(?P<direct_actor>[\w.-]+)\s*:\s*.*COMMAND=|sudo:\s*(?P<actor>[\w.-]+)\s*:\s*.*COMMAND=|pam_unix\(sudo:auth\):.*user=(?P<pam_user>[\w.-]+))",
    re.IGNORECASE,
)
SU_EVENT_RE = re.compile(
    r"(?:Successful su for (?P<target>[\w.-]+) by (?P<actor>[\w.-]+)|pam_unix\(su:auth\):.*logname=(?P<logname>[\w.-]+).*user=(?P<su_target>[\w.-]+))",
    re.IGNORECASE,
)
CRON_USER_RE = re.compile(r"^\((?P<user>[\w.-]+)\)\s+(?:CMD|BEGIN EDIT|REPLACE|END EDIT)", re.IGNORECASE)
DISCONNECT_RE = re.compile(rf"Received disconnect from (?P<ip>{IP_PATTERN})", re.IGNORECASE)
USERADD_NEW_USER_RE = re.compile(r"new user:\s*name=(?P<user>[\w.-]+)", re.IGNORECASE)
CHPASSWD_MISSING_USER_RE = re.compile(r'user\s+"(?P<user>[^"]+)"\s+does not exist', re.IGNORECASE)
CHPASSWD_CHANGED_RE = re.compile(r"password changed for\s+(?P<user>[\w.-]+)", re.IGNORECASE)


def is_ip_address(value: Optional[str]) -> bool:
    """Return True if value is a valid IPv4 or IPv6 literal (not a hostname)."""
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _infer_log_year(lines: List[str]) -> Optional[int]:
    """Infer a 4-digit year from embedded log timestamps when syslog headers omit it."""
    counts = {}
    for line in lines:
        m = EMBEDDED_CTIME_YEAR_RE.search(line) or EMBEDDED_ISO_YEAR_RE.search(line)
        if m:
            yr = int(m.group("year"))
            counts[yr] = counts.get(yr, 0) + 1
    if not counts:
        return None
    # Pick the most frequent embedded year
    return max(counts.items(), key=lambda item: item[1])[0]


def parse_timestamp(
    raw_ts: str,
    default_year: Optional[int] = None,
    year_inferred: bool = False,
) -> Tuple[str, str, bool, bool]:
    """
    Normalize ISO-8601 or classic syslog timestamps to '%Y-%m-%d %H:%M:%S'.
    Returns (normalized_iso_str_or_Unknown, raw_ts, year_assumed, year_inferred_from_log).
    """
    if not raw_ts or raw_ts == "Unknown":
        return "Unknown", raw_ts or "Unknown", False, False

    cleaned = raw_ts.strip()

    iso_candidate = cleaned.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        return dt.strftime("%Y-%m-%d %H:%M:%S"), cleaned, False, False
    except ValueError:
        pass

    year = default_year or int(os.getenv("LOG_DEFAULT_YEAR", str(datetime.now().year)))
    try:
        normalized_ws = re.sub(r"\s+", " ", cleaned)
        dt = datetime.strptime(f"{year} {normalized_ws}", "%Y %b %d %H:%M:%S")
        return dt.strftime("%Y-%m-%d %H:%M:%S"), cleaned, (not year_inferred), year_inferred
    except ValueError:
        return "Unknown", cleaned, False, False


def parse_timestamp_to_dt(timestamp: str) -> Optional[datetime]:
    """Safely parse a normalized or syslog timestamp string into a datetime object."""
    if not timestamp or timestamp == "Unknown":
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(timestamp[:19], fmt)
        except ValueError:
            continue
    norm, _, _, _ = parse_timestamp(timestamp)
    if norm == "Unknown":
        return None
    try:
        return datetime.strptime(norm, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _classify_message_detailed(service: str, msg: str) -> Tuple[str, Optional[str], Optional[str], dict]:
    """Extract (event_type, user, ip_or_rhost, metadata) from a syslog message body."""
    svc = service.lower()
    msg_lower = msg.lower()

    # 1. OpenSSH explicit auth lines
    m = FAILED_PASSWORD_RE.search(msg)
    if m:
        raw_user = m.group("inv_user") if m.group("inv_user") is not None else m.group("user")
        clean_user = (raw_user or "").strip()
        extra = {"empty_username": True} if not clean_user else {}
        return "failed_login", (clean_user or None), m.group("ip"), extra

    m = ACCEPTED_LOGIN_RE.search(msg)
    if m:
        method = (m.group("method") or "").strip().lower()
        return "successful_login", m.group("user").strip(), m.group("ip"), {"auth_method": method}

    m = INVALID_USER_RE.search(msg)
    if m:
        clean_user = (m.group("user") or "").strip()
        extra = {"empty_username": True} if not clean_user else {}
        return "invalid_user", (clean_user or None), m.group("ip"), extra

    m = PREAUTH_CLOSE_RE.search(msg)
    if m:
        return "preauth_disconnect", None, m.group("ip"), {}

    # 2. Console root login ("ROOT LOGIN ON tty2")
    m = CONSOLE_LOGIN_RE.search(msg)
    if m:
        return "console_login", "root", None, {}

    # 3. Kerberos (klogind)
    if "klogind" in svc:
        m = KLOGIND_FAIL_RE.search(msg)
        if m:
            return "kerberos_auth_failure", None, m.group("src").strip(), {}
        if "kerberos authentication failed" in msg_lower:
            return "kerberos_event", None, None, {}

    # 4. FTP (wu-ftpd / vsftpd / proftpd)
    if "ftp" in svc:
        m = VSFTPD_FAIL_RE.search(msg)
        if m:
            return "ftp_auth_failure", None, m.group("ip"), {}
        m = VSFTPD_OK_RE.search(msg)
        if m:
            return "successful_login", m.group("user").strip(), m.group("ip"), {"auth_method": "password"}
        m = FTPD_CONN_RE.search(msg)
        if m:
            return "ftp_connection", None, m.group("src").strip(), {}

    # 5. PAM SSH auth failures & sessions (RHEL/CentOS/Fedora/Debian)
    if "sshd" in svc:
        m = PAM_AUTH_FAIL_RE.search(msg)
        if m:
            rhost = m.group("rhost").strip()
            user = m.group("user").strip() if m.group("user") else None
            return "pam_auth_failure", user, rhost, {}
        m = PAM_SESSION_OPEN_RE.search(msg)
        if m:
            return "pam_session_opened", m.group("user").strip(), None, {}
        m = PAM_SESSION_CLOSE_RE.search(msg)
        if m:
            return "pam_session_closed", m.group("user").strip(), None, {}

    m = DISCONNECT_RE.search(msg)
    if m:
        return "disconnect", None, m.group("ip"), {}

    # 6. Local account management (useradd, chpasswd)
    if "useradd" in svc:
        m = USERADD_NEW_USER_RE.search(msg)
        if m:
            return "account_created", m.group("user").strip(), None, {}
        return "account_mgmt", None, None, {}

    if "chpasswd" in svc or "pam_unix(chpasswd" in msg_lower:
        m = CHPASSWD_MISSING_USER_RE.search(msg)
        if m:
            return "account_mgmt_error", m.group("user").strip(), None, {}
        m = CHPASSWD_CHANGED_RE.search(msg)
        if m:
            return "password_changed", m.group("user").strip(), None, {}
        return "account_mgmt", None, None, {}

    # 7. sudo / su
    if "sudo" in svc or msg_lower.startswith("sudo"):
        m = SUDO_USER_RE.search(msg)
        user = (m.group("direct_actor") or m.group("actor") or m.group("pam_user")) if m else None
        if "authentication failure" in msg_lower or "incorrect password" in msg_lower or "not in the sudoers" in msg_lower:
            return "sudo_failure", user, None, {}
        if "COMMAND=" in msg:
            cmd = msg.split("COMMAND=", 1)[1].strip()
            return "sudo_command", user, None, {"command": cmd}
        return "sudo_event", user, None, {}

    if svc.startswith("su") or "pam_unix(su:" in msg_lower:
        m = PAM_SESSION_OPEN_RE.search(msg)
        if m:
            return "su_session_opened", m.group("user").strip(), None, {}
        m = PAM_SESSION_CLOSE_RE.search(msg)
        if m:
            return "su_session_closed", m.group("user").strip(), None, {}
        m = SU_EVENT_RE.search(msg)
        user = None
        if m:
            user = m.group("actor") or m.group("logname") or m.group("target") or m.group("su_target")
        if "authentication failure" in msg_lower:
            return "su_failure", user, None, {}
        if "successful su" in msg_lower:
            return "su_success", user, None, {}
        return "su_event", user, None, {}

    # 8. Cron
    if "crontab" in svc:
        m = CRON_USER_RE.search(msg)
        return "crontab_event", (m.group("user") if m else None), None, {}

    if svc == "cron":
        m = CRON_USER_RE.search(msg)
        if "CMD (" in msg:
            return "cron_command", (m.group("user") if m else None), None, {}
        return "cron_event", (m.group("user") if m else None), None, {}

    # 9. Operational / system events
    if "syslogd" in svc and "restart" in msg_lower:
        return "service_restart", None, None, {}

    if svc == "kernel" and ("linux version" in msg_lower or "klogd" in msg_lower):
        return "kernel_boot", None, None, {}

    return "syslog", None, None, {}


def _classify_message(service: str, msg: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Extract (event_type, user, ip_or_rhost) from a syslog message body."""
    etype, user, src, _ = _classify_message_detailed(service, msg)
    return etype, user, src


def parse_linux_auth_lines(lines: Iterable[str], default_year: Optional[int] = None) -> List[dict]:
    """
    Universal two-pass parser for Linux auth/syslog files (OpenSSH, PAM, RHEL/CentOS,
    Ubuntu/Debian, FTP, Kerberos klogind, sudo/su, cron, console login, syslogd, kernel).
    - Pass 1 infers an embedded 4-digit year from the log if syslog headers omit it.
    - Pass 2 parses and expands rsyslog 'message repeated N times' lines, preserving PID,
      message, raw_line, source_is_ip, year_assumed, and year_inferred.
    """
    raw_lines = [line.strip() for line in lines if line and line.strip()]
    if not raw_lines:
        return []

    inferred_year = None
    year_inferred = False
    if default_year is None:
        inferred_year = _infer_log_year(raw_lines)
        year_inferred = inferred_year is not None
    effective_year = default_year if default_year is not None else inferred_year

    events: List[dict] = []
    accepted_pids = set()
    failed_pw_pids = set()

    for line in raw_lines:
        match = ISO_SYSLOG_RE.match(line) or CLASSIC_SYSLOG_RE.match(line)
        if match:
            timestamp, raw_ts, year_assumed, inferred_flag = parse_timestamp(
                match.group("ts"),
                default_year=effective_year,
                year_inferred=year_inferred if default_year is None else False,
            )
            host = match.group("host")
            service = match.group("service").strip()
            pid = match.group("pid")
            message = match.group("msg")
        else:
            timestamp, raw_ts, year_assumed, inferred_flag = "Unknown", "Unknown", False, False
            host = "unknown"
            service = "unknown"
            pid = None
            message = line

        repeat_match = REPEATED_MSG_RE.match(message)
        if repeat_match:
            repeat_count = min(max(int(repeat_match.group("count")), 1), 10_000)
            inner_msg = repeat_match.group("inner")
            event_type, user, src, extra = _classify_message_detailed(service, inner_msg)
            if event_type == "successful_login" and pid:
                accepted_pids.add((host, str(pid)))
            elif event_type == "failed_login" and pid:
                failed_pw_pids.add((host, str(pid)))
            for _ in range(repeat_count):
                events.append({
                    "timestamp": timestamp,
                    "raw_timestamp": raw_ts,
                    "year_assumed": year_assumed,
                    "year_inferred": inferred_flag,
                    "host": host,
                    "service": service,
                    "pid": pid,
                    "event": event_type,
                    "user": user,
                    "ip": src,
                    "source_is_ip": is_ip_address(src) if src else None,
                    "message": inner_msg,
                    "raw_line": line,
                    **extra,
                })
            continue

        event_type, user, src, extra = _classify_message_detailed(service, message)

        if event_type == "successful_login" and pid:
            accepted_pids.add((host, str(pid)))
        elif event_type == "failed_login" and pid:
            failed_pw_pids.add((host, str(pid)))

        # Keep raw PAM events and promote in post-pass ONLY when OpenSSH didn't already
        # emit an explicit Accepted / Failed password event for the same (host, pid).
        events.append({
            "timestamp": timestamp,
            "raw_timestamp": raw_ts,
            "year_assumed": year_assumed,
            "year_inferred": inferred_flag,
            "host": host,
            "service": service,
            "pid": pid,
            "event": event_type,
            "user": user,
            "ip": src,
            "source_is_ip": is_ip_address(src) if src else None,
            "message": message,
            "raw_line": line,
            **extra,
        })

    # Post-pass: promote standalone PAM events (RHEL/CentOS logs lacking OpenSSH lines)
    # without ever double-counting Ubuntu/Debian logs that emit BOTH PAM + OpenSSH lines.
    for ev in events:
        pid = ev.get("pid")
        pid_key = (ev["host"], str(pid)) if pid else None
        if ev["event"] == "pam_session_opened":
            if pid_key and pid_key in accepted_pids:
                continue
            ev["event"] = "successful_login"
            ev["auth_source"] = "pam_session"
        elif ev["event"] == "pam_auth_failure":
            if pid_key and pid_key in failed_pw_pids:
                continue
            ev["event"] = "failed_login"
            ev["auth_source"] = "pam_auth_fail"

    return events


def parse_linux_auth_log(filepath: str, default_year: Optional[int] = None) -> List[dict]:
    """Parse a Linux auth log file from disk."""
    with open(filepath, "r", encoding="utf-8", errors="replace") as file:
        return parse_linux_auth_lines(file, default_year=default_year)
