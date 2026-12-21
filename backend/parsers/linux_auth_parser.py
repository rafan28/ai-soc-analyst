import os
import re
from datetime import datetime
from typing import Iterable, List, Optional, Tuple

# ISO-8601 style: 2024-06-10 08:15:14 host service[123]: message
ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

# Classic RFC 3164 syslog: Jun 10 10:00:01 host service[123]: message
CLASSIC_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)

# rsyslog compression: "message repeated 5 times: [ Failed password for root from ... ]"
REPEATED_MSG_RE = re.compile(
    r"^message repeated\s+(?P<count>\d+)\s+times?:\s*\[\s*(?P<inner>.+?)\s*\]$",
    re.IGNORECASE,
)

# Matches IPv4 or IPv6 addresses
IP_PATTERN = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,})"

# Allow leading/repeated spaces in usernames (e.g. "Failed password for invalid user  0101 from ...")
FAILED_PASSWORD_RE = re.compile(
    rf"Failed password for\s+(?P<invalid>invalid user\s+)?(?P<user>.+?)\s+from\s+(?P<ip>{IP_PATTERN})",
    re.IGNORECASE,
)
INVALID_USER_RE = re.compile(
    rf"Invalid user\s+(?P<user>.+?)\s+from\s+(?P<ip>{IP_PATTERN})(?:\s+port\s+\d+)?",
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


def parse_timestamp(raw_ts: str, default_year: Optional[int] = None) -> Tuple[str, str, bool]:
    """
    Normalize ISO-8601 or classic syslog timestamps to '%Y-%m-%d %H:%M:%S'.
    Returns (normalized_iso_str_or_Unknown, raw_ts, year_assumed).
    """
    if not raw_ts or raw_ts == "Unknown":
        return "Unknown", raw_ts or "Unknown", False

    cleaned = raw_ts.strip()

    iso_candidate = cleaned.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        return dt.strftime("%Y-%m-%d %H:%M:%S"), cleaned, False
    except ValueError:
        pass

    year = default_year or int(os.getenv("LOG_DEFAULT_YEAR", str(datetime.now().year)))
    try:
        normalized_ws = re.sub(r"\s+", " ", cleaned)
        dt = datetime.strptime(f"{year} {normalized_ws}", "%Y %b %d %H:%M:%S")
        return dt.strftime("%Y-%m-%d %H:%M:%S"), cleaned, True
    except ValueError:
        return "Unknown", cleaned, False


def parse_timestamp_to_dt(timestamp: str) -> Optional[datetime]:
    """Safely parse a normalized or syslog timestamp string into a datetime object."""
    if not timestamp or timestamp == "Unknown":
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(timestamp[:19], fmt)
        except ValueError:
            continue
    norm, _, _ = parse_timestamp(timestamp)
    if norm == "Unknown":
        return None
    try:
        return datetime.strptime(norm, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _classify_message(service: str, msg: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Extract (event_type, user, ip) from a syslog message body."""
    svc = service.lower()

    m = FAILED_PASSWORD_RE.search(msg)
    if m:
        return "failed_login", m.group("user").strip(), m.group("ip")

    m = ACCEPTED_LOGIN_RE.search(msg)
    if m:
        return "successful_login", m.group("user").strip(), m.group("ip")

    m = INVALID_USER_RE.search(msg)
    if m:
        return "invalid_user", m.group("user").strip(), m.group("ip")

    m = PREAUTH_CLOSE_RE.search(msg)
    if m:
        return "preauth_disconnect", None, m.group("ip")

    m = DISCONNECT_RE.search(msg)
    if m:
        return "disconnect", None, m.group("ip")

    if "sudo" in svc or msg.lower().startswith("sudo"):
        m = SUDO_USER_RE.search(msg)
        user = (m.group("direct_actor") or m.group("actor") or m.group("pam_user")) if m else None
        if "authentication failure" in msg.lower() or "incorrect password" in msg.lower() or "not in the sudoers" in msg.lower():
            return "sudo_failure", user, None
        if "COMMAND=" in msg:
            return "sudo_command", user, None
        return "sudo_event", user, None

    if svc == "su" or "pam_unix(su:" in msg.lower():
        m = SU_EVENT_RE.search(msg)
        user = None
        if m:
            user = m.group("actor") or m.group("logname") or m.group("target") or m.group("su_target")
        if "authentication failure" in msg.lower():
            return "su_failure", user, None
        if "successful su" in msg.lower():
            return "su_success", user, None
        return "su_event", user, None

    if "crontab" in svc:
        m = CRON_USER_RE.search(msg)
        return "crontab_event", (m.group("user") if m else None), None

    if svc == "cron":
        m = CRON_USER_RE.search(msg)
        if "CMD (" in msg:
            return "cron_command", (m.group("user") if m else None), None
        return "cron_event", (m.group("user") if m else None), None

    return "syslog", None, None


def parse_linux_auth_lines(lines: Iterable[str], default_year: Optional[int] = None) -> List[dict]:
    """
    Parse Linux auth/syslog lines into structured event dicts.
    Expands rsyslog 'message repeated N times: [...]' lines and preserves PID, message,
    raw_line, and whether the timestamp year was assumed.
    """
    events: List[dict] = []

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        match = ISO_SYSLOG_RE.match(line) or CLASSIC_SYSLOG_RE.match(line)
        if match:
            timestamp, raw_ts, year_assumed = parse_timestamp(match.group("ts"), default_year=default_year)
            host = match.group("host")
            service = match.group("service")
            pid = match.group("pid")
            message = match.group("msg")
        else:
            timestamp, raw_ts, year_assumed = "Unknown", "Unknown", False
            host = "unknown"
            service = "unknown"
            pid = None
            message = line

        # Expand rsyslog compression lines so repeated failures are accurately counted
        repeat_match = REPEATED_MSG_RE.match(message)
        if repeat_match:
            repeat_count = min(max(int(repeat_match.group("count")), 1), 10_000)
            inner_msg = repeat_match.group("inner")
            event_type, user, ip = _classify_message(service, inner_msg)
            for _ in range(repeat_count):
                events.append({
                    "timestamp": timestamp,
                    "raw_timestamp": raw_ts,
                    "year_assumed": year_assumed,
                    "host": host,
                    "service": service,
                    "pid": pid,
                    "event": event_type,
                    "user": user,
                    "ip": ip,
                    "message": inner_msg,
                    "raw_line": line,
                })
            continue

        event_type, user, ip = _classify_message(service, message)

        events.append({
            "timestamp": timestamp,
            "raw_timestamp": raw_ts,
            "year_assumed": year_assumed,
            "host": host,
            "service": service,
            "pid": pid,
            "event": event_type,
            "user": user,
            "ip": ip,
            "message": message,
            "raw_line": line,
        })

    return events


def parse_linux_auth_log(filepath: str, default_year: Optional[int] = None) -> List[dict]:
    """Parse a Linux auth log file from disk."""
    with open(filepath, "r", encoding="utf-8", errors="replace") as file:
        return parse_linux_auth_lines(file, default_year=default_year)
