import os
import re
from datetime import datetime
from typing import Iterable, List, Optional, Tuple

# ISO-8601 style: 2024-06-10 08:15:14 host service[123]: message
ISO_SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

# Classic RFC 3164 syslog: Jun 10 10:00:01 host service[123]: message
CLASSIC_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

# Matches IPv4 or IPv6 addresses
IP_PATTERN = r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,})"

FAILED_PASSWORD_RE = re.compile(
    rf"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>{IP_PATTERN})",
    re.IGNORECASE,
)
INVALID_USER_RE = re.compile(
    rf"Invalid user (?P<user>.+?) from (?P<ip>{IP_PATTERN})(?:\s+port\s+\d+)?",
    re.IGNORECASE,
)
ACCEPTED_LOGIN_RE = re.compile(
    rf"Accepted (?P<method>password|publickey|keyboard-interactive\S*) for (?P<user>\S+) from (?P<ip>{IP_PATTERN})",
    re.IGNORECASE,
)
PREAUTH_CLOSE_RE = re.compile(
    rf"(?:Connection closed|Disconnected) by (?:(?:invalid|authenticating) user \S+ )?(?P<ip>{IP_PATTERN}).*\[preauth\]",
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


def parse_timestamp(raw_ts: str, default_year: Optional[int] = None) -> Tuple[str, str]:
    """
    Normalize ISO-8601 or classic syslog timestamps to ISO-8601 '%Y-%m-%d %H:%M:%S'.
    Returns (normalized_iso_str_or_Unknown, raw_ts).
    """
    if not raw_ts or raw_ts == "Unknown":
        return "Unknown", raw_ts or "Unknown"

    cleaned = raw_ts.strip()

    # Try ISO-8601 variants
    iso_candidate = cleaned.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        return dt.strftime("%Y-%m-%d %H:%M:%S"), cleaned
    except ValueError:
        pass

    # Try classic syslog format (e.g. 'Jun 10 10:00:01')
    year = default_year or int(os.getenv("LOG_DEFAULT_YEAR", str(datetime.now().year)))
    try:
        normalized_ws = re.sub(r"\s+", " ", cleaned)
        dt = datetime.strptime(f"{year} {normalized_ws}", "%Y %b %d %H:%M:%S")
        return dt.strftime("%Y-%m-%d %H:%M:%S"), cleaned
    except ValueError:
        return "Unknown", cleaned


def parse_timestamp_to_dt(timestamp: str) -> Optional[datetime]:
    """Safely parse a normalized or syslog timestamp string into a datetime object."""
    if not timestamp or timestamp == "Unknown":
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(timestamp[:19], fmt)
        except ValueError:
            continue
    norm, _ = parse_timestamp(timestamp)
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
        return "failed_login", m.group("user"), m.group("ip")

    m = ACCEPTED_LOGIN_RE.search(msg)
    if m:
        return "successful_login", m.group("user"), m.group("ip")

    m = INVALID_USER_RE.search(msg)
    if m:
        return "invalid_user", m.group("user"), m.group("ip")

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
    Preserves `message` and `raw_line` for every non-empty line so all detectors can inspect it.
    """
    events: List[dict] = []

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        match = ISO_SYSLOG_RE.match(line) or CLASSIC_SYSLOG_RE.match(line)
        if match:
            timestamp, raw_ts = parse_timestamp(match.group("ts"), default_year=default_year)
            host = match.group("host")
            service = match.group("service")
            message = match.group("msg")
        else:
            timestamp, raw_ts = "Unknown", "Unknown"
            host = "unknown"
            service = "unknown"
            message = line

        event_type, user, ip = _classify_message(service, message)

        events.append({
            "timestamp": timestamp,
            "raw_timestamp": raw_ts,
            "host": host,
            "service": service,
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
