
import re
from datetime import datetime
from pathlib import Path


class LogParseError(Exception):
    """Raised when a raw log record cannot be parsed."""


# Extract the common syslog header.
HEADER_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<hostname>\S+)"
    r"\s+(?P<process>[^\[\s]+)\[(?P<pid>\d+)\]:\s*"
    r"(?P<message>.*)$"
)


# Successful authentication.
ACCEPTED_PATTERN = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<username>\S+)"
    r" from (?P<source_ip>\S+) port (?P<source_port>\d+)"
)

# Failed authentication.
FAILED_PATTERN = re.compile(
    r"^Failed (?P<method>\S+) for "
    r"(?:invalid user )?(?P<username>\S+)"
    r" from (?P<source_ip>\S+) port (?P<source_port>\d+)"
)

# Invalid user activity.
INVALID_USER_PATTERN = re.compile(
    r"^Invalid user (?P<username>\S+)"
    r" from (?P<source_ip>\S+) port (?P<source_port>\d+)"
)

# SSH session events.
SESSION_PATTERN = re.compile(
    r"^pam_unix\(sshd:session\): session "
    r"(?P<state>opened|closed) for user (?P<username>[^\s(]+)"
)

# Sudo activity.
SUDO_PATTERN = re.compile(
    r"^(?P<username>\S+)\s*:\s*"
    r"TTY=(?P<tty>[^;]+)\s*;\s*"
    r"PWD=(?P<pwd>[^;]+)\s*;\s*"
    r"USER=(?P<target_user>[^;]+)\s*;\s*"
    r"COMMAND=(?P<command>.+)$"
)


def classify_message(message, event):
    """Classify a log message and extract event-specific fields."""

    match = ACCEPTED_PATTERN.match(message)

    if match:
        fields = match.groupdict()

        event["auth_method"] = fields["method"]
        event["username"] = fields["username"]
        event["source_ip"] = fields["source_ip"]
        event["source_port"] = int(fields["source_port"])

        event["event_type"] = "authentication"
        event["action"] = "login"
        event["outcome"] = "success"

        return event

    match = FAILED_PATTERN.match(message)

    if match:
        fields = match.groupdict()

        event["auth_method"] = fields["method"]
        event["username"] = fields["username"]
        event["source_ip"] = fields["source_ip"]
        event["source_port"] = int(fields["source_port"])

        event["event_type"] = "authentication"
        event["action"] = "login"
        event["outcome"] = "failure"

        return event

    match = INVALID_USER_PATTERN.match(message)

    if match:
        fields = match.groupdict()

        event["username"] = fields["username"]
        event["source_ip"] = fields["source_ip"]
        event["source_port"] = int(fields["source_port"])

        event["event_type"] = "account_activity"
        event["action"] = "invalid_user"
        event["outcome"] = "failure"

        return event

    match = SESSION_PATTERN.match(message)

    if match:
        fields = match.groupdict()

        state = fields["state"]

        event["username"] = fields["username"]
        event["event_type"] = "session"

        if state == "opened":
            event["action"] = "session_open"
        else:
            event["action"] = "session_close"

        return event

    match = SUDO_PATTERN.match(message)

    if match:
        fields = match.groupdict()

        event["username"] = fields["username"]
        event["target_user"] = fields["target_user"].strip()
        event["command"] = fields["command"].strip()
        event["tty"] = fields["tty"].strip()
        event["working_directory"] = fields["pwd"].strip()

        event["event_type"] = "privilege_activity"
        event["action"] = "sudo_command"

        return event

    # Retain valid but currently unrecognized messages.
    return event


def parse_log_line(line, year):
    """Parse one syslog record into a normalized event."""

    line = line.rstrip("\r\n")

    match = HEADER_PATTERN.match(line)

    if not match:
        raise LogParseError("Invalid or unsupported syslog header")

    fields = match.groupdict()

    try:
        timestamp = datetime.strptime(
            f"{year} {fields['timestamp']}",
            "%Y %b %d %H:%M:%S"
        )

    except ValueError as exc:
        raise LogParseError(
            f"Invalid timestamp: {fields['timestamp']}"
        ) from exc

    event = {
        "timestamp": timestamp.isoformat(timespec="seconds"),
        "hostname": fields["hostname"],
        "process": fields["process"],
        "pid": int(fields["pid"]),
        "event_type": "unknown",
        "action": None,
        "outcome": None,
        "username": None,
        "source_ip": None,
        "source_port": None,
        "auth_method": None,
        "target_user": None,
        "command": None,
        "tty": None,
        "working_directory": None,
        "raw_message": fields["message"],
    }

    return classify_message(fields["message"], event)


def parse_log_file(file_path, year):
    """Read a log file and return parsed events and errors."""

    events = []
    errors = []

    file_path = Path(file_path)

    with file_path.open("r", encoding="utf-8") as log_file:

        for line_number, line in enumerate(log_file, start=1):

            if not line.strip():
                continue

            try:
                event = parse_log_line(line, year=year)
                events.append(event)

            except LogParseError as exc:
                errors.append({
                    "line_number": line_number,
                    "raw_line": line.rstrip("\r\n"),
                    "error": str(exc),
                })

    return events, errors
