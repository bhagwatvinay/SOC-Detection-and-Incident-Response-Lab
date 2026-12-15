
from datetime import datetime, timedelta
from pathlib import Path


# Synthetic environment configuration
HOSTNAME = "kali-soc-lab"

# Fixed starting time for reproducible experiments
BASE_TIME = datetime(2026, 12, 15, 9, 0, 0)


# Each event contains:
# (seconds_after_start, process, PID, event_message)

EVENTS = [
    (
        0,
        "sshd",
        1200,
        "Accepted password for analyst from 192.0.2.10 port 50122 ssh2",
    ),
    (
        120,
        "sshd",
        1201,
        "Failed password for analyst from 203.0.113.50 port 51001 ssh2",
    ),
    (
        150,
        "sshd",
        1202,
        "Failed password for analyst from 203.0.113.50 port 51002 ssh2",
    ),
    (
        180,
        "sshd",
        1203,
        "Failed password for analyst from 203.0.113.50 port 51003 ssh2",
    ),
    (
        210,
        "sshd",
        1204,
        "Failed password for analyst from 203.0.113.50 port 51004 ssh2",
    ),
    (
        240,
        "sshd",
        1205,
        "Accepted password for analyst from 203.0.113.50 port 51005 ssh2",
    ),
    (
        300,
        "sshd",
        1206,
        "Invalid user admin from 198.51.100.25 port 52001",
    ),
    (
        305,
        "sshd",
        1206,
        "Failed password for invalid user admin from 198.51.100.25 port 52001 ssh2",
    ),
    (
        335,
        "sshd",
        1207,
        "Failed password for root from 198.51.100.25 port 52002 ssh2",
    ),
    (
        360,
        "sshd",
        1208,
        "pam_unix(sshd:session): session opened for user analyst(uid=1000) by (uid=0)",
    ),
    (
        370,
        "sudo",
        1210,
        "analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/id",
    ),
    (
        400,
        "sshd",
        1208,
        "pam_unix(sshd:session): session closed for user analyst",
    ),
]


def generate_log_lines():
    """Convert synthetic event definitions into syslog-style records."""

    log_lines = []

    for offset, process, pid, message in EVENTS:

        timestamp = BASE_TIME + timedelta(seconds=offset)

        # Syslog-style timestamp, including a space-padded day.
        formatted_time = (
            f"{timestamp:%b} {timestamp.day:2d} "
            f"{timestamp:%H:%M:%S}"
        )

        log_entry = (
            f"{formatted_time} "
            f"{HOSTNAME} "
            f"{process}[{pid}]: "
            f"{message}"
        )

        log_lines.append(log_entry)

    return log_lines


def main():
    """Generate and save the synthetic authentication dataset."""

    project_root = Path(__file__).resolve().parent.parent

    output_file = project_root / "data" / "raw" / "auth.log"

    output_file.parent.mkdir(parents=True, exist_ok=True)

    log_lines = generate_log_lines()

    output_file.write_text(
        "\n".join(log_lines) + "\n",
        encoding="utf-8",
    )

    print(f"Generated {len(log_lines)} synthetic events.")
    print(f"Output file: {output_file.relative_to(project_root)}")


if __name__ == "__main__":
    main()
