
import hashlib
import json
import sqlite3

from pathlib import Path


REQUIRED_FIELDS = (
    "timestamp",
    "hostname",
    "process",
    "pid",
    "event_type",
    "raw_message",
)


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_hash TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    hostname TEXT NOT NULL,
    process TEXT NOT NULL,
    pid INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    action TEXT,
    outcome TEXT,
    username TEXT,
    source_ip TEXT,
    source_port INTEGER,
    auth_method TEXT,
    target_user TEXT,
    command TEXT,
    tty TEXT,
    working_directory TEXT,
    raw_message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp
ON events(timestamp);

CREATE INDEX IF NOT EXISTS idx_events_source_ip
ON events(source_ip);

CREATE INDEX IF NOT EXISTS idx_events_type_outcome
ON events(event_type, outcome);
"""


def initialize_database(db_path):
    """Create the SQLite database and required tables."""

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(db_path))

    try:
        connection.executescript(SCHEMA)
        connection.commit()
    finally:
        connection.close()


def validate_event(event, record_number):
    """Check that a normalized event has its required fields."""

    if not isinstance(event, dict):
        raise ValueError(
            f"Record {record_number}: expected a JSON object"
        )

    missing = [
        field for field in REQUIRED_FIELDS
        if field not in event
    ]

    if missing:
        raise ValueError(
            f"Record {record_number}: missing fields {missing}"
        )

    if not isinstance(event["pid"], int) or isinstance(
        event["pid"], bool
    ):
        raise ValueError(
            f"Record {record_number}: PID must be an integer"
        )


def calculate_event_hash(event):
    """Generate a deterministic SHA-256 fingerprint."""

    canonical_event = json.dumps(
        event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(
        canonical_event.encode("utf-8")
    ).hexdigest()


def iter_jsonl_events(file_path):
    """Read JSONL records one at a time."""

    file_path = Path(file_path)

    with file_path.open("r", encoding="utf-8") as input_file:

        for line_number, line in enumerate(input_file, start=1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)

            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid JSON on line {line_number}"
                ) from exc

            yield event


def insert_events(events, db_path):
    """Insert normalized events and skip exact duplicates."""

    initialize_database(db_path)

    inserted = 0
    skipped = 0

    connection = sqlite3.connect(str(db_path))

    insert_query = """
    INSERT INTO events (
        event_hash,
        timestamp,
        hostname,
        process,
        pid,
        event_type,
        action,
        outcome,
        username,
        source_ip,
        source_port,
        auth_method,
        target_user,
        command,
        tty,
        working_directory,
        raw_message
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(event_hash) DO NOTHING
    """

    try:
        # All records are committed together.
        # An exception rolls back the transaction.
        with connection:

            for record_number, event in enumerate(
                events, start=1
            ):

                validate_event(event, record_number)

                event_hash = calculate_event_hash(event)

                values = (
                    event_hash,
                    event["timestamp"],
                    event["hostname"],
                    event["process"],
                    event["pid"],
                    event["event_type"],
                    event.get("action"),
                    event.get("outcome"),
                    event.get("username"),
                    event.get("source_ip"),
                    event.get("source_port"),
                    event.get("auth_method"),
                    event.get("target_user"),
                    event.get("command"),
                    event.get("tty"),
                    event.get("working_directory"),
                    event["raw_message"],
                )

                cursor = connection.execute(
                    insert_query, values
                )

                if cursor.rowcount == 1:
                    inserted += 1
                else:
                    skipped += 1

    finally:
        connection.close()

    return inserted, skipped


def load_jsonl_events(jsonl_path, db_path):
    """Load a JSONL file into the SQLite database."""

    events = iter_jsonl_events(jsonl_path)

    return insert_events(events, db_path)
