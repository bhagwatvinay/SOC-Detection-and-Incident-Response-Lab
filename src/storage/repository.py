
import sqlite3
from pathlib import Path


def fetch_events(db_path):
    """
    Retrieve all normalized events from SQLite.

    Events are returned as dictionaries and ordered
    chronologically, with event_id as a tie-breaker.
    """

    db_path = Path(db_path)

    if not db_path.is_file():
        raise FileNotFoundError(
            f"Database not found: {db_path}"
        )

    connection = sqlite3.connect(str(db_path))
    connection.row_factory = sqlite3.Row

    query = """
        SELECT
            event_id,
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
        FROM events
        ORDER BY timestamp ASC, event_id ASC
    """

    try:
        rows = connection.execute(query).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()
