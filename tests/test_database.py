
import json
import sqlite3
import tempfile
import unittest

from contextlib import closing
from pathlib import Path

from src.storage.database import (
    initialize_database,
    insert_events,
    load_jsonl_events,
)


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_directory.name) / "test.db"

    def tearDown(self):
        self.temp_directory.cleanup()

    def sample_event(self):
        return {
            "timestamp": "2026-12-15T09:02:00",
            "hostname": "kali-soc-lab",
            "process": "sshd",
            "pid": 1201,
            "event_type": "authentication",
            "action": "login",
            "outcome": "failure",
            "username": "analyst",
            "source_ip": "203.0.113.50",
            "source_port": 51001,
            "auth_method": "password",
            "target_user": None,
            "command": None,
            "tty": None,
            "working_directory": None,
            "raw_message": (
                "Failed password for analyst "
                "from 203.0.113.50 port 51001 ssh2"
            ),
        }

    def test_database_initialization(self):
        initialize_database(self.db_path)

        with closing(sqlite3.connect(self.db_path)) as connection:
            result = connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table' AND name = 'events'
                """
            ).fetchone()

        self.assertIsNotNone(result)

    def test_insert_event(self):
        event = self.sample_event()

        inserted, skipped = insert_events(
            [event],
            self.db_path,
        )

        self.assertEqual(inserted, 1)
        self.assertEqual(skipped, 0)

        with closing(sqlite3.connect(self.db_path)) as connection:
            result = connection.execute(
                """
                SELECT username, source_ip, outcome
                FROM events
                """
            ).fetchone()

        self.assertEqual(
            result,
            ("analyst", "203.0.113.50", "failure"),
        )

    def test_duplicate_prevention(self):
        event = self.sample_event()

        inserted, skipped = insert_events(
            [event, event],
            self.db_path,
        )

        self.assertEqual(inserted, 1)
        self.assertEqual(skipped, 1)

        with closing(sqlite3.connect(self.db_path)) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]

        self.assertEqual(count, 1)

    def test_jsonl_loading(self):
        events = [
            self.sample_event(),
            {
                **self.sample_event(),
                "timestamp": "2026-12-15T09:03:00",
                "pid": 1202,
                "source_port": 51002,
                "raw_message": (
                    "Failed password for analyst "
                    "from 203.0.113.50 port 51002 ssh2"
                ),
            },
        ]

        jsonl_path = (
            Path(self.temp_directory.name) / "events.jsonl"
        )

        with jsonl_path.open("w", encoding="utf-8") as output:
            for event in events:
                output.write(json.dumps(event) + "\n")

        inserted, skipped = load_jsonl_events(
            jsonl_path,
            self.db_path,
        )

        self.assertEqual(inserted, 2)
        self.assertEqual(skipped, 0)

    def test_malformed_json_rolls_back_transaction(self):
        jsonl_path = (
            Path(self.temp_directory.name) / "invalid.jsonl"
        )

        event = json.dumps(self.sample_event())

        jsonl_path.write_text(
            event + "\n" + "{invalid json}\n",
            encoding="utf-8",
        )

        with self.assertRaises(ValueError):
            load_jsonl_events(
                jsonl_path,
                self.db_path,
            )

        with closing(sqlite3.connect(self.db_path)) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]

        self.assertEqual(count, 0)


if __name__ == "__main__":
    unittest.main()
