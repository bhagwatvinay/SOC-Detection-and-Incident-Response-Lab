
import sqlite3
import tempfile
import unittest

from pathlib import Path

from src.storage.database import insert_events
from src.storage.repository import fetch_events


class TestEventRepository(unittest.TestCase):

    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()

        self.db_path = (
            Path(self.temp_directory.name) / "test.db"
        )

    def tearDown(self):
        self.temp_directory.cleanup()

    def sample_event(self, timestamp, pid, message):

        return {
            "timestamp": timestamp,
            "hostname": "kali-soc-lab",
            "process": "sshd",
            "pid": pid,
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
            "raw_message": message,
        }

    def test_fetch_events(self):

        events_to_insert = [
            self.sample_event(
                "2026-12-15T09:03:00",
                1202,
                "Failed login event 2",
            ),
            self.sample_event(
                "2026-12-15T09:02:00",
                1201,
                "Failed login event 1",
            ),
        ]

        inserted, skipped = insert_events(
            events_to_insert,
            self.db_path,
        )

        self.assertEqual(inserted, 2)
        self.assertEqual(skipped, 0)

        events = fetch_events(self.db_path)

        self.assertEqual(len(events), 2)

        self.assertEqual(
            events[0]["timestamp"],
            "2026-12-15T09:02:00",
        )

        self.assertEqual(
            events[1]["timestamp"],
            "2026-12-15T09:03:00",
        )

        self.assertIn("event_id", events[0])
        self.assertIsInstance(events[0]["event_id"], int)

    def test_missing_database(self):

        missing_path = (
            Path(self.temp_directory.name) / "missing.db"
        )

        with self.assertRaises(FileNotFoundError):
            fetch_events(missing_path)


if __name__ == "__main__":
    unittest.main()
