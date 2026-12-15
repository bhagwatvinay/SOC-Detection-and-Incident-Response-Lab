
import unittest
from pathlib import Path

from src.ingestion.parser import (
    LogParseError,
    parse_log_line,
    parse_log_file,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class TestAuthenticationParser(unittest.TestCase):

    def test_successful_login(self):
        line = (
            "Dec 15 09:00:00 kali-soc-lab "
            "sshd[1200]: Accepted password for analyst "
            "from 192.0.2.10 port 50122 ssh2"
        )

        event = parse_log_line(line, year=2026)

        self.assertEqual(event["event_type"], "authentication")
        self.assertEqual(event["action"], "login")
        self.assertEqual(event["outcome"], "success")
        self.assertEqual(event["username"], "analyst")
        self.assertEqual(event["source_ip"], "192.0.2.10")
        self.assertEqual(event["source_port"], 50122)
        self.assertEqual(event["auth_method"], "password")
        self.assertNotIn("method", event)

    def test_failed_login(self):
        line = (
            "Dec 15 09:02:00 kali-soc-lab "
            "sshd[1201]: Failed password for analyst "
            "from 203.0.113.50 port 51001 ssh2"
        )

        event = parse_log_line(line, year=2026)

        self.assertEqual(event["event_type"], "authentication")
        self.assertEqual(event["outcome"], "failure")
        self.assertEqual(event["username"], "analyst")
        self.assertEqual(event["source_ip"], "203.0.113.50")
        self.assertEqual(event["auth_method"], "password")

    def test_failed_login_for_invalid_user(self):
        line = (
            "Dec 15 09:05:05 kali-soc-lab "
            "sshd[1206]: Failed password for invalid user admin "
            "from 198.51.100.25 port 52001 ssh2"
        )

        event = parse_log_line(line, year=2026)

        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["outcome"], "failure")
        self.assertEqual(event["auth_method"], "password")

    def test_invalid_user_event(self):
        line = (
            "Dec 15 09:05:00 kali-soc-lab "
            "sshd[1206]: Invalid user admin "
            "from 198.51.100.25 port 52001"
        )

        event = parse_log_line(line, year=2026)

        self.assertEqual(event["event_type"], "account_activity")
        self.assertEqual(event["action"], "invalid_user")
        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["outcome"], "failure")

    def test_session_event(self):
        line = (
            "Dec 15 09:06:00 kali-soc-lab "
            "sshd[1208]: pam_unix(sshd:session): "
            "session opened for user analyst(uid=1000) by (uid=0)"
        )

        event = parse_log_line(line, year=2026)

        self.assertEqual(event["event_type"], "session")
        self.assertEqual(event["action"], "session_open")
        self.assertEqual(event["username"], "analyst")

    def test_session_closed(self):
        line = (
            "Dec 15 09:06:40 kali-soc-lab "
            "sshd[1208]: pam_unix(sshd:session): "
            "session closed for user analyst"
        )

        event = parse_log_line(line, year=2026)

        self.assertEqual(event["event_type"], "session")
        self.assertEqual(event["action"], "session_close")
        self.assertEqual(event["username"], "analyst")

    def test_sudo_event(self):
        line = (
            "Dec 15 09:06:10 kali-soc-lab "
            "sudo[1210]: analyst : TTY=pts/0 ; "
            "PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/id"
        )

        event = parse_log_line(line, year=2026)

        self.assertEqual(event["event_type"], "privilege_activity")
        self.assertEqual(event["action"], "sudo_command")
        self.assertEqual(event["username"], "analyst")
        self.assertEqual(event["target_user"], "root")
        self.assertEqual(event["command"], "/usr/bin/id")
        self.assertEqual(event["tty"], "pts/0")
        self.assertEqual(event["working_directory"], "/home/analyst")

    def test_malformed_log(self):
        line = "This is not a valid syslog entry"

        with self.assertRaises(LogParseError):
            parse_log_line(line, year=2026)

    def test_complete_dataset(self):
        log_path = PROJECT_ROOT / "data" / "raw" / "auth.log"

        events, errors = parse_log_file(
            log_path,
            year=2026
        )

        self.assertEqual(len(events), 12)
        self.assertEqual(len(errors), 0)

        event_types = [
            event["event_type"] for event in events
        ]

        self.assertEqual(event_types.count("authentication"), 8)
        self.assertEqual(event_types.count("account_activity"), 1)
        self.assertEqual(event_types.count("session"), 2)
        self.assertEqual(event_types.count("privilege_activity"), 1)

        # Verify authentication normalization.
        authentication_events = [
            event for event in events
            if event["event_type"] == "authentication"
        ]

        for event in authentication_events:
            self.assertEqual(event["auth_method"], "password")
            self.assertNotIn("method", event)


if __name__ == "__main__":
    unittest.main()
