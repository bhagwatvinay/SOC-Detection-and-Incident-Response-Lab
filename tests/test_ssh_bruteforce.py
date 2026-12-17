
import unittest

from src.detection.rules.ssh_bruteforce import (
    SSHBruteForceRule
)


class TestSSHBruteForceRule(unittest.TestCase):

    def setUp(self):
        self.rule = SSHBruteForceRule(
            threshold=4,
            window_seconds=300
        )

    def make_event(
        self,
        event_id,
        timestamp,
        source_ip="203.0.113.50",
        outcome="failure",
        username="analyst",
        process="sshd",
        event_type="authentication"
    ):

        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "hostname": "kali-soc-lab",
            "process": process,
            "pid": 1200 + event_id,
            "event_type": event_type,
            "action": "login",
            "outcome": outcome,
            "username": username,
            "source_ip": source_ip,
            "source_port": 50000 + event_id,
        }

    def test_detects_ssh_brute_force(self):

        events = [
            self.make_event(4, "2026-12-15T09:03:30"),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(1, "2026-12-15T09:02:00"),
            self.make_event(3, "2026-12-15T09:03:00"),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(len(findings), 1)

        finding = findings[0]

        self.assertEqual(finding.rule_id, "DET-001")
        self.assertEqual(finding.severity, "high")

        self.assertEqual(
            finding.source_ip,
            "203.0.113.50"
        )

        self.assertEqual(
            finding.evidence_event_ids,
            (1, 2, 3, 4)
        )

        self.assertEqual(
            finding.first_seen,
            "2026-12-15T09:02:00"
        )

        self.assertEqual(
            finding.last_seen,
            "2026-12-15T09:03:30"
        )

    def test_below_threshold_no_detection(self):

        events = [
            self.make_event(1, "2026-12-15T09:02:00"),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(3, "2026-12-15T09:03:00"),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_different_ips_not_aggregated(self):

        events = [
            self.make_event(
                1, "2026-12-15T09:02:00",
                source_ip="203.0.113.50"
            ),
            self.make_event(
                2, "2026-12-15T09:02:30",
                source_ip="203.0.113.50"
            ),
            self.make_event(
                3, "2026-12-15T09:02:00",
                source_ip="198.51.100.25"
            ),
            self.make_event(
                4, "2026-12-15T09:02:30",
                source_ip="198.51.100.25"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_failures_outside_window_not_aggregated(self):

        events = [
            self.make_event(1, "2026-12-15T09:00:00"),
            self.make_event(2, "2026-12-15T09:01:00"),
            self.make_event(3, "2026-12-15T09:02:00"),
            self.make_event(4, "2026-12-15T09:06:00"),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_successful_and_non_ssh_events_ignored(self):

        events = [
            self.make_event(1, "2026-12-15T09:02:00"),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(
                3,
                "2026-12-15T09:03:00",
                outcome="success"
            ),
            self.make_event(
                4,
                "2026-12-15T09:03:30",
                process="sudo"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_overlapping_windows_merged(self):

        events = [
            self.make_event(1, "2026-12-15T09:02:00"),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(3, "2026-12-15T09:03:00"),
            self.make_event(4, "2026-12-15T09:03:30"),
            self.make_event(5, "2026-12-15T09:04:00"),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(len(findings), 1)

        self.assertEqual(
            findings[0].evidence_event_ids,
            (1, 2, 3, 4, 5)
        )

    def test_multiple_usernames_marked_ambiguous(self):

        events = [
            self.make_event(
                1, "2026-12-15T09:02:00",
                username="analyst"
            ),
            self.make_event(
                2, "2026-12-15T09:02:30",
                username="admin"
            ),
            self.make_event(
                3, "2026-12-15T09:03:00",
                username="root"
            ),
            self.make_event(
                4, "2026-12-15T09:03:30",
                username="guest"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(len(findings), 1)
        self.assertIsNone(findings[0].username)

    def test_invalid_timestamp_rejected(self):

        events = [
            self.make_event(1, "invalid-timestamp")
        ]

        with self.assertRaises(ValueError):
            self.rule.detect(events)

    def test_invalid_configuration_rejected(self):

        with self.assertRaises(ValueError):
            SSHBruteForceRule(threshold=1)

        with self.assertRaises(ValueError):
            SSHBruteForceRule(window_seconds=0)


if __name__ == "__main__":
    unittest.main()
