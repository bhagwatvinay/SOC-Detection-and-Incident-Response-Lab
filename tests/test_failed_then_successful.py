
import unittest

from src.detection.rules.failed_then_successful import (
    FailedThenSuccessfulLoginRule
)


class TestFailedThenSuccessfulLoginRule(unittest.TestCase):

    def setUp(self):
        self.rule = FailedThenSuccessfulLoginRule(
            failure_threshold=4,
            window_seconds=300
        )

    def make_event(
        self,
        event_id,
        timestamp,
        source_ip="203.0.113.50",
        username="analyst",
        outcome="failure",
        process="sshd",
        event_type="authentication",
        action="login",
    ):

        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "hostname": "kali-soc-lab",
            "process": process,
            "pid": 1200 + event_id,
            "event_type": event_type,
            "action": action,
            "outcome": outcome,
            "username": username,
            "source_ip": source_ip,
            "source_port": 50000 + event_id,
        }

    def test_detects_success_after_repeated_failures(self):

        events = [
            self.make_event(
                1, "2026-12-15T09:02:00"
            ),
            self.make_event(
                2, "2026-12-15T09:02:30"
            ),
            self.make_event(
                3, "2026-12-15T09:03:00"
            ),
            self.make_event(
                4, "2026-12-15T09:03:30"
            ),
            self.make_event(
                5,
                "2026-12-15T09:04:00",
                outcome="success"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(len(findings), 1)

        finding = findings[0]

        self.assertEqual(finding.rule_id, "DET-002")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.source_ip, "203.0.113.50")
        self.assertEqual(finding.username, "analyst")

        self.assertEqual(
            finding.evidence_event_ids,
            (1, 2, 3, 4, 5)
        )

        self.assertEqual(
            finding.first_seen,
            "2026-12-15T09:02:00"
        )

        self.assertEqual(
            finding.last_seen,
            "2026-12-15T09:04:00"
        )

    def test_below_failure_threshold(self):

        events = [
            self.make_event(1, "2026-12-15T09:02:00"),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(3, "2026-12-15T09:03:00"),
            self.make_event(
                4,
                "2026-12-15T09:04:00",
                outcome="success"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_different_source_ip_not_correlated(self):

        events = [
            self.make_event(
                1, "2026-12-15T09:02:00"
            ),
            self.make_event(
                2, "2026-12-15T09:02:30"
            ),
            self.make_event(
                3, "2026-12-15T09:03:00"
            ),
            self.make_event(
                4, "2026-12-15T09:03:30"
            ),
            self.make_event(
                5,
                "2026-12-15T09:04:00",
                source_ip="198.51.100.25",
                outcome="success"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_different_username_not_correlated(self):

        events = [
            self.make_event(1, "2026-12-15T09:02:00"),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(3, "2026-12-15T09:03:00"),
            self.make_event(4, "2026-12-15T09:03:30"),
            self.make_event(
                5,
                "2026-12-15T09:04:00",
                username="admin",
                outcome="success"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_failures_outside_window_ignored(self):

        events = [
            self.make_event(1, "2026-12-15T09:04:00"),
            self.make_event(2, "2026-12-15T09:04:30"),
            self.make_event(3, "2026-12-15T09:05:00"),
            self.make_event(4, "2026-12-15T09:05:30"),
            self.make_event(
                5,
                "2026-12-15T09:10:01",
                outcome="success"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_success_before_failures_not_correlated(self):

        events = [
            self.make_event(
                1,
                "2026-12-15T09:02:00",
                outcome="success"
            ),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(3, "2026-12-15T09:03:00"),
            self.make_event(4, "2026-12-15T09:03:30"),
            self.make_event(5, "2026-12-15T09:04:00"),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_failures_without_success_do_not_trigger(self):

        events = [
            self.make_event(1, "2026-12-15T09:02:00"),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(3, "2026-12-15T09:03:00"),
            self.make_event(4, "2026-12-15T09:03:30"),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_non_ssh_events_are_ignored(self):

        events = [
            self.make_event(1, "2026-12-15T09:02:00"),
            self.make_event(2, "2026-12-15T09:02:30"),
            self.make_event(
                3,
                "2026-12-15T09:03:00",
                process="sudo"
            ),
            self.make_event(
                4,
                "2026-12-15T09:03:30",
                event_type="session"
            ),
            self.make_event(
                5,
                "2026-12-15T09:04:00",
                outcome="success"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_invalid_timestamp_rejected(self):

        events = [
            self.make_event(
                1,
                "invalid-timestamp"
            )
        ]

        with self.assertRaises(ValueError):
            self.rule.detect(events)

    def test_invalid_configuration_rejected(self):

        with self.assertRaises(ValueError):
            FailedThenSuccessfulLoginRule(
                failure_threshold=1
            )

        with self.assertRaises(ValueError):
            FailedThenSuccessfulLoginRule(
                window_seconds=0
            )


if __name__ == "__main__":
    unittest.main()
