
import unittest

from src.detection.rules.account_probing import (
    SSHAccountProbingRule
)


class TestSSHAccountProbingRule(unittest.TestCase):

    def setUp(self):
        self.rule = SSHAccountProbingRule(
            minimum_distinct_users=2,
            window_seconds=300,
            high_risk_usernames=("root",),
        )

    def make_event(
        self,
        event_id,
        timestamp,
        source_ip="198.51.100.25",
        username="admin",
        event_type="authentication",
        action="login",
        outcome="failure",
        process="sshd",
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
            "source_port": 52000 + event_id,
        }

    def test_detects_multiple_account_attempts(self):

        events = [
            self.make_event(
                7,
                "2026-12-15T09:05:00",
                username="admin",
                event_type="account_activity",
                action="invalid_user",
            ),
            self.make_event(
                8,
                "2026-12-15T09:05:05",
                username="admin",
            ),
            self.make_event(
                9,
                "2026-12-15T09:05:35",
                username="root",
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(len(findings), 1)

        finding = findings[0]

        self.assertEqual(finding.rule_id, "DET-003")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(
            finding.source_ip,
            "198.51.100.25"
        )

        self.assertIsNone(finding.username)

        self.assertEqual(
            finding.evidence_event_ids,
            (7, 8, 9)
        )

        self.assertEqual(
            finding.first_seen,
            "2026-12-15T09:05:00"
        )

        self.assertEqual(
            finding.last_seen,
            "2026-12-15T09:05:35"
        )

    def test_repeated_same_username_not_detected(self):

        events = [
            self.make_event(
                1,
                "2026-12-15T09:05:00",
                username="admin",
                event_type="account_activity",
                action="invalid_user",
            ),
            self.make_event(
                2,
                "2026-12-15T09:05:05",
                username="admin",
            ),
            self.make_event(
                3,
                "2026-12-15T09:05:35",
                username="admin",
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_different_source_ips_not_aggregated(self):

        events = [
            self.make_event(
                1,
                "2026-12-15T09:05:00",
                source_ip="198.51.100.25",
                username="admin",
            ),
            self.make_event(
                2,
                "2026-12-15T09:05:30",
                source_ip="203.0.113.50",
                username="root",
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_attempts_outside_window_not_aggregated(self):

        events = [
            self.make_event(
                1,
                "2026-12-15T09:00:00",
                username="admin",
            ),
            self.make_event(
                2,
                "2026-12-15T09:06:00",
                username="root",
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_successful_logins_are_ignored(self):

        events = [
            self.make_event(
                1,
                "2026-12-15T09:05:00",
                username="admin",
                outcome="success",
            ),
            self.make_event(
                2,
                "2026-12-15T09:05:30",
                username="root",
                outcome="success",
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_non_ssh_events_are_ignored(self):

        events = [
            self.make_event(
                1,
                "2026-12-15T09:05:00",
                username="admin",
                process="sudo",
            ),
            self.make_event(
                2,
                "2026-12-15T09:05:30",
                username="root",
                process="sudo",
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_overlapping_windows_are_merged(self):

        events = [
            self.make_event(
                1, "2026-12-15T09:00:00",
                username="alice"
            ),
            self.make_event(
                2, "2026-12-15T09:01:00",
                username="bob"
            ),
            self.make_event(
                3, "2026-12-15T09:02:00",
                username="charlie"
            ),
            self.make_event(
                4, "2026-12-15T09:03:00",
                username="dave"
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(len(findings), 1)

        self.assertEqual(
            findings[0].evidence_event_ids,
            (1, 2, 3, 4)
        )

    def test_normal_account_probing_has_medium_severity(self):

        events = [
            self.make_event(
                1,
                "2026-12-15T09:05:00",
                username="alice",
            ),
            self.make_event(
                2,
                "2026-12-15T09:05:30",
                username="guest",
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")

    def test_missing_source_or_username_is_ignored(self):

        events = [
            self.make_event(
                1,
                "2026-12-15T09:05:00",
                username="admin",
                source_ip=None,
            ),
            self.make_event(
                2,
                "2026-12-15T09:05:30",
                username=None,
            ),
        ]

        findings = self.rule.detect(events)

        self.assertEqual(findings, [])

    def test_invalid_timestamp_rejected(self):

        events = [
            self.make_event(
                1,
                "invalid-timestamp",
                username="admin",
            )
        ]

        with self.assertRaises(ValueError):
            self.rule.detect(events)

    def test_invalid_event_id_rejected(self):

        event = self.make_event(
            1,
            "2026-12-15T09:05:00",
            username="admin",
        )

        event["event_id"] = None

        with self.assertRaises(ValueError):
            self.rule.detect([
                event,
                self.make_event(
                    2,
                    "2026-12-15T09:05:30",
                    username="root",
                ),
            ])

    def test_invalid_configuration_rejected(self):

        with self.assertRaises(ValueError):
            SSHAccountProbingRule(
                minimum_distinct_users=1
            )

        with self.assertRaises(ValueError):
            SSHAccountProbingRule(
                window_seconds=0
            )

        with self.assertRaises(ValueError):
            SSHAccountProbingRule(
                high_risk_usernames="root"
            )


if __name__ == "__main__":
    unittest.main()
