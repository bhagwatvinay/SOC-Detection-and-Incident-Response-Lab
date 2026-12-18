
import unittest

from src.detection.attack_mapping import (
    get_technique_ids,
    get_rule_mapping,
    validate_mapping_catalog,
)

from src.detection.rules.ssh_bruteforce import SSHBruteForceRule

from src.detection.rules.failed_then_successful import (
    FailedThenSuccessfulLoginRule
)

from src.detection.rules.account_probing import (
    SSHAccountProbingRule
)


class TestAttackMapping(unittest.TestCase):

    def make_event(
        self,
        event_id,
        timestamp,
        username,
        source_ip="203.0.113.50",
        outcome="failure",
        event_type="authentication",
        action="login",
    ):

        return {
            "event_id": event_id,
            "timestamp": timestamp,
            "hostname": "kali-soc-lab",
            "process": "sshd",
            "pid": 1200 + event_id,
            "event_type": event_type,
            "action": action,
            "outcome": outcome,
            "username": username,
            "source_ip": source_ip,
            "source_port": 50000 + event_id,
        }

    def test_mapping_catalog_is_valid(self):

        self.assertTrue(validate_mapping_catalog())

    def test_det001_mapping(self):

        mapping = get_rule_mapping("DET-001")

        self.assertEqual(
            mapping["mapping_status"],
            "candidate"
        )

        self.assertEqual(
            get_technique_ids("DET-001"),
            ("T1110.001",)
        )

        self.assertEqual(
            mapping["techniques"][0]["name"],
            "Password Guessing"
        )

    def test_det002_mapping(self):

        mapping = get_rule_mapping("DET-002")

        self.assertEqual(
            get_technique_ids("DET-002"),
            ("T1110.001",)
        )

        self.assertEqual(
            mapping["detection_strategy"]["id"],
            "DET0463"
        )

        self.assertEqual(
            mapping["detection_strategy"]["analytics"],
            ["AN1276"]
        )

    def test_det003_deliberately_unmapped(self):

        mapping = get_rule_mapping("DET-003")

        self.assertEqual(
            mapping["mapping_status"],
            "unmapped"
        )

        self.assertEqual(
            get_technique_ids("DET-003"),
            ()
        )

        self.assertEqual(
            mapping["techniques"],
            []
        )

    def test_unknown_rule_rejected(self):

        with self.assertRaises(KeyError):
            get_technique_ids("DET-999")

    def test_findings_receive_registered_mappings(self):

        events = [
            self.make_event(
                1, "2026-12-15T09:00:00", "analyst"
            ),
            self.make_event(
                2, "2026-12-15T09:00:30", "analyst"
            ),
            self.make_event(
                3, "2026-12-15T09:01:00", "analyst"
            ),
            self.make_event(
                4, "2026-12-15T09:01:30", "analyst"
            ),
            self.make_event(
                5,
                "2026-12-15T09:02:00",
                "analyst",
                outcome="success",
            ),
        ]

        findings = SSHBruteForceRule().detect(events)

        self.assertEqual(
            findings[0].mitre_techniques,
            ("T1110.001",)
        )

        correlation_findings = (
            FailedThenSuccessfulLoginRule().detect(events)
        )

        self.assertEqual(
            correlation_findings[0].mitre_techniques,
            ("T1110.001",)
        )

        probing_events = [
            self.make_event(
                6,
                "2026-12-15T09:03:00",
                "admin",
                source_ip="198.51.100.25",
                event_type="account_activity",
                action="invalid_user",
            ),
            self.make_event(
                7,
                "2026-12-15T09:03:30",
                "root",
                source_ip="198.51.100.25",
            ),
        ]

        probing_findings = (
            SSHAccountProbingRule().detect(probing_events)
        )

        self.assertEqual(len(probing_findings), 1)

        self.assertEqual(
            probing_findings[0].mitre_techniques,
            ()
        )


if __name__ == "__main__":
    unittest.main()
