
import json
import unittest

from pathlib import Path

from src.detection.evaluator import (
    calculate_metrics,
    evaluate_scenarios,
)

from src.detection.rules.ssh_bruteforce import SSHBruteForceRule

from src.detection.rules.failed_then_successful import (
    FailedThenSuccessfulLoginRule
)

from src.detection.rules.account_probing import (
    SSHAccountProbingRule
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def load_rules():

    return [
        SSHBruteForceRule(
            threshold=4,
            window_seconds=300
        ),

        FailedThenSuccessfulLoginRule(
            failure_threshold=4,
            window_seconds=300
        ),

        SSHAccountProbingRule(
            minimum_distinct_users=2,
            window_seconds=300,
            high_risk_usernames=("root",)
        ),
    ]


class TestDetectionEvaluation(unittest.TestCase):

    def test_metric_calculations(self):

        counts = {
            "tp": 2,
            "fp": 1,
            "tn": 4,
            "fn": 0,
        }

        metrics = calculate_metrics(counts)

        self.assertEqual(metrics["precision"], 0.6667)
        self.assertEqual(metrics["recall"], 1.0)
        self.assertEqual(metrics["f1_score"], 0.8)
        self.assertEqual(metrics["specificity"], 0.8)
        self.assertEqual(metrics["accuracy"], 0.8571)

    def test_zero_denominator_handling(self):

        counts = {
            "tp": 0,
            "fp": 0,
            "tn": 7,
            "fn": 0,
        }

        metrics = calculate_metrics(counts)

        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["f1_score"])
        self.assertEqual(metrics["specificity"], 1.0)
        self.assertEqual(metrics["accuracy"], 1.0)

    def test_negative_counts_rejected(self):

        counts = {
            "tp": -1,
            "fp": 0,
            "tn": 0,
            "fn": 0,
        }

        with self.assertRaises(ValueError):
            calculate_metrics(counts)

    def test_complete_evaluation_dataset(self):

        dataset_file = (
            PROJECT_ROOT
            / "data"
            / "evaluation"
            / "scenarios.json"
        )

        dataset = json.loads(
            dataset_file.read_text(encoding="utf-8")
        )

        report = evaluate_scenarios(
            dataset["scenarios"],
            load_rules()
        )

        self.assertEqual(report["scenario_count"], 7)

        self.assertEqual(
            report["rule_metrics"]["DET-001"]["tp"],
            2
        )

        self.assertEqual(
            report["rule_metrics"]["DET-001"]["fp"],
            1
        )

        self.assertEqual(
            report["rule_metrics"]["DET-002"]["tp"],
            1
        )

        self.assertEqual(
            report["rule_metrics"]["DET-002"]["fp"],
            1
        )

        self.assertEqual(
            report["rule_metrics"]["DET-003"]["tp"],
            1
        )

        self.assertEqual(
            report["rule_metrics"]["DET-003"]["fp"],
            1
        )

        for metrics in report["rule_metrics"].values():
            self.assertEqual(metrics["fn"], 0)

    def test_expected_false_positive_scenarios(self):

        dataset_file = (
            PROJECT_ROOT
            / "data"
            / "evaluation"
            / "scenarios.json"
        )

        dataset = json.loads(
            dataset_file.read_text(encoding="utf-8")
        )

        report = evaluate_scenarios(
            dataset["scenarios"],
            load_rules()
        )

        results = {
            result["scenario_id"]: result
            for result in report["scenario_results"]
        }

        # Shared workstation scenario:
        # DET-003 should generate a false positive.
        self.assertEqual(
            results["EVAL-005"]["false_positive_rule_ids"],
            ["DET-003"]
        )

        # Legitimate mistyped-password scenario:
        # DET-001 and DET-002 should generate false positives.
        self.assertEqual(
            results["EVAL-006"]["false_positive_rule_ids"],
            ["DET-001", "DET-002"]
        )


if __name__ == "__main__":
    unittest.main()
