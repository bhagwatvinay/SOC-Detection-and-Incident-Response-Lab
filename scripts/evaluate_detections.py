
import json
import sys

from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(PROJECT_ROOT))

from src.detection.evaluator import evaluate_scenarios

from src.detection.attack_mapping import get_rule_mapping

from src.detection.rules.ssh_bruteforce import (
    SSHBruteForceRule
)

from src.detection.rules.failed_then_successful import (
    FailedThenSuccessfulLoginRule
)

from src.detection.rules.account_probing import (
    SSHAccountProbingRule
)


def format_metric(value):
    """Format metric values as percentages."""

    if value is None:
        return "N/A"

    return f"{value * 100:.2f}%"


def main():

    dataset_file = (
        PROJECT_ROOT
        / "data"
        / "evaluation"
        / "scenarios.json"
    )

    report_file = (
        PROJECT_ROOT
        / "reports"
        / "detection_evaluation.json"
    )

    if not dataset_file.is_file():
        print(f"Evaluation dataset not found: {dataset_file}")
        return 1

    try:

        # Load the labelled evaluation dataset.
        dataset = json.loads(
            dataset_file.read_text(encoding="utf-8")
        )

        # Register all three detection rules.
        rules = [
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

        # Execute detection evaluation.
        report = evaluate_scenarios(
            dataset["scenarios"],
            rules
        )

        # Add dataset information.
        report["dataset"] = {
            "name": dataset.get("dataset_name"),
            "version": dataset.get("dataset_version"),
            "ground_truth_note": dataset.get(
                "ground_truth_note"
            ),
        }

        # Add MITRE ATT&CK mappings.
        report["attack_mappings"] = {
            rule_id: get_rule_mapping(rule_id)
            for rule_id in report["rule_metrics"]
        }

        # Save the complete evaluation report.
        report_file.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        report_file.write_text(
            json.dumps(report, indent=4) + "\n",
            encoding="utf-8",
        )

        # Display evaluation summary.
        print("SOC DETECTION EVALUATION")
        print("=" * 65)

        print(
            f"Dataset: {dataset.get('dataset_name')}"
        )

        print(
            f"Scenarios evaluated: {report['scenario_count']}"
        )

        print(
            f"Detection rules evaluated: {len(rules)}"
        )

        print("\nPER-RULE EVALUATION RESULTS")
        print("-" * 65)

        for rule_id, metrics in report["rule_metrics"].items():

            print(f"\n{rule_id}")

            print(
                f"TP: {metrics['tp']} | "
                f"FP: {metrics['fp']} | "
                f"TN: {metrics['tn']} | "
                f"FN: {metrics['fn']}"
            )

            print(
                f"Precision: {format_metric(metrics['precision'])}"
            )

            print(
                f"Recall: {format_metric(metrics['recall'])}"
            )

            print(
                f"F1-score: {format_metric(metrics['f1_score'])}"
            )

            print(
                f"Specificity: {format_metric(metrics['specificity'])}"
            )

            print(
                f"Accuracy: {format_metric(metrics['accuracy'])}"
            )

        # Display scenario-level results.
        print("\nSCENARIO-LEVEL RESULTS")
        print("-" * 65)

        for result in report["scenario_results"]:

            print(
                f"\n{result['scenario_id']} - "
                f"{result['label']}"
            )

            print(
                f"Expected: {result['expected_rule_ids']}"
            )

            print(
                f"Detected: {result['detected_rule_ids']}"
            )

            if result["false_positive_rule_ids"]:
                print(
                    "False positives: "
                    f"{result['false_positive_rule_ids']}"
                )

            if result["missed_rule_ids"]:
                print(
                    "Missed detections: "
                    f"{result['missed_rule_ids']}"
                )

        print("\nATT&CK MAPPING SUMMARY")
        print("-" * 65)

        for rule_id, mapping in report["attack_mappings"].items():

            technique_ids = [
                technique["id"]
                for technique in mapping["techniques"]
            ]

            print(
                f"{rule_id}: "
                f"{mapping['mapping_status']} | "
                f"{technique_ids}"
            )

        print("\nEvaluation report saved to:")
        print(report_file.relative_to(PROJECT_ROOT))

    except (ValueError, KeyError, OSError, TypeError) as exc:

        print(f"Evaluation failed: {exc}")
        return 1

    except Exception as exc:

        print(f"Unexpected evaluation error: {exc}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
