
from src.detection.engine import DetectionEngine


def calculate_metrics(counts):
    """
    Calculate standard binary classification metrics.

    Undefined ratios are returned as None instead of
    misleadingly reporting zero.
    """

    required = ("tp", "fp", "tn", "fn")

    for key in required:
        value = counts.get(key)

        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 0
        ):
            raise ValueError(
                f"{key} must be a non-negative integer"
            )

    tp = counts["tp"]
    fp = counts["fp"]
    tn = counts["tn"]
    fn = counts["fn"]

    def ratio(numerator, denominator):
        if denominator == 0:
            return None

        return round(numerator / denominator, 4)

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)

    f1 = ratio(
        2 * tp,
        (2 * tp) + fp + fn
    )

    specificity = ratio(
        tn,
        tn + fp
    )

    accuracy = ratio(
        tp + tn,
        tp + fp + tn + fn
    )

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "specificity": specificity,
        "accuracy": accuracy,
    }


def evaluate_scenarios(scenarios, rules):
    """
    Evaluate detection rules against labelled scenarios.

    Evaluation unit:
        One scenario-rule pair.

    Ground truth is supplied through expected_rule_ids.
    """

    engine = DetectionEngine(rules)

    rule_ids = [
        rule.rule_id for rule in rules
    ]

    counts = {
        rule_id: {
            "tp": 0,
            "fp": 0,
            "tn": 0,
            "fn": 0,
        }
        for rule_id in rule_ids
    }

    scenario_results = []
    seen_scenario_ids = set()

    for scenario in scenarios:

        scenario_id = scenario.get("scenario_id")
        label = scenario.get("label")
        expected_rule_ids = scenario.get("expected_rule_ids")
        events = scenario.get("events")

        if not isinstance(scenario_id, str) or not scenario_id:
            raise ValueError("Invalid scenario_id")

        if scenario_id in seen_scenario_ids:
            raise ValueError(
                f"Duplicate scenario ID: {scenario_id}"
            )

        seen_scenario_ids.add(scenario_id)

        if label not in ("suspicious", "benign"):
            raise ValueError(
                f"Invalid label in {scenario_id}"
            )

        if not isinstance(expected_rule_ids, list):
            raise ValueError(
                f"expected_rule_ids must be a list in {scenario_id}"
            )

        if len(expected_rule_ids) != len(set(expected_rule_ids)):
            raise ValueError(
                f"Duplicate expected rule IDs in {scenario_id}"
            )

        unknown_expected = (
            set(expected_rule_ids) - set(rule_ids)
        )

        if unknown_expected:
            raise ValueError(
                f"Unknown expected rules in {scenario_id}: "
                f"{sorted(unknown_expected)}"
            )

        if not isinstance(events, list):
            raise ValueError(
                f"Events must be a list in {scenario_id}"
            )

        # Run all detection rules against this scenario.
        findings = engine.run(events)

        actual_rule_ids = {
            finding.rule_id for finding in findings
        }

        expected_set = set(expected_rule_ids)

        # Evaluate every rule independently.
        for rule_id in rule_ids:

            expected = rule_id in expected_set
            detected = rule_id in actual_rule_ids

            if expected and detected:
                counts[rule_id]["tp"] += 1

            elif not expected and detected:
                counts[rule_id]["fp"] += 1

            elif expected and not detected:
                counts[rule_id]["fn"] += 1

            else:
                counts[rule_id]["tn"] += 1

        scenario_results.append({
            "scenario_id": scenario_id,
            "label": label,
            "expected_rule_ids": sorted(expected_set),
            "detected_rule_ids": sorted(actual_rule_ids),
            "false_positive_rule_ids": sorted(
                actual_rule_ids - expected_set
            ),
            "missed_rule_ids": sorted(
                expected_set - actual_rule_ids
            ),
        })

    metrics = {
        rule_id: calculate_metrics(rule_counts)
        for rule_id, rule_counts in counts.items()
    }

    return {
        "evaluation_unit": "scenario-rule pair",
        "scenario_count": len(scenario_results),
        "rule_metrics": metrics,
        "scenario_results": scenario_results,
    }
