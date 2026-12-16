
from src.detection.base import DetectionRule
from src.detection.models import DetectionFinding


class DetectionEngine:
    """
    Executes registered detection rules and aggregates findings.
    """

    def __init__(self, rules):
        self.rules = list(rules)

        rule_ids = []

        for rule in self.rules:

            if not isinstance(rule, DetectionRule):
                raise TypeError(
                    "All registered rules must inherit DetectionRule"
                )

            if not rule.rule_id or not rule.rule_name:
                raise ValueError(
                    "Every detection rule must define rule_id "
                    "and rule_name"
                )

            rule_ids.append(rule.rule_id)

        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError(
                "Duplicate detection rule IDs are not allowed"
            )

    def run(self, events):
        """
        Execute all registered rules against supplied events.
        """

        events = list(events)
        findings = []

        for rule in self.rules:

            rule_findings = rule.detect(events)

            if not isinstance(rule_findings, list):
                raise TypeError(
                    f"{rule.rule_id} must return a list"
                )

            for finding in rule_findings:

                if not isinstance(
                    finding, DetectionFinding
                ):
                    raise TypeError(
                        f"{rule.rule_id} returned an "
                        "invalid finding object"
                    )

                if finding.rule_id != rule.rule_id:
                    raise ValueError(
                        f"Finding rule ID does not match "
                        f"registered rule: {rule.rule_id}"
                    )

            findings.extend(rule_findings)

        return findings

