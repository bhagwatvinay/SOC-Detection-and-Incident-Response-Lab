
import json
import sys

from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(PROJECT_ROOT))

from src.storage.repository import fetch_events

from src.detection.engine import DetectionEngine

from src.detection.rules.ssh_bruteforce import (
    SSHBruteForceRule
)

from src.detection.rules.failed_then_successful import (
    FailedThenSuccessfulLoginRule
)

from src.detection.rules.account_probing import (
    SSHAccountProbingRule
)


def main():

    database_file = (
        PROJECT_ROOT
        / "data"
        / "processed"
        / "soc_events.db"
    )

    if not database_file.exists():
        print(f"Database not found: {database_file}")
        return 1

    try:

        events = fetch_events(database_file)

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

        engine = DetectionEngine(rules)

        findings = engine.run(events)

        print(f"Events analyzed: {len(events)}")
        print(f"Rules executed: {len(rules)}")
        print(f"Detection findings: {len(findings)}")

        results = [
            finding.to_dict()
            for finding in findings
        ]

        print("\nDetection Results:")

        print(
            json.dumps(
                results,
                indent=4
            )
        )

    except Exception as exc:
        print(f"Detection execution failed: {exc}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
