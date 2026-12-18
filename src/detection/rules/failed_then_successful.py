
from collections import defaultdict
from datetime import datetime, timedelta

from src.detection.base import DetectionRule
from src.detection.models import DetectionFinding
from src.detection.attack_mapping import get_technique_ids

class FailedThenSuccessfulLoginRule(DetectionRule):
    """
    Detect successful SSH authentication following
    repeated failures from the same source IP and username.

    One finding is generated for each qualifying successful
    authentication event.
    """

    rule_id = "DET-002"
    rule_name = "Successful Login After Repeated Failures"

    def __init__(self, failure_threshold=4, window_seconds=300):

        if (
            isinstance(failure_threshold, bool)
            or not isinstance(failure_threshold, int)
            or failure_threshold < 2
        ):
            raise ValueError(
                "Failure threshold must be an integer >= 2"
            )

        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, int)
            or window_seconds <= 0
        ):
            raise ValueError(
                "Window must be a positive integer"
            )

        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds
        self.window = timedelta(seconds=window_seconds)

    def detect(self, events):
        """
        Identify successful SSH logins preceded by
        the configured number of failed logins.

        Correlation is performed using:
            - Source IP
            - Username
            - Configured time window
        """

        grouped_events = defaultdict(
            lambda: {
                "failures": [],
                "successes": [],
            }
        )

        # Step 1: Filter and group relevant SSH events.
        for event in events:

            if event.get("event_type") != "authentication":
                continue

            if event.get("process") != "sshd":
                continue

            if event.get("action") != "login":
                continue

            outcome = event.get("outcome")

            if outcome not in ("failure", "success"):
                continue

            source_ip = event.get("source_ip")
            username = event.get("username")

            # We cannot correlate events without both entities.
            if not source_ip or not username:
                continue

            event_id = event.get("event_id")

            if (
                isinstance(event_id, bool)
                or not isinstance(event_id, int)
            ):
                raise ValueError(
                    "Relevant events must have integer event_id values"
                )

            try:
                timestamp = datetime.fromisoformat(
                    event["timestamp"]
                )

            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"Invalid timestamp for event ID {event_id}"
                ) from exc

            correlation_key = (source_ip, username)

            grouped_events[correlation_key][
                "successes" if outcome == "success"
                else "failures"
            ].append((timestamp, event))

        findings = []

        # Step 2: Analyze each IP and username combination.
        for (source_ip, username), records in sorted(
            grouped_events.items()
        ):

            failures = sorted(
                records["failures"],
                key=lambda item: (
                    item[0],
                    item[1]["event_id"],
                )
            )

            successes = sorted(
                records["successes"],
                key=lambda item: (
                    item[0],
                    item[1]["event_id"],
                )
            )

            # Step 3: Examine the period preceding each success.
            for success_timestamp, success_event in successes:

                window_start = (
                    success_timestamp - self.window
                )

                matching_failures = [
                    (failure_timestamp, failure_event)
                    for failure_timestamp, failure_event in failures
                    if (
                        window_start <= failure_timestamp
                        < success_timestamp
                    )
                ]

                # Step 4: Apply the failure threshold.
                if len(matching_failures) < self.failure_threshold:
                    continue

                # Include the successful event as evidence.
                evidence_events = matching_failures + [
                    (success_timestamp, success_event)
                ]

                evidence_events.sort(
                    key=lambda item: (
                        item[0],
                        item[1]["event_id"],
                    )
                )

                evidence_ids = tuple(
                    event["event_id"]
                    for timestamp, event in evidence_events
                )

                first_seen = evidence_events[0][0].isoformat(
                    timespec="seconds"
                )

                last_seen = success_timestamp.isoformat(
                    timespec="seconds"
                )

                findings.append(
                    DetectionFinding(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity="high",
                        title=(
                            "Successful SSH login after "
                            "repeated authentication failures"
                        ),
                        description=(
                            f"Observed {len(matching_failures)} failed "
                            f"SSH authentication attempts for username "
                            f"'{username}' from {source_ip} within the "
                            f"{self.window_seconds}-second period "
                            f"preceding a successful login."
                        ),
                        first_seen=first_seen,
                        last_seen=last_seen,
                        evidence_event_ids=evidence_ids,
                        source_ip=source_ip,
                        username=username,
            mitre_techniques=get_technique_ids(self.rule_id),
                    )
                )

        return findings
