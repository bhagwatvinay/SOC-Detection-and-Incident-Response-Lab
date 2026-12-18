
from collections import defaultdict
from datetime import datetime, timedelta

from src.detection.base import DetectionRule
from src.detection.models import DetectionFinding
from src.detection.attack_mapping import get_technique_ids

class SSHBruteForceRule(DetectionRule):
    """
    Detect repeated failed SSH authentication attempts
    originating from the same source IP.

    Overlapping qualifying time windows are merged into
    a single detection finding.
    """

    rule_id = "DET-001"
    rule_name = "SSH Brute Force Detection"

    def __init__(self, threshold=4, window_seconds=300):

        if (
            isinstance(threshold, bool)
            or not isinstance(threshold, int)
            or threshold < 2
        ):
            raise ValueError(
                "Threshold must be an integer greater than or equal to 2"
            )

        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, int)
            or window_seconds <= 0
        ):
            raise ValueError(
                "Window must be a positive integer"
            )

        self.threshold = threshold
        self.window_seconds = window_seconds
        self.window = timedelta(seconds=window_seconds)

    def detect(self, events):
        """
        Analyze authentication events and return SSH
        brute-force detection findings.
        """

        events_by_ip = defaultdict(list)

        # Step 1: Select relevant SSH authentication failures.
        for event in events:

            if event.get("event_type") != "authentication":
                continue

            if event.get("process") != "sshd":
                continue

            if event.get("outcome") != "failure":
                continue

            source_ip = event.get("source_ip")

            if not source_ip:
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

            events_by_ip[source_ip].append(
                (timestamp, event)
            )

        findings = []

        # Step 2: Analyze each source IP independently.
        for source_ip in sorted(events_by_ip):

            records = sorted(
                events_by_ip[source_ip],
                key=lambda item: (
                    item[0],
                    item[1]["event_id"]
                )
            )

            qualifying_windows = []

            # Step 3: Find all qualifying sliding windows.
            for left in range(len(records)):

                right = left

                while (
                    right < len(records)
                    and records[right][0] - records[left][0]
                    <= self.window
                ):
                    right += 1

                if right - left >= self.threshold:

                    candidate = (left, right - 1)

                    # Merge overlapping qualifying windows.
                    if (
                        qualifying_windows
                        and candidate[0]
                        <= qualifying_windows[-1][1]
                    ):
                        previous = qualifying_windows[-1]

                        qualifying_windows[-1] = (
                            previous[0],
                            max(previous[1], candidate[1])
                        )

                    else:
                        qualifying_windows.append(candidate)

            # Step 4: Create one finding for each episode.
            for start, end in qualifying_windows:

                episode = records[start:end + 1]

                evidence_ids = tuple(
                    event["event_id"]
                    for timestamp, event in episode
                )

                usernames = {
                    event["username"]
                    for timestamp, event in episode
                    if event.get("username")
                }

                username = (
                    next(iter(usernames))
                    if len(usernames) == 1
                    else None
                )

                first_seen = episode[0][0].isoformat(
                    timespec="seconds"
                )

                last_seen = episode[-1][0].isoformat(
                    timespec="seconds"
                )

                findings.append(
                    DetectionFinding(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity="high",
                        title="Repeated SSH authentication failures",
                        description=(
                            f"Observed {len(episode)} failed SSH "
                            f"authentication attempts from {source_ip}. "
                            f"At least {self.threshold} attempts occurred "
                            f"within a {self.window_seconds}-second window."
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
