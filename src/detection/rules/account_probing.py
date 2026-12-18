
from collections import defaultdict
from datetime import datetime, timedelta

from src.detection.base import DetectionRule
from src.detection.models import DetectionFinding
from src.detection.attack_mapping import get_technique_ids

class SSHAccountProbingRule(DetectionRule):
    """
    Detect SSH authentication attempts against multiple
    distinct usernames from the same source IP.

    Relevant events:
        1. Explicit invalid-user SSH events.
        2. Failed SSH authentication events.

    Overlapping qualifying windows are merged into one finding.
    """

    rule_id = "DET-003"
    rule_name = "SSH Account Probing Detection"

    def __init__(
        self,
        minimum_distinct_users=2,
        window_seconds=300,
        high_risk_usernames=("root",),
    ):

        if (
            isinstance(minimum_distinct_users, bool)
            or not isinstance(minimum_distinct_users, int)
            or minimum_distinct_users < 2
        ):
            raise ValueError(
                "Minimum distinct usernames must be an integer >= 2"
            )

        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, int)
            or window_seconds <= 0
        ):
            raise ValueError(
                "Window must be a positive integer"
            )

        if isinstance(high_risk_usernames, str):
            raise ValueError(
                "high_risk_usernames must be an iterable of usernames, "
                "not a single string"
            )

        try:
            normalized_names = {
                name.strip().casefold()
                for name in high_risk_usernames
                if isinstance(name, str) and name.strip()
            }
        except TypeError as exc:
            raise ValueError(
                "high_risk_usernames must be an iterable of strings"
            ) from exc

        self.minimum_distinct_users = minimum_distinct_users
        self.window_seconds = window_seconds
        self.window = timedelta(seconds=window_seconds)
        self.high_risk_usernames = frozenset(normalized_names)

    def _is_relevant_event(self, event):
        """Determine whether an event represents a failed SSH account attempt."""

        if event.get("process") != "sshd":
            return False

        # Explicit invalid-user event.
        if (
            event.get("event_type") == "account_activity"
            and event.get("action") == "invalid_user"
            and event.get("outcome") == "failure"
        ):
            return True

        # Failed authentication event.
        if (
            event.get("event_type") == "authentication"
            and event.get("action") == "login"
            and event.get("outcome") == "failure"
        ):
            return True

        return False

    def detect(self, events):
        """
        Identify multiple distinct usernames targeted by
        the same source IP within the configured time window.
        """

        events_by_ip = defaultdict(list)

        # Step 1: Filter relevant SSH account attempts.
        for event in events:

            if not self._is_relevant_event(event):
                continue

            source_ip = event.get("source_ip")
            username = event.get("username")

            if not isinstance(source_ip, str) or not source_ip.strip():
                continue

            if not isinstance(username, str) or not username.strip():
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
                    item[1]["event_id"],
                )
            )

            qualifying_windows = []

            # Step 3: Examine sliding time windows.
            for left in range(len(records)):

                right = left
                distinct_usernames = set()

                while (
                    right < len(records)
                    and records[right][0] - records[left][0]
                    <= self.window
                ):
                    username = records[right][1]["username"]

                    distinct_usernames.add(
                        username.casefold()
                    )

                    right += 1

                if (
                    len(distinct_usernames)
                    >= self.minimum_distinct_users
                ):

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
                            max(previous[1], candidate[1]),
                        )

                    else:
                        qualifying_windows.append(candidate)

            # Step 4: Generate detection findings.
            for start, end in qualifying_windows:

                episode = records[start:end + 1]

                evidence_ids = tuple(
                    event["event_id"]
                    for timestamp, event in episode
                )

                attempted_usernames = sorted({
                    event["username"].casefold()
                    for timestamp, event in episode
                })

                sensitive_targets = sorted(
                    set(attempted_usernames)
                    & self.high_risk_usernames
                )

                # Assign higher severity when a configured
                # sensitive account name was targeted.
                severity = (
                    "high" if sensitive_targets else "medium"
                )

                first_seen = episode[0][0].isoformat(
                    timespec="seconds"
                )

                last_seen = episode[-1][0].isoformat(
                    timespec="seconds"
                )

                description = (
                    f"Observed SSH authentication attempts against "
                    f"{len(attempted_usernames)} distinct usernames "
                    f"from {source_ip} within a "
                    f"{self.window_seconds}-second window. "
                    f"Attempted usernames: "
                    f"{', '.join(attempted_usernames)}."
                )

                if sensitive_targets:
                    description += (
                        " Configured sensitive account-name "
                        "indicator(s) targeted: "
                        + ", ".join(sensitive_targets)
                        + "."
                    )

                findings.append(
                    DetectionFinding(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        severity=severity,
                        title="SSH account probing across multiple usernames",
                        description=description,
                        first_seen=first_seen,
                        last_seen=last_seen,
                        evidence_event_ids=evidence_ids,
                        source_ip=source_ip,
                        username=None,
            mitre_techniques=get_technique_ids(self.rule_id),
                    )
                )

        return findings
