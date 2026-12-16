
from dataclasses import dataclass, asdict


@dataclass(frozen=True)
class DetectionFinding:
    """
    Standard structure representing a detection finding.
    """

    rule_id: str
    rule_name: str
    severity: str
    title: str
    description: str

    first_seen: str
    last_seen: str

    evidence_event_ids: tuple

    source_ip: str = None
    username: str = None

    mitre_techniques: tuple = ()

    def to_dict(self):
        """
        Convert the finding into a JSON-compatible dictionary.
        """

        result = asdict(self)

        result["evidence_event_ids"] = list(
            self.evidence_event_ids
        )

        result["mitre_techniques"] = list(
            self.mitre_techniques
        )

        return result
