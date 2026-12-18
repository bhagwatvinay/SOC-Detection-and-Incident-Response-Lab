
"""
Centralized MITRE ATT&CK mapping registry.

Mappings are candidate behavioral associations, not
claims that an adversary technique was conclusively used.
"""


ATTACK_TECHNIQUES = {
    "T1110.001": {
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
}


RULE_MAPPINGS = {
    "DET-001": {
        "mapping_status": "candidate",
        "confidence": "limited",
        "techniques": ("T1110.001",),
        "detection_strategy": {
            "id": "DET0463",
            "analytics": ("AN1278",),
            "url": "https://attack.mitre.org/detectionstrategies/DET0463/",
        },
        "rationale": (
            "Repeated failed SSH password authentication attempts "
            "are consistent with password guessing behavior."
        ),
        "limitations": (
            "The log records do not expose the actual password values "
            "or prove malicious intent. Repeated failures can also "
            "result from legitimate user mistakes."
        ),
    },

    "DET-002": {
        "mapping_status": "candidate",
        "confidence": "limited",
        "techniques": ("T1110.001",),
        "detection_strategy": {
            "id": "DET0463",
            "analytics": ("AN1276",),
            "url": "https://attack.mitre.org/detectionstrategies/DET0463/",
        },
        "rationale": (
            "Repeated authentication failures followed by a successful "
            "login from the same source IP and username are consistent "
            "with a password-guessing sequence."
        ),
        "limitations": (
            "The event sequence does not prove that a guessed password "
            "was used or that an account was compromised. Legitimate "
            "users can produce the same sequence."
        ),
    },

    "DET-003": {
        "mapping_status": "unmapped",
        "confidence": "not_assigned",
        "techniques": (),
        "detection_strategy": None,
        "rationale": (
            "The rule identifies authentication attempts against "
            "multiple usernames from one source IP."
        ),
        "limitations": (
            "The available logs do not establish actual account "
            "enumeration or repeated use of the same password across "
            "multiple accounts. No direct ATT&CK technique is assigned."
        ),
    },
}


def get_technique_ids(rule_id):
    """Return ATT&CK technique IDs assigned to a detection rule."""

    if rule_id not in RULE_MAPPINGS:
        raise KeyError(
            f"No ATT&CK mapping registered for {rule_id}"
        )

    return RULE_MAPPINGS[rule_id]["techniques"]


def get_rule_mapping(rule_id):
    """Return detailed, JSON-compatible mapping information."""

    if rule_id not in RULE_MAPPINGS:
        raise KeyError(
            f"No ATT&CK mapping registered for {rule_id}"
        )

    mapping = RULE_MAPPINGS[rule_id]

    techniques = []

    for technique_id in mapping["techniques"]:

        technique = ATTACK_TECHNIQUES[technique_id]

        techniques.append({
            "id": technique_id,
            **technique,
        })

    detection_strategy = mapping["detection_strategy"]

    if detection_strategy is not None:
        detection_strategy = {
            **detection_strategy,
            "analytics": list(
                detection_strategy["analytics"]
            ),
        }

    return {
        "rule_id": rule_id,
        "mapping_status": mapping["mapping_status"],
        "confidence": mapping["confidence"],
        "techniques": techniques,
        "detection_strategy": detection_strategy,
        "rationale": mapping["rationale"],
        "limitations": mapping["limitations"],
    }


def validate_mapping_catalog():
    """Validate the mapping registry against its technique catalog."""

    for rule_id, mapping in RULE_MAPPINGS.items():

        if mapping["mapping_status"] not in (
            "candidate",
            "unmapped",
        ):
            raise ValueError(
                f"Invalid mapping status for {rule_id}"
            )

        techniques = mapping["techniques"]

        if len(techniques) != len(set(techniques)):
            raise ValueError(
                f"Duplicate techniques registered for {rule_id}"
            )

        for technique_id in techniques:

            if technique_id not in ATTACK_TECHNIQUES:
                raise ValueError(
                    f"Unknown ATT&CK technique {technique_id} "
                    f"registered for {rule_id}"
                )

        if mapping["mapping_status"] == "unmapped" and techniques:
            raise ValueError(
                f"{rule_id} is marked unmapped but has techniques"
            )

        if mapping["mapping_status"] == "candidate" and not techniques:
            raise ValueError(
                f"{rule_id} has candidate status but no techniques"
            )

    return True
