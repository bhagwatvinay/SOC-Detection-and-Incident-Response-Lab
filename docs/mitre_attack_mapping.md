
# MITRE ATT&CK Mapping — SOC Detection Lab

## 1. Purpose

This document describes the relationship between the
laboratory's detection rules and MITRE ATT&CK Enterprise.

Mappings represent candidate behavioral associations.
They do not establish that an adversary conducted an attack.

## 2. Detection Rule Mapping Matrix

| Rule ID | Detection | ATT&CK Technique | Mapping Status |
|---|---|---|---|
| DET-001 | SSH Brute Force | T1110.001 - Password Guessing | Candidate |
| DET-002 | Successful Login After Repeated Failures | T1110.001 - Password Guessing | Candidate |
| DET-003 | SSH Account Probing | Not assigned | Unmapped |

## 3. DET-001 — SSH Brute Force Detection

### Candidate technique

- Technique: T1110.001
- Name: Password Guessing
- Tactic: Credential Access

### Supporting evidence

The detection identifies repeated failed SSH password
authentication attempts originating from the same IP
address within a configured time window.

This behavior is consistent with password guessing.

### Related MITRE detection analytic

- Detection Strategy: DET0463
- Analytic: AN1278
- Description: Multiple failed authentications
  in SSH-related logs.

### Limitations

The available authentication records do not expose
the attempted password values or establish malicious
intent.

Legitimate password mistakes can produce similar events.

## 4. DET-002 — Successful Login After Repeated Failures

### Candidate technique

- Technique: T1110.001
- Name: Password Guessing
- Tactic: Credential Access

### Supporting evidence

The rule correlates repeated failed SSH authentication
attempts with a subsequent successful login using
the same source IP and username.

### Related MITRE detection analytic

- Detection Strategy: DET0463
- Analytic: AN1276
- Description: Multiple authentication failures
  followed by success from the same IP and user.

### Limitations

The sequence is consistent with a possible
credential-guessing attempt.

It does not independently establish that the successful
login was unauthorized or that the account was compromised.

## 5. DET-003 — SSH Account Probing

### Mapping status

No direct ATT&CK technique assigned.

### Observed behavior

The rule detects authentication attempts against
multiple distinct usernames from a common source IP.

### Why Account Discovery is not assigned

T1087.001 describes Local Account Discovery.

Our logs show login attempts against usernames but
do not demonstrate that an account enumeration
operation or valid-account listing took place.

### Why Password Spraying is not assigned

T1110.003 describes Password Spraying.

Our logs do not record password values, so we cannot
establish that the same password was tried against
multiple accounts.

### Limitations

The behavior may represent account probing,
legitimate shared-network activity, or another
authentication pattern.

Further contextual evidence would be required
before assigning a more specific technique.

## 6. Mapping Methodology

All mappings follow these principles:

1. Map observable behavior, not merely suspicious intent.
2. Prefer the most specific technique supported by evidence.
3. Do not assign a technique solely because its name
   appears similar to a detection rule.
4. Preserve uncertainty and mapping limitations.
5. Review mappings when detection logic changes.

## 7. Official References

- T1110.001:
  https://attack.mitre.org/techniques/T1110/001/

- T1087.001:
  https://attack.mitre.org/techniques/T1087/001/

- T1021.004:
  https://attack.mitre.org/techniques/T1021/004/

- Detection Strategy DET0463:
  https://attack.mitre.org/detectionstrategies/DET0463/

## 8. Disclaimer

This repository is an educational and simulated SOC
environment.

ATT&CK mappings are analytical classifications and
must not be interpreted as proof of real-world
adversary activity or confirmed compromise.
