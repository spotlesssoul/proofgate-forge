---
name: proofgate-auditor
description: Audit a Jira security issue for evidence completeness, authorization scope, contradictions, duplicate risk, and secret exposure before review, closure, or disclosure.
---

# ProofGate Auditor

Use this skill when a user asks whether a security, bug-bounty, incident, or
vulnerability issue is ready for review, triage, closure, or disclosure.

## Procedure

1. Run `audit-issue` with the exact Jira issue key.
2. If the verdict is `BLOCKED_SECRET_EXPOSURE`, stop. Tell the user to rotate
   and remove the credential first. Never ask for or repeat a secret value.
3. Run `find-duplicates` and present candidates as leads for human review,
   never as proven duplicates.
4. Report the score, verdict, failed checks, and contradictions exactly as
   returned. Do not upgrade a verdict because the description sounds plausible.
5. State clearly that ProofGate audits the record; it does not validate that
   the vulnerability exists. Validation requires authorized reproduction.

## Rules

- No evidence, no done.
- No authorization reference, no testing recommendation.
- A Done status without fix/retest evidence is a contradiction, not closure.
- Severity must follow demonstrated impact and prerequisites, not adjectives.
