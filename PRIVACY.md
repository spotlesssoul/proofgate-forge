# ProofGate Privacy Policy

Last updated: 2026-12-13

ProofGate is a Forge app for Jira that audits whether a security issue
record supports its claim (evidence, scope, contradictions, duplicates,
and secret exposure).

## Data handling

- ProofGate runs entirely on Atlassian Forge infrastructure
  ("Runs on Atlassian"). It declares no external egress and sends no
  data to third-party servers.
- The app requests a single scope: `read:jira-work`. Every Jira call
  runs as the invoking user, so existing Jira permissions are the
  authorization boundary.
- ProofGate is read-only. It does not create, edit, or delete Jira
  issues, comments, or attachments.
- The app stores no personal data. It keeps no database, cache, or
  logs of issue content beyond what Atlassian Forge itself retains for
  function execution.
- Secret scanning returns only finding types and locations with values
  redacted. Secret values are never returned, stored, or transmitted.

## Contact

Questions: panggabean.engineer@gmail.com
