# ProofGate for Jira

**No evidence, no done.**

ProofGate is an Atlassian Forge app that audits whether a Jira security issue
record actually supports the claim being made. It is built for security,
bug-bounty, incident, and vulnerability workflows — not generic productivity.

## What it checks

- Affected asset and scope identified
- Authorization / program reference present
- Reproducible steps with prerequisites
- Expected vs actual behaviour
- Evidence attached or linked
- Demonstrated impact and severity rationale
- Version, environment, and affected-user context
- Remediation traceability (links, PRs, commits, releases)
- Contradictions: Done without fix evidence, critical but unassigned,
  duplicate without a linked original, stale high-severity issues
- Secret exposure in description/comments (values always redacted)
- Possible duplicates in the same project (leads for human review)
- A SHA-256 snapshot hash so later record changes are detectable

Verdicts: `READY_FOR_REVIEW`, `NEEDS_EVIDENCE`, `NOT_READY`,
`BLOCKED_SECRET_EXPOSURE`.

ProofGate audits the record. It does **not** validate that a vulnerability
exists; validation requires authorized reproduction.

## Surfaces

One deterministic core engine powers four surfaces:

1. **Jira issue panel** (UI Kit) — score, gate checklist, contradictions,
   duplicates, snapshot hash.
2. **Rovo agent** — “ProofGate Auditor” with a strict evidence-review prompt.
3. **Bundled Rovo skill** — `skills/proofgate-auditor/SKILL.md` procedure.
4. **MCP server** (`rovo:mcp`) — read-only tools for Rovo Studio and
   MCP-compatible clients.

All actions are read-only (`actionVerb: GET`), run as the invoking user, use a
single scope (`read:jira-work`), and declare zero external egress.

## Develop

```bash
npm install
npm test          # core engine unit tests (no Atlassian tenant needed)
forge login       # Atlassian email + API token
forge register    # or forge create; replaces the app id in manifest.yml
forge deploy
forge install --demo-site
```

## QA

See `docs/QA-PLAN.md`. No submission is made without a full audit, QA pass,
and explicit owner approval of the final package.
