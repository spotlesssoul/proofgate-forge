# ProofGate QA & audit plan (pre-submission gate)

Owner instruction (2026-12-13): before any submission, re-check, audit, QA,
and test. Submission only after explicit approval of the final package.

## Rules re-check
- [ ] Official Codegeist rules re-read on Devpost (eligibility, deadline,
      category, bonus eligibility, video/install-link requirements).
- [ ] Indonesia eligibility confirmed; no fee, no purchase, no social posting.
- [ ] App built on Forge after 2026-10-27; manifest + modules present.

## Automated tests
- [x] Core engine unit tests: `npm test` (record exact count/result per run).
- [ ] Manifest validation: `forge lint` clean.
- [ ] Dependency audit: `npm audit` reviewed; no known criticals shipped.

## Functional QA on dev site
- [ ] Panel renders on a seeded issue; score/verdict/checklist correct.
- [ ] Strong issue -> READY_FOR_REVIEW; thin issue -> NOT_READY.
- [ ] Secret fixture -> BLOCKED_SECRET_EXPOSURE, value never displayed/logged.
- [ ] Done-without-fix and critical-unassigned contradictions shown.
- [ ] Duplicate candidates plausible; self excluded.
- [ ] Permission boundary: user without issue access gets an error, no data.
- [ ] Rovo agent invokes audit action and reports verdict faithfully.
- [ ] MCP tools listed in Rovo Studio; each tool returns expected shape.
- [ ] Installation link works for a fresh site (judge path).

## Security audit
- [ ] Single scope `read:jira-work`; zero egress; no external fetch.
- [ ] All Jira calls `asUser()`; issue-key input strictly validated.
- [ ] No secret values in UI, logs, storage, repo, or video.
- [ ] No write actions; agent/skill cannot mutate Jira.
- [ ] Error messages do not leak issue content.

## Submission package
- [ ] Public YouTube demo < 5 minutes showing end-to-end working app.
- [ ] Category: Apps for Software Teams. Bonuses: Best Agents (Rovo),
      Best app with Atlassian MCP.
- [ ] Installation link + judge instructions verified.
- [ ] Final package shown to Gabe; explicit approval received before submit.
