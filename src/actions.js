import { createHash } from 'node:crypto';
import { auditIssue, canonicalSnapshot, checklistMarkdown, duplicateCandidates } from './core/audit.js';
import { fetchDuplicatePool, fetchIssue } from './jira.js';

// Read-only actions shared by the Rovo agent, the bundled skill, and the MCP
// server. Every Jira call runs as the invoking user, so Jira permissions are
// the authorization boundary. No action writes to Jira.
export async function auditIssueAction(payload) {
  const issue = await fetchIssue(payload?.issueKey);
  const audit = auditIssue(issue);
  const snapshotHash = createHash('sha256').update(canonicalSnapshot(issue, audit)).digest('hex');
  return { ...audit, snapshotHash, checklist: checklistMarkdown(audit) };
}

export async function findDuplicatesAction(payload) {
  const issue = await fetchIssue(payload?.issueKey);
  const pool = await fetchDuplicatePool(issue);
  return { issueKey: issue.key, candidates: duplicateCandidates(issue, pool), note: 'Similarity is a lead for human review, not proof of duplication.' };
}

export async function secretScanAction(payload) {
  const issue = await fetchIssue(payload?.issueKey);
  const audit = auditIssue(issue);
  return {
    issueKey: issue.key,
    exposed: audit.secretFindings.length > 0,
    findings: audit.secretFindings,
    instruction: audit.secretFindings.length
      ? 'Rotate the exposed credential(s), remove them from the issue record, and check access logs. ProofGate never returns secret values.'
      : 'No known secret pattern detected. This is not a guarantee that no secret is present.',
  };
}
