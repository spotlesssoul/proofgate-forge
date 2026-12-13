import test from 'node:test';
import assert from 'node:assert/strict';
import { adfToText, auditIssue, canonicalSnapshot, checklistMarkdown, duplicateCandidates, scanSecrets } from '../src/core/audit.js';

const strongIssue = {
  key: 'SEC-1',
  summary: 'IDOR exposes other tenant invoices',
  descriptionText: `Scope asset: https://api.example.com/v1/invoices endpoint, production environment, version 4.2.1.
Authorization: in-scope under the bug bounty program rules for api.example.com.
Steps to reproduce: precondition is an authenticated low-privilege tenant user. Send GET /v1/invoices/1002 with the request shown in the attached evidence and observe the response.
Expected: 403 for another tenant invoice. Actual: 200 with invoice data instead.
Impact: an authenticated attacker can read other tenant users affected data, a confidentiality breach.
Severity high because it requires authenticated access but no user interaction and exposes tenant data.
Evidence: https://example.com/evidence/request-response and pull request fix linked.`,
  status: 'In Progress', priority: 'High', assignee: 'Gabe', labels: ['security'],
  attachments: [{ filename: 'evidence.txt' }], links: [{ key: 'SEC-2' }], remoteLinks: [{ url: 'https://example.com/pr/1' }],
  comments: [{ bodyText: 'Retest planned after patch release.' }], updated: '2026-12-13T00:00:00Z',
};

test('strong record is ready for review', () => {
  const audit = auditIssue(strongIssue, { now: '2026-12-13T12:00:00Z' });
  assert.equal(audit.verdict, 'READY_FOR_REVIEW');
  assert.ok(audit.score >= 85);
  assert.equal(audit.blockers.length, 0);
});

test('thin record is not ready and lists blockers', () => {
  const audit = auditIssue({ key: 'SEC-9', summary: 'Bug', descriptionText: 'It breaks.', status: 'To Do', priority: 'Medium' });
  assert.equal(audit.verdict, 'NOT_READY');
  assert.ok(audit.blockers.length >= 3);
});

test('secret exposure blocks and never echoes the value', () => {
  const secret = 'ghp_' + 'A'.repeat(36);
  const audit = auditIssue({ ...strongIssue, descriptionText: `${strongIssue.descriptionText}\nToken: ${secret}` });
  assert.equal(audit.verdict, 'BLOCKED_SECRET_EXPOSURE');
  assert.ok(!JSON.stringify(audit).includes(secret));
  assert.equal(audit.secretFindings[0].redacted, '[REDACTED]');
});

test('placeholder secrets are not flagged', () => {
  assert.equal(scanSecrets('api_key = "your-api-key-placeholder-value"').length, 0);
  assert.equal(scanSecrets('Authorization: Bearer <token>').length, 0);
});

test('private key and AWS key patterns are detected', () => {
  const findings = scanSecrets('-----BEGIN PRIVATE KEY-----\nAKIA1234567890ABCDEF');
  assert.deepEqual(findings.map((f) => f.type).sort(), ['aws-access-key', 'private-key']);
});

test('done without fix evidence is a contradiction', () => {
  const audit = auditIssue({ key: 'SEC-3', summary: 'XSS in profile', descriptionText: 'Reflected XSS.', status: 'Done', priority: 'High', assignee: 'A' });
  assert.ok(audit.contradictions.some((c) => c.id === 'done-without-fix-evidence'));
});

test('critical unassigned and stale high severity are flagged', () => {
  const audit = auditIssue({ key: 'SEC-4', summary: 'Auth bypass', descriptionText: 'x', status: 'To Do', priority: 'Critical', assignee: null, updated: '2026-11-01T00:00:00Z' }, { now: '2026-12-13T00:00:00Z' });
  assert.ok(audit.contradictions.some((c) => c.id === 'critical-unassigned'));
  assert.ok(audit.contradictions.some((c) => c.id === 'stale-high-severity'));
});

test('duplicate label without link is flagged', () => {
  const audit = auditIssue({ key: 'SEC-5', summary: 'Dup', descriptionText: 'x', status: 'To Do', priority: 'Low', labels: ['duplicate'], links: [] });
  assert.ok(audit.contradictions.some((c) => c.id === 'duplicate-without-link'));
});

test('ADF text extraction includes nested text and links', () => {
  const adf = { type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'See ' }, { type: 'text', text: 'policy', marks: [{ type: 'link', attrs: { href: 'https://example.com/policy' } }] }] }] };
  assert.match(adfToText(adf), /See policy/);
});

test('duplicate candidates rank similar issues and exclude self', () => {
  const issue = { key: 'SEC-1', summary: 'IDOR exposes tenant invoices', descriptionText: 'authenticated user reads other tenant invoice data' };
  const result = duplicateCandidates(issue, [
    issue,
    { key: 'SEC-2', summary: 'Tenant invoice IDOR', descriptionText: 'authenticated user reads other tenant invoice records', status: 'Done' },
    { key: 'SEC-3', summary: 'Button colour', descriptionText: 'make the button blue' },
  ]);
  assert.equal(result.length, 1);
  assert.equal(result[0].key, 'SEC-2');
});

test('canonical snapshot is stable and checklist is markdown', () => {
  const audit = auditIssue(strongIssue, { now: '2026-12-13T12:00:00Z' });
  assert.equal(canonicalSnapshot(strongIssue, audit), canonicalSnapshot({ ...strongIssue }, audit));
  assert.match(checklistMarkdown(audit), /ProofGate audit — SEC-1/);
  assert.match(checklistMarkdown(audit), /does not validate/);
});

test('score is bounded 0..100 even with many contradictions', () => {
  const audit = auditIssue({ key: 'X-1', summary: '', descriptionText: 'ghp_' + 'B'.repeat(36), status: 'Done', priority: 'Critical', labels: ['duplicate'] });
  assert.ok(audit.score >= 0 && audit.score <= 100);
});
