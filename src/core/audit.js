// ProofGate core audit engine.
// Pure, deterministic, dependency-free: the same code runs in Forge functions,
// Rovo/MCP actions, and local unit tests. It never claims a vulnerability is
// validated; it audits whether the *record* supports the claim being made.

const PLACEHOLDER = /(example|sample|placeholder|redacted|xxxx|<[^>]+>|\$\{|process\.env|your[-_ ]?(api[-_ ]?key|token|secret))/i;

const SECRET_PATTERNS = [
  { type: 'private-key', label: 'Private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { type: 'aws-access-key', label: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { type: 'github-token', label: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { type: 'jwt', label: 'JSON Web Token', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { type: 'bearer-token', label: 'Bearer token', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b/g },
  { type: 'generic-secret-assignment', label: 'Secret assignment', re: /\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd)\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{16,})["']?/gi },
];

export function adfToText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (Array.isArray(node)) return node.map(adfToText).filter(Boolean).join('\n');
  const parts = [];
  if (typeof node.text === 'string') parts.push(node.text);
  if (node.attrs?.url) parts.push(node.attrs.url);
  if (Array.isArray(node.content)) parts.push(node.content.map(adfToText).filter(Boolean).join(' '));
  return parts.filter(Boolean).join(' ').trim();
}

export function scanSecrets(text, location = 'text') {
  const findings = [];
  const source = String(text || '');
  for (const pattern of SECRET_PATTERNS) {
    pattern.re.lastIndex = 0;
    let match;
    while ((match = pattern.re.exec(source)) !== null) {
      const raw = match[1] || match[0];
      if (PLACEHOLDER.test(raw) || PLACEHOLDER.test(source.slice(Math.max(0, match.index - 40), match.index + match[0].length + 20))) continue;
      findings.push({ type: pattern.type, label: pattern.label, location, redacted: '[REDACTED]' });
      if (findings.length >= 25) return findings;
    }
  }
  return findings;
}

const has = (text, re) => re.test(text);
const countMatches = (text, re) => (text.match(re) || []).length;

function check(id, label, weight, passed, detail, fix) {
  return { id, label, weight, passed: Boolean(passed), detail, fix: passed ? null : fix };
}

export function auditIssue(issue, options = {}) {
  const now = options.now ? new Date(options.now) : new Date();
  const summary = String(issue.summary || '');
  const description = String(issue.descriptionText || adfToText(issue.description) || '');
  const comments = issue.comments || [];
  const commentText = comments.map((c) => c.bodyText || adfToText(c.body)).join('\n');
  const corpus = `${summary}\n${description}\n${commentText}`;
  const attachments = issue.attachments || [];
  const links = issue.links || [];
  const remoteLinks = issue.remoteLinks || [];
  const labels = (issue.labels || []).map((l) => String(l).toLowerCase());
  const status = String(issue.status || '').toLowerCase();
  const priority = String(issue.priority || '').toLowerCase();
  const isDone = /(done|resolved|closed|fixed|released)/.test(status);
  const urls = corpus.match(/https?:\/\/[^\s)>\]]+/gi) || [];

  const secretFindings = [
    ...scanSecrets(description, 'description'),
    ...comments.flatMap((c, i) => scanSecrets(c.bodyText || adfToText(c.body), `comment-${i + 1}`)),
  ];

  const checks = [
    check('scope-asset', 'Affected asset / scope identified', 12,
      has(corpus, /(scope|asset|endpoint|domain|host|url|repository|repo|contract|address|version|environment|production|staging)/i) && (urls.length > 0 || has(corpus, /\b[a-z0-9-]+\.[a-z]{2,}\b/i)),
      urls.length ? `${urls.length} URL reference(s) found.` : 'No concrete asset reference found.',
      'Name the exact in-scope asset, endpoint, version, and environment.'),
    check('authorization', 'Authorization / program reference', 12,
      has(corpus, /(authori[sz]ed|authorization|in[- ]scope|program rules|bug bounty|pentest|permission|safe harbor|scope policy)/i),
      'Looks for an explicit authorization or program-scope reference.',
      'Link the program policy or written authorization that covers this asset and method.'),
    check('reproduction', 'Reproducible steps', 16,
      has(corpus, /(steps to reproduce|reproduction|reproduce|precondition|request|response|curl|payload|proof of concept|\bpoc\b)/i) && description.length >= 180,
      `Description length: ${description.length} characters.`,
      'Add prerequisites and exact, minimal reproduction steps a reviewer can repeat safely.'),
    check('expected-actual', 'Expected vs actual behaviour', 10,
      has(corpus, /expected/i) && has(corpus, /(actual|observed|instead)/i),
      'Both expected and observed behaviour should be stated.',
      'State the expected secure behaviour and the actual observed behaviour separately.'),
    check('evidence', 'Evidence attached or linked', 14,
      attachments.length > 0 || remoteLinks.length > 0 || urls.length >= 2,
      `${attachments.length} attachment(s), ${remoteLinks.length} remote link(s), ${urls.length} URL(s).`,
      'Attach redacted evidence or link the request/response, log, screenshot, or commit.'),
    check('impact', 'Demonstrated impact', 12,
      has(corpus, /(impact|attacker|unauthori[sz]ed|data exposure|account takeover|privilege|funds|denial of service|integrity|confidentiality|availability)/i),
      'Impact must describe who is affected and what an attacker can actually do.',
      'Describe demonstrated impact, affected users/assets, and prerequisites — not theory alone.'),
    check('severity-rationale', 'Severity rationale', 8,
      has(corpus, /(cvss|severity|critical|high|medium|low)\b/i) && has(corpus, /(because|due to|requires|prerequisite|authenticated|unauthenticated|privileges|user interaction)/i),
      'Severity needs a reason tied to prerequisites and impact.',
      'Explain severity from prerequisites, privileges, interaction, and demonstrated impact.'),
    check('context', 'Version / environment / affected users', 6,
      has(corpus, /(version|build|environment|browser|device|users? affected|tenant|account|role)/i),
      'Reviewers need the affected version, environment, and user/role context.',
      'Record version/build, environment, role, and who is affected.'),
    check('traceability', 'Linked work / remediation traceability', 10,
      links.length > 0 || remoteLinks.length > 0 || has(corpus, /(pull request|merge request|commit|fix|remediation|patch|release)/i),
      `${links.length} issue link(s), ${remoteLinks.length} remote link(s).`,
      'Link the remediation issue, pull request, commit, or release that addresses this finding.'),
  ];

  const contradictions = [];
  if (isDone && !has(corpus, /(fix|patch|commit|pull request|merge request|release|verified|retest|regression test)/i)) {
    contradictions.push({ id: 'done-without-fix-evidence', severity: 'high', message: 'Issue is Done/Resolved but the record contains no fix, release, retest, or regression-test evidence.' });
  }
  if (/(critical|highest)/.test(priority) && !issue.assignee) {
    contradictions.push({ id: 'critical-unassigned', severity: 'high', message: 'Critical/Highest priority issue has no assignee.' });
  }
  if (labels.includes('duplicate') && links.length === 0) {
    contradictions.push({ id: 'duplicate-without-link', severity: 'medium', message: 'Labelled duplicate but no linked original issue is present.' });
  }
  if (issue.updated) {
    const ageDays = Math.floor((now - new Date(issue.updated)) / 86400000);
    if (!isDone && /(critical|highest|high)/.test(priority) && ageDays >= 14) {
      contradictions.push({ id: 'stale-high-severity', severity: 'medium', message: `High-severity open issue has not been updated for ${ageDays} days.` });
    }
  }
  if (secretFindings.length > 0) {
    contradictions.push({ id: 'secret-exposure', severity: 'critical', message: `${secretFindings.length} possible secret(s) detected in the issue record. Values are redacted; rotate and remove them.` });
  }

  const earned = checks.filter((c) => c.passed).reduce((sum, c) => sum + c.weight, 0);
  const penalty = contradictions.reduce((sum, c) => sum + ({ critical: 25, high: 12, medium: 6 }[c.severity] || 0), 0);
  const score = Math.max(0, Math.min(100, earned - penalty));
  const blockers = [
    ...checks.filter((c) => !c.passed && c.weight >= 12).map((c) => c.label),
    ...contradictions.filter((c) => c.severity === 'critical' || c.severity === 'high').map((c) => c.message),
  ];
  const verdict = secretFindings.length > 0
    ? 'BLOCKED_SECRET_EXPOSURE'
    : score >= 85 && blockers.length === 0
      ? 'READY_FOR_REVIEW'
      : score >= 60
        ? 'NEEDS_EVIDENCE'
        : 'NOT_READY';

  return {
    issueKey: issue.key || null,
    score,
    grade: score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'E',
    verdict,
    checks,
    contradictions,
    secretFindings,
    blockers,
    evidence: { attachments: attachments.length, issueLinks: links.length, remoteLinks: remoteLinks.length, urls: urls.length, comments: comments.length },
    disclaimer: 'ProofGate audits record completeness and consistency. It does not validate that a vulnerability exists.',
  };
}

function tokens(text) {
  return new Set(String(text || '').toLowerCase().replace(/[^a-z0-9\s-]/g, ' ').split(/\s+/).filter((w) => w.length > 2));
}

export function duplicateCandidates(issue, candidates, threshold = 0.35) {
  const mine = tokens(`${issue.summary || ''} ${issue.descriptionText || ''}`);
  return (candidates || [])
    .filter((c) => c.key !== issue.key)
    .map((c) => {
      const theirs = tokens(`${c.summary || ''} ${c.descriptionText || ''}`);
      const intersection = [...mine].filter((w) => theirs.has(w)).length;
      const union = new Set([...mine, ...theirs]).size || 1;
      return { key: c.key, summary: c.summary || '', status: c.status || null, similarity: Math.round((intersection / union) * 100) / 100 };
    })
    .filter((c) => c.similarity >= threshold)
    .sort((a, b) => b.similarity - a.similarity)
    .slice(0, 10);
}

export function canonicalSnapshot(issue, audit) {
  const snapshot = {
    key: issue.key || null,
    summary: issue.summary || '',
    status: issue.status || null,
    priority: issue.priority || null,
    updated: issue.updated || null,
    score: audit.score,
    verdict: audit.verdict,
    failedChecks: audit.checks.filter((c) => !c.passed).map((c) => c.id).sort(),
    contradictions: audit.contradictions.map((c) => c.id).sort(),
  };
  return JSON.stringify(snapshot, Object.keys(snapshot).sort());
}

export function checklistMarkdown(audit) {
  const lines = [
    `## ProofGate audit — ${audit.issueKey || 'issue'}`,
    '',
    `Score: **${audit.score}/100 (${audit.grade})** · Verdict: **${audit.verdict}**`,
    '',
    ...audit.checks.map((c) => `- [${c.passed ? 'x' : ' '}] ${c.label}${c.passed ? '' : ` — ${c.fix}`}`),
  ];
  if (audit.contradictions.length) {
    lines.push('', '### Contradictions', ...audit.contradictions.map((c) => `- **${c.severity.toUpperCase()}**: ${c.message}`));
  }
  lines.push('', `_${audit.disclaimer}_`);
  return lines.join('\n');
}
