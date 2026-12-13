import api, { route } from '@forge/api';
import { adfToText } from './core/audit.js';

const ISSUE_KEY = /^[A-Z][A-Z0-9_]*-\d+$/;

export function assertIssueKey(issueKey) {
  if (!ISSUE_KEY.test(String(issueKey || ''))) throw new Error('A valid Jira issue key is required, for example SEC-123.');
  return String(issueKey);
}

async function jiraJson(path, options) {
  const response = await api.asUser().requestJira(path, {
    ...options,
    headers: { Accept: 'application/json', 'Content-Type': 'application/json', ...(options?.headers || {}) },
  });
  if (!response.ok) throw new Error(`Jira request failed (${response.status}). Check that the issue exists and you can view it.`);
  return response.json();
}

export function normalizeIssue(raw) {
  const f = raw.fields || {};
  return {
    key: raw.key,
    summary: f.summary || '',
    descriptionText: adfToText(f.description),
    status: f.status?.name || null,
    priority: f.priority?.name || null,
    assignee: f.assignee?.displayName || null,
    labels: f.labels || [],
    attachments: (f.attachment || []).map((a) => ({ filename: a.filename, size: a.size })),
    links: (f.issuelinks || []).map((l) => ({ key: l.outwardIssue?.key || l.inwardIssue?.key, type: l.type?.name })),
    remoteLinks: [],
    comments: (f.comment?.comments || []).map((c) => ({ bodyText: adfToText(c.body), created: c.created })),
    updated: f.updated || null,
    created: f.created || null,
  };
}

export async function fetchIssue(issueKey) {
  const key = assertIssueKey(issueKey);
  const fields = 'summary,description,status,priority,assignee,labels,attachment,issuelinks,comment,updated,created';
  const raw = await jiraJson(route`/rest/api/3/issue/${key}?fields=${fields}`);
  const issue = normalizeIssue(raw);
  try {
    const remote = await jiraJson(route`/rest/api/3/issue/${key}/remotelink`);
    issue.remoteLinks = (Array.isArray(remote) ? remote : []).map((r) => ({ url: r.object?.url, title: r.object?.title })).filter((r) => r.url);
  } catch {
    issue.remoteLinks = []; // Remote links are enrichment; the audit still runs without them.
  }
  return issue;
}

export async function fetchDuplicatePool(issue) {
  const project = String(issue.key || '').split('-')[0];
  const body = {
    jql: `project = ${project} ORDER BY updated DESC`,
    maxResults: 50,
    fields: ['summary', 'description', 'status'],
  };
  const raw = await jiraJson(route`/rest/api/3/search/jql`, { method: 'POST', body: JSON.stringify(body) });
  return (raw.issues || []).map((candidate) => ({
    key: candidate.key,
    summary: candidate.fields?.summary || '',
    descriptionText: adfToText(candidate.fields?.description),
    status: candidate.fields?.status?.name || null,
  }));
}
