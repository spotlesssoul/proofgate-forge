import Resolver from '@forge/resolver';
import { auditIssueAction, findDuplicatesAction } from '../actions.js';

const resolver = new Resolver();

resolver.define('getAudit', async ({ payload }) => {
  const [audit, duplicates] = await Promise.all([
    auditIssueAction(payload),
    findDuplicatesAction(payload).catch(() => ({ candidates: [] })),
  ]);
  return { audit, duplicates: duplicates.candidates };
});

export const handler = resolver.getDefinitions();
