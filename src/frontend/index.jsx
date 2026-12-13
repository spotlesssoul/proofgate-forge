import React, { useEffect, useState } from 'react';
import ForgeReconciler, { Button, Heading, Inline, Lozenge, SectionMessage, Spinner, Stack, Text } from '@forge/react';
import { invoke, view } from '@forge/bridge';

const verdictAppearance = {
  READY_FOR_REVIEW: 'success',
  NEEDS_EVIDENCE: 'moved',
  NOT_READY: 'removed',
  BLOCKED_SECRET_EXPOSURE: 'removed',
};

const App = () => {
  const [state, setState] = useState({ loading: true, error: null, data: null, issueKey: null });

  const load = async (issueKey) => {
    setState((s) => ({ ...s, loading: true, error: null }));
    try {
      const data = await invoke('getAudit', { issueKey });
      setState({ loading: false, error: null, data, issueKey });
    } catch (error) {
      setState({ loading: false, error: error.message || 'Audit failed.', data: null, issueKey });
    }
  };

  useEffect(() => {
    view.getContext().then((context) => {
      const issueKey = context?.extension?.issue?.key;
      if (issueKey) load(issueKey);
      else setState({ loading: false, error: 'Open ProofGate from a Jira issue to audit it.', data: null, issueKey: null });
    });
  }, []);

  if (state.loading) return <Inline space="space.100"><Spinner /><Text>Auditing evidence, scope, and consistency…</Text></Inline>;
  if (state.error) return <SectionMessage appearance="error"><Text>{state.error}</Text></SectionMessage>;

  const { audit, duplicates } = state.data;
  return (
    <Stack space="space.200">
      <Inline space="space.100" alignBlock="center">
        <Heading as="h3">{audit.score}/100 · Grade {audit.grade}</Heading>
        <Lozenge appearance={verdictAppearance[audit.verdict] || 'default'}>{audit.verdict.replaceAll('_', ' ')}</Lozenge>
      </Inline>
      <Text>No evidence, no done. ProofGate checks whether this record supports its claim — it does not validate the vulnerability itself.</Text>

      {audit.secretFindings.length > 0 && (
        <SectionMessage appearance="error">
          <Text>{audit.secretFindings.length} possible secret(s) detected ({audit.secretFindings.map((f) => f.label).join(', ')}). Values are redacted. Rotate and remove them now.</Text>
        </SectionMessage>
      )}

      <Heading as="h4">Evidence gate</Heading>
      <Stack space="space.050">
        {audit.checks.map((c) => (
          <Inline key={c.id} space="space.100">
            <Lozenge appearance={c.passed ? 'success' : 'removed'}>{c.passed ? 'PASS' : 'MISS'}</Lozenge>
            <Text>{c.label}{c.passed ? '' : ` — ${c.fix}`}</Text>
          </Inline>
        ))}
      </Stack>

      {audit.contradictions.length > 0 && (
        <Stack space="space.050">
          <Heading as="h4">Contradictions</Heading>
          {audit.contradictions.map((c) => <Text key={c.id}>[{c.severity.toUpperCase()}] {c.message}</Text>)}
        </Stack>
      )}

      {duplicates.length > 0 && (
        <Stack space="space.050">
          <Heading as="h4">Possible duplicates (human review)</Heading>
          {duplicates.map((d) => <Text key={d.key}>{d.key} · {Math.round(d.similarity * 100)}% similar · {d.summary}</Text>)}
        </Stack>
      )}

      <Text>Snapshot SHA-256: {audit.snapshotHash}</Text>
      <Button onClick={() => load(state.issueKey)}>Re-audit</Button>
    </Stack>
  );
};

ForgeReconciler.render(<App />);
