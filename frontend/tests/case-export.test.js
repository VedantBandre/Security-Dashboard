import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redactedCaseSummary } from '../src/utils/caseExport.js';

const secret = 'synthetic-canary';
const when = '2026-12-10T12:23:01.123456+01:00';
const utc = '2026-12-10T11:23:01.123Z';
const caseData = {
  id: 98374, title: secret, owner: secret, closure_reason: secret, revision: 98765,
  created_at: when, status: 'investigating',
  finding: {
    ip_address: '192.0.2.77', title: secret, evidence: [{ username: secret, service: secret }],
    rule_id: 'brute_force', rule_version: 1, observed_count: 6, threshold: 5,
    window_start: '2026-12-10T11:18:01Z', window_end: when,
  },
  notes: [{ author: secret, text: secret }],
  history: ['created', 'note_added', 'updated', 'resolved', 'reopened', secret].map(action =>
    ({ action, actor: secret, created_at: when, before: { owner: secret }, after: { title: secret } })),
};

test('exports only desktop summary fields and counts, never identities or raw evidence', () => {
  const evidence = ['scanner_finding', 'firewall_comparison', 'scanner_finding'].map(type => ({
    id: 98374, attached_by: secret, note: secret, source: { type, target: secret, policy: secret, finding: { message: secret } },
  }));
  const links = ['flow', 'capture', 'capture'].map(kind => ({
    kind, id: 98374, note: secret, path: secret, endpoint: secret, sha256: secret,
  }));
  const summary = redactedCaseSummary(caseData, evidence, links);
  assert.deepEqual(summary, {
    schema_version: 1, redacted: true, status: 'investigating', opened_at: utc,
    finding: {
      rule: 'brute_force', rule_version: 1, observed_count: 6, threshold: 5,
      window_start: '2026-12-10T11:18:01.000Z', window_end: utc,
    },
    notes: 1, report_findings: 2, policy_comparisons: 1, connections: 1, capture_summaries: 2,
    history: ['opened', 'resolved', 'reopened'].map(action => ({ action, at: utc })),
  });
  assert.doesNotMatch(JSON.stringify(summary), /synthetic-canary|192\.0\.2\.77|98374|98765/);
});

test('counts empty collections without loading other cases or guessing missing evidence', () => {
  const empty = { ...caseData, status: 'new', notes: [], history: [], finding: { ...caseData.finding, rule_id: 'rate_abuse' } };
  const summary = redactedCaseSummary(empty, []);
  assert.equal(summary.finding.rule, 'rate_abuse');
  assert.equal(summary.status, 'new');
  assert.deepEqual(summary.history, []);
  for (const field of ['notes', 'report_findings', 'policy_comparisons', 'connections', 'capture_summaries']) {
    assert.equal(summary[field], 0);
  }
  assert.equal(redactedCaseSummary(empty, null), null);
  assert.equal(redactedCaseSummary(empty, [], null), null);
});

test('rejects unexpected values even inside otherwise allowed fields', () => {
  for (const patch of [
    { status: secret }, { created_at: secret }, { history: [{ action: 'resolved', created_at: secret }] },
    { notes: { length: secret } }, { finding: null },
  ]) assert.equal(redactedCaseSummary({ ...caseData, ...patch }, []), null);
  for (const patch of [
    { rule_id: secret }, { rule_version: { username: secret } }, { observed_count: -1 },
    { threshold: '5' }, { window_start: when + secret }, { window_end: '2026-12-10' },
  ]) {
    const finding = { ...caseData.finding, ...patch };
    assert.equal(redactedCaseSummary({ ...caseData, finding }, []), null);
  }
});
