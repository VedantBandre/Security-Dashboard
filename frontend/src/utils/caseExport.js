// Mirror the desktop export allowlist. Never serialize a case or an attachment directly.
const rules = ['brute_force', 'rate_abuse'];
const statuses = ['new', 'investigating', 'resolved'];
const decisions = new Map([['created', 'opened'], ['resolved', 'resolved'], ['reopened', 'reopened']]);

function timestamp(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(value)) return null;
  const time = Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

export function redactedCaseSummary(caseData, evidence, networkLinks = []) {
  const { status, finding, notes, history } = caseData ?? {};
  if (!statuses.includes(status) || !rules.includes(finding?.rule_id) ||
      ![notes, history, evidence, networkLinks].every(Array.isArray)) return null;

  const { rule_version, observed_count, threshold } = finding;
  if (![rule_version, observed_count, threshold].every(value => Number.isSafeInteger(value) && value >= 0)) return null;

  const opened = timestamp(caseData.created_at);
  const start = timestamp(finding.window_start);
  const end = timestamp(finding.window_end);
  if (!opened || !start || !end) return null;

  const events = [];
  for (const entry of history) {
    const action = decisions.get(entry?.action);
    if (!action) continue;
    const at = timestamp(entry.created_at);
    if (!at) return null;
    events.push({ action, at });
  }

  return {
    schema_version: 1,
    redacted: true,
    status,
    opened_at: opened,
    finding: { rule: finding.rule_id, rule_version, observed_count, threshold, window_start: start, window_end: end },
    notes: notes.length,
    report_findings: evidence.filter(item => item?.source?.type === 'scanner_finding').length,
    policy_comparisons: evidence.filter(item => item?.source?.type === 'firewall_comparison').length,
    connections: networkLinks.filter(item => item?.kind === 'flow').length,
    capture_summaries: networkLinks.filter(item => item?.kind === 'capture').length,
    history: events,
  };
}
