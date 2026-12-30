import { createContext } from 'react';

// Only the Inventory fixture is related to the bundled network evidence.
// Case titles and owners are editable, so identify it by its frozen finding.
export function isInventoryCase(item) {
  const finding = item?.finding;
  return finding?.ip_address === '192.0.2.88' && finding.rule_id === 'rate_abuse' &&
    /:\d{2}(?:\.0+)?(?:Z|[+-]\d{2}:\d{2})$/.test(finding.detected_at) &&
    Date.parse(finding.detected_at) === Date.parse('2026-12-10T11:15:50Z');
}

export const DemoEvidence = createContext(null);
