import { normalizeEntry } from './squid.js';

export const listTypes = new Map([
  ['dstdomain', ['Destination domains', '.example.test', 'ban_domains.txt']],
  ['port', ['Destination ports', '443 or 8000-8080', 'allowed_ports.txt']],
  ['arp', ['Device MAC addresses', '02:00:00:00:00:88', 'allowed_mac.txt']],
  ['src', ['Client networks', '192.0.2.80/28', '']],
]);

// Proposed access order, independent of any deployed squid.conf.
const starter = {
  policy: 'custom-proxy',
  rules: [
    { id: 'block-domains', action: 'deny', conditions: ['ban_domains'] },
    { id: 'allow-devices', action: 'allow', conditions: ['allowed_ports', 'allowed_macs'] },
    { id: 'default-deny', action: 'deny', conditions: ['all'] },
  ],
  acls: [
    { name: 'ban_domains', type: 'dstdomain', entries: ['.blocked.example.test', '.retired.example.test'] },
    { name: 'allowed_ports', type: 'port', entries: ['443', '8443'] },
    { name: 'allowed_macs', type: 'arp', entries: ['02:00:00:00:00:88'] },
  ],
};

export function createDraft(source = starter, rows = []) {
  const versions = new Set(rows.filter(row => row.policy === source.policy).map(row => row.version));
  const previous = /^v([0-9]{1,9})$/.exec(source.version);
  let number = previous ? Number(previous[1]) + 1 : 1;
  while (versions.has('v' + number)) number++;
  return {
    policy: source.policy, version: 'v' + number,
    rules: source.rules, acls: source.acls, lists: source.acls.map(acl => acl.entries.join('\n')),
    template: source === starter, basedOn: source.version,
  };
}

export function previewDraft(draft) {
  const errors = [];
  const acls = draft.acls.map((group, i) => {
    const format = listTypes.get(group.type);
    if (!format || draft.lists[i] === group.entries.join('\n')) return group;
    const entries = new Set();
    for (const [line, raw] of draft.lists[i].split('\n').entries()) {
      const value = raw.trim();
      if (!value || value.startsWith('#')) continue;
      const clean = normalizeEntry(group.type, value);
      if (!clean) {
        errors.push({ index: i, message: 'Check line ' + (line + 1) + '. Expected a value like ' + format[1] + '.' });
        break;
      }
      entries.add(clean);
      if (entries.size > 250) {
        errors.push({ index: i, message: 'Use at most 250 distinct entries.' });
        break;
      }
    }
    return { ...group, entries: [...entries] };
  });
  const { policy, version, rules } = draft;
  return { snapshot: { schema_version: 1, policy, version, rules, acls }, errors };
}
