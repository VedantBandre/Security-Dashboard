import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isInventoryCase } from '../src/components/demoEvidence.js';
import { flows, networkEvidence, signIns } from '../src/utils/demoNetwork.js';

const finding = { ip_address: '192.0.2.88', rule_id: 'rate_abuse', detected_at: '2026-12-10T11:15:50Z' };

test('Inventory uses the frozen finding in summaries and details, independent of case edits', () => {
  assert.equal(isInventoryCase({ finding }), true);
  assert.equal(isInventoryCase({
    title: 'Renamed', owner: 'operator', status: 'resolved',
    finding: { ...finding, detected_at: '2026-12-10T12:15:50.000+01:00', evidence: [] },
  }), true);
  for (const patch of [
    { ip_address: '192.0.2.89' }, { rule_id: 'brute_force' },
    { detected_at: '2026-12-10T11:15:50.000001Z' }, { detected_at: '2026-12-10T11:15:50' },
    { detected_at: '2026-12-10T11:15:50.001Z' }, { detected_at: 'invalid' },
  ]) {
    assert.equal(isInventoryCase({ id: 4, title: 'Inventory client repeatedly renewed its session',
      finding: { ...finding, ...patch } }), false);
  }
  for (const item of [null, {}, { finding: null }]) assert.equal(isInventoryCase(item), false);
});

test('only the mapped connection inside the five-minute window matches the sign-in burst', () => {
  assert.equal(signIns.map(row => row.success ? 'S' : 'F').join(''), 'FSSSFSSSFSS');
  assert.equal(signIns.at(-1).time, '11:15:50');
  assert.deepEqual(flows.filter(flow => flow.match).map(flow => flow.id), ['CStockSync']);
  assert.match(networkEvidence('flow', 'CStockSync').detail, /192\.0\.2\.88:50124 → 192\.0\.2\.10:443/);
  assert.match(networkEvidence('flow', 'CSharedNAT').detail, /no mapping/);
  assert.match(networkEvidence('flow', 'CLateSync').detail, /11:20:50\.000001 UTC.*one microsecond/);
});

test('each capture link summarizes only the selected conversation', () => {
  const tcp = networkEvidence('capture', 'inventory-tcp');
  const udp = networkEvidence('capture', 'inventory-udp');
  assert.match(tcp.title, /TCP.*IPv4/);
  assert.match(tcp.detail, /192\.0\.2\.10:443.*2 packets.*152 wire bytes/);
  assert.match(udp.title, /UDP.*IPv6/);
  assert.match(udp.detail, /\[2001:db8::7\]:123.*2 packets.*168 wire bytes/);
  assert.doesNotMatch(udp.detail, /192\.0\.2/);
});

test('unknown, mismatched and whole-file links never resolve to evidence', () => {
  for (const [kind, id] of [
    ['capture', 'inventory.pcapng'], ['capture', 'CStockSync'], ['flow', 'inventory-tcp'],
    ['flow', 'missing'], ['other', 'CStockSync'],
  ]) assert.equal(networkEvidence(kind, id), null);
});
