import { test } from 'node:test'
import assert from 'node:assert/strict'
import { evaluateRequest, normalizeEntry } from '../src/lib/squid.js'
import { createDraft, listTypes, previewDraft } from '../src/lib/policyDraft.js'

const fallback = { id: 'default-deny', action: 'deny', conditions: ['all'] }
const rule = (...conditions) => ({ id: 'permit', action: 'allow', conditions })
const acl = (name, type, ...entries) => ({ name, type, entries })
const policy = (acls, rules = [rule('group'), fallback]) => ({ schema_version: 1, rules, acls })
const group = (type, ...entries) => policy([acl('group', type, ...entries)])

test('Warehouse v18 adds a source subnet while the exact inventory domain stays fixed', () => {
  // Synthetic warehouse-proxy versions from backend/app/portfolio_evidence.py.
  const snapshot = (version, ...networks) => ({
    ...policy([acl('inventory', 'dstdomain', 'inventory.ecorp.example'), acl('warehouse', 'src', ...networks)],
      [{ id: 'inventory', action: 'allow', conditions: ['warehouse', 'inventory'] }, fallback]),
    policy: 'warehouse-proxy', version,
  })
  const before = snapshot('v17', '192.0.2.64/28')
  const after = snapshot('v18', '192.0.2.64/28', '192.0.2.80/28')
  const request = { ip: '192.0.2.88', domain: 'inventory.ecorp.example' }
  const denied = evaluateRequest(before, request)
  const allowed = evaluateRequest(after, request)
  assert.equal(denied.decision, 'deny')
  assert.equal(denied.rule, 'default-deny')
  assert.deepEqual(denied.steps, [{ id: 'inventory', result: 'miss' }, { id: 'default-deny', result: 'match' }])
  assert.equal(allowed.decision, 'allow')
  assert.equal(allowed.rule, 'inventory')
  assert.match(allowed.reason, /warehouse matched 192\.0\.2\.80\/28/)
  assert.match(denied.reason, /No entry in warehouse/)
  assert.deepEqual(allowed.steps, [{ id: 'inventory', result: 'match' }])
  assert.equal(evaluateRequest(after, { ...request, domain: 'other.ecorp.example' }).decision, 'deny')
})

test('domain suffixes use label boundaries, exact names stay exact, and IP literals remain uncertain', () => {
  const exact = group('dstdomain', 'Example.TEST')
  const suffix = group('dstdomain', '.Example.Test', 'other.test')
  assert.equal(normalizeEntry('dstdomain', ' .Example.TEST. '), '.example.test')
  assert.equal(evaluateRequest(exact, { domain: 'api.example.test' }).decision, 'deny')
  assert.equal(evaluateRequest(exact, { domain: 'EXAMPLE.test.' }).decision, 'allow')
  for (const domain of ['example.test', 'api.example.test', 'another.api.Example.Test.', 'other.test']) {
    assert.equal(evaluateRequest(suffix, { domain }).decision, 'allow')
  }
  for (const domain of ['notexample.test', 'example.test.evil', 'sub.other.test']) {
    assert.equal(evaluateRequest(suffix, { domain }).decision, 'deny')
  }
  for (const domain of ['.example.test', 'https://example.test', '198.51.100.1', 'a..b', 'example.test:443']) {
    assert.equal(evaluateRequest(suffix, { domain }).decision, 'unknown')
  }
})

test('IPv4 addresses, CIDR endpoints, zero-bit prefixes and high-bit addresses compare numerically', () => {
  const allowed = (network, ip) => evaluateRequest(group('src', network), { ip }).decision
  for (const ip of ['192.0.2.80', '192.0.2.95']) assert.equal(allowed('192.0.2.80/28', ip), 'allow')
  for (const ip of ['192.0.2.79', '192.0.2.96']) assert.equal(allowed('192.0.2.80/28', ip), 'deny')
  assert.equal(allowed('0.0.0.0/0', '255.255.255.255'), 'allow')
  assert.equal(allowed('128.0.0.0/1', '127.255.255.255'), 'deny')
  assert.equal(allowed('203.0.113.8/32', '203.0.113.9'), 'deny')
  assert.equal(allowed('203.0.113.8', '203.0.113.8'), 'allow')
  assert.equal(allowed('0.0.0.0/0', '203.0.113.8/32'), 'unknown')
  assert.equal(allowed('0.0.0.0/0', '2001:db8::1'), 'unknown')
})

test('inclusive port ranges and negation respect the first matching rule', () => {
  const snapshot = policy([acl('safe', 'port', '1', '80', '443-445', '65535')], [
    { id: 'port-check', action: 'deny', conditions: ['!safe'] },
    rule('all'), fallback,
  ])
  for (const port of ['1', '80', '443', '444', '445', '65535']) {
    assert.equal(evaluateRequest(snapshot, { port }).decision, 'allow')
  }
  for (const port of ['2', '442', '446', '65534']) {
    const result = evaluateRequest(snapshot, { port })
    assert.equal(result.decision, 'deny')
    assert.deepEqual(result.steps, [{ id: 'port-check', result: 'match' }])
  }
  for (const port of ['', '0', '65536', '443-445', '443-443', '0443', '4.43e2', '0x1bb', 443]) {
    assert.equal(evaluateRequest(snapshot, { port }).decision, 'unknown')
  }
  assert.equal(evaluateRequest(policy([], [rule('!all'), fallback]), {}).decision, 'deny')
})

test('MAC matching is case-insensitive, normalized and exact', () => {
  const snapshot = group('arp', '02:00:5e:10:00:01')
  assert.equal(normalizeEntry('arp', '02-00-5E-10-00-01'), '02:00:5e:10:00:01')
  assert.equal(evaluateRequest(snapshot, { mac: '02:00:5E:10:00:01' }).decision, 'allow')
  assert.equal(evaluateRequest(snapshot, { mac: '02-00-5E-10-00-02' }).decision, 'deny')
  assert.equal(evaluateRequest(snapshot, { mac: '02-00-5E-10-00' }).decision, 'unknown')
})

test('unknowns stop evaluation unless another term definitively rules the entire line out', () => {
  const groups = [acl('web', 'port', '443'), acl('time', 'time', '08:00-17:00')]
  for (const unresolved of ['!Safe_ports', 'time', '!time', 'constructor', '!!all']) {
    for (const conditions of [[unresolved, 'web'], ['web', unresolved]]) {
      const snapshot = policy(groups, [rule(...conditions), fallback])
      const uncertain = evaluateRequest(snapshot, { port: '443' })
      assert.equal(uncertain.decision, 'unknown')
      assert.equal(uncertain.rule, 'permit')
      assert.deepEqual(uncertain.steps, [{ id: 'permit', result: 'unknown' }])
      assert.ok(uncertain.reason)
      assert.equal(evaluateRequest(snapshot, { port: '80' }).decision, 'deny')
    }
  }
  const missing = evaluateRequest(group('src', '192.0.2.1'), {})
  assert.equal(missing.decision, 'unknown')
  assert.match(missing.reason, /IPv4/)
  const implicit = evaluateRequest(policy(groups, [rule('web')]), { port: '80' })
  assert.equal(implicit.decision, 'unknown')
  assert.equal(implicit.rule, '')
  assert.deepEqual(implicit.steps, [{ id: 'permit', result: 'miss' }])
})

test('reject invalid ACL syntax, ambiguous references, unsafe lengths and unsupported snapshots', () => {
  for (const [type, values] of Object.entries({
    dstdomain: ['*.example.test', 'a-.example', '-bad', 'x'.repeat(64), 'q.example\n', 'ü.test', 'a.'.repeat(65)],
    arp: ['aa:bb:cc:dd:ee', 'aa:bb:cc:dd:ee:zz', 'aa-bb:cc:dd:ee:ff'],
    port: ['0', '65536', '1-', '80-79', '1-2-3', '+80', '01', '1e2', '0x50'],
    src: ['256.1.1.1', '1.2.3', '01.2.3.4', '192.0.2.1/', '0.0.0.0/00', '0.0.0.0/33', '1.2.3.4/1/2'],
  })) {
    for (const value of [...values, null, '', true, 123, {}]) assert.equal(normalizeEntry(type, value), null)
  }
  assert.equal(normalizeEntry('unsupported', '443'), null)
  const groups = [acl('group', 'port', '443'), acl('group', 'port', '80')]
  for (const snapshot of [null, {}, policy(groups), group('port', '443', 'bad'), group('port'),
    { ...group('port', '443'), schema_version: 2 }, policy([], [rule()])]) {
    assert.equal(evaluateRequest(snapshot, { port: '443' }).decision, 'unknown')
  }
})

const inventoryRequest = { domain: 'inventory.ecorp.example', port: '443', mac: '02:00:00:00:00:88' }

test('starter blocks domains before checking both the port and the device, then denies by default', () => {
  const draft = createDraft()
  assert.equal(draft.template, true)
  const { snapshot, errors } = previewDraft(draft)
  assert.deepEqual(errors, [])
  assert.deepEqual(snapshot.rules.map(r => r.id), ['block-domains', 'allow-devices', 'default-deny'])
  for (const domain of ['blocked.example.test', 'www.blocked.example.test', 'retired.example.test']) {
    const blocked = evaluateRequest(snapshot, { ...inventoryRequest, domain })
    assert.equal(blocked.decision, 'deny')
    assert.deepEqual(blocked.steps, [{ id: 'block-domains', result: 'match' }])
  }
  assert.equal(evaluateRequest(snapshot, inventoryRequest).decision, 'allow')
  assert.equal(evaluateRequest(snapshot, { ...inventoryRequest, port: '8443' }).decision, 'allow')
  for (const change of [{ port: '80' }, { mac: '02:00:00:00:00:12' }]) {
    const denied = evaluateRequest(snapshot, { ...inventoryRequest, ...change })
    assert.equal(denied.decision, 'deny')
    assert.equal(denied.rule, 'default-deny')
  }
  const [block, permit, deny] = draft.rules
  const reordered = previewDraft({ ...draft, rules: [permit, block, deny] })
  const request = { ...inventoryRequest, domain: 'blocked.example.test' }
  assert.equal(evaluateRequest(reordered.snapshot, request).decision, 'allow')
  assert.equal(evaluateRequest(snapshot, request).decision, 'deny')
})

test('editable lists normalize and deduplicate values, ignoring blank lines and comments', () => {
  const draft = createDraft()
  draft.lists = [
    '  # retired sites\r\n .BLOCKED.example.test.\r\n\n.blocked.example.test \nother.test',
    '443\n 443-443\n 8000-8080\n8000-8080',
    '02-00-5E-00-00-01\n02:00:5e:00:00:01',
  ]
  const { snapshot, errors } = previewDraft(draft)
  assert.deepEqual(errors, [])
  assert.deepEqual(snapshot.acls, [
    acl('ban_domains', 'dstdomain', '.blocked.example.test', 'other.test'),
    acl('allowed_ports', 'port', '443', '8000-8080'),
    acl('allowed_macs', 'arp', '02:00:5e:00:00:01'),
  ])
  assert.equal(evaluateRequest(snapshot, inventoryRequest).decision, 'deny')
  assert.equal(evaluateRequest(snapshot, { ...inventoryRequest, port: '8080', mac: '02:00:5e:00:00:01' }).decision, 'allow')
  assert.equal(evaluateRequest(previewDraft(createDraft()).snapshot, inventoryRequest).decision, 'allow')
})

test('draft errors identify the list and original line, with a 250-distinct-entry limit', () => {
  const draft = createDraft()
  draft.lists = ['# comment\n\nhttps://wrong.test', '443\n65536', 'invalid-mac']
  const { errors } = previewDraft(draft)
  assert.deepEqual(errors.map(error => error.index), [0, 1, 2])
  assert.match(errors[0].message, /line 3\b/i)
  assert.match(errors[1].message, /line 2\b/i)
  assert.match(errors[2].message, /line 1\b/i)

  const ports = createDraft()
  ports.lists[1] = Array.from({ length: 250 }, (_, i) => i + 1).join('\n') + '\n250'
  assert.deepEqual(previewDraft(ports).errors, [])
  ports.lists[1] += '\n251'
  const excess = previewDraft(ports).errors
  assert.equal(excess.length, 1)
  assert.equal(excess[0].index, 1)
  assert.match(excess[0].message, /250/)
})

test('editing a stored policy preserves negation, order and unsupported lists without copying import metadata', () => {
  const source = {
    ...policy([acl('clients', 'src', '192.0.2.64/28'), acl('office', 'time', 'MTWHF 09:00-17:00')],
      [{ id: 'off-hours', action: 'deny', conditions: ['clients', '!office'] }, rule('clients'), fallback]),
    id: 17, policy: 'warehouse-proxy', version: 'v17', imported_by: 'analyst',
    imported_at: '2026-12-10T12:30:00Z', exported_at: '2026-12-10T11:00:00Z',
  }
  const original = structuredClone(source)
  const draft = createDraft(source)
  assert.equal(draft.basedOn, 'v17')
  assert.equal(draft.template, false)
  assert.deepEqual(draft.lists, ['192.0.2.64/28', 'MTWHF 09:00-17:00'])
  assert.equal(listTypes.has('time'), false)
  assert.equal(listTypes.has('src'), true)
  draft.lists[0] += '\n192.0.2.80/28\n192.0.2.80/28'
  draft.lists[1] = 'ignored change to a read-only list'
  const { snapshot, errors } = previewDraft(draft)
  assert.deepEqual(errors, [])
  assert.deepEqual(snapshot, {
    schema_version: 1, policy: 'warehouse-proxy', version: 'v18', rules: original.rules,
    acls: [acl('clients', 'src', '192.0.2.64/28', '192.0.2.80/28'), original.acls[1]],
  })
  assert.equal(evaluateRequest(snapshot, { ip: '192.0.2.88' }).decision, 'unknown')
  draft.lists[0] = '192.0.2.80/33'
  assert.equal(previewDraft(draft).errors[0].index, 0)
  assert.deepEqual(source, original)
})

test('next version skips occupied labels only within the same policy', () => {
  const source = { ...group('port', '443'), policy: 'proxy', version: 'v17' }
  const rows = ['v1', 'v17', 'v18', 'v19'].map(version => ({ policy: 'proxy', version }))
  rows.push({ policy: 'unrelated', version: 'v20' })
  assert.equal(createDraft(source, rows).version, 'v20')
  assert.equal(createDraft({ ...source, version: 'baseline' }, rows).version, 'v2')
  assert.equal(createDraft().version, 'v1')
})
