// Offline subset of Squid http_access. Never resolve hostnames or infer a
// missing ACL from the proxy's possible built-in or local configuration.
const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/
const port = value => /^[1-9]\d{0,4}$/.test(value) && Number(value) <= 65535
const label = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/

function ipv4(value) {
  const parts = value.split('.')
  if (parts.length !== 4 || !parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)) {
    return null
  }
  return parts.reduce((address, part) => address * 256 + Number(part), 0)
}

export function normalizeEntry(type, value) {
  if (typeof value !== 'string' || value.length > 128 || /[^\x20-\x7e]/.test(value)) return null
  const text = value.trim()
  if (type === 'dstdomain') {
    const domain = text.replace(/\.$/, '')
    const labels = domain.replace(/^\./, '').split('.')
    // IP literals can require reverse DNS, which is outside an offline preview.
    if (!labels.every(part => label.test(part)) || /^\d+$/.test(labels.at(-1))) return null
    return domain.toLowerCase()
  }
  if (type === 'port') {
    const [low, high = low, extra] = text.split('-')
    if (extra !== undefined || !port(low) || !port(high) || Number(low) > Number(high)) return null
    return low === high ? low : text
  }
  if (type === 'arp') {
    return /^([\da-f]{2}:){5}[\da-f]{2}$/i.test(text) || /^([\da-f]{2}-){5}[\da-f]{2}$/i.test(text)
      ? text.replaceAll('-', ':').toLowerCase() : null
  }
  if (type === 'src') {
    const [address, bits, extra] = text.split('/')
    if (extra !== undefined || ipv4(address) === null) return null
    if (bits !== undefined && (!/^(0|[1-9]\d?)$/.test(bits) || Number(bits) > 32)) return null
    return text
  }
  return null
}

function matches(type, entry, value) {
  if (type === 'dstdomain' && entry.startsWith('.')) {
    return value === entry.slice(1) || value.endsWith(entry)
  }
  if (type === 'port') {
    const [low, high = low] = entry.split('-').map(Number)
    return Number(value) >= low && Number(value) <= high
  }
  if (type === 'src') {
    const [address, bits = '32'] = entry.split('/')
    // Arithmetic keeps /0 and high-bit addresses out of signed 32-bit shifts.
    const size = 2 ** (32 - Number(bits))
    return Math.floor(ipv4(value) / size) === Math.floor(ipv4(address) / size)
  }
  return entry === value
}

const fields = new Map([
  ['dstdomain', ['domain', 'destination domain']],
  ['port', ['port', 'destination port']],
  ['arp', ['mac', 'client MAC address']],
  ['src', ['ip', 'client IPv4 address']],
])

function checkAcl(name, acl, request) {
  if (!acl) return { reason: 'Missing or ambiguous ACL ' + name + '.' }
  const field = fields.get(acl.type)
  if (!field) return { reason: 'Unsupported ACL type for ' + name + '.' }
  const [key, description] = field
  const raw = request?.[key]
  const value = normalizeEntry(acl.type, raw)
  if (value === null || (key === 'domain' && value.startsWith('.')) ||
      (key === 'ip' && value.includes('/')) || (key === 'port' && !port(raw.trim()))) {
    return { reason: 'Enter a valid ' + description + ' to check ' + name + '.' }
  }
  if (!Array.isArray(acl.entries) || !acl.entries.length || acl.entries.length > 250) {
    return { reason: 'Missing or invalid entries for ' + name + '.' }
  }
  const entries = Array.from(acl.entries, entry => normalizeEntry(acl.type, entry))
  if (entries.includes(null)) return { reason: 'Invalid entry in ' + name + '.' }
  const entry = entries.find(item => matches(acl.type, item, value))
  return { matched: entry !== undefined, entry }
}

function checkRule(conditions, lookup) {
  if (!Array.isArray(conditions) || !conditions.length || conditions.length > 16) {
    return { result: 'unknown', reason: 'The rule has missing or invalid conditions.' }
  }
  let reason
  const evidence = []
  for (const token of conditions) {
    const negated = typeof token === 'string' && token.startsWith('!')
    const name = negated ? token.slice(1) : token
    if (typeof name !== 'string' || !identifier.test(name)) {
      reason ??= 'The rule contains an invalid condition.'
      continue
    }
    const check = lookup(name)
    // An AND with a definite false is false even with another unknown term.
    if (check.matched === negated) {
      const why = negated ? name + ' matched a negated condition.' : 'No entry in ' + name + ' matched.'
      return { result: 'miss', reason: why }
    }
    reason ??= check.reason
    if (name !== 'all') evidence.push(negated ? 'No match in ' + name + '.' : name + ' matched ' + check.entry + '.')
  }
  return reason ? { result: 'unknown', reason } : { result: 'match', reason: evidence.join(' ') }
}

export function evaluateRequest(snapshot, request) {
  const steps = []
  const unknown = reason => ({ decision: 'unknown', rule: '', reason, steps })
  if ((snapshot?.schema_version !== undefined && snapshot.schema_version !== 1) ||
      !Array.isArray(snapshot?.rules) || snapshot.rules.length > 100 ||
      !Array.isArray(snapshot.acls) || snapshot.acls.length > 50) {
    return unknown('Use a version 1 policy snapshot with rules and ACLs.')
  }
  const groups = new Map()
  for (const acl of snapshot.acls) {
    if (typeof acl?.name === 'string') groups.set(acl.name, groups.has(acl.name) ? null : acl)
  }
  const results = new Map([['all', { matched: true }]])
  function lookup(name) {
    if (!results.has(name)) results.set(name, checkAcl(name, groups.get(name), request))
    return results.get(name)
  }
  let lastMiss
  for (const rule of snapshot.rules) {
    if (typeof rule?.id !== 'string' || !identifier.test(rule.id) || !['allow', 'deny'].includes(rule.action)) {
      return unknown('The snapshot contains an invalid rule.')
    }
    const { result, reason } = checkRule(rule.conditions, lookup)
    steps.push({ id: rule.id, result })
    if (result === 'miss') {
      lastMiss = reason
      continue
    }
    const explanation = reason || (lastMiss ? lastMiss + ' The fallback rule applies.' : 'This rule matches every request.')
    return { decision: result === 'match' ? rule.action : 'unknown', rule: rule.id, reason: explanation, steps }
  }
  return unknown('No rule matched. The preview needs an explicit fallback rule.')
}
