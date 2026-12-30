import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { evaluateRequest } from '../src/lib/squid.js'

const script = fileURLToPath(new URL('../../scripts/squid-snapshot.mjs', import.meta.url))

function copies(t) {
  const folder = mkdtempSync(join(tmpdir(), 'squid-export-'))
  t.after(() => rmSync(folder, { recursive: true, force: true }))
  const file = name => join(folder, name)
  const write = (name, value) => writeFileSync(file(name), value)
  write('ban_domains.txt', '# synthetic-canary\r\n.Blocked.Test\r\n.blocked.test\n')
  write('allowed_ports.txt', '443\n 443-443\n8080-8088')
  write('allowed_mac.txt', '02-00-5E-00-00-88\n02:00:5e:00:00:88')
  write('squid.conf', 'synthetic-canary')
  const run = (policy = 'review', version = 'v9') => {
    const result = spawnSync(process.execPath, [script, folder, policy, version, file('review.json')],
      { cwd: folder, encoding: 'utf8', timeout: 5000 })
    assert.ifError(result.error)
    const logs = result.stdout + result.stderr
    assert.ok(!logs.includes(folder))
    assert.doesNotMatch(logs, /synthetic-canary|blocked\.test|02:00:5e/i)
    assert.match(logs, /starter rules.*port AND device.*No live squid\.conf/)
    return result.status
  }
  return { run, file, write, output: file('review.json') }
}

test('authorized copies produce an exclusive private v1 snapshot using the explicit starter rules', t => {
  const { run, output } = copies(t)
  assert.equal(run(), 0)
  const content = readFileSync(output, 'utf8')
  assert.doesNotMatch(content, /synthetic-canary/)
  const data = JSON.parse(content)
  assert.equal(data.schema_version, 1)
  assert.equal(data.policy, 'review')
  assert.equal(data.version, 'v9')
  assert.equal(new Date(data.exported_at).toISOString(), data.exported_at)
  assert.deepEqual(data.acls.map(group => group.entries), [['.blocked.test'], ['443', '8080-8088'], ['02:00:5e:00:00:88']])
  const request = { domain: 'other.test', port: '8088', mac: '02:00:5e:00:00:88' }
  assert.equal(evaluateRequest(data, request).decision, 'allow')
  for (const change of [{ domain: 'www.blocked.test' }, { port: '80' }, { mac: '02:00:5e:00:00:99' }]) {
    assert.equal(evaluateRequest(data, { ...request, ...change }).decision, 'deny')
  }
  if (process.platform !== 'win32') assert.equal(statSync(output).mode & 0o777, 0o600)
  assert.equal(run('review', 'v10'), 1)
  assert.equal(readFileSync(output, 'utf8'), content)
})

test('invalid identifiers, empty, malformed and oversized copies never produce a snapshot', t => {
  const { run, write, output } = copies(t)
  assert.equal(run('../synthetic-canary'), 1)
  assert.equal(run('review', 'v'.repeat(65)), 1)
  for (const data of ['', ' # comment\n\n', '443\nsynthetic-canary', Buffer.from([255]), '#'.repeat(65532) + '\n443\n']) {
    write('allowed_ports.txt', data)
    assert.equal(run(), 1)
  }
  assert.equal(existsSync(output), false)
})

test('a symlink or directory cannot substitute for a list copy', { skip: process.platform === 'win32' }, t => {
  const { run, file, output } = copies(t)
  const target = file('allowed_ports.txt')
  rmSync(target)
  writeFileSync(file('real-ports.txt'), '443')
  symlinkSync(file('real-ports.txt'), target)
  assert.equal(run(), 1)
  rmSync(target)
  mkdirSync(target)
  assert.equal(run(), 1)
  assert.equal(existsSync(output), false)
})
