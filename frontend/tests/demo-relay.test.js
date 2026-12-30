import { test } from 'node:test'
import assert from 'node:assert/strict'
import relay from '../api/demo.js'

const origin = 'https://demo.example'
const render = 'https://security-dashboard-sqlite-demo-7jo3.onrender.com'
const write = { origin, 'x-csrftoken': 'token', 'content-type': 'application/json' }
function request(path, method = 'GET', headers = {}, body) {
  return relay.fetch(new Request(origin + '/api/demo?path=' + encodeURIComponent(path), {
    method, headers, body,
  }))
}

test('only known method, target and query combinations reach Django', async t => {
  const net = t.mock.method(globalThis, 'fetch', () => Response.json({}))
  for (const path of ['//other.example', '/admin', '/events/../auth/session', '/auth/session?next=abc',
    '/firewall-snapshots/compare?before=1&after=2&extra=1', '/investigations/1%2Fnotes']) {
    assert.equal((await request(path)).status, 404)
  }
  assert.equal((await request('/events', 'POST', write)).status, 404)
  assert.equal((await request('/users', 'DELETE')).status, 404)
  assert.equal(net.mock.callCount(), 0)
  assert.equal((await request('/firewall-snapshots/compare?before=1&after=2')).status, 200)
  assert.equal(net.mock.calls[0].arguments[0], render + '/firewall-snapshots/compare?before=1&after=2')
})

test('only numeric, read-only policy details reach the selected demo workspace', async t => {
  const net = t.mock.method(globalThis, 'fetch', () => Response.json({ id: 21, schema_version: 1 }))
  const path = '/firewall-snapshots/21'
  for (const invalid of ['-1', '21.json', '21/extra', '21?workspace=other', '21%2Fextra', 'compare']) {
    assert.equal((await request('/firewall-snapshots/' + invalid)).status, 404)
  }
  for (const method of ['POST', 'PATCH', 'DELETE']) {
    assert.equal((await request(path, method, write)).status, 404)
  }
  assert.equal(net.mock.callCount(), 0)
  const response = await request(path, 'GET', { 'x-demo-workspace': 'private' })
  assert.equal(net.mock.callCount(), 1)
  const [url, options] = net.mock.calls[0].arguments
  assert.equal(url, render + path)
  assert.equal(options.method, 'GET')
  assert.equal(options.headers.get('x-demo-workspace'), 'private')
  assert.deepEqual(await response.json(), { id: 21, schema_version: 1 })
  assert.match(response.headers.get('cache-control'), /no-store/)
  assert.equal(response.headers.get('vercel-cdn-cache-control'), 'no-store')
})

test('rejects foreign writes, missing origins and tokens, wrong formats and large imports', async t => {
  const net = t.mock.method(globalThis, 'fetch', () => Response.json({}))
  for (const headers of [{ ...write, origin: 'https://other.example' }, { ...write, origin: 'null' },
    { ...write, 'sec-fetch-site': 'cross-site' }, { 'x-csrftoken': 'token' }, { origin }]) {
    assert.equal((await request('/auth/demo-login', 'POST', headers, '{}')).status, 403)
  }
  assert.equal((await request('/scanner-reports', 'POST', write, '{}')).status, 415)
  const plain = { ...write, 'content-type': 'text/plain; charset=utf-8' }
  assert.equal((await request('/scanner-reports', 'POST', plain, 'a'.repeat(32769))).status, 413)
  assert.equal((await request('/firewall-snapshots', 'POST', write, 'a'.repeat(65537))).status, 413)
  assert.equal(net.mock.callCount(), 0)
})

test('keeps CSRF, workspace and both host cookies while removing unrelated headers and cookies', async t => {
  const result = Response.json({ ok: true }, { status: 201 })
  const pair = ['security_dashboard_session=s; Path=/; HttpOnly; Secure', 'security_dashboard_csrf=c; Path=/; HttpOnly; Secure']
  for (const c of [...pair, 'platform=x', 'security_dashboard_session=bad; Domain=example']) {
    result.headers.append('set-cookie', c)
  }
  const net = t.mock.method(globalThis, 'fetch', () => result)
  const response = await request('/investigations/5/notes', 'POST', {
    ...write, 'x-demo-workspace': 'private', cookie: 'security_dashboard_csrf=c; platform=X; security_dashboard_session=s',
    authorization: 'private', 'x-forwarded-for': '192.0.2.1',
  }, '{"body":"note"}')
  assert.equal(net.mock.callCount(), 1)
  const [url, options] = net.mock.calls[0].arguments
  assert.equal(url, render + '/investigations/5/notes')
  assert.equal(options.redirect, 'error')
  assert.equal(options.headers.get('cookie'), 'security_dashboard_csrf=c; security_dashboard_session=s')
  assert.equal(options.headers.get('origin'), render)
  assert.equal(options.headers.get('authorization'), null)
  assert.equal(options.headers.get('x-forwarded-for'), null)
  assert.equal(options.headers.get('x-csrftoken'), 'token')
  assert.equal(options.headers.get('x-demo-workspace'), 'private')
  assert.equal(new TextDecoder().decode(options.body), '{"body":"note"}')
  assert.equal(response.status, 201)
  assert.deepEqual(response.headers.getSetCookie(), pair)
  assert.match(response.headers.get('cache-control'), /no-store/)
  assert.equal(response.headers.get('vercel-cdn-cache-control'), 'no-store')
})

test('preserves JSON errors and retry times, hides upstream failures', async t => {
  const net = t.mock.method(globalThis, 'fetch', () => Response.json({ code: 'limited' }, {
    status: 429, headers: { 'Retry-After': '60' },
  }))
  const limited = await request('/auth/session')
  assert.equal(limited.status, 429)
  assert.equal(limited.headers.get('retry-after'), '60')
  assert.deepEqual(await limited.json(), { code: 'limited' })
  for (const failure of [() => new Response('<html>private</html>'), () => { throw Error('private') }]) {
    net.mock.mockImplementation(failure)
    const response = await request('/auth/session')
    assert.equal(response.status, 503)
    assert.doesNotMatch(await response.text(), /private/)
  }
})
