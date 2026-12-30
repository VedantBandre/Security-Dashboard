// Portfolio only. Django owns the sessions, CSRF check and private demo copies.
const upstream = 'https://security-dashboard-sqlite-demo-7jo3.onrender.com'
const routes = {
  GET: /^\/(?:auth\/session|events|stats|suspicious|findings(?:\/\d+)?|investigations(?:\/\d+(?:\/evidence)?)?|users(?:\/(?:assignable|access-history))?|scanner-reports(?:\/\d+)?|firewall-snapshots(?:\/(?:\d+|compare\?before=\d+&after=\d+))?)$/,
  POST: /^\/(?:auth\/(?:login|demo-login|logout)|login-attempt|investigations(?:\/\d+\/(?:notes|evidence))?|users|scanner-reports|firewall-snapshots)$/,
  PATCH: /^\/(?:investigations|users)\/\d+$/,
}
const cookies = /^security_dashboard_(?:csrf|session)=/
const responseHeaders = {
  'Cache-Control': 'private, no-store',
  'Vercel-CDN-Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
}

function reject(status, detail) {
  return Response.json({ detail }, { status, headers: responseHeaders })
}

export default {
  async fetch(request) {
    const url = new URL(request.url)
    const path = url.searchParams.get('path') || ''
    const { method, headers } = request
    if (!Object.hasOwn(routes, method) || path.length > 200 || !routes[method].test(path)) {
      return reject(404, 'Unknown demo route.')
    }
    const site = headers.get('sec-fetch-site')
    const origin = headers.get('origin')
    if ((site && site !== 'same-origin') || (origin && origin !== url.origin)) {
      return reject(403, 'Use the demo from its own page.')
    }

    // Do not forward platform cookies, IP headers, authorization or referrers.
    const forward = new Headers({ Accept: 'application/json' })
    const allowed = (headers.get('cookie') || '').split(/;\s*/).filter(c => cookies.test(c))
    if (allowed.length) forward.set('cookie', allowed.join('; '))
    const workspace = headers.get('x-demo-workspace')
    if (workspace) forward.set('x-demo-workspace', workspace)
    let body
    if (method !== 'GET') {
      const csrf = headers.get('x-csrftoken')
      if (!csrf || origin !== url.origin || url.protocol !== 'https:') {
        return reject(403, 'A secure same-origin request and CSRF token are required.')
      }
      const type = headers.get('content-type')?.split(';')[0].trim()
      if (type !== (path === '/scanner-reports' ? 'text/plain' : 'application/json')) {
        return reject(415, 'Unsupported request format.')
      }
      const limit = path === '/scanner-reports' ? 32768 : 65536
      if (Number(headers.get('content-length')) > limit) return reject(413, 'Request too large.')
      body = await request.arrayBuffer()
      if (body.byteLength > limit) return reject(413, 'Request too large.')
      // Only after checking the browser origin. Django still validates the token pair.
      forward.set('origin', upstream)
      forward.set('x-csrftoken', csrf)
      forward.set('content-type', type)
    }

    try {
      const result = await fetch(upstream + path, {
        method, headers: forward, body, redirect: 'error', signal: AbortSignal.timeout(80000),
      })
      if (result.headers.get('content-type')?.split(';')[0] !== 'application/json') {
        return reject(503, 'The demo server is starting. Retry in a moment.')
      }
      const outgoing = new Headers(responseHeaders)
      outgoing.set('content-type', 'application/json')
      if (result.headers.has('retry-after')) outgoing.set('retry-after', result.headers.get('retry-after'))
      for (const cookie of result.headers.getSetCookie()) {
        if (cookies.test(cookie) && !/;\s*domain=/i.test(cookie)) outgoing.append('set-cookie', cookie)
      }
      return new Response(result.body, { status: result.status, headers: outgoing })
    } catch {
      return reject(503, 'The demo server is unavailable. Retry in a moment.')
    }
  },
}
