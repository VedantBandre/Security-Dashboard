"""Smoke-test a built deployment behind the documented trusted ingress contract.

Usage: python scripts/check_portfolio.py http://127.0.0.1:8000 demo.example.com
Add --alb-probe to test a Gunicorn target with DJANGO_ALLOW_ALB_HEALTH_PROBE=true.
This internal test simulates ingress headers over loopback.
"""
import argparse
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    arguments = argparse.ArgumentParser(description=__doc__)
    arguments.add_argument('base')
    arguments.add_argument('host')
    arguments.add_argument('--alb-probe', action='store_true')
    arguments.add_argument('--saved-demo', action='store_true',
                           help='Verify the restored cases and linked evidence using PORTFOLIO_ADMIN_PASSWORD.')
    options = arguments.parse_args()
    base, host = options.base, options.host
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in {'http', 'https'} or not parsed.netloc:
        raise ValueError('Provide an HTTP or HTTPS application URL.')
    opener = urllib.request.build_opener(NoRedirect())

    cookies = SimpleCookie()
    workspace = None

    def request(path, expected, *, forwarded=True, request_host=host, data=None, authenticated=False, token=None):
        headers = {'Host': request_host}
        if workspace and authenticated:
            headers['X-Demo-Workspace'] = workspace
        if forwarded:
            headers['X-Forwarded-Proto'] = 'https'
        if authenticated:
            # Internal ingress simulation uses HTTP transport; supply the secure
            # session cookie explicitly rather than weakening production cookies.
            headers['Cookie'] = '; '.join(f'{key}={value.value}' for key, value in cookies.items())
        if token:
            headers['X-CSRFToken'] = token
            headers['Origin'] = f'https://{host}'
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(base.rstrip('/') + path, headers=headers, data=data)  # noqa: S310 -- HTTP(S) base validated above.
        try:
            response = opener.open(req, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            if response.status != expected:
                raise RuntimeError(f'{path}: expected {expected}, got {response.status}')
            for cookie in response.headers.get_all('Set-Cookie', []):
                cookies.load(cookie)
            return response.headers, response.read()

    headers, html = request('/', 200)
    if 'no-store' not in headers.get('Cache-Control', ''):
        raise RuntimeError('Entry document must not be cached.')
    assets = re.findall(r'(?:src|href)="(/assets/[^\"]+)"', html.decode())
    if len(assets) < 2:
        raise RuntimeError('Built frontend scripts/styles were not found.')
    for asset in assets:
        _, data = request(asset, 200)
        if not data:
            raise RuntimeError('Empty frontend asset.')
    _, data = request('/health/', 200)
    if json.loads(data) != {'status': 'ok'}:
        raise RuntimeError('Database health check failed.')
    if options.alb_probe:
        probe_headers, probe = request('/health/', 200, forwarded=False, request_host=parsed.netloc)
        if json.loads(probe) != {'status': 'ok'} or 'no-store' not in probe_headers.get('Cache-Control', ''):
            raise RuntimeError('ALB probe must return uncached database readiness.')
        request('/', 400, forwarded=False, request_host=parsed.netloc)
        request('/events', 400, forwarded=False, request_host=parsed.netloc)
        request(assets[0], 400, forwarded=False, request_host=parsed.netloc)
        print('ALB probe passed: the target IP works for readiness and other routes still validate Host.')
    request('/events', 403)
    request('/auth/login', 403, data=b'{}')
    request('/unknown-api', 404)
    request('/health/', 400, request_host='untrusted.example.com')
    request(assets[0], 400, request_host='untrusted.example.com')
    headers, session = request('/auth/session', 200)
    cookie = headers.get('Set-Cookie', '')
    if 'Secure' not in cookie or 'HttpOnly' not in cookie:
        raise RuntimeError('CSRF session bootstrap cookie must be Secure and HttpOnly.')
    session = json.loads(session)
    if not session['demo']['available']:
        raise RuntimeError('Initialized public demo entry must be available.')
    request('/auth/demo-login', 403, data=b'{}')
    _, guest = request('/auth/demo-login', 200, data=b'{}', authenticated=True, token=session['csrf_token'])
    guest = json.loads(guest)
    workspace = guest['demo'].get('workspace')
    if options.saved_demo:
        if not workspace or guest['user']['username'] != 'alex.morgan' or guest['user']['role'] != 'admin':
            raise RuntimeError('Expected an isolated interactive operator.')
    elif workspace or guest['user']['username'] != 'portfolio-viewer' or guest['user']['role'] != 'viewer':
        raise RuntimeError('The shared workspace must stay read-only.')
    _, events = request('/events', 200, authenticated=True)
    events = json.loads(events)
    if guest['demo'].get('organization') != 'E Corp' or len(events) != (676 if workspace else 659):
        raise RuntimeError('Expected the full E Corp workweek.')
    if not {'Microsoft Entra ID', 'Samba · fs-fin-02', 'GitLab'}.issubset({row['service'] for row in events}):
        raise RuntimeError('Expected cloud, file server and engineering sign-ins.')
    if not workspace:
        request('/users', 403, authenticated=True)
        request('/investigations', 403, data=b'{}', authenticated=True, token=guest['csrf_token'])
    else:
        _, cases = request('/investigations', 200, authenticated=True)
        cases = json.loads(cases)
        if sorted(case['status'] for case in cases) != ['investigating'] * 2 + ['new'] + ['resolved'] * 4:
            raise RuntimeError('Expected seven E Corp investigations across all three states.')
        finance = next(case for case in cases if 'Entra ID' in case['title'])
        _, detail = request(f"/investigations/{finance['id']}", 200, authenticated=True)
        captured = json.loads(detail)['finding']['evidence']
        if len(captured) != 6 or any(row['success'] or row['service'] != 'Microsoft Entra ID' for row in captured):
            raise RuntimeError('Expected six captured Finance failures.')
        if not any(row['ip_address'] == finance['finding']['ip_address'] and row['success'] for row in events):
            raise RuntimeError('Expected a separate successful sign-in in source history.')
        _, users = request('/users', 200, authenticated=True)
        if any(user['username'].startswith('portfolio-') for user in json.loads(users)):
            raise RuntimeError('The interactive copy exposed shared accounts.')
        _, findings = request('/findings', 200, authenticated=True)
        fresh = [row for row in json.loads(findings) if row['investigation_id'] is None]
        if len(fresh) != 2:
            raise RuntimeError('Visitors need two unclaimed findings.')
        create = json.dumps({'finding_id': fresh[0]['id']}).encode()
        request('/investigations', 403, authenticated=True, data=create)
        _, created = request('/investigations', 201, authenticated=True, data=create, token=guest['csrf_token'])
        request(f"/investigations/{json.loads(created)['id']}/notes", 201, authenticated=True,
                data=b'{"text":"Reviewed in a temporary workspace."}', token=guest['csrf_token'])
        _, reset = request('/auth/demo-login', 200, authenticated=True, data=b'{}', token=guest['csrf_token'])
        guest = json.loads(reset)
        request('/events', 403, authenticated=True)
        workspace = guest['demo']['workspace']
        _, clean = request('/investigations', 200, authenticated=True)
        if len(json.loads(clean)) != len(cases):
            raise RuntimeError('Reset did not restore the clean case queue.')
    _, signed_out = request('/auth/logout', 200, data=b'{}', authenticated=True, token=guest['csrf_token'])
    workspace = None
    signed_out = json.loads(signed_out)
    if signed_out['user'] is not None:
        raise RuntimeError('Sign-out must clear public access.')
    request('/events', 403, authenticated=True)
    headers, _ = request('/', 301, forwarded=False)
    if not headers.get('Location', '').startswith('https://'):
        raise RuntimeError('HTTP must redirect to HTTPS.')
    print('Portfolio smoke check passed: frontend assets, database health, host validation, HTTPS redirect, CSRF, guest permissions and sign-out.')
    if options.saved_demo:
        payload = {'username': 'portfolio-admin', 'password': os.environ['PORTFOLIO_ADMIN_PASSWORD']}
        request('/auth/login', 200, data=json.dumps(payload).encode(), authenticated=True, token=signed_out['csrf_token'])
        _, shared = request('/investigations', 200, authenticated=True)
        if len(json.loads(shared)) != 7:
            raise RuntimeError('Shared case queue was changed.')
        sources = []
        for case in cases:
            _, evidence = request(f"/investigations/{case['id']}/evidence", 200, authenticated=True)
            sources.extend(item['source']['type'] for item in json.loads(evidence))
        if sorted(sources) != ['firewall_comparison', 'scanner_finding']:
            raise RuntimeError('Expected both saved investigation evidence links.')
        print('Saved demo smoke check passed: seven cases and both private evidence links.')


if __name__ == '__main__':
    main()
