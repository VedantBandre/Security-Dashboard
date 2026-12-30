import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { build } from 'vite';
import { JSDOM, VirtualConsole } from 'jsdom';
import { eventsCsv, eventTime, filterEvents } from '../src/utils/events.js';

const html = await readFile(new URL('../dist/index.html', import.meta.url), 'utf8');
const entry = html.match(/<script[^>]*src="([^"]+)"/);
assert.ok(entry, 'The built HTML must load the application');
const bundle = await readFile(new URL(`../dist${entry[1]}`, import.meta.url), 'utf8');

const event = {
    id: 1, ip_address: '10.0.0.99', username: 'alice',
    timestamp: '2026-10-08T10:00:00Z', success: false, is_suspicious: true,
};

async function waitFor(check) {
    for (let count = 0; count < 100; count += 1) {
        if (check()) return;
        await delay(10);
    }
    assert.fail('Timed out waiting for the dashboard');
}

function mount(t, respond, savedTheme, hash = '', defaultSession = true, entryCode = bundle) {
    const errors = [];
    const console = new VirtualConsole();
    console.on('jsdomError', (error) => errors.push(error));
    const dom = new JSDOM(html, {
        url: `http://localhost:5173/${hash}`, runScripts: 'outside-only', virtualConsole: console,
    });
    const calls = [];
    if (savedTheme) dom.window.localStorage.setItem('security-dashboard-theme', savedTheme);
    // JSDOM does not implement the native dialog lifecycle.
    dom.window.HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', ''); };
    dom.window.HTMLDialogElement.prototype.close = function () { this.removeAttribute('open'); };
    const intervals = new Map();
    let nextId = 0;
    dom.window.setInterval = (callback, milliseconds) => {
        assert.equal(milliseconds, 5000);
        intervals.set(++nextId, callback);
        return nextId;
    };
    dom.window.clearInterval = (id) => intervals.delete(id);
    dom.window.fetch = async (url, options) => {
        if (defaultSession && url === '/auth/session') return { ok: true, json: async () => ({ user: { id: 1, username: 'analyst-a', display_name: 'Analyst A', role: 'analyst' }, csrf_token: 'test-csrf' }) };
        if (defaultSession && url === '/users/assignable') return { ok: true, json: async () => [ { id: 1, username: 'analyst-a', display_name: 'Analyst A' }, { id: 2, username: 'analyst-b', display_name: 'Analyst B' } ] };
        calls.push(url);
        return respond(url, options);
    };
    t.after(() => {
        dom.window.close();
        assert.deepEqual(errors, [], 'The application must not raise runtime errors');
    });
    dom.window.eval(entryCode);
    const document = dom.window.document;
    const click = (text) => {
        const button = [...document.querySelectorAll('button')].find((item) => item.textContent === text);
        assert.ok(button, `Missing ${text} button`);
        button.click();
    };
    return { document, calls, intervals, click, window: dom.window };
}

function success(url) {
    return {
        ok: true,
        json: async () => url.endsWith('/stats')
            ? { total: 1, failed: 1, succeeded: 0, suspicious: 1 }
            : [event],
    };
}

test('analysts can import console output and review the normalized report', async (t) => {
    const report = {
        id: 8, target: 'https://example.test', imported_by: 'analyst-a', imported_at: '2026-12-02T12:01:00Z',
        reported_at: '2026-12-02 12:00:00', finding_count: 1,
        findings: [{ severity: 'medium', tag: 'WARN', message: 'Review the synthetic security configuration.' }],
    };
    const app = mount(t, (url, options) => {
        if (url === '/scanner-reports' && options.method === 'POST') {
            assert.equal(options.headers['X-CSRFToken'], 'test-csrf');
            assert.equal(options.headers['Content-Type'], 'text/plain; charset=utf-8');
            assert.equal(options.body, 'SCAN REPORT — https://example.test');
            return { ok: true, json: async () => report };
        }
        if (url === '/scanner-reports') return { ok: true, json: async () => [] };
        if (url === '/scanner-reports/8') return { ok: true, json: async () => report };
        return success(url);
    }, 'light', '#scanner-reports');
    await waitFor(() => app.document.querySelector('button[type="submit"]') || app.document.querySelector('form button:not([disabled])'));
    const output = app.document.querySelector('textarea[name="report"]');
    Object.getOwnPropertyDescriptor(app.window.HTMLTextAreaElement.prototype, 'value').set.call(output, 'SCAN REPORT — https://example.test');
    output.dispatchEvent(new app.window.Event('input', { bubbles: true }));
    app.document.querySelector('form').dispatchEvent(new app.window.Event('submit', { bubbles: true, cancelable: true }));
    await waitFor(() => app.document.body.textContent.includes(report.findings[0].message));
    assert.match(app.document.body.textContent, /Imported by/);
    assert.match(app.document.querySelector('tbody').textContent, /analyst-a/);
    app.click('Review');
    await waitFor(() => app.calls.includes('/scanner-reports/8'));
});

test('the scanner report route stays private when a viewer opens its URL', async (t) => {
    const app = mount(t, (url) => {
        assert.equal(url, '/auth/session');
        return { ok: true, json: async () => ({ user: { display_name: 'Viewer', role: 'viewer' }, csrf_token: 'test-csrf' }) };
    }, 'light', '#scanner-reports', false);
    await waitFor(() => app.document.body.textContent.includes('Analyst access is required.'));
    assert.deepEqual(app.calls, ['/auth/session']);
    assert.ok(![...app.document.querySelectorAll('nav button')].some(button => button.textContent === 'Scanner reports'));
});

test('analysts can compare firewall snapshots and import JSON with their session token', async (t) => {
    const before = { id: 21, policy: 'demo-proxy', version: 'baseline', exported_at: '2026-12-01T10:00:00Z', imported_by: 'analyst-a' };
    const after = { ...before, id: 22, version: 'reviewed', exported_at: '2026-12-02T10:00:00Z' };
    const next = { ...after, id: 23, version: 'latest', exported_at: '2026-12-02T11:00:00Z' };
    const policy = {
        schema_version: 1, policy: next.policy, version: next.version, exported_at: next.exported_at,
        rules: [{ id: 'fallback', action: 'deny', conditions: ['all'] }], acls: [],
    };
    const app = mount(t, (url, options) => {
        if (url === '/firewall-snapshots' && options.method === 'POST') {
            assert.equal(options.headers['X-CSRFToken'], 'test-csrf');
            assert.equal(options.headers['Content-Type'], 'application/json');
            if (options.body === '{}') return { ok: false, json: async () => ({ rules: [{ id: ['Use a stable ID.'] }] }) };
            assert.deepEqual(JSON.parse(options.body), policy);
            return { ok: true, json: async () => next };
        }
        if (url === '/firewall-snapshots') return { ok: true, json: async () => [after, before] };
        const detail = [after, next].find(row => url === '/firewall-snapshots/' + row.id);
        if (detail) return { ok: true, json: async () => ({ ...policy, ...detail }) };
        if (url === '/firewall-snapshots/compare?before=22&after=23') {
            const unchanged = { added: [], removed: [], modified: [] };
            return { ok: true, json: async () => ({ before: after, after: next, rules: unchanged, acls: unchanged }) };
        }
        if (url === '/firewall-snapshots/compare?before=21&after=22') return { ok: true, json: async () => ({
            before, after,
            rules: { added: [{ id: 'deny-review', action: 'deny', conditions: ['internal_demo'] }], removed: [], modified: [],
                order_changed: true, before_order: ['first', 'second'], after_order: ['second', 'first', 'deny-review'] },
            acls: { added: [{ name: 'internal_demo', type: 'src', entries: ['198.51.100.10/32'] }], removed: [], modified: [] },
        }) };
        assert.fail(`Unexpected request to ${url}`);
    }, 'light', '#firewall-policies');
    await waitFor(() => app.document.querySelector('.fw-result'));
    assert.equal(app.document.querySelector('select').value, String(after.id));
    app.click('Compare versions');
    await waitFor(() => app.document.body.textContent.includes('Rule order changed'));
    assert.match(app.document.body.textContent, /deny internal_demo/);
    assert.match(app.document.body.textContent, /198\.51\.100\.10\/32/);
    app.click('Import JSON');
    await waitFor(() => app.document.querySelector('textarea[name="snapshot"]'));
    const snapshot = app.document.querySelector('textarea[name="snapshot"]');
    const submit = () => snapshot.form.dispatchEvent(new app.window.Event('submit', { bubbles: true, cancelable: true }));
    snapshot.value = '{}';
    submit();
    await waitFor(() => app.document.querySelector('[role="alert"]')?.textContent.includes('rules: id: Use a stable ID.'));
    snapshot.value = JSON.stringify(policy);
    submit();
    await waitFor(() => app.document.querySelector('.success-banner[role="status"]')?.textContent.includes('latest'));
    await waitFor(() => app.document.querySelector('.fw-result'));
    assert.equal(app.document.querySelector('select').value, String(next.id));
    app.click('Compare versions');
    await waitFor(() => app.document.body.textContent.includes('No entries changed.'));
    assert.ok(app.calls.includes('/firewall-snapshots/compare?before=22&after=23'));
    assert.deepEqual([...app.document.querySelectorAll('select')].map(select => select.value), ['22', '23']);
});

function mountFirewall(t, snapshots, { retry = false } = {}) {
    const posts = [];
    const reply = data => ({ ok: true, json: async () => structuredClone(data) });
    const details = new Map(snapshots.map(row => [row.id, row]));
    const summary = ({ id, policy, version, exported_at, imported_by }) => ({ id, policy, version, exported_at, imported_by });
    const app = mount(t, (url, options) => {
        if (url === '/firewall-snapshots' && options.method === 'POST') {
            posts.push(options.body);
            if (retry && posts.length === 1) return { ok: false, json: async () => ({ detail: 'Try saving again.' }) };
            const saved = { ...JSON.parse(options.body), id: 99, imported_by: 'analyst-a' };
            details.set(saved.id, saved);
            return reply(summary(saved));
        }
        if (url === '/firewall-snapshots') return reply(snapshots.map(summary));
        const match = url.match(/^\/firewall-snapshots\/(\d+)$/);
        if (match && details.has(Number(match[1]))) return reply(details.get(Number(match[1])));
        assert.fail('Unexpected request to ' + url);
    }, 'light', '#firewall-policies');
    const find = selector => app.document.querySelector(selector);
    const input = (selector, value) => {
        const field = find(selector);
        Object.getOwnPropertyDescriptor(Object.getPrototypeOf(field), 'value').set.call(field, value);
        field.dispatchEvent(new app.window.Event('input', { bubbles: true }));
    };
    const choose = id => {
        const select = find('.fw-version select');
        select.value = String(id);
        select.dispatchEvent(new app.window.Event('change', { bubbles: true }));
    };
    const expectDecision = label => waitFor(() => find('.fw-result strong')?.textContent === label);
    return { ...app, find, input, choose, expectDecision, posts };
}

function warehouse(id, entries) {
    return {
        id, schema_version: 1, policy: 'warehouse-proxy', version: 'v' + id,
        exported_at: '2026-12-01T10:00:00Z', imported_by: 'analyst-a',
        rules: [
            { id: 'inventory', action: 'allow', conditions: ['warehouse', 'inventory'] },
            { id: 'default-deny', action: 'deny', conditions: ['all'] },
        ],
        acls: [
            { name: 'inventory', type: 'dstdomain', entries: ['inventory.ecorp.example'] },
            { name: 'warehouse', type: 'src', entries },
        ],
    };
}

test('switching saved policies re-evaluates the same request without submitting it', async (t) => {
    const app = mountFirewall(t, [
        warehouse(18, ['192.0.2.64/28', '192.0.2.80/28']), warehouse(17, ['192.0.2.64/28']),
    ]);
    await app.expectDecision('Allowed · inventory');
    app.input('.fw-ip input', '192.0.2.89');
    app.choose(17);
    await app.expectDecision('Denied · default-deny');
    assert.equal(app.find('.fw-ip input').value, '192.0.2.89');
    assert.equal(app.find('.fw-match strong').textContent, 'default-deny');
    app.choose(18);
    await app.expectDecision('Allowed · inventory');
    assert.equal(app.find('.fw-ip input').value, '192.0.2.89');
    assert.deepEqual(app.calls, ['/firewall-snapshots', '/firewall-snapshots/18', '/firewall-snapshots/17', '/firewall-snapshots/18']);
});

test('New Squid draft keeps its label and unsaved edits when switching tabs', async (t) => {
    const app = mountFirewall(t, [warehouse(17, ['192.0.2.64/28'])]);
    await app.expectDecision('Denied · default-deny');
    const list = '[aria-label="allowed_ports entries"]';
    app.click('New Squid draft');
    await waitFor(() => app.find(list));
    assert.equal(app.find('.fw-nav [aria-pressed="true"]').textContent, 'New Squid draft');
    app.input(list, '8443');
    app.click('Saved policies');
    await waitFor(() => app.find('.fw-version select'));
    app.click('New Squid draft');
    await waitFor(() => app.find(list));
    assert.equal(app.find(list).value, '8443');
    assert.equal(app.posts.length, 0);
});

test('editing a saved policy preserves the original and retries the same immutable version', async (t) => {
    const source = warehouse(17, ['192.0.2.64/28']);
    const app = mountFirewall(t, [source], { retry: true });
    await app.expectDecision('Denied · default-deny');
    app.click('Edit as new version');
    const list = '[aria-label="warehouse entries"]';
    await waitFor(() => app.find(list));
    assert.equal(app.find(list).value, '192.0.2.64/28');
    app.input(list, '192.0.2.64/28\n192.0.2.80/28');
    await app.expectDecision('Allowed · inventory');
    app.find('[aria-label="Move default-deny up"]').click();
    await app.expectDecision('Denied · default-deny');
    assert.deepEqual(app.calls, ['/firewall-snapshots', '/firewall-snapshots/17']);
    app.click('Save snapshot');
    await waitFor(() => app.find('[role="alert"]')?.textContent.includes('Try saving again.'));
    app.click('Save snapshot');
    await waitFor(() => app.find('.fw-version select')?.value === '99');
    await app.expectDecision('Denied · default-deny');
    assert.equal(app.posts.length, 2);
    assert.equal(app.posts[1], app.posts[0]);
    const saved = JSON.parse(app.posts[0]);
    assert.equal(new Date(saved.exported_at).toISOString(), saved.exported_at);
    assert.deepEqual(saved, {
        schema_version: 1, policy: 'warehouse-proxy', version: 'v18', exported_at: saved.exported_at,
        rules: [source.rules[1], source.rules[0]],
        acls: [source.acls[0], { name: 'warehouse', type: 'src', entries: ['192.0.2.64/28', '192.0.2.80/28'] }],
    });
    app.choose(17);
    await waitFor(() => app.find('.fw-rule strong')?.textContent === 'inventory');
    assert.doesNotMatch(app.find('.fw-lists').textContent, /192\.0\.2\.80/);
});

test('a Squid draft checks ports, MACs and blocked sites locally and only saves valid lists', async (t) => {
    const app = mountFirewall(t, []);
    await app.expectDecision('Allowed · allow-devices');
    app.input('.fw-port input', '80');
    await app.expectDecision('Denied · default-deny');
    app.click('Inventory');
    await app.expectDecision('Allowed · allow-devices');
    app.input('.fw-mac input', '02:00:00:00:00:12');
    await app.expectDecision('Denied · default-deny');
    app.click('Blocked site');
    await app.expectDecision('Denied · block-domains');
    app.click('Inventory');
    await app.expectDecision('Allowed · allow-devices');
    const list = '[aria-label="ban_domains entries"]';
    app.input(list, '.blocked.example.test\nhttps://inventory.ecorp.example');
    await app.expectDecision('Undetermined');
    assert.equal(app.find(list).getAttribute('aria-invalid'), 'true');
    assert.match(app.find('.fw-lists [role="alert"]').textContent, /line 2/);
    app.click('Save snapshot');
    await waitFor(() => app.find('.error-banner')?.textContent.includes('Correct the highlighted entries'));
    assert.deepEqual(app.calls, ['/firewall-snapshots']);
    app.input(list, '# Review\n.Blocked.Example.Test\n.inventory.ecorp.example\n.blocked.example.test');
    await app.expectDecision('Denied · block-domains');
    assert.equal(app.find(list).getAttribute('aria-invalid'), 'false');
    assert.deepEqual(app.calls, ['/firewall-snapshots']);
    app.click('Save snapshot');
    await waitFor(() => app.find('.fw-version select')?.value === '99');
    await app.expectDecision('Denied · block-domains');
    assert.equal(app.posts.length, 1);
    const saved = JSON.parse(app.posts[0]);
    assert.deepEqual(saved.acls.find(group => group.name === 'ban_domains').entries, ['.blocked.example.test', '.inventory.ecorp.example']);
    assert.deepEqual(saved.rules[1].conditions, ['allowed_ports', 'allowed_macs']);
    assert.deepEqual(app.calls, ['/firewall-snapshots', '/firewall-snapshots', '/firewall-snapshots/99']);
});

test('a first JSON import opens the saved policy and replaces the untouched example', async (t) => {
    const app = mountFirewall(t, []);
    await app.expectDecision('Allowed · allow-devices');
    app.click('Import JSON');
    await waitFor(() => app.find('textarea[name="snapshot"]'));
    const snapshot = warehouse(17, ['192.0.2.64/28']);
    app.find('textarea[name="snapshot"]').value = JSON.stringify(snapshot);
    app.click('Import snapshot');
    await app.expectDecision('Denied · default-deny');
    assert.match(app.find('.fw-toolbar').textContent, /Edit as new version/);
    assert.equal(app.posts.length, 1);
});

test('viewers do not request firewall snapshots when opening the private route', async (t) => {
    const app = mount(t, url => {
        assert.equal(url, '/auth/session');
        return { ok: true, json: async () => ({ user: { display_name: 'Viewer', role: 'viewer' }, csrf_token: 'test-csrf' }) };
    }, 'light', '#firewall-policies', false);
    await waitFor(() => app.document.body.textContent.includes('Analyst access is required.'));
    assert.deepEqual(app.calls, ['/auth/session']);
    assert.ok(![...app.document.querySelectorAll('nav button')].some(button => button.textContent === 'Firewall policies'));
});

test('built application renders API data, refreshes, polls, and switches tabs', async (t) => {
    const app = mount(t, success);
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.match(app.document.body.textContent, /alice/);
    assert.match(app.document.body.textContent, /Flagged events/);
    assert.deepEqual(app.calls, ['/events', '/stats']);
    app.click('Refresh');
    await waitFor(() => app.calls.length === 4);
    await delay(20);
    for (const callback of app.intervals.values()) callback();
    await waitFor(() => app.calls.length === 6);
    app.click('Alerts');
    await waitFor(() => app.calls.includes('/suspicious'));
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.equal(app.intervals.size, 1, 'Tab changes must clean up the previous poller');
});

test('Alerts opens on Flagged events and both queues share the same framed navigation', async (t) => {
    const app = mount(t, url => url === '/findings' ? { ok: true, json: async () => [] } : success(url));
    const verifyQueue = (route) => {
        const panel = app.document.querySelector('.panel.alerts-panel');
        assert.equal(app.window.location.hash, route);
        assert.equal(app.document.querySelector('.nav-btn[aria-current="page"]').textContent, 'Alerts');
        const links = [...panel.querySelectorAll(':scope > .queue-tabs a')];
        assert.deepEqual(links.map(link => link.textContent), ['Flagged events', 'Findings']);
        assert.deepEqual(links.filter(link => link.hasAttribute('aria-current')).map(link => link.hash), [route]);
        assert.equal(panel.querySelector('.panel'), null);
        return links;
    };
    await waitFor(() => app.document.querySelector('.nav-links'));
    app.click('Alerts');
    await waitFor(() => app.document.querySelector('.alerts-panel .event-panel tbody tr'));
    assert.ok(!app.calls.includes('/findings'));
    verifyQueue('#suspicious')[1].click();
    await waitFor(() => app.document.querySelector('.alerts-panel .empty'));
    verifyQueue('#investigations')[0].click();
    await waitFor(() => app.document.querySelector('.alerts-panel .timeline'));
    verifyQueue('#suspicious');
});

test('dark mode is the default and an explicit theme survives a reload', async (t) => {
    const app = mount(t, success);
    await waitFor(() => app.document.querySelector('.theme-toggle'));
    assert.equal(app.document.documentElement.dataset.theme, 'dark');
    app.click('Light mode');
    await waitFor(() => app.document.documentElement.dataset.theme === 'light');
    const saved = app.window.localStorage.getItem('security-dashboard-theme');
    assert.equal(saved, 'light');
    const restored = mount(t, success, saved);
    await waitFor(() => restored.document.querySelector('.theme-toggle'));
    assert.equal(restored.document.documentElement.dataset.theme, 'light');
    restored.click('Dark mode');
    await waitFor(() => restored.document.documentElement.dataset.theme === 'dark');
    assert.equal(restored.window.localStorage.getItem('security-dashboard-theme'), 'dark');
});

test('search, inspection, exact IP drilldown, and clearing filters work', async (t) => {
    const other = { ...event, id: 2, ip_address: '10.0.0.9', username: 'bob', is_suspicious: false };
    const app = mount(t, url => url.endsWith('/stats') ? success(url) : { ok: true, json: async () => [event, other] });
    await waitFor(() => app.document.querySelectorAll('tbody tr').length === 2);
    const input = app.document.querySelector('input[type="search"]');
    Object.getOwnPropertyDescriptor(app.window.HTMLInputElement.prototype, 'value').set.call(input, 'alice');
    input.dispatchEvent(new app.window.Event('input', { bubbles: true }));
    await waitFor(() => app.document.querySelectorAll('tbody tr').length === 1);
    app.document.querySelector('[aria-label="Inspect event 1"]').click();
    await waitFor(() => app.document.querySelector('dialog[open]'));
    assert.match(app.document.querySelector('.event-dialog').textContent, /10.0.0.99/);
    app.click('View this IP’s events');
    await waitFor(() => !app.document.querySelector('.event-dialog'));
    assert.equal(app.document.querySelectorAll('tbody tr').length, 1);
    assert.match(app.document.body.textContent, /Source: 10.0.0.99/);
    app.click('Clear filters');
    await waitFor(() => app.document.querySelectorAll('tbody tr').length === 2);
});

test('event explorer filters combine result, detection and time and reset together', async (t) => {
    const now = Date.now();
    const rows = [
        { ...event, timestamp: new Date(now - 3600000).toISOString() },
        { ...event, id: 2, timestamp: new Date(now - 2 * 86400000).toISOString() },
        { ...event, id: 3, is_suspicious: false },
        { ...event, id: 4, success: true },
    ];
    const app = mount(t, url => url.endsWith('/stats') ? success(url) : { ok: true, json: async () => rows });
    const count = () => app.document.querySelectorAll('.event-panel tbody tr').length;
    await waitFor(() => count() === 4);
    const filters = [...app.document.querySelectorAll('.event-panel .queue-select select')];
    assert.deepEqual(filters.map(field => field.getAttribute('aria-label')), ['Result filter', 'Detection filter', 'Time range']);
    for (const [index, value] of ['failed', 'flagged', '24h'].entries()) {
        filters[index].value = value;
        filters[index].dispatchEvent(new app.window.Event('change', { bubbles: true }));
        await waitFor(() => count() === 3 - index);
    }
    assert.ok(app.document.querySelector('[aria-label="Inspect event 1"]'));
    app.click('Clear filters');
    await waitFor(() => count() === 4);
    assert.deepEqual(filters.map(field => field.value), ['all', 'all', 'all']);
});

test('combined filters handle time boundaries and CSV safely escapes event fields', () => {
    const now = Date.parse('2026-10-08T12:00:00Z');
    const recent = { ...event, username: '=HYPERLINK("example")' };
    const old = { ...event, id: 2, timestamp: '2026-10-06T10:00:00Z', success: true };
    const filters = { query: '10.0.0', result: 'failed', detection: 'flagged', period: '24h' };
    assert.deepEqual(filterEvents([recent, old], filters, now), [recent]);
    assert.equal(eventTime('2026-12-11T14:22:00+01:00', true), '2026-12-11 13:22:00 UTC');
    assert.equal(eventTime(now, false), new Date(now).toLocaleString());
    const labeled = { ...recent, service: 'Samba · fs-fin-02' };
    assert.deepEqual(filterEvents([labeled, recent], { ...filters, query: 'SAMBA' }, now), [labeled]);
    assert.match(eventsCsv([{ ...recent, service: '=1+2' }]), /"'=1\+2"$/);
    assert.deepEqual(filterEvents([recent], { ...filters, result: 'success' }, now), []);
    assert.match(eventsCsv([recent]), /"'=HYPERLINK\(""example""\)"/);
    assert.ok(eventsCsv([recent]).startsWith('id,timestamp,ip_address,username,success,is_suspicious,service\r\n'));
});

test('failed requests do not show an all-clear and manual refresh recovers', async (t) => {
    let failing = true;
    const app = mount(t, (url) => failing ? { ok: false, json: async () => ({ detail: `Failed to fetch ${url}` }) } : success(url));
    await waitFor(() => app.document.querySelector('.error-banner'));
    assert.equal(app.document.querySelector('.empty'), null);
    app.click('Alerts');
    await waitFor(() => app.document.querySelector('.error-banner')?.textContent.includes('suspicious'));
    assert.equal(app.document.querySelector('.all-clear'), null);
    assert.ok(app.document.querySelector('.panel.alerts-panel .error-banner'));
    failing = false;
    app.click('Refresh');
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.equal(app.document.querySelector('.error-banner'), null);
});

test('an empty successful response shows one styled all-clear message', async (t) => {
    const app = mount(t, (url) => ({
        ok: true, json: async () => url.endsWith('/stats') ? {} : [],
    }));
    await waitFor(() => app.document.querySelector('.empty'));
    app.click('Alerts');
    await waitFor(() => app.document.querySelector('.all-clear'));
    assert.equal(app.document.querySelectorAll('.empty').length, 1);
});

test('finding review creates a case and persists notes, assignment, resolution, and deep links', async (t) => {
    const finding = { id: 10, ip_address: event.ip_address, rule_id: 'brute_force', rule_version: 1,
        title: 'Repeated failed logins', severity: 'high', threshold: 5, observed_count: 6,
        window_seconds: 300, window_start: event.timestamp, window_end: event.timestamp,
        detected_at: event.timestamp, evidence: [event], investigation_id: null };
    let record = null;
    const actions = [];
    const reply = data => ({ ok: true, json: async () => structuredClone(data) });
    function respond(url, options = {}) {
        const payload = options.body ? JSON.parse(options.body) : null;
        if (url === '/findings') return reply([finding]);
        if (url === '/findings/10') return reply(finding);
        if (url === '/investigations' && options.method === 'POST') {
            assert.equal(payload.finding_id, 10);
            record = { id: 42, title: 'Source investigation', severity: 'high', status: 'new', owner: '',
                disposition: '', closure_reason: '', revision: 1, finding, notes: [], history: [],
                created_at: event.timestamp, updated_at: event.timestamp, resolved_at: null };
            finding.investigation_id = 42;
            return reply(record);
        }
        if (url === '/investigations') return reply(record ? [record] : []);
        if (url === '/investigations/42' && options.method === 'PATCH') {
            assert.equal(payload.revision, record.revision);
            actions.push(payload);
            const { revision, ...changes } = payload;
            assert.equal(payload.actor, undefined);
            if ('owner_user' in changes) changes.owner = changes.owner_user === 2 ? 'analyst-b' : '';
            const actor = 'analyst-a';
            record = { ...record, ...changes, revision: revision + 1 };
            if (changes.status === 'resolved') record.resolved_at = event.timestamp;
            record.history.push({ id: record.revision, actor, action: changes.status === 'resolved' ? 'resolved' : 'updated', before: {}, after: changes, created_at: event.timestamp });
            return reply(record);
        }
        if (url === '/investigations/42/notes') {
            const note = { id: 1, author: 'analyst-a', author_user: 1, text: payload.text, created_at: event.timestamp };
            record.notes.push(note);
            return reply(note);
        }
        if (url === '/investigations/42/evidence') return reply([]);
        if (url === '/investigations/42') return reply(record);
        return success(url);
    }
    const app = mount(t, respond);
    await waitFor(() => app.document.querySelector('.nav-links'));
    app.click('Alerts');
    await waitFor(() => app.document.querySelector('.alerts-panel .event-panel'));
    app.document.querySelector('.queue-tabs a[href="#investigations"]').click();
    await waitFor(() => [...app.document.querySelectorAll('button')].some(button => button.textContent === 'Review finding'));
    app.click('Review finding');
    await waitFor(() => app.document.querySelector('.evidence-summary'));
    app.click('Open investigation');
    await waitFor(() => [...app.document.querySelectorAll('button')].some(button => button.textContent === 'Start investigation'));
    app.click('Start investigation');
    app.click('Manage');
    await waitFor(() => record.status === 'investigating' && app.document.querySelector('[name="disposition"]'));
    for (const name of ['owner_user', 'severity', 'disposition']) {
        assert.ok(app.document.querySelector('.queue-select select[name="' + name + '"]'));
    }
    app.document.querySelector('[name="owner_user"]').value = '2';
    app.click('Save assignment & severity');
    await waitFor(() => app.document.body.textContent.includes('owner: analyst-b') && !app.document.querySelector('[name="owner_user"]').closest('fieldset').disabled);
    app.document.querySelector('.case-detail .queue-tabs button:nth-child(2)').click();
    await waitFor(() => !app.document.querySelector('[name="text"]').closest('[hidden]'));
    app.document.querySelector('[name="text"]').value = 'Reviewed the captured evidence.';
    app.click('Add note');
    await waitFor(() => app.document.body.textContent.includes('Reviewed the captured evidence.'));
    app.click('Manage');
    await waitFor(() => !app.document.querySelector('[name="disposition"]').closest('[hidden]'));
    app.document.querySelector('[name="disposition"]').value = 'true_positive';
    app.document.querySelector('[name="closure_reason"]').value = 'Repeated failures confirmed.';
    app.click('Resolve investigation');
    await waitFor(() => app.document.body.textContent.includes('Recorded resolution'));
    assert.equal(record.status, 'resolved');
    assert.equal(record.notes.length, 1);
    assert.equal(actions.at(-1).closure_reason, 'Repeated failures confirmed.');
    const reloaded = mount(t, respond, null, '#investigations/42');
    await waitFor(() => reloaded.document.body.textContent.includes('Recorded resolution'));
    assert.match(reloaded.document.body.textContent, /Reviewed the captured evidence/);
    assert.match(reloaded.document.body.textContent, /Repeated failures confirmed/);
});

test('analysts can attach findings and review the linked firewall diff from a case', async (t) => {
    const record = { id: 9, title: 'Evidence test case', severity: 'medium', status: 'new', notes: [], history: [],
        finding: { id: 3, ip_address: '198.51.100.10', evidence: [], title: 'Synthetic finding' } };
    const report = { id: 4, target: 'https://inventory.example.test', reported_at: '2026-12-01 10:00:00',
        findings: [{ severity: 'medium', message: 'A fictional scanner result.' }] };
    const before = { id: 6, policy: 'demo-proxy', version: 'baseline' };
    const after = { id: 7, policy: 'demo-proxy', version: 'reviewed' };
    const attachments = [];
    const reply = data => ({ ok: true, json: async () => structuredClone(data) });
    const app = mount(t, (url, options) => {
        if (url === '/investigations/9') return reply(record);
        if (url === '/scanner-reports') return reply([report]);
        if (url === '/scanner-reports/4') return reply(report);
        if (url === '/firewall-snapshots') return reply([after, before]);
        if (url === '/firewall-snapshots/compare?before=6&after=7') return reply({ before, after,
            rules: { added: [], removed: [], modified: [], order_changed: true, before_order: ['a', 'b'], after_order: ['b', 'a'] },
            acls: { added: [], removed: [], modified: [] } });
        if (url === '/investigations/9/evidence' && options.method === 'POST') {
            const data = JSON.parse(options.body);
            assert.equal(options.headers['X-CSRFToken'], 'test-csrf');
            const scanner = data.type === 'scanner_finding';
            if (scanner) assert.deepEqual([data.report_id, data.finding_index], [4, 0]);
            else assert.deepEqual([data.before_id, data.after_id], [6, 7]);
            const item = { id: attachments.length + 1, attached_by: 'analyst-a', attached_at: event.timestamp,
                note: data.note, source: scanner
                    ? { type: data.type, target: report.target, finding: report.findings[0] }
                    : { type: data.type, policy: before.policy, before_id: 6, before_version: before.version, after_id: 7, after_version: after.version } };
            attachments.push(item);
            return reply(item);
        }
        if (url === '/investigations/9/evidence') return reply(attachments);
        return reply([]);
    }, 'light', '#investigations/9');
    const buttons = text => [...app.document.querySelectorAll('button')].some(button => button.textContent === text);
    const choose = (select, value) => {
        select.value = String(value);
        select.dispatchEvent(new app.window.Event('change', { bubbles: true }));
    };
    await waitFor(() => buttons('Attach scanner finding'));
    app.click('Attach scanner finding');
    const scannerForm = () => app.document.querySelector('form[aria-label="Attach scanner finding"]');
    await waitFor(() => scannerForm()?.querySelector('select option[value="4"]'));
    choose(scannerForm().querySelector('select'), 4);
    await waitFor(() => scannerForm().querySelector('[name="finding_index"] option[value="0"]'));
    assert.equal(scannerForm().querySelectorAll('.queue-select select').length, 2);
    choose(scannerForm().querySelector('[name="finding_index"]'), 0);
    scannerForm().querySelector('[name="note"]').value = 'Scanner evidence reviewed.';
    app.click('Attach to case');
    await waitFor(() => app.document.body.textContent.includes('Scanner evidence reviewed.'));
    app.click('Attach firewall comparison');
    const firewallForm = () => app.document.querySelector('form[aria-label="Attach firewall comparison"]');
    await waitFor(() => firewallForm()?.querySelector('select option[value="6"]'));
    choose(firewallForm().querySelector('select'), 6);
    await waitFor(() => firewallForm().querySelector('[name="after_id"] option[value="7"]'));
    assert.equal(firewallForm().querySelectorAll('.queue-select select').length, 2);
    choose(firewallForm().querySelector('[name="after_id"]'), 7);
    app.click('Attach to case');
    await waitFor(() => buttons('Review firewall diff'));
    app.click('Review firewall diff');
    await waitFor(() => app.document.body.textContent.includes('Rule order changed'));
    assert.equal(attachments.length, 2);
});

const loginUser = { id: 1, username: 'analyst-a', display_name: 'Analyst A', role: 'analyst' };
const authReply = (data, status = 200) => ({ ok: status === 200, status, json: async () => data });
const anonymous = token => authReply({ user: null, csrf_token: token, demo: { available: true } });
const signedIn = () => authReply({ user: loginUser, csrf_token: 'rotated' });
const staleCsrf = () => authReply({ detail: 'Security check failed.', code: 'csrf_failed' }, 403);

function submitLogin(app) {
    app.document.querySelector('[name="username"]').value = loginUser.username;
    app.document.querySelector('[name="password"]').value = 'test-password';
    app.document.querySelector('button[type="submit"]').click();
}

test('development StrictMode starts a single session and signs in on the first submit', async t => {
    // The production bundle does not replay mounting effects.
    const { output } = await build({
        configFile: false, envDir: false, logLevel: 'silent',
        define: { 'process.env.NODE_ENV': '"development"' },
        build: { write: false, minify: false },
    });
    const devBundle = output.find(file => file.isEntry).code;
    const tokens = [];
    const app = mount(t, (url, options) => {
        if (url === '/auth/session') return anonymous('first');
        if (url === '/auth/login') {
            tokens.push(options.headers['X-CSRFToken']);
            return signedIn();
        }
        return success(url);
    }, null, '', false, devBundle);
    await waitFor(() => app.document.querySelector('input[name=password]:enabled'));
    assert.deepEqual(app.calls, ['/auth/session']);
    submitLogin(app);
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.deepEqual(tokens, ['first']);
});

test('sign-in waits for a pending focus refresh and ignores focus until token rotation finishes', async t => {
    const refresh = Promise.withResolvers();
    const login = Promise.withResolvers();
    const tokens = [];
    let reads = 0;
    const app = mount(t, (url, options) => {
        if (url === '/auth/session') return ++reads === 1 ? anonymous('first') : refresh.promise;
        if (url === '/auth/login') {
            tokens.push(options.headers['X-CSRFToken']);
            return login.promise;
        }
        return success(url);
    }, null, '', false);
    await waitFor(() => app.document.querySelector('[name=password]'));
    const focus = () => app.window.dispatchEvent(new app.window.Event('focus'));
    focus();
    focus();
    submitLogin(app);
    assert.deepEqual(app.calls, ['/auth/session', '/auth/session']);
    refresh.resolve(anonymous('fresh'));
    await waitFor(() => tokens.length);
    focus();
    login.resolve(signedIn());
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.equal(reads, 2);
    assert.deepEqual(tokens, ['fresh']);
});

test('expiration during a focus refresh requires a new session read', async t => {
    let reads = 0;
    const stale = Promise.withResolvers();
    const app = mount(t, url => {
        if (url !== '/auth/session') return success(url);
        reads++;
        if (reads === 1) return signedIn();
        if (reads === 2) return stale.promise;
        return anonymous('after-expiry');
    }, null, '', false);
    await waitFor(() => app.document.querySelector('tbody tr'));
    app.window.dispatchEvent(new app.window.Event('focus'));
    app.window.dispatchEvent(new app.window.Event('session-expired'));
    assert.equal(reads, 2, 'The older response must finish before fetching new cookies');
    stale.resolve(signedIn());
    await waitFor(() => reads === 3 && app.document.querySelector('input[name=password]:enabled'));
    assert.equal(app.document.querySelector('tbody'), null);
    assert.equal(app.calls.filter(path => path === '/events').length, 1);
});

for (const path of ['/auth/login', '/auth/demo-login']) {
    test(path + ' refreshes a stale CSRF token once without a page reload', async t => {
        const tokens = [];
        const app = mount(t, (url, options) => {
            if (url === '/auth/session') return anonymous(tokens.length ? 'fresh' : 'first');
            if (url === path) {
                tokens.push(options.headers['X-CSRFToken']);
                return tokens.length === 1 ? staleCsrf() : signedIn();
            }
            return success(url);
        }, null, '', false);
        await waitFor(() => app.document.querySelector('.demo-entry'));
        if (path === '/auth/login') submitLogin(app);
        else app.click('Explore demo');
        await waitFor(() => app.document.querySelector('tbody tr'));
        assert.deepEqual(tokens, ['first', 'fresh']);
        assert.deepEqual(app.calls.slice(0, 4), ['/auth/session', path, '/auth/session', path]);
    });
}

test('a session established in another tab prevents repeating the rejected sign-in', async t => {
    let reads = 0;
    const app = mount(t, url => {
        if (url === '/auth/session') return ++reads === 1 ? anonymous('first') : signedIn();
        if (url === '/auth/demo-login') return staleCsrf();
        return success(url);
    }, null, '', false);
    await waitFor(() => app.document.querySelector('.demo-entry'));
    app.click('Explore demo');
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.equal(app.calls.filter(url => url === '/auth/demo-login').length, 1);
});

for (const [label, failure, attempts] of [
    ['persistent CSRF rejection', staleCsrf(), 2],
    ['invalid credentials', authReply({ detail: 'Incorrect credentials' }, 401), 1],
    ['other forbidden response', authReply({ detail: 'Access denied' }, 403), 1],
    ['rate limit', authReply({ detail: 'Try later' }, 429), 1],
]) {
    test('sign-in stops after ' + label, async t => {
        const app = mount(t, url => url === '/auth/session' ? anonymous('token') : failure, null, '', false);
        await waitFor(() => app.document.querySelector('[name=password]'));
        submitLogin(app);
        await waitFor(() => app.document.querySelector('[role=alert]'));
        if (attempts === 2) assert.match(app.document.querySelector('[role=alert]').textContent, /cookies/i);
        assert.deepEqual(app.calls, Array(attempts).fill(['/auth/session', '/auth/login']).flat());
        assert.equal(app.document.querySelector('button[type="submit"]').disabled, false);
    });
}

test('sign-in gates data, sends CSRF, and sign-out removes the workspace', async t => {
    let signedIn = false;
    const user = { id: 1, username: 'analyst-a', display_name: 'Analyst A', role: 'analyst' };
    const reply = data => ({ ok: true, json: async () => data });
    const app = mount(t, (url, options) => {
        if (url === '/auth/session') return reply({ user: signedIn ? user : null, csrf_token: 'initial-token' });
        if (url === '/auth/login') {
            assert.equal(options.headers['X-CSRFToken'], 'initial-token');
            assert.equal(options.credentials, 'include');
            assert.deepEqual(JSON.parse(options.body), { username: 'analyst-a', password: 'test-password' });
            signedIn = true;
            return reply({ user, csrf_token: 'rotated-token' });
        }
        if (url === '/auth/logout') {
            assert.equal(options.headers['X-CSRFToken'], 'rotated-token');
            signedIn = false;
            return reply({ user: null, csrf_token: 'logout-token' });
        }
        assert.ok(signedIn, 'No workspace requests before authentication');
        return success(url);
    }, null, '', false);
    await waitFor(() => app.document.querySelector('[name="password"]'));
    assert.deepEqual(app.calls, ['/auth/session']);
    app.document.querySelector('[name="username"]').value = 'analyst-a';
    app.document.querySelector('[name="password"]').value = 'test-password';
    app.document.querySelector('form').dispatchEvent(new app.window.Event('submit', { bubbles: true, cancelable: true }));
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.equal(app.window.localStorage.length, 1, 'Only the theme is persisted');
    app.click('Sign out');
    await waitFor(() => app.document.querySelector('[name="password"]'));
    assert.equal(app.document.querySelector('tbody'), null);
    // React commits the sign-in screen before running passive effect cleanup.
    await waitFor(() => app.intervals.size === 0);
    assert.equal(app.intervals.size, 0);
});

test('session expiry clears event data and returns to sign-in', async t => {
    let expired = false;
    const app = mount(t, url => {
        if (url === '/auth/session') return { ok: true, json: async () => ({ user: expired ? null : { id: 1, username: 'viewer', display_name: 'Viewer', role: 'viewer' }, csrf_token: 'token' }) };
        if (expired) return { ok: false, json: async () => ({ detail: 'Sign in required', code: 'not_authenticated' }) };
        return success(url);
    }, null, '', false);
    await waitFor(() => app.document.querySelector('tbody tr'));
    expired = true;
    app.click('Refresh');
    await waitFor(() => app.document.querySelector('[name="password"]'));
    assert.equal(app.document.querySelector('tbody'), null);
    // React commits the sign-in screen before running passive effect cleanup.
    await waitFor(() => app.intervals.size === 0);
    assert.equal(app.intervals.size, 0);
});

test('viewers can review findings but cannot open new cases or manage accounts', async t => {
    const finding = { id: 10, title: 'Repeated failures', ip_address: event.ip_address, severity: 'high', evidence: [event], window_start: event.timestamp, window_end: event.timestamp, observed_count: 6, threshold: 5, window_seconds: 300, investigation_id: null };
    const app = mount(t, url => ({ ok: true, json: async () => url === '/auth/session' ? { user: { id: 1, username: 'viewer', display_name: 'Viewer', role: 'viewer' }, csrf_token: 'token' } : url === '/findings' ? [finding] : url === '/findings/10' ? finding : [] }), null, '#investigations', false);
    await waitFor(() => app.document.querySelector('.queue-tabs'));
    await waitFor(() => [...app.document.querySelectorAll('button')].some(button => button.textContent.startsWith('Review finding')));
    assert.ok(![...app.document.querySelectorAll('button')].some(button => button.textContent === 'Accounts'));
    assert.match(app.document.body.textContent, /Read-only access/);
    app.click('Review finding');
    await waitFor(() => app.document.querySelector('.evidence-summary'));
    assert.ok([...app.document.querySelectorAll('button')].find(button => button.textContent === 'Open investigation').disabled);
});

test('administrators provision accounts and update access with audited refreshes', async t => {
    const me = { id: 1, username: 'admin', display_name: 'Administrator', role: 'admin', is_active: true };
    const users = [me];
    const history = [];
    const writes = [];
    const app = mount(t, (url, options = {}) => {
        const reply = data => ({ ok: true, json: async () => structuredClone(data) });
        if (url === '/auth/session') return reply({ user: me, csrf_token: 'admin-token' });
        if (url === '/users/access-history') return reply(history);
        if (url === '/users' && options.method === 'POST') {
            assert.equal(options.headers['X-CSRFToken'], 'admin-token');
            const data = JSON.parse(options.body);
            writes.push(data);
            users.push({ id: 2, username: data.username, role: data.role, is_active: true });
            history.push({ id: 1, actor: 'admin', target: data.username, action: 'created', after: users[1], created_at: event.timestamp });
            return reply(users[1]);
        }
        if (url === '/users/2') {
            assert.equal(options.method, 'PATCH');
            const change = JSON.parse(options.body);
            writes.push(change);
            Object.assign(users[1], change);
            return reply(users[1]);
        }
        if (url === '/users') return reply(users);
        return success(url);
    }, null, '#accounts', false);
    await waitFor(() => app.document.querySelector('[name="password"]'));
    const initialRole = app.document.querySelector('form .queue-select select[name="role"]');
    assert.equal(initialRole.value, 'analyst');
    assert.deepEqual([...initialRole.options].map(option => option.value), ['viewer', 'analyst', 'admin']);
    app.document.querySelector('[name="username"]').value = 'new-analyst';
    app.document.querySelector('[name="password"]').value = 'initial-password';
    app.document.querySelector('form').dispatchEvent(new app.window.Event('submit', { bubbles: true, cancelable: true }));
    await waitFor(() => app.document.querySelector('[aria-label="Role for new-analyst"]'));
    assert.deepEqual(writes, [{ username: 'new-analyst', password: 'initial-password', role: 'analyst' }]);
    assert.equal(app.document.querySelector('[name="password"]').value, '');
    const row = () => app.document.querySelector('[aria-label="Role for new-analyst"]')?.closest('tr');
    const role = row().querySelector('.queue-select select');
    assert.equal(role.value, 'analyst');
    assert.ok(role.options[0].disabled);
    role.value = 'viewer';
    role.dispatchEvent(new app.window.Event('change', { bubbles: true }));
    await waitFor(() => writes.length === 2 && row()?.querySelector('select').value === 'viewer' && !row().querySelector('button').disabled);
    assert.deepEqual(writes[1], { role: 'viewer' });
    const action = () => row().querySelector('button');
    assert.equal(action().textContent, 'Deactivate');
    assert.ok(action().classList.contains('btn-danger'));
    action().click();
    await waitFor(() => row()?.textContent.includes('Inactive'));
    assert.equal(action().textContent, 'Activate');
    assert.ok(!action().classList.contains('btn-danger'));
    assert.ok(action().classList.contains('btn-success'));
    action().click();
    await waitFor(() => row()?.querySelector('button').textContent === 'Deactivate');
    assert.ok(action().classList.contains('btn-danger'));
    assert.ok(!action().classList.contains('btn-success'));
    assert.deepEqual(writes.slice(2), [{ is_active: false }, { is_active: true }]);
    assert.match(app.document.body.textContent, /admin · created · new-analyst/);
});

test('untrusted event fields render as text without injecting markup', async t => {
    const attacker = '<img src=x onerror="window.injected=true">';
    const app = mount(t, url => url.endsWith('/stats') ? success(url) : { ok: true, json: async () => [{ ...event, username: attacker }] });
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.ok(app.document.querySelector('tbody').textContent.includes(attacker));
    assert.equal(app.document.querySelector('tbody img'), null);
    app.document.querySelector('[aria-label="Inspect event 1"]').click();
    await waitFor(() => app.document.querySelector('dialog[open]'));
    assert.equal(app.document.querySelector('.event-dialog img'), null);
    assert.equal(app.window.injected, undefined);
});

test('portfolio visitor enters the read-only case inbox and can open the guide and sample chart', async (t) => {
    const demo = { available: true, initialized_at: '2026-10-09T10:00:00Z', organization: 'E Corp' };
    let loggedIn = false;
    const app = mount(t, (url, options) => {
        if (url === '/auth/demo-login') {
            assert.equal(options.method, 'POST');
            assert.equal(options.headers['X-CSRFToken'], 'guest-csrf');
            assert.deepEqual(JSON.parse(options.body), {});
            loggedIn = true;
        }
        if (url.startsWith('/auth/')) return { ok: true, json: async () => ({ user: loggedIn ? { id: 2, username: 'portfolio-viewer', display_name: 'Demo visitor', role: 'viewer' } : null, demo, csrf_token: 'guest-csrf' }) };
        if (url === '/findings' || url === '/investigations' || url === '/users/assignable') return { ok: true, json: async () => [] };
        return success(url);
    }, undefined, '', false);
    await waitFor(() => app.document.querySelector('.demo-entry'));
    assert.match(app.document.body.textContent, /E Corp/);
    app.click('Explore demo');
    await waitFor(() => app.document.querySelector('.case-list'));
    assert.match(app.document.querySelector('.case-list').textContent, /E Corp/);
    assert.equal(app.intervals.size, 0, 'Saved demos do not poll continuously');
    assert.match(app.document.body.textContent, /Read-only demo/);
    assert.ok(![...app.document.querySelectorAll('button')].some(button => button.textContent === 'Accounts'));
    app.click('Read-only demo');
    assert.match(app.document.querySelector('dialog[open] .guide-steps').textContent, /elena\.rossi/);
    app.document.querySelector('dialog[open] .guide-steps button:first-child').click();
    await waitFor(() => app.document.querySelector('.activity-chart'));
    assert.match(app.document.querySelector('.activity-chart').getAttribute('aria-label'), /1 login events/);
    assert.equal(app.document.querySelector('dialog[open]'), null);
    app.click('Read-only demo');
    app.document.querySelector('dialog[open] .guide-steps button:nth-child(2)').click();
    await waitFor(() => app.calls.includes('/findings'));
    assert.equal(app.window.location.hash, '#investigations');
});

test('demo sign-in failure remains recoverable on the entry screen', async (t) => {
    const app = mount(t, url => ({ ok: url !== '/auth/demo-login', json: async () => url === '/auth/demo-login' ? { detail: 'Too many sign-in attempts. Try again shortly.' } : { user: null, csrf_token: 'csrf', demo: { available: true } } }), undefined, '', false);
    await waitFor(() => app.document.querySelector('.demo-entry'));
    app.click('Explore demo');
    await waitFor(() => app.document.querySelector('[role="alert"]'));
    assert.match(app.document.querySelector('[role="alert"]').textContent, /Too many sign-in attempts/);
    assert.equal([...app.document.querySelectorAll('button')].find(button => button.textContent === 'Explore demo').disabled, false);
    assert.ok(!app.calls.includes('/events'));
});

test('guest cases show rule evidence, source-linked cases and exact account activity without analyst requests', async t => {
    const reply = data => ({ok:true, json:async () => data});
    const cases = ['investigating','resolved','new'].map((status,i) => ({
        id: i+1, status, title: 'Review ' + (i+1), severity: i === 1 ? 'medium' : 'high',
        finding: {id:i+1, ip_address:event.ip_address, title:'Failures', evidence:[{...event,service:'Microsoft Entra ID'}], observed_count:1,
            threshold:0, rule_id:'brute_force', rule_version:1, window_seconds:300,
            window_start:event.timestamp, window_end:event.timestamp, detected_at:event.timestamp},
        notes:[{id:1, author:'analyst', text:'Saved sample',created_at:event.timestamp}], history:[],
        ...(status === 'resolved' && {disposition:'benign', closure_reason:'Scheduled sign-ins',resolved_at:event.timestamp})
    }));
    const app = mount(t, url => {
        if (url === '/auth/session') return reply({user:{id:5,role:'viewer'},demo:{initialized_at:event.timestamp}});
        if (url === '/investigations') return reply(cases);
        if (url.startsWith('/investigations/')) return reply(cases[Number(url.split('/').at(-1))-1]);
        if (url === '/events') return reply([event,{...event,id:2,username:'alice-other'}]);
        if (url === '/stats') return success(url);
        throw Error('Unexpected request ' + url);
    }, null, '', false);
    await waitFor(() => app.document.querySelector('.trigger-row'));
    assert.equal(app.document.querySelector('.case-heading h1').textContent,'Review 1');
    assert.match(app.document.querySelector('.trigger-row').textContent, /Microsoft Entra ID/);
    assert.equal(app.document.querySelector('.trigger-row a').getAttribute('href'), '#events?account=alice');
    assert.equal(app.document.querySelector('.case-reader form'), null);
    assert.equal(app.document.querySelectorAll('.case-row').length,3);
    assert.equal(app.document.querySelector('[aria-label="Toggle navigation"]'), null);
    const navLabels = [...app.document.querySelectorAll('nav button')].map(button => button.textContent);
    assert.deepEqual(navLabels, ['Cases', 'Events', 'Alerts']);
    const select = app.document.querySelector('[aria-label="Case status filter"]');
    select.value = 'resolved';
    select.dispatchEvent(new app.window.Event('change',{bubbles:true}));
    await waitFor(() => app.document.querySelector('.resolution-text'));
    assert.equal(app.document.querySelectorAll('.case-row').length,1);
    const severity = app.document.querySelector('[aria-label="Severity filter"]');
    severity.value = 'high';
    severity.dispatchEvent(new app.window.Event('change', { bubbles: true }));
    await waitFor(() => app.document.querySelector('.case-list .empty')?.textContent === 'No matching cases.');
    severity.value = 'medium';
    severity.dispatchEvent(new app.window.Event('change', { bubbles: true }));
    await waitFor(() => app.document.querySelector('.case-row'));
    assert.equal(app.document.querySelectorAll('.case-row').length, 1);
    app.document.querySelector('.case-row').click();
    await waitFor(() => app.window.location.hash === '#investigations/2');
    await waitFor(() => app.document.querySelector('.case-actions a'));
    app.document.querySelector('.case-actions a').click();
    await waitFor(() => app.document.querySelector('.linked-cases div'));
    assert.equal(app.document.querySelectorAll('.event-panel tbody tr').length,1);
    assert.match(app.document.querySelector('.linked-cases').textContent,/Scheduled sign-ins/);
    assert.ok(!app.calls.some(url => /evidence|scanner|firewall|assignable/.test(url)));
});

test('workspace search only fetches on demand and links to a single exact event', async t => {
    const app = mount(t, url => ({ok:true, json:async () => url === '/investigations' ? [] :
        url === '/stats' ? {} : [{...event,service:'Samba'},{...event,id:11,username:'bob'}]}));
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.ok(!app.calls.includes('/investigations'));
    app.document.querySelector('[aria-label="Search workspace"]').click();
    await waitFor(() => app.document.querySelector('dialog[open] a'));
    const input = app.document.querySelector('dialog[open] input');
    Object.getOwnPropertyDescriptor(app.window.HTMLInputElement.prototype, 'value').set.call(input, 'samba');
    input.dispatchEvent(new app.window.Event('input', { bubbles: true }));
    await waitFor(() => app.document.querySelectorAll('dialog[open] a').length === 1);
    assert.match(app.document.querySelector('dialog[open] a').textContent, /Samba/);
    Object.getOwnPropertyDescriptor(app.window.HTMLInputElement.prototype, 'value').set.call(input, '#1');
    input.dispatchEvent(new app.window.Event('input', { bubbles: true }));
    await waitFor(() => app.document.querySelectorAll('dialog[open] a').length === 1);
    app.document.querySelector('dialog[open] a').click();
    await waitFor(() => app.document.querySelectorAll('tbody tr').length === 1);
    assert.match(app.document.querySelector('tbody').textContent, /alice/);
    assert.equal(app.window.location.hash,'#events?id=1');
    app.document.querySelector('[aria-label="Inspect event 1"]').click();
    await waitFor(() => app.document.querySelector('.event-dialog[open]'));
    app.click('View this IP’s events');
    await waitFor(() => app.document.querySelectorAll('tbody tr').length === 2);
    assert.equal(app.window.location.hash,'#events?source=10.0.0.99');
});

test('interactive guests can name a new case and access the tools without sharing a real login', async t => {
    const reply = data => ({ok:true, json:async () => data});
    const user = {id: 1, username:'alex.morgan', role:'admin', display_name:'Alex Morgan'};
    const demo = {available:true, initialized_at:event.timestamp, organization:'E Corp', interactive:true};
    const finding = {id:9, title:'Repeated failed logins', ip_address:event.ip_address, severity:'high',
        evidence:[event], observed_count:1, threshold:0, rule_id:'brute_force', rule_version:1,
        window_seconds:300, window_start:event.timestamp, window_end:event.timestamp, detected_at:event.timestamp};
    let created;
    const app = mount(t, (url, options) => {
        if (url === '/auth/session') return reply({user:null, demo, csrf_token:'start'});
        if (url === '/auth/demo-login') return reply({user, demo:{...demo, workspace:'private'}, csrf_token:'guest'});
        assert.equal(options.headers['X-Demo-Workspace'], 'private');
        if (url === '/investigations' && options.method === 'POST') {
            assert.equal(options.headers['X-CSRFToken'], 'guest');
            created = JSON.parse(options.body);
            return reply({id:10});
        }
        if (url === '/users/assignable' || url === '/investigations') return reply([]);
        if (url === '/findings') return reply([finding,{...finding,id:7,investigation_id:1}]);
        if (url === '/findings/9') return reply(finding);
        if (url === '/investigations/10') return reply({id:10, title:created.title, finding, notes:[],history:[],severity:'high',status:'new'});
        if (url === '/investigations/10/evidence') return reply([]);
        throw Error('Unexpected request ' + url);
    }, null, '', false);
    await waitFor(() => app.document.querySelector('.demo-entry'));
    app.click('Explore demo');
    await waitFor(() => app.document.querySelector('.new-case'));
    assert.equal(app.intervals.size, 0);
    assert.match(app.document.body.textContent,/Interactive demo/);
    assert.deepEqual([...app.document.querySelectorAll('.nav-btn')].map(button => button.textContent),
        ['Cases', 'Events', 'Alerts', 'Monitoring', 'Scanner reports', 'Firewall policies', 'Accounts']);
    app.document.querySelector('.new-case').click();
    await waitFor(() => app.document.querySelector('tbody tr'));
    assert.equal(app.document.querySelectorAll('tbody tr').length,1);
    app.click('Review finding');
    await waitFor(() => app.document.querySelector('[name="case_title"]'));
    const title = app.document.querySelector('[name="case_title"]');
    Object.getOwnPropertyDescriptor(app.window.HTMLInputElement.prototype, 'value').set.call(title, 'Review records sync');
    title.dispatchEvent(new app.window.Event('input', {bubbles:true}));
    app.click('Open investigation');
    await waitFor(() => app.document.querySelector('.case-heading h1'));
    assert.equal(app.document.querySelector('.case-heading h1').textContent, 'Review records sync');
    assert.deepEqual(created, {finding_id:9,title:'Review records sync'});
});

test('a document reload replaces a demo once, while focus keeps the same copy', async t => {
    let workspace = 'previous';
    let resets = 0;
    const app = mount(t, (url, options) => {
        if (url.startsWith('/auth/')) {
            if (url === '/auth/demo-login') {
                assert.equal(options.headers['X-Demo-Workspace'], 'previous');
                assert.equal(options.headers['X-CSRFToken'], 'reset-test');
                workspace = 'fresh';
                resets++;
            }
            return {ok:true, json:async () => ({user:{id:1,role:'admin'},csrf_token:'reset-test',
                demo:{workspace,interactive:true,initialized_at:event.timestamp}})};
        }
        assert.equal(options.headers['X-Demo-Workspace'], 'fresh');
        return {ok:true, json:async () => []};
    }, null, '', false);
    await waitFor(() => app.document.querySelector('.new-case'));
    app.window.dispatchEvent(new app.window.Event('focus'));
    await waitFor(() => app.calls.filter(url => url === '/auth/session').length >= 2);
    assert.equal(resets,1);
});
