const BASE = (import.meta.env.VITE_API_BASE || '').replace(/\/$/, '');
let csrfToken = null;
let workspace = null;
export function setWorkspace(value) { workspace = value || null; }
export function setCsrfToken(token) { csrfToken = token; }

function describeError(value) {
    if (Array.isArray(value)) return value.map(describeError).filter(Boolean).join(' ');
    if (value && typeof value === 'object') {
        return Object.entries(value).map(([field, detail]) => `${field}: ${describeError(detail)}`).join(' ');
    }
    return String(value ?? '');
}

async function request(path, options = {}) {
    const method = options.method || 'GET';
    const headers = { ...options.headers };
    if (workspace) headers['X-Demo-Workspace'] = workspace;
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && csrfToken) headers['X-CSRFToken'] = csrfToken;
    const url = import.meta.env.VITE_RENDER_DEMO === 'true'
        ? '/api/demo?path=' + encodeURIComponent(path)
        : `${BASE}${path}`;
    const res = await fetch(url, { ...options, credentials: 'include', headers });
    const contentType = res.headers?.get('content-type') || '';
    const data = contentType.includes('text/html') ? { detail: 'The request was rejected. Reload the page and try again.' } : await res.json();
    if (!res.ok) {
        if (data.code === 'demo_expired') window.dispatchEvent(new Event('demo-expired'));
        if (data.code === 'not_authenticated') window.dispatchEvent(new Event('session-expired'));
        if (data.code === 'permission_denied') window.dispatchEvent(new Event('session-recheck'));
        const messages = Object.entries(data).filter(([field]) => field !== 'code').map(([field, value]) => `${field === 'detail' ? '' : `${field}: `}${describeError(value)}`).join(' ');
        const error = new Error(messages || 'The request could not be completed.');
        error.status = res.status;
        error.code = data.code;
        throw error;
    }
    return data;
}
const jsonOptions = (method, data) => ({ method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
export const fetchSession = () => request('/auth/session');
export const signIn = data => request('/auth/login', jsonOptions('POST', data));
export const signInDemo = () => request('/auth/demo-login', jsonOptions('POST', {}));
export const signOut = () => request('/auth/logout', jsonOptions('POST', {}));
export const fetchEvents = () => request('/events');
export const fetchSuspicious = () => request('/suspicious');
export const fetchStats = () => request('/stats');
export const postLoginAttempt = data => request('/login-attempt', jsonOptions('POST', data));
export const fetchFindings = () => request('/findings');
export const fetchFinding = id => request(`/findings/${id}`);
export const fetchInvestigations = () => request('/investigations');
export const fetchInvestigation = id => request(`/investigations/${id}`);
export const createInvestigation = data => request('/investigations', jsonOptions('POST', data));
export const updateInvestigation = (id, data) => request(`/investigations/${id}`, jsonOptions('PATCH', data));
export const addInvestigationNote = (id, data) => request(`/investigations/${id}/notes`, jsonOptions('POST', data));
export const fetchCaseEvidence = id => request(`/investigations/${id}/evidence`);
export const attachCaseEvidence = (id, data) => request(`/investigations/${id}/evidence`, jsonOptions('POST', data));
export const fetchScannerReports = () => request('/scanner-reports');
export const fetchScannerReport = id => request(`/scanner-reports/${id}`);
export const importScannerReport = report => request('/scanner-reports', {
    method: 'POST', headers: { 'Content-Type': 'text/plain; charset=utf-8' }, body: report,
});
export const fetchFirewallSnapshots = () => request('/firewall-snapshots');
export const fetchFirewallSnapshot = id => request(`/firewall-snapshots/${id}`);
export const importFirewallSnapshot = snapshot => request('/firewall-snapshots', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: snapshot,
});
export const compareFirewallSnapshots = (before, after) => request(`/firewall-snapshots/compare?${new URLSearchParams({ before, after })}`);
export const fetchAssignableUsers = () => request('/users/assignable');
export const fetchUsers = () => request('/users');
export const fetchAccessHistory = () => request('/users/access-history');
export const createUser = data => request('/users', jsonOptions('POST', data));
export const updateUser = (id, data) => request(`/users/${id}`, jsonOptions('PATCH', data));
