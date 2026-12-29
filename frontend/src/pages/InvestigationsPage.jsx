import { useState } from 'react';
import { fetchFindings, fetchInvestigations, fetchAssignableUsers } from '../api';
import usePolling from '../hooks/usePolling';
import Icon from '../components/Icon';
import { eventTime } from '../utils/events';
import { useSession } from '../auth/SessionContext';
import CaseDetail, { FindingReview } from '../components/CaseDetail';
import { labels, displayTitle, number, openCase } from '../utils/cases';
import './Investigations.css';

const INITIAL = { cases: [], users: [] };
async function fetchInbox() {
  const [cases, users] = await Promise.all([fetchInvestigations(), fetchAssignableUsers()]);
  return { cases, users };
}
async function fetchReadOnlyInbox() {
  return { cases: await fetchInvestigations(), users: [] };
}

function QueueFilters({ inbox, filters, setFilters }) {
  const bind = (key) => ({ value: filters[key], onChange: (e) => setFilters({ ...filters, [key]: e.target.value }) });
  return (
    <div className="filter-bar">
      <label className="search-field">
        <Icon name="search" size={16} />
        <input
          type="search"
          aria-label={inbox ? 'Filter cases' : 'Filter findings'}
          placeholder={inbox ? 'Title, IP, ID or owner' : 'Title, IP or ID'}
          {...bind('query')}
        />
      </label>
      {inbox && (
        <select aria-label="Case status filter" {...bind('status')}>
          <option value="all">All statuses</option>
          <option value="new">New</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
        </select>
      )}
      <select aria-label="Severity filter" {...bind('severity')}>
        <option value="all">All severities</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
    </div>
  );
}

function matching(rows, { query, severity, status }) {
  const term = query.trim().toLowerCase();
  return rows.filter(
    (row) =>
      (severity === 'all' || row.severity === severity) &&
      (status === 'all' || row.status === status) &&
      (Number(term.replace(/^#/, '')) === row.id ||
        [row.title, row.finding?.ip_address ?? row.ip_address, row.owner].some((value) =>
          value?.toLowerCase().includes(term),
        )),
  );
}
const defaults = { query: '', status: 'all', severity: 'all' };

function CaseInbox({ caseId, canWrite, isDemo }) {
  const { demo } = useSession();
  const {
    data: { cases, users },
    loading,
    error,
    refresh,
  } = usePolling(canWrite ? fetchInbox : fetchReadOnlyInbox, INITIAL);
  const [filters, setFilters] = useState(defaults);
  const rows = matching(cases, filters);
  const open = rows.filter((row) => row.status !== 'resolved');
  if (isDemo) open.sort((a, b) => Number(a.status === 'new') - Number(b.status === 'new'));
  const resolved = rows.filter((row) => row.status === 'resolved');
  const sorted = [...open, ...resolved];
  const selected = caseId || (isDemo && sorted[0]?.id);
  const index = sorted.findIndex((row) => row.id === selected);
  const sample = isDemo && cases[0]?.finding.detected_at;
  const showDetail = caseId || (isDemo && !location.hash && selected);

  return (
    <div className={'inbox' + (showDetail ? ' showing-detail' : '')}>
      <aside className="case-list" aria-label="Case inbox">
        <div className="inbox-heading">
          <div>
            {isDemo && demo?.organization && <span className="eyebrow">{demo.organization} · Demo</span>}
            <h2>Case inbox</h2>
          </div>
          <button className="glyph" aria-label="Refresh cases" onClick={refresh}>
            <Icon name="refresh" />
          </button>
        </div>
        {demo?.workspace && (
          <a className="btn btn-primary new-case" href="#investigations?unclaimed=1">New case</a>
        )}
        <QueueFilters inbox filters={filters} setFilters={setFilters} />
        {error && (
          <p className="error-banner" role="alert">
            {error}
          </p>
        )}
        {loading ? (
          <p className="loading">Loading cases…</p>
        ) : (
          !sorted.length && <p className="empty">No matching cases.</p>
        )}
        {[
          ['Open', open],
          ['Resolved', resolved],
        ].map(
          ([label, group]) =>
            group.length > 0 && (
              <section key={label}>
                <h3>
                  {label} <span>{group.length}</span>
                </h3>
                {group.map((row) => (
                  <button
                    key={row.id}
                    className="case-row"
                    aria-current={row.id === selected ? 'true' : undefined}
                    onClick={() => openCase(row.id)}
                  >
                    <span>
                      #{number(row.id)} <span>{labels[row.disposition] || labels[row.status]}</span>
                    </span>
                    <strong>{displayTitle(row)}</strong>
                    <span className="mono">{row.finding.ip_address}</span>
                    {canWrite && (
                      <small>
                        {row.owner || 'Unassigned'} · {row.severity}
                      </small>
                    )}
                  </button>
                ))}
              </section>
            ),
        )}
        {sample && (
          <p className="sample-date">
            <Icon name="calendar" size={16} />
            {new Date(sample).toLocaleDateString('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric' })} · Sample
            data
          </p>
        )}
      </aside>
      <div className="case-reader">
        {showDetail && (
          <div className="back-inbox">
            <a href="#cases">← Case inbox</a>
            {isDemo && <small>{demo?.workspace ? 'Interactive demo' : 'Read-only demo'}</small>}
          </div>
        )}
        {caseId && !loading && index === -1 && (
          <p className="outside-list">
            The selected case is outside this list.{' '}
            <button className="text-btn" onClick={() => setFilters(defaults)}>
              Reset filters
            </button>
          </p>
        )}
        {selected ? (
          <CaseDetail
            isDemo={isDemo}
            key={selected}
            id={selected}
            canWrite={canWrite}
            users={users}
            previous={sorted[index - 1]}
            next={index >= 0 && sorted[index + 1]}
            refresh={refresh}
            compare={isDemo && resolved.find((row) => row.id !== selected)}
          />
        ) : (
          <p className="empty">{loading ? 'Loading inbox…' : 'Select a case to review its evidence.'}</p>
        )}
      </div>
    </div>
  );
}

function Alerts({ canWrite, findingId: id, isDemo, unclaimed }) {
  const { data: findings, loading, error, refresh } = usePolling(fetchFindings, []);
  const [filters, setFilters] = useState(defaults);
  const rows = matching(unclaimed ? findings.filter((row) => !row.investigation_id) : findings, filters);
  if (id)
    return (
      <FindingReview
        key={id}
        id={id}
        canWrite={canWrite}
        onOpen={openCase}
        onBack={() => {
          location.hash = 'investigations';
          refresh();
        }}
      />
    );
  return (
    <section className="page">
      <div className="page-header">
        <div>
          <h1>{unclaimed ? 'Start a case' : 'Alerts'}</h1>
          <p>{unclaimed ? 'Choose a finding, review the evidence and select Open investigation.' : 'Review the rules and event snapshots behind each finding.'}</p>
        </div>
        <button className="btn" onClick={refresh}>
          <Icon name="refresh" size={16} />
          Refresh
        </button>
      </div>
      {error && (
        <div className="error-banner" role="alert">
          {error}
        </div>
      )}
      <div className="panel">
        <div className="queue-tabs">
          <strong>{unclaimed ? 'Findings without a case' : 'Findings'}</strong>
          {unclaimed && <a href="#investigations">All findings</a>}
          <a href="#suspicious">Flagged events</a>
        </div>
        <QueueFilters filters={filters} setFilters={setFilters} />
        {loading ? (
          <p className="loading">Loading findings…</p>
        ) : !rows.length ? (
          <p className="empty">
            {error ? 'The queue could not be refreshed.' : unclaimed && findings.every((row) => row.investigation_id)
              ? 'Every finding has a case. Open Cases to continue, or reset the demo for fresh findings.'
              : 'No matching findings.'}
          </p>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Source IP</th>
                  <th>Severity</th>
                  <th>Evidence</th>
                  <th>Detected</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <strong>{row.title}</strong>
                      <span className="record-id">#{row.id}{isDemo && canWrite && !row.investigation_id && ' · No case yet'}</span>
                    </td>
                    <td className="mono">{row.ip_address}</td>
                    <td className={'priority ' + row.severity}>{row.severity}</td>
                    <td>{row.observed_count} attempts</td>
                    <td>{eventTime(row.detected_at, isDemo)}</td>
                    <td>
                      <button
                        className="inspect-btn"
                        onClick={() => {
                          location.hash = 'investigations?finding=' + row.id;
                        }}
                      >
                        Review finding
                        <Icon name="arrow" size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

export default function InvestigationsPage(props) {
  const { user } = useSession();
  const canWrite = user.role === 'admin' || user.role === 'analyst';
  return props.inbox ? (
    <CaseInbox {...props} canWrite={canWrite} />
  ) : (
    <Alerts findingId={props.findingId} canWrite={canWrite} isDemo={props.isDemo} unclaimed={props.unclaimed} />
  );
}
