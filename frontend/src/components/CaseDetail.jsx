import { useCallback, useEffect, useState } from 'react';
import {
  fetchFinding,
  fetchInvestigation,
  createInvestigation,
  updateInvestigation,
  addInvestigationNote,
} from '../api';
import usePolling from '../hooks/usePolling';
import Icon from './Icon';
import QueueSelect from './QueueSelect';
import { useSession } from '../auth/SessionContext';
import { eventTime } from '../utils/events';
import CaseEvidence from './CaseEvidence';
import { labels, displayTitle, openCase, number } from '../utils/cases';

const utc = (value) => new Date(value).toISOString().slice(0, 19).replace('T', ' ');
function viewSource(ip) {
  location.hash = 'events?source=' + encodeURIComponent(ip);
}

function Evidence({ finding }) {
  const { observed_count: count, threshold, window_seconds: seconds, evidence } = finding;
  const minutes = seconds / 60;
  const unit = finding.rule_id === 'brute_force' ? 'failed sign-ins' : 'sign-in attempts';
  return (
    <section className="evidence" aria-label="Detection evidence">
      <div className="evidence-summary">
        <Icon name="info" />
        {count} {unit} in a {minutes}-minute window. The alert fires on attempt {threshold + 1}.
      </div>
      <div className="table-wrapper">
        <table>
          <thead>
            <tr>
              <th>Event</th>
              <th>Time (UTC)</th>
              <th>Account</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {evidence.map((event, i) => (
              <tr key={event.id} className={i === threshold ? 'trigger-row' : undefined}>
                <td className="mono">
                  #{event.id}
                  {i === threshold && <span className="sr-only"> (threshold exceeded)</span>}
                </td>
                <td className="mono">
                  <time dateTime={event.timestamp} title={utc(event.timestamp) + ' UTC'}>
                    {new Date(event.timestamp).toISOString().slice(11, 23)}
                  </time>
                </td>
                <td>
                  {event.username ? (
                    <a href={'#events?account=' + encodeURIComponent(event.username)}>{event.username}</a>
                  ) : 'Not provided'}
                  {event.service && <small className="record-id">{event.service}</small>}
                </td>
                <td>
                  <span className={event.success ? 'positive' : 'negative'}>
                    <Icon name={event.success ? 'check' : 'close'} size={15} />
                    {event.success ? 'Success' : 'Failed'}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {finding.window_start && finding.window_end && (
        <p className="evidence-caption">
          Rule v{finding.rule_version} · {utc(finding.window_start)} – {utc(finding.window_end)} UTC · Captured at
          detection
        </p>
      )}
    </section>
  );
}
export function FindingReview({ id, onBack, onOpen, canWrite }) {
  const fetchData = useCallback(() => fetchFinding(id), [id]);
  const { data: finding, loading, error } = usePolling(fetchData, null);
  const { demo } = useSession();
  const [title, setTitle] = useState('');
  const [saving, setSaving] = useState(false);
  const [actionError, setActionError] = useState(null);
  async function open() {
    if (!canWrite || saving) return;
    setSaving(true);
    setActionError(null);
    try {
      const caseData = await createInvestigation({ finding_id: id, ...(title.trim() && { title: title.trim() }) });
      onOpen(caseData.id);
    } catch (error) {
      setActionError(error.message);
    } finally {
      setSaving(false);
    }
  }
  return (
    <>
      <button className="text-btn" onClick={onBack}>
        ← Back to findings
      </button>
      {(error || actionError) && (
        <div className="error-banner" role="alert">
          {error || actionError}
        </div>
      )}
      {loading ? (
        <div className="loading">Loading finding…</div>
      ) : (
        finding && (
          <>
            <div className="page-header">
              <div>
                <span className="eyebrow">Finding #{finding.id}</span>
                <h1>{finding.title}</h1>
                <p className="mono">{finding.ip_address}</p>
              </div>
              {demo?.workspace && !finding.investigation_id && (
                <label className="form-field">
                  Case title (optional)
                  <input name="case_title" value={title} onChange={(e) => setTitle(e.target.value)}
                    placeholder="Describe the activity" maxLength={200} disabled={saving} />
                </label>
              )}
              <button
                className="btn btn-primary"
                disabled={saving || (!finding.investigation_id && !canWrite)}
                onClick={() => (finding.investigation_id ? onOpen(finding.investigation_id) : open())}
              >
                {saving ? 'Opening…' : finding.investigation_id ? 'View investigation' : 'Open investigation'}
              </button>
            </div>
            <button className="btn source-history-btn" onClick={() => viewSource(finding.ip_address)}>
              View source login history
            </button>
            <div className="panel case-section">
              <Evidence finding={finding} />
            </div>
          </>
        )
      )}
    </>
  );
}

export default function CaseDetail({ id, canWrite, users, previous, next, compare, refresh, isDemo }) {
  const { demo } = useSession();
  const time = (value) => eventTime(value, isDemo);
  const [tab, setTab] = useState('Evidence');
  const [copyStatus, setCopyStatus] = useState('');
  const [caseData, setCaseData] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [reloadCount, setReloadCount] = useState(0);
  useEffect(() => {
    let active = true;
    fetchInvestigation(id)
      .then((data) => {
        if (active) {
          setCaseData(data);
          setError(null);
        }
      })
      .catch((error) => {
        if (active) setError(error.message);
      });
    return () => {
      active = false;
    };
  }, [id, reloadCount]);
  async function patch(changes) {
    if (busy || !canWrite) return;
    setBusy(true);
    setError(null);
    try {
      setCaseData(await updateInvestigation(id, { ...changes, revision: caseData.revision }));
      refresh();
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }
  async function addNote(event) {
    event.preventDefault();
    if (busy || !canWrite) return;
    const form = event.currentTarget;
    const text = new FormData(form).get('text');
    setBusy(true);
    setError(null);
    try {
      await addInvestigationNote(id, { text });
      setCaseData(await fetchInvestigation(id));
      form.reset();
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }
  async function copyLink() {
    try {
      await navigator.clipboard.writeText(location.origin + location.pathname + '#investigations/' + id);
      setCopyStatus('Link copied');
    } catch {
      setCopyStatus('Copy failed. Open the case link to copy it manually.');
    }
  }

  const reload = (
    <button
      className="text-btn"
      disabled={busy}
      onClick={() => {
        setReloadCount((count) => count + 1);
        refresh();
      }}
    >
      <Icon name="refresh" size={16} />
      Reload case
    </button>
  );
  if (!caseData)
    return (
      <div className="loading">
        {error ? (
          <>
            <p role="alert">{error}</p>
            {reload}
          </>
        ) : (
          'Loading investigation…'
        )}
      </div>
    );

  const { finding, status, severity } = caseData;
  const accounts = [...new Set(finding.evidence.map((event) => event.username).filter(Boolean))];
  const sections = ['Evidence', 'Notes', 'History', ...(canWrite ? ['Manage'] : [])];
  return (
    <article className="case-detail">
      <div className="case-crumb">
        <a href="#cases">Cases</a> / <a href={'#investigations/' + id}>#{number(id)}</a>
        <div>
          <button
            className="glyph"
            aria-label="Previous case"
            disabled={!previous}
            onClick={() => openCase(previous.id)}
          >
            <Icon name="up" />
          </button>
          <button className="glyph" aria-label="Next case" disabled={!next} onClick={() => openCase(next.id)}>
            <Icon name="down" />
          </button>
        </div>
      </div>
      {error && (
        <div className="error-banner" role="alert">
          {error} Use Reload case to retrieve the latest record.
        </div>
      )}
      <div className="case-heading">
        <h1>{displayTitle(caseData)}</h1>
        <span className={'priority ' + severity}>
          <Icon name="flag" size={17} />
          {severity.charAt(0).toUpperCase() + severity.slice(1)} severity
        </span>
      </div>
      <dl className="case-facts">
        <div>
          <dt>Source IP</dt>
          <dd className="mono">{finding.ip_address}</dd>
        </div>
        <div>
          <dt>Account</dt>
          <dd>
            {accounts.length === 1 ? accounts[0] : accounts.length ? accounts.length + ' accounts' : 'Not provided'}
          </dd>
        </div>
        <div>
          <dt>Status</dt>
          <dd>{labels[status]}</dd>
        </div>
        <div>
          <dt>Owner</dt>
          <dd>
            {caseData.owner || 'Unassigned'}
            {caseData.owner && !caseData.owner_user && <span className="legacy-label">Legacy label</span>}
          </dd>
        </div>
      </dl>
      <div className="case-actions">
        <button className="text-btn" onClick={() => viewSource(finding.ip_address)}>
          <Icon name="history" size={17} />
          Source history
        </button>
        {demo?.workspace ? (
          <a className="text-btn mobile-new-case" href="#investigations?unclaimed=1">New case</a>
        ) : (
          <button className="text-btn" onClick={copyLink}>
            <Icon name="link" size={17} />
            Copy case link
          </button>
        )}
        {accounts.length === 1 && (
          <a className="text-btn" href={'#events?account=' + encodeURIComponent(accounts[0])}>
            <Icon name="user" size={17} />
            View account
          </a>
        )}
        {reload}
        {canWrite && status !== 'investigating' && (
          <button className="btn btn-primary" disabled={busy} onClick={() => patch({ status: 'investigating' })}>
            {status === 'new' ? 'Start investigation' : 'Reopen investigation'}
          </button>
        )}
      </div>
      {copyStatus && <p role="status">{copyStatus}</p>}
      {caseData.status === 'resolved' && (
        <section className="panel case-section">
          <h2>Recorded resolution</h2>
          <span className="badge badge-ok">{labels[caseData.disposition]}</span>
          <p className="resolution-text">{caseData.closure_reason}</p>
          <span className="section-description">Resolved {time(caseData.resolved_at)}</span>
        </section>
      )}
      <div className="queue-tabs" role="group" aria-label="Case sections">
        {sections.map((label) => (
          <button key={label} aria-pressed={tab === label} onClick={() => setTab(label)}>
            {label}
            {label === 'Notes' && <span aria-hidden="true">{caseData.notes.length}</span>}
          </button>
        ))}
      </div>
      <div hidden={tab !== 'Evidence'}>
        <Evidence finding={finding} />
        {canWrite && <CaseEvidence caseId={id} caseData={caseData} />}
        {compare && (
          <button className="text-btn compare" onClick={() => openCase(compare.id)}>
            View resolved case #{number(compare.id)}
            <Icon name="arrow" />
          </button>
        )}
      </div>
      <div hidden={tab !== 'Notes'}>
        <section className="panel case-section">
          <h2>Analyst notes</h2>
          {caseData.notes.length ? (
            <ol className="case-timeline">
              {caseData.notes.map((note) => (
                <li key={note.id}>
                  <div>
                    <strong>{note.author}</strong>
                    {!note.author_user && <span className="legacy-label">Legacy label</span>}
                    <time>{time(note.created_at)}</time>
                  </div>
                  <p>{note.text}</p>
                </li>
              ))}
            </ol>
          ) : (
            <p className="section-description">No notes yet.</p>
          )}
          {canWrite && (
            <form onSubmit={addNote}>
              <label className="form-field">
                New note
                <textarea
                  disabled={!canWrite || busy}
                  name="text"
                  required
                  maxLength={5000}
                  rows={3}
                  placeholder="Evidence reviewed, observations, and next steps"
                />
              </label>
              <button className="btn" disabled={busy || !canWrite}>
                Add note
              </button>
            </form>
          )}
        </section>
      </div>
      <div hidden={tab !== 'History'}>
        <section className="panel case-section">
          <h2>Decision history</h2>
          <ol className="case-timeline">
            {caseData.history.map((entry) => (
              <li key={entry.id}>
                <div>
                  <strong>
                    {entry.actor} · {entry.action.replaceAll('_', ' ')}
                  </strong>
                  {!entry.actor_user && <span className="legacy-label">Legacy label</span>}
                  <time>{time(entry.created_at)}</time>
                </div>
                {Object.keys(entry.after)
                  .filter((key) => key !== 'revision' && entry.before[key] !== entry.after[key])
                  .map((key) => (
                    <p key={key}>
                      {key.replaceAll('_', ' ')}: {String(entry.after[key] || '—')}
                    </p>
                  ))}
              </li>
            ))}
          </ol>
        </section>
      </div>
      {canWrite && (
        <div hidden={tab !== 'Manage'}>
          <section className="panel case-section">
            <h2>Case management</h2>
            <form
              key={`${caseData.revision}-${reloadCount}`}
              onSubmit={(event) => {
                event.preventDefault();
                const data = new FormData(event.currentTarget);
                patch({
                  owner_user: data.get('owner_user') ? Number(data.get('owner_user')) : null,
                  severity: data.get('severity'),
                });
              }}
            >
              <fieldset disabled={busy || !canWrite}>
                <label className="form-field">
                  Assigned analyst
                  <QueueSelect name="owner_user" defaultValue={caseData.owner_user || ''}>
                    <option value="">Unassigned</option>
                    {caseData.owner_user && !users.some((user) => user.id === caseData.owner_user) && (
                      <option value={caseData.owner_user}>{caseData.owner} (no longer eligible)</option>
                    )}
                    {users.map((user) => (
                      <option key={user.id} value={user.id}>
                        {user.display_name}
                      </option>
                    ))}
                  </QueueSelect>
                </label>
                {caseData.owner && !caseData.owner_user && (
                  <p className="section-description">
                    Previous demo assignment: {caseData.owner}. Select an account to replace this legacy label.
                  </p>
                )}
                <label className="form-field">
                  Severity
                  <QueueSelect name="severity" defaultValue={caseData.severity}>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                  </QueueSelect>
                </label>
                <button className="btn" disabled={!canWrite}>
                  Save assignment & severity
                </button>
              </fieldset>
            </form>
            <div className="case-dates">
              <span>Created {time(caseData.created_at)}</span>
              <span>Updated {time(caseData.updated_at)}</span>
            </div>
          </section>
          {caseData.status === 'investigating' && canWrite && (
            <section className="panel case-section">
              <h2>Resolve investigation</h2>
              <p className="section-description">Record a decision and the evidence supporting it.</p>
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  const data = new FormData(event.currentTarget);
                  patch({
                    status: 'resolved',
                    disposition: data.get('disposition'),
                    closure_reason: data.get('closure_reason'),
                  });
                }}
              >
                <fieldset disabled={busy || !canWrite}>
                  <label className="form-field">
                    Disposition
                    <QueueSelect name="disposition" required defaultValue="">
                      <option value="" disabled>
                        Select an outcome
                      </option>
                      <option value="true_positive">True positive</option>
                      <option value="false_positive">False positive</option>
                      <option value="benign">Benign activity</option>
                    </QueueSelect>
                  </label>
                  <label className="form-field">
                    Closure reason
                    <textarea name="closure_reason" rows={4} required maxLength={2000} />
                  </label>
                  <button className="btn btn-primary" disabled={!canWrite}>
                    Resolve investigation
                  </button>
                </fieldset>
              </form>
            </section>
          )}
        </div>
      )}
    </article>
  );
}
