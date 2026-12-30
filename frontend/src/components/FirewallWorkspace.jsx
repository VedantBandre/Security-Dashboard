import { useEffect, useRef, useState } from 'react';
import { createDraft, previewDraft } from '../lib/policyDraft';
import QueueSelect from './QueueSelect';
import FirewallDiff from './FirewallDiff';
import SquidPolicy from './SquidPolicy';
import Icon from './Icon';
import './FirewallWorkspace.css';

const label = row => row.policy + ' · ' + row.version;
const message = error => typeof error === 'string' ? error : error.message;

function Version({ name, rows, selected, choose }) {
  return <label className="fw-version">{name}
    <QueueSelect value={selected?.id ?? ''} disabled={!rows.length}
      onChange={event => choose(rows.find(row => String(row.id) === event.target.value))}>
      {!rows.length && <option value="">No other version</option>}
      {rows.map(row => <option key={row.id} value={row.id}>{label(row)}</option>)}
    </QueueSelect>
  </label>;
}

function Compare({ rows, selected, compare }) {
  const [after, setAfter] = useState(selected);
  const choices = rows.filter(row => row.policy === after.policy && row.id !== after.id);
  const [before, setBefore] = useState(choices[0]);
  const [result, setResult] = useState(null);
  useEffect(() => {
    if (!before) return;
    let active = true;
    compare(before.id, after.id).then(
      data => { if (active) setResult({ before, after, data }); },
      error => { if (active) setResult({ before, after, error: message(error) }); },
    );
    return () => { active = false; };
  }, [before, after, compare]);

  const current = result?.before === before && result?.after === after ? result : null;
  return <div className="fw-stack">
    <div className="fw-toolbar">
      <Version name="Before" rows={choices} selected={before} choose={setBefore}/>
      <Version name="After" rows={rows} selected={after} choose={next => {
        setAfter(next);
        setBefore(rows.find(row => row.policy === next.policy && row.id !== next.id));
      }}/>
      <button className="btn" disabled={!before} onClick={() => { setBefore(after); setAfter(before); }}>
        <Icon name="refresh" size={15}/>Reverse comparison
      </button>
    </div>
    {!before ? <p>Save another version of {after.policy} to compare rules and lists.</p>
      : !current ? <p role="status">Comparing versions…</p>
        : current.error ? <p role="alert" className="error-banner">{current.error}</p> : <>
          <div><h2>{label(before)} → {after.version}</h2>
            {before.imported_by && <p className="fw-help">Before imported by {before.imported_by} · After imported by {after.imported_by}</p>}
          </div>
          <FirewallDiff comparison={current.data}/>
        </>}
  </div>;
}

function Editor({ draft, rows, change, submit, canSave, discard, local }) {
  return <form className="fw-editor" onSubmit={submit}>
    <div className="fw-toolbar">
      {['policy', 'version'].map(field => <label key={field} className="form-field">{field === 'policy' ? 'Policy name' : 'Version'}
        <input required autoComplete="off" maxLength={64} pattern="[a-zA-Z0-9][a-zA-Z0-9_.\-]*"
          title="Start with a letter or number. Use letters, numbers, dots, underscores or hyphens."
          value={draft[field]} onChange={e => change({ ...draft, [field]: e.target.value })}/>
      </label>)}
      <div className="header-actions">
        {rows.length > 0 && <button className="btn" type="button" onClick={discard}>Discard draft</button>}
        {canSave && <button className="btn btn-primary">Save snapshot</button>}
      </div>
    </div>
    <p className="fw-help">{draft.template
      ? 'Squid template with example entries. A request needs both an allowed port and a listed device.'
      : 'Draft based on ' + draft.basedOn + '. The original is preserved.'}
      {' '}{canSave && (local ? 'Save on this computer only.' : 'Saving sends the policy to this workspace.')}</p>
  </form>;
}

export default function FirewallWorkspace({ rows, read, compare, save, demo = false, local = false, busy = false }) {
  const [chosen, choose] = useState(null);
  const selected = rows.find(row => row.id === chosen) ?? rows[0];
  const [detail, setDetail] = useState(null);
  // The example fills an empty workspace until the first import. Keep edits
  // separately so an untouched example never hides a newly imported policy.
  const [starter] = useState(() => createDraft());
  const [unsaved, setDraft] = useState(null);
  const draft = unsaved ?? (rows.length ? null : starter);
  const [mode, setView] = useState('review');
  const view = mode === 'review' && !rows.length ? 'draft' : mode;
  const [request, setRequest] = useState(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const pending = useRef(null);
  const current = detail?.id === selected?.id ? detail : null;
  const source = selected?.rules ? selected : current?.data;
  const editing = view === 'draft';

  useEffect(() => {
    if (view !== 'review' || !selected || selected.rules) return;
    let active = true;
    const id = selected.id;
    read(id).then(
      data => { if (active) setDetail({ id, data }); },
      error => { if (active) setDetail({ id, error: message(error) }); },
    );
    return () => { active = false; };
  }, [selected, view, read]);

  function open(next) {
    setError('');
    setNotice('');
    setView(next);
  }

  function changeDraft(next) {
    setError('');
    pending.current = null;
    setDraft(next);
  }

  function edit(base) {
    setDraft(createDraft(base, rows));
    open('draft');
  }

  async function submit(event) {
    event.preventDefault();
    if (busy || saving) return;
    const form = event.currentTarget;
    let body;
    if (editing) {
      const { snapshot, errors } = previewDraft(draft);
      if (errors.length) return setError('Correct the highlighted entries before saving.');
      // A retry after a lost response must send the same immutable version.
      if (pending.current?.draft !== draft) {
        pending.current = { draft, body: JSON.stringify({ ...snapshot, exported_at: new Date().toISOString() }) };
      }
      body = pending.current.body;
    } else {
      body = new FormData(form).get('snapshot');
    }
    if (new Blob([body]).size > 65536) return setError('Snapshots must fit within 64 KiB.');
    setSaving(true);
    setError('');
    setNotice('');
    try {
      const saved = await save(body);
      if (!saved) return;
      if (editing) {
        pending.current = null;
        setDraft(null);
      }
      choose(saved.id);
      open('review');
      setNotice(saved.policy + ' / ' + saved.version + ' is available for comparison.');
    } catch (reason) {
      setError(message(reason));
    } finally { setSaving(false); }
  }

  const modes = [
    ...(rows.length ? [['review', 'Saved policies'], ['compare', 'Compare versions']] : []),
    ['draft', draft ? 'Squid draft' : 'New Squid draft'],
    ...(save && !local ? [['import', 'Import JSON']] : []),
  ];
  return <fieldset className="fw-workspace" disabled={busy || saving} aria-label="Firewall policy review">
    <div className="fw-nav">
      {modes.map(([value, name]) => <button key={value} aria-pressed={view === value}
        onClick={() => {
          if (value !== view) {
            if (value === 'draft' && !draft) edit();
            else open(value);
          }
        }}>{name}</button>)}
    </div>
    {demo && <p className="fw-help">{save ? 'Interactive demo · Use fictional data only.' : 'Offline practice · Drafts are temporary.'}</p>}
    {error && <div className="error-banner" role="alert">{error}</div>}
    {notice && <p className="success-banner" role="status">{notice}</p>}
    {view === 'import' && <form className="panel case-section fw-import" onSubmit={submit}>
      <h2>Import a snapshot</h2>
      <p className="fw-help">Paste a version 1 JSON document with ordered access rules and named lists. Maximum 64 KiB.</p>
      <label className="form-field">Snapshot JSON<textarea name="snapshot" rows={10} required maxLength={65536}
        autoComplete="off" spellCheck={false}/></label>
      <button className="btn btn-primary">Import snapshot</button>
    </form>}
    {view === 'compare' && <Compare rows={rows} selected={selected} compare={compare}/>}
    {view === 'review' && <>
      <div className="fw-toolbar">
        <Version name="Policy version" rows={rows} selected={selected} choose={row => { choose(row.id); setNotice(''); }}/>
        <div className="fw-origin"><span>Exported {new Date(selected.exported_at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}</span>
          {selected.imported_by && <span>Imported by {selected.imported_by}</span>}</div>
        {draft ? <button className="btn" onClick={() => open('draft')}>Resume draft</button>
          : <button className="btn btn-primary" onClick={() => edit(source)} disabled={!source}>Edit as new version</button>}
      </div>
      {!source && (current?.error
        ? <p role="alert" className="error-banner">{current.error}</p> : <p role="status">Loading policy…</p>)}
    </>}
    {editing && <Editor draft={draft} rows={rows} change={changeDraft} submit={submit} local={local}
      canSave={Boolean(save)} discard={() => { pending.current = null; setDraft(null); open('review'); }}/>}
    {(editing || (view === 'review' && source)) && <SquidPolicy source={source} draft={editing ? draft : null}
      onChange={changeDraft} request={request} setRequest={setRequest}/>}
  </fieldset>;
}
