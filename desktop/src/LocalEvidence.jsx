import { invoke } from '@tauri-apps/api/core'
import FirewallWorkspace from '@shared/components/FirewallWorkspace'
import { CaptureSummary } from './CapturePreview'
import { ConnectionSummary } from './Monitoring'
import { useCallback, useMemo, useState } from 'react'
import FirewallDiff from '@shared/components/FirewallDiff'
import QueueSelect from '@shared/components/QueueSelect'
import { useLocalRead } from './useLocalRead'

export function EvidencePreview({ source }) {
  if (source.kind === 'report') {
    return <div className="local-source">
      <h3>{source.target}</h3>
      <p className="muted">{source.reported_at} · Time zone unknown</p>
      {source.findings.length === 0 && <p>No issues reported.</p>}
      <ol className="local-observations">{source.findings.map((item, index) => <li key={index}>
        <span className="badge">{item.severity === 'none' ? 'info' : item.severity}</span>
        <span>{item.message}</span>
      </li>)}</ol>
    </div>
  }
  return <div className="local-source">
    <h3>{source.policy} · {source.version}</h3>
    <p className="muted">Exported {source.exported_at}</p>
    <details>
      <summary>Access rules ({source.rules.length})</summary>
      <ol>{source.rules.map(rule => <li key={rule.id}>
        <strong>{rule.id}</strong> · {rule.action} {rule.conditions.join(' ')}
      </li>)}</ol>
    </details>
    <details>
      <summary>Access control groups ({source.acls.length})</summary>
      <ul>{source.acls.map(group => <li key={group.name}>
        <strong>{group.name}</strong> · {group.type} · {group.entries.join(', ')}
      </li>)}</ul>
    </details>
  </div>
}

function Comparison({ data }) {
  return <div className="case-main local-comparison">
    <h3>{data.before.policy} · {data.before.version} → {data.after.version}</h3>
    <FirewallDiff comparison={data}/>
  </div>
}

function Attachment({ selection, busy, onAttach }) {
  const [note, setNote] = useState('')
  function submit(event) {
    event.preventDefault()
    if (note.trim()) onAttach({ ...selection, note: note.trim() })
  }

  return <form className="local-entry-form" onSubmit={submit}>
    <label className="form-field">Why is this relevant?
      <textarea required value={note} onChange={event => setNote(event.target.value)} maxLength={2000}
        disabled={busy} rows={2} autoComplete="off" spellCheck={false}/>
    </label>
    <button className="btn btn-primary" disabled={busy || !note.trim()}>Attach to case</button>
  </form>
}

function SourcePicker({ label, rows, value, onChange, disabled }) {
  return <label className="local-picker">{label}
    <QueueSelect value={value || ''} disabled={disabled || !rows.length}
      onChange={event => onChange(Number(event.target.value))}>
      {!rows.length && <option value="">No other version</option>}
      {rows.map(row => <option key={row.id} value={row.id}>
        {row.policy ? row.policy + ' · ' + row.version : row.target + ' · ' + row.reported_at}
      </option>)}
    </QueueSelect>
  </label>
}

function ReportBrowser({ epoch, rows, busy, onAttach }) {
  const [selected, setSelected] = useState(null)
  const [finding, setFinding] = useState(0)
  const id = selected ?? rows[0].id
  const request = useMemo(() => ({ op: 'source', id }), [id])
  const { data, error } = useLocalRead(epoch, request)

  return <>
    <SourcePicker label="Scanner report" rows={rows} value={id} disabled={busy}
      onChange={next => { setSelected(next); setFinding(0) }}/>
    {error && <p role="alert">{error}</p>}
    {data && <EvidencePreview source={data}/>}
    {onAttach && data?.findings.length > 0 && <>
      <label className="local-picker">Finding
        <QueueSelect value={finding} disabled={busy} onChange={event => setFinding(Number(event.target.value))}>
          {data.findings.map((item, index) => <option key={index} value={index}>
            {index + 1}. {item.severity} · {item.message}
          </option>)}
        </QueueSelect>
      </label>
      <Attachment key={id + '-' + finding} busy={busy} onAttach={onAttach}
        selection={{ op: 'attach_report', report_id: id, finding_index: finding }}/>
    </>}
  </>
}

function PolicyBrowser({ epoch, rows, busy, onAttach }) {
  const [first, setFirst] = useState(null)
  const [second, setSecond] = useState(null)
  const before = rows.find(row => row.id === first) ?? rows[0]
  const choices = rows.filter(row => row.policy === before.policy && row.id !== before.id)
  const after = choices.find(row => row.id === second) ?? choices[0]
  const request = useMemo(() => after
    ? { op: 'compare', before_id: before.id, after_id: after.id }
    : { op: 'source', id: before.id }, [before, after])
  const { data, error } = useLocalRead(epoch, request)

  return <>
    <div className="local-version-selectors">
      <SourcePicker label="Before snapshot" rows={rows} value={before.id} disabled={busy}
        onChange={next => { setFirst(next); setSecond(null) }}/>
      <SourcePicker label="After snapshot" rows={choices} value={after?.id} onChange={setSecond} disabled={busy}/>
      {after && <button className="btn" disabled={busy}
        onClick={() => { setFirst(after.id); setSecond(before.id) }}>Reverse comparison</button>}
    </div>
    {!after && <p className="muted">Import another version of this policy to compare changes.</p>}
    {error && <p role="alert">{error}</p>}
    {data && (after ? <Comparison data={data}/> : <EvidencePreview source={data}/>)}
    {data && after && onAttach && <Attachment key={before.id + '-' + after.id} busy={busy} onAttach={onAttach}
      selection={{ op: 'attach_policy', before_id: before.id, after_id: after.id }}/>}
  </>
}

function LocalPolicies({ epoch, policies, busy, onSave }) {
  const [recent, setRecent] = useState(null)
  const read = useCallback(id => invoke('read_local', { epoch, request: { op: 'source', id } }), [epoch])
  const compare = useCallback((before_id, after_id) => invoke('read_local', {
    epoch, request: { op: 'compare', before_id, after_id },
  }), [epoch])
  // Show the committed version immediately while the source list refreshes.
  const rows = recent && !policies.some(row => row.id === recent.id) ? [recent, ...policies] : policies
  async function save(body) {
    const saved = await onSave(body)
    if (saved) setRecent(saved)
    return saved
  }
  return <FirewallWorkspace local rows={rows} busy={busy} read={read} compare={compare} save={save}/>
}

export function EvidenceBrowser({ epoch, kind, busy, onAttach, onSavePolicy, refresh }) {
  const request = useMemo(() => ({ op: 'sources' }), [])
  const { data, error } = useLocalRead(epoch, request, refresh)
  if (error) return <p role="alert">{error}</p>
  if (!data) return <p role="status">Loading saved evidence…</p>
  if (kind === 'report') {
    return data.reports.length
      ? <ReportBrowser epoch={epoch} rows={data.reports} busy={busy} onAttach={onAttach}/>
      : <p className="muted">Import a saved scanner report to review individual findings.</p>
  }
  if (onSavePolicy) {
    return <LocalPolicies epoch={epoch} policies={data.policies} busy={busy} onSave={onSavePolicy}/>
  }
  if (!data.policies.length) return <p className="muted">Import two exports of the same policy to compare rules and groups.</p>
  const snapshots = [...data.policies].sort((a, b) => Date.parse(a.exported_at) - Date.parse(b.exported_at))
  return <PolicyBrowser epoch={epoch} rows={snapshots} busy={busy} onAttach={onAttach}/>
}

function LinkedComparison({ epoch, link }) {
  const request = useMemo(() => ({ op: 'compare', before_id: link.before_id, after_id: link.after_id }), [link])
  const { data, error } = useLocalRead(epoch, request)
  if (error) return <p role="alert">{error}</p>
  return data && <Comparison data={data}/>
}

const linkLabels = { report: 'Scanner finding', policy: 'Firewall comparison', flow: 'Connection summary', capture: 'Capture summary' }

export function LinkedEvidence({ epoch, item, busy, onAttach, onImport, onCapture }) {
  const [kind, setKind] = useState(null)
  const [review, setReview] = useState(null)
  return <>
    {item.links.length > 0 ? <ol className="case-timeline">{item.links.map(link => <li key={link.kind + link.id}>
      <div>
        <strong>{linkLabels[link.kind]}</strong>
        <time dateTime={link.created_at}>{link.author} · {new Date(link.created_at).toLocaleString()}</time>
      </div>
      {link.kind === 'report' && <p>{link.target} · {link.finding.severity} · {link.finding.message}</p>}
      {link.kind === 'policy' && <p>{link.policy} · {link.before_version} → {link.after_version}</p>}
      {link.kind === 'capture' && <CaptureSummary data={link.capture}/>}
      {link.kind === 'flow' && <ConnectionSummary flow={link.flow}/>}
      <p>{link.note}</p>
      {link.kind === 'policy' && <>
        <button className="text-btn" aria-expanded={review === link.id}
          onClick={() => setReview(review === link.id ? null : link.id)}>
          {review === link.id ? 'Close comparison' : 'Review comparison'}
        </button>
        {review === link.id && <LinkedComparison epoch={epoch} link={link}/>}
      </>}
    </li>)}</ol> : <p className="muted">No linked evidence yet.</p>}
    {item.status !== 'resolved' && <div className="header-actions">
      <button className="btn" disabled={busy} aria-pressed={kind === 'report'}
        onClick={() => setKind('report')}>Attach scanner finding</button>
      <button className="btn" disabled={busy} aria-pressed={kind === 'policy'}
        onClick={() => setKind('policy')}>Attach firewall comparison</button>
      <button className="btn" disabled={busy} onClick={onCapture}>Review capture</button>
    </div>}
    {kind && item.status !== 'resolved' && <div className="local-attach">
      <div className="header-actions">
        <button className="text-btn" disabled={busy} onClick={() => onImport(kind)}>
          {kind === 'report' ? 'Import report' : 'Import snapshot'}
        </button>
        <button className="text-btn" disabled={busy} onClick={() => setKind(null)}>Cancel</button>
      </div>
      <EvidenceBrowser key={kind} kind={kind} epoch={epoch} busy={busy} refresh={item}
        onAttach={async selection => { if (await onAttach(selection)) setKind(null) }}/>
    </div>}
  </>
}
