import { invoke } from '@tauri-apps/api/core'
import { useEffect, useRef, useState } from 'react'
import { EvidenceBrowser, LinkedEvidence } from './LocalEvidence'
import { CapturePreview } from './CapturePreview'
import { LocalPreview } from './LocalPreview'
import { useLocalRead } from './useLocalRead'
import { Monitoring, ConnectionPreview, ConnectionTimeline } from './Monitoring'
import { useJournal } from './useJournal'
import './local-workspace.css'

const sections = {
  events: 'Events', findings: 'Findings', cases: 'Cases',
  reports: 'Scanner reports', policies: 'Firewall policies', monitoring: 'Monitoring',
}
const sourceKinds = { reports: 'report', policies: 'policy' }
const statusLabel = { investigating: 'Investigating', resolved: 'Resolved' }
const decisionLabel = { opened: 'Case opened', resolved: 'Case resolved', reopened: 'Case reopened' }
const dateFormatter = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium',
  timeStyle: 'medium',
})

function Timestamp({ value }) {
  if (value == null) return <span className="muted">Unavailable</span>
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? <span className="muted">Unavailable</span> : (
    <time dateTime={date.toISOString()}>{dateFormatter.format(date)}</time>
  )
}

function ImportSummary({ summary, countsOnly = false }) {
  const counts = [
    ['Accepted', summary.accepted],
    ['Duplicate', summary.duplicate],
    ['Skipped', summary.skipped],
    ['Rejected', summary.rejected],
  ]
  return <>
    <dl className="local-import-counts">
      {counts.map(([label, count]) => <div key={label}>
        <dt>{label}</dt>
        <dd>{count}</dd>
      </div>)}
    </dl>
    {!countsOnly && summary.earliest != null && summary.latest != null && (
      <p className="muted">Event time range <Timestamp value={summary.earliest}/>{' – '}
        <Timestamp value={summary.latest}/></p>
    )}
  </>
}

function EventTable({ rows, label }) {
  return <div className="table-wrapper local-event-table" role="region" aria-label={label} tabIndex={0}>
    <table aria-label={label}>
      <thead><tr>
        <th scope="col">Time</th>
        <th scope="col">Account</th>
        <th scope="col">Service</th>
        <th scope="col">Source IP</th>
        <th scope="col">Host</th>
        <th scope="col">Result</th>
      </tr></thead>
      <tbody>{rows.map(event => <tr key={event.id}>
        <td className="time-col"><Timestamp value={event.observed_at}/></td>
        <td>{event.actor}</td>
        <td>{event.service}</td>
        <td className="ip-col">{event.src_ip}</td>
        <td>{event.host}{event.source && <small className="local-source-label">{event.source}</small>}</td>
        <td><span className={event.success ? 'badge badge-ok' : 'badge badge-fail'}>
          {event.success ? 'Success' : 'Failed'}
        </span></td>
      </tr>)}</tbody>
    </table>
  </div>
}

function FindingList({ findings, busy, onOpen, onCreate }) {
  const [draft, setDraft] = useState(null)
  const draftInput = useRef(null)
  const draftTrigger = useRef(null)
  const draftId = draft?.id

  useEffect(() => {
    if (draftId != null) draftInput.current?.focus()
  }, [draftId])

  function closeDraft() {
    setDraft(null)
    draftTrigger.current?.focus()
  }

  function submit(event, finding) {
    event.preventDefault()
    const title = draft.title.trim()
    if (title) onCreate(finding.id, title)
  }

  if (!findings.length) return <p className="empty">No findings. Import sign-in events to check for suspicious activity.</p>
  return <ul className="local-list">{findings.map(finding => <li key={finding.id}>
    <div className="local-list-row">
      <div>
        <h3>{finding.title}</h3>
        <p className="muted"><span className="priority">{finding.severity}</span>{' · '}{finding.observed_count} events</p>
        <p className="muted"><span className="ip-col">{finding.src_ip}</span>{' · '}{finding.host}
          {finding.source && <>{' · '}{finding.source}</>}
        </p>
        <p className="muted"><Timestamp value={finding.detected_at}/></p>
      </div>
      {finding.case_id != null ? <button className="btn" disabled={busy}
        onClick={() => onOpen(finding.case_id, 'findings')}>Open case</button> : (
        <button className="btn" disabled={busy} aria-expanded={draftId === finding.id}
          onClick={event => {
            if (draftId === finding.id) closeDraft()
            else {
              draftTrigger.current = event.currentTarget
              setDraft({ id: finding.id, title: finding.title })
            }
          }}>Create case</button>
      )}
    </div>
    {draftId === finding.id && <form className="local-entry-form" onSubmit={event => submit(event, finding)}>
      <label className="form-field">Case title
        <input autoComplete="off" required maxLength={120} value={draft.title} disabled={busy}
          ref={draftInput} onChange={event => setDraft({ id: finding.id, title: event.target.value })}/>
      </label>
      <div className="local-actions">
        <button className="btn" type="button" disabled={busy} onClick={closeDraft}>Cancel</button>
        <button className="btn btn-primary" disabled={busy || !draft.title.trim()}>Save case</button>
      </div>
    </form>}
  </li>)}</ul>
}

function CaseList({ cases, busy, onOpen }) {
  if (!cases.length) return <p className="empty">No cases. Create one from a finding to keep its evidence.</p>
  return <ul className="local-list">{cases.map(item => <li className="local-list-row" key={item.id}>
    <div>
      <h3>{item.title}</h3>
      <p className="muted">{statusLabel[item.status]} · Opened <Timestamp value={item.created_at}/></p>
    </div>
    <button className="btn" disabled={busy} onClick={() => onOpen(item.id, 'cases')}>Open case</button>
  </li>)}</ul>
}

function CaseDetail({ epoch, item, busy, onUpdate, onExport, onDelete, onImport, onCapture }) {
  const [text, setText] = useState('')
  const [reason, setReason] = useState('')
  const [tab, setTab] = useState('timeline')
  const finding = item.finding
  const resolved = item.status === 'resolved'
  const tabs = {
    timeline: 'Sign-in evidence', connections: 'Connections', links: 'Linked evidence (' + item.links.length + ')',
    notes: 'Notes (' + item.notes.length + ')', history: 'History', manage: 'Manage',
  }

  async function submit(event) {
    event.preventDefault()
    if (text.trim() && await onUpdate({ op: 'add_note', text: text.trim() })) setText('')
  }

  async function decide(event) {
    event.preventDefault()
    const action = resolved ? 'reopen' : 'resolve'
    if (reason.trim() && await onUpdate({ op: 'decide', action, reason: reason.trim() })) {
      setReason('')
      setTab('history')
    }
  }

  return <>
    <div className="queue-tabs local-tabs" role="group" aria-label="Case sections">
      {Object.entries(tabs).map(([key, label]) => (
        <button key={key} aria-pressed={tab === key} onClick={() => setTab(key)}>{label}</button>
      ))}
    </div>
    {tab === 'timeline' && <section className="local-case-section" aria-labelledby="local-evidence-title">
      <h3 id="local-evidence-title">Frozen evidence timeline</h3>
      <p className="muted">This snapshot preserves the events linked to the finding.</p>
      <dl className="local-case-details">
        <div><dt>Finding</dt><dd>{finding.title}</dd></div>
        <div><dt>Severity</dt><dd className="priority">{finding.severity}</dd></div>
        <div><dt>Observed events / threshold</dt><dd>{finding.observed_count} / {finding.threshold}</dd></div>
        <div><dt>Source IP</dt><dd className="ip-col">{finding.src_ip}</dd></div>
        <div><dt>Host</dt><dd>{finding.host}</dd></div>
        {finding.source && <div><dt>Source</dt><dd>{finding.source}</dd></div>}
        <div><dt>Window start</dt><dd><Timestamp value={finding.window_start}/></dd></div>
        <div><dt>Window end</dt><dd><Timestamp value={finding.window_end}/></dd></div>
      </dl>
      {finding.evidence.length ? <EventTable rows={finding.evidence} label="Frozen evidence"/> : (
        <p className="empty">No recorded evidence.</p>
      )}
    </section>}
    {tab === 'connections' && <ConnectionTimeline item={item} epoch={epoch} refresh={item} busy={busy} onAttach={onUpdate}/>}
    {tab === 'links' && <section className="local-case-section" aria-label="Linked evidence">
      <LinkedEvidence epoch={epoch} item={item} busy={busy} onAttach={onUpdate} onImport={onImport} onCapture={onCapture}/>
    </section>}
    {tab === 'notes' && <section className="local-case-section" aria-labelledby="local-notes-title">
      <h3 id="local-notes-title">Case notes</h3>
      {item.notes.length ? <ol className="case-timeline">{item.notes.map(note => <li key={note.id}>
        <Timestamp value={note.created_at}/>
        <p>{note.text}</p>
      </li>)}</ol> : <p className="muted">No notes yet.</p>}
      {!resolved && <form className="local-entry-form" onSubmit={submit}>
        <label className="form-field">Note
          <textarea rows={3} value={text} required maxLength={4000} autoComplete="off" disabled={busy}
            onChange={event => setText(event.target.value)}/>
        </label>
        <button className="btn btn-primary" disabled={busy || !text.trim()}>Add note</button>
      </form>}
    </section>}
    {tab === 'history' && <section className="local-case-section" aria-label="Decision history">
      <h3>Decision history</h3>
      <ol className="case-timeline">{item.history.map(entry => <li key={entry.id}>
        <div><strong>{decisionLabel[entry.action]}</strong>
          <span>{entry.author}</span><Timestamp value={entry.created_at}/></div>
        {entry.reason && <p>{entry.reason}</p>}
      </li>)}</ol>
    </section>}
    {tab === 'manage' && <section className="local-case-section">
      <h3>{statusLabel[item.status]}</h3>
      <form className="local-entry-form" onSubmit={decide}>
        <label className="form-field">{resolved ? 'Reason for reopening' : 'Resolution reason'}
          <textarea rows={3} value={reason} maxLength={2000} required disabled={busy} autoComplete="off"
            spellCheck={false} onChange={event => setReason(event.target.value)}/>
        </label>
        <button className="btn btn-primary" disabled={busy || !reason.trim()}>
          {resolved ? 'Reopen case' : 'Resolve case'}
        </button>
      </form>
      <div className="local-case-actions header-actions">
        <button className="btn" disabled={busy} onClick={onExport}>Export redacted JSON</button>
        <button className="btn local-danger" disabled={busy} onClick={onDelete}>Delete case</button>
      </div>
    </section>}
  </>
}

function PersonalWorkspace({ epoch }) {
  const [request, setRequest] = useState({ op: 'events', query: '', before: null })
  const [refresh, setRefresh] = useState(0)
  const monitor = useJournal(epoch, setRefresh)
  const [queryInput, setQueryInput] = useState('')
  const [previousPages, setPreviousPages] = useState([])
  const [caseBack, setCaseBack] = useState('cases')
  const captureSequence = useRef(0)
  const [capture, setCapture] = useState(null)
  const [preview, setPreview] = useState(null)
  const [report, setReport] = useState(null)
  const [notice, setNotice] = useState('')
  const [action, setAction] = useState('')
  const [actionError, setActionError] = useState('')
  const mounted = useRef(false)
  const actionLock = useRef(false)
  const nextFocus = useRef(null)
  const heading = useRef(null)
  const sourceKind = sourceKinds[request.op]
  const { data, error, loading } = useLocalRead(epoch, sourceKind ? null : request, refresh)

  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  useEffect(() => {
    if (nextFocus.current === 'section') {
      nextFocus.current = null
      heading.current?.focus()
    }
  }, [request])

  async function mutate(label, error, operation, apply) {
    if (actionLock.current) return false
    actionLock.current = true
    setAction(label)
    setActionError('')
    setNotice('')
    try {
      const value = await operation()
      if (!mounted.current) return false
      apply(value)
      return true
    } catch (reason) {
      if (mounted.current) setActionError(typeof reason === 'string' ? reason : error)
      return false
    } finally {
      actionLock.current = false
      if (mounted.current) setAction('')
    }
  }

  function show(next) {
    nextFocus.current = 'section'
    setActionError('')
    setNotice('')
    setRequest(next)
  }

  function showSection(op) {
    if (op === 'events') {
      setPreviousPages([])
      show({ op, query: queryInput.trim(), before: null })
    } else show({ op })
  }

  function openCase(id, from) {
    setCaseBack(from)
    show({ op: 'case', id })
  }

  function search(event) {
    event.preventDefault()
    if (actionLock.current) return
    setPreviousPages([])
    setRequest({ op: 'events', query: queryInput.trim(), before: null })
  }

  function nextPage(before) {
    setPreviousPages(pages => [...pages, request.before])
    show({ ...request, before })
  }

  function previousPage() {
    show({ ...request, before: previousPages.at(-1) })
    setPreviousPages(pages => pages.slice(0, -1))
  }

  function reviewCapture(item = null) {
    setNotice('')
    setActionError('')
    setCapture({ token: ++captureSequence.current, item })
  }

  function closeCapture(token, result) {
    if (token !== captureSequence.current) return
    setCapture(null)
    if (!result) return
    setNotice(result.duplicate ? 'Already linked. The original note and author were kept.' : 'Capture summary linked.')
    setRefresh(n => n + 1)
  }

  function chooseFile(kind = null, connections = null) {
    return mutate('Reading file…', 'Could not preview the selected file.',
      () => invoke('preview_local_import', { epoch, kind, connections }), summary => {
        if (summary) setPreview({ type: connections ? 'connections' : kind ?? 'events', data: summary })
      })
  }

  function previewExport() {
    const target = { epoch, id: data.id, revision: data.revision }
    return mutate('Preparing export…', 'Could not prepare this case for export.',
      () => invoke('preview_local_export', target), json => setPreview({ type: 'export', target, data: json }))
  }

  function previewDeletion(id, title, journal = false) {
    return mutate('Checking affected records…', 'Could not preview deletion.',
      () => invoke('read_local', { epoch, request: journal ? { op: 'journal_deletion' } : { op: 'deletion', id } }),
      counts => setPreview({ type: 'delete', id, title, journal, data: counts }))
  }

  function confirmPreview() {
    if (preview.type === 'export') {
      return mutate('Saving export…', 'Could not save this export.',
        () => invoke('save_local_export', preview.target), saved => {
          if (!saved) return
          setPreview(null)
          setNotice('Redacted case summary saved.')
        })
    }
    if (preview.type === 'delete') {
      const deletion = preview.journal
        ? { op: 'delete_journal', revision: preview.data.revision }
        : { op: 'delete', id: preview.id, revision: preview.data.revision }
      return mutate('Deleting…', 'Could not delete the selected records.',
        () => invoke('change_local', { epoch, request: deletion }), () => {
          setPreview(null)
          if (preview.journal) {
            setPreviousPages([])
            setQueryInput('')
            setRefresh(n => n + 1)
            setNotice('Journal history deleted.')
          } else if (preview.id == null) {
            setReport(null)
            setPreviousPages([])
            setQueryInput('')
            show({ op: 'events', query: '', before: null })
            setNotice('Local workspace cleared.')
          } else {
            showSection('cases')
            setNotice('Case deleted.')
          }
        })
    }
    return mutate('Importing…', 'Could not complete the import.',
      () => invoke('commit_local_import', { epoch }), summary => {
        setPreview(null)
        if (preview.type === 'events') {
          setReport(summary)
          setPreviousPages([])
          setQueryInput('')
          show({ op: 'events', query: '', before: null })
        } else setRefresh(previous => previous + 1)
        setNotice(summary.duplicate === true ? 'This evidence is already saved.' : 'Import complete.')
      })
  }

  function cancelPreview() {
    return mutate('Closing preview…', 'Could not close the preview.',
      () => invoke('cancel_local_preview', { epoch }), () => setPreview(null))
  }

  function createCase(findingId, title) {
    return mutate('Creating case…', 'Could not create the case. Refresh the findings and try again.',
      () => invoke('change_local', { epoch, request: { op: 'create_case', finding_id: findingId, title } }),
      result => openCase(result.id, 'findings'))
  }

  async function savePolicy(snapshot) {
    let saved
    await mutate('Saving snapshot…', 'Could not save this policy.',
      () => invoke('change_local', { epoch, request: { op: 'save_policy', snapshot } }),
      result => {
        saved = { ...result.evidence, id: result.id }
        setRefresh(n => n + 1)
      })
    return saved
  }

  function updateCase(change) {
    const request = { ...change, id: data.id, revision: data.revision }
    return mutate('Saving…', 'Could not save this change.',
      () => invoke('change_local', { epoch, request }), result => {
        if (result?.duplicate) setNotice('Already linked. The original note and author were kept.')
        else if (change.op === 'add_note') setNotice('Note added.')
        else if (change.op === 'decide') setNotice(change.action === 'resolve' ? 'Case resolved.' : 'Case reopened.')
        else setNotice('Evidence linked.')
        setRefresh(previous => previous + 1)
      })
  }

  const busy = Boolean(action)
  const activeSection = request.op === 'case' ? caseBack : request.op
  const sectionName = request.op === 'case' ? (data?.title ?? 'Case details') : sections[request.op]

  return <section className="local-workspace" aria-labelledby="local-workspace-title">
    <header className="local-workspace-header">
      <div>
        <h1 id="local-workspace-title">This computer</h1>
        <p>Imported records and case notes stay on this device.</p>
        {monitor.session && request.op !== 'monitoring' && <button className="text-btn" onClick={() => showSection('monitoring')}>
          User journal · {monitor.running ? 'Following' : monitor.session.state === 'paused' ? 'Paused' : 'Stopped'} · Manage access
        </button>}
      </div>
      {request.op === 'events' && <button className="btn btn-primary" onClick={() => chooseFile()} disabled={busy}>
        Choose a file
      </button>}
      {sourceKind && <button className="btn btn-primary" onClick={() => chooseFile(sourceKind)} disabled={busy}>
        {sourceKind === 'report' ? 'Import report' : 'Import snapshot'}
      </button>}
    </header>
    {action && <p className="muted" role="status">{action}</p>}
    {!preview && actionError && <p className="error-banner" role="alert">{actionError}</p>}
    {notice && <p className="success-banner" role="status">{notice}</p>}
    {capture && <CapturePreview key={capture.token} epoch={epoch} token={capture.token}
      item={capture.item} onClose={result => closeCapture(capture.token, result)}/>}
    {preview && <LocalPreview preview={preview} busy={busy} error={actionError}
      onCancel={cancelPreview} onConfirm={confirmPreview}>
      {preview.type === 'connections' && <>
        <ConnectionPreview data={preview.data}/>
        <ImportSummary summary={preview.data} countsOnly/>
      </>}
      {preview.type === 'events' && <>
        <p>{preview.data.accepted ? 'Confirm to save these sign-ins on this computer.' : 'No new events to import.'}</p>
        <ImportSummary summary={preview.data}/>
      </>}
    </LocalPreview>}
    {report && request.op === 'events' && <details className="panel local-import">
      <summary>Last import · {report.accepted} accepted</summary>
      <ImportSummary summary={report}/>
    </details>}
    <nav className="local-workspace-nav" aria-label="Personal workspace sections">
      {Object.entries(sections).map(([op, label]) => (
        <button className="btn" key={op} type="button" disabled={busy}
          aria-current={activeSection === op ? 'page' : undefined} onClick={() => showSection(op)}>{label}</button>
      ))}
    </nav>
    <section className="panel" aria-labelledby="local-section-title">
      <header className="panel-header">
        <div>
          <h2 id="local-section-title" ref={heading} tabIndex={-1}>{sectionName}</h2>
          {request.op === 'case' && data && <p>{statusLabel[data.status]} · Opened <Timestamp value={data.created_at}/></p>}
          {request.op === 'monitoring' && data && <p>
            {(data.database_bytes / 1048576).toFixed(2)} MiB in the local database · {data.events.toLocaleString()} sign-ins
            {data.last_event && <> · Latest event <Timestamp value={data.last_event}/> local time</>}
          </p>}
          {request.op === 'events' && <p>Choose an authorized JSON Lines sign-in file to start an investigation.</p>}
        </div>
        {request.op === 'monitoring' && <button className="btn" disabled={busy} onClick={() => reviewCapture()}>
          Review capture
        </button>}
        {request.op === 'case' && <button className="btn" disabled={busy} onClick={() => showSection(caseBack)}>
          Back to {sections[caseBack].toLowerCase()}
        </button>}
      </header>
      {request.op === 'monitoring' && <>
        <Monitoring monitor={monitor} busy={busy} onImport={chooseFile} onDelete={() => previewDeletion(null, '', true)}/>
        <ConnectionTimeline epoch={epoch} refresh={refresh} busy={busy} onOpen={openCase}/>
        {data && <p className="monitor-retention muted">Saved records stay here until you delete them. Imports stop at
          {' '}{data.event_limit.toLocaleString()} sign-ins or {data.flow_limit.toLocaleString()} connections per record type.</p>}
      </>}
      {request.op === 'events' && <form className="local-event-search" role="search" onSubmit={search}>
        <label className="form-field">Search events
          <input type="search" autoComplete="off" spellCheck={false} maxLength={120} value={queryInput}
            onChange={event => setQueryInput(event.target.value)} placeholder="Account, service, source IP or host" />
        </label>
        <button className="btn" disabled={busy}>Search</button>
      </form>}
      {loading && <p className="empty" role="status">Loading…</p>}
      {!loading && error && <div className="local-read-error">
        <p className="error-banner" role="alert">{error}</p>
        <button className="btn" disabled={busy} onClick={() => setRefresh(previous => previous + 1)}>Try again</button>
      </div>}
      {data && request.op === 'events' && <>
        {data.rows.length ? <EventTable rows={data.rows} label="Imported sign-in events"/> : (
          <p className="empty">{request.query ? 'No events match this search.' : 'No events to show.'}</p>
        )}
        {(previousPages.length > 0 || data.next_before != null) && <div className="local-pagination">
          <button className="btn" onClick={previousPage} disabled={busy || !previousPages.length}>Newer events</button>
          <span className="muted">Page {previousPages.length + 1}</span>
          <button className="btn" onClick={() => nextPage(data.next_before)} disabled={busy || data.next_before == null}>
            Older events
          </button>
        </div>}
      </>}
      {data && request.op === 'findings' && <FindingList findings={data} busy={busy} onOpen={openCase} onCreate={createCase}/>}
      {data && request.op === 'cases' && <CaseList cases={data} busy={busy} onOpen={openCase}/>}
      {sourceKind && <div className="local-case-section">
        <EvidenceBrowser key={sourceKind} epoch={epoch} kind={sourceKind} refresh={refresh} busy={busy} onSavePolicy={savePolicy}/>
      </div>}
      {data && request.op === 'case' && <CaseDetail key={data.id} item={data} busy={busy} epoch={epoch}
        onUpdate={updateCase} onExport={previewExport} onDelete={() => previewDeletion(data.id, data.title)}
        onImport={chooseFile} onCapture={() => reviewCapture(data)}/>}
    </section>
    {request.op === 'events' && <footer className="local-data">
      <button className="text-btn" disabled={busy} onClick={() => previewDeletion(null)}>Clear workspace data</button>
    </footer>}
  </section>
}

export default function LocalWorkspace({ epoch }) {
  return <PersonalWorkspace key={epoch} epoch={epoch}/>
}
