import { invoke } from '@tauri-apps/api/core'
import { useEffect, useRef, useState } from 'react'
import './local-workspace.css'

const sections = { events: 'Events', findings: 'Findings', cases: 'Cases' }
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

function ImportSummary({ summary }) {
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
    {summary.earliest != null && summary.latest != null && (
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
      <p className="muted">Opened <Timestamp value={item.created_at}/></p>
    </div>
    <button className="btn" disabled={busy} onClick={() => onOpen(item.id, 'cases')}>Open case</button>
  </li>)}</ul>
}

function CaseDetail({ item, busy, onAddNote }) {
  const [text, setText] = useState('')
  const finding = item.finding

  async function submit(event) {
    event.preventDefault()
    if (text.trim() && await onAddNote(item.id, text.trim())) setText('')
  }

  return <>
    <section className="local-case-section" aria-labelledby="local-evidence-title">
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
    </section>
    <section className="local-case-section" aria-labelledby="local-notes-title">
      <h3 id="local-notes-title">Case notes</h3>
      {item.notes.length ? <ol className="case-timeline">{item.notes.map(note => <li key={note.id}>
        <Timestamp value={note.created_at}/>
        <p>{note.text}</p>
      </li>)}</ol> : <p className="muted">No notes yet.</p>}
      <form className="local-entry-form" onSubmit={submit}>
        <label className="form-field">Note
          <textarea rows={3} value={text} required maxLength={4000} autoComplete="off" disabled={busy}
            onChange={event => setText(event.target.value)}/>
        </label>
        <button className="btn btn-primary" disabled={busy || !text.trim()}>Add note</button>
      </form>
    </section>
  </>
}

function PersonalWorkspace({ epoch }) {
  const [request, setRequest] = useState({ op: 'events', query: '', before: null })
  const [reading, setReading] = useState(null)
  const [refresh, setRefresh] = useState(0)
  const [queryInput, setQueryInput] = useState('')
  const [previousPages, setPreviousPages] = useState([])
  const [caseBack, setCaseBack] = useState('cases')
  const [preview, setPreview] = useState(null)
  const [report, setReport] = useState(null)
  const [notice, setNotice] = useState('')
  const [action, setAction] = useState('')
  const [actionError, setActionError] = useState('')
  const mounted = useRef(false)
  const actionLock = useRef(false)
  const nextFocus = useRef(null)
  const heading = useRef(null)
  const importButton = useRef(null)
  const previewHeading = useRef(null)

  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  useEffect(() => {
    let active = true
    invoke('read_local', { epoch, request }).then(
      data => { if (active) setReading({ request, refresh, data }) },
      () => { if (active) setReading({ request, refresh, error: true }) },
    )
    return () => { active = false }
  }, [epoch, refresh, request])

  useEffect(() => {
    if (nextFocus.current === 'section') {
      nextFocus.current = null
      heading.current?.focus()
    }
  }, [request])

  useEffect(() => {
    if (nextFocus.current === 'preview') previewHeading.current?.focus()
    else if (nextFocus.current === 'import') importButton.current?.focus()
    else return
    nextFocus.current = null
  }, [preview])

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
    } catch {
      if (mounted.current) setActionError(error)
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

  function chooseFile() {
    return mutate('Reading file…', 'Could not preview the file. Choose a valid JSON Lines file and try again.',
      () => invoke('preview_local_import', { epoch }), summary => {
        if (summary == null) return
        nextFocus.current = 'preview'
        setReport(null)
        setPreview(summary)
      })
  }

  function commitPreview() {
    return mutate('Importing events…', 'Could not import these events. Try again or cancel the preview.',
      () => invoke('commit_local_import', { epoch }), summary => {
        nextFocus.current = 'import'
        setPreview(null)
        setReport(summary)
        setNotice('Import complete.')
        if (request.op === 'events' && request.before != null) {
          setPreviousPages([])
          setRequest({ ...request, before: null })
        } else setRefresh(previous => previous + 1)
      })
  }

  function cancelPreview() {
    return mutate('Cancelling preview…', 'Could not cancel the preview. Try again.',
      () => invoke('cancel_local_import', { epoch }), () => {
        nextFocus.current = 'import'
        setPreview(null)
        setNotice('Import preview cancelled.')
      })
  }

  function createCase(findingId, title) {
    return mutate('Creating case…', 'Could not create the case. Refresh the findings and try again.',
      () => invoke('change_local', { epoch, request: { op: 'create_case', finding_id: findingId, title } }),
      result => openCase(result.id, 'findings'))
  }

  function addNote(id, text) {
    return mutate('Saving note…', 'Could not save the note. Try again.',
      () => invoke('change_local', { epoch, request: { op: 'add_note', id, text } }), () => {
        setNotice('Note added.')
        setRefresh(previous => previous + 1)
      })
  }

  const current = reading?.request === request ? reading : null
  const data = current?.data
  const loading = !current || (current.refresh !== refresh && !data)
  const busy = Boolean(action)
  const activeSection = request.op === 'case' ? caseBack : request.op
  const sectionName = request.op === 'case' ? (data?.title ?? 'Case details') : sections[request.op]

  return <section className="local-workspace" aria-labelledby="local-workspace-title">
    <header className="local-workspace-header">
      <div>
        <h1 id="local-workspace-title">Personal workspace</h1>
        <p>Import sign-in events from a JSON Lines file you’re authorized to use. Imported events and notes stay on this device.</p>
      </div>
      <button className="btn btn-primary" ref={importButton} onClick={chooseFile} disabled={busy || Boolean(preview)}>
        Choose a file
      </button>
    </header>
    {action && <p className="muted" role="status">{action}</p>}
    {actionError && <p className="error-banner" role="alert">{actionError}</p>}
    {notice && <p className="success-banner" role="status">{notice}</p>}
    {preview && <section className="panel local-import" aria-labelledby="local-preview-title">
      <h2 id="local-preview-title" tabIndex={-1} ref={previewHeading}>Import preview</h2>
      <p className="muted">{preview.accepted ? 'Confirm to save the accepted events in this workspace.' : 'There are no new events to import.'}</p>
      <ImportSummary summary={preview}/>
      <div className="local-actions">
        <button className="btn" onClick={cancelPreview} disabled={busy}>Cancel</button>
        <button className="btn btn-primary" onClick={commitPreview} disabled={busy || !preview.accepted}>Import events</button>
      </div>
    </section>}
    {report && <section className="panel local-import" aria-labelledby="local-import-result-title">
      <h2 id="local-import-result-title">Last import</h2>
      <ImportSummary summary={report}/>
    </section>}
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
          {request.op === 'case' && data && <p>Opened <Timestamp value={data.created_at}/></p>}
        </div>
        {request.op === 'case' && <button className="btn" disabled={busy} onClick={() => showSection(caseBack)}>
          Back to {sections[caseBack].toLowerCase()}
        </button>}
      </header>
      {request.op === 'events' && <form className="local-event-search" role="search" onSubmit={search}>
        <label className="form-field">Search events
          <input type="search" autoComplete="off" spellCheck={false} maxLength={120} value={queryInput}
            onChange={event => setQueryInput(event.target.value)} placeholder="Account, service, source IP or host" />
        </label>
        <button className="btn" disabled={busy}>Search</button>
      </form>}
      {loading && <p className="empty" role="status">Loading…</p>}
      {!loading && current?.error && <div className="local-read-error">
        <p className="error-banner" role="alert">Could not load this view.</p>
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
      {data && request.op === 'case' && <CaseDetail key={data.id} item={data} busy={busy} onAddNote={addNote}/>}
    </section>
  </section>
}

export default function LocalWorkspace({ epoch }) {
  return <PersonalWorkspace key={epoch} epoch={epoch}/>
}
