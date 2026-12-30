import { invoke } from '@tauri-apps/api/core'
import { useEffect, useRef, useState } from 'react'
import QueueSelect from '@shared/components/QueueSelect'
import { useLocalRead } from './useLocalRead'
import './capture-preview.css'

const casesRequest = { op: 'cases' }
const count = n => n.toLocaleString()
const time = value => <time dateTime={value}>{value.replace('T', ' ').replace('Z', '')}</time>

function Interval({ data }) {
  if (!data.earliest) return null
  return <>{time(data.earliest)}{data.earliest !== data.latest && <> – {time(data.latest)}</>} UTC</>
}

function Conversation({ row }) {
  return <div className="capture-conversation">
    <strong>{row.protocol.toUpperCase()}</strong>
    <span className="ip-col">{row.a} ↔ {row.b}</span>
    <span>{count(row.packets)} {row.packets === 1 ? 'packet' : 'packets'} · {count(row.bytes)} wire bytes · {count(row.captured_bytes)} captured bytes</span>
    <span>{count(row.a_to_b)} A → B · {count(row.b_to_a)} B → A</span>
    <span><Interval data={row}/></span>
  </div>
}

function Provenance({ data }) {
  return <details className="capture-origin">
    <summary>Source details</summary>
    <p>{data.format.toUpperCase()} · {count(data.size_bytes)} bytes · Parser v{data.parser_version}
      <br/>SHA-256 <code>{data.sha256}</code></p>
  </details>
}

export function CaptureSummary({ data }) {
  return <div className="capture-summary">
    <Conversation row={data.conversation}/>
    <p>File coverage · {count(data.packets)} packets · {count(data.skipped)} skipped · {count(data.conversations)} conversations
      <br/>Supported packets · <Interval data={data}/></p>
    <Provenance data={data}/>
  </div>
}

function Conversations({ data, onPage, busy }) {
  if (!data.total) return <p className="empty">{data.packets
    ? 'No supported conversations in this capture.' : 'The capture contains no packets.'}</p>
  return <div className="table-wrapper" tabIndex={0} role="region" aria-label="Captured conversations">
    <table><thead><tr>
      <th>Protocol</th><th>Endpoint A</th><th>Endpoint B</th><th>Packets</th><th>Wire bytes</th><th>Details</th>
    </tr></thead>
      <tbody>{data.rows.map(row => <tr key={row.id}>
        <td>{row.protocol.toUpperCase()}</td>
        <td className="ip-col">{row.a}</td><td className="ip-col">{row.b}</td>
        <td>{count(row.packets)}</td><td>{count(row.bytes)}</td>
        <td><button className="text-btn" disabled={busy} aria-label={'Review conversation ' + (row.id + 1)}
          onClick={() => onPage(row.id, 0)}>Review</button></td>
      </tr>)}</tbody>
    </table>
  </div>
}

function Packets({ rows }) {
  return <div className="table-wrapper" tabIndex={0} role="region" aria-label="Conversation packets">
    <table><thead><tr>
      <th>No.</th><th>Time (UTC)</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Wire / captured bytes</th>
    </tr></thead>
      <tbody>{rows.map(row => <tr key={row.number}>
        <td>{count(row.number)}</td><td>{time(row.observed_at)}</td>
        <td className="ip-col">{row.source}</td><td className="ip-col">{row.destination}</td>
        <td>{row.protocol.toUpperCase()}</td><td>{count(row.length)} / {count(row.captured)}</td>
      </tr>)}</tbody>
    </table>
  </div>
}

function AttachSummary({ epoch, item, busy, onSave }) {
  const { data, error, loading } = useLocalRead(epoch, item ? null : casesRequest)
  const [selected, setSelected] = useState('')
  const [note, setNote] = useState('')
  const cases = data?.filter(entry => entry.status === 'investigating') ?? []
  const target = item ?? cases.find(entry => entry.id === Number(selected))
  if (loading) return <p role="status">Loading cases…</p>
  if (error) return <p role="alert">{error}</p>
  if (!item && !cases.length) return <p>Create or reopen a case before linking a summary.</p>
  return <form className="capture-attach" onSubmit={event => {
    event.preventDefault()
    if (target && note.trim()) onSave(target, note.trim())
  }}>
    {item ? <strong>Case · {item.title}</strong> : (
      <label className="local-picker">Open case
        <QueueSelect required value={selected} disabled={busy} onChange={event => setSelected(event.target.value)}>
          <option value="">Choose a case</option>
          {cases.map(entry => <option value={entry.id} key={entry.id}>{entry.title} · #{entry.id}</option>)}
        </QueueSelect>
      </label>
    )}
    <label className="form-field">Why is this conversation relevant?
      <textarea rows={2} autoComplete="off" spellCheck={false} required value={note} maxLength={2000}
        onChange={event => setNote(event.target.value)} disabled={busy}/>
    </label>
    <div className="local-list-row">
      <small>Only this summary, file fingerprint, counters and your note will be saved.</small>
      <button className="btn btn-primary" disabled={busy || !target || !note.trim()}>Link summary</button>
    </div>
  </form>
}

export function CapturePreview({ epoch, token, item, onClose }) {
  const dialog = useRef(null)
  const body = useRef(null)
  const [data, setData] = useState(null)
  const [status, setStatus] = useState('intro')
  const [error, setError] = useState('')
  const [linking, setLinking] = useState(false)
  const reading = status === 'reading'
  const busy = ['saving', 'closing', 'paging'].includes(status)
  const conversation = data?.conversation
  const send = action => invoke('capture_action', { epoch, token, action })

  useEffect(() => {
    const element = dialog.current
    element.showModal()
    return () => element.close()
  }, [])

  useEffect(() => {
    if (data) {
      body.current.scrollTop = 0
      body.current.focus()
    }
  }, [data, linking])

  async function choose() {
    setStatus('reading')
    try {
      const result = await invoke('preview_capture', { epoch, token })
      if (!result) return onClose()
      setData(result)
      setStatus('ready')
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : 'Could not preview the capture.')
      setStatus('failed')
    }
  }

  async function close() {
    if (busy) return
    if (!data && !reading) return onClose()
    setStatus('closing')
    try {
      await send({ op: 'discard' })
      onClose()
    } catch (reason) {
      // The chooser or a failed worker may have finished during cancellation.
      if (reading && reason === 'This capture preview has ended.') return onClose()
      setError(typeof reason === 'string' ? reason : 'Could not close the preview.')
      setStatus(data ? 'ready' : 'reading')
    }
  }

  async function page(id, offset) {
    setStatus('paging')
    setError('')
    try {
      setData(await send({ op: 'page', conversation: id, offset }))
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : 'Could not show this page.')
    } finally { setStatus('ready') }
  }

  async function save(target, note) {
    setStatus('saving')
    setError('')
    try {
      const result = await send({ op: 'attach', id: target.id, revision: target.revision,
        conversation: conversation.id, note })
      onClose(result)
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : 'Could not save this summary.')
      setStatus('ready')
    }
  }

  return <dialog ref={dialog} className={'workspace-dialog capture-preview' + (data ? ' has-data' : '')}
    aria-labelledby="capture-title" onCancel={event => { event.preventDefault(); close() }}>
    <div className="local-list-row">
      <h2 id="capture-title">{linking ? 'Link a conversation' : conversation ? 'Packet details' : 'Capture preview'}</h2>
      {data && <span className="capture-badge">{data.format.toUpperCase()} · In memory</span>}
    </div>
    <div className="capture-body" ref={body} tabIndex={-1}>
      {status === 'intro' && <>
        <p>Choose one uncompressed PCAP or PCAPNG file you’re authorized to review. IP addresses, ports and timing can reveal private activity.</p>
        <p>Preview Ethernet TCP and UDP conversations offline. Packet contents and file comments stay out of the preview.
          You decide whether to link a summary to a case.</p>
        <small>Up to 64 MiB · 250,000 packets · 4,096 conversations</small>
      </>}
      {reading && <p role="status">Waiting for the file or checking packet headers…</p>}
      {data && (linking ? <>
        <CaptureSummary data={data}/>
        <AttachSummary epoch={epoch} item={item} busy={busy} onSave={save}/>
      </> : <>
        {conversation ? <Conversation row={conversation}/> : <>
          <dl className="local-import-counts">
            <div><dt>Packets in file</dt><dd>{count(data.packets)}</dd></div>
            <div><dt>Supported</dt><dd>{count(data.packets - data.skipped)}</dd></div>
            <div><dt>Skipped</dt><dd>{count(data.skipped)}</dd></div>
            <div><dt>Conversations</dt><dd>{count(data.conversations)}</dd></div>
          </dl>
          {data.earliest && <p>Supported packets · <Interval data={data}/></p>}
          <Provenance data={data}/>
        </>}
        {data.skipped > 0 && <p className="capture-warning">Partial coverage · {count(data.skipped)} skipped.
          Unsupported frames, fragments and packets without usable timestamps or headers are excluded.</p>}
        <p>{conversation ? 'Packets in file order. Wire length can exceed the bytes saved by the recorder.'
          : 'Endpoint A sent the first observed packet. Matching endpoints can span multiple sessions.'}</p>
        {conversation ? <Packets rows={data.rows}/> : <Conversations data={data} busy={busy} onPage={page}/>}
      </>)}
    </div>
    {error && <p className="error-banner" role="alert">{error}</p>}
    <div className="capture-footer local-list-row">
      <button className="btn" disabled={busy} onClick={close}>
        {reading ? 'Cancel reading' : data ? 'Discard preview' : 'Close'}
      </button>
      {data && !linking && data.total > 100 && <div className="local-actions">
        <button className="text-btn" disabled={busy || !data.offset}
          onClick={() => page(conversation?.id ?? null, data.offset - 100)}>Previous</button>
        <span>{data.offset + 1}–{data.offset + data.rows.length} of {count(data.total)}</span>
        <button className="text-btn" disabled={busy || data.next_offset == null}
          onClick={() => page(conversation?.id ?? null, data.next_offset)}>Next</button>
      </div>}
      {status === 'intro' && <button className="btn btn-primary" onClick={choose}>Choose capture file</button>}
      {conversation && <div className="local-actions">
        {linking ? <button className="btn" disabled={busy} onClick={() => { setLinking(false); setError('') }}>Back to packets</button> : <>
          <button className="btn" disabled={busy} onClick={() => page(null, Math.floor(conversation.id / 100) * 100)}>All conversations</button>
          <button className="btn btn-primary" disabled={busy} onClick={() => setLinking(true)}>Link to case</button>
        </>}
      </div>}
    </div>
  </dialog>
}
