import { useMemo, useState } from 'react'
import { useLocalRead } from './useLocalRead'
import './monitoring.css'

const states = {
  starting: 'Checking journal…', following: 'Following', empty: 'No matching entries',
  paused: 'Paused', denied: 'Permission denied', unavailable: 'Source unavailable',
  storage_error: 'Storage error',
}

function time(iso, compact = false) {
  const timestamp = compact ? iso?.replace(/\.\d+Z$/, 'Z') : iso
  return iso ? <time dateTime={iso}>{timestamp.replace('T', ' ').replace('Z', '')} UTC</time> : '—'
}

function field(name, label, example, size = 128) {
  return <label className="form-field">{label}
    <input required name={name} placeholder={example} autoComplete="off" maxLength={size} spellCheck={false}/>
  </label>
}

function Journal({ monitor, busy, onDelete }) {
  const { session, running, control, pending, error } = monitor
  function start(event) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    control('start', { unit: form.get('unit').trim(), host: form.get('host').trim(), include_actor: form.has('actor') })
  }
  return <section className="monitor-source" aria-label="User journal">
    <div className="local-list-row">
      <h3>User journal</h3>
      <span className="monitor-state" data-on={running} role="status">{states[session?.state] ?? 'Off'}</span>
    </div>
    {!session ? <form onSubmit={start}>
      <p>Follow one user service that emits structured <code>auth-v1</code> events.
        Access starts now and ends when you leave this workspace.</p>
      <details className="monitor-help">
        <summary>Which services are supported?</summary>
        <p>Choose a service running as your user that writes SD_EVENT=auth-v1, SD_ID, SD_SERVICE, SD_SRC_IP
          and SD_OUTCOME (success or failure) to the journal. Including names also requires SD_ACTOR.
          Ordinary text logs and system services such as sshd are excluded.</p>
      </details>
      <div className="monitor-fields">
        {field('unit', 'User service', 'inventory.service', 56)}
        {field('host', 'Host alias', 'warehouse')}
      </div>
      <p className="muted">Saves time, record ID, unit, host, service, source IP and result. Message text is ignored.</p>
      <label className="monitor-check"><input type="checkbox" name="actor"/>Include account names for matching</label>
      <div className="local-list-row">
        <button type="button" className="text-btn" disabled={busy || pending} onClick={onDelete}>Delete journal history</button>
        <button className="btn btn-primary" disabled={busy || pending}>Follow from now</button>
      </div>
    </form> : <>
      <p><strong>{session.config.unit}</strong> · {session.config.host} · Accounts {session.config.include_actor ? 'included' : 'withheld'}</p>
      <p className="muted">Since {time(session.since, true)}<br/>Last check {time(session.checked, true)}<br/>Last saved {time(session.last_event, true)}</p>
      <dl className="local-import-counts">
        {['accepted', 'duplicate', 'skipped', 'rejected'].map(key =>
          <div key={key}><dt>{key}</dt><dd>{session[key]}</dd></div>)}
      </dl>
      {session.more && <p>More entries may be waiting.</p>}
      {session.gaps > 0 && <p role="status">Coverage gaps after a pause or a missing checkpoint · {session.gaps}</p>}
      {session.state === 'storage_error' && <p role="alert">Stopped before saving the last batch. Check disk space and the event limit.</p>}
      {['denied', 'unavailable'].includes(session.state) && <p>Monitoring stopped. You can import an authorized sign-in export under Events.</p>}
      <p className="muted">Resuming skips the paused interval. Revoking clears the checkpoint and keeps saved events.</p>
      <div className="local-actions">
        <button className="btn" disabled={pending} onClick={() => control(running ? 'pause' : 'resume')}>
          {running ? 'Pause' : 'Resume from now'}
        </button>
        <button className="btn local-danger" disabled={pending} onClick={() => control('revoke')}>Revoke access</button>
      </div>
    </>}
    {error && <p role="alert" className="error-banner">{error}</p>}
  </section>
}

function ConnectionImport({ busy, onImport }) {
  const [mapped, setMapped] = useState(false)
  function select(event) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const mapping = mapped ? Object.fromEntries(['resp_ip', 'source', 'host', 'actor'].map(key => [key, form.get(key).trim()])) : null
    onImport(null, { sensor: form.get('sensor').trim(), mapping })
  }
  return <section className="monitor-source" aria-label="Connection log">
    <h3>Connection log</h3>
    <form onSubmit={select}>
      <p>Choose one authorized Zeek <code>conn.log</code> in JSON Lines format.
        Addresses, ports and timing can reveal who contacted whom.</p>
      {field('sensor', 'Sensor name', 'warehouse-proxy', 64)}
      <label className="monitor-check">
        <input type="checkbox" checked={mapped} onChange={event => setMapped(event.target.checked)}/>
        Match a known host and service account
      </label>
      {mapped && <div className="monitor-fields">
        {field('resp_ip', 'Responder IP', '192.0.2.10', 45)}
        {field('source', 'Sign-in source', 'inventory', 64)}
        {field('host', 'Sign-in host', 'warehouse')}
        {field('actor', 'Service account', 'svc-stock-client')}
      </div>}
      <p className="muted">{mapped
        ? 'Use a verified mapping. The same address can be shared by unrelated clients.'
        : 'Without a mapping, connections appear only in the timeline.'} Review the summary before saving.</p>
      <div className="local-actions">
        <button className="btn" disabled={busy}>Choose connection log</button>
      </div>
    </form>
  </section>
}

export function Monitoring({ monitor, busy, onDelete, onImport }) {
  return <div className="monitor-sources">
    <Journal monitor={monitor} busy={busy} onDelete={onDelete}/>
    <ConnectionImport busy={busy} onImport={onImport}/>
  </div>
}

export function ConnectionPreview({ data }) {
  const m = data.mapping
  return <>
    <p>Sensor <strong>{data.sensor}</strong> · {data.accepted ? 'Save connection IDs, start times, endpoints, protocols, durations and directional byte counts.' : 'No new connections to save.'}</p>
    {data.earliest && <p>Observed starts · {time(data.earliest)}{data.latest !== data.earliest && <> – {time(data.latest)}</>}</p>}
    {m && <p>Mapped connections · {data.mapped} · {m.resp_ip} → {m.host} · {m.source} · {m.actor}</p>}
    {m && data.accepted > 0 && !data.mapped && <p role="alert">No new connection has this responder IP. Check the mapping before saving.</p>}
    <p className="muted">Only TCP and UDP records from this file are covered. Missing counters stay unknown. Saved mappings are fixed for each sensor and connection ID.</p>
  </>
}

function endpoint(ip, port) {
  return <span className="ip-col">{ip.includes(':') ? '[' + ip + ']' : ip}:{port}</span>
}

function counters(flow) {
  return <>
    {flow.duration == null ? 'Unknown duration' : flow.duration + ' s'} · Payload bytes
    {' '}{flow.orig_bytes ?? 'unknown'} sent / {flow.resp_bytes ?? 'unknown'} received by originator
  </>
}

export function ConnectionSummary({ flow, expanded = false }) {
  const { lead } = flow
  return <div className="flow-summary">
    <p>{!expanded && <>{time(flow.observed_at)} · </>}Sensor {flow.sensor} · ID {flow.uid}</p>
    {!expanded && <p>{endpoint(flow.orig_ip, flow.orig_port)} → {endpoint(flow.resp_ip, flow.resp_port)} · {flow.protocol.toUpperCase()}</p>}
    <p>{counters(flow)}</p>
    {!lead && flow.mapping && <p>Responder mapped to {flow.mapping.host} ({flow.mapping.source}) for {flow.mapping.actor}.
      No matching sign-in burst in the preceding five minutes.</p>}
    {!flow.mapping && <p>No host mapping for this responder.</p>}
    {lead && <p>Lead v{lead.rule_version} · Finding #{lead.finding_id} recorded a burst for {lead.actor} on {lead.host} ({lead.source}) at {time(lead.detected_at)}.
      The originator matches the sign-in IP and the responder maps to that host. The connection began within five minutes after the burst.</p>}
    <p className="muted">One observed connection. This cannot establish a successful sign-in or identify the client behind a shared IP.</p>
  </div>
}

function FlowRow({ flow, item, busy, onAttach, onOpen }) {
  const [note, setNote] = useState('')
  const linked = item?.links.some(link => link.kind === 'flow' && link.flow.id === flow.id)
  async function attach(event) {
    event.preventDefault()
    if (await onAttach({ op: 'attach_flow', flow_id: flow.id, note: note.trim() })) setNote('')
  }
  return <li>
    <details className="flow-detail" open={Boolean(item)}>
      <summary>
        <span>{time(flow.observed_at)}</span>
        <span>{endpoint(flow.orig_ip, flow.orig_port)} → {endpoint(flow.resp_ip, flow.resp_port)}</span>
        <span>{flow.protocol.toUpperCase()}</span>
        <span className={flow.lead ? 'flow-lead' : 'muted'}>{flow.lead ? 'Related activity' : 'No match'}</span>
      </summary>
      <ConnectionSummary flow={flow} expanded/>
      {!item && flow.lead?.case_id != null && <button className="text-btn" disabled={busy}
        onClick={() => onOpen(flow.lead.case_id, 'monitoring')}>Open related case</button>}
      {linked && <p className="muted">Linked to this case</p>}
      {item && !linked && item.status !== 'resolved' && <form className="local-entry-form" onSubmit={attach}>
        <label className="form-field">Why is this connection relevant?
          <textarea rows={2} required maxLength={2000} value={note} onChange={event => setNote(event.target.value)} disabled={busy}/>
        </label>
        <button className="btn btn-primary" disabled={busy || !note.trim()}>Link connection</button>
      </form>}
    </details>
  </li>
}

export function ConnectionTimeline({ epoch, refresh, busy, item, onAttach, onOpen }) {
  const [pages, setPages] = useState([null])
  const caseId = item?.id
  const request = useMemo(() => ({ op: 'flows', before: pages.at(-1), case_id: caseId ?? null }), [pages, caseId])
  const { data, error, loading } = useLocalRead(epoch, request, refresh)
  return <section className="local-case-section flow-timeline">
    <h3>{item ? 'Connections related to this case' : 'Connection timeline'}</h3>
    <p className="muted">{item && 'Only mapped connections within five minutes of this case’s sign-in burst are shown. '}
      Imported logs cover observed connection starts only. Gaps and unobserved traffic are possible.</p>
    {loading && <p role="status">Loading…</p>}
    {error && <p role="alert">{error} <button className="text-btn" onClick={() => setPages([null])}>Reload</button></p>}
    {data && (data.total ? <>
      <p>{data.total} {data.total === 1 ? 'connection' : 'connections'} · {time(data.earliest)}{data.earliest !== data.latest && <> – {time(data.latest)}</>}</p>
      <dl className="local-case-details">
        <div><dt>Protocol totals</dt><dd>{data.protocols.map(p => p.protocol.toUpperCase() + ' · ' + p.count).join('   /   ')}</dd></div>
        <div><dt>Top responders</dt><dd>{data.peers.map(p => p.resp_ip + ' · ' + p.count).join('   /   ')}</dd></div>
      </dl>
      <ol className="flow-list">{data.rows.map(flow =>
        <FlowRow key={flow.id} flow={flow} item={item} busy={busy} onAttach={onAttach} onOpen={onOpen}/>)}</ol>
      {(pages.length > 1 || data.next_before != null) && <div className="local-pagination">
        <button className="btn" disabled={busy || pages.length === 1} onClick={() => setPages(pages.slice(0, -1))}>Newer connections</button>
        <span>Page {pages.length}</span>
        <button className="btn" disabled={busy || data.next_before == null}
          onClick={() => setPages([...pages, data.next_before])}>Older connections</button>
      </div>}
    </> : <p className="empty">{item ? 'No matching connections. Review the mapping and time range in Monitoring.' : 'No connection logs saved.'}</p>)}
  </section>
}
