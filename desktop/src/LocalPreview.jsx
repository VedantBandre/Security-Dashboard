import { useEffect, useRef } from 'react'
import { EvidencePreview } from './LocalEvidence'

const actions = {
  events: ['Import preview', 'Import events'],
  report: ['Review scanner report', 'Save report'],
  policy: ['Review firewall policy', 'Save snapshot'],
  export: ['Redacted case summary', 'Save JSON…'],
}

const affected = {
  cases: 'Cases', notes: 'Notes', decisions: 'History entries', links: 'Evidence links',
  reports: 'Scanner reports', policies: 'Policy snapshots', events: 'Events',
  findings: 'Findings', imports: 'Import records',
}

function DeletionPreview({ preview }) {
  const { data, id, title } = preview
  return <>
    <p>{id == null
      ? 'This permanently clears all investigations and imported data in This computer.'
      : <>This permanently deletes <strong>{title}</strong>, including its notes, decisions and links.
        The finding and imported evidence stay available.</>}</p>
    <dl className="local-import-counts">
      {Object.entries(affected).filter(([key]) => data[key] > 0).map(([key, label]) => (
        <div key={key}><dt>{label}</dt><dd>{data[key]}</dd></div>
      ))}
    </dl>
    <p className="muted">Original files and separately saved exports stay on disk.</p>
  </>
}

export function LocalPreview({ preview, busy, error, onCancel, onConfirm, children }) {
  const dialog = useRef(null)
  const { type, data } = preview
  const deleting = type === 'delete'
  const [title, confirm] = deleting
    ? (preview.id == null ? ['Clear this workspace?', 'Clear workspace'] : ['Delete this case?', 'Delete case'])
    : actions[type]
  const disabled = busy || data.duplicate || (type === 'events' && !data.accepted)

  useEffect(() => {
    const element = dialog.current
    element.showModal()
    return () => element.close()
  }, [])

  return <dialog ref={dialog} className="workspace-dialog local-preview" aria-labelledby="preview-title"
    onCancel={event => { event.preventDefault(); if (!busy) onCancel() }}>
    <h2 id="preview-title">{title}</h2>
    <div className="local-preview-body">
      {children}
      {(type === 'report' || type === 'policy') && <>
        <p>{data.duplicate ? 'This exact record is already saved.' : 'Review the fields that will be stored on this computer.'}</p>
        <EvidencePreview source={data.evidence}/>
      </>}
      {type === 'export' && <>
        <p>Review the exact JSON before saving. Names, addresses, free text and file paths are omitted.
          Saved copies stay on disk when you delete the case.</p>
        <pre tabIndex={0}>{data}</pre>
      </>}
      {deleting && <DeletionPreview preview={preview}/>}
    </div>
    {error && <p className="error-banner" role="alert">{error}</p>}
    <div className="local-actions">
      <button className="btn" type="button" onClick={onCancel} disabled={busy}>Cancel</button>
      <button className={deleting ? 'btn local-danger' : 'btn btn-primary'} disabled={disabled}
        onClick={onConfirm}>{confirm}</button>
    </div>
  </dialog>
}
