import { useState } from 'react';
import { useSession } from '../auth/SessionContext';
import { redactedCaseSummary } from '../utils/caseExport';
import Icon from './Icon';
import './CaseExport.css';

function Download({ json }) {
  const [failed, setFailed] = useState(false);
  function download() {
    try {
      const link = document.createElement('a');
      const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      link.href = url;
      link.download = 'redacted-case-summary.json';
      link.click();
      setFailed(false);
    } catch {
      setFailed(true);
    }
  }
  return <>
    <button type="button" className="btn btn-primary" onClick={download}>
      <Icon name="download" size={16}/>Download JSON
    </button>
    {failed && <p role="alert">Download unavailable. You can copy the JSON from the preview.</p>}
  </>;
}

export default function CaseExport({ caseData, evidence, networkLinks }) {
  const { user, demo } = useSession();
  if (!demo?.interactive || !demo.workspace || !['admin', 'analyst'].includes(user?.role)) return null;

  const summary = redactedCaseSummary(caseData, evidence, networkLinks);
  if (!summary) return null;
  const json = JSON.stringify(summary, null, 2);
  const counts = [
    ['Notes', summary.notes],
    ['Scanner findings', summary.report_findings],
    ['Policy comparisons', summary.policy_comparisons],
    ['Connections', summary.connections],
    ['Capture summaries', summary.capture_summaries],
  ];

  return <details className="panel case-section case-export">
    <summary><Icon name="shield"/>{demo.offline ? 'Redacted case summary' : 'Export redacted case summary'}<Icon name="down" size={16}/></summary>
    <p className="section-description">
      The summary includes the case status, detection rule, times and counts.
      It leaves out names, addresses, titles, note text and raw evidence.
    </p>
    <dl>{counts.map(([label, count]) => <div key={label}><dt>{label}</dt><dd>{count}</dd></div>)}</dl>
    <h3>JSON preview</h3>
    <pre tabIndex={0} aria-label="Redacted case summary JSON">{json}</pre>
    {!demo.offline && <>
      <p className="section-description">This file stays on your device after the demo ends.</p>
      <Download json={json}/>
    </>}
  </details>;
}
