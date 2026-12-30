import { useContext, useEffect, useState } from 'react';
import { DemoEvidence, isInventoryCase } from './demoEvidence';
import { networkEvidence } from '../utils/demoNetwork';
import CaseExport from './CaseExport';
import {
  attachCaseEvidence, compareFirewallSnapshots, fetchCaseEvidence,
  fetchFirewallSnapshots, fetchScannerReport, fetchScannerReports,
} from '../api';
import FirewallDiff from './FirewallDiff';
import QueueSelect from './QueueSelect';

const SCANNER = 'scanner_finding';
const FIREWALL = 'firewall_comparison';

function EvidenceForm({ caseId, type, onAttached, onCancel }) {
  const [choices, setChoices] = useState(null);
  const [reportId, setReportId] = useState('');
  const [report, setReport] = useState(null);
  const [beforeId, setBeforeId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    const fetchChoices = type === SCANNER ? fetchScannerReports : fetchFirewallSnapshots;
    fetchChoices().then(rows => { if (active) setChoices(rows); })
      .catch(error => { if (active) setError(error.message); });
    return () => { active = false; };
  }, [type]);

  useEffect(() => {
    if (!reportId) return;
    let active = true;
    fetchScannerReport(reportId).then(data => { if (active) setReport(data); })
      .catch(error => { if (active) setError(error.message); });
    return () => { active = false; };
  }, [reportId]);

  async function submit(event) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const identifiers = type === SCANNER
      ? { report_id: Number(reportId), finding_index: Number(data.get('finding_index')) }
      : { before_id: Number(beforeId), after_id: Number(data.get('after_id')) };
    setBusy(true);
    setError('');
    try {
      onAttached(await attachCaseEvidence(caseId, { type, note: data.get('note'), ...identifiers }));
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  const before = choices?.find(snapshot => String(snapshot.id) === beforeId);
  const afterChoices = before ? choices.filter(snapshot => snapshot.policy === before.policy && snapshot.id !== before.id) : [];
  const canAttach = type === SCANNER ? Boolean(report?.findings.length) : afterChoices.length > 0;
  return <form onSubmit={submit} aria-label={type === SCANNER ? 'Attach scanner finding' : 'Attach firewall comparison'}>
    {error && <div className="error-banner" role="alert">{error}</div>}
    {!choices && !error && <p className="section-description">Loading attachment sources…</p>}
    {choices?.length === 0 && <p className="section-description">Import a source before attaching evidence.</p>}
    {Boolean(choices?.length) && <fieldset disabled={busy}>
      {type === SCANNER ? <>
        <label className="form-field">Scanner report <QueueSelect required value={reportId} onChange={event => {
          setReportId(event.target.value); setReport(null); setError('');
        }}>
          <option value="">Choose a report</option>
          {choices.map(row => <option key={row.id} value={row.id}>{row.target} · {row.reported_at}</option>)}
        </QueueSelect></label>
        {report && <label className="form-field">Finding <QueueSelect name="finding_index" defaultValue="" required>
          <option value="">Choose a finding</option>
          {report.findings.map((finding, index) => <option key={index} value={index}>{finding.severity} · {finding.message}</option>)}
        </QueueSelect></label>}
        {report?.findings.length === 0 && <p className="section-description">This report has no findings to attach.</p>}
      </> : <>
        <label className="form-field">Before snapshot <QueueSelect required value={beforeId} onChange={event => setBeforeId(event.target.value)}>
          <option value="">Choose a snapshot</option>
          {choices.map(snapshot => <option key={snapshot.id} value={snapshot.id}>{snapshot.policy} / {snapshot.version}</option>)}
        </QueueSelect></label>
        <label className="form-field">After snapshot <QueueSelect key={beforeId} required name="after_id" defaultValue="" disabled={!afterChoices.length}>
          <option value="">Choose another version of this policy</option>
          {afterChoices.map(snapshot => <option key={snapshot.id} value={snapshot.id}>{snapshot.policy} / {snapshot.version}</option>)}
        </QueueSelect></label>
      </>}
      <label className="form-field">Context (optional)<textarea name="note" rows={2} maxLength={1000} /></label>
      <button className="btn btn-primary" disabled={!canAttach || busy}>Attach to case</button>
    </fieldset>}
    <button className="text-btn" type="button" disabled={busy} onClick={onCancel}>Cancel</button>
  </form>;
}

export default function CaseEvidence({ caseId, caseData }) {
  const demo = useContext(DemoEvidence);
  const inventory = demo && isInventoryCase(caseData);
  const networkLinks = inventory ? demo.links.filter(link => link.caseId === caseId) : [];
  const [items, setItems] = useState(null);
  const [form, setForm] = useState('');
  const [error, setError] = useState('');
  const [comparison, setComparison] = useState(null);
  const [reviewing, setReviewing] = useState(false);

  useEffect(() => {
    let active = true;
    fetchCaseEvidence(caseId).then(rows => { if (active) setItems(rows); })
      .catch(error => { if (active) setError(error.message); });
    return () => { active = false; };
  }, [caseId]);

  function onAttached(item) {
    setItems(rows => rows.some(row => row.id === item.id) ? rows : [item, ...rows]);
    setForm('');
  }

  async function review(source) {
    setReviewing(true);
    setError('');
    try {
      setComparison(await compareFirewallSnapshots(source.before_id, source.after_id));
    } catch (error) {
      setError(error.message);
    } finally {
      setReviewing(false);
    }
  }

  return <>
  <section className="panel case-section" aria-label="Linked evidence">
    <h2>Linked evidence</h2>
    {error && <div className="error-banner" role="alert">{error}</div>}
    {items === null && !error && <p className="section-description">Loading evidence…</p>}
    {items?.length === 0 && <p className="section-description">No scanner findings or firewall comparisons attached.</p>}
    {items?.length > 0 && <ol className="case-timeline">{items.map(item => {
      const source = item.source;
      return <li key={item.id}>
        <div><strong>{source.type === SCANNER ? 'Scanner finding' : 'Firewall comparison'}</strong>
          <time dateTime={item.attached_at}>Attached by {item.attached_by} · {new Date(item.attached_at).toLocaleString()}</time></div>
        {source.type === SCANNER
          ? <p>{source.target} · {source.finding.severity} · {source.finding.message}</p>
          : <p>{source.policy} / {source.before_version} → {source.after_version}</p>}
        {item.note && <p>{item.note}</p>}
        {source.type === FIREWALL && <button className="text-btn" disabled={reviewing} onClick={() => review(source)}>Review firewall diff</button>}
      </li>;
    })}</ol>}
    {networkLinks.length > 0 && <ol className="case-timeline" aria-label="Monitoring evidence">
      {networkLinks.map(({ kind, id, note }) => {
        const { title, detail } = networkEvidence(kind, id);
        return <li key={kind + id}>
          <div><strong>{title}</strong><span className="record-id">Synthetic · This session</span></div>
          <p>{detail}</p>
          <p>{note}</p>
        </li>;
      })}
    </ol>}
    {comparison && <div className="case-main">
      <div><strong>{comparison.before.policy} / {comparison.before.version} → {comparison.after.version}</strong>
        <button className="text-btn" onClick={() => setComparison(null)}>Close firewall diff</button></div>
      <FirewallDiff comparison={comparison} />
    </div>}
    {items !== null && !form && <div className="header-actions">
      {inventory && <a className="btn" href="#monitoring">Review network activity</a>}
      <button className="btn" onClick={() => setForm(SCANNER)}>Attach scanner finding</button>
      <button className="btn" onClick={() => setForm(FIREWALL)}>Attach firewall comparison</button>
    </div>}
    {form && <EvidenceForm key={form} caseId={caseId} type={form} onAttached={onAttached} onCancel={() => setForm('')} />}
  </section>
  {demo && <CaseExport caseData={caseData} evidence={items} networkLinks={networkLinks} />}
  </>;
}
