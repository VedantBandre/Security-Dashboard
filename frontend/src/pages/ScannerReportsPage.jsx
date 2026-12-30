import { useEffect, useState } from 'react';
import { fetchScannerReport, fetchScannerReports, importScannerReport } from '../api';

const severityClasses = { high: 'badge-fail', medium: 'badge-alert', low: 'badge-clean', none: 'badge-clean' };

const sampleReport = `SCAN REPORT — https://warehouse.ecorp.example
2026-12-10 11:24:00
=======================================================
[!] WARN: Session responses use a different cache policy from the inventory application baseline. (Low)
[+] INFO: The application redirects visitors to the corporate sign-in page. (None)
-------------------------------------------------------
Summary - High: 0  Medium: 0  Low: 1
=======================================================`;

export default function ScannerReportsPage({ demo = false }) {
  const [text, setText] = useState('');
  const [reports, setReports] = useState(null);
  const [selected, setSelected] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    fetchScannerReports().then(async rows => {
      if (!active) return;
      setReports(rows);
      if (demo && rows.length) {
        setBusy(true);
        try {
          const latest = await fetchScannerReport(rows[0].id);
          if (active) setSelected(latest);
        } catch (reason) {
          if (active) setError(reason.message);
        } finally {
          if (active) setBusy(false);
        }
      }
    }).catch(error => {
      if (active) {
        setReports([]);
        setError(error.message);
      }
    });
    return () => { active = false; };
  }, [demo]);

  async function importReport(event) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const report = await importScannerReport(text);
      setReports(rows => [report, ...rows.filter(row => row.id !== report.id)]
        .sort((a, b) => b.imported_at.localeCompare(a.imported_at) || b.id - a.id).slice(0, 25));
      setSelected(report);
      setText('');
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  async function openReport(id) {
    setBusy(true);
    setError('');
    try {
      setSelected(await fetchScannerReport(id));
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="page">
      <header className="page-header"><div>
        <h1>Scanner reports</h1>
        <p>Review saved findings and link them to an investigation from the case inbox.</p>
      </div></header>
      {error && <div className="error-banner" role="alert">{error}</div>}
      <div className="case-layout">
        <div className="case-main">
          <section className="panel" aria-label="Recent imports">
            <header className="panel-header"><div><h2>Recent imports</h2><p>Latest 25 reports</p></div></header>
            {reports === null ? <p className="loading">Loading reports…</p> : reports.length === 0 ?
              <p className="empty">No reports to show.</p> : (
                <div className="table-wrapper"><table>
                  <thead><tr><th>Target</th><th>Findings</th><th>Imported by</th><th>Action</th></tr></thead>
                  <tbody>{reports.map(report => (
                    <tr key={report.id}>
                      <td className="mono scanner-report-target">{report.target}</td><td>{report.finding_count}</td><td>{report.imported_by}</td>
                      <td><button className="inspect-btn" disabled={busy} onClick={() => openReport(report.id)} aria-label={`Review report ${report.id} for ${report.target}`}>Review</button></td>
                    </tr>
                  ))}</tbody>
                </table></div>
              )}
          </section>
          {selected && <section className="panel" aria-label="Report findings">
            <header className="panel-header"><div><h2>{selected.target}</h2><p>Reported {selected.reported_at} (scanner local time)</p></div></header>
            {selected.findings.length === 0 ? <p className="empty">The scanner reported no findings.</p> : (
              <div className="table-wrapper"><table>
                <thead><tr><th>Severity</th><th>Finding</th></tr></thead>
                <tbody>{selected.findings.map((finding, index) => (
                  <tr key={index}>
                    <td><span className={`badge ${severityClasses[finding.severity]}`}>{finding.severity === 'none' ? 'Info' : finding.severity}</span></td>
                    <td>{finding.message}<span className="record-id">{finding.tag}</span></td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </section>}
        </div>
        <div className="case-aside">
          <section className="panel case-section">
            <h2>Import a report</h2>
            <p className="section-description" id="scanner-report-help">
              {demo ? 'Try the fictional sample or paste synthetic scanner output. Use fictional data only.'
                : 'Paste the scanner output from its SCAN REPORT heading through the summary. Use a report you’re authorized to share with this workspace.'}
            </p>
            <form onSubmit={importReport}>
              <label className="form-field">Scanner output<textarea name="report" value={text} onChange={event => setText(event.target.value)} disabled={busy} rows={10} required maxLength={32768} aria-describedby="scanner-report-help" /></label>
              <div className="header-actions">
                {demo && <button className="btn" type="button" disabled={busy || Boolean(text.trim())}
                  onClick={() => setText(sampleReport)}>Load sample report</button>}
                <button className="btn btn-primary" disabled={busy || reports === null}>Import report</button>
              </div>
            </form>
          </section>
        </div>
      </div>
    </section>
  );
}
