import { useEffect, useState } from 'react';
import { fetchScannerReport, fetchScannerReports, importScannerReport } from '../api';

const severityClasses = { high: 'badge-fail', medium: 'badge-alert', low: 'badge-clean', none: 'badge-clean' };

export default function ScannerReportsPage() {
  const [reports, setReports] = useState(null);
  const [selected, setSelected] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    fetchScannerReports().then(rows => {
      if (active) setReports(rows);
    }).catch(error => {
      if (active) {
        setReports([]);
        setError(error.message);
      }
    });
    return () => { active = false; };
  }, []);

  async function importReport(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const reportText = new FormData(form).get('report');
    setBusy(true);
    setError('');
    try {
      const report = await importScannerReport(reportText);
      setReports(rows => [report, ...rows.filter(row => row.id !== report.id)]
        .sort((a, b) => b.imported_at.localeCompare(a.imported_at) || b.id - a.id).slice(0, 25));
      setSelected(report);
      form.reset();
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
      <header className="page-header"><h1>Scanner reports</h1></header>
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
            <p className="section-description" id="scanner-report-help">Paste the scanner output from its SCAN REPORT heading through the summary. Use a report you’re authorized to share with this workspace.</p>
            <form onSubmit={importReport}>
              <label className="form-field">Scanner output<textarea name="report" rows={10} required maxLength={32768} aria-describedby="scanner-report-help" /></label>
              <button className="btn btn-primary" disabled={busy || reports === null}>Import report</button>
            </form>
          </section>
        </div>
      </div>
    </section>
  );
}
