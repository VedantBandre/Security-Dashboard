import { useEffect, useState } from 'react'
import FirewallDiff from '@shared/components/FirewallDiff'
import { fetchFirewallSnapshots, compareFirewallSnapshots, fetchScannerReports } from './api'

export default function Sources({ firewall }) {
  const [items, setItems] = useState([])
  const [error, setError] = useState('')
  const [comparison, setComparison] = useState(null)
  const [reverse, setReverse] = useState(false)

  useEffect(() => {
    let active = true
    async function load() {
      if (!firewall) {
        const reports = await fetchScannerReports()
        if (active) setItems(reports)
        return
      }
      const [later, earlier] = await fetchFirewallSnapshots()
      const [a, b] = reverse ? [later, earlier] : [earlier, later]
      const diff = await compareFirewallSnapshots(a.id, b.id)
      if (active) setComparison(diff)
    }
    load().catch(e => { if (active) setError(e.message) })
    return () => { active = false }
  }, [firewall, reverse])

  return <section className="page practice-sources">
    <div className="page-header">
      <div>
        <span className="eyebrow">E Corp · Synthetic evidence</span>
        <h1>{firewall ? 'Firewall policies' : 'Scanner reports'}</h1>
        <p>Bundled with the Inventory case. Open any case to attach this evidence.</p>
      </div>
      <a href="#investigations/4" className="btn btn-primary">Open Inventory case</a>
    </div>
    {error && <div role="alert" className="error-banner">{error}</div>}
    {comparison && <>
      <section className="panel case-section">
        <div className="dialog-heading">
          <h2>{comparison.before.policy} · {comparison.before.version} → {comparison.after.version}</h2>
          <button className="btn" onClick={() => setReverse(!reverse)}>Reverse comparison</button>
        </div>
        <p className="section-description">Compare the warehouse client addresses with the sign-ins from 192.0.2.88.</p>
      </section>
      <FirewallDiff comparison={comparison}/>
    </>}
    {items.map(report => <section key={report.id} className="panel">
      <header className="panel-header"><div><h2>{report.target}</h2>
        <p>Reported {report.reported_at} · Imported by {report.imported_by}</p></div></header>
      <div className="table-wrapper"><table><thead><tr><th>Severity</th><th>Finding</th></tr></thead>
        <tbody>{report.findings.map((item, index) => <tr key={index}>
          <td><span className="badge">{item.severity === 'none' ? 'Info' : item.severity}</span></td>
          <td>{item.message}<span className="record-id">{item.tag}</span></td>
        </tr>)}</tbody></table></div>
    </section>)}
  </section>
}
