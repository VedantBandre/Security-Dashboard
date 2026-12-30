import { useEffect, useState } from 'react'
import FirewallWorkspace from '@shared/components/FirewallWorkspace'
import { fetchFirewallSnapshots, compareFirewallSnapshots, fetchScannerReports } from './api'

export default function Sources({ firewall }) {
  const [items, setItems] = useState([])
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    const load = firewall ? fetchFirewallSnapshots : fetchScannerReports
    load().then(
      rows => { if (active) setItems(rows) },
      reason => { if (active) setError(reason.message) },
    )
    return () => { active = false }
  }, [firewall])

  return <section className="page practice-sources">
    <div className="page-header">
      <div>
        <h1>{firewall ? 'Firewall policies' : 'Scanner reports'}</h1>
        <p>{firewall ? 'Review Squid access rules and try changes without affecting a live proxy.'
          : 'Review saved findings and link them to an investigation from the case inbox.'}</p>
      </div>
      <a href="#investigations/4" className="btn btn-primary">Open Inventory case</a>
    </div>
    {error && <div role="alert" className="error-banner">{error}</div>}
    {firewall && items.length > 0 && <FirewallWorkspace rows={items} compare={compareFirewallSnapshots} demo/>}
    {!firewall && items.map(report => <section key={report.id} className="panel">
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
