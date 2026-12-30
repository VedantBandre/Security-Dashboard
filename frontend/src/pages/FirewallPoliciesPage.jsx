import { useEffect, useState } from 'react';
import { compareFirewallSnapshots, fetchFirewallSnapshot, fetchFirewallSnapshots, importFirewallSnapshot } from '../api';
import FirewallWorkspace from '../components/FirewallWorkspace';

export default function FirewallPoliciesPage({ demo }) {
  const [rows, setRows] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let active = true;
    fetchFirewallSnapshots().then(
      data => { if (active) setRows(data); },
      reason => { if (active) setError(reason.message); },
    );
    return () => { active = false; };
  }, []);

  async function save(json) {
    const saved = await importFirewallSnapshot(json);
    setRows(previous => [saved, ...previous.filter(row => row.id !== saved.id)].slice(0, 25));
    return saved;
  }

  return <section className="page">
    <header className="page-header fw-heading"><div>
      <h1>Firewall policies</h1>
      <p>Review Squid access rules and try changes without affecting a live proxy.</p>
    </div></header>
    {error ? <div className="error-banner" role="alert">{error}</div>
      : rows === null ? <p role="status">Loading snapshots…</p>
        : <FirewallWorkspace rows={rows} read={fetchFirewallSnapshot} compare={compareFirewallSnapshots} save={save} demo={demo}/>}
  </section>;
}
