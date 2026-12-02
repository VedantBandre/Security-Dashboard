import { useEffect, useState } from 'react';
import { compareFirewallSnapshots, fetchFirewallSnapshots, importFirewallSnapshot } from '../api';

const ruleText = rule => `${rule.action} ${rule.conditions.join(' ')}`;
const aclText = acl => [acl.type, ...acl.entries].join('\n');

function ComparisonTable({ label, changes, keyField, format }) {
  const rows = [
    ...changes.added.map(after => ({ kind: 'Added', key: after[keyField], after })),
    ...changes.removed.map(before => ({ kind: 'Removed', key: before[keyField], before })),
    ...changes.modified.map(pair => ({ kind: 'Modified', key: pair.before[keyField], ...pair })),
  ];
  return (
    <section className="panel" aria-label={label}>
      <header className="panel-header"><h2>{label}</h2></header>
      {rows.length ? <div className="table-wrapper"><table>
        <thead><tr><th>Change</th><th>Name</th><th>Before</th><th>After</th></tr></thead>
        <tbody>{rows.map(row => (
          <tr key={row.key}>
            <td>{row.kind}</td><td className="mono policy-values">{row.key}</td>
            <td className="mono policy-values">{row.before ? format(row.before) : '—'}</td>
            <td className="mono policy-values">{row.after ? format(row.after) : '—'}</td>
          </tr>
        ))}</tbody>
      </table></div> : <p className="empty">No entries changed.</p>}
      {changes.order_changed && <div className="case-section">
        <h3>Rule order changed</h3>
        <p className="policy-values"><strong>Before </strong>{changes.before_order.join(' → ')}</p>
        <p className="policy-values"><strong>After </strong>{changes.after_order.join(' → ')}</p>
      </div>}
    </section>
  );
}

const snapshotLabel = snapshot => `${snapshot.policy} / ${snapshot.version}`;

export default function FirewallPoliciesPage() {
  const [snapshots, setSnapshots] = useState(null);
  const [before, setBefore] = useState('');
  const [after, setAfter] = useState('');
  const [comparison, setComparison] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    let active = true;
    fetchFirewallSnapshots().then(rows => {
      if (!active) return;
      setSnapshots(rows);
      if (rows.length) {
        setAfter(String(rows[0].id));
        const earlier = rows.slice(1).find(row => row.policy === rows[0].policy);
        if (earlier) setBefore(String(earlier.id));
      }
    }).catch(error => {
      if (active) {
        setSnapshots([]);
        setError(error.message);
      }
    });
    return () => { active = false; };
  }, []);

  async function importSnapshot(event) {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const snapshot = await importFirewallSnapshot(new FormData(form).get('snapshot'));
      const rows = [snapshot, ...snapshots.filter(row => row.id !== snapshot.id)]
        .sort((a, b) => Date.parse(b.exported_at) - Date.parse(a.exported_at) || b.id - a.id).slice(0, 25);
      setSnapshots(rows);
      const latest = rows.find(row => row.policy === snapshot.policy);
      const earlier = rows.find(row => row.policy === snapshot.policy && row.id !== latest?.id);
      setAfter(latest ? String(latest.id) : '');
      setBefore(earlier ? String(earlier.id) : '');
      setComparison(null);
      setNotice(`${snapshotLabel(snapshot)} is available for comparison.`);
      form.reset();
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  function chooseVersion(event, setVersion) {
    setVersion(event.target.value);
    setComparison(null);
  }

  async function compareVersions(event) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      setComparison(await compareFirewallSnapshots(before, after));
    } catch (error) {
      setError(error.message);
    } finally {
      setBusy(false);
    }
  }

  const beforeSnapshot = snapshots?.find(snapshot => String(snapshot.id) === before);
  const afterSnapshot = snapshots?.find(snapshot => String(snapshot.id) === after);
  const canCompare = beforeSnapshot && afterSnapshot && before !== after && beforeSnapshot.policy === afterSnapshot.policy;
  const options = snapshots?.map(snapshot => <option key={snapshot.id} value={snapshot.id}>{snapshotLabel(snapshot)}</option>);

  return (
    <section className="page">
      <header className="page-header"><h1>Firewall policies</h1></header>
      {error && <div className="error-banner" role="alert">{error}</div>}
      <div className="case-layout">
        <div className="case-main">
          <section className="panel case-section">
            <h2>Compare snapshots</h2>
            {snapshots === null ? <p className="loading">Loading snapshots…</p> : <>
              <p className="section-description" id="policy-compare-help">Choose two versions of the same policy from the latest 25 snapshots.</p>
              <form onSubmit={compareVersions} aria-describedby="policy-compare-help">
                <label className="form-field">Before<select value={before} onChange={event => chooseVersion(event, setBefore)} disabled={busy}><option value="">Select a snapshot</option>{options}</select></label>
                <label className="form-field">After<select value={after} onChange={event => chooseVersion(event, setAfter)} disabled={busy}><option value="">Select a snapshot</option>{options}</select></label>
                <button className="btn btn-primary" disabled={busy || !canCompare}>Compare versions</button>
              </form>
            </>}
          </section>
          {comparison && <>
            <section className="panel case-section">
              <h2>{snapshotLabel(comparison.before)} → {comparison.after.version}</h2>
              <p className="section-description">Before imported by {comparison.before.imported_by} · After imported by {comparison.after.imported_by}</p>
            </section>
            <ComparisonTable label="Access rules" changes={comparison.rules} keyField="id" format={ruleText} />
            <ComparisonTable label="ACL groups" changes={comparison.acls} keyField="name" format={aclText} />
          </>}
        </div>
        <div className="case-aside">
          <section className="panel case-section">
            <h2>Import a snapshot</h2>
            <p className="section-description" id="snapshot-import-help">Paste a version 1 JSON snapshot from the same policy exporter.</p>
            <form onSubmit={importSnapshot}>
              <label className="form-field">Snapshot JSON<textarea name="snapshot" rows={10} required maxLength={65536} aria-describedby="snapshot-import-help" /></label>
              <button className="btn btn-primary" disabled={busy || snapshots === null}>Import snapshot</button>
            </form>
            {notice && <p className="section-description" role="status">{notice}</p>}
          </section>
        </div>
      </div>
    </section>
  );
}
