import { useEffect, useState } from 'react';
import { compareFirewallSnapshots, fetchFirewallSnapshots, importFirewallSnapshot } from '../api';
import FirewallDiff from '../components/FirewallDiff';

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
            <FirewallDiff comparison={comparison} />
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
