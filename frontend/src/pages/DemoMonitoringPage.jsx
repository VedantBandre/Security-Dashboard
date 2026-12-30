import { useContext, useEffect, useState } from 'react';
import { fetchInvestigations } from '../api';
import { DemoEvidence, isInventoryCase } from '../components/demoEvidence';
import { networkEvidence } from '../utils/demoNetwork';
import MonitoringDemo from './MonitoringDemo';

export default function DemoMonitoringPage() {
  const { links, attach } = useContext(DemoEvidence);
  const [inventory, setInventory] = useState();
  const [error, setError] = useState('');
  useEffect(() => {
    let active = true;
    fetchInvestigations().then(rows => {
      if (active) setInventory(rows.find(isInventoryCase) || null);
    }).catch(reason => { if (active) setError(reason.message); });
    return () => { active = false; };
  }, []);

  function link(kind, id, note) {
    if (!inventory || inventory.status === 'resolved' || !networkEvidence(kind, id) ||
      !note.trim() || note.length > 2000) return false;
    attach({ kind, id, note: note.trim(), caseId: inventory.id });
    return true;
  }

  return <>
    {error && <p className="error-banner" role="alert">{error}</p>}
    <MonitoringDemo inventoryCase={error ? null : inventory} onAttach={link} linked={links}/>
  </>;
}
