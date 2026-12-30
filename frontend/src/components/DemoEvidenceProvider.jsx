import { useState } from 'react';
import { DemoEvidence } from './demoEvidence';

// Mounted once per interactive workspace. No notes or sample records go into
// persistent browser storage or the user's real investigation history.
export default function DemoEvidenceProvider({ children }) {
  const [links, setLinks] = useState([]);
  function attach(item) {
    setLinks(current => current.some(link => link.kind === item.kind && link.id === item.id)
      ? current : [...current, item]);
  }
  return <DemoEvidence.Provider value={{ links, attach }}>{children}</DemoEvidence.Provider>;
}
