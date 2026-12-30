import { useEffect, useRef, useState } from 'react';
import { fetchEvents, fetchInvestigations } from '../api';
import Icon from './Icon';
import './SearchControls.css';

function SearchResults({ onClose }) {
  const [query, setQuery] = useState('');
  const [records, setRecords] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let active = true;
    Promise.all([fetchInvestigations(), fetchEvents()])
      .then(([cases, events]) => {
        if (active) setRecords({ cases, events });
      })
      .catch((err) => {
        if (active) setError(err.message);
      });
    return () => {
      active = false;
    };
  }, []);
  const term = query.trim().toLowerCase();
  const matches = (id, fields) =>
    !term || Number(term.replace(/^#/, '')) === id || fields.some((value) => value?.toLowerCase().includes(term));
  const cases = records?.cases.filter((row) => matches(row.id, [row.title, row.finding.ip_address, row.owner])) || [];
  const events = records?.events.filter((row) => matches(row.id, [row.ip_address, row.username, row.service])) || [];
  return (
    <>
      <div className="dialog-heading">
        <h2 id="search-title">Search workspace</h2>
        <button className="glyph" aria-label="Close search" onClick={onClose}>
          <Icon name="close" />
        </button>
      </div>
      <label className="search-field">
        <Icon name="search" />
        <input
          autoFocus
          type="search"
          aria-label="Search events, IPs and cases"
          placeholder="Events, IPs or cases"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </label>
      {error ? (
        <p role="alert">{error}</p>
      ) : !records ? (
        <p role="status">Loading…</p>
      ) : (
        <>
          <p role="status">
            {cases.length} {cases.length === 1 ? 'case' : 'cases'} · {events.length} {events.length === 1 ? 'event' : 'events'}
          </p>
          {cases.slice(0, 5).map((row) => (
            <a key={row.id} href={'#investigations/' + row.id} onClick={onClose}>
              Case #{row.id} · {row.title}
            </a>
          ))}
          {events.slice(0, 8).map((row) => (
            <a key={row.id} href={'#events?id=' + row.id} onClick={onClose}>
              Event #{row.id} · {row.ip_address} · {row.username}{row.service && ' · ' + row.service}
            </a>
          ))}
          {(cases.length > 5 || events.length > 8) && (
            <small>Showing the first matches. Refine your search for more.</small>
          )}
        </>
      )}
    </>
  );
}

export default function WorkspaceSearch() {
  const dialog = useRef(null);
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        className="global-search"
        aria-label="Search workspace"
        onClick={() => {
          setOpen(true);
          dialog.current.showModal();
        }}
      >
        <Icon name="search" />
        <span>Search events, IPs and cases</span>
      </button>
      <dialog className="workspace-dialog" ref={dialog} onClose={() => setOpen(false)} aria-labelledby="search-title">
        {open && <SearchResults onClose={() => dialog.current.close()} />}
      </dialog>
    </>
  );
}
