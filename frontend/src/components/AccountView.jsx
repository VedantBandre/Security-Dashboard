import { useState } from 'react';
import { fetchInvestigations } from '../api';
import usePolling from '../hooks/usePolling';
import { groupSources } from '../utils/events';
import { labels, number, displayTitle } from '../utils/cases';
import Icon from './Icon';
import './Activity.css';

export default function AccountView({ account, events }) {
  const { data: cases, error, loading } = usePolling(fetchInvestigations, []);
  const [selected, setSelected] = useState(null);
  const attempts = events.filter((event) => event.username === account);
  const sources = groupSources(attempts);
  // A case is keyed to the source, which can include other accounts.
  const bySource = new Map();
  for (const row of cases) {
    const ip = row.finding.ip_address;
    if (!bySource.has(ip)) bySource.set(ip, []);
    bySource.get(ip).push(row);
  }
  const active = sources.find((item) => item.ip === selected) || sources[0];
  const related = bySource.get(active?.ip) || [];
  return (
    <section className="account-view" aria-label="Account activity">
      <h1 className="mono">{account}</h1>
      <p>
        {sources.length} sources · {attempts.length} sign-ins · {attempts.filter((row) => row.is_suspicious).length}{' '}
        flagged
      </p>
      {error && (
        <p className="error-banner" role="alert">
          {error}
        </p>
      )}
      {active && (
        <>
          <div className="source-map">
            <div className="origin">
              <Icon name="user" size={28} />
              <strong>{account}</strong>
            </div>
            <div className="paths">
              {sources.map((source) => {
                const matches = bySource.get(source.ip) || [];
                const success = source.events.length - source.failed;
                return (
                  <button key={source.ip} aria-pressed={active.ip === source.ip} onClick={() => setSelected(source.ip)}>
                    <span>
                      <b className="mono">{source.ip}</b>
                      <small>
                        {source.failed > 0 && source.failed + ' failed'}
                        {source.failed > 0 && success > 0 && ' · '}
                        {success > 0 && success + ' successful'}
                      </small>
                    </span>
                    <span>
                      <Icon name="folder" />
                      {loading
                        ? 'Loading…'
                        : error
                          ? 'Unavailable'
                          : matches.length === 1
                            ? '#' + number(matches[0].id) + ' · ' + labels[matches[0].status]
                            : matches.length + ' cases'}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
          <div className="linked-cases" aria-live="polite">
            <h2>Cases for {active.ip}</h2>
            {related.map((row) => (
              <div key={row.id}>
                <a href={'#investigations/' + row.id}>
                  #{number(row.id)} · {displayTitle(row)} →
                </a>
                {row.status === 'resolved' && (
                  <p>
                    {labels[row.disposition]} · {row.closure_reason}
                  </p>
                )}
              </div>
            ))}
            {!related.length && !error && !loading && <p>No cases for this source.</p>}
            <a href={'#events?source=' + encodeURIComponent(active.ip)}>All events from this IP →</a>
          </div>
        </>
      )}
    </section>
  );
}
