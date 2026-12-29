import { groupSources } from '../utils/events';
import './Activity.css';

// Limit both the number of lanes and the number of rendered marks per lane.
export default function ActivityTimeline({ events }) {
  // The event API returns newest first. Bound the work on each refresh.
  const recent = events.slice(0, 200).filter((event) => Number.isFinite(Date.parse(event.timestamp)));
  if (!recent.length) return null;
  const start = Date.parse(recent.at(-1).timestamp);
  const end = Date.parse(recent[0].timestamp);
  const sources = groupSources(recent)
    .sort((a, b) => b.events.length - a.events.length)
    .slice(0, 8)
    .sort((a, b) => Date.parse(a.events.at(-1).timestamp) - Date.parse(b.events.at(-1).timestamp));
  const count = sources.reduce((sum, source) => sum + source.events.length, 0);
  const stamp = (ms) => new Date(ms).toISOString().slice(0, 23).replace('T', ' ');
  return (
    <section className="panel timeline">
      <div className="panel-header">
        <div>
          <h2>Sign-in activity</h2>
          <p>
            {count} of {events.length} flagged events · {sources.length} sources
          </p>
        </div>
        <div className="chart-legend">
          <span>
            <i className="legend-failed" />
            Failed
          </span>
          <span>
            <i className="legend-success" />
            Successful
          </span>
        </div>
      </div>
      <div className="time-bounds mono">
        <span>{stamp(start)} UTC</span>
        <span>{stamp(end)} UTC</span>
      </div>
      {sources.map((source) => (
        <a key={source.ip} className="lane" href={'#suspicious?source=' + encodeURIComponent(source.ip)}>
          <b className="mono">{source.ip}</b>
          <span className="track" aria-hidden="true">
            {source.events.map((event) => (
              <i
                key={event.id}
                className={event.success ? 'bar-success' : 'bar-failed'}
                style={{ left: ((Date.parse(event.timestamp) - start) / Math.max(end - start, 1)) * 100 + '%' }}
              />
            ))}
          </span>
          <span>
            {source.failed > 0 && source.failed + ' failed'}
            {source.failed > 0 && source.events.length > source.failed && ' · '}
            {source.events.length > source.failed && source.events.length - source.failed + ' successful'}
          </span>
        </a>
      ))}
    </section>
  );
}
