import { eventTime } from '../utils/events';

export default function ActivitySummary({ events, now, sample }) {
  // Anchor the four-hour detail view to the newest event in the saved sample.
  const interval = sample ? 10 * 60000 : 3600000;
  const clock = (value) => sample
    ? new Date(value).toISOString().slice(11, 16)
    : new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const end = (Math.floor(now / interval) + 1) * interval;
  const start = end - 24 * interval;
  const buckets = Array.from({ length: 24 }, (_, index) => ({ time: start + index * interval, success: 0, failed: 0 }));
  const sources = new Map();
  for (const event of events) {
    const time = event.timestamp ? new Date(event.timestamp).getTime() : NaN;
    if (time >= start && time <= now) {
      buckets[Math.floor((time - start) / interval)][event.success ? 'success' : 'failed'] += 1;
    }
    const source = sources.get(event.ip_address) || { ip: event.ip_address, total: 0, flagged: 0 };
    source.total += 1;
    source.flagged += Number(event.is_suspicious);
    sources.set(event.ip_address, source);
  }
  const highest = Math.max(1, ...buckets.map((bucket) => bucket.success + bucket.failed));
  const topSources = [...sources.values()].sort((a, b) => b.total - a.total).slice(0, 4);
  const recentCount = buckets.reduce((total, bucket) => total + bucket.success + bucket.failed, 0);
  return (
    <div className="insight-grid">
      <section className="panel activity-panel" aria-label="Recent authentication activity">
        <div className="panel-header">
          <div>
            <h2>Authentication activity</h2>
            <p>{sample ? 'Last 4 sample hours · 10-minute intervals (UTC)' : 'Hourly login volume · recent activity'}</p>
          </div>
          <span className="subtle-count">{recentCount} events</span>
        </div>
        <div className="chart-legend">
          <span>
            <i className="legend-success" />
            Successful
          </span>
          <span>
            <i className="legend-failed" />
            Failed
          </span>
        </div>
        <div
          className="activity-chart"
          role="img"
          aria-label={`${recentCount} login events over ${sample ? 'four sample hours' : 'the last 24 hourly buckets'}. ${buckets.reduce((total, bucket) => total + bucket.failed, 0)} failed.`}
        >
          {buckets.map((bucket) => (
            <div
              className="chart-column"
              key={bucket.time}
              title={`${eventTime(bucket.time, sample)}: ${bucket.success} successful, ${bucket.failed} failed`}
            >
              <div className="chart-stack">
                <div className="bar-success" style={{ height: `${(bucket.success / highest) * 100}%` }} />
                <div className="bar-failed" style={{ height: `${(bucket.failed / highest) * 100}%` }} />
              </div>
            </div>
          ))}
        </div>
        <div className="chart-axis">
          <span>{clock(start)}</span>
          <span>{clock(start + 12 * interval)}</span>
          <span>{sample ? clock(now) : 'Now'}</span>
        </div>
      </section>
      <section className="panel sources-panel" aria-label="Most active source IPs">
        <div className="panel-header">
          <div>
            <h2>Top source IPs</h2>
            <p>Ranked by event volume · all time</p>
          </div>
        </div>
        <div className="source-list">
          {topSources.length ? (
            topSources.map((source) => (
              <div className="source-item" key={source.ip}>
                <div>
                  <a className="mono" href={'#events?source=' + encodeURIComponent(source.ip)}>
                    {source.ip}
                  </a>
                  <span>{source.flagged ? `${source.flagged} flagged events` : 'No flagged events'}</span>
                </div>
                <span className="source-count">
                  {source.total}
                  <small>events</small>
                </span>
              </div>
            ))
          ) : (
            <p className="muted">Source activity will appear as events arrive.</p>
          )}
        </div>
      </section>
    </div>
  );
}
