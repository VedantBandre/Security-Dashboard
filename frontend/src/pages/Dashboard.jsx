import { eventTime, sampleEnd } from '../utils/events';
import AccountView from '../components/AccountView';
import { fetchEvents, fetchStats } from '../api';
import EventWorkspace from '../components/EventWorkspace';
import ActivitySummary from '../components/ActivitySummary';
import StatCard from '../components/StatCard';
import Icon from '../components/Icon';
import usePolling from '../hooks/usePolling';

const INITIAL_DATA = { events: [], stats: {} };
async function fetchDashboard() {
  const [events, stats] = await Promise.all([fetchEvents(), fetchStats()]);
  return { events, stats };
}
export default function Dashboard({ sample, params }) {
  const {
    data: { events, stats },
    loading,
    error,
    lastRefresh,
    refresh,
  } = usePolling(fetchDashboard, INITIAL_DATA);
  const end = sample && sampleEnd(events);
  const account = params.get('account');
  const source = params.get('source');
  const eventId = params.get('id');
  const filtered = Boolean(account || source || eventId);
  return (
    <section className="page">
      {!filtered && (
        <>
          <div className="page-header">
            <div>
              <h1>Sign-in events</h1>
              <p>Review sign-ins and trace unusual activity to its source.</p>
            </div>
            <div className="header-actions">
              {end && <span className="refresh-note">Sample ending {eventTime(end, sample)}</span>}
              {lastRefresh && !sample && (
                <span className={`refresh-note ${error ? 'refresh-stale' : ''}`}>
                  <span className="status-dot" />
                  {error ? 'Update unavailable' : 'Updates every 5s'}
                  <small>Last sync {lastRefresh.toLocaleTimeString()}</small>
                </span>
              )}
              <button className="btn" onClick={refresh}>
                <Icon name="refresh" size={16} />
                Refresh
              </button>
            </div>
          </div>
          <div className="stats-row">
            <StatCard label="Total sign-ins" value={stats.total} description="All recorded login attempts" />
            <StatCard
              label="Successful sign-ins"
              value={stats.succeeded}
              variant="ok"
              description="Authentication succeeded"
            />
            <StatCard
              label="Failed sign-ins"
              value={stats.failed}
              variant="fail"
              description="Authentication was unsuccessful"
            />
            <StatCard
              label="Flagged events"
              value={stats.suspicious}
              variant="alert"
              description="Events associated with flagged IPs"
            />
          </div>
          {!loading && (!error || events.length > 0) && (
            <ActivitySummary events={events} now={end || lastRefresh.getTime()} sample={sample} />
          )}
        </>
      )}
      {filtered && (
        <div className="page-header">
          <div>
            <a href="#events">← All events</a>
            {!account && <h1>{eventId ? 'Event #' + eventId : 'Events from ' + source}</h1>}
          </div>
          <button className="btn" onClick={refresh}>
            Refresh
          </button>
        </div>
      )}
      {error && (
        <div className="error-banner" role="alert">
          {error}. Displayed data may be out of date. Retry with Refresh.
        </div>
      )}
      {account && !loading && <AccountView events={events} account={account} />}
      {(!error || events.length > 0) && (
        <EventWorkspace events={events} loading={loading} end={end} account={account} eventId={eventId} />
      )}
    </section>
  );
}
