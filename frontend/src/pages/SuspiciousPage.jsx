import { sampleEnd } from '../utils/events';
import ActivityTimeline from '../components/ActivityTimeline';
import { fetchSuspicious } from '../api';
import EventWorkspace from '../components/EventWorkspace';
import AlertsLayout from '../components/AlertsLayout';
import usePolling from '../hooks/usePolling';

const INITIAL_EVENTS = [];
export default function SuspiciousPage({ sample }) {
  const { data: events, loading, error, lastRefresh, refresh } = usePolling(fetchSuspicious, INITIAL_EVENTS);
  return (
    <AlertsLayout
      flagged
      refresh={refresh}
      lastRefresh={!sample && lastRefresh}
      error={error && `${error}. Displayed data may be out of date. Retry with Refresh.`}
    >
      {events.length > 0 && <ActivityTimeline events={events} />}
      {(!error || events.length > 0) && (
        <EventWorkspace events={events} loading={loading} suspiciousOnly end={sample && sampleEnd(events)} />
      )}
    </AlertsLayout>
  );
}
