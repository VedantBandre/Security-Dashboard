import Icon from './Icon';

export default function AlertsLayout({ flagged, unclaimed, refresh, lastRefresh, error, children }) {
  return (
    <section className="page">
      <div className="page-header">
        <div>
          <h1>{unclaimed ? 'Start a case' : 'Alerts'}</h1>
          <p>
            {unclaimed
              ? 'Choose a finding, review the evidence and select Open investigation.'
              : 'Review flagged sign-ins and the findings they triggered.'}
          </p>
        </div>
        <div className="header-actions">
          {lastRefresh && (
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
      <div className="panel alerts-panel">
        <nav className="queue-tabs" aria-label="Alert views">
          <a href="#suspicious" aria-current={flagged ? 'page' : undefined}>
            Flagged events
          </a>
          <a href="#investigations" aria-current={!flagged && !unclaimed ? 'page' : undefined}>
            {unclaimed ? 'All findings' : 'Findings'}
          </a>
          {unclaimed && <strong aria-current="page">Findings without a case</strong>}
        </nav>
        {error && (
          <div className="error-banner" role="alert">
            {error}
          </div>
        )}
        {children}
      </div>
    </section>
  );
}
