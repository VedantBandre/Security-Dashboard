import { useEffect, useLayoutEffect, useState } from 'react';
import Dashboard from './pages/Dashboard';
import DemoMonitoringPage from './pages/DemoMonitoringPage';
import DemoEvidenceProvider from './components/DemoEvidenceProvider';
import SuspiciousPage from './pages/SuspiciousPage';
import Icon from './components/Icon';
import InvestigationsPage from './pages/InvestigationsPage';
import Brand from './components/Brand';
import WorkspaceSearch from './components/WorkspaceSearch';
import './App.css';
import './Shell.css';
import { useSession } from './auth/SessionContext';
import LoginPage from './pages/LoginPage';
import PortfolioGuide from './components/PortfolioGuide';
import AccountsPage from './pages/AccountsPage';
import ScannerReportsPage from './pages/ScannerReportsPage';
import FirewallPoliciesPage from './pages/FirewallPoliciesPage';

function initialTheme() {
  try {
    const saved = localStorage.getItem('security-dashboard-theme');
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    /* Use the default when storage is unavailable. */
  }
  return 'dark';
}

function useRoute(isDemo) {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const sync = () => {
      setHash(location.hash);
      document.documentElement.scrollTop = 0;
    };
    window.addEventListener('hashchange', sync);
    return () => window.removeEventListener('hashchange', sync);
  }, []);
  const [path, query] = hash.slice(1).split('?');
  const [name, id] = path.split('/');
  const caseId = name === 'investigations' && /^\d+$/.test(id) ? Number(id) : null;
  const page = caseId || (!name && isDemo) ? 'cases' : name || 'events';
  return { page, caseId, params: new URLSearchParams(query), hash };
}

export default function App() {
  const { user, demo, loading, error: sessionError, logout } = useSession();
  const [logoutError, setLogoutError] = useState(null);
  const [theme, setTheme] = useState(initialTheme);
  const isDemo = Boolean(demo?.workspace || (demo?.initialized_at && user?.role === 'viewer'));
  const { page, caseId, params, hash } = useRoute(isDemo);
  const switchTo = theme === 'light' ? 'dark' : 'light';
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('security-dashboard-theme', theme);
    } catch {
      /* Storage is optional. */
    }
  }, [theme]);

  const themeButton = (
    <button className="glyph theme-toggle" title={'Switch to ' + switchTo + ' mode'} onClick={() => setTheme(switchTo)}>
      <Icon name={theme === 'light' ? 'moon' : 'sun'} size={21} />
      <span className="sr-only">{theme === 'light' ? 'Dark mode' : 'Light mode'}</span>
    </button>
  );
  if (loading && import.meta.env.VITE_RENDER_DEMO !== 'true') return <div className="loading">Checking your session…</div>;
  if (!user)
    return (
      <>
        <div className="login-toolbar">{themeButton}</div>
        <LoginPage />
      </>
    );
  const signOut = (
    <button
      className="btn"
      onClick={() => {
        setLogoutError(null);
        logout().catch((error) => setLogoutError(error.message));
      }}
    >
      Sign out
    </button>
  );
  if (!user.role)
    return (
      <main className="empty">
        <h1>Workspace access unavailable</h1>
        <p>Contact an administrator to assign a role.</p>
        {signOut}
        {logoutError && <p role="alert">{logoutError}</p>}
      </main>
    );

  const canReview = ['admin', 'analyst'].includes(user.role);
  const interactive = canReview && demo?.interactive && demo.workspace;
  const links = [
    ['cases', 'Cases', 'folder'],
    ['events', 'Events', 'events'],
    ['suspicious', 'Alerts', 'alert'],
  ];
  if (interactive) links.push(['monitoring', 'Monitoring', 'activity']);
  if (canReview)
    links.push(['scanner-reports', 'Scanner reports', 'search'], ['firewall-policies', 'Firewall policies', 'shield']);
  if (user.role === 'admin') links.push(['accounts', 'Accounts', 'user']);
  const active = page === 'investigations' ? 'suspicious' : page;
  let content;
  switch (page) {
    case 'cases':
    case 'investigations':
      content = (
        <InvestigationsPage
          inbox={page === 'cases'}
          caseId={caseId}
          findingId={/^\d+$/.test(params.get('finding')) ? Number(params.get('finding')) : null}
          isDemo={isDemo}
          unclaimed={params.get('unclaimed') === '1' && Boolean(demo?.workspace)}
        />
      );
      break;
    case 'suspicious':
      content = <SuspiciousPage sample={isDemo} key={hash} />;
      break;
    case 'monitoring':
      content = interactive ? <DemoMonitoringPage /> : <div className="empty">Monitoring is available in the interactive demo.</div>;
      break;
    case 'scanner-reports':
      content = canReview ? <ScannerReportsPage demo={Boolean(interactive)} /> : <div className="empty">Analyst access is required.</div>;
      break;
    case 'firewall-policies':
      content = canReview ? <FirewallPoliciesPage demo={isDemo} /> : <div className="empty">Analyst access is required.</div>;
      break;
    case 'accounts':
      content =
        user.role === 'admin' ? <AccountsPage /> : <div className="empty">Administrator access is required.</div>;
      break;
    default:
      content = <Dashboard key={hash} params={params} sample={isDemo} />;
  }

  return (
    <div className="app" key={user.id + user.role}>
      <header className="topbar">
        <Brand />
        <WorkspaceSearch />
        <div className="session-actions">
          {demo?.initialized_at && <PortfolioGuide role={user.role} organization={demo.organization} interactive={Boolean(demo.workspace)} />}
          {themeButton}
          <details
            className="profile"
            onBlur={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget)) e.currentTarget.open = false;
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.currentTarget.open = false;
                e.currentTarget.querySelector('summary').focus();
              }
            }}
          >
            <summary className="glyph" aria-label="Account menu">
              <Icon name="user" size={20} />
              <Icon name="down" size={13} />
            </summary>
            <div className="popover">
              <b>{user.display_name}</b>
              <p>
                {user.role === 'admin' ? 'Administrator' : user.role === 'analyst' ? 'Analyst' : 'Read-only access'}
              </p>
              {signOut}
            </div>
          </details>
        </div>
      </header>
      <nav className="nav-links" aria-label="Main navigation">
        {links.map(([route, label, icon]) => (
          <button
            key={route}
            className="nav-btn"
            aria-current={active === route ? 'page' : undefined}
            onClick={() => {
              location.hash = route;
            }}
          >
            <Icon name={icon} size={21} />
            {label}
          </button>
        ))}
      </nav>
      <main className={page === 'cases' ? 'inbox-main' : 'main'}>
        {(sessionError || logoutError) && (
          <div className="error-banner" role="alert">
            {sessionError || logoutError}
          </div>
        )}
        {interactive ? <DemoEvidenceProvider key={demo.workspace}>{content}</DemoEvidenceProvider> : content}
      </main>
    </div>
  );
}
