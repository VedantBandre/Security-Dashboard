import { useState } from 'react';
import { useSession } from '../auth/SessionContext';
import Icon from '../components/Icon';
import Brand from '../components/Brand';
import './LoginPage.css';

function DetectionPreview() {
  return (
    <div className="detection-preview" role="img" aria-label="Example alert from six failed sign-ins at 203.0.113.50">
      <div className="attempt-stack">
        {['726', '733', '737'].map((ms) => (
          <div key={ms}>
            <Icon name="close" size={16} />
            03:48:46.{ms}
            <span>Failed</span>
          </div>
        ))}
        <small>+ 3 more events</small>
      </div>
      <svg
        viewBox="0 0 70 160"
        preserveAspectRatio="none"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        aria-hidden="true"
      >
        <path d="M0 22H19Q32 22 32 35V67Q32 80 46 80M0 138H19Q32 138 32 125V93Q32 80 46 80M0 80H70" />
        <circle cx="51" cy="80" r="6" fill="var(--surface)" />
      </svg>
      <div className="alert-preview">
        <strong>
          <Icon name="alert" />
          Alert
        </strong>
        <b>Repeated failed logins</b>
        <span className="mono">203.0.113.50</span>
      </div>
    </div>
  );
}

export default function LoginPage() {
  const [visible, setVisible] = useState(false);
  const { login, loginDemo, loading, demo: sessionDemo, error: sessionError, refreshSession } = useSession();
  const demo = loading ? { available: true, organization: 'E Corp', interactive: true } : sessionDemo;
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  function showSignInError(error) {
    setError(error.code === 'csrf_failed'
      ? 'Could not verify sign-in. Allow cookies for this site and try again.'
      : error.message);
  }
  async function submit(event) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setBusy('login');
    setError(null);
    try {
      await login({ username: data.get('username'), password: data.get('password') });
    } catch (error) {
      showSignInError(error);
    } finally {
      setBusy(false);
    }
  }
  async function explore() {
    setBusy('demo');
    setError(null);
    try {
      await loginDemo();
    } catch (error) {
      showSignInError(error);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="login-layout">
      <section className="login-intro">
        <Brand />
        <div className="intro-content">
          <h1>
            Detect and investigate
            <br />
            suspicious sign-ins.
          </h1>
          <DetectionPreview />
        </div>
      </section>
      <main className="login-access">
        <div className="login-card">
          <h2>Welcome back</h2>
          <p>{demo?.available
            ? demo.organization
              ? 'Sign in or explore the ' + demo.organization + ' security team’s inbox.'
              : 'Sign in or explore a sample investigation.'
            : 'Sign in to your workspace.'}</p>
          {(error || sessionError) && (
            <div className="error-banner" role="alert">
              {error || sessionError}
            </div>
          )}
          {demo?.available && (
            <div className="demo-entry">
              <button className="btn btn-primary" disabled={Boolean(loading || busy || sessionError)} onClick={explore}>
                {busy === 'demo' ? 'Opening workspace…' : 'Explore demo'}
                <Icon name="arrow" size={22} />
              </button>
              <span className="login-help" role="status">{loading ? 'Connecting to the demo server… The first visit can take a minute.' : demo.interactive ? 'Private practice copy · Reload to reset · Synthetic data only' : 'Read-only · Synthetic data · No account required'}</span>
              <div className="login-divider">Account sign-in</div>
            </div>
          )}
          <form onSubmit={submit}>
            <fieldset disabled={Boolean(busy || loading)}>
              <label className="form-field">
                Username
                <input name="username" autoComplete="username" required maxLength={150} />
              </label>
              <div className="form-field">
                <label htmlFor="password">Password</label>
                <div className="password-box">
                  <input
                    id="password"
                    name="password"
                    type={visible ? 'text' : 'password'}
                    autoComplete="current-password"
                    required
                    maxLength={1024}
                  />
                  <button
                    type="button"
                    className="glyph"
                    onClick={() => setVisible(!visible)}
                    aria-label={visible ? 'Hide password' : 'Show password'}
                  >
                    <Icon name={visible ? 'hide' : 'eye'} />
                  </button>
                </div>
              </div>
              <button
                type="submit"
                className={demo?.available ? 'btn btn-sign-in' : 'btn btn-primary'}
                disabled={Boolean(sessionError)}
              >
                {busy === 'login' ? 'Signing in…' : 'Sign in'}
              </button>
            </fieldset>
          </form>
          {sessionError && (
            <button className="text-btn" onClick={() => refreshSession('initial')}>
              Retry connection
            </button>
          )}
          {!demo?.available && <span className="login-help">Your workspace administrator provides your account.</span>}
        </div>
      </main>
    </div>
  );
}
