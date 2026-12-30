import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchSession, setCsrfToken, setWorkspace, signIn, signInDemo, signOut } from '../api';
import { SessionContext } from './SessionContext';

export default function SessionProvider({ children }) {
  const [session, setSession] = useState({ user: null, demo: null, loading: true, error: null });
  const generation = useRef(0);
  const ready = useRef(false);
  const pendingRead = useRef(null);
  const changingSession = useRef(false);
  const accept = useCallback(data => {
    ready.current = true;
    setCsrfToken(data.csrf_token);
    setWorkspace(data.demo?.workspace);
    setSession({ user: data.user, demo: data.demo || null, loading: false, error: null });
  }, []);
  const refreshSession = useCallback(async (reason = 'recheck') => {
    if (changingSession.current) return;
    const current = ++generation.current;
    // Even an ignored response can set the CSRF cookie. Share mount and focus
    // reads, but check expiry or permissions again after any older read.
    if (!pendingRead.current) pendingRead.current = fetchSession();
    else if (reason === 'recheck') pendingRead.current = pendingRead.current.then(fetchSession, fetchSession);
    const read = pendingRead.current;
    try {
      let data = await read;
      if (current !== generation.current) return;
      // Only a new document resets the demo. Focusing a tab or refreshing a
      // list must keep all in-progress work in the same private copy.
      if (reason === 'initial' && data.demo?.workspace) {
        setCsrfToken(data.csrf_token);
        setWorkspace(data.demo.workspace);
        data = await signInDemo();
        if (location.hash) location.hash = '';
      }
      if (current === generation.current) accept(data);
    } catch (error) {
      if (current === generation.current) setSession(previous => ({ ...previous, loading: false, error: error.message }));
    } finally {
      if (pendingRead.current === read) pendingRead.current = null;
    }
  }, [accept]);
  useEffect(() => {
    refreshSession('initial');
    const demoExpired = () => {
      ready.current = false;
      setWorkspace(null);
      generation.current += 1;
      setSession({ user: null, demo: null, loading: false, error: 'This demo has ended. Reload to start again.' });
    };
    window.addEventListener('demo-expired', demoExpired);
    const expired = () => { generation.current += 1; setSession({ user: null, demo: null, loading: false, error: null }); refreshSession(); };
    const recheck = () => refreshSession();
    const focused = () => { if (ready.current && document.visibilityState !== 'hidden') refreshSession('focus'); };
    window.addEventListener('session-expired', expired);
    window.addEventListener('session-recheck', recheck);
    window.addEventListener('focus', focused);
    return () => {
      generation.current += 1;
      window.removeEventListener('demo-expired', demoExpired);
      window.removeEventListener('session-expired', expired);
      window.removeEventListener('session-recheck', recheck);
      window.removeEventListener('focus', focused);
    };
  }, [refreshSession]);
  async function changeSession(action, credentials) {
    if (changingSession.current) return;
    changingSession.current = true;
    const current = ++generation.current;

    async function syncToken(read) {
      const latest = await read;
      if (current !== generation.current) return false;
      // Another tab may have signed in or replaced the demo while we waited.
      if (latest.user?.id !== session.user?.id || latest.demo?.workspace !== session.demo?.workspace) {
        accept(latest);
        return false;
      }
      setCsrfToken(latest.csrf_token);
      return true;
    }

    try {
      // Finish any focus refresh before Django rotates the session cookies.
      if (pendingRead.current && !(await syncToken(pendingRead.current))) return;
      let next;
      try {
        next = await action(credentials);
      } catch (error) {
        // Only a rejected sign-in can be retried, once, before the view ran.
        if ((action !== signIn && action !== signInDemo) || current !== generation.current ||
            error.status !== 403 || error.code !== 'csrf_failed') throw error;
        if (!(await syncToken(fetchSession()))) return;
        next = await action(credentials);
      }
      if (current !== generation.current) return;
      if (action === signInDemo && next.demo?.workspace && location.hash) location.hash = '';
      accept(next);
    } finally {
      changingSession.current = false;
    }
  }

  const login = data => changeSession(signIn, data);
  const loginDemo = () => changeSession(signInDemo);
  const logout = () => changeSession(signOut);
  return <SessionContext.Provider value={{ ...session, login, loginDemo, logout, refreshSession }}>{children}</SessionContext.Provider>;
}
