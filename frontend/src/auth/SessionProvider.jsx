import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchSession, setCsrfToken, setWorkspace, signIn, signInDemo, signOut } from '../api';
import { SessionContext } from './SessionContext';

export default function SessionProvider({ children }) {
  const [session, setSession] = useState({ user: null, demo: null, loading: true, error: null });
  const generation = useRef(0);
  const ready = useRef(false);
  const accept = useCallback(data => {
    ready.current = true;
    setCsrfToken(data.csrf_token);
    setWorkspace(data.demo?.workspace);
    setSession({ user: data.user, demo: data.demo || null, loading: false, error: null });
  }, []);
  const refreshSession = useCallback(async (initial = false) => {
    const current = ++generation.current;
    try {
      let data = await fetchSession();
      if (current !== generation.current) return;
      // Only a new document resets the demo. Focusing a tab or refreshing a
      // list must keep all in-progress work in the same private copy.
      if (initial === true && data.demo?.workspace) {
        setCsrfToken(data.csrf_token);
        setWorkspace(data.demo.workspace);
        data = await signInDemo();
        if (location.hash) location.hash = '';
      }
      if (current === generation.current) accept(data);
    }
    catch (error) { if (current === generation.current) setSession(previous => ({ ...previous, loading: false, error: error.message })); }
  }, [accept]);
  useEffect(() => {
    refreshSession(true);
    const demoExpired = () => {
      ready.current = false;
      setWorkspace(null);
      generation.current += 1;
      setSession({ user: null, demo: null, loading: false, error: 'This demo has ended. Reload to start again.' });
    };
    window.addEventListener('demo-expired', demoExpired);
    const expired = () => { generation.current += 1; setSession({ user: null, demo: null, loading: false, error: null }); refreshSession(); };
    const focused = () => { if (ready.current && document.visibilityState !== 'hidden') refreshSession(); };
    window.addEventListener('session-expired', expired);
    window.addEventListener('session-recheck', refreshSession);
    window.addEventListener('focus', focused);
    return () => {
      generation.current += 1;
      window.removeEventListener('demo-expired', demoExpired);
      window.removeEventListener('session-expired', expired);
      window.removeEventListener('session-recheck', refreshSession);
      window.removeEventListener('focus', focused);
    };
  }, [refreshSession]);
  async function login(data) { generation.current += 1; const next = await signIn(data); accept(next); }
  async function loginDemo() {
    generation.current += 1;
    const next = await signInDemo();
    if (next.demo?.workspace && location.hash) location.hash = '';
    accept(next);
  }
  async function logout() { generation.current += 1; const next = await signOut(); accept(next); }
  return <SessionContext.Provider value={{ ...session, login, loginDemo, logout, refreshSession }}>{children}</SessionContext.Provider>;
}
