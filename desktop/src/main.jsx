import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { invoke } from '@tauri-apps/api/core'
import { SessionContext } from '@shared/auth/SessionContext'
import Brand from '@shared/components/Brand'
import Icon from '@shared/components/Icon'
import WorkspaceSearch from '@shared/components/WorkspaceSearch'
import InvestigationsPage from '@shared/pages/InvestigationsPage'
import DemoEvidenceProvider from '@shared/components/DemoEvidenceProvider'
import DemoMonitoringPage from '@shared/pages/DemoMonitoringPage'
import Dashboard from '@shared/pages/Dashboard'
import SuspiciousPage from '@shared/pages/SuspiciousPage'
import Sources from './Sources'
import LocalWorkspace from './LocalWorkspace'
import { bindPractice } from './api'
import '@shared/App.css'
import '@shared/Shell.css'
import './desktop.css'

const session = {
  user: { role: 'analyst', username: 'alex.morgan', display_name: 'Alex Morgan' },
  demo: { organization: 'E Corp', workspace: 'practice', offline: true, interactive: true },
}

const sections = [
  ['cases', 'Cases', 'folder'],
  ['events', 'Events', 'events'],
  ['suspicious', 'Alerts', 'alert'],
  ['monitoring', 'Monitoring', 'activity'],
  ['scanner-reports', 'Scanner reports', 'search'],
  ['firewall-policies', 'Firewall policies', 'shield'],
]

function PracticeGuide({ onReset, busy }) {
  const guide = useRef(null)
  const reset = useRef(null)
  return <>
    <button className="demo-guide practice" onClick={() => guide.current.showModal()}>
      <span className="offline-dot"/> Offline practice
    </button>
    <button className="glyph" aria-label="Reset demo" title="Reset demo" onClick={() => reset.current.showModal()}>
      <Icon name="refresh" size={19}/>
    </button>
    <dialog aria-labelledby="guide-title" ref={guide} className="practice-dialog">
      <div className="dialog-heading">
        <h2 id="guide-title">E Corp · Offline practice</h2>
        <button className="glyph" aria-label="Close guide" onClick={() => guide.current.close()}><Icon name="close"/></button>
      </div>
      <p>Investigate synthetic sign-ins as Alex Morgan. No system logs are read and no server is needed.
        Use fictional notes only. Closing, reloading or resetting clears this session.</p>
      <div className="guide-steps">
        {[
          ['investigations?unclaimed=1', 'Start a new case', 'Review the unassigned SharePoint or Grafana finding.'],
          ['investigations/6', 'Investigate the Finance alert', 'Open Source history to compare the failures with the later success.'],
          ['monitoring', 'Investigate network activity', 'Replay the Inventory sign-ins, inspect a capture and link evidence to the case.'],
          ['investigations/4', 'Review the Inventory case', 'Inspect the scanner finding and compare the two warehouse proxy policies.'],
        ].map(([route, name, help]) => <button key={route} onClick={() => {
          guide.current.close()
          location.hash = route
        }}><b>{name}</b><span>{help}</span></button>)}
      </div>
    </dialog>
    <dialog aria-labelledby="reset-title" ref={reset} className="practice-dialog">
      <h2 id="reset-title">Restore the E Corp demo?</h2>
      <p>Your practice cases, notes and evidence links will be discarded. The original seven cases will return.</p>
      <div className="reset-actions">
        <button className="btn" onClick={() => reset.current.close()}>Cancel</button>
        <button className="btn btn-primary" onClick={onReset} disabled={busy}>Restore demo</button>
      </div>
    </dialog>
  </>
}

function PracticeDesktop({ controls, onReset, busy, error }) {
  const [hash, setHash] = useState(location.hash)
  useEffect(() => {
    const changed = () => {
      setHash(location.hash)
      document.documentElement.scrollTop = 0
    }
    window.addEventListener('hashchange', changed)
    return () => window.removeEventListener('hashchange', changed)
  }, [])

  const [path, query] = hash.slice(1).split('?')
  const params = new URLSearchParams(query)
  const caseId = Number(path.match(/^investigations\/(\d+)$/)?.[1]) || null
  const page = caseId || !path ? 'cases' : path
  const active = page === 'investigations' ? 'suspicious' : page
  let content
  if (page === 'cases' || page === 'investigations') {
    content = <InvestigationsPage inbox={page === 'cases'} caseId={caseId} isDemo
      unclaimed={params.get('unclaimed') === '1'} findingId={Number(params.get('finding')) || null}/>
  } else if (page === 'suspicious') {
    content = <SuspiciousPage sample key={hash}/>
  } else if (page === 'monitoring') {
    content = <DemoMonitoringPage/>
  } else if (page === 'firewall-policies' || page === 'scanner-reports') {
    content = <Sources key={page} firewall={page === 'firewall-policies'}/>
  } else {
    content = <Dashboard sample params={params} key={hash}/>
  }

  return <SessionContext.Provider value={session}>
    <div className="app">
      <header className="topbar">
        <Brand/>
        <WorkspaceSearch/>
        <div className="session-actions">
          <PracticeGuide onReset={onReset} busy={busy}/>
          {controls}
        </div>
      </header>
      <nav className="nav-links" aria-label="Main navigation">
        {sections.map(([route, label, icon]) => <button key={route} className="nav-btn"
          aria-current={active === route ? 'page' : undefined}
          onClick={() => { location.hash = route }}>
          <Icon name={icon} size={21}/>{label}
        </button>)}
      </nav>
      <main className={page === 'cases' ? 'inbox-main' : 'main'}>
        {error && <p className="error-banner" role="alert">{error}</p>}
        <DemoEvidenceProvider>{content}</DemoEvidenceProvider>
      </main>
    </div>
  </SessionContext.Provider>
}

function WorkspacePicker({ open, busy }) {
  return <section className="workspace-picker" aria-labelledby="workspace-title">
    <h1 id="workspace-title">Choose a workspace</h1>
    <div className="workspace-options">
      <button className="panel workspace-option" disabled={busy} onClick={() => open('practice')}>
        <Icon name="grid" size={24}/>
        <strong>Try E Corp offline</strong>
        <span>Explore synthetic security cases. Practice changes disappear when you leave.</span>
      </button>
      <button className="panel workspace-option" disabled={busy} onClick={() => open('local')}>
        <Icon name="folder" size={24}/>
        <strong>This computer</strong>
        <span>Import a file you select. Your cases and notes are stored on this computer.</span>
      </button>
    </div>
  </section>
}

function Desktop() {
  const [theme, setTheme] = useState('dark')
  const [workspace, setWorkspace] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const switching = useRef(false)
  const next = theme === 'dark' ? 'light' : 'dark'

  useLayoutEffect(() => { document.documentElement.dataset.theme = theme }, [theme])

  async function switchWorkspace(choice) {
    if (switching.current) return
    switching.current = true
    setBusy(true)
    setError(null)
    try {
      if (choice) {
        const epoch = await invoke('open_workspace', { choice })
        bindPractice(choice === 'practice' ? epoch : null)
        history.replaceState(null, '', location.pathname)
        setWorkspace({ mode: choice, epoch })
      } else {
        await invoke('close_workspace', { epoch: workspace.epoch })
        bindPractice(null)
        history.replaceState(null, '', location.pathname)
        setWorkspace(null)
      }
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : 'Could not switch workspaces.')
    } finally {
      switching.current = false
      setBusy(false)
    }
  }

  const controls = <>
    {workspace && <button className="glyph" aria-label="Switch workspace" title="Switch workspace"
      disabled={busy} onClick={() => switchWorkspace(null)}><Icon name="grid" size={21}/></button>}
    <button className="glyph theme-toggle" title={'Switch to ' + next + ' mode'}
      aria-label={'Switch to ' + next + ' mode'} onClick={() => setTheme(next)}>
      <Icon name={theme === 'dark' ? 'moon' : 'sun'} size={21}/>
    </button>
  </>

  if (workspace?.mode === 'practice') {
    return <PracticeDesktop key={workspace.epoch} controls={controls} error={error} busy={busy}
      onReset={() => switchWorkspace('practice')}/>
  }

  return <div className="app workspace-shell">
    <header className="topbar">
      <Brand/>
      <div className="session-actions">{controls}</div>
    </header>
    <main className="main">
      {error && <p className="error-banner" role="alert">{error}</p>}
      {workspace
        ? <LocalWorkspace key={workspace.epoch} epoch={workspace.epoch}/>
        : <WorkspacePicker open={switchWorkspace} busy={busy}/>}
    </main>
  </div>
}

createRoot(document.getElementById('root')).render(<Desktop/>)
