import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { SessionContext } from '@shared/auth/SessionContext'
import Brand from '@shared/components/Brand'
import Icon from '@shared/components/Icon'
import WorkspaceSearch from '@shared/components/WorkspaceSearch'
import InvestigationsPage from '@shared/pages/InvestigationsPage'
import Dashboard from '@shared/pages/Dashboard'
import SuspiciousPage from '@shared/pages/SuspiciousPage'
import Sources from './Sources'
import '@shared/App.css'
import '@shared/Shell.css'
import './desktop.css'

const session = {
  user: { role: 'analyst', username: 'alex.morgan', display_name: 'Alex Morgan' },
  demo: { organization: 'E Corp', workspace: 'practice', offline: true, interactive: true },
}

const sections = [
  ['events', 'Events', 'events'],
  ['suspicious', 'Alerts', 'alert'],
  ['cases', 'Cases', 'folder'],
  ['scanner-reports', 'Scanner reports', 'search'],
  ['firewall-policies', 'Firewall policies', 'shield'],
]

function PracticeGuide() {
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
        <button className="btn btn-primary" onClick={() => {
          history.replaceState(null, '', location.pathname)
          location.reload()
        }}>Restore demo</button>
      </div>
    </dialog>
  </>
}

function Desktop() {
  const [theme, setTheme] = useState('dark')
  const [expanded, setExpanded] = useState(false)
  const [hash, setHash] = useState(location.hash)
  useLayoutEffect(() => { document.documentElement.dataset.theme = theme }, [theme])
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
  const next = theme === 'dark' ? 'light' : 'dark'

  let content
  if (page === 'cases' || page === 'investigations') {
    content = <InvestigationsPage inbox={page === 'cases'} caseId={caseId} isDemo
      unclaimed={params.get('unclaimed') === '1'} findingId={Number(params.get('finding')) || null}/>
  } else if (page === 'suspicious') {
    content = <SuspiciousPage sample key={hash}/>
  } else if (page === 'firewall-policies' || page === 'scanner-reports') {
    content = <Sources key={page} firewall={page === 'firewall-policies'}/>
  } else {
    content = <Dashboard sample params={params} key={hash}/>
  }

  return <SessionContext.Provider value={session}>
    <div className={expanded ? 'app expanded' : 'app'}>
      <header className="topbar">
        <button className="glyph nav-toggle" aria-label="Toggle navigation" aria-expanded={expanded}
          onClick={() => setExpanded(!expanded)}><Icon name="menu" size={22}/></button>
        <Brand/>
        <WorkspaceSearch/>
        <div className="session-actions">
          <PracticeGuide/>
          <button className="glyph theme-toggle" title={'Switch to ' + next + ' mode'}
            aria-label={'Switch to ' + next + ' mode'} onClick={() => setTheme(next)}>
            <Icon name={theme === 'dark' ? 'moon' : 'sun'} size={21}/>
          </button>
        </div>
      </header>
      <nav className="nav-links" aria-label="Main navigation">
        {sections.map(([route, label, icon]) => <button key={route} className="nav-btn"
          aria-current={active === route ? 'page' : undefined}
          onClick={() => { location.hash = route; setExpanded(false) }}>
          <Icon name={icon} size={21}/>{label}
        </button>)}
      </nav>
      <main className={page === 'cases' ? 'inbox-main' : 'main'}>{content}</main>
    </div>
  </SessionContext.Provider>
}

createRoot(document.getElementById('root')).render(<Desktop/>)
