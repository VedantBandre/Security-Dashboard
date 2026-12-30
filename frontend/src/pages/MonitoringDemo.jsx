import { useEffect, useState } from 'react';
import Icon from '../components/Icon';
import QueueSelect from '../components/QueueSelect';
import { capture, flows, signIns } from '../utils/demoNetwork';
import './MonitoringDemo.css';

function SignInReplay() {
  const [index, setIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const last = signIns.length - 1;
  const current = signIns[index];
  const failed = signIns.slice(0, index + 1).filter(row => !row.success).length;

  useEffect(() => {
    if (!playing) return;
    const timer = setTimeout(() => {
      setIndex(index + 1);
      if (index + 1 === last) setPlaying(false);
    }, 1000);
    return () => clearTimeout(timer);
  }, [index, last, playing]);

  function seek(next) {
    setPlaying(false);
    setIndex(next);
  }

  return <section className="panel" aria-label="Sign-in replay">
    <header className="panel-header">
      <div>
        <h2>Sign-in replay</h2>
        <p>10 Dec 2026 · inventory.service on warehouse · svc-stock-client · <span className="mono">192.0.2.88</span></p>
      </div>
      <div className="mn-controls">
        <button className="btn btn-primary" onClick={() => {
          if (index === last) setIndex(0);
          setPlaying(!playing);
        }}>
          <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true" fill="currentColor">
            <path d={playing ? 'M3 2h4v12H3zm6 0h4v12H9z' : 'M3 1l11 7-11 7z'}/>
          </svg>
          {playing ? 'Pause' : 'Play'}
        </button>
        <button className="btn" onClick={() => seek(index + 1)} disabled={index === last}>
          Next sign-in<Icon name="arrow" size={15}/>
        </button>
        <button className="btn" onClick={() => seek(0)}><Icon name="history" size={15}/>Restart</button>
      </div>
    </header>
    <div className="mn-track" role="group" aria-label="Jump to a sign-in">
      {signIns.map((row, i) => <button key={row.id} aria-current={index === i ? 'step' : undefined}
        aria-label={`Event #${row.id}, ${row.time} UTC, ${row.success ? 'success' : 'failure'}`}
        data-future={i > index} className={row.success ? 'positive' : 'negative'} onClick={() => seek(i)}>
        <span><Icon name={row.success ? 'check' : 'close'} size={16}/></span>
        <time>{row.time}</time>
      </button>)}
    </div>
    <div className="mn-progress" role="status">
      <div className="mn-controls">
        <strong>Event #{current.id}</strong>
        <span><time>{current.time}</time> UTC</span>
        <span className={current.success ? 'badge badge-ok' : 'badge badge-fail'}>{current.success ? 'Success' : 'Failed'}</span>
      </div>
      {index === last ? <strong className="medium">High attempt rate · 11 sign-ins in 50 seconds</strong>
        : <span>{playing ? 'Playing at 5×' : 'Paused'} · {index + 1} of {signIns.length} sign-ins</span>}
      <span>{index + 1 - failed} successful · {failed} failed</span>
    </div>
  </section>;
}

function CaseLink({ kind, id, inventoryCase, linked = [], onAttach }) {
  const [notes, setNotes] = useState({});
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const item = kind === 'flow' ? 'connection' : 'capture';
  const saved = linked.find(link => link.id === id && link.kind === kind);
  const note = notes[id] || '';

  async function submit(event) {
    event.preventDefault();
    if (pending || !note.trim()) return;
    setError('');
    setPending(true);
    try {
      if (!await onAttach(kind, id, note.trim())) setError(id);
    } catch {
      setError(id);
    } finally {
      setPending(false);
    }
  }

  if (inventoryCase === undefined) return <p className="muted">Loading Inventory case…</p>;
  if (!inventoryCase) return <p className="muted">The Inventory case is unavailable.</p>;
  const href = '#investigations/' + inventoryCase.id;
  if (saved) return <div className="mn-saved" role="status">
    <a href={href}><Icon name="check" size={16}/> Linked to case #{inventoryCase.id}</a>
    <p>{saved.note}</p>
  </div>;
  if (inventoryCase.status === 'resolved') return <p><a href={href}>Case #{inventoryCase.id}</a> is resolved. Reopen it to link evidence.</p>;
  return <form className="mn-attach" onSubmit={submit}>
    <label className="form-field">Why link this {item}?
      <textarea rows={2} maxLength={2000} required disabled={pending} value={note}
        onChange={event => setNotes({ ...notes, [id]: event.target.value })}/>
    </label>
    <div className="mn-controls">
      <button className="btn btn-primary" disabled={pending || !note.trim()}>
        <Icon name="link" size={16}/>Link {item}
      </button>
      <a href={href}>Inventory case #{inventoryCase.id}</a>
    </div>
    {error === id && <p className="negative" role="alert">Couldn’t link this {item}. Try again.</p>}
  </form>;
}

function ConnectionTimeline({ evidence }) {
  const [protocol, setProtocol] = useState('');
  const [match, setMatch] = useState('');
  const [selected, setSelected] = useState(flows[0].id);
  const rows = flows.filter(row => (!protocol || protocol === row.protocol) &&
    (!match || row.match === (match === 'related')));
  const flow = rows.find(row => row.id === selected) || rows[0];

  return <section className={flow ? 'panel mn-split' : 'panel'} aria-label="Connection timeline">
    <div>
      <header className="panel-header">
        <div><h2>Connection timeline</h2><p>warehouse-proxy · 3 connections after the 11:15:50 UTC alert</p></div>
      </header>
      <div className="mn-controls mn-filters">
        <QueueSelect aria-label="Protocol" value={protocol} onChange={event => setProtocol(event.target.value)}>
          <option value="">All protocols</option><option>TCP</option><option>UDP</option>
        </QueueSelect>
        <QueueSelect aria-label="Match" value={match} onChange={event => setMatch(event.target.value)}>
          <option value="">All connections</option><option value="related">Related activity</option><option value="other">No match</option>
        </QueueSelect>
        <span className="muted" role="status">{rows.length} of {flows.length}</span>
      </div>
      {rows.map(row => <button key={row.id} className="mn-flow" aria-label={'Inspect ' + row.id}
        aria-pressed={flow === row} onClick={() => setSelected(row.id)}>
        <span><strong>{row.id}</strong><time>{row.time}</time></span>
        <span><strong>{row.protocol}</strong><span className="mono">{row.from} → {row.to}</span></span>
        <span className={row.match ? 'badge badge-alert' : 'badge badge-clean'}>{row.match ? 'Related activity' : 'No match'}</span>
      </button>)}
      {!flow && <p className="empty">No connections match these filters. <button className="text-btn"
        onClick={() => { setMatch(''); setProtocol(''); }}>Clear filters</button></p>}
    </div>
    {flow && <aside className="mn-review">
      <div aria-live="polite">
        <h3>{flow.id} · {flow.match ? 'Related activity' : 'No match'}</h3>
        <p>{flow.reason}</p>
      </div>
      <dl>
        <div><dt>Duration</dt><dd>{flow.duration ?? 'Unknown'}</dd></div>
        <div><dt>Sent</dt><dd>{flow.sent == null ? 'Unknown' : flow.sent + ' B'}</dd></div>
        <div><dt>Received</dt><dd>{flow.received == null ? 'Unknown' : flow.received + ' B'}</dd></div>
      </dl>
      <p className="muted">Payload counts are from the originator’s perspective. A connection alone cannot prove a successful sign-in.</p>
      <CaseLink {...evidence} kind="flow" id={flow.id}/>
    </aside>}
  </section>;
}

function SavedCapture({ evidence }) {
  const [pair, setPair] = useState(capture.conversations[0]);
  return <section className="panel mn-split" aria-label="Saved capture">
    <div>
      <header className="panel-header">
        <div><h2>Saved capture</h2><p>{capture.id} · 2 conversations · 4 packets · 320 wire bytes</p></div>
      </header>
      <div className="mn-controls mn-filters" role="group" aria-label="Conversation">
        {capture.conversations.map(row => <button key={row.name} className="btn" onClick={() => setPair(row)}
          aria-pressed={row === pair}>{row.name}</button>)}
      </div>
      <div className="mn-endpoints mono">{pair.from} ↔ {pair.to}</div>
      {pair.packets.map(({ number, time }, index) => <details className="mn-packet" key={number}>
        <summary>Packet #{number} <time dateTime={time}>{time} UTC</time> <span>{pair.bytes} B</span></summary>
        <p className="mono">{index ? pair.to : pair.from} → {index ? pair.from : pair.to}</p>
        <p>Ethernet · {pair.name} · {pair.bytes} bytes captured of {pair.bytes} on the wire</p>
      </details>)}
    </div>
    <aside className="mn-review">
      <div><h3>Compare with the connection log</h3>
        <p>{pair.reason}</p>
      </div>
      <p className="muted">Only packet headers are shown. Linking adds just the selected conversation to the case.</p>
      <CaseLink {...evidence} kind="capture" id={pair.id}/>
    </aside>
  </section>;
}

export default function MonitoringDemo({ inventoryCase, linked, onAttach }) {
  const evidence = { inventoryCase, linked, onAttach };
  return <section className="page mn-demo">
    <header className="page-header">
      <div>
        <h1>Monitoring</h1>
        <p>Replay fictional E Corp Inventory sign-ins and compare the recorded traffic. This demo collects no device or network data.</p>
      </div>
      {inventoryCase && <a className="btn" href={'#investigations/' + inventoryCase.id} title={inventoryCase.title}>
        <Icon name="folder" size={16}/>Open Inventory case #{inventoryCase.id}
      </a>}
    </header>
    <div className="mn-panels">
      <SignInReplay/>
      <ConnectionTimeline evidence={evidence}/>
      <SavedCapture evidence={evidence}/>
    </div>
  </section>;
}
