import { useState } from 'react';
import { evaluateRequest } from '../lib/squid';
import { listTypes, previewDraft } from '../lib/policyDraft';
import Icon from './Icon';

const inventory = { domain: 'inventory.ecorp.example', port: '443', ip: '192.0.2.88', mac: '02:00:00:00:00:88' };
const examples = {
  Inventory: inventory,
  'Blocked site': { ...inventory, domain: 'www.blocked.example.test' },
  'Other client': { ...inventory, ip: '192.0.2.12', mac: '02:00:00:00:00:12' },
};
const decision = {
  allow: ['ok', 'check', 'Allowed'],
  deny: ['fail', 'close', 'Denied'],
  unknown: ['alert', 'info', 'Undetermined'],
};

function RequestTest({ request, change, result, template }) {
  const [tone, icon, label] = decision[result.decision];
  return <section className="panel fw-test">
    <h2>Test a request</h2>
    <p>Simulate a match locally. No traffic is sent.</p>
    <div className="fw-presets">
      {Object.entries(examples).map(([name, value]) => (template || name !== 'Blocked site') &&
        <button type="button" className="btn" key={name}
          aria-pressed={Object.keys(value).every(key => request[key] === value[key])}
          onClick={() => change(value)}>{name}</button>)}
    </div>
    <div className="fw-fields">
      {[['domain', 'Destination domain'], ['port', 'Port'], ['ip', 'Client IPv4'], ['mac', 'Device MAC']].map(([key, title]) =>
        <label key={key} className={'form-field fw-' + key}>{title}
          <input type="text" inputMode={key === 'port' ? 'numeric' : 'text'} autoComplete="off" spellCheck={false}
            maxLength={128} value={request[key]} onChange={event => change({ ...request, [key]: event.target.value })}/>
        </label>)}
    </div>
    <div role="status" className={'fw-result badge-' + tone}>
      <strong><Icon name={icon} size={19}/>{label}{result.rule && ' · ' + result.rule}</strong>
      <p>{result.reason}</p>
    </div>
    <small>Only the rules shown here are evaluated. Live proxy settings may differ.</small>
  </section>;
}

function Rules({ rules, result, draft, change }) {
  function move(i, offset) {
    const next = [...rules];
    next.splice(i + offset, 0, ...next.splice(i, 1));
    change({ ...draft, rules: next });
  }
  return <section className="panel fw-rules">
    <header className="panel-header"><div><h2>Access rules · {rules.length}</h2>
      <p>First match wins. Conditions on the same row must all match.</p></div></header>
    <ol>{rules.map(({ id, action, conditions }, i) => {
      const match = result.steps[i]?.result;
      return <li key={id} className={match === 'match' ? 'fw-match' : ''}>
        <span className="fw-index">{String(i + 1).padStart(2, '0')}</span>
        <span className={'badge badge-' + (action === 'allow' ? 'ok' : 'fail')}>{action === 'allow' ? 'Allow' : 'Deny'}</span>
        <div className="fw-rule"><strong>{id}</strong><code>{conditions.join('  &  ')}</code></div>
        <small>{({ match: 'Matched', miss: 'No match', unknown: 'Unknown' })[match] ?? 'Skipped'}</small>
        {draft && <div className="fw-move">
          {[-1, 1].map(offset => {
            const direction = offset < 0 ? 'up' : 'down';
            return <button className="icon-btn" type="button" key={direction} aria-label={'Move ' + id + ' ' + direction}
              disabled={!rules[i + offset]} onClick={() => move(i, offset)}><Icon name={direction} size={15}/></button>;
          })}
        </div>}
      </li>;
    })}</ol>
    {rules.slice(0, -1).some(rule => rule.conditions.length === 1 && rule.conditions[0] === 'all') &&
      <p className="fw-warning">An unconditional rule prevents later rules from matching.</p>}
  </section>;
}

function Entries({ entries }) {
  const [expanded, setExpanded] = useState(false);
  return <div className="fw-entries">
    {entries.length === 0 && <small>Empty list</small>}
    {entries.slice(0, expanded ? entries.length : 6).map(entry => <code key={entry}>{entry}</code>)}
    {entries.length > 6 && <button className="text-btn" type="button" onClick={() => setExpanded(!expanded)}>
      {expanded ? 'Show less' : 'Show ' + (entries.length - 6) + ' more'}
    </button>}
  </div>;
}

function AccessLists({ groups, errors, draft, change }) {
  return <section className="panel fw-lists">
    <header className="panel-header"><div><h2>Access lists · {groups.length}</h2>
      {draft && <p>Paste one entry per line. A leading dot includes subdomains.</p>}
    </div></header>
    {!groups.length && <p className="empty">No lists were included in this snapshot.</p>}
    {groups.map((group, i) => {
      const format = listTypes.get(group.type);
      const error = errors.find(entry => entry.index === i);
      const name = group.name;
      return <div className="fw-list" key={name}>
        <div><h3>{name}</h3><small>{format?.[0] || group.type} · {error ? 'Check entries' : group.entries.length}</small></div>
        {draft && format ? <label className="form-field">
          {draft.template && <code>{format[2]}</code>}
          <textarea aria-label={name + ' entries'} maxLength={65536} autoComplete="off" spellCheck={false} rows={3}
            placeholder={format[1]} value={draft.lists[i]} aria-invalid={Boolean(error)}
            onChange={event => change({ ...draft, lists: draft.lists.map((v, j) => i === j ? event.target.value : v) })}/>
          {error && <span className="fw-invalid" role="alert">{error.message}</span>}
        </label> : <Entries entries={group.entries}/>}
      </div>;
    })}
  </section>;
}

export default function SquidPolicy({ source, draft, onChange, request, setRequest }) {
  const { snapshot, errors } = draft ? previewDraft(draft) : { snapshot: source, errors: [] };
  const result = errors.length
    ? { decision: 'unknown', reason: 'Correct the highlighted lists before testing this draft.', steps: [] }
    : evaluateRequest(snapshot, request || inventory);

  return <div className="fw-grid">
    <div className="fw-stack">
      <Rules rules={snapshot.rules} draft={draft} result={result} change={onChange}/>
      <AccessLists groups={snapshot.acls} errors={errors} draft={draft} change={onChange}/>
    </div>
    <RequestTest template={draft?.template || snapshot.acls.some(acl => acl.name === 'ban_domains')}
      request={request || inventory} change={setRequest} result={result}/>
  </div>;
}
