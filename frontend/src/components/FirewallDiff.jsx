const ruleText = rule => `${rule.action} ${rule.conditions.join(' ')}`;
const aclText = acl => [acl.type, ...acl.entries].join('\n');

function ComparisonTable({ label, changes, keyField, format }) {
  const rows = [
    ...changes.added.map(after => ({ kind: 'Added', key: after[keyField], after })),
    ...changes.removed.map(before => ({ kind: 'Removed', key: before[keyField], before })),
    ...changes.modified.map(pair => ({ kind: 'Modified', key: pair.before[keyField], ...pair })),
  ];
  return (
    <section className="panel" aria-label={label}>
      <header className="panel-header"><h2>{label}</h2></header>
      {rows.length ? <div className="table-wrapper"><table>
        <thead><tr><th>Change</th><th>Name</th><th>Before</th><th>After</th></tr></thead>
        <tbody>{rows.map(row => (
          <tr key={row.key}>
            <td>{row.kind}</td><td className="mono policy-values">{row.key}</td>
            <td className="mono policy-values">{row.before ? format(row.before) : '—'}</td>
            <td className="mono policy-values">{row.after ? format(row.after) : '—'}</td>
          </tr>
        ))}</tbody>
      </table></div> : <p className="empty">No entries changed.</p>}
      {changes.order_changed && <div className="case-section">
        <h3>Rule order changed</h3>
        <p className="policy-values"><strong>Before </strong>{changes.before_order.join(' → ')}</p>
        <p className="policy-values"><strong>After </strong>{changes.after_order.join(' → ')}</p>
      </div>}
    </section>
  );
}

export default function FirewallDiff({ comparison }) {
  return <>
    <ComparisonTable label="Access rules" changes={comparison.rules} keyField="id" format={ruleText} />
    <ComparisonTable label="ACL groups" changes={comparison.acls} keyField="name" format={aclText} />
  </>;
}
