import { useRef } from 'react';
import Icon from './Icon';

export default function PortfolioGuide({ role, organization, interactive }) {
  const ref = useRef(null);
  return (
    <>
      <button className="demo-guide" title="Open demo guide" onClick={() => ref.current.showModal()}>
        <Icon name={interactive ? 'info' : 'lock'} size={16} />
        {interactive ? 'Interactive demo' : role === 'viewer' ? 'Read-only demo' : 'Demo guide'}
      </button>
      <dialog className="workspace-dialog" ref={ref} aria-labelledby="guide-title">
        <div className="dialog-heading">
          <h2 id="guide-title">Explore the demo</h2>
          <button className="glyph" aria-label="Close guide" onClick={() => ref.current.close()}>
            <Icon name="close" />
          </button>
        </div>
        <p>
          {interactive
            ? 'Your private E Corp copy resets on reload or sign-out. Use fictional data only. Changes stay here while you work.'
            : organization === 'E Corp'
            ? 'Follow a week on the fictional E Corp security team. All sign-ins and case notes are synthetic.'
            : 'These are saved synthetic events.'}{' '}
          {role === 'viewer' && 'You have read-only access.'}
        </p>
        <div className="guide-steps">
          {(interactive ? [
            ['investigations?unclaimed=1', 'Start a case', 'Pick a finding, open an investigation, assign it and record a decision.'],
            ['investigations/6', 'Review the Finance case', 'Compare six failed sign-ins with the later success in Source history.'],
            ['monitoring', 'Investigate network activity', 'Replay the Inventory sign-ins, inspect a capture and link evidence to the case.'],
            ['scanner-reports', 'Review scanner findings', 'Open a report or try importing the fictional sample.'],
            ['firewall-policies', 'Compare firewall policies', 'Test the Inventory request against two versions and try a new Squid draft.'],
          ] : organization === 'E Corp' ? [
            ['events', 'Explore events', 'Search for elena.rossi and compare her usual sign-ins with the Friday afternoon session.'],
            ['investigations', 'Review findings', 'Compare six failed sign-ins in five minutes with eleven successful sign-ins in one minute.'],
            ['cases', 'Follow a case', 'Open the Finance case. Compare Evidence with Source history, then check Notes for the pending verification.'],
          ] : [
            ['events', 'Explore events', 'Filter sign-ins by account or source and inspect an event.'],
            [
              'investigations',
              'Review findings',
              'See which rule triggered an alert and review the captured evidence.',
            ],
            ['cases', 'Follow a case', 'Open a resolved case to read the decision, notes and history.'],
          ]).map(([key, title, detail]) => (
            <button
              key={key}
              aria-label={title}
              onClick={() => {
                ref.current.close();
                location.hash = key;
              }}
            >
              <b>{title}</b>
              <span>{detail}</span>
            </button>
          ))}
        </div>
        {interactive && (
          <button className="btn" onClick={() => {
            if (window.confirm('Discard your changes and restore the original E Corp data?')) location.reload();
          }}>Reset demo</button>
        )}
      </dialog>
    </>
  );
}
