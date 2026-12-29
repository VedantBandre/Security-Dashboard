import { useRef } from 'react';
import Icon from './Icon';

export default function PortfolioGuide({ role }) {
  const ref = useRef(null);
  return (
    <>
      <button className="demo-guide" title="Open demo guide" onClick={() => ref.current.showModal()}>
        <Icon name="lock" size={16} />
        {role === 'viewer' ? 'Read-only demo' : 'Demo guide'}
      </button>
      <dialog className="workspace-dialog" ref={ref} aria-labelledby="guide-title">
        <div className="dialog-heading">
          <h2 id="guide-title">Explore the demo</h2>
          <button className="glyph" aria-label="Close guide" onClick={() => ref.current.close()}>
            <Icon name="close" />
          </button>
        </div>
        <p>These are saved synthetic events. {role === 'viewer' && 'You have read-only access.'}</p>
        <div className="guide-steps">
          {[
            ['events', 'Explore events', 'Filter sign-ins by account or source and inspect an event.'],
            [
              'investigations',
              'Review findings',
              'See which rule triggered an alert and review the captured evidence.',
            ],
            ['cases', 'Follow a case', 'Open a resolved case to read the decision, notes and history.'],
          ].map(([key, title, detail]) => (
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
      </dialog>
    </>
  );
}
