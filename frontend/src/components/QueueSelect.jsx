import Icon from './Icon';

export default function QueueSelect({ children, ...props }) {
  return (
    <span className="queue-select">
      <select {...props}>{children}</select>
      <Icon name="down" size={16} />
    </span>
  );
}
