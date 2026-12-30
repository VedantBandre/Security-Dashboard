export default function Brand({ icon }) {
  return (
    <div className="nav-brand">
      {icon ? <img src={icon} width="34" height="34" alt="" /> : (
        <svg aria-hidden="true" width="36" height="28" viewBox="0 0 36 28" fill="currentColor">
          <path d="M1 2h6v6H1zM29 11h6v6h-6zM1 20h6v6H1z" />
          <path stroke="currentColor" strokeWidth="2.7" d="M6 5h29M1 14h29M6 23h29" />
        </svg>
      )}
      Security Dashboard
    </div>
  );
}
