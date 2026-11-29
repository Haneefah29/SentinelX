// Persistent SentinelX navigation sidebar. Active state via NavLink.
import { Link, NavLink } from "react-router-dom";

// Small inline SVG glyphs (no icon-font dependency). Decorative -> aria-hidden.
const Icon = ({ d }) => (
  <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor"
       strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {d}
  </svg>
);

const NAV = [
  { to: "/overview", label: "Overview", icon: <Icon d={<><rect x="3" y="3" width="7" height="7" /><rect x="14" y="3" width="7" height="7" /><rect x="3" y="14" width="7" height="7" /><rect x="14" y="14" width="7" height="7" /></>} /> },
  { to: "/targets", label: "Targets & Scope", icon: <Icon d={<><circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="4.5" /><circle cx="12" cy="12" r="0.6" fill="currentColor" /></>} /> },
  { to: "/assessments", label: "Assessments", icon: <Icon d={<><polyline points="5 12 10 17 19 7" /></>} /> },
  { to: "/findings", label: "Findings", icon: <Icon d={<><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z" /></>} /> },
  { to: "/audit", label: "Audit Trail", icon: <Icon d={<><line x1="4" y1="7" x2="20" y2="7" /><line x1="4" y1="12" x2="20" y2="12" /><line x1="4" y1="17" x2="14" y2="17" /></>} /> },
  { to: "/settings", label: "Settings", icon: <Icon d={<><circle cx="12" cy="12" r="3" /><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M19.1 4.9L17 7M7 17l-2.1 2.1" /></>} /> },
];

export function Sidebar({ onNavigate }) {
  return (
    <aside className="sidebar" aria-label="Primary navigation">
      <div className="sidebar__brand">
        {/* The wordmark links back to the product landing page. This does not
            affect the primary navigation items below. */}
        <Link to="/" className="sidebar__home" aria-label="SentinelX home">
          <h1 className="brand">
            Sentinel<span className="brand__x">X</span>
          </h1>
        </Link>
        <span className="sidebar__kicker">security console</span>
      </div>
      <nav className="sidebar__nav">
        {NAV.map((n) => (
          <NavLink
            key={n.to}
            to={n.to}
            onClick={onNavigate}
            className={({ isActive }) => `navitem ${isActive ? "navitem--active" : ""}`}
          >
            <span className="navitem__icon">{n.icon}</span>
            <span className="navitem__label">{n.label}</span>
          </NavLink>
        ))}
      </nav>
      <p className="sidebar__foot muted">Detect · Verify · Report</p>
    </aside>
  );
}
