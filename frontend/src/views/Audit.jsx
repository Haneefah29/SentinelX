// Audit Trail view. The original AuditPanel rendering, unchanged: it displays
// the latest real audit events from /api/audit (read-only). Event filtering and
// a fuller feed are a later phase. No fabricated events.
import { useOutletContext } from "react-router-dom";

export default function Audit() {
  const { events } = useOutletContext();

  return (
    <div className="view__inner">
      <header className="view__head">
        <h2 className="view__title">Audit Trail</h2>
        <p className="view__subtitle muted">Latest security events (read-only). Newest last.</p>
      </header>
      <section className="panel">
        {events.length > 0 ? (
          <ul className="audit">
            {events.map((e) => (
              <li key={e.id}>
                <span className="muted">{e.timestamp.slice(11, 19)}</span> <code>{e.event_type}</code>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted empty">No audit events yet.</p>
        )}
      </section>
    </div>
  );
}
