// Settings view — honest placeholder for Phase 2.
// A later phase will show read-only server configuration (request limits and the
// operator allowlist from /api/safety/status) and genuine client-side
// preferences. Security-sensitive server configuration is never editable from
// the UI. No controls are shown here yet, so nothing implies unavailable actions.
export default function Settings() {
  return (
    <div className="view__inner">
      <header className="view__head">
        <h2 className="view__title">Settings</h2>
        <p className="view__subtitle muted">
          Planned for a later phase: read-only display of server configuration (request limits and the operator
          host/port allowlist) and genuine client-side preferences. Security-sensitive configuration — for
          example the operator allowlist — is set in server configuration only and will never be editable here.
        </p>
      </header>
      <section className="panel">
        <p className="muted empty">No settings are available yet.</p>
      </section>
    </div>
  );
}
