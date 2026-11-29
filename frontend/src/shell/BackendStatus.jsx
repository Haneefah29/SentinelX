// Backend health indicator. Now PROP-DRIVEN: it renders the shared `health`
// state polled once in the Shell (App.jsx) at the same interval and with the
// same error handling as before. No independent poll here, so the command bar
// and the Overview always show the same health.
export function BackendStatus({ health }) {
  const state = health || { status: "checking", data: null, error: null };
  const labels = {
    checking: "Checking backend…",
    online: "Backend online",
    offline: "Backend offline",
  };
  return (
    <div className={`status status--${state.status}`} role="status" aria-live="polite">
      <span className="status__dot" aria-hidden="true" />
      <span className="status__label">{labels[state.status]}</span>
      {state.data && (
        <span className="status__meta">
          v{state.data.version} · {state.data.environment}
        </span>
      )}
      {state.error && <span className="status__meta">{state.error}</span>}
    </div>
  );
}
