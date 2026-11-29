// Top command bar: backend status, a compact current-run indicator, and the
// always-accessible Stop / Kill Switch. The kill-switch and reset actions, and
// their EXACT reason strings, are unchanged from the original dashboard; only
// their location moved (into the command bar so they are reachable on every
// route). On small screens a hamburger toggles the navigation drawer.
import { BackendStatus } from "./BackendStatus";

export function CommandBar({ health, safety, run, safetyAct, safetyError, onToggleNav, navOpen }) {
  const stopped = safety && safety.kill_switch && safety.kill_switch.active;
  const running = run && run.status === "running";

  return (
    <header className={`commandbar ${stopped ? "commandbar--armed" : ""}`}>
      <button
        className="commandbar__nav-toggle"
        aria-label="Toggle navigation"
        aria-expanded={navOpen ? "true" : "false"}
        onClick={onToggleNav}
      >
        <span aria-hidden="true">≡</span>
      </button>

      <BackendStatus health={health} />

      {run && (
        <span className="commandbar__run" aria-live="polite">
          <span className={`dot dot--${run.status}`} aria-hidden="true" />
          <span className="muted">assessment</span>{" "}
          <strong className={`state state--${run.status}`}>{run.status}</strong>
          {run.mode === "recon_only" && <span className="badge badge--recon">recon only</span>}
        </span>
      )}

      <div className="commandbar__spacer" />

      <div className="commandbar__safety" role="group" aria-label="Safety controls">
        <button
          className="danger"
          disabled={stopped}
          onClick={() => safetyAct("/api/safety/kill-switch", { reason: "Stopped from the dashboard" })}
        >
          <span aria-hidden="true">■</span> Stop — kill switch
        </button>
        {stopped && !running && (
          <button
            onClick={() =>
              safetyAct("/api/safety/kill-switch/reset", { reason: "Reset from the dashboard after review" })
            }
          >
            Reset emergency stop
          </button>
        )}
      </div>

      {stopped && (
        <p className="commandbar__armed-note" role="alert">
          Kill switch active{safety.kill_switch.reason ? `: ${safety.kill_switch.reason}` : ""} — all
          actions blocked until an audited reset.
        </p>
      )}
      {safetyError && (
        <p className="commandbar__error error" role="alert">
          {safetyError}
        </p>
      )}
    </header>
  );
}
