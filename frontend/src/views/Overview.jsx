// Overview — security operations command centre.
//
// Everything here is driven by REAL, already-polled data from the Shell context
// (health, safety, run, report, targets, events). No fabricated values. Honest
// state handling throughout:
//   * health.status distinguishes checking (loading) / offline / online;
//   * `syncedAt` / `targetsLoaded` distinguish "not loaded yet" from a genuine
//     empty/null result, so loading is never rendered as zero;
//   * a completed run is never shown as running;
//   * discovered candidates are kept separate from findings and never counted
//     as verified; verification-result statuses are never shown as findings;
//   * recon-only runs show skipped stages and the "not verified" warning.
import { Link, useOutletContext } from "react-router-dom";
import { STAGES } from "../lib/api";

const MIDDLE_STAGES = ["selecting", "validating", "verifying"];
const TERMINAL = new Set(["completed", "stopped", "failed"]);

function hhmmss(iso) {
  if (!iso || typeof iso !== "string" || iso.length < 19) return null;
  return iso.slice(11, 19);
}

function stageState(stage, i, run) {
  const idx = STAGES.indexOf(run.stage);
  const terminal = TERMINAL.has(run.status);
  if (run.mode === "recon_only" && MIDDLE_STAGES.includes(stage)) return "skipped";
  if (terminal) {
    if (i === idx && run.status === "failed") return "failed";
    return i <= idx ? "done" : "pending";
  }
  if (i < idx) return "done";
  if (i === idx) return "active";
  return "pending";
}

/* -------------------------------------------------------------- small UI */

function Tile({ label, children, tone }) {
  return (
    <div className={`ov-tile ${tone ? `ov-tile--${tone}` : ""}`}>
      <span className="ov-tile__label">{label}</span>
      <div className="ov-tile__value">{children}</div>
    </div>
  );
}

function Dot({ tone }) {
  return <span className={`dot dot--${tone}`} aria-hidden="true" />;
}

/* ------------------------------------------------------------------ view */

export default function Overview() {
  const { health, safety, run, report, targets, targetsLoaded, events, syncedAt } = useOutletContext();

  const offline = health.status === "offline";
  const online = health.status === "online";
  const booting = health.status === "checking";

  // Liveness-gated helpers: unreachable (offline) > loading (not yet) > value.
  const synced = Boolean(syncedAt);

  return (
    <div className="view__inner ov">
      {/* A. Heading */}
      <header className="view__head ov-head">
        <div>
          <h2 className="view__title">Overview</h2>
          <p className="view__subtitle muted">
            Live operational state of this SentinelX instance — the current/latest assessment and recent audit
            activity. Not a cross-run history.
          </p>
        </div>
        <span className="ov-synced muted">
          {offline ? "backend unreachable" : synced && hhmmss(syncedAt) ? `last synced ${hhmmss(syncedAt)}` : "syncing…"}
        </span>
      </header>

      {/* B. System & safety status strip */}
      <section className="ov-strip" aria-label="System and safety status">
        <Tile label="System" tone={offline ? "bad" : online ? "ok" : "muted"}>
          <Dot tone={offline ? "failed" : online ? "completed" : "stopped"} />
          {booting ? "Checking…" : offline ? "Unreachable" : "Operational"}
          {online && health.data && (
            <span className="ov-sub muted"> v{health.data.version} · {health.data.environment}</span>
          )}
        </Tile>

        <Tile
          label="Kill switch"
          tone={offline || !synced ? "muted" : safety?.kill_switch?.active ? "alarm" : "ok"}
        >
          {offline ? "—" : !synced || !safety ? "…" : safety.kill_switch.active ? "ACTIVE" : "Inactive"}
          {!offline && synced && safety?.kill_switch?.active && safety.kill_switch.reason && (
            <span className="ov-sub"> · {safety.kill_switch.reason}</span>
          )}
        </Tile>

        <Tile
          label="Emergency latch"
          tone={offline || !synced ? "muted" : safety?.process_emergency_stop?.latched ? "alarm" : "ok"}
        >
          {offline ? "—" : !synced || !safety ? "…" : safety.process_emergency_stop.latched ? "LATCHED" : "Clear"}
        </Tile>

        <Tile label="Targets" tone="muted">
          {offline ? "—" : !targetsLoaded ? "…" : <strong>{targets.length}</strong>}
          {!offline && targetsLoaded && <span className="ov-sub muted"> registered</span>}
        </Tile>
      </section>

      <div className="ov-grid">
        {/* C. Latest assessment — primary panel */}
        <section className="panel ov-primary" aria-label="Latest assessment">
          <div className="ov-primary__head">
            <h3 className="panel__title">Latest assessment</h3>
            <Link to="/assessments" className="ov-link">Open Assessments →</Link>
          </div>

          {offline ? (
            <p className="ov-state ov-state--offline">Backend unreachable — status unavailable.</p>
          ) : !synced ? (
            <p className="ov-state">Loading…</p>
          ) : !run ? (
            <p className="ov-state empty">No assessment has run in this backend session.</p>
          ) : (
            <LatestAssessment run={run} report={report} targets={targets} safety={safety} events={events} />
          )}
        </section>

        {/* D. Findings summary */}
        <section className="panel ov-findings" aria-label="Findings summary">
          <div className="ov-primary__head">
            <h3 className="panel__title">Findings</h3>
            <Link to="/findings" className="ov-link">View findings →</Link>
          </div>
          {offline ? (
            <p className="ov-state ov-state--offline">Backend unreachable.</p>
          ) : !synced ? (
            <p className="ov-state">Loading…</p>
          ) : !run ? (
            <p className="ov-state empty">No assessment yet.</p>
          ) : run.status === "running" ? (
            <p className="ov-state">Assessment in progress — results appear when it finishes.</p>
          ) : !report ? (
            <p className="ov-state ov-state--warn">Report unavailable for this run.</p>
          ) : (
            <FindingsSummary report={report} />
          )}
        </section>
      </div>

      {/* F. Recent audit activity */}
      <section className="panel ov-activity" aria-label="Recent audit activity">
        <div className="ov-primary__head">
          <h3 className="panel__title">Recent audit activity</h3>
          <Link to="/audit" className="ov-link">Open Audit Trail →</Link>
        </div>
        <p className="ov-hint muted">Recent audit events only — not the complete assessment history.</p>
        {offline ? (
          <p className="ov-state ov-state--offline">Backend unreachable.</p>
        ) : events.length === 0 ? (
          <p className="ov-state empty">{synced ? "No audit events yet." : "Loading…"}</p>
        ) : (
          <ul className="ov-timeline">
            {events
              .slice()
              .reverse()
              .slice(0, 10)
              .map((e) => (
                <li key={e.id} className="ov-timeline__row">
                  <span className="ov-timeline__time muted">{hhmmss(e.timestamp) ?? "--:--:--"}</span>
                  <code className="ov-timeline__event">{e.event_type}</code>
                </li>
              ))}
          </ul>
        )}
      </section>

      {/* G. Quick navigation */}
      <nav className="ov-quicknav" aria-label="Quick navigation">
        <Link to="/targets" className="ov-navcard">Targets &amp; Scope</Link>
        <Link to="/assessments" className="ov-navcard">Assessments</Link>
        <Link to="/findings" className="ov-navcard">Findings</Link>
        <Link to="/audit" className="ov-navcard">Audit Trail</Link>
      </nav>
    </div>
  );
}

/* ---------------------------------------------------------- sub-sections */

function LatestAssessment({ run, report, targets, safety, events }) {
  const target = targets.find((t) => t.id === run.target_id);
  const reconOnly = run.mode === "recon_only";
  const duration = report?.duration_seconds;
  const aiOutcome = report?.ai_selection?.outcome;

  return (
    <>
      <div className="ov-run__top">
        <span className={`badge badge--state state--${run.status}`}>{run.status}</span>
        {reconOnly && <span className="badge badge--recon">recon only</span>}
        <code className="ov-run__id">{run.run_id.slice(0, 8)}…</code>
        {target && <span className="muted">· {target.name}</span>}
      </div>

      <ol className="stages ov-stages">
        {STAGES.map((stage, i) => (
          <li key={stage} className={stageState(stage, i, run)}>
            {stage}
          </li>
        ))}
      </ol>

      {reconOnly && (
        <p className="warning ov-warning">
          Discovered candidates, not verified vulnerabilities. No verification ran; an empty findings list does not
          mean the target is secure.
        </p>
      )}

      <dl className="ov-meta">
        <div><dt>Mode</dt><dd><code>{run.mode}</code></dd></div>
        <div><dt>Stage</dt><dd>{run.stage}</dd></div>
        <div><dt>Started</dt><dd>{hhmmss(run.started_at) ?? "—"}</dd></div>
        <div><dt>Finished</dt><dd>{run.status === "running" ? "—" : (hhmmss(run.finished_at) ?? "—")}</dd></div>
        {duration != null && <div><dt>Duration</dt><dd>{duration}s</dd></div>}
        <div><dt>AI selection</dt><dd><code>{aiOutcome ?? "n/a"}</code></dd></div>
        {run.reason && <div><dt>Reason</dt><dd><code>{run.reason}</code></dd></div>}
      </dl>

      <RequestBudget run={run} safety={safety} events={events} />
    </>
  );
}

function RequestBudget({ run, safety, events }) {
  const max = safety?.limits?.max_requests_per_assessment;
  // Correlate to THIS run's assessment via assessment_id — never just the newest
  // assessment_ended event, and never a stale value.
  const ended =
    run.assessment_id &&
    events.find(
      (e) => e.event_type === "assessment_ended" && e.details && e.details.assessment_id === run.assessment_id,
    );
  const used = ended?.details?.requests_used;

  if (typeof used !== "number" || typeof max !== "number") {
    return (
      <div className="ov-budget">
        <span className="ov-budget__label">Request budget <span className="muted">· audit-derived</span></span>
        <span className="ov-budget__unavail">Usage unavailable</span>
      </div>
    );
  }
  const pct = Math.max(0, Math.min(100, (used / max) * 100));
  return (
    <div className="ov-budget">
      <span className="ov-budget__label">Request budget <span className="muted">· audit-derived</span></span>
      <div className="ov-budget__bar" role="img" aria-label={`${used} of ${max} requests used`}>
        <span className="ov-budget__fill" style={{ width: `${pct}%` }} />
      </div>
      <span className="ov-budget__num">{used} / {max}</span>
    </div>
  );
}

function FindingsSummary({ report }) {
  const s = report.summary || {};
  const confirmed = s.confirmed ?? 0;
  const potential = s.potential ?? 0;
  const candidates = report.reconnaissance?.candidates?.length ?? 0;
  const verified = report.verification_performed === true;
  const results = (verified && report.verification?.results) || [];

  // Count verification-RESULT statuses (NOT findings) — secondary breakdown.
  const byStatus = results.reduce((acc, r) => {
    acc[r.status] = (acc[r.status] || 0) + 1;
    return acc;
  }, {});

  return (
    <>
      <div className="ov-findrow">
        <div className="ov-find ov-find--confirmed">
          <span className="ov-find__n">{confirmed}</span>
          <span className="ov-find__l">Confirmed</span>
        </div>
        <div className="ov-find ov-find--potential">
          <span className="ov-find__n">{potential}</span>
          <span className="ov-find__l">Potential</span>
        </div>
        <div className="ov-find ov-find--cand">
          <span className="ov-find__n">{candidates}</span>
          <span className="ov-find__l">Candidates</span>
          <span className="ov-find__tag">discovered, not verified</span>
        </div>
      </div>

      {confirmed === 0 && potential === 0 && verified && (
        <p className="ov-hint muted">No verified findings. An empty findings list does not mean the target is secure.</p>
      )}
      {!verified && (
        <p className="ov-hint muted">
          Verification was not performed for this run; the items above are discovered candidates only.
        </p>
      )}

      {verified && results.length > 0 && (
        <div className="ov-verif">
          <span className="ov-verif__label muted">Verification outcomes</span>
          <ul className="ov-verif__list">
            {["confirmed", "inconclusive", "not_reproduced", "verification_failed"]
              .filter((k) => byStatus[k])
              .map((k) => (
                <li key={k}>
                  <code>{k}</code> {byStatus[k]}
                </li>
              ))}
          </ul>
        </div>
      )}
    </>
  );
}
