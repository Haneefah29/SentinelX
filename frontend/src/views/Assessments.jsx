// Assessments view. Assessment initiation, mode selection and run/stage
// rendering are the original AssessmentPanel behaviour, unchanged. The Stop /
// Reset (kill switch) controls now live in the command bar (reachable on every
// route); the Start button's disabled-while-stopped gating is preserved here.
import { useState } from "react";
import { useOutletContext } from "react-router-dom";
import { api, STAGES } from "../lib/api";

export default function Assessments() {
  const { selected, run, safety, refresh } = useOutletContext();
  const [error, setError] = useState(null);
  const [reconOnly, setReconOnly] = useState(true); // safe default: operator opts in to a full run
  const running = run && run.status === "running";
  const stopped = safety && safety.kill_switch && safety.kill_switch.active;

  async function start() {
    setError(null);
    try {
      await api("/api/assessments", {
        method: "POST",
        body: JSON.stringify({ target_id: selected, mode: reconOnly ? "recon_only" : "full" }),
      });
      refresh();
    } catch (err) {
      setError(err.message);
    }
  }

  const stageIndex = run ? STAGES.indexOf(run.stage) : -1;

  return (
    <div className="view__inner">
      <header className="view__head">
        <h2 className="view__title">Assessments</h2>
        <p className="view__subtitle muted">
          Start a controlled assessment of the selected target. Reconnaissance-only sends no tests and makes no
          AI call; full mode calls Claude (and may incur API cost) only when a key is configured.
        </p>
      </header>

      <div className="stack">
        <section className="panel">
          <h3 className="panel__title">Run an assessment</h3>
          <label className="choice">
            <input
              type="checkbox"
              checked={reconOnly}
              disabled={running}
              onChange={(e) => setReconOnly(e.target.checked)}
            />
            <span>Reconnaissance only (no tests sent, no AI call)</span>
          </label>
          <div className="actions">
            <button className="primary" disabled={!selected || running || stopped} onClick={start}>
              {reconOnly ? "Start reconnaissance" : "Start full assessment"}
            </button>
          </div>
          {!selected && <p className="muted empty">Select a target in Targets &amp; Scope first.</p>}
          {stopped && (
            <p className="warning">
              The kill switch is active — new assessments are blocked until it is reset from the command bar.
            </p>
          )}
          {error && <p className="error">{error}</p>}
        </section>

        <section className="panel">
          <h3 className="panel__title">Current run</h3>
          {run ? (
            <>
              <p>
                Status: <strong className={`state state--${run.status}`}>{run.status}</strong>
                {run.mode === "recon_only" && <span className="badge badge--recon">recon only</span>}
                {run.reason && <span className="muted"> ({run.reason})</span>}
              </p>
              <ol className="stages">
                {STAGES.map((stage, i) => (
                  <li
                    key={stage}
                    className={
                      i < stageIndex || (i === stageIndex && run.status !== "running")
                        ? "done"
                        : i === stageIndex
                          ? "active"
                          : ""
                    }
                  >
                    {stage}
                  </li>
                ))}
              </ol>
              <p className="muted">
                {Object.entries(run.counts || {})
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(" · ") || "No counts yet"}
              </p>
            </>
          ) : (
            <p className="muted empty">No assessment yet.</p>
          )}
        </section>
      </div>
    </div>
  );
}
