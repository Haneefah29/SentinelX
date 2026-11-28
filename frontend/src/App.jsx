import { useCallback, useEffect, useState } from "react";

// All rendering uses React text nodes (auto-escaped). Target-derived strings
// (paths, excerpts) are never inserted as HTML.

const HEALTH_POLL_MS = 10000;
const RUN_POLL_MS = 1500;
const AUDIT_POLL_MS = 3000;
const STAGES = ["recon", "selecting", "validating", "verifying", "reporting"];

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = body && body.detail;
    const message = (detail && (detail.message || detail.code)) || (typeof detail === "string" ? detail : null);
    throw new Error(message || `HTTP ${response.status}`);
  }
  return body;
}

function usePoll(fn, intervalMs, deps = []) {
  useEffect(() => {
    let cancelled = false;
    const tick = () => !cancelled && fn().catch(() => {});
    tick();
    const timer = setInterval(tick, intervalMs);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
}

function BackendStatus() {
  const [state, setState] = useState({ status: "checking", data: null, error: null });
  usePoll(
    async () => {
      try {
        setState({ status: "online", data: await api("/api/health"), error: null });
      } catch (err) {
        setState({ status: "offline", data: null, error: err.message });
      }
    },
    HEALTH_POLL_MS,
  );
  const labels = { checking: "Checking backend…", online: "Backend online", offline: "Backend offline" };
  return (
    <div className={`status status--${state.status}`}>
      <span className="status__dot" aria-hidden="true" />
      <span className="status__label">{labels[state.status]}</span>
      {state.data && <span className="status__meta">v{state.data.version} · {state.data.environment}</span>}
      {state.error && <span className="status__meta">{state.error}</span>}
    </div>
  );
}

function TargetPanel({ targets, selected, onSelect, onRegistered }) {
  const [name, setName] = useState("OWASP Juice Shop (local)");
  const [baseUrl, setBaseUrl] = useState("http://127.0.0.1:3000/");
  const [authorised, setAuthorised] = useState(false);
  const [error, setError] = useState(null);

  async function register(event) {
    event.preventDefault();
    setError(null);
    try {
      const target = await api("/api/targets", {
        method: "POST",
        body: JSON.stringify({ name, base_url: baseUrl, authorisation_confirmed: authorised }),
      });
      setAuthorised(false);
      onRegistered(target);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <section className="panel">
      <h2 className="panel__title">Target &amp; Scope</h2>
      {targets.length > 0 && (
        <ul className="list">
          {targets.map((t) => (
            <li key={t.id}>
              <label className="choice">
                <input type="radio" name="target" checked={selected === t.id} onChange={() => onSelect(t.id)} />
                <span>{t.name}</span>
                <code>{t.base_url}</code>
              </label>
            </li>
          ))}
        </ul>
      )}
      <form className="form" onSubmit={register}>
        <label>
          Name
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={100} />
        </label>
        <label>
          Base URL
          <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} maxLength={2048} />
        </label>
        <label className="choice">
          <input type="checkbox" checked={authorised} onChange={(e) => setAuthorised(e.target.checked)} />
          <span>I confirm I am authorised to test this target.</span>
        </label>
        <button type="submit" disabled={!authorised}>Register target</button>
      </form>
      {error && <p className="error">{error}</p>}
    </section>
  );
}

function AssessmentPanel({ selected, run, safety, onChanged }) {
  const [error, setError] = useState(null);
  const [reconOnly, setReconOnly] = useState(true); // safe default: operator opts in to a full run
  const running = run && run.status === "running";
  const stopped = safety && safety.kill_switch && safety.kill_switch.active;

  async function act(path, body) {
    setError(null);
    try {
      await api(path, { method: "POST", body: JSON.stringify(body) });
      onChanged();
    } catch (err) {
      setError(err.message);
    }
  }

  const stageIndex = run ? STAGES.indexOf(run.stage) : -1;
  return (
    <section className="panel">
      <h2 className="panel__title">Assessment</h2>
      <label className="choice">
        <input type="checkbox" checked={reconOnly} disabled={running} onChange={(e) => setReconOnly(e.target.checked)} />
        <span>Reconnaissance only (no tests sent, no AI call)</span>
      </label>
      <div className="actions">
        <button
          disabled={!selected || running || stopped}
          onClick={() => act("/api/assessments", { target_id: selected, mode: reconOnly ? "recon_only" : "full" })}
        >
          {reconOnly ? "Start reconnaissance" : "Start full assessment"}
        </button>
        <button className="danger" disabled={stopped} onClick={() => act("/api/safety/kill-switch", { reason: "Stopped from the dashboard" })}>
          Stop (kill switch)
        </button>
        {stopped && !running && (
          <button onClick={() => act("/api/safety/kill-switch/reset", { reason: "Reset from the dashboard after review" })}>
            Reset emergency stop
          </button>
        )}
      </div>
      {stopped && <p className="warning">Kill switch active: {safety.kill_switch.reason}</p>}
      {run ? (
        <>
          <p>
            Status: <strong className={`state state--${run.status}`}>{run.status}</strong>
            {run.mode === "recon_only" && <span className="badge badge--recon"> recon only</span>}
            {run.reason && <span className="muted"> ({run.reason})</span>}
          </p>
          <ol className="stages">
            {STAGES.map((stage, i) => (
              <li key={stage} className={i < stageIndex || (i === stageIndex && run.status !== "running") ? "done" : i === stageIndex ? "active" : ""}>
                {stage}
              </li>
            ))}
          </ol>
          <p className="muted">
            {Object.entries(run.counts || {}).map(([k, v]) => `${k}: ${v}`).join(" · ") || "No counts yet"}
          </p>
        </>
      ) : (
        <p className="muted">No assessment yet.</p>
      )}
      {error && <p className="error">{error}</p>}
    </section>
  );
}

function Evidence({ item }) {
  return (
    <li className="evidence">
      <div>
        <code>{item.request}</code> → {item.status_code ?? "no response"} ({item.content_type || "unknown type"})
      </div>
      <div className="muted">
        reflected: {String(item.reflected)} · unencoded: {String(item.reflected_unencoded)} · sha256: {item.body_sha256 ? item.body_sha256.slice(0, 16) + "…" : "n/a"}
      </div>
      {item.excerpt && <pre>{item.excerpt}</pre>}
    </li>
  );
}

function FindingsPanel({ report }) {
  if (!report) {
    return (
      <section className="panel panel--wide">
        <h2 className="panel__title">Findings</h2>
        <p className="muted">The report appears here when an assessment finishes.</p>
      </section>
    );
  }
  const s = report.summary || {};
  const reconOnly = report.mode === "recon_only";
  return (
    <section className="panel panel--wide">
      <h2 className="panel__title">
        Findings {reconOnly && <span className="badge badge--recon">recon only</span>}
      </h2>
      {report.verification_performed === false && (
        <p className="warning">
          {reconOnly ? "Reconnaissance-only run — " : ""}No verification was performed. The inputs below are
          <strong> discovered candidates, not verified vulnerabilities</strong>; an empty findings list here does
          not mean the target is secure.
        </p>
      )}
      <p>
        Mode: <code>{report.mode ?? "full"}</code> · Verification:{" "}
        <strong>{report.verification_performed ? "performed" : "not performed"}</strong> · Confirmed:{" "}
        <strong>{s.confirmed ?? 0}</strong> · Potential: <strong>{s.potential ?? 0}</strong> · Verifications:{" "}
        <strong>{s.verifications ?? 0}</strong> · AI selection: <code>{report.ai_selection?.outcome ?? "n/a"}</code>
        {report.duration_seconds != null && <span className="muted"> · {report.duration_seconds}s</span>}
      </p>
      {reconOnly && report.reconnaissance && (
        <details open>
          <summary>Discovered inputs ({report.reconnaissance.candidates.length})</summary>
          <ul className="list">
            {report.reconnaissance.candidates.map((c) => (
              <li key={c.id}>
                <code>{c.url}</code> · params <code>{(c.parameters || []).join(", ")}</code> · {c.source}
                {c.eligible && <span className="muted"> · eligible</span>}
              </li>
            ))}
          </ul>
        </details>
      )}
      {(report.findings || []).map((f) => (
        <article key={f.id} className="finding">
          <h3>
            <span className={`badge badge--${f.status}`}>{f.status}</span> {f.title}
          </h3>
          <p className="muted">
            severity {f.severity} · confidence {f.confidence} · {f.affected_input.method}{" "}
            <code>{f.affected_input.url}</code> · parameter <code>{f.affected_input.parameter}</code>
          </p>
          <p>{f.description}</p>
          <p className="muted">Remediation: {f.remediation}</p>
          <ul className="list">{f.evidence.map((e) => <Evidence key={e.id} item={e} />)}</ul>
        </article>
      ))}
      {report.findings && report.findings.length === 0 && !reconOnly && (
        <p className="muted">No findings were verified.</p>
      )}
      <details>
        <summary>Limitations</summary>
        <ul>{(report.limitations || []).map((l) => <li key={l}>{l}</li>)}</ul>
      </details>
    </section>
  );
}

function AuditPanel({ events }) {
  return (
    <section className="panel panel--wide">
      <h2 className="panel__title">Audit Trail (latest)</h2>
      <ul className="audit">
        {events.map((e) => (
          <li key={e.id}>
            <span className="muted">{e.timestamp.slice(11, 19)}</span> <code>{e.event_type}</code>
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function App() {
  const [targets, setTargets] = useState([]);
  const [selected, setSelected] = useState(null);
  const [run, setRun] = useState(null);
  const [report, setReport] = useState(null);
  const [safety, setSafety] = useState(null);
  const [events, setEvents] = useState([]);

  const loadTargets = useCallback(async () => {
    const list = await api("/api/targets");
    setTargets(list);
    setSelected((current) => current || (list[0] && list[0].id) || null);
  }, []);

  const refresh = useCallback(async () => {
    setSafety(await api("/api/safety/status"));
    const current = (await api("/api/assessments/current")).run;
    setRun(current);
    if (current && current.status !== "running") {
      setReport(await api(`/api/assessments/${current.run_id}/report`));
    } else if (current) {
      setReport(null);
    }
  }, []);

  usePoll(loadTargets, 10000);
  usePoll(refresh, RUN_POLL_MS);
  usePoll(async () => setEvents((await api("/api/audit?limit=15")).slice().reverse()), AUDIT_POLL_MS);

  return (
    <div className="app">
      <header className="header">
        <div>
          <h1 className="brand">
            Sentinel<span className="brand__x">X</span>
          </h1>
          <p className="tagline">Detect intelligently. Verify securely. Report confidently.</p>
        </div>
        <BackendStatus />
      </header>
      <main className="grid">
        <TargetPanel
          targets={targets}
          selected={selected}
          onSelect={setSelected}
          onRegistered={(t) => {
            setSelected(t.id);
            loadTargets();
          }}
        />
        <AssessmentPanel selected={selected} run={run} safety={safety} onChanged={refresh} />
        <FindingsPanel report={report} />
        <AuditPanel events={events} />
      </main>
    </div>
  );
}
