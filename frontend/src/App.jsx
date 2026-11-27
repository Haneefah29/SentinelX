import { useEffect, useState } from "react";

const HEALTH_POLL_MS = 10000;

// Asks the backend whether it is alive. Returns the parsed JSON on success
// and throws on any failure (network error, non-200 status).
async function fetchHealth() {
  const response = await fetch("/api/health");
  if (!response.ok) {
    throw new Error(`Backend returned HTTP ${response.status}`);
  }
  return response.json();
}

function BackendStatus() {
  // "checking" -> first request in flight; "online" / "offline" afterwards.
  const [state, setState] = useState({ status: "checking", data: null, error: null });

  useEffect(() => {
    let cancelled = false;

    async function check() {
      try {
        const data = await fetchHealth();
        if (!cancelled) setState({ status: "online", data, error: null });
      } catch (err) {
        if (!cancelled) setState({ status: "offline", data: null, error: err.message });
      }
    }

    check();
    const timer = setInterval(check, HEALTH_POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  const labels = { checking: "Checking backend…", online: "Backend online", offline: "Backend offline" };

  return (
    <div className={`status status--${state.status}`}>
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

// Placeholder panels for the parts of the dashboard later milestones fill in.
const PANELS = [
  { title: "Target & Scope", text: "Register an authorised target and its allowed hosts." },
  { title: "Assessment", text: "Start, monitor and stop assessments." },
  { title: "Findings", text: "Verified, potential and inconclusive results." },
  { title: "Audit Trail", text: "Every decision, tool call and policy check." },
];

export default function App() {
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
        {PANELS.map((panel) => (
          <section key={panel.title} className="panel">
            <h2 className="panel__title">{panel.title}</h2>
            <p className="panel__text">{panel.text}</p>
            <span className="panel__badge">Coming soon</span>
          </section>
        ))}
      </main>
    </div>
  );
}
