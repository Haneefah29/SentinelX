// Targets & Scope view. The registration logic, payload, authorization gating
// and listing are the original TargetPanel behaviour, unchanged.
import { useState } from "react";
import { useOutletContext } from "react-router-dom";
import { api } from "../lib/api";

export default function Targets() {
  const { targets, selected, setSelected, onRegistered } = useOutletContext();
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
    <div className="view__inner">
      <header className="view__head">
        <h2 className="view__title">Targets &amp; Scope</h2>
        <p className="view__subtitle muted">
          Register an authorised local target. Only operator-allowlisted hosts and ports can be registered.
        </p>
      </header>

      <div className="stack">
        <section className="panel">
          <h3 className="panel__title">Registered targets</h3>
          {targets.length > 0 ? (
            <ul className="list">
              {targets.map((t) => (
                <li key={t.id}>
                  <label className="choice">
                    <input
                      type="radio"
                      name="target"
                      checked={selected === t.id}
                      onChange={() => setSelected(t.id)}
                    />
                    <span>{t.name}</span>
                    <code>{t.base_url}</code>
                  </label>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted empty">No targets registered yet.</p>
          )}
        </section>

        <section className="panel">
          <h3 className="panel__title">Register a target</h3>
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
              <input
                type="checkbox"
                checked={authorised}
                onChange={(e) => setAuthorised(e.target.checked)}
              />
              <span>I confirm I am authorised to test this target.</span>
            </label>
            <button type="submit" disabled={!authorised}>
              Register target
            </button>
          </form>
          {error && <p className="error">{error}</p>}
        </section>
      </div>
    </div>
  );
}
