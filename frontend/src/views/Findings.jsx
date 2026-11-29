// Findings view. This is the original FindingsPanel + Evidence rendering,
// unchanged: the recon-only distinction, the "discovered candidates, not
// verified vulnerabilities" disclaimer, verification_performed, ai_selection
// outcome, finding status/severity/confidence and the limitations all retain
// their exact meaning. No fabricated findings or statistics.
import { useOutletContext } from "react-router-dom";

function Evidence({ item }) {
  return (
    <li className="evidence">
      <div>
        <code>{item.request}</code> → {item.status_code ?? "no response"} ({item.content_type || "unknown type"})
      </div>
      <div className="muted">
        reflected: {String(item.reflected)} · unencoded: {String(item.reflected_unencoded)} · sha256:{" "}
        {item.body_sha256 ? item.body_sha256.slice(0, 16) + "…" : "n/a"}
      </div>
      {item.excerpt && <pre>{item.excerpt}</pre>}
    </li>
  );
}

export default function Findings() {
  const { report } = useOutletContext();

  if (!report) {
    return (
      <div className="view__inner">
        <header className="view__head">
          <h2 className="view__title">Findings</h2>
        </header>
        <section className="panel">
          <p className="muted empty">The report appears here when an assessment finishes.</p>
        </section>
      </div>
    );
  }

  const s = report.summary || {};
  const reconOnly = report.mode === "recon_only";

  return (
    <div className="view__inner">
      <header className="view__head">
        <h2 className="view__title">
          Findings {reconOnly && <span className="badge badge--recon">recon only</span>}
        </h2>
      </header>

      <section className="panel">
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
          <strong>{s.verifications ?? 0}</strong> · AI selection:{" "}
          <code>{report.ai_selection?.outcome ?? "n/a"}</code>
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
            <ul className="list">
              {f.evidence.map((e) => (
                <Evidence key={e.id} item={e} />
              ))}
            </ul>
          </article>
        ))}

        {report.findings && report.findings.length === 0 && !reconOnly && (
          <p className="muted empty">No findings were verified.</p>
        )}

        <details>
          <summary>Limitations</summary>
          <ul>
            {(report.limitations || []).map((l) => (
              <li key={l}>{l}</li>
            ))}
          </ul>
        </details>
      </section>
    </div>
  );
}
