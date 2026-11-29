// SentinelX product landing page. Standalone (outside the console Shell): it
// mounts no pollers, makes no backend requests, and renders with the backend
// offline. Content is deliberately accurate — it distinguishes implemented /
// tested capabilities from what has been demonstrated live, and never presents
// reconnaissance candidates as verified vulnerabilities or invents metrics,
// customers or certifications.
import { useState } from "react";
import { Link } from "react-router-dom";
import "./landing.css";

/* ------------------------------------------------------------------ data */

const STEPS = [
  {
    n: "01",
    title: "Reconnaissance",
    body: "Discover pages, GET forms and script-referenced API paths within the authorised target and path scope.",
  },
  {
    n: "02",
    title: "AI-assisted selection",
    body: "A single model call proposes which discovered candidates are worth verifying. Its output is treated as an untrusted proposal.",
  },
  {
    n: "03",
    title: "Deterministic safety validation",
    body: "Code — not the model — enforces target scope, allowed methods, endpoint policy and request budgets on every proposal.",
  },
  {
    n: "04",
    title: "Controlled verification",
    body: "Bounded, inert checks run only where policy permits, through a DNS-pinned, loopback-restricted HTTP client.",
  },
  {
    n: "05",
    title: "Evidence-based reporting",
    body: "Findings carry evidence, confidence, severity and explicit limitations — with candidates kept distinct from verified results.",
  },
];

// Honest maturity tags: what is live-demonstrated vs. implemented & tested.
const CAPABILITIES = [
  { title: "Authorised target registration & scope", body: "Only operator-allowlisted hosts and ports can be registered, and only after explicit authorisation.", tag: "core" },
  { title: "Automated reconnaissance", body: "Bounded, same-origin discovery of links, GET forms and script API paths.", tag: "live" },
  { title: "Candidate discovery", body: "Query-parameter inputs are surfaced as candidates, each classified against endpoint policy.", tag: "live" },
  { title: "AI-assisted candidate selection", body: "One model call per assessment selects candidate ids; deterministic code validates everything it proposes.", tag: "tested" },
  { title: "Bounded SQL error verification", body: "An exact-allowlist, q-only check reports a POTENTIAL error-based signal — never a confirmed SQL injection.", tag: "tested" },
  { title: "Reflected-input verification", body: "Detects unencoded input reflection in HTML. Reported as reflection, never as confirmed XSS.", tag: "tested" },
  { title: "Evidence capture & reporting", body: "Requests, responses, hashes and bounded redacted excerpts, assembled into an honest report.", tag: "core" },
  { title: "Audit logging & kill switch", body: "Every decision is audited (fail-closed); a process-wide kill switch halts all activity on demand.", tag: "core" },
];

const SAFETY = [
  { title: "Authorised targets & explicit scope", body: "Assessments run only against a registered target the operator confirmed they are authorised to test." },
  { title: "Deterministic policy enforcement", body: "A central policy engine authorises every action in code; AI output can never widen scope or grant permissions." },
  { title: "Restricted methods & endpoint allowlists", body: "GET/HEAD by default; sensitive and state-changing endpoints are refused; verification targets an exact read-only allowlist." },
  { title: "Bounded request budgets", body: "Per-assessment request counts, timeouts, response-size caps and concurrency limits are enforced by code." },
  { title: "Kill-switch protection", body: "A process-wide emergency stop cancels in-flight work and blocks new assessments until an audited reset." },
  { title: "Auditable activity", body: "An append-only, redacted audit trail records decisions, requests and outcomes; a failed audit write halts work." },
  { title: "Candidates ≠ vulnerabilities", body: "Discovered inputs are labelled as candidates, not verified vulnerabilities; an empty findings list never implies security." },
];

const TAG_LABEL = {
  live: "Live-demonstrated",
  tested: "Implemented · tested",
  core: "Core control",
};

/* -------------------------------------------------------------- visuals */

// Original workflow pipeline (no screenshots, no fabricated output).
function WorkflowDiagram() {
  const nodes = ["Recon", "AI proposes", "Policy decides", "Verify", "Report"];
  return (
    <svg className="wf" viewBox="0 0 680 150" role="img"
         aria-label="SentinelX workflow: reconnaissance, AI proposal, deterministic policy decision, controlled verification, reporting.">
      <defs>
        <marker id="wf-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0 0L10 5L0 10z" fill="var(--accent)" />
        </marker>
      </defs>
      {nodes.map((label, i) => {
        const x = 20 + i * 132;
        const gate = i === 2;
        return (
          <g key={label}>
            {i < nodes.length - 1 && (
              <line x1={x + 104} y1="60" x2={x + 128} y2="60" stroke="var(--accent)" strokeWidth="2" markerEnd="url(#wf-arrow)" />
            )}
            <rect x={x} y="34" width="104" height="52" rx="10"
                  fill={gate ? "var(--accent-weak)" : "var(--surface-2)"}
                  stroke={gate ? "var(--accent)" : "var(--border)"} strokeWidth="1.4" />
            <text x={x + 52} y="64" textAnchor="middle" className={`wf__t ${gate ? "wf__t--gate" : ""}`}>{label}</text>
            <text x={x + 52} y="104" textAnchor="middle" className="wf__n">{`0${i + 1}`}</text>
          </g>
        );
      })}
      <text x="340" y="22" textAnchor="middle" className="wf__cap">The AI proposes — deterministic policy decides — tools execute</text>
    </svg>
  );
}

// Simplified, accurate architecture block diagram (no invented components).
function ArchitectureDiagram() {
  return (
    <svg className="arch" viewBox="0 0 720 300" role="img"
         aria-label="SentinelX architecture: the React console calls the FastAPI backend; every action passes the policy engine and is audited; the agent layer treats AI output as untrusted proposals; the SafeHttpClient is the only, DNS-pinned, loopback-restricted path to the target.">
      <defs>
        <marker id="ar-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0 0L10 5L0 10z" fill="var(--text-3)" />
        </marker>
      </defs>
      {[
        { x: 20, y: 120, w: 130, h: 60, t: "React console", s: "frontend" },
        { x: 190, y: 120, w: 130, h: 60, t: "FastAPI backend", s: "API" },
        { x: 360, y: 120, w: 150, h: 60, t: "Policy engine", s: "kill-switch first" },
        { x: 550, y: 120, w: 150, h: 60, t: "SafeHttpClient", s: "DNS-pinned · loopback" },
        { x: 360, y: 24, w: 150, h: 56, t: "Agent layer", s: "AI = untrusted proposal" },
        { x: 360, y: 220, w: 150, h: 56, t: "Audit log", s: "append-only · fail-closed" },
        { x: 550, y: 24, w: 150, h: 56, t: "Verification engine", s: "evidence → findings" },
      ].map((b) => (
        <g key={b.t}>
          <rect x={b.x} y={b.y} width={b.w} height={b.h} rx="10" fill="var(--surface-2)" stroke="var(--border)" strokeWidth="1.3" />
          <text x={b.x + b.w / 2} y={b.y + b.h / 2 - 3} textAnchor="middle" className="arch__t">{b.t}</text>
          <text x={b.x + b.w / 2} y={b.y + b.h / 2 + 15} textAnchor="middle" className="arch__s">{b.s}</text>
        </g>
      ))}
      {/* flows */}
      <line x1="150" y1="150" x2="188" y2="150" stroke="var(--text-3)" strokeWidth="1.6" markerEnd="url(#ar-arrow)" />
      <line x1="320" y1="150" x2="358" y2="150" stroke="var(--text-3)" strokeWidth="1.6" markerEnd="url(#ar-arrow)" />
      <line x1="510" y1="150" x2="548" y2="150" stroke="var(--text-3)" strokeWidth="1.6" markerEnd="url(#ar-arrow)" />
      <line x1="625" y1="150" x2="625" y2="190" stroke="var(--text-3)" strokeWidth="1.6" strokeDasharray="4 3" />
      <text x="690" y="165" className="arch__s">target</text>
      <line x1="435" y1="120" x2="435" y2="82" stroke="var(--text-3)" strokeWidth="1.6" markerEnd="url(#ar-arrow)" />
      <line x1="435" y1="180" x2="435" y2="218" stroke="var(--text-3)" strokeWidth="1.6" markerEnd="url(#ar-arrow)" />
      <line x1="625" y1="120" x2="625" y2="82" stroke="var(--text-3)" strokeWidth="1.6" markerEnd="url(#ar-arrow)" />
    </svg>
  );
}

/* ----------------------------------------------------------------- page */

export default function Landing() {
  const [navOpen, setNavOpen] = useState(false);
  const close = () => setNavOpen(false);

  return (
    <div className="lp">
      {/* A. Navigation */}
      <header className="lp-nav">
        <a href="#top" className="lp-nav__brand" onClick={close}>
          <span className="brand">Sentinel<span className="brand__x">X</span></span>
        </a>
        <button className="lp-nav__toggle" aria-expanded={navOpen} aria-label="Toggle menu"
                onClick={() => setNavOpen((v) => !v)}>≡</button>
        <nav className={`lp-nav__links ${navOpen ? "is-open" : ""}`} aria-label="Sections">
          <a href="#product" onClick={close}>Product</a>
          <a href="#capabilities" onClick={close}>Capabilities</a>
          <a href="#how" onClick={close}>How it works</a>
          <a href="#safety" onClick={close}>Safety</a>
          <Link to="/overview" className="btn btn--primary" onClick={close}>Enter Security Console</Link>
        </nav>
      </header>

      {/* B. Hero */}
      <section className="lp-hero" id="top">
        <div className="lp-hero__text">
          <p className="lp-eyebrow">AI-assisted web application security assessment</p>
          <h1 className="lp-hero__title">
            Detect intelligently.<br />Verify securely.<br /><span className="accent">Report confidently.</span>
          </h1>
          <p className="lp-hero__lead">
            SentinelX is an AI-assisted web application security assessment platform designed to discover potential
            attack surfaces, evaluate eligible candidates and support controlled, evidence-based security
            verification.
          </p>
          <div className="lp-hero__cta">
            <Link to="/overview" className="btn btn--primary btn--lg">Enter Security Console</Link>
            <a href="#how" className="btn btn--ghost btn--lg">How it works →</a>
          </div>
          <p className="lp-note">
            <strong>Live-demonstrated:</strong> reconnaissance (one completed recon-only assessment).
            AI-assisted selection and verification are <strong>implemented and tested</strong> — not yet run
            against a live target.
          </p>
        </div>
        <div className="lp-hero__visual" aria-hidden="false">
          <WorkflowDiagram />
        </div>
      </section>

      {/* C. The problem */}
      <section className="lp-section" id="product">
        <h2 className="lp-h2">Automated security testing needs guardrails</h2>
        <p className="lp-prose">
          A scanner that explores freely can drift out of scope, hammer unintended systems, or report reflections as
          proof of exploitation. Responsible assessment needs the opposite: explicit authorisation, enforced scope,
          independent verification and evidence you can check. SentinelX is built around that discipline — intelligent
          automation kept inside deterministic safety boundaries.
        </p>
      </section>

      {/* D + G. How it works + architecture */}
      <section className="lp-section lp-section--alt" id="how">
        <h2 className="lp-h2">How SentinelX works</h2>
        <p className="lp-prose lp-prose--center">
          The agent proposes; deterministic policy decides; controlled tools execute; independent checks establish
          whether a finding is credible.
        </p>
        <ol className="lp-steps">
          {STEPS.map((s) => (
            <li key={s.n} className="lp-step">
              <span className="lp-step__n">{s.n}</span>
              <h3 className="lp-step__t">{s.title}</h3>
              <p className="lp-step__b">{s.body}</p>
            </li>
          ))}
        </ol>

        <div className="lp-arch">
          <h3 className="lp-h3">Architecture at a glance</h3>
          <div className="lp-arch__canvas">
            <ArchitectureDiagram />
          </div>
          <p className="lp-caption muted">
            The SafeHttpClient is the single network path to a target: DNS-pinned, destination-allowlisted (loopback
            by default), TLS-verified and budgeted. The agent layer never receives that client, the registry, the
            kill switch or the audit log.
          </p>
        </div>
      </section>

      {/* E. Capabilities */}
      <section className="lp-section" id="capabilities">
        <h2 className="lp-h2">Core capabilities</h2>
        <p className="lp-legend">
          <span className="tag tag--live">Live-demonstrated</span>
          <span className="tag tag--tested">Implemented · tested</span>
          <span className="tag tag--core">Core control</span>
        </p>
        <div className="lp-grid">
          {CAPABILITIES.map((c) => (
            <article key={c.title} className="lp-card">
              <span className={`tag tag--${c.tag}`}>{TAG_LABEL[c.tag]}</span>
              <h3 className="lp-card__t">{c.title}</h3>
              <p className="lp-card__b">{c.body}</p>
            </article>
          ))}
        </div>
      </section>

      {/* F. Safety by design */}
      <section className="lp-safety" id="safety">
        <div className="lp-safety__head">
          <h2 className="lp-h2">Safety by design</h2>
          <p className="lp-prose">
            Security is enforced in application code, not merely requested of the model. Every safety-relevant
            decision is deterministic, bounded and auditable.
          </p>
        </div>
        <div className="lp-grid lp-grid--safety">
          {SAFETY.map((s) => (
            <article key={s.title} className="lp-card lp-card--safety">
              <h3 className="lp-card__t">{s.title}</h3>
              <p className="lp-card__b">{s.body}</p>
            </article>
          ))}
        </div>
      </section>

      {/* H. Final CTA */}
      <section className="lp-cta">
        <h2 className="lp-cta__title">Open the security console</h2>
        <p className="lp-prose lp-prose--center">
          Register an authorised local target, run a controlled assessment and review evidence-backed results.
        </p>
        <Link to="/overview" className="btn btn--primary btn--lg">Enter Security Console</Link>
      </section>

      <footer className="lp-foot">
        <span className="brand">Sentinel<span className="brand__x">X</span></span>
        <span className="muted">Detect intelligently. Verify securely. Report confidently.</span>
        <span className="muted lp-foot__meta">For authorised, local testing only.</span>
      </footer>
    </div>
  );
}
