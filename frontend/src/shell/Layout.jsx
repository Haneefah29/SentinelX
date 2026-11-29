// Application shell: persistent sidebar + top command bar + routed content.
// Responsive: on desktop the sidebar is fixed; on tablet/mobile it becomes a
// drawer toggled from the command bar, with a scrim to dismiss it.
import { useState } from "react";
import { Sidebar } from "./Sidebar";
import { CommandBar } from "./CommandBar";

export function Layout({ health, safety, run, safetyAct, safetyError, children }) {
  const [navOpen, setNavOpen] = useState(false);

  return (
    <div className={`shell ${navOpen ? "shell--nav-open" : ""}`}>
      <Sidebar onNavigate={() => setNavOpen(false)} />
      <div className="shell__body">
        <CommandBar
          health={health}
          safety={safety}
          run={run}
          safetyAct={safetyAct}
          safetyError={safetyError}
          navOpen={navOpen}
          onToggleNav={() => setNavOpen((v) => !v)}
        />
        <main className="view" role="main">
          {children}
        </main>
      </div>
      {navOpen && (
        <button className="shell__scrim" aria-label="Close navigation" onClick={() => setNavOpen(false)} />
      )}
    </div>
  );
}
