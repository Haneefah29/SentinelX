// SentinelX application root: client-side routing (react-router-dom) around a
// persistent shell. Shared state and polling are lifted here and passed to the
// routed views via the router Outlet context, so every view reads one polled
// source. All API calls, payloads and polling intervals are UNCHANGED from the
// original single-page dashboard; only the layout and navigation are new.
import { useCallback, useState } from "react";
import { BrowserRouter, Routes, Route, Navigate, Outlet, useOutletContext } from "react-router-dom";

import { api, usePoll, HEALTH_POLL_MS, RUN_POLL_MS, AUDIT_POLL_MS, TARGETS_POLL_MS } from "./lib/api";
import Landing from "./landing/Landing";
import { Layout } from "./shell/Layout";
import Overview from "./views/Overview";
import Targets from "./views/Targets";
import Assessments from "./views/Assessments";
import Findings from "./views/Findings";
import Audit from "./views/Audit";
import Settings from "./views/Settings";

// Re-export so views can import it from one place if preferred.
export { useOutletContext };

function Shell() {
  const [targets, setTargets] = useState([]);
  const [targetsLoaded, setTargetsLoaded] = useState(false);
  const [selected, setSelected] = useState(null);
  const [run, setRun] = useState(null);
  const [report, setReport] = useState(null);
  const [safety, setSafety] = useState(null);
  const [events, setEvents] = useState([]);
  const [safetyError, setSafetyError] = useState(null);
  // Lifted health poll (shared by the command bar and the Overview). Same shape,
  // interval and error handling the command bar's BackendStatus used before.
  const [health, setHealth] = useState({ status: "checking", data: null, error: null });
  // Set once the run/safety poll has completed at least once, so views can tell
  // "no data yet (loading)" apart from a genuine empty/null result.
  const [syncedAt, setSyncedAt] = useState(null);

  const loadHealth = useCallback(async () => {
    try {
      setHealth({ status: "online", data: await api("/api/health"), error: null });
    } catch (err) {
      setHealth({ status: "offline", data: null, error: err.message });
    }
  }, []);

  const loadTargets = useCallback(async () => {
    const list = await api("/api/targets");
    setTargets(list);
    setTargetsLoaded(true);
    setSelected((current) => current || (list[0] && list[0].id) || null);
  }, []);

  // Identical to the original refresh(): poll safety + the CURRENT (latest) run;
  // fetch its report only once it is no longer running. /current returns the
  // latest run (running or finished), or null when none exists.
  const refresh = useCallback(async () => {
    setSafety(await api("/api/safety/status"));
    const current = (await api("/api/assessments/current")).run;
    setRun(current);
    if (current && current.status !== "running") {
      setReport(await api(`/api/assessments/${current.run_id}/report`));
    } else if (current) {
      setReport(null);
    }
    setSyncedAt(new Date().toISOString());
  }, []);

  // Kill-switch / reset action, lifted from the original AssessmentPanel so the
  // command bar can reach it on every route. Reason strings are unchanged.
  const safetyAct = useCallback(
    async (path, body) => {
      setSafetyError(null);
      try {
        await api(path, { method: "POST", body: JSON.stringify(body) });
        await refresh();
      } catch (err) {
        setSafetyError(err.message);
      }
    },
    [refresh],
  );

  usePoll(loadHealth, HEALTH_POLL_MS);
  usePoll(loadTargets, TARGETS_POLL_MS);
  usePoll(refresh, RUN_POLL_MS);
  usePoll(async () => setEvents((await api("/api/audit?limit=15")).slice().reverse()), AUDIT_POLL_MS);

  const context = {
    health,
    targets,
    targetsLoaded,
    selected,
    setSelected,
    run,
    report,
    safety,
    events,
    syncedAt,
    refresh,
    onRegistered: (t) => {
      setSelected(t.id);
      loadTargets();
    },
  };

  return (
    <Layout health={health} safety={safety} run={run} safetyAct={safetyAct} safetyError={safetyError}>
      <Outlet context={context} />
    </Layout>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        {/* Product landing page — standalone, OUTSIDE the console Shell, so it
            mounts no pollers and needs no backend. */}
        <Route path="/" element={<Landing />} />

        {/* Security console — the Shell owns the shared state + polling, so the
            pollers now run ONLY on console routes (not on the landing page). */}
        <Route element={<Shell />}>
          <Route path="/overview" element={<Overview />} />
          <Route path="/targets" element={<Targets />} />
          <Route path="/assessments" element={<Assessments />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/audit" element={<Audit />} />
          <Route path="/settings" element={<Settings />} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
