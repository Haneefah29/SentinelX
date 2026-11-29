// Shared API client + polling hook (extracted verbatim from the original App).
// API contracts, payloads and polling intervals are UNCHANGED.
import { useEffect } from "react";

export const HEALTH_POLL_MS = 10000;
export const RUN_POLL_MS = 1500;
export const AUDIT_POLL_MS = 3000;
export const TARGETS_POLL_MS = 10000;
export const STAGES = ["recon", "selecting", "validating", "verifying", "reporting"];

export async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = body && body.detail;
    const message =
      (detail && (detail.message || detail.code)) || (typeof detail === "string" ? detail : null);
    throw new Error(message || `HTTP ${response.status}`);
  }
  return body;
}

export function usePoll(fn, intervalMs, deps = []) {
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
