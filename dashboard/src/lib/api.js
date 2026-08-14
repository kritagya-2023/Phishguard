/**
 * Backend client.
 *
 * Kept separate from components so a failed fetch produces a value the UI can
 * render rather than an exception mid-render. Every call is bounded by a
 * timeout: a hung backend should show a stale-data notice, not a spinner that
 * never resolves.
 */

const DEFAULT_BASE = "http://localhost:8000";
const TIMEOUT_MS = 5000;

export function backendUrl() {
  return localStorage.getItem("phishguard.backend") || DEFAULT_BASE;
}

export function setBackendUrl(url) {
  localStorage.setItem("phishguard.backend", url.replace(/\/+$/, ""));
}

async function getJSON(path) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(`${backendUrl()}${path}`, {
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`${response.status} ${response.statusText}`);
    }
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

/** Scan history. `limit` is capped by the backend at 1000. */
export function fetchHistory(limit = 500) {
  return getJSON(`/history?limit=${limit}`);
}

export function fetchHealth() {
  return getJSON("/health");
}

/**
 * Load everything the console needs in one round trip pair.
 *
 * Health is allowed to fail independently: telemetry is useful but the console
 * is still usable without it, so one flaky endpoint should not blank the page.
 */
export async function loadConsole(limit = 500) {
  const [history, health] = await Promise.allSettled([
    fetchHistory(limit),
    fetchHealth(),
  ]);

  if (history.status === "rejected") {
    throw history.reason;
  }
  return {
    verdicts: history.value.results || [],
    health: health.status === "fulfilled" ? health.value : null,
  };
}
