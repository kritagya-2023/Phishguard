/**
 * PhishGuard extension policy — pure decision logic.
 *
 * Deliberately free of every `chrome.*` API so it can be unit-tested in Node.
 * Same split as the backend: the code that decides whether a user sees a
 * warning is the code that gets tested hardest, and the platform bindings
 * around it stay thin enough to read in one sitting.
 */

// ---------------------------------------------------------------------------
// what is worth scanning
// ---------------------------------------------------------------------------

/** Schemes that can carry a phishing page. Everything else is skipped. */
const SCANNABLE_SCHEMES = new Set(["http:", "https:"]);

/**
 * Hosts that must never leave the machine.
 *
 * Internal hostnames are frequently confidential on their own — company
 * intranet names, staging servers, customer subdomains. Scanning them would
 * leak infrastructure to the backend while providing near-zero value, since
 * phishing does not live on 192.168.x.x.
 */
const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /^127\./,
  /^10\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./,           // link-local
  /^\[?::1\]?$/,           // IPv6 loopback
  /^\[?f[cd][0-9a-f]{2}:/i, // IPv6 unique-local
  /\.local$/i,
  /\.internal$/i,
  /\.localhost$/i,
];

export function isPrivateHost(hostname) {
  if (!hostname) return true;
  return PRIVATE_HOST_PATTERNS.some((re) => re.test(hostname));
}

/**
 * Decide whether a URL should be sent to the backend at all.
 * Returns `{ scan, reason }` — the reason is surfaced in the popup so the
 * user can see *why* a page was not checked rather than guessing.
 */
export function shouldScan(rawUrl, settings = {}) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { scan: false, reason: "unparseable" };
  }

  if (!SCANNABLE_SCHEMES.has(url.protocol)) {
    return { scan: false, reason: `scheme ${url.protocol} not scannable` };
  }
  if (isPrivateHost(url.hostname)) {
    return { scan: false, reason: "private or local host (never sent)" };
  }

  const userAllowlist = settings.allowlist || [];
  if (userAllowlist.some((d) => url.hostname === d || url.hostname.endsWith("." + d))) {
    return { scan: false, reason: "on your allowlist" };
  }
  if (settings.paused) {
    return { scan: false, reason: "protection paused" };
  }
  return { scan: true, reason: "ok" };
}

// ---------------------------------------------------------------------------
// minimising what gets sent
// ---------------------------------------------------------------------------

/**
 * Query parameters whose VALUES are commonly secrets.
 *
 * The key is kept and only the value is replaced. Key names carry detection
 * signal (the backend counts auth-flavoured tokens and parameter counts),
 * while the values carry the risk. Redacting the value keeps the signal and
 * drops the secret.
 */
const SENSITIVE_PARAMS = new Set([
  "token", "access_token", "id_token", "refresh_token", "auth", "authorization",
  "password", "passwd", "pwd", "secret", "apikey", "api_key", "key",
  "session", "sessionid", "sid", "code", "otp", "pin", "signature", "sig",
  "email", "e-mail", "phone", "ssn", "card", "account_number",
]);

const REDACTED = "<redacted>";

/**
 * Strip secrets before transmission.
 *
 * NOTE ON TRAIN/SERVE SKEW: redaction changes URL length and a few character
 * counts, so features computed here differ slightly from features computed on
 * the raw URL during training. The effect is small (values swap for a fixed
 * token, structure is preserved) but it is real. If you ever train on captured
 * production telemetry, run that corpus through this same function first so
 * both sides see identically-shaped URLs.
 */
export function sanitizeUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return { url: rawUrl, redactions: [] };
  }
  const redactions = [];

  // Credentials in the URL are always secrets. The '@' itself is a detection
  // signal (it hides the real host), so the structure is preserved and only
  // the password is destroyed.
  if (url.password) {
    url.password = REDACTED;
    redactions.push("password");
  }

  // The fragment never reaches a server during normal navigation; sending it
  // would leak more than the browser itself does.
  if (url.hash) {
    url.hash = "";
    redactions.push("fragment");
  }

  for (const key of [...url.searchParams.keys()]) {
    if (SENSITIVE_PARAMS.has(key.toLowerCase())) {
      url.searchParams.set(key, REDACTED);
      redactions.push(`param:${key}`);
    }
  }
  return { url: url.toString(), redactions };
}

// ---------------------------------------------------------------------------
// turning a verdict into an action
// ---------------------------------------------------------------------------

export const Action = { ALLOW: "allow", WARN: "warn", BLOCK: "block" };

/**
 * Map a backend verdict to a user-visible action.
 *
 * `blockOnMalicious` defaults to true but is user-configurable: an analyst
 * inspecting phishing deliberately needs to reach these pages, and a tool that
 * cannot be overridden gets uninstalled rather than tolerated.
 */
export function decideAction(verdict, settings = {}) {
  if (!verdict || !verdict.band) return Action.ALLOW;
  const blockOnMalicious = settings.blockOnMalicious !== false;

  switch (verdict.band) {
    case "malicious":
      return blockOnMalicious ? Action.BLOCK : Action.WARN;
    case "suspicious":
      return settings.warnOnSuspicious === false ? Action.ALLOW : Action.WARN;
    default:
      return Action.ALLOW;
  }
}

export function badgeFor(verdict) {
  if (!verdict) return { text: "", color: "#6b7280", title: "PhishGuard: not checked" };
  switch (verdict.band) {
    case "malicious":
      return { text: "!", color: "#dc2626", title: "PhishGuard: dangerous site" };
    case "suspicious":
      return { text: "?", color: "#d97706", title: "PhishGuard: suspicious site" };
    case "benign":
      return { text: "", color: "#16a34a", title: "PhishGuard: no threats found" };
    default:
      return { text: "", color: "#6b7280", title: "PhishGuard" };
  }
}

/** Highest-severity signals first, for the popup's reason list. */
export function topSignals(verdict, limit = 4) {
  if (!verdict || !Array.isArray(verdict.signals)) return [];
  const order = ["critical", "high", "medium", "low", "info"];
  return [...verdict.signals]
    .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))
    .slice(0, limit);
}

// ---------------------------------------------------------------------------
// caching (the service worker is ephemeral — see background.js)
// ---------------------------------------------------------------------------

export function cacheKey(url) {
  try {
    const u = new URL(url);
    u.hash = "";
    return u.toString();
  } catch {
    return url;
  }
}

/**
 * A cached verdict is reusable only while fresh AND only if its CTI was
 * complete. A `pending` verdict is provisional by construction — enrichment
 * was still in flight — so re-asking gives the backend a chance to return the
 * upgraded answer instead of freezing the provisional one for an hour.
 */
export function isCacheUsable(entry, now, ttlMs) {
  if (!entry || typeof entry.at !== "number") return false;
  if (now - entry.at >= ttlMs) return false;
  if (entry.verdict && entry.verdict.cti_status === "pending") return false;
  return true;
}

export function pruneCache(cache, now, ttlMs, maxEntries) {
  const live = Object.entries(cache).filter(([, e]) => now - e.at < ttlMs);
  live.sort((a, b) => b[1].at - a[1].at);
  return Object.fromEntries(live.slice(0, maxEntries));
}

// ---------------------------------------------------------------------------
// backend health
// ---------------------------------------------------------------------------

/**
 * Exponential backoff after backend failures.
 *
 * Without it, an unreachable backend means every navigation fires a doomed
 * request that waits for the full timeout — turning a dead backend into a
 * browser-wide slowdown, which is a worse outcome than having no protection.
 */
export function backoffDelay(consecutiveFailures, baseMs = 1000, maxMs = 60000) {
  if (consecutiveFailures <= 0) return 0;
  return Math.min(maxMs, baseMs * Math.pow(2, Math.min(consecutiveFailures - 1, 10)));
}

export function shouldAttemptRequest(health, now) {
  if (!health || !health.failures) return true;
  const wait = backoffDelay(health.failures);
  return now - (health.lastFailureAt || 0) >= wait;
}

/**
 * FAIL OPEN. If the backend is unreachable the user keeps browsing.
 *
 * A security tool that breaks the web when its server hiccups gets uninstalled,
 * and an uninstalled tool protects nobody. The failure is surfaced through the
 * badge instead — degrade visibly, never obstruct.
 */
export function verdictOnError(error) {
  return {
    band: "unknown",
    error: String(error && error.message ? error.message : error),
    signals: [],
    cti_status: "unavailable",
    failedOpen: true,
  };
}
