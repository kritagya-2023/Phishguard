/**
 * Dashboard analytics and IoC export — pure functions, no React, no fetch.
 *
 * Same split as the backend scorer and the extension policy module: the logic
 * that shapes what an analyst sees is testable in plain Node, and the
 * components around it stay thin enough to read in one sitting.
 */

export const BANDS = ["malicious", "suspicious", "benign"];
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

// ---------------------------------------------------------------------------
// aggregation
// ---------------------------------------------------------------------------

/** Counts per band, always including zero-count bands so charts stay stable. */
export function aggregateBands(verdicts = []) {
  const counts = Object.fromEntries(BANDS.map((b) => [b, 0]));
  for (const v of verdicts) {
    if (counts[v.band] !== undefined) counts[v.band] += 1;
  }
  return BANDS.map((band) => ({ band, count: counts[band] }));
}

/**
 * Signal frequency across verdicts.
 *
 * Counts each signal code once per verdict, not once per occurrence — a single
 * page that fires BRAND_IN_SUBDOMAIN should not outweigh ten pages that each
 * fire it once.
 */
export function aggregateSignals(verdicts = [], limit = 10) {
  const counts = new Map();
  const severityOf = new Map();
  for (const v of verdicts) {
    const seen = new Set();
    for (const s of v.signals || []) {
      if (seen.has(s.code)) continue;
      seen.add(s.code);
      counts.set(s.code, (counts.get(s.code) || 0) + 1);
      if (!severityOf.has(s.code)) severityOf.set(s.code, s.severity);
    }
  }
  return [...counts.entries()]
    .map(([code, count]) => ({ code, count, severity: severityOf.get(code) }))
    .sort((a, b) => b.count - a.count || a.code.localeCompare(b.code))
    .slice(0, limit);
}

/**
 * Bucket verdicts into a time series.
 *
 * Empty buckets are emitted rather than skipped. A gap in scanning is
 * information — a line that hops straight over a quiet hour implies continuous
 * coverage that did not happen.
 */
export function timeSeries(verdicts = [], bucketMinutes = 60) {
  if (!verdicts.length) return [];
  const ms = bucketMinutes * 60 * 1000;
  const stamped = verdicts
    .map((v) => ({ t: Date.parse(v.evaluated_at), band: v.band }))
    .filter((x) => Number.isFinite(x.t));
  if (!stamped.length) return [];

  const first = Math.floor(Math.min(...stamped.map((x) => x.t)) / ms) * ms;
  const last = Math.floor(Math.max(...stamped.map((x) => x.t)) / ms) * ms;

  const buckets = new Map();
  for (let t = first; t <= last; t += ms) {
    buckets.set(t, { t, malicious: 0, suspicious: 0, benign: 0, total: 0 });
  }
  for (const { t, band } of stamped) {
    const key = Math.floor(t / ms) * ms;
    const bucket = buckets.get(key);
    if (!bucket) continue;
    if (bucket[band] !== undefined) bucket[band] += 1;
    bucket.total += 1;
  }
  return [...buckets.values()].sort((a, b) => a.t - b.t);
}

/** Headline readouts for the instrument rail. */
export function summarize(verdicts = []) {
  const total = verdicts.length;
  const bands = Object.fromEntries(aggregateBands(verdicts).map((b) => [b.band, b.count]));
  const flagged = bands.malicious + bands.suspicious;
  const latencies = verdicts.map((v) => v.latency_ms).filter(Number.isFinite);
  const pending = verdicts.filter((v) => v.cti_status === "pending").length;

  return {
    total,
    ...bands,
    flagged,
    flaggedRate: total ? flagged / total : 0,
    uniqueDomains: new Set(verdicts.map((v) => v.registered_domain).filter(Boolean)).size,
    medianLatencyMs: median(latencies),
    p95LatencyMs: percentile(latencies, 0.95),
    ctiPending: pending,
    // Surfaced because a verdict built without threat intelligence is a
    // weaker verdict, and the analyst should know what share of the view
    // is in that state rather than assuming full enrichment.
    ctiCoverage: total ? (total - pending) / total : 0,
  };
}

function median(values) {
  if (!values.length) return 0;
  const s = [...values].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

function percentile(values, p) {
  if (!values.length) return 0;
  const s = [...values].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(s.length * p))];
}

/** Highest severity present in a verdict, for row accenting. */
export function peakSeverity(verdict) {
  for (const level of SEVERITIES) {
    if ((verdict.signals || []).some((s) => s.severity === level)) return level;
  }
  return null;
}

// ---------------------------------------------------------------------------
// filtering and sorting
// ---------------------------------------------------------------------------

export function filterVerdicts(verdicts = [], { band, query, since } = {}) {
  let out = verdicts;
  if (band && band !== "all") out = out.filter((v) => v.band === band);
  if (since) {
    const cutoff = Date.parse(since);
    if (Number.isFinite(cutoff)) {
      out = out.filter((v) => Date.parse(v.evaluated_at) >= cutoff);
    }
  }
  if (query && query.trim()) {
    const q = query.trim().toLowerCase();
    out = out.filter(
      (v) =>
        (v.url || "").toLowerCase().includes(q) ||
        (v.registered_domain || "").toLowerCase().includes(q) ||
        (v.signals || []).some((s) => s.code.toLowerCase().includes(q))
    );
  }
  return out;
}

const SORTERS = {
  time: (a, b) => Date.parse(b.evaluated_at) - Date.parse(a.evaluated_at),
  score: (a, b) => b.model_score - a.model_score,
  // Risk ordering is band first, then score — a malicious verdict at 0.91
  // outranks a benign one at 0.99, because the band already folded in CTI.
  risk: (a, b) =>
    BANDS.indexOf(a.band) - BANDS.indexOf(b.band) || b.model_score - a.model_score,
  domain: (a, b) => (a.registered_domain || "").localeCompare(b.registered_domain || ""),
};

export function sortVerdicts(verdicts = [], key = "time") {
  return [...verdicts].sort(SORTERS[key] || SORTERS.time);
}

// ---------------------------------------------------------------------------
// IoC export
// ---------------------------------------------------------------------------

/**
 * Defang an indicator so it cannot be clicked or auto-linked.
 *
 * Standard practice in threat-intel reporting: `http://evil.tk/x` becomes
 * `hxxp://evil[.]tk/x`. IoC reports get pasted into tickets, chat, and email,
 * all of which auto-link URLs — an analyst one mis-click from a live phishing
 * page is a real incident, and defanging is the accepted mitigation.
 */
export function defang(value) {
  if (!value) return "";
  return String(value)
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/\./g, "[.]");
}

/**
 * Neutralise spreadsheet formula injection.
 *
 * A cell beginning with = + - @ (or tab/CR) is executed as a formula by Excel,
 * LibreOffice, and Google Sheets. Every value here is attacker-controlled by
 * definition — the URL came from a page the attacker chose — so an exported
 * IoC report is a delivery vehicle unless the leading character is neutralised.
 * Prefixing with an apostrophe is the accepted mitigation and is stripped on
 * display by the spreadsheet.
 */
export function csvSafe(value) {
  const s = value === null || value === undefined ? "" : String(value);
  const dangerous = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return `"${dangerous.replace(/"/g, '""')}"`;
}

export const IOC_COLUMNS = [
  "indicator", "type", "band", "model_score", "registered_domain",
  "first_seen_utc", "signals", "cti_status",
];

export function toIoCRows(verdicts = [], { defanged = true } = {}) {
  return verdicts.map((v) => ({
    indicator: defanged ? defang(v.url) : v.url,
    type: "url",
    band: v.band,
    model_score: typeof v.model_score === "number" ? v.model_score.toFixed(4) : "",
    registered_domain: defanged ? defang(v.registered_domain) : v.registered_domain,
    first_seen_utc: v.evaluated_at,
    signals: (v.signals || []).map((s) => s.code).join(" "),
    cti_status: v.cti_status,
  }));
}

export function toCSV(verdicts = [], options = {}) {
  const rows = toIoCRows(verdicts, options);
  const lines = [IOC_COLUMNS.map(csvSafe).join(",")];
  for (const row of rows) {
    lines.push(IOC_COLUMNS.map((c) => csvSafe(row[c])).join(","));
  }
  return lines.join("\r\n");
}

/**
 * Structured JSON report with deduplicated observables.
 *
 * Indicators are keyed by URL: a campaign scanned forty times is one
 * indicator observed forty times, not forty indicators. Counting repeat visits
 * as distinct threats would inflate every number in the report.
 */
export function toReport(verdicts = [], { defanged = true, generatedAt } = {}) {
  const byUrl = new Map();
  for (const v of verdicts) {
    const existing = byUrl.get(v.url);
    if (existing) {
      existing.observation_count += 1;
      existing.last_seen_utc = maxDate(existing.last_seen_utc, v.evaluated_at);
      existing.first_seen_utc = minDate(existing.first_seen_utc, v.evaluated_at);
      continue;
    }
    byUrl.set(v.url, {
      indicator: defanged ? defang(v.url) : v.url,
      type: "url",
      registered_domain: defanged ? defang(v.registered_domain) : v.registered_domain,
      band: v.band,
      model_score: v.model_score,
      cti_status: v.cti_status,
      signals: (v.signals || []).map((s) => ({
        code: s.code, severity: s.severity, source: s.source,
      })),
      first_seen_utc: v.evaluated_at,
      last_seen_utc: v.evaluated_at,
      observation_count: 1,
    });
  }
  const indicators = [...byUrl.values()];
  return {
    report: {
      tool: "PhishGuard",
      generated_utc: generatedAt || new Date().toISOString(),
      defanged,
      indicator_count: indicators.length,
      observation_count: verdicts.length,
      band_counts: Object.fromEntries(
        aggregateBands(verdicts).map((b) => [b.band, b.count])
      ),
    },
    indicators,
  };
}

function maxDate(a, b) {
  return Date.parse(b) > Date.parse(a) ? b : a;
}
function minDate(a, b) {
  return Date.parse(b) < Date.parse(a) ? b : a;
}

export function downloadFilename(prefix, extension, now = new Date()) {
  const stamp = now.toISOString().replace(/[:.]/g, "-").slice(0, 19);
  return `${prefix}_${stamp}.${extension}`;
}
