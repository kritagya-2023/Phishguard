/**
 * Tests for the dashboard's analytics and IoC export.
 *
 *     cd dashboard && npm test
 *
 * Runs in plain Node — no React, no jsdom, no dev server — because
 * analytics.js has no framework dependencies.
 *
 * The two security-relevant tests here are `csvSafe` (spreadsheet formula
 * injection) and `defang` (accidental clicks on live phishing URLs). Both
 * handle attacker-controlled strings, since the URL in every row was chosen
 * by whoever built the page.
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  aggregateBands,
  aggregateSignals,
  csvSafe,
  defang,
  downloadFilename,
  filterVerdicts,
  peakSeverity,
  sortVerdicts,
  summarize,
  timeSeries,
  toCSV,
  toIoCRows,
  toReport,
} from "../src/lib/analytics.js";

const V = (over = {}) => ({
  url: "https://example.com/",
  registered_domain: "example.com",
  band: "benign",
  model_score: 0.1,
  cti_status: "complete",
  signals: [],
  latency_ms: 5,
  evaluated_at: "2026-08-14T10:00:00.000Z",
  ...over,
});

const SAMPLE = [
  V({ url: "http://evil.tk/login", registered_domain: "evil.tk", band: "malicious",
      model_score: 0.98, evaluated_at: "2026-08-14T10:05:00.000Z",
      signals: [
        { code: "BRAND_IN_SUBDOMAIN", severity: "high", source: "lexical" },
        { code: "CTI_HIT_URLHAUS", severity: "critical", source: "urlhaus" },
      ] }),
  V({ url: "http://odd.xyz/a", registered_domain: "odd.xyz", band: "suspicious",
      model_score: 0.7, evaluated_at: "2026-08-14T11:00:00.000Z",
      signals: [{ code: "MODEL_ELEVATED", severity: "medium", source: "model" }] }),
  V({ url: "https://github.com/", registered_domain: "github.com",
      evaluated_at: "2026-08-14T12:00:00.000Z", model_score: 0.02 }),
];

describe("aggregation", () => {
  test("band counts include zero-count bands", () => {
    const result = aggregateBands([V({ band: "benign" })]);
    assert.equal(result.length, 3);
    assert.deepEqual(result.find((r) => r.band === "malicious"), {
      band: "malicious", count: 0,
    });
  });

  test("empty input yields a stable shape", () => {
    assert.equal(aggregateBands([]).length, 3);
    assert.deepEqual(aggregateSignals([]), []);
    assert.deepEqual(timeSeries([]), []);
  });

  test("signals count once per verdict, not per occurrence", () => {
    // One page firing a signal twice must not outweigh two pages firing once.
    const dup = V({ signals: [
      { code: "X", severity: "high" }, { code: "X", severity: "high" },
    ] });
    assert.equal(aggregateSignals([dup])[0].count, 1);
  });

  test("signals sort by frequency then name", () => {
    const rows = aggregateSignals(SAMPLE);
    assert.ok(rows.every((r) => r.count === 1));
    assert.deepEqual(rows.map((r) => r.code).slice(0, 2),
      ["BRAND_IN_SUBDOMAIN", "CTI_HIT_URLHAUS"]);
  });

  test("time series emits empty buckets rather than skipping them", () => {
    // A gap in scanning is information; hopping over it implies coverage
    // that did not happen.
    const series = timeSeries([
      V({ evaluated_at: "2026-08-14T10:00:00.000Z" }),
      V({ evaluated_at: "2026-08-14T13:00:00.000Z" }),
    ], 60);
    assert.equal(series.length, 4);
    assert.equal(series[1].total, 0);
    assert.equal(series[0].total, 1);
  });

  test("time series ignores unparseable timestamps", () => {
    assert.deepEqual(timeSeries([V({ evaluated_at: "not-a-date" })]), []);
  });

  test("summarize reports rates, latency and cti coverage", () => {
    const s = summarize(SAMPLE);
    assert.equal(s.total, 3);
    assert.equal(s.malicious, 1);
    assert.equal(s.flagged, 2);
    assert.ok(Math.abs(s.flaggedRate - 2 / 3) < 1e-9);
    assert.equal(s.uniqueDomains, 3);
    assert.equal(s.ctiCoverage, 1);
  });

  test("cti coverage falls when enrichment is pending", () => {
    const s = summarize([V({ cti_status: "pending" }), V()]);
    assert.equal(s.ctiPending, 1);
    assert.equal(s.ctiCoverage, 0.5);
  });

  test("summarize handles an empty view without dividing by zero", () => {
    const s = summarize([]);
    assert.equal(s.flaggedRate, 0);
    assert.equal(s.ctiCoverage, 0);
    assert.equal(s.medianLatencyMs, 0);
  });

  test("peak severity picks the most severe present", () => {
    assert.equal(peakSeverity(SAMPLE[0]), "critical");
    assert.equal(peakSeverity(SAMPLE[1]), "medium");
    assert.equal(peakSeverity(SAMPLE[2]), null);
  });
});

describe("filtering and sorting", () => {
  test("filters by band", () => {
    assert.equal(filterVerdicts(SAMPLE, { band: "malicious" }).length, 1);
    assert.equal(filterVerdicts(SAMPLE, { band: "all" }).length, 3);
  });

  test("query matches url, domain, or signal code", () => {
    assert.equal(filterVerdicts(SAMPLE, { query: "evil" }).length, 1);
    assert.equal(filterVerdicts(SAMPLE, { query: "github.com" }).length, 1);
    assert.equal(filterVerdicts(SAMPLE, { query: "urlhaus" }).length, 1);
    assert.equal(filterVerdicts(SAMPLE, { query: "  EVIL  " }).length, 1);
  });

  test("since filter is inclusive of the cutoff", () => {
    const out = filterVerdicts(SAMPLE, { since: "2026-08-14T11:00:00.000Z" });
    assert.equal(out.length, 2);
  });

  test("risk sort puts band before score", () => {
    // A malicious verdict outranks a benign one with a higher raw score,
    // because the band already folded in CTI.
    const rows = sortVerdicts([
      V({ band: "benign", model_score: 0.99 }),
      V({ band: "malicious", model_score: 0.91 }),
    ], "risk");
    assert.equal(rows[0].band, "malicious");
  });

  test("time sort is newest first and does not mutate input", () => {
    const input = [...SAMPLE];
    const rows = sortVerdicts(input, "time");
    assert.equal(rows[0].registered_domain, "github.com");
    assert.deepEqual(input, SAMPLE);
  });

  test("unknown sort key falls back to time", () => {
    assert.equal(sortVerdicts(SAMPLE, "nonsense")[0].registered_domain, "github.com");
  });
});

describe("defanging", () => {
  test("neutralises scheme and dots", () => {
    assert.equal(defang("http://evil.tk/login"), "hxxp://evil[.]tk/login");
    assert.equal(defang("https://a.b.com/x"), "hxxps://a[.]b[.]com/x");
  });

  test("output cannot be auto-linked", () => {
    const out = defang("http://paypal.com.verify.tk/webscr");
    assert.ok(!out.includes("http://"));
    assert.ok(!/[a-z]\.[a-z]/.test(out));
  });

  test("handles empty and non-string input", () => {
    assert.equal(defang(""), "");
    assert.equal(defang(null), "");
  });
});

describe("csv export safety", () => {
  test("neutralises formula injection", () => {
    // Excel/Sheets execute a cell starting with = + - @. Every URL here was
    // chosen by an attacker, so an IoC export is a delivery vehicle without
    // this.
    for (const payload of ["=HYPERLINK(\"http://x\")", "+1+1", "-2+3", "@SUM(A1)"]) {
      const cell = csvSafe(payload);
      assert.ok(cell.startsWith("\"'"), `not neutralised: ${payload}`);
    }
  });

  test("escapes embedded quotes", () => {
    assert.equal(csvSafe('say "hi"'), '"say ""hi"""');
  });

  test("leaves ordinary values readable", () => {
    assert.equal(csvSafe("malicious"), '"malicious"');
    assert.equal(csvSafe(0.98), '"0.98"');
    assert.equal(csvSafe(null), '""');
  });

  test("full CSV has a header and one row per verdict", () => {
    const lines = toCSV(SAMPLE).split("\r\n");
    assert.equal(lines.length, 4);
    assert.ok(lines[0].includes("indicator"));
    assert.ok(lines[1].includes("hxxp://evil[.]tk/login"));
  });

  test("a malicious url disguised as a formula survives export safely", () => {
    const csv = toCSV([V({ url: "=cmd|'/c calc'!A1", registered_domain: "x.tk" })]);
    assert.ok(csv.includes("\"'"));
    assert.ok(!csv.includes(",=cmd"));
  });
});

describe("structured report", () => {
  test("deduplicates repeat observations of one url", () => {
    // Forty visits to one campaign is one indicator, not forty threats.
    const repeated = [
      V({ url: "http://evil.tk/a", evaluated_at: "2026-08-14T10:00:00.000Z" }),
      V({ url: "http://evil.tk/a", evaluated_at: "2026-08-14T12:00:00.000Z" }),
      V({ url: "http://evil.tk/b", evaluated_at: "2026-08-14T11:00:00.000Z" }),
    ];
    const out = toReport(repeated);
    assert.equal(out.report.indicator_count, 2);
    assert.equal(out.report.observation_count, 3);
    const first = out.indicators[0];
    assert.equal(first.observation_count, 2);
    assert.equal(first.first_seen_utc, "2026-08-14T10:00:00.000Z");
    assert.equal(first.last_seen_utc, "2026-08-14T12:00:00.000Z");
  });

  test("indicators are defanged by default and opt-outable", () => {
    assert.ok(toReport(SAMPLE).indicators[0].indicator.includes("hxxp"));
    assert.equal(toReport(SAMPLE, { defanged: false }).indicators[0].indicator,
      "http://evil.tk/login");
  });

  test("report carries band counts and is JSON-serializable", () => {
    const out = toReport(SAMPLE, { generatedAt: "2026-08-14T12:00:00.000Z" });
    assert.equal(out.report.band_counts.malicious, 1);
    assert.doesNotThrow(() => JSON.stringify(out));
  });

  test("ioc rows expose signal codes as a flat string", () => {
    const row = toIoCRows(SAMPLE)[0];
    assert.equal(row.signals, "BRAND_IN_SUBDOMAIN CTI_HIT_URLHAUS");
    assert.equal(row.type, "url");
  });

  test("filename is filesystem-safe", () => {
    const name = downloadFilename("phishguard_iocs", "csv",
      new Date("2026-08-14T12:34:56.789Z"));
    assert.ok(!/[:.]/.test(name.replace(/\.csv$/, "")));
    assert.ok(name.endsWith(".csv"));
  });
});
