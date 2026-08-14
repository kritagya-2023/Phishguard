import React, { useCallback, useEffect, useMemo, useState } from "react";
import { InstrumentRail } from "./components/Instruments.jsx";
import { BandDistribution, ScanTimeline, SignalFrequency } from "./components/Charts.jsx";
import { VerdictLedger } from "./components/VerdictLedger.jsx";
import { backendUrl, loadConsole, setBackendUrl } from "./lib/api.js";
import {
  downloadFilename,
  filterVerdicts,
  sortVerdicts,
  summarize,
  toCSV,
  toReport,
} from "./lib/analytics.js";

const REFRESH_MS = 10000;

export default function App() {
  const [verdicts, setVerdicts] = useState([]);
  const [health, setHealth] = useState(null);
  const [error, setError] = useState(null);
  const [lastLoaded, setLastLoaded] = useState(null);
  const [loading, setLoading] = useState(true);

  const [band, setBand] = useState("all");
  const [query, setQuery] = useState("");
  const [sortKey, setSortKey] = useState("time");
  const [live, setLive] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const data = await loadConsole(500);
      setVerdicts(data.verdicts);
      setHealth(data.health);
      setLastLoaded(new Date());
      setError(null);
    } catch (e) {
      setError(e.message || String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    if (!live) return;
    const id = setInterval(refresh, REFRESH_MS);
    return () => clearInterval(id);
  }, [live, refresh]);

  const visible = useMemo(
    () => sortVerdicts(filterVerdicts(verdicts, { band, query }), sortKey),
    [verdicts, band, query, sortKey]
  );
  const summary = useMemo(() => summarize(visible), [visible]);

  function download(content, filename, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="min-h-screen">
      <header className="border-b border-rule bg-panel">
        <div className="mx-auto flex max-w-[1400px] flex-wrap items-center gap-x-6 gap-y-2 px-6 py-3">
          <div>
            <div className="font-label text-[15px] font-semibold uppercase tracking-[0.18em]">
              PhishGuard
            </div>
            <div className="font-mono text-[10px] text-steel">analyst console</div>
          </div>

          <ConnectionState
            error={error}
            loading={loading}
            lastLoaded={lastLoaded}
            live={live}
            onToggleLive={() => setLive((v) => !v)}
            onRefresh={refresh}
          />

          <div className="ml-auto flex items-center gap-2">
            <button
              className="rounded-[2px] border border-rule px-2.5 py-1.5 font-label text-[10px] uppercase tracking-[0.12em] text-steel hover:border-instrument hover:text-instrument"
              onClick={() =>
                download(
                  toCSV(visible),
                  downloadFilename("phishguard_iocs", "csv"),
                  "text/csv"
                )
              }
              disabled={!visible.length}
            >
              Export CSV
            </button>
            <button
              className="rounded-[2px] border border-rule px-2.5 py-1.5 font-label text-[10px] uppercase tracking-[0.12em] text-steel hover:border-instrument hover:text-instrument"
              onClick={() =>
                download(
                  JSON.stringify(toReport(visible), null, 2),
                  downloadFilename("phishguard_report", "json"),
                  "application/json"
                )
              }
              disabled={!visible.length}
            >
              Export report
            </button>
          </div>
        </div>
      </header>

      {error && <BackendError message={error} onRetry={refresh} />}

      <main className="mx-auto grid max-w-[1400px] gap-6 px-6 py-6 lg:grid-cols-[220px_1fr]">
        <InstrumentRail summary={summary} health={health} />

        <div className="min-w-0 space-y-4">
          <Filters
            band={band}
            onBand={setBand}
            query={query}
            onQuery={setQuery}
            shown={visible.length}
            total={verdicts.length}
          />

          <div className="grid gap-4 xl:grid-cols-2">
            <BandDistribution verdicts={visible} />
            <SignalFrequency verdicts={visible} />
          </div>
          <ScanTimeline verdicts={visible} />

          <VerdictLedger
            verdicts={visible}
            sortKey={sortKey}
            onSort={setSortKey}
          />

          <p className="pb-6 font-mono text-[10px] leading-relaxed text-steel">
            Indicators are shown and exported defanged (hxxp://, [.]) so they
            cannot be clicked or auto-linked from a ticket. Use the copy control
            on a row for the raw URL.
          </p>
        </div>
      </main>
    </div>
  );
}

function ConnectionState({ error, loading, lastLoaded, live, onToggleLive, onRefresh }) {
  const dot = error ? "bg-band-malicious" : loading ? "bg-band-suspicious" : "bg-band-benign";
  const label = error
    ? "disconnected"
    : loading
    ? "loading"
    : `updated ${lastLoaded ? lastLoaded.toLocaleTimeString() : "—"}`;

  return (
    <div className="flex items-center gap-3">
      <span className="flex items-center gap-1.5 font-mono text-[11px] text-steel">
        <span className={`block h-[7px] w-[7px] rounded-full ${dot}`} aria-hidden />
        {label}
      </span>
      <button
        onClick={onToggleLive}
        className="font-label text-[10px] uppercase tracking-[0.12em] text-steel hover:text-instrument"
        aria-pressed={live}
      >
        {live ? "Pause live" : "Resume live"}
      </button>
      <button
        onClick={onRefresh}
        className="font-label text-[10px] uppercase tracking-[0.12em] text-steel hover:text-instrument"
      >
        Refresh
      </button>
    </div>
  );
}

/**
 * Failure is a moment for direction, not mood: say what happened and exactly
 * what to do about it.
 */
function BackendError({ message, onRetry }) {
  const [url, setUrl] = useState(backendUrl());
  return (
    <div className="border-b border-band-malicious/30 bg-band-malicious/[0.04]">
      <div className="mx-auto max-w-[1400px] px-6 py-3">
        <p className="text-sm">
          <span className="font-medium text-band-malicious">
            Can't reach the backend
          </span>
          <span className="ml-2 font-mono text-[11px] text-steel">{message}</span>
        </p>
        <p className="mt-1 text-[12px] text-steel">
          Start it with{" "}
          <code className="font-mono text-ink">uvicorn api.main:app --port 8000</code>,
          then retry.
        </p>
        <div className="mt-2 flex gap-2">
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="w-64 rounded-[2px] border border-rule px-2 py-1 font-mono text-[11px]"
            aria-label="Backend URL"
          />
          <button
            onClick={() => {
              setBackendUrl(url);
              onRetry();
            }}
            className="rounded-[2px] border border-rule px-2.5 py-1 font-label text-[10px] uppercase tracking-[0.12em] hover:border-instrument hover:text-instrument"
          >
            Use this address
          </button>
        </div>
      </div>
    </div>
  );
}

function Filters({ band, onBand, query, onQuery, shown, total }) {
  return (
    <div className="flex flex-wrap items-center gap-3">
      <div className="flex overflow-hidden rounded-[2px] border border-rule">
        {["all", "malicious", "suspicious", "benign"].map((b) => (
          <button
            key={b}
            onClick={() => onBand(b)}
            className={`px-3 py-1.5 font-label text-[10px] uppercase tracking-[0.12em] ${
              band === b ? "bg-ink text-paper" : "text-steel hover:text-ink"
            }`}
            aria-pressed={band === b}
          >
            {b}
          </button>
        ))}
      </div>

      <input
        value={query}
        onChange={(e) => onQuery(e.target.value)}
        placeholder="Filter by URL, domain, or signal code"
        className="min-w-[240px] flex-1 rounded-[2px] border border-rule bg-panel px-3 py-1.5 font-mono text-[12px] placeholder:text-steel/70"
        aria-label="Filter verdicts"
      />

      <span className="font-mono text-[11px] text-steel">
        {shown === total ? `${total} scans` : `${shown} of ${total}`}
      </span>
    </div>
  );
}
