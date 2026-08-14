import React, { useState } from "react";
import { BandTag, SeverityBarcode } from "./Instruments.jsx";
import { defang } from "../lib/analytics.js";

/**
 * The verdict ledger.
 *
 * URLs are shown defanged (`hxxp://evil[.]tk`). This table is the thing an
 * analyst copies out of, and every row is a page an attacker built — a
 * clickable live phishing link in a triage tool is an incident waiting to
 * happen. The raw URL stays available via the copy control.
 */
export function VerdictLedger({ verdicts, sortKey, onSort }) {
  const [expanded, setExpanded] = useState(null);

  if (!verdicts.length) {
    return (
      <div className="panel p-10 text-center">
        <p className="font-label uppercase tracking-[0.14em] text-[11px] text-steel">
          Nothing to triage
        </p>
        <p className="mt-2 text-sm text-steel">
          Browse with the extension enabled, or POST a URL to{" "}
          <code className="font-mono text-ink">/scan</code>, and verdicts appear here.
        </p>
      </div>
    );
  }

  return (
    <div className="panel overflow-hidden">
      <table className="w-full border-collapse text-sm">
        <thead>
          <tr className="border-b border-rule bg-paper/60">
            <Th onClick={() => onSort("risk")} active={sortKey === "risk"}>Verdict</Th>
            <Th onClick={() => onSort("domain")} active={sortKey === "domain"}>Indicator</Th>
            <Th onClick={() => onSort("score")} active={sortKey === "score"} align="right">Score</Th>
            <Th>Signals</Th>
            <Th onClick={() => onSort("time")} active={sortKey === "time"} align="right">Seen (UTC)</Th>
          </tr>
        </thead>
        <tbody>
          {verdicts.map((v, i) => {
            const key = `${v.url}-${v.evaluated_at}-${i}`;
            const isOpen = expanded === key;
            return (
              <React.Fragment key={key}>
                <tr
                  className="cursor-pointer border-b border-rule/60 hover:bg-paper/70"
                  onClick={() => setExpanded(isOpen ? null : key)}
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setExpanded(isOpen ? null : key);
                    }
                  }}
                  aria-expanded={isOpen}
                >
                  <td className="px-3 py-2 align-top"><BandTag band={v.band} /></td>
                  <td className="max-w-0 px-3 py-2 align-top">
                    <div className="truncate font-mono text-[12px]" title={defang(v.url)}>
                      {defang(v.url)}
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-steel">
                      {defang(v.registered_domain)}
                      {v.cti_status === "pending" && (
                        <span className="ml-2 text-band-suspicious">intel pending</span>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2 text-right align-top font-mono text-[12px]">
                    {(v.model_score * 100).toFixed(1)}
                    <span className="text-steel">%</span>
                  </td>
                  <td className="px-3 py-2 align-top">
                    <SeverityBarcode signals={v.signals} />
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 text-right align-top font-mono text-[11px] text-steel">
                    {(v.evaluated_at || "").replace("T", " ").slice(0, 19)}
                  </td>
                </tr>
                {isOpen && (
                  <tr className="border-b border-rule/60 bg-paper/40">
                    <td colSpan={5} className="px-3 pb-4 pt-1">
                      <SignalDetail verdict={v} />
                    </td>
                  </tr>
                )}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Th({ children, onClick, active, align = "left" }) {
  return (
    <th
      scope="col"
      className={`px-3 py-2 font-label text-[10px] uppercase tracking-[0.12em] text-${align === "right" ? "right" : "left"} ${
        onClick ? "cursor-pointer hover:text-ink" : ""
      } ${active ? "text-ink" : "text-steel"}`}
      onClick={onClick}
      aria-sort={active ? "descending" : undefined}
    >
      {children}
      {onClick && <span className="ml-1 text-[9px]">{active ? "▾" : "⇅"}</span>}
    </th>
  );
}

function SignalDetail({ verdict }) {
  const [copied, setCopied] = useState(false);

  async function copyRaw() {
    try {
      await navigator.clipboard.writeText(verdict.url);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="grid gap-4 md:grid-cols-[1fr_220px]">
      <div>
        <div className="eyebrow mb-2">Why this verdict</div>
        {verdict.signals?.length ? (
          <ul className="space-y-1.5">
            {verdict.signals.map((s, i) => (
              <li key={`${s.code}-${i}`} className="flex gap-2.5 text-[12px]">
                <span
                  className="mt-[6px] block h-[6px] w-[6px] shrink-0 rounded-full"
                  style={{ backgroundColor: `var(--sev-${s.severity})` }}
                  aria-hidden
                />
                <span>
                  <span className="font-mono text-[10px] uppercase tracking-wide text-steel">
                    {s.code} · {s.source}
                  </span>
                  <br />
                  {s.message}
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-[12px] text-steel">
            No signals fired. The classifier scored this below every warning
            threshold and no feed reported it.
          </p>
        )}
      </div>

      <dl className="space-y-1.5 font-mono text-[11px] text-steel">
        <Meta k="threshold" v={verdict.thresholds?.malicious?.toFixed(3)} />
        <Meta k="intel" v={verdict.cti_status} />
        <Meta k="latency" v={`${verdict.latency_ms?.toFixed(2)} ms`} />
        <Meta k="model" v={(verdict.model_version || "").slice(0, 19)} />
        <button
          onClick={copyRaw}
          className="mt-2 w-full rounded-[2px] border border-rule px-2 py-1.5 text-left font-label text-[10px] uppercase tracking-[0.12em] text-steel hover:border-instrument hover:text-instrument"
        >
          {copied ? "Copied raw URL" : "Copy raw URL"}
        </button>
      </dl>
    </div>
  );
}

function Meta({ k, v }) {
  return (
    <div className="flex justify-between gap-3">
      <dt>{k}</dt>
      <dd className="text-ink">{v ?? "—"}</dd>
    </div>
  );
}
