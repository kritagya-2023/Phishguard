import React from "react";
import { SEVERITIES, peakSeverity } from "../lib/analytics.js";

/**
 * A single instrument readout: condensed label above, mono value below.
 * Values are monospaced so digits align down the rail and a changing number
 * does not reflow the column.
 */
export function Readout({ label, value, unit, tone = "ink", hint }) {
  const toneClass = {
    ink: "text-ink",
    malicious: "text-band-malicious",
    suspicious: "text-band-suspicious",
    benign: "text-band-benign",
    steel: "text-steel",
  }[tone];

  return (
    <div className="border-t border-rule pt-3">
      <div className="eyebrow">{label}</div>
      <div className={`font-mono text-readout font-medium ${toneClass}`}>
        {value}
        {unit && <span className="ml-1 text-sm font-normal text-steel">{unit}</span>}
      </div>
      {hint && <div className="mt-0.5 text-[11px] text-steel">{hint}</div>}
    </div>
  );
}

/**
 * SIGNATURE ELEMENT — the severity barcode.
 *
 * One tick per signal, ordered most-severe first, at fixed width. Read down a
 * column of rows it becomes a texture: a campaign firing the same signal set
 * repeatedly produces visually identical barcodes, so clusters are visible
 * without reading a single URL.
 *
 * This is derived from the domain — verdicts really are built from severity-
 * ranked signals — rather than borrowed from a chart library.
 */
export function SeverityBarcode({ signals = [], max = 8 }) {
  const ordered = [...signals].sort(
    (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
  );
  const shown = ordered.slice(0, max);
  const overflow = ordered.length - shown.length;

  if (!ordered.length) {
    return (
      <span className="inline-flex h-4 items-center text-[11px] text-steel/60">
        —
      </span>
    );
  }

  return (
    <span
      className="inline-flex h-4 items-center gap-[2px]"
      title={ordered.map((s) => `${s.severity}: ${s.code}`).join("\n")}
      aria-label={`${ordered.length} signals, highest severity ${ordered[0].severity}`}
    >
      {shown.map((s, i) => (
        <span
          key={`${s.code}-${i}`}
          className="block w-[3px] rounded-[1px]"
          style={{
            height: `${{ critical: 16, high: 13, medium: 10, low: 7, info: 5 }[s.severity] || 5}px`,
            backgroundColor: `var(--sev-${s.severity})`,
          }}
        />
      ))}
      {overflow > 0 && (
        <span className="ml-1 font-mono text-[10px] text-steel">+{overflow}</span>
      )}
    </span>
  );
}

export function BandTag({ band }) {
  const styles = {
    malicious: "text-band-malicious border-band-malicious/30 bg-band-malicious/[0.06]",
    suspicious: "text-band-suspicious border-band-suspicious/30 bg-band-suspicious/[0.06]",
    benign: "text-band-benign border-band-benign/25 bg-band-benign/[0.05]",
  }[band] || "text-steel border-rule bg-paper";

  return (
    <span
      className={`inline-block rounded-[2px] border px-1.5 py-[1px] font-label text-[10px] uppercase tracking-[0.1em] ${styles}`}
    >
      {band}
    </span>
  );
}

export function InstrumentRail({ summary, health }) {
  const pct = (n) => `${(n * 100).toFixed(1)}`;

  return (
    <aside className="flex flex-col gap-4">
      <div>
        <div className="eyebrow mb-1">Observed</div>
        <div className="font-mono text-[2.5rem] font-medium leading-none tracking-tight">
          {summary.total}
        </div>
        <div className="mt-1 text-[11px] text-steel">
          across {summary.uniqueDomains} registered domain
          {summary.uniqueDomains === 1 ? "" : "s"}
        </div>
      </div>

      <Readout
        label="Flagged"
        value={pct(summary.flaggedRate)}
        unit="%"
        tone={summary.flaggedRate > 0.25 ? "suspicious" : "ink"}
        hint={`${summary.flagged} of ${summary.total} scans`}
      />
      <Readout label="Malicious" value={summary.malicious} tone="malicious" />
      <Readout label="Suspicious" value={summary.suspicious} tone="suspicious" />
      <Readout label="Benign" value={summary.benign} tone="benign" />

      <Readout
        label="Intel coverage"
        value={pct(summary.ctiCoverage)}
        unit="%"
        tone={summary.ctiCoverage < 0.5 ? "suspicious" : "steel"}
        hint={
          summary.ctiPending
            ? `${summary.ctiPending} awaiting enrichment`
            : "all verdicts enriched"
        }
      />

      <Readout
        label="Fast path"
        value={summary.medianLatencyMs.toFixed(1)}
        unit="ms"
        tone="steel"
        hint={`p95 ${summary.p95LatencyMs.toFixed(1)} ms`}
      />

      {health && (
        <div className="border-t border-rule pt-3">
          <div className="eyebrow mb-1.5">Backend</div>
          <dl className="space-y-1 font-mono text-[11px] text-steel">
            <Row k="queue" v={health.enrichment?.queue_depth ?? "—"} />
            <Row k="in flight" v={health.enrichment?.inflight ?? "—"} />
            <Row k="dropped" v={health.enrichment?.dropped ?? "—"} />
            <Row k="cache hit" v={fmtRate(health.cti_cache?.hit_rate)} />
          </dl>
        </div>
      )}
    </aside>
  );
}

function Row({ k, v }) {
  return (
    <div className="flex justify-between gap-3">
      <dt>{k}</dt>
      <dd className="text-ink">{v}</dd>
    </div>
  );
}

function fmtRate(v) {
  return typeof v === "number" ? `${(v * 100).toFixed(0)}%` : "—";
}
