import React from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { aggregateBands, aggregateSignals, timeSeries } from "../lib/analytics.js";

const BAND_COLOR = {
  malicious: "#B3202A",
  suspicious: "#9A6208",
  benign: "#1D6B4C",
};
const SEV_COLOR = {
  critical: "#8B1116",
  high: "#B3202A",
  medium: "#9A6208",
  low: "#55636F",
  info: "#A8B2BC",
};

const AXIS = {
  stroke: "#DCE1E7",
  tick: { fill: "#55636F", fontSize: 10, fontFamily: "'IBM Plex Mono', monospace" },
};

function Panel({ title, note, children, height = 180 }) {
  return (
    <section className="panel p-4">
      <header className="mb-3 flex items-baseline justify-between gap-3">
        <h2 className="eyebrow">{title}</h2>
        {note && <span className="font-mono text-[10px] text-steel">{note}</span>}
      </header>
      <div style={{ height }}>{children}</div>
    </section>
  );
}

function ChartTooltip({ active, payload, label, unit = "" }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="panel px-2.5 py-1.5 font-mono text-[11px]">
      <div className="mb-0.5 text-steel">{label}</div>
      {payload.map((p) => (
        <div key={p.dataKey ?? p.name} className="flex gap-3">
          <span style={{ color: p.color || p.fill }}>{p.name}</span>
          <span className="ml-auto text-ink">
            {p.value}
            {unit}
          </span>
        </div>
      ))}
    </div>
  );
}

export function BandDistribution({ verdicts }) {
  const data = aggregateBands(verdicts);
  const empty = data.every((d) => d.count === 0);

  return (
    <Panel title="Verdict distribution" note={`n=${verdicts.length}`}>
      {empty ? (
        <EmptyPlot message="No verdicts in this view." />
      ) : (
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
            <CartesianGrid stroke={AXIS.stroke} vertical={false} />
            <XAxis dataKey="band" tickLine={false} axisLine={{ stroke: AXIS.stroke }} tick={AXIS.tick} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={AXIS.tick} />
            <Tooltip content={<ChartTooltip />} cursor={{ fill: "rgba(51,78,104,0.05)" }} />
            <Bar dataKey="count" name="scans" radius={[2, 2, 0, 0]} maxBarSize={64}>
              {data.map((d) => (
                <Cell key={d.band} fill={BAND_COLOR[d.band]} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}

export function SignalFrequency({ verdicts }) {
  const data = aggregateSignals(verdicts, 8);

  return (
    <Panel
      title="Most frequent signals"
      note="counted once per verdict"
    >
      {!data.length ? (
        <EmptyPlot message="No signals recorded yet." />
      ) : (
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={data}
            layout="vertical"
            margin={{ top: 0, right: 12, bottom: 0, left: 0 }}
          >
            <CartesianGrid stroke={AXIS.stroke} horizontal={false} />
            <XAxis type="number" allowDecimals={false} tickLine={false} axisLine={false} tick={AXIS.tick} />
            <YAxis
              type="category"
              dataKey="code"
              width={160}
              tickLine={false}
              axisLine={false}
              tick={{ ...AXIS.tick, fontSize: 9 }}
            />
            <Tooltip content={<ChartTooltip />} cursor={{ fill: "rgba(51,78,104,0.05)" }} />
            <Bar dataKey="count" name="verdicts" radius={[0, 2, 2, 0]} maxBarSize={14}>
              {data.map((d) => (
                <Cell key={d.code} fill={SEV_COLOR[d.severity] || SEV_COLOR.info} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}

export function ScanTimeline({ verdicts, bucketMinutes = 60 }) {
  const data = timeSeries(verdicts, bucketMinutes).map((b) => ({
    ...b,
    label: new Date(b.t).toISOString().slice(11, 16),
  }));

  return (
    <Panel
      title="Scan volume"
      note={`${bucketMinutes}-minute buckets, UTC`}
      height={160}
    >
      {!data.length ? (
        <EmptyPlot message="No timestamped verdicts yet." />
      ) : (
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: -20 }}>
            <CartesianGrid stroke={AXIS.stroke} vertical={false} />
            <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: AXIS.stroke }} tick={AXIS.tick} minTickGap={24} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={AXIS.tick} />
            <Tooltip content={<ChartTooltip />} />
            {["benign", "suspicious", "malicious"].map((band) => (
              <Area
                key={band}
                type="monotone"
                dataKey={band}
                name={band}
                stackId="1"
                stroke={BAND_COLOR[band]}
                fill={BAND_COLOR[band]}
                fillOpacity={0.16}
                strokeWidth={1.5}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      )}
    </Panel>
  );
}

function EmptyPlot({ message }) {
  return (
    <div className="flex h-full items-center justify-center border border-dashed border-rule text-[11px] text-steel">
      {message}
    </div>
  );
}
