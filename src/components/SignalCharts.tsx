import React, { useState } from 'react';
import type { SignalSample, SpectrumChannel } from '../types';

interface SignalHistoryChartProps {
  samples: SignalSample[];
}

export const SignalHistoryChart: React.FC<SignalHistoryChartProps> = ({ samples }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (!samples || samples.length === 0) {
    return (
      <div className="h-64 flex items-center justify-center text-sm text-slate-500 dark:text-slate-400">
        Awaiting real-time telemetry stream...
      </div>
    );
  }

  const width = 720;
  const height = 240;
  const pad = { top: 18, right: 20, bottom: 28, left: 46 };
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;

  // dBm range from -105 to -30
  const minDbm = -105;
  const maxDbm = -30;

  const xFor = (i: number) =>
    pad.left + (samples.length <= 1 ? innerW / 2 : (i / (samples.length - 1)) * innerW);
  const yForDbm = (dbm: number) => {
    const clamped = Math.max(minDbm, Math.min(maxDbm, dbm));
    return pad.top + ((maxDbm - clamped) / (maxDbm - minDbm)) * innerH;
  };
  const yForPct = (pct: number) => {
    const clamped = Math.max(0, Math.min(100, pct));
    return pad.top + ((100 - clamped) / 100) * innerH;
  };

  const rssiPath = samples
    .map((s, i) => `${i === 0 ? 'M' : 'L'} ${xFor(i).toFixed(1)} ${yForDbm(s.rssiDbm).toFixed(1)}`)
    .join(' ');
  const noisePath = samples
    .map((s, i) => `${i === 0 ? 'M' : 'L'} ${xFor(i).toFixed(1)} ${yForDbm(s.noiseFloorDbm).toFixed(1)}`)
    .join(' ');
  const interfPath = samples
    .map((s, i) => `${i === 0 ? 'M' : 'L'} ${xFor(i).toFixed(1)} ${yForPct(s.interferencePct).toFixed(1)}`)
    .join(' ');

  const rssiArea = `${rssiPath} L ${xFor(samples.length - 1).toFixed(1)} ${(pad.top + innerH).toFixed(1)} L ${xFor(0).toFixed(1)} ${(pad.top + innerH).toFixed(1)} Z`;

  const activeIdx = hoverIdx !== null && hoverIdx < samples.length ? hoverIdx : samples.length - 1;
  const activeSample = samples[activeIdx];
  const gridDbms = [-40, -60, -80, -100];

  return (
    <div className="w-full">
      <div className="flex flex-wrap items-center justify-between gap-4 mb-3 text-xs text-slate-600 dark:text-slate-400">
        <div className="flex flex-wrap items-center gap-5">
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-0.5 bg-blue-500 inline-block" />
            <span>Signal RSSI</span>
            <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
              {activeSample.rssiDbm} dBm
            </span>
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-0.5 bg-emerald-500 inline-block" />
            <span>Noise Floor</span>
            <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
              {activeSample.noiseFloorDbm} dBm
            </span>
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-3 h-0.5 bg-amber-500 inline-block" />
            <span>Interference</span>
            <span className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
              {activeSample.interferencePct}%
            </span>
          </span>
        </div>
        <div className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
          SNR {activeSample.snrDb} dB · {new Date(activeSample.timestamp).toLocaleTimeString()}
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-56 select-none overflow-visible"
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id="rssiFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#3B82F6" stopOpacity="0.0" />
          </linearGradient>
        </defs>

        {gridDbms.map((val) => {
          const y = yForDbm(val);
          return (
            <g key={val}>
              <line
                x1={pad.left}
                x2={width - pad.right}
                y1={y}
                y2={y}
                className="stroke-slate-200 dark:stroke-slate-800"
                strokeWidth="1"
              />
              <text
                x={pad.left - 8}
                y={y + 3}
                textAnchor="end"
                className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono"
              >
                {val}
              </text>
            </g>
          );
        })}

        <path d={rssiArea} fill="url(#rssiFill)" />
        <path d={noisePath} fill="none" stroke="#10B981" strokeWidth="1.75" strokeDasharray="4 3" />
        <path d={interfPath} fill="none" stroke="#F59E0B" strokeWidth="1.75" />
        <path d={rssiPath} fill="none" stroke="#3B82F6" strokeWidth="2.25" />

        {hoverIdx !== null && (
          <line
            x1={xFor(activeIdx)}
            x2={xFor(activeIdx)}
            y1={pad.top}
            y2={pad.top + innerH}
            className="stroke-slate-400 dark:stroke-slate-600"
            strokeWidth="1"
            strokeDasharray="3 3"
          />
        )}

        <circle cx={xFor(activeIdx)} cy={yForDbm(activeSample.rssiDbm)} r="4" fill="#3B82F6" />
        <circle cx={xFor(activeIdx)} cy={yForDbm(activeSample.noiseFloorDbm)} r="3.5" fill="#10B981" />

        {samples.map((s, idx) => (
          <rect
            key={s.timestamp + idx}
            x={xFor(idx) - innerW / samples.length / 2}
            y={pad.top}
            width={Math.max(8, innerW / samples.length)}
            height={innerH}
            fill="transparent"
            onMouseEnter={() => setHoverIdx(idx)}
          />
        ))}
      </svg>
    </div>
  );
};

interface SpectrumChannelChartProps {
  channels: SpectrumChannel[];
}

export const SpectrumChannelChart: React.FC<SpectrumChannelChartProps> = ({ channels }) => {
  const [selectedIdx, setSelectedIdx] = useState<number | null>(null);

  if (!channels || channels.length === 0) {
    return null;
  }

  const width = 720;
  const height = 240;
  const pad = { top: 20, right: 16, bottom: 32, left: 42 };
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;

  const active = selectedIdx !== null && selectedIdx < channels.length ? channels[selectedIdx] : null;
  const slotW = innerW / channels.length;
  const barW = Math.min(34, slotW * 0.62);

  return (
    <div className="w-full">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-3 text-xs text-slate-600 dark:text-slate-400">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-2">
            <span className="w-2.5 h-2.5 bg-blue-500/80 inline-block rounded-xs" />
            <span>Clean Channel Utilization</span>
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-2.5 h-2.5 bg-amber-500/85 inline-block rounded-xs" />
            <span>Interference Detected</span>
          </span>
        </div>
        <div className="font-mono tabular-nums">
          {active ? (
            <span className="text-slate-900 dark:text-slate-100">
              Ch {active.channel} ({active.centerFreqMhz} MHz) · Util {active.utilizationPct}% · Peak{' '}
              {active.signalPeakDbm} dBm · Floor {active.noiseFloorDbm} dBm
              {active.interferenceSource ? ` · ${active.interferenceSource}` : ''}
            </span>
          ) : (
            <span>Hover channel bar for RF metrics</span>
          )}
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-56 select-none"
        onMouseLeave={() => setSelectedIdx(null)}
      >
        {[25, 50, 75, 100].map((pct) => {
          const y = pad.top + ((100 - pct) / 100) * innerH;
          return (
            <g key={pct}>
              <line
                x1={pad.left}
                x2={width - pad.right}
                y1={y}
                y2={y}
                className="stroke-slate-200 dark:stroke-slate-800"
                strokeWidth="1"
              />
              <text
                x={pad.left - 8}
                y={y + 3}
                textAnchor="end"
                className="fill-slate-400 dark:fill-slate-500 text-[10px] font-mono"
              >
                {pct}%
              </text>
            </g>
          );
        })}

        {channels.map((ch, idx) => {
          const cx = pad.left + idx * slotW + slotW / 2;
          const barH = Math.max(4, (ch.utilizationPct / 100) * innerH);
          const y = pad.top + innerH - barH;
          const hasInterference = Boolean(ch.interferenceSource);
          const isHovered = selectedIdx === idx;

          return (
            <g key={ch.channel} onMouseEnter={() => setSelectedIdx(idx)} className="cursor-pointer">
              <rect
                x={cx - barW / 2}
                y={y}
                width={barW}
                height={barH}
                rx="3"
                className={
                  hasInterference
                    ? isHovered
                      ? 'fill-amber-400'
                      : 'fill-amber-500/85'
                    : isHovered
                      ? 'fill-blue-400'
                      : 'fill-blue-500/80'
                }
              />
              <text
                x={cx}
                y={pad.top + innerH + 16}
                textAnchor="middle"
                className="fill-slate-500 dark:fill-slate-400 text-[10px] font-mono"
              >
                Ch {ch.channel}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};
