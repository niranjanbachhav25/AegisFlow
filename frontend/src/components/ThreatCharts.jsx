import React, { useState } from 'react';

const EMPTY_BARS = Array(32).fill(0);
const EMPTY_WAVE = Array(20).fill(0);

export function ThreatActivityTimeline({ bars = EMPTY_BARS, wave = EMPTY_WAVE }) {
  const safeBars = bars.length ? bars : EMPTY_BARS;
  const safeWave = wave.length ? wave : EMPTY_WAVE;
  const [hoverIdx, setHoverIdx] = useState(null);

  const wavePath = (() => {
    const w = 240;
    const h = 58;
    const step = w / Math.max(1, safeWave.length - 1);
    const pts = safeWave.map((v, i) => [i * step, h - (v / 100) * (h - 8)]);
    let d = `M ${pts[0][0]} ${pts[0][1]}`;
    for (let i = 1; i < pts.length; i++) {
      const cx = (pts[i - 1][0] + pts[i][0]) / 2;
      d += ` Q ${pts[i - 1][0]} ${pts[i - 1][1]}, ${cx} ${(pts[i - 1][1] + pts[i][1]) / 2}`;
    }
    d += ` L ${pts[pts.length - 1][0]} ${pts[pts.length - 1][1]}`;
    return {
      line: d,
      area: `${d} L ${w} ${h} L 0 ${h} Z`,
    };
  })();

  return (
    <div style={{ flex: 1, height: '100%', display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 14 }}>
      {/* Upper Histogram Bars */}
      <div style={{ position: 'relative', flex: 1.15, display: 'flex', flexDirection: 'column', minHeight: 110 }}>
        <div
          style={{
            flex: 1,
            minHeight: 86,
            display: 'flex',
            alignItems: 'flex-end',
            gap: 3,
            padding: '4px 6px 0',
            borderBottom: '1px solid rgba(56, 189, 208, 0.14)',
          }}
        >
          {safeBars.map((val, i) => {
            const active = hoverIdx === i;
            return (
              <div
                key={i}
                onMouseEnter={() => setHoverIdx(i)}
                onMouseLeave={() => setHoverIdx(null)}
                style={{
                  flex: 1,
                  height: `${val}%`,
                  borderRadius: '2px 2px 0 0',
                  background: active
                    ? '#5ffbf1'
                    : i % 4 === 0
                    ? 'rgba(34, 230, 245, 0.9)'
                    : 'rgba(34, 230, 245, 0.42)',
                  boxShadow: active ? '0 0 12px #22e6f5' : 'none',
                  transform: active ? 'scaleY(1.12)' : 'scaleY(1)',
                  transformOrigin: 'bottom',
                  transition: 'height 0.45s cubic-bezier(0.22, 1, 0.36, 1), background 0.2s ease',
                  cursor: 'pointer',
                }}
                title={`Interval #${i + 1}: Risk ${val}%`}
              />
            );
          })}
        </div>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            fontSize: 10,
            color: 'var(--text-muted)',
            marginTop: 4,
            padding: '0 8px',
          }}
        >
          <span>1s</span>
          <span>{hoverIdx !== null ? `Score ${safeBars[hoverIdx]}%` : 'LIVE'}</span>
        </div>
      </div>

      {/* Lower Spline Area Chart */}
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', minHeight: 92 }}>
        <svg viewBox="0 0 240 60" preserveAspectRatio="none" style={{ width: '100%', flex: 1, minHeight: 72, overflow: 'visible' }}>
          <defs>
            <linearGradient id="waveFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#22e6f5" stopOpacity="0.55" />
              <stop offset="100%" stopColor="#22e6f5" stopOpacity="0.02" />
            </linearGradient>
          </defs>
          <path d={wavePath.area} fill="url(#waveFill)" style={{ transition: 'all 0.45s ease' }} />
          <path
            d={wavePath.line}
            fill="none"
            stroke="#22e6f5"
            strokeWidth="2"
            style={{
              filter: 'drop-shadow(0 0 6px rgba(34,230,245,0.7))',
              transition: 'all 0.45s ease',
            }}
          />
        </svg>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            fontSize: 10,
            color: 'var(--text-muted)',
            marginTop: 2,
            padding: '0 8px',
          }}
        >
          <span>15s</span>
          <span>NOW</span>
        </div>
      </div>
    </div>
  );
}

export function ActiveThreatGauge({ count = 0 }) {
  const max = Math.max(20, count + 5);
  const pct = Math.min(1, count / max);
  const radius = 66;
  const circumference = Math.PI * radius;
  const dashOffset = circumference * (1 - pct);

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
      <svg viewBox="0 0 180 100" style={{ width: '100%', maxWidth: 185, height: 'auto', minHeight: 92 }}>
        <defs>
          <linearGradient id="gaugeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#18c9c2" />
            <stop offset="70%" stopColor="#22e6f5" />
            <stop offset="100%" stopColor="#7ffdf4" />
          </linearGradient>
        </defs>
        {Array.from({ length: 25 }).map((_, i) => {
          const angle = Math.PI + (i / 24) * Math.PI;
          const x1 = 90 + Math.cos(angle) * 76;
          const y1 = 88 + Math.sin(angle) * 76;
          const x2 = 90 + Math.cos(angle) * 81;
          const y2 = 88 + Math.sin(angle) * 81;
          return (
            <line
              key={i}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              stroke="rgba(138, 170, 179, 0.35)"
              strokeWidth="1.5"
            />
          );
        })}
        <path
          d="M 24 88 A 66 66 0 0 1 156 88"
          fill="none"
          stroke="rgba(255,255,255,0.08)"
          strokeWidth="8"
          strokeLinecap="round"
        />
        <path
          d="M 24 88 A 66 66 0 0 1 156 88"
          fill="none"
          stroke="url(#gaugeGrad)"
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{
            transition: 'stroke-dashoffset 0.55s cubic-bezier(0.22, 1, 0.36, 1)',
            filter: 'drop-shadow(0 0 8px rgba(34,230,245,0.6))',
          }}
        />
        <text
          x="90"
          y="76"
          textAnchor="middle"
          fill="#f4fcfd"
          fontSize="24"
          fontWeight="700"
          fontFamily="Space Grotesk, sans-serif"
        >
          {count}
        </text>
        <text x="90" y="94" textAnchor="middle" fill="#8aaab3" fontSize="9.5">
          Unique Threat IPs
        </text>
      </svg>
    </div>
  );
}

export function NginxVolumeChart({ events = 0, bars = [] }) {
  const [hovered, setHovered] = useState(null);

  const numericEvents = typeof events === 'number' ? events : Number(String(events).replace(/,/g, '')) || 0;
  const formattedEvents = numericEvents.toLocaleString();
  const topScale = Math.max(10, numericEvents);
  const midScale = Math.round(topScale / 2);

  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 6, marginBottom: 8 }}>
        <span
          style={{
            fontFamily: 'var(--font-display)',
            fontSize: 17,
            fontWeight: 700,
            color: '#f4fcfd',
          }}
        >
          {formattedEvents}
        </span>
        <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>Events</span>
      </div>

      <div style={{ flex: 1, display: 'flex', gap: 8, alignItems: 'stretch', minHeight: 68 }}>
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            paddingBottom: 16,
            fontSize: 9.5,
            color: 'var(--text-muted)',
            fontFamily: 'var(--font-mono)',
          }}
        >
          <span>{topScale}</span>
          <span>{midScale}</span>
          <span>0</span>
        </div>

        <div style={{ flex: 1, position: 'relative', display: 'flex', flexDirection: 'column' }}>
          <div
            style={{
              flex: 1,
              minHeight: 54,
              display: 'flex',
              alignItems: 'flex-end',
              gap: 3,
              borderBottom: '1px solid rgba(56, 189, 208, 0.14)',
              paddingBottom: 2,
            }}
          >
            {bars.map((val, i) => (
              <div
                key={i}
                onMouseEnter={() => setHovered(i)}
                onMouseLeave={() => setHovered(null)}
                style={{
                  flex: 1,
                  height: `${val}%`,
                  borderRadius: '2px 2px 0 0',
                  background:
                    hovered === i
                      ? '#5ffbf1'
                      : 'linear-gradient(180deg, rgba(34,230,245,0.75) 0%, rgba(16,185,129,0.22) 100%)',
                  transform: hovered === i ? 'scaleY(1.12)' : 'scaleY(1)',
                  transformOrigin: 'bottom',
                  transition: 'height 0.45s cubic-bezier(0.22, 1, 0.36, 1), background 0.2s ease',
                  cursor: 'pointer',
                }}
                title={`Activity level: ${val}%`}
              />
            ))}
          </div>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              fontSize: 9.5,
              color: 'var(--text-muted)',
              marginTop: 5,
              fontFamily: 'var(--font-mono)',
            }}
          >
            <span>-28s</span>
            <span>-18s</span>
            <span>-9s</span>
            <span>LIVE</span>
          </div>
        </div>
      </div>
    </div>
  );
}
