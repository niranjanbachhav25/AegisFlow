import React, { useState } from 'react';
import {
  Activity,
  GitBranch,
  KeyRound,
  Radar,
  RefreshCw,
  Send,
  Network,
  ArrowUp,
  ArrowDown,
  Radio,
} from 'lucide-react';
import Card3D from '../components/Card3D';
import Globe3D from '../components/Globe3D';
import {
  ActiveThreatGauge,
  NginxVolumeChart,
  ThreatActivityTimeline,
} from '../components/ThreatCharts';

const CONF_ICONS = {
  Activity,
  KeyRound,
  Radar,
};

export default function DashboardPage({
  feed,
  liveAnalytics,
  activeSite = null,
  sites = [],
  onSelectSite,
  liveStreamEnabled,
  onToggleLiveStream,
  onTriggerAutoBlock,
  onInspectItem,
  onNavigate,
  searchQuery,
}) {
  const [pulseKey, setPulseKey] = useState(0);
  const [isSyncing, setIsSyncing] = useState(false);
  const lastBlockedIp = feed?.[0]?.ip || 'None (Clean)';

  const filteredFeed = feed.filter((item) => {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    return (
      item.host.toLowerCase().includes(q) ||
      item.ip.toLowerCase().includes(q) ||
      item.type.toLowerCase().includes(q)
    );
  });

  const handleRunRemediation = async () => {
    setIsSyncing(true);
    await onTriggerAutoBlock();
    setPulseKey((k) => k + 1);
    setTimeout(() => setIsSyncing(false), 550);
  };

  const { kpis, mlTiles, mlConfidence, charts } = liveAnalytics;

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">
            {activeSite ? `${activeSite.name} — SOC Dashboard` : 'Security Operations Center'}
          </h1>
          <p className="page-subtitle">
            {activeSite
              ? <>Isolated telemetry for <strong style={{ color: '#22e6f5' }}>{activeSite.domain}</strong> ({activeSite.environment})</>
              : `Aggregate view across ${sites.length || 1} monitored web properties • Use topbar Site Switcher to isolate a domain`}
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <button
            type="button"
            className={`btn-3d ${liveStreamEnabled ? '' : 'ghost'}`}
            onClick={onToggleLiveStream}
            title="Toggle 1-second live telemetry sync"
          >
            <Radio
              size={14}
              color={liveStreamEnabled ? '#34d399' : '#8aaab3'}
              style={{ animation: liveStreamEnabled ? 'pulseGlow 1.4s infinite' : 'none' }}
            />
            {liveStreamEnabled ? 'Live Sync: ON' : 'Live Sync: PAUSED'}
          </button>
          {activeSite?.domain === 'novashop-demo.com' ? (
            <a
              href="http://localhost:3001/"
              target="_blank"
              rel="noreferrer"
              className="btn-3d ghost"
              style={{ textDecoration: 'none' }}
            >
              Open NovaShop (:3001)
            </a>
          ) : (
            <a
              href="http://localhost:8888/"
              target="_blank"
              rel="noreferrer"
              className="btn-3d ghost"
              style={{ textDecoration: 'none' }}
            >
              Open AeroTrail (:8888)
            </a>
          )}
          <button
            type="button"
            className="btn-3d"
            onClick={() => onNavigate('gateway')}
          >
            Live Monitor &amp; Logs
          </button>
        </div>
      </div>

      <div className="soc-dashboard-grid">
        {/* LEFT COLUMN */}
        <div className="soc-col-left">
          <Card3D
            title="Threat Activity Timeline"
            onExpand={() => onNavigate('traffic')}
          >
            <ThreatActivityTimeline bars={charts.timelineBars} wave={charts.timelineWave} />
          </Card3D>

          <div className="kpi-2x2-grid">
            <Card3D title="Security Score" onExpand={() => onNavigate('ml')}>
              <div className="kpi-footer">
                <span className="kpi-value">{kpis.securityScore}%</span>
                <span className={`delta-pill ${kpis.securityScore >= 85 ? 'up' : 'amber'}`}>
                  {kpis.securityScore >= 85 ? 'Healthy' : 'At Risk'}
                </span>
              </div>
            </Card3D>

            <Card3D title="Threats Blocked" onExpand={() => onNavigate('firewall')}>
              <div className="kpi-footer">
                <span className="kpi-value">{kpis.threatsBlocked}</span>
                <span className="delta-pill up">
                  MySQL Live
                </span>
              </div>
            </Card3D>

            <Card3D title="Active Incidents" onExpand={() => onNavigate('threats')}>
              <div className="kpi-footer">
                <span className="kpi-value">{kpis.activeIncidents}</span>
                <span className={`delta-pill ${kpis.activeIncidents > 0 ? 'down' : 'up'}`}>
                  {kpis.activeIncidents > 0 ? 'Unread' : 'Clear'}
                </span>
              </div>
            </Card3D>

            <Card3D title="Requests / Min" onExpand={() => onNavigate('traffic')}>
              <div className="kpi-footer">
                <span className="kpi-value">{kpis.requestsPerMin.toLocaleString()}</span>
                <span className="delta-pill cyan">
                  Last 60s
                </span>
              </div>
            </Card3D>
          </div>
        </div>

        {/* CENTER COLUMN: 3D Globe + n8n Bar + Remediation Feed */}
        <div className="soc-col-center">
          <div className="globe-stage-card">
            <Globe3D height="100%" activeThreatPulse={pulseKey} blockedIps={feed} />
          </div>

          <div className="n8n-command-bar">
            <div className="n8n-bar-top">
              <div style={{ display: 'flex', alignItems: 'center', gap: 9, fontSize: 13, fontWeight: 500 }}>
                <GitBranch size={15} color="#22e6f5" />
                <span>n8n Auto-Remediation</span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <button
                  type="button"
                  className="icon-action-btn"
                  style={{ width: 28, height: 28 }}
                  onClick={handleRunRemediation}
                  title="Simulate new n8n auto-block"
                >
                  <RefreshCw
                    size={13}
                    style={{
                      transform: isSyncing ? 'rotate(360deg)' : 'none',
                      transition: 'transform 0.5s ease',
                    }}
                  />
                </button>
                <button
                  type="button"
                  className="icon-action-btn"
                  style={{
                    width: 28,
                    height: 28,
                    background: 'rgba(34, 230, 245, 0.14)',
                    borderColor: 'rgba(34, 230, 245, 0.35)',
                    color: '#22e6f5',
                  }}
                  onClick={handleRunRemediation}
                  title="Execute Auto-Block Playbook"
                >
                  <Send size={13} />
                </button>
              </div>
            </div>

            <div className="n8n-bar-bottom">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span
                  style={{
                    padding: '2px 7px',
                    borderRadius: 5,
                    background: 'rgba(255,255,255,0.1)',
                    fontSize: 10.5,
                    fontFamily: 'var(--font-mono)',
                    color: '#d8f3f8',
                  }}
                >
                  API
                </span>
                {feed.length > 0 ? (
                  <>
                    <span style={{ color: 'var(--text-secondary)' }}>Auto-Blocked</span>
                    <strong style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>
                      {lastBlockedIp}
                    </strong>
                    <span style={{ color: 'var(--text-secondary)' }}>via Firewall API</span>
                  </>
                ) : (
                  <span style={{ color: 'var(--text-secondary)' }}>
                    Monitoring Clean Traffic — 0 Auto-Blocks in MySQL
                  </span>
                )}
              </div>
              <button
                type="button"
                className="icon-action-btn"
                style={{ width: 26, height: 26 }}
                onClick={() => onNavigate('automation')}
                title="Open n8n Workflow Studio"
              >
                <Network size={13} color="#22e6f5" />
              </button>
            </div>
          </div>

          <Card3D
            title="Live Intrusion &amp; Block Feed"
            onExpand={() => onNavigate('firewall')}
          >
            <div className="feed-header-row">
              <span>TIME</span>
              <span>TARGET / SOURCE IP</span>
              <span>THREAT</span>
              <span style={{ textAlign: 'right' }}>STATUS</span>
            </div>

            <div className="feed-list">
              {filteredFeed.length === 0 ? (
                <div style={{ padding: '14px 8px', textAlign: 'center', fontSize: 12.5, color: 'var(--text-muted)' }}>
                  No attackers blocked yet — monitoring {feed.length === 0 ? 'clean traffic' : 'filtered records'}.
                </div>
              ) : filteredFeed.slice(0, 4).map((row) => (
                <div
                  key={row.id}
                  className="feed-row"
                  onClick={() => onInspectItem(row)}
                  title={`Click to inspect ${row.ip}`}
                >
                  <div className="feed-time-cell">
                    <span>{row.time}</span>
                    <span className="feed-node-dot" />
                  </div>

                  <div className="feed-target">
                    <div>
                      {row.host}
                      {row.path && <span className="path">{row.path}</span>}
                    </div>
                    <div style={{ fontSize: 10.5, fontFamily: 'var(--font-mono)', color: 'var(--cyan)', opacity: 0.85 }}>
                      {row.ip}
                    </div>
                  </div>

                  <div style={{ color: 'var(--text-secondary)', fontSize: 12, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {row.type}
                  </div>

                  <div style={{ textAlign: 'right' }}>
                    <span className="status-chip blocked">{row.status}</span>
                  </div>
                </div>
              ))}
            </div>
          </Card3D>
        </div>

        {/* RIGHT COLUMN */}
        <div className="soc-col-right">
          <Card3D
            title="Unique Threat IPs"
            onExpand={() => onNavigate('sources')}
          >
            <ActiveThreatGauge count={kpis.activeThreatSources} />
          </Card3D>

          <Card3D
            title="Monitored Requests"
            onExpand={() => onNavigate('traffic')}
          >
            <NginxVolumeChart events={kpis.nginxEvents} bars={charts.nginxBars} />
          </Card3D>

          <Card3D
            title="ML Threat Detection"
            onExpand={() => onNavigate('ml')}
          >
            <div style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', gap: 10 }}>
              <div className="ml-tiles-grid" style={{ flex: 1, marginBottom: 0 }}>
                <div className="ml-mini-tile" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                  <div className="ml-mini-top">
                    <span>High Risk</span>
                    <span className="status-chip high" style={{ padding: '1px 6px', fontSize: 10 }}>
                      High
                    </span>
                  </div>
                  <div className="ml-mini-val">{mlTiles.highRisk}</div>
                </div>

                <div className="ml-mini-tile" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                  <div className="ml-mini-top">
                    <span>Medium</span>
                    <span className="status-chip medium" style={{ padding: '1px 6px', fontSize: 10 }}>
                      Advisory
                    </span>
                  </div>
                  <div className="ml-mini-val">{mlTiles.medium}</div>
                </div>

                <div className="ml-mini-tile" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                  <div className="ml-mini-top">
                    <span>Low</span>
                    <span className="status-chip low" style={{ padding: '1px 6px', fontSize: 10 }}>
                      Low
                    </span>
                  </div>
                  <div className="ml-mini-val">{mlTiles.low.toLocaleString()}</div>
                </div>

                <div className="ml-mini-tile" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                  <div className="ml-mini-top">
                    <span>Blocked</span>
                    <span className="status-chip blocked" style={{ padding: '1px 6px', fontSize: 10 }}>
                      Blocked
                    </span>
                  </div>
                  <div className="ml-mini-val">{mlTiles.blocked}</div>
                </div>
              </div>

              <div>
                <div style={{ fontSize: 12.5, fontWeight: 600, color: '#d7edf2', marginBottom: 6 }}>
                  ML Model Confidence
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {mlConfidence.length === 0 ? (
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                      Waiting for backend ML model metrics...
                    </div>
                  ) : mlConfidence.map((item) => {
                    const Icon = CONF_ICONS[item.icon] || Activity;
                    return (
                      <div key={item.name} className="conf-row">
                        <div className="conf-icon-box">
                          <Icon size={14} color={item.color} />
                        </div>
                        <div style={{ flex: 1 }}>
                          <div
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              fontSize: 12,
                              color: 'var(--text-primary)',
                            }}
                          >
                            <span>{item.name}</span>
                            <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                              {item.value}%
                            </span>
                          </div>
                          <div className="conf-bar-track">
                            <div
                              className="conf-bar-fill"
                              style={{
                                width: `${item.value}%`,
                                backgroundColor: item.color,
                                color: item.color,
                              }}
                            />
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </Card3D>
        </div>
      </div>
    </div>
  );
}
