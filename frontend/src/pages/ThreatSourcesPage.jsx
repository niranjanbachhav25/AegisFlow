import React from 'react';
import { Globe2 } from 'lucide-react';
import Card3D from '../components/Card3D';
import AdvancedGlobe3D from '../components/AdvancedGlobe3D';
import { ActiveThreatGauge } from '../components/ThreatCharts';

export default function ThreatSourcesPage({ feed = [], liveAnalytics, searchQuery = '', onInspectItem }) {
  const filtered = feed.filter((s) => {
    const q = searchQuery.toLowerCase().trim();
    return (
      !q ||
      String(s.ip || '').includes(q) ||
      String(s.country || '').toLowerCase().includes(q) ||
      String(s.type || '').toLowerCase().includes(q) ||
      String(s.rule || '').toLowerCase().includes(q)
    );
  });

  const uniqueCount = liveAnalytics?.kpis?.activeThreatSources ?? feed.length;

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Active Threat Sources</h1>
          <p className="page-subtitle">Real MySQL Attacker IPs, Origin Arcs &amp; Blocklist Intelligence</p>
        </div>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Global Origin Vector Map (Live MySQL)">
          <div style={{ flex: 1, minHeight: 255 }}>
            <AdvancedGlobe3D height="100%" blockedIps={feed} />
          </div>
        </Card3D>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <Card3D title="Unique Threat IPs">
            <ActiveThreatGauge count={uniqueCount} />
          </Card3D>
          <div className="kpi-2x2-grid">
            <Card3D title="Total Blocked">
              <div className="kpi-footer">
                <span className="kpi-value" style={{ fontSize: 20 }}>
                  {feed.filter((f) => f.status === 'BLOCKED').length}
                </span>
                <Globe2 size={18} color="#22e6f5" />
              </div>
            </Card3D>
            <Card3D title="Latest IP">
              <div className="kpi-footer">
                <span className="kpi-value" style={{ fontSize: 15, fontFamily: 'var(--font-mono)' }}>
                  {feed[0]?.ip || 'None'}
                </span>
                <span className="delta-pill cyan">Live</span>
              </div>
            </Card3D>
          </div>
        </div>
      </div>

      <Card3D title="Tracked Attacker IPs (From MySQL)">
        <table className="data-table">
          <thead>
            <tr>
              <th>Attacker IP</th>
              <th>Target Path</th>
              <th>Vector</th>
              <th>Rule</th>
              <th>Confidence</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((src) => (
              <tr key={src.id || src.ip} onClick={() => onInspectItem?.(src)}>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>{src.ip}</td>
                <td style={{ color: '#eab308' }}>{src.host}{src.path}</td>
                <td>{src.type}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>{src.rule}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#f59e0b' }}>{src.confidence}/100</td>
                <td>
                  <span className={`status-chip ${src.status === 'BLOCKED' ? 'blocked' : 'medium'}`}>
                    {src.status}
                  </span>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20 }}>
                  No attacker IPs recorded in MySQL yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
