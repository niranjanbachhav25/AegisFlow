import React from 'react';
import { Shield, Plus, Power } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function FirewallPage({ feed = [], activeSiteId = 'all', activeSite = null, firewallRules = [], onRefreshAnalytics, onTriggerAutoBlock }) {
  const toggleRule = async (id) => {
    try {
      await socApi.toggleFirewallRule(id, activeSiteId);
      if (onRefreshAnalytics) await onRefreshAnalytics();
    } catch {
      // ignore
    }
  };

  const blockedFeed = feed.filter((f) => f.status === 'BLOCKED');

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Firewall &amp; Auto-Remediation</h1>
          <p className="page-subtitle">
            3D Packet Inspection Layers &amp; WAF Rules{activeSite ? ` • ${activeSite.domain}` : ' • All Sites'}
          </p>
        </div>
        <button type="button" className="btn-3d" onClick={onTriggerAutoBlock}>
          <Plus size={15} /> Test Firewall API Block
        </button>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Edge Firewall Inspection Planes">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 230 }}>
            <Scene3DWidget mode="firewall" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Tiered Defense: &lt;20 Allow • 20–80 Challenge • &gt;80 Auto-Block</span>
            <span style={{ color: '#34d399', fontFamily: 'var(--font-mono)' }}>
              {firewallRules.filter((r) => r.enabled).length} RULES ACTIVE
            </span>
          </div>
        </Card3D>

        <Card3D title="Recent API Remediation Stream (MySQL)" disableTilt>
          <div className="feed-list">
            {blockedFeed.length === 0 ? (
              <div style={{ padding: 20, textAlign: 'center', fontSize: 12.5, color: 'var(--text-muted)' }}>
                No blocked IPs in MySQL yet.
              </div>
            ) : (
              blockedFeed.slice(0, 5).map((row) => (
                <div key={row.id} className="feed-row">
                  <div className="feed-time-cell">
                    <span>{row.time}</span>
                    <span className="feed-node-dot" />
                  </div>
                  <div className="feed-target">
                    {row.ip} <span className="path">→ {row.host}</span>
                  </div>
                  <div style={{ color: 'var(--text-secondary)' }}>{row.type}</div>
                  <div style={{ textAlign: 'right' }}>
                    <span className="status-chip blocked">{row.status}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card3D>
      </div>

      <Card3D title="Active Edge Firewall Rules (Live MySQL Hit Counts)" disableTilt>
        <table className="data-table">
          <thead>
            <tr>
              <th>Rule ID</th>
              <th>Policy Name</th>
              <th>Target Scope</th>
              <th>Action</th>
              <th>Blocked Hits</th>
              <th>State</th>
            </tr>
          </thead>
          <tbody>
            {firewallRules.map((r) => (
              <tr key={r.id}>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>{r.id}</td>
                <td style={{ fontWeight: 500 }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                    <Shield size={14} color="#22e6f5" />
                    {r.name}
                  </span>
                </td>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#eab308' }}>{r.scope}</td>
                <td>{r.action}</td>
                <td style={{ fontFamily: 'var(--font-mono)' }}>{Number(r.hits || 0).toLocaleString()}</td>
                <td>
                  <button
                    type="button"
                    className={`btn-3d ${r.enabled ? '' : 'ghost'}`}
                    style={{ padding: '4px 10px', fontSize: 11.5 }}
                    onClick={() => toggleRule(r.id)}
                  >
                    <Power size={12} />
                    {r.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                </td>
              </tr>
            ))}
            {firewallRules.length === 0 && (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20 }}>
                  Loading firewall rules from MySQL...
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
