import React, { useState } from 'react';
import { Shield, Plus, Power } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { FIREWALL_RULES } from '../data/socData';

export default function FirewallPage({ feed, onTriggerAutoBlock }) {
  const [rules, setRules] = useState(FIREWALL_RULES);

  const toggleRule = (id) => {
    setRules((prev) =>
      prev.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r))
    );
  };

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Firewall &amp; Auto-Remediation</h1>
          <p className="page-subtitle">3D Packet Inspection Layers, Edge WAF Rules &amp; Live MySQL Blocks</p>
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
            <span style={{ color: '#34d399', fontFamily: 'var(--font-mono)' }}>3 GATES ACTIVE</span>
          </div>
        </Card3D>

        <Card3D title="Recent API Remediation Stream" disableTilt>
          <div className="feed-list">
            {feed.slice(0, 5).map((row) => (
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
            ))}
          </div>
        </Card3D>
      </div>

      <Card3D title="Active Edge Firewall Rules" disableTilt>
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
            {rules.map((r) => (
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
                <td style={{ fontFamily: 'var(--font-mono)' }}>{r.hits.toLocaleString()}</td>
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
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
