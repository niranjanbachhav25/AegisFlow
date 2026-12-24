import React, { useEffect, useState } from 'react';
import { AlertTriangle, ShieldAlert, CheckCircle2, Zap } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function ThreatsPage({ searchQuery, activeSiteId = 'all', activeSite = null }) {
  const [severityFilter, setSeverityFilter] = useState('All');
  const [alerts, setAlerts] = useState([]);

  const loadAlerts = () => {
    socApi
      .getGatewayLogs(activeSiteId)
      .then((res) => {
        if (Array.isArray(res?.alerts)) setAlerts(res.alerts);
      })
      .catch(() => {});
  };

  useEffect(() => {
    loadAlerts();
  }, [activeSiteId]);

  const filtered = alerts.filter((inc) => {
    const sev = inc.severity || 'High';
    const matchesSev = severityFilter === 'All' || sev === severityFilter;
    const q = searchQuery.toLowerCase().trim();
    const matchesQ =
      !q ||
      String(inc.title || '').toLowerCase().includes(q) ||
      String(inc.host || '').toLowerCase().includes(q) ||
      String(inc.ip || '').includes(q);
    return matchesSev && matchesQ;
  });

  const handleAckAll = async () => {
    try {
      await socApi.acknowledgeAlerts(activeSiteId);
      loadAlerts();
    } catch {
      // ignore
    }
  };

  const activeCount = alerts.filter((a) => !a.acknowledged).length;
  const mitigatedCount = alerts.filter((a) => a.acknowledged).length;

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Threats &amp; Incidents</h1>
          <p className="page-subtitle">
            Real-time MySQL Security Alerts &amp; Incident Triage{activeSite ? ` • ${activeSite.domain}` : ' • All Sites'}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {['All', 'High', 'Medium', 'Low'].map((sev) => (
            <button
              key={sev}
              type="button"
              className={`btn-3d ${severityFilter === sev ? '' : 'ghost'}`}
              onClick={() => setSeverityFilter(sev)}
            >
              {sev}
            </button>
          ))}
          <button type="button" className="btn-3d" onClick={handleAckAll}>
            Acknowledge All
          </button>
        </div>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Threat Vector Telemetry Core">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 230 }}>
            <Scene3DWidget mode="threats" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Synced from MySQL security_alerts</span>
            <span style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>LIVE TELEMETRY</span>
          </div>
        </Card3D>

        <div className="kpi-2x2-grid">
          <Card3D title="Active Unread">
            <div className="kpi-footer">
              <span className="kpi-value">{activeCount}</span>
              <AlertTriangle size={20} color="#ef4444" />
            </div>
          </Card3D>
          <Card3D title="Acknowledged">
            <div className="kpi-footer">
              <span className="kpi-value">{mitigatedCount}</span>
              <CheckCircle2 size={20} color="#10b981" />
            </div>
          </Card3D>
          <Card3D title="Total Alerts">
            <div className="kpi-footer">
              <span className="kpi-value">{alerts.length}</span>
              <Zap size={20} color="#22e6f5" />
            </div>
          </Card3D>
          <Card3D title="High Severity">
            <div className="kpi-footer">
              <span className="kpi-value">{alerts.filter((a) => a.severity === 'High').length}</span>
              <ShieldAlert size={20} color="#f59e0b" />
            </div>
          </Card3D>
        </div>
      </div>

      <Card3D title="Live MySQL Incident Queue">
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Alert Title</th>
              <th>Target</th>
              <th>Source IP</th>
              <th>Details</th>
              <th>Severity</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((inc) => (
              <tr key={inc.id}>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>INC-{inc.id}</td>
                <td style={{ fontWeight: 500 }}>{inc.title}</td>
                <td style={{ color: '#eab308' }}>{inc.host}{inc.path}</td>
                <td style={{ fontFamily: 'var(--font-mono)' }}>{inc.ip}</td>
                <td style={{ color: 'var(--text-secondary)', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {inc.message}
                </td>
                <td>
                  <span className={`status-chip ${(inc.severity || 'high').toLowerCase()}`}>{inc.severity || 'High'}</span>
                </td>
                <td>
                  <span className={`status-chip ${inc.acknowledged ? 'blocked' : 'high'}`}>
                    {inc.acknowledged ? 'Acknowledged' : 'Active'}
                  </span>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20 }}>
                  No real incidents recorded in MySQL yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
