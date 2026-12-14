import React, { useState } from 'react';
import { AlertTriangle, ShieldAlert, CheckCircle2, Zap } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { INCIDENTS_DATA } from '../data/socData';

export default function ThreatsPage({ searchQuery }) {
  const [severityFilter, setSeverityFilter] = useState('All');
  const [incidents, setIncidents] = useState(INCIDENTS_DATA);

  const filtered = incidents.filter((inc) => {
    const matchesSev = severityFilter === 'All' || inc.severity === severityFilter;
    const q = searchQuery.toLowerCase().trim();
    const matchesQ =
      !q ||
      inc.title.toLowerCase().includes(q) ||
      inc.target.toLowerCase().includes(q) ||
      inc.sourceIp.includes(q);
    return matchesSev && matchesQ;
  });

  const handleMitigate = (id) => {
    setIncidents((prev) =>
      prev.map((item) => (item.id === id ? { ...item, status: 'Auto-Mitigated' } : item))
    );
  };

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Threats &amp; Incidents</h1>
          <p className="page-subtitle">Real-time 3D Threat Vector Correlation &amp; Incident Triage</p>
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
        </div>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Threat Vector Telemetry Core">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 230 }}>
            <Scene3DWidget mode="threats" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Active Vector Rings: DDoS / Brute Force / SQLi</span>
            <span style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>LIVE TELEMETRY</span>
          </div>
        </Card3D>

        <div className="kpi-2x2-grid">
          <Card3D title="Active Triage">
            <div className="kpi-footer">
              <span className="kpi-value">
                {incidents.filter((i) => i.status === 'Active Triage').length}
              </span>
              <AlertTriangle size={20} color="#ef4444" />
            </div>
          </Card3D>
          <Card3D title="Auto-Mitigated">
            <div className="kpi-footer">
              <span className="kpi-value">
                {incidents.filter((i) => i.status === 'Auto-Mitigated').length}
              </span>
              <CheckCircle2 size={20} color="#10b981" />
            </div>
          </Card3D>
          <Card3D title="Mean Time to Block">
            <div className="kpi-footer">
              <span className="kpi-value">180ms</span>
              <Zap size={20} color="#22e6f5" />
            </div>
          </Card3D>
          <Card3D title="Peak Risk Score">
            <div className="kpi-footer">
              <span className="kpi-value">98.2%</span>
              <ShieldAlert size={20} color="#f59e0b" />
            </div>
          </Card3D>
        </div>
      </div>

      <Card3D title="Incident Queue" disableTilt>
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Incident</th>
              <th>Target</th>
              <th>Source IP</th>
              <th>Vector</th>
              <th>ML Score</th>
              <th>Severity</th>
              <th>Status</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((inc) => (
              <tr key={inc.id}>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>{inc.id}</td>
                <td style={{ fontWeight: 500 }}>{inc.title}</td>
                <td style={{ color: '#eab308' }}>{inc.target}</td>
                <td style={{ fontFamily: 'var(--font-mono)' }}>{inc.sourceIp}</td>
                <td>{inc.vector}</td>
                <td style={{ fontFamily: 'var(--font-mono)' }}>{inc.mlScore}</td>
                <td>
                  <span className={`status-chip ${inc.severity.toLowerCase()}`}>{inc.severity}</span>
                </td>
                <td>
                  <span className={`status-chip ${inc.status === 'Auto-Mitigated' ? 'blocked' : 'high'}`}>
                    {inc.status}
                  </span>
                </td>
                <td>
                  {inc.status !== 'Auto-Mitigated' ? (
                    <button
                      type="button"
                      className="btn-3d"
                      style={{ padding: '4px 10px', fontSize: 11.5 }}
                      onClick={() => handleMitigate(inc.id)}
                    >
                      Block IP
                    </button>
                  ) : (
                    <span style={{ fontSize: 11.5, color: '#34d399' }}>Mitigated</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
