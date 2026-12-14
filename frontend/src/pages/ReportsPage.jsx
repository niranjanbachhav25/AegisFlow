import React, { useState } from 'react';
import { Download, FileCheck2 } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { LOGS_DATA } from '../data/socData';

export default function ReportsPage({ searchQuery }) {
  const [exportedMsg, setExportedMsg] = useState('');

  const filtered = LOGS_DATA.filter((log) => {
    const q = searchQuery.toLowerCase().trim();
    return (
      !q ||
      log.event.toLowerCase().includes(q) ||
      log.actor.toLowerCase().includes(q) ||
      log.id.toLowerCase().includes(q)
    );
  });

  const handleExport = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegisflow-soc-audit-logs.json';
    a.click();
    URL.revokeObjectURL(url);
    setExportedMsg('Audit bundle downloaded (JSON)');
    setTimeout(() => setExportedMsg(''), 3000);
  };

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Reports &amp; Forensic Logs</h1>
          <p className="page-subtitle">Immutable SOC Audit Trail, n8n Action Ledger &amp; Compliance Exports</p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          {exportedMsg && (
            <span className="delta-pill up">
              <FileCheck2 size={13} /> {exportedMsg}
            </span>
          )}
          <button type="button" className="btn-3d" onClick={handleExport}>
            <Download size={15} /> Export JSON Report
          </button>
        </div>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Cryptographic Audit Vault">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 220 }}>
            <Scene3DWidget mode="vault" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Immutable MySQL Ledger • {filtered.length} Forensic Entries</span>
            <span style={{ color: '#34d399', fontFamily: 'var(--font-mono)' }}>SHA-256 VERIFIED</span>
          </div>
        </Card3D>

        <div className="kpi-2x2-grid">
          <Card3D title="Logs Indexed (24h)">
            <div className="kpi-footer">
              <span className="kpi-value">983.4K</span>
              <span className="delta-pill cyan">Synced</span>
            </div>
          </Card3D>
          <Card3D title="SLA Compliance">
            <div className="kpi-footer">
              <span className="kpi-value">99.98%</span>
              <span className="delta-pill up">SOC2</span>
            </div>
          </Card3D>
          <Card3D title="Auto-Remediations">
            <div className="kpi-footer">
              <span className="kpi-value">532</span>
              <span className="delta-pill up">Verified</span>
            </div>
          </Card3D>
          <Card3D title="Retention Window">
            <div className="kpi-footer">
              <span className="kpi-value">90d</span>
              <span className="delta-pill cyan">Immutable</span>
            </div>
          </Card3D>
        </div>
      </div>

      <Card3D title="Forensic Event Stream" disableTilt>
        <table className="data-table">
          <thead>
            <tr>
              <th>Log ID</th>
              <th>Timestamp (UTC)</th>
              <th>Actor / Engine</th>
              <th>Event</th>
              <th>Result</th>
              <th>Severity</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((log) => (
              <tr key={log.id}>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>{log.id}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>{log.ts}</td>
                <td>{log.actor}</td>
                <td>{log.event}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#34d399' }}>{log.result}</td>
                <td>
                  <span
                    className={`status-chip ${
                      log.severity === 'High' ? 'high' : log.severity === 'Medium' ? 'medium' : 'low'
                    }`}
                  >
                    {log.severity}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
