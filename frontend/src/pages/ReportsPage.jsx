import React, { useEffect, useState } from 'react';
import { Download, FileCheck2 } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function ReportsPage({ searchQuery = '', activeSiteId = 'all', activeSite = null }) {
  const [exportedMsg, setExportedMsg] = useState('');
  const [logs, setLogs] = useState([]);
  const [stats, setStats] = useState({ allowedCount: 0, suspiciousCount: 0, hackerBlockedCount: 0 });

  useEffect(() => {
    socApi
      .getGatewayLogs(activeSiteId)
      .then((res) => {
        if (Array.isArray(res?.logs)) setLogs(res.logs);
        if (res?.stats) setStats(res.stats);
      })
      .catch(() => {});
  }, [activeSiteId]);

  const filtered = logs.filter((log) => {
    const q = searchQuery.toLowerCase().trim();
    return (
      !q ||
      String(log.ip || '').toLowerCase().includes(q) ||
      String(log.path || '').toLowerCase().includes(q) ||
      String(log.threat_type || '').toLowerCase().includes(q) ||
      String(log.verdict || '').toLowerCase().includes(q)
    );
  });

  const handleExport = () => {
    const blob = new Blob([JSON.stringify(filtered, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegisflow-mysql-forensic-logs.json';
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
          <p className="page-subtitle">
            Real MySQL Traffic Ledger &amp; Compliance Exports{activeSite ? ` • ${activeSite.domain}` : ' • All Sites'}
          </p>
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
            <span>MySQL website_logs • {filtered.length} Records</span>
            <span style={{ color: '#34d399', fontFamily: 'var(--font-mono)' }}>MYSQL LIVE</span>
          </div>
        </Card3D>

        <div className="kpi-2x2-grid">
          <Card3D title="Logs Recorded">
            <div className="kpi-footer">
              <span className="kpi-value">{logs.length}</span>
              <span className="delta-pill cyan">MySQL</span>
            </div>
          </Card3D>
          <Card3D title="Valid Visits">
            <div className="kpi-footer">
              <span className="kpi-value">{stats.allowedCount}</span>
              <span className="delta-pill up">Allowed</span>
            </div>
          </Card3D>
          <Card3D title="Challenges">
            <div className="kpi-footer">
              <span className="kpi-value">{stats.suspiciousCount}</span>
              <span className="delta-pill amber">Captcha</span>
            </div>
          </Card3D>
          <Card3D title="Blocked Attacks">
            <div className="kpi-footer">
              <span className="kpi-value">{stats.hackerBlockedCount}</span>
              <span className="delta-pill down">Blocked</span>
            </div>
          </Card3D>
        </div>
      </div>

      <Card3D title="Live Forensic Event Stream (MySQL)">
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Timestamp</th>
              <th>Source IP</th>
              <th>Request</th>
              <th>Threat Type</th>
              <th>ML Score</th>
              <th>Verdict</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((log) => (
              <tr key={log.id}>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>LOG-{log.id}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)', fontSize: 11.5 }}>
                  {new Date(log.created_at).toLocaleTimeString()}
                </td>
                <td style={{ fontFamily: 'var(--font-mono)' }}>{log.ip}</td>
                <td style={{ color: '#eab308' }}>{log.method} {log.path}</td>
                <td>{log.threat_type}</td>
                <td style={{ fontFamily: 'var(--font-mono)' }}>{log.ml_score}%</td>
                <td>
                  <span
                    className={`status-chip ${
                      log.verdict === 'ALLOWED' ? 'blocked' : log.verdict === 'CHALLENGE_CAPTCHA' ? 'medium' : 'high'
                    }`}
                  >
                    {log.verdict}
                  </span>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20 }}>
                  No traffic logs recorded in MySQL yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
