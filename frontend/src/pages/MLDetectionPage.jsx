import React, { useEffect, useState } from 'react';
import { Cpu, Activity, CheckCircle2 } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function MLDetectionPage({ services = {} }) {
  const [threshold, setThreshold] = useState(80);
  const [metrics, setMetrics] = useState(null);

  useEffect(() => {
    socApi
      .getMlMetrics()
      .then((res) => {
        if (res?.metrics) setMetrics(res.metrics);
      })
      .catch(() => {});
    socApi
      .getSettings()
      .then((res) => {
        if (res?.settings?.highRiskThreshold) setThreshold(res.settings.highRiskThreshold);
      })
      .catch(() => {});
  }, []);

  const handleThresholdChange = async (val) => {
    setThreshold(val);
    try {
      await socApi.updateSettings({ highRiskThreshold: val });
    } catch {
      // ignore
    }
  };

  const perClass = metrics?.per_class || {};
  const bars = [
    { name: 'Benign / Valid User', value: Math.round(perClass['Benign']?.f1_pct || 0), color: '#10b981' },
    { name: 'Brute Force (SSH/FTP/Web)', value: Math.round(perClass['Brute Force']?.f1_pct || 0), color: '#f59e0b' },
    { name: 'DDoS / DoS (HOIC/LOIC/Hulk)', value: Math.round(perClass['DDoS / DoS']?.f1_pct || 0), color: '#22e6f5' },
    { name: 'Web Attack Recall (SQLi/XSS)', value: Math.round(perClass['Web Attack']?.recall_pct || 0), color: '#38bdf8' },
  ];

  const fmtPct = (v) => (v !== undefined && v !== null ? `${v}%` : '—');
  const fmtTablePct = (v) => (v !== undefined && v !== null ? `${Number(v).toFixed(2)}%` : '—');

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">ML Threat Detection (XGBoost .pkl)</h1>
          <p className="page-subtitle">
            {metrics
              ? `Trained on ${metrics.total_rows.toLocaleString()} ${metrics.dataset} rows • Flask ${services.ml ? 'Online (:5000)' : 'Offline (Rules Fallback)'}`
              : 'Loading model_metrics.json from backend...'}
          </p>
        </div>
        <span className={`delta-pill ${services.ml ? 'up' : 'amber'}`}>
          <CheckCircle2 size={14} /> Accuracy: {fmtPct(metrics?.accuracy_pct)} • F1: {fmtPct(metrics?.f1_pct)}
        </span>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D XGBoost Feature Lattice (20 CICFlowMeter Features)">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 240 }}>
            <Scene3DWidget mode="ml" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Dataset: {metrics?.dataset || '—'}</span>
            <span style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>
              TRAIN TIME: {metrics?.training_seconds ?? '—'}s
            </span>
          </div>
        </Card3D>

        <Card3D title="Auto-Block High-Risk Threshold (Synced to MySQL)">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 15 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}>
              <span style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
                Auto-block IP when threat score exceeds:
              </span>
              <span className="kpi-value" style={{ color: '#22e6f5' }}>{threshold}%</span>
            </div>
            <input
              type="range"
              min={65}
              max={98}
              value={threshold}
              onChange={(e) => handleThresholdChange(Number(e.target.value))}
              style={{ width: '100%', accentColor: '#22e6f5', cursor: 'pointer' }}
            />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {bars.map((m) => (
                <div key={m.name}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5 }}>
                    <span>{m.name}</span>
                    <span style={{ fontFamily: 'var(--font-mono)', color: m.color }}>{m.value}%</span>
                  </div>
                  <div className="conf-bar-track">
                    <div
                      className="conf-bar-fill"
                      style={{ width: `${m.value}%`, backgroundColor: m.color, color: m.color }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Card3D>
      </div>

      <div className="subpage-cards-4">
        <Card3D title="Model Accuracy">
          <div className="kpi-footer">
            <span className="kpi-value">{fmtPct(metrics?.accuracy_pct)}</span>
            <Cpu size={18} color="#22e6f5" />
          </div>
        </Card3D>
        <Card3D title="Weighted Precision">
          <div className="kpi-footer">
            <span className="kpi-value">{fmtPct(metrics?.precision_pct)}</span>
            <Activity size={18} color="#10b981" />
          </div>
        </Card3D>
        <Card3D title="Weighted Recall">
          <div className="kpi-footer">
            <span className="kpi-value">{fmtPct(metrics?.recall_pct)}</span>
            <Activity size={18} color="#22e6f5" />
          </div>
        </Card3D>
        <Card3D title="Weighted F1-Score">
          <div className="kpi-footer">
            <span className="kpi-value">{fmtPct(metrics?.f1_pct)}</span>
            <span className={`delta-pill ${services.ml ? 'up' : 'amber'}`}>
              {services.ml ? 'Flask Live' : 'Offline'}
            </span>
          </div>
        </Card3D>
      </div>

      <Card3D title="Per-Class XGBoost Evaluation &amp; CICFlowMeter Inference Pipeline">
        <table className="data-table">
          <thead>
            <tr>
              <th>Traffic Class</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>F1-Score</th>
              <th>Action Policy</th>
            </tr>
          </thead>
          <tbody>
            {[
              { name: 'Benign', label: 'Benign / Valid User', p: perClass['Benign']?.precision_pct, r: perClass['Benign']?.recall_pct, f1: perClass['Benign']?.f1_pct, action: 'ALLOWED (< 20%)', chip: 'blocked' },
              { name: 'Brute Force', label: 'Brute Force (SSH / FTP / Web Login)', p: perClass['Brute Force']?.precision_pct, r: perClass['Brute Force']?.recall_pct, f1: perClass['Brute Force']?.f1_pct, action: 'AUTO-BLOCK (> 80%)', chip: 'high' },
              { name: 'DDoS / DoS', label: 'DDoS / DoS Burst Traffic', p: perClass['DDoS / DoS']?.precision_pct, r: perClass['DDoS / DoS']?.recall_pct, f1: perClass['DDoS / DoS']?.f1_pct, action: 'AUTO-BLOCK (> 80%)', chip: 'high' },
              { name: 'Web Attack', label: 'Web Attack (SQLi / XSS / /wp-admin)', p: perClass['Web Attack']?.precision_pct, r: perClass['Web Attack']?.recall_pct, f1: perClass['Web Attack']?.f1_pct, action: 'CHALLENGE / BLOCK', chip: 'medium' },
            ].map((row) => (
              <tr key={row.name}>
                <td style={{ fontWeight: 500 }}>{row.label}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#34d399' }}>{fmtTablePct(row.p)}</td>
                <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>{fmtTablePct(row.r)}</td>
                <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{fmtTablePct(row.f1)}</td>
                <td><span className={`status-chip ${row.chip}`}>{row.action}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card3D>
    </div>
  );
}
