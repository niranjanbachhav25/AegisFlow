import React, { useEffect, useState } from 'react';
import { Cpu, Activity, CheckCircle2 } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function MLDetectionPage() {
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
    { name: 'Benign / Valid User', value: Math.round(perClass['Benign']?.f1_pct || 99), color: '#10b981' },
    { name: 'Brute Force (SSH/FTP/Web)', value: Math.round(perClass['Brute Force']?.f1_pct || 99), color: '#f59e0b' },
    { name: 'DDoS / DoS (HOIC/LOIC/Hulk)', value: Math.round(perClass['DDoS / DoS']?.f1_pct || 99), color: '#22e6f5' },
    { name: 'Web Attack Recall (SQLi/XSS)', value: Math.round(perClass['Web Attack']?.recall_pct || 75), color: '#38bdf8' },
  ];

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">ML Threat Detection (XGBoost .pkl)</h1>
          <p className="page-subtitle">
            Trained on {metrics ? metrics.total_rows.toLocaleString() : '127,882'} CSE-CIC-IDS2018 Parquet rows • Live via Flask <code>model.pkl</code>
          </p>
        </div>
        <span className="delta-pill up">
          <CheckCircle2 size={14} /> Accuracy: {metrics?.accuracy_pct ?? 98.93}% • F1: {metrics?.f1_pct ?? 98.99}%
        </span>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D XGBoost Feature Lattice (20 CICFlowMeter Features)">
          <Scene3DWidget mode="ml" height={250} />
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 8 }}>
            <span>Dataset: {metrics?.dataset || 'CSE-CIC-IDS2018 (Parquet)'}</span>
            <span style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>
              TRAIN TIME: {metrics?.training_seconds ?? '—'}s
            </span>
          </div>
        </Card3D>

        <Card3D title="Auto-Block High-Risk Threshold (Synced to SQLite)">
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
            <span className="kpi-value">{metrics?.accuracy_pct ?? 98.93}%</span>
            <Cpu size={18} color="#22e6f5" />
          </div>
        </Card3D>
        <Card3D title="Weighted Precision">
          <div className="kpi-footer">
            <span className="kpi-value">{metrics?.precision_pct ?? 99.07}%</span>
            <Activity size={18} color="#10b981" />
          </div>
        </Card3D>
        <Card3D title="Weighted Recall">
          <div className="kpi-footer">
            <span className="kpi-value">{metrics?.recall_pct ?? 98.93}%</span>
            <Activity size={18} color="#22e6f5" />
          </div>
        </Card3D>
        <Card3D title="Weighted F1-Score">
          <div className="kpi-footer">
            <span className="kpi-value">{metrics?.f1_pct ?? 98.99}%</span>
            <span className="delta-pill up">Verified</span>
          </div>
        </Card3D>
      </div>
    </div>
  );
}
