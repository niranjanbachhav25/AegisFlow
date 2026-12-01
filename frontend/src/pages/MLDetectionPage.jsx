import React, { useState } from 'react';
import { Cpu, Activity, RefreshCw } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { ML_CONFIDENCE, ML_MODELS_LIST } from '../data/socData';

export default function MLDetectionPage() {
  const [threshold, setThreshold] = useState(90);
  const [retrainedAt, setRetrainedAt] = useState('14m ago');

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">ML Threat Detection</h1>
          <p className="page-subtitle">Random Forest &amp; XGBoost Ensemble Lattice • Real-Time Scoring</p>
        </div>
        <button
          type="button"
          className="btn-3d"
          onClick={() => setRetrainedAt('Just now')}
        >
          <RefreshCw size={14} /> Hot-Reload Weights ({retrainedAt})
        </button>
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D Ensemble Feature Lattice (RF / XGBoost)">
          <Scene3DWidget mode="ml" height={250} />
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 8 }}>
            <span>27-Node Spatial Feature Tensor</span>
            <span style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>AVG LATENCY: 3.2ms</span>
          </div>
        </Card3D>

        <Card3D title="Auto-Block Confidence Threshold">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}>
              <span style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
                Trigger n8n Remediation when confidence exceeds:
              </span>
              <span className="kpi-value" style={{ color: '#22e6f5' }}>{threshold}%</span>
            </div>
            <input
              type="range"
              min={70}
              max={99}
              value={threshold}
              onChange={(e) => setThreshold(Number(e.target.value))}
              style={{ width: '100%', accentColor: '#22e6f5', cursor: 'pointer' }}
            />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 4 }}>
              {ML_CONFIDENCE.map((m) => (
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

      <div className="subpage-cards-3">
        {ML_MODELS_LIST.map((model) => (
          <Card3D key={model.id} title={model.name}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: 6 }}>
                  <Cpu size={14} color="#22e6f5" /> {model.engine}
                </span>
                <span className="status-chip blocked">{model.status}</span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 8, marginTop: 4 }}>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Accuracy</span></div>
                  <div className="ml-mini-val" style={{ fontSize: 17 }}>{model.accuracy}</div>
                </div>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Latency</span></div>
                  <div className="ml-mini-val" style={{ fontSize: 17 }}>{model.latency}</div>
                </div>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Precision</span></div>
                  <div className="ml-mini-val" style={{ fontSize: 17 }}>{model.precision}</div>
                </div>
                <div className="ml-mini-tile">
                  <div className="ml-mini-top"><span>Recall</span></div>
                  <div className="ml-mini-val" style={{ fontSize: 17 }}>{model.recall}</div>
                </div>
              </div>
              <div style={{ fontSize: 11.5, color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: 6 }}>
                <Activity size={13} color="#10b981" /> Streaming telemetry verified
              </div>
            </div>
          </Card3D>
        ))}
      </div>
    </div>
  );
}
