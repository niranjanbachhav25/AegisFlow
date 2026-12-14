import React, { useState } from 'react';
import { Play, Workflow, ArrowRight, Power } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { PLAYBOOKS_DATA } from '../data/socData';

export default function AutomationPage({ onTriggerAutoBlock }) {
  const [playbooks, setPlaybooks] = useState(PLAYBOOKS_DATA);
  const [lastRun, setLastRun] = useState(null);

  const togglePlaybook = (id) => {
    setPlaybooks((prev) =>
      prev.map((p) => (p.id === id ? { ...p, active: !p.active } : p))
    );
  };

  const runPlaybook = async (pb) => {
    const ip = await onTriggerAutoBlock();
    setPlaybooks((prev) =>
      prev.map((p) => (p.id === pb.id ? { ...p, executions: p.executions + 1 } : p))
    );
    setLastRun(`${pb.name} executed → Auto-Blocked ${ip}`);
  };

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">n8n Playbooks &amp; Automation</h1>
          <p className="page-subtitle">Orchestrated 3D Webhook Pipelines &amp; Autonomous Firewall Remediation</p>
        </div>
        {lastRun && <span className="delta-pill up">{lastRun}</span>}
      </div>

      <div className="subpage-hero-grid">
        <Card3D title="3D n8n Workflow Topology">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 230 }}>
            <Scene3DWidget mode="automation" height="100%" />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-secondary)', marginTop: 10 }}>
            <span>Pipeline: Nginx / AeroTrail → XGBoost → n8n → MySQL Firewall</span>
            <span style={{ color: '#10b981', fontFamily: 'var(--font-mono)' }}>WEBHOOK READY</span>
          </div>
        </Card3D>

        <div className="kpi-2x2-grid">
          <Card3D title="Active Playbooks">
            <div className="kpi-footer">
              <span className="kpi-value">{playbooks.filter((p) => p.active).length}</span>
              <Workflow size={20} color="#22e6f5" />
            </div>
          </Card3D>
          <Card3D title="Total Executions">
            <div className="kpi-footer">
              <span className="kpi-value">
                {playbooks.reduce((acc, p) => acc + p.executions, 0).toLocaleString()}
              </span>
              <span className="delta-pill up">+105%</span>
            </div>
          </Card3D>
          <Card3D title="Avg Execution Time">
            <div className="kpi-footer">
              <span className="kpi-value">240ms</span>
              <span className="delta-pill cyan">Sub-sec</span>
            </div>
          </Card3D>
          <Card3D title="Success Rate">
            <div className="kpi-footer">
              <span className="kpi-value">99.9%</span>
              <span className="delta-pill up">Healthy</span>
            </div>
          </Card3D>
        </div>
      </div>

      <div className="subpage-cards-3">
        {playbooks.map((pb) => (
          <Card3D key={pb.id} title={pb.name}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Trigger: <strong style={{ color: '#22e6f5' }}>{pb.trigger}</strong>
              </div>

              <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 6 }}>
                {pb.steps.map((st, idx) => (
                  <React.Fragment key={st}>
                    <span
                      style={{
                        padding: '4px 8px',
                        borderRadius: 6,
                        background: 'rgba(13, 38, 48, 0.9)',
                        border: '1px solid rgba(56, 189, 208, 0.2)',
                        fontSize: 11,
                      }}
                    >
                      {st}
                    </span>
                    {idx < pb.steps.length - 1 && <ArrowRight size={12} color="#587882" />}
                  </React.Fragment>
                ))}
              </div>

              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-muted)' }}>
                <span>Runs: {pb.executions}</span>
                <span>Avg: {pb.avgTime}</span>
              </div>

              <div style={{ display: 'flex', gap: 8, marginTop: 'auto' }}>
                <button
                  type="button"
                  className="btn-3d"
                  style={{ flex: 1, justifyContent: 'center' }}
                  onClick={() => runPlaybook(pb)}
                >
                  <Play size={13} /> Run Now
                </button>
                <button
                  type="button"
                  className={`btn-3d ${pb.active ? '' : 'ghost'}`}
                  onClick={() => togglePlaybook(pb.id)}
                  title="Toggle workflow state"
                >
                  <Power size={13} />
                </button>
              </div>
            </div>
          </Card3D>
        ))}
      </div>
    </div>
  );
}
