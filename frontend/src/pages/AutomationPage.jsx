import React, { useState } from 'react';
import { Play, Workflow, ArrowRight, Power } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function AutomationPage({ liveAnalytics, activeSiteId = 'all', onRefreshAnalytics, onTriggerAutoBlock }) {
  const [lastRun, setLastRun] = useState(null);
  const automation = liveAnalytics?.automation || {};
  const playbooks = automation.playbooks || [];
  const totalExecutions = automation.totalExecutions ?? 0;
  const autoBlockedCount = automation.autoBlockedCount ?? 0;
  const n8nOnline = Boolean(automation.n8nOnline);
  const mlLatencyMs = automation.mlLatencyMs;

  const toggleAutoBlock = async (pb) => {
    if (pb.id !== 'pb-autoblock') return;
    try {
      await socApi.updateSettings({ autoBlockEnabled: !pb.active }, activeSiteId);
      if (onRefreshAnalytics) await onRefreshAnalytics();
    } catch {
      // ignore if backend offline
    }
  };

  const runPlaybook = async (pb) => {
    const ip = await onTriggerAutoBlock();
    if (onRefreshAnalytics) await onRefreshAnalytics();
    setLastRun(`${pb.name} executed → Auto-Blocked ${ip} in MySQL`);
  };

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">n8n Playbooks &amp; Automation</h1>
          <p className="page-subtitle">Real-Time n8n Webhook Pipelines &amp; Autonomous MySQL Remediation</p>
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
            <span style={{ color: n8nOnline ? '#10b981' : '#f59e0b', fontFamily: 'var(--font-mono)' }}>
              {n8nOnline ? 'N8N WEBHOOK LIVE (:5678)' : 'N8N OFFLINE (:5678)'}
            </span>
          </div>
        </Card3D>

        <div className="kpi-2x2-grid">
          <Card3D title="Active Playbooks">
            <div className="kpi-footer">
              <span className="kpi-value">{playbooks.filter((p) => p.active).length}</span>
              <Workflow size={20} color="#22e6f5" />
            </div>
          </Card3D>
          <Card3D title="Total Logged Runs">
            <div className="kpi-footer">
              <span className="kpi-value">{totalExecutions.toLocaleString()}</span>
              <span className="delta-pill cyan">MySQL Live</span>
            </div>
          </Card3D>
          <Card3D title="ML Inference Speed">
            <div className="kpi-footer">
              <span className="kpi-value">{mlLatencyMs !== null && mlLatencyMs !== undefined ? `${mlLatencyMs}ms` : '—'}</span>
              <span className={`delta-pill ${mlLatencyMs !== null && mlLatencyMs !== undefined ? 'up' : 'amber'}`}>
                {mlLatencyMs !== null && mlLatencyMs !== undefined ? 'Flask .pkl' : 'Offline'}
              </span>
            </div>
          </Card3D>
          <Card3D title="n8n Auto-Blocks">
            <div className="kpi-footer">
              <span className="kpi-value">{autoBlockedCount}</span>
              <span className={`delta-pill ${n8nOnline ? 'up' : 'amber'}`}>
                {n8nOnline ? 'n8n Online' : 'n8n Offline'}
              </span>
            </div>
          </Card3D>
        </div>
      </div>

      <div className="subpage-cards-3">
        {playbooks.length === 0 ? (
          <Card3D title="n8n Automation Pipelines">
            <div style={{ padding: 16, fontSize: 13, color: 'var(--text-muted)' }}>
              Connecting to Node SOC backend to load live n8n telemetry from MySQL...
            </div>
          </Card3D>
        ) : (
          playbooks.map((pb) => (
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
                  <span>MySQL Runs: {pb.executions}</span>
                  <span>ML Latency: {pb.avgTime}</span>
                </div>

                <div style={{ display: 'flex', gap: 8, marginTop: 'auto' }}>
                  <button
                    type="button"
                    className="btn-3d"
                    style={{ flex: 1, justifyContent: 'center' }}
                    onClick={() => runPlaybook(pb)}
                  >
                    <Play size={13} /> Test Trigger
                  </button>
                  <button
                    type="button"
                    className={`btn-3d ${pb.active ? '' : 'ghost'}`}
                    onClick={() => toggleAutoBlock(pb)}
                    title={pb.id === 'pb-autoblock' ? 'Toggle Auto-Block in MySQL settings' : 'Pipeline status'}
                  >
                    <Power size={13} />
                  </button>
                </div>
              </div>
            </Card3D>
          ))
        )}
      </div>
    </div>
  );
}
