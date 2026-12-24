import React, { useCallback, useEffect, useState } from 'react';
import {
  Cpu,
  Activity,
  CheckCircle2,
  GitCompare,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  Zap,
  AlertCircle,
  X,
  Eye,
  EyeOff,
} from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function MLDetectionPage({ services = {} }) {
  const [threshold, setThreshold] = useState(80);
  const [metrics, setMetrics] = useState(null);
  const [modelsData, setModelsData] = useState({
    models: [],
    activeModel: null,
    shadowModel: null,
    flaskOnline: false,
    comparisonSummary: {
      totalComparisons: 0,
      agreedCount: 0,
      disagreements: 0,
      agreementRatePct: 100,
      avgScoreDelta: 0,
      avgActiveLatencyMs: 0,
      avgShadowLatencyMs: 0,
    },
    recentComparisons: [],
  });
  const [busyId, setBusyId] = useState(null);
  const [testing, setTesting] = useState(false);
  const [divergedOnly, setDivergedOnly] = useState(false);
  const [toast, setToast] = useState(null);
  const [showRegister, setShowRegister] = useState(false);

  // Register new model form state
  const [regVersion, setRegVersion] = useState('');
  const [regName, setRegName] = useState('');
  const [regFilePath, setRegFilePath] = useState('');
  const [regAlgorithm, setRegAlgorithm] = useState('XGBoost (XGBClassifier multi:softprob)');
  const [regAccuracy, setRegAccuracy] = useState('99.10');
  const [regF1, setRegF1] = useState('99.05');
  const [regFpr, setRegFpr] = useState('0.95');
  const [regNotes, setRegNotes] = useState('');

  const showToast = (type, text) => {
    setToast({ type, text });
    setTimeout(() => setToast(null), 3500);
  };

  const loadModels = useCallback(async () => {
    try {
      const res = await socApi.listMlModels();
      if (res && Array.isArray(res.models)) {
        setModelsData(res);
      }
    } catch {
      // keep existing UI state if backend unreachable
    }
  }, []);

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
    loadModels();
  }, [loadModels]);

  const handleThresholdChange = async (val) => {
    setThreshold(val);
    try {
      await socApi.updateSettings({ highRiskThreshold: val });
    } catch {
      // ignore
    }
  };

  const handleActivate = async (model) => {
    setBusyId(model.id);
    try {
      const res = await socApi.activateMlModel(model.id);
      await loadModels();
      showToast(
        'success',
        `Promoted ${model.version} to Active${res.flaskSynced ? ' (Flask hot-reloaded)' : ' (Saved in MySQL)'}`
      );
    } catch (err) {
      showToast('error', err.message || 'Activation failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleShadow = async (model) => {
    setBusyId(model.id);
    try {
      const res = await socApi.toggleShadowMlModel(model.id);
      await loadModels();
      showToast(
        'success',
        model.isShadow
          ? `Disabled shadow mode for ${model.version}`
          : `Shadow A/B mode enabled for ${model.version}${res.flaskSynced ? ' (Flask synced)' : ''}`
      );
    } catch (err) {
      showToast('error', err.message || 'Could not update shadow model');
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (model) => {
    if (!window.confirm(`Remove model version "${model.version}" from the registry?`)) return;
    setBusyId(model.id);
    try {
      await socApi.deleteMlModel(model.id);
      await loadModels();
      showToast('success', `Removed ${model.version} from registry`);
    } catch (err) {
      showToast('error', err.message || 'Delete failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleRunShadowTest = async (preset = {}) => {
    setTesting(true);
    try {
      const res = await socApi.runShadowCompare(preset);
      await loadModels();
      if (res.shadow) {
        showToast(
          'success',
          `Active ${res.active.score}% vs Shadow ${res.shadow.threat_score}% (Δ ${res.shadow.score_delta >= 0 ? '+' : ''}${res.shadow.score_delta})`
        );
      } else {
        showToast('success', `Active scored ${res.active.score}% (${res.active.label}) — enable a Shadow model to compare`);
      }
    } catch (err) {
      showToast('error', err.message || 'Shadow comparison failed');
    } finally {
      setTesting(false);
    }
  };

  const handleRegister = async (e) => {
    e.preventDefault();
    try {
      await socApi.registerMlModel({
        version: regVersion.trim(),
        name: regName.trim() || `XGBoost ${regVersion.trim()}`,
        filePath: regFilePath.trim() || `models/xgb-${regVersion.trim()}.pkl`,
        algorithm: regAlgorithm.trim(),
        accuracyPct: Number(regAccuracy || 0),
        precisionPct: Number(regAccuracy || 0),
        recallPct: Number(regAccuracy || 0),
        f1Pct: Number(regF1 || 0),
        falsePositiveRatePct: Number(regFpr || 0),
        notes: regNotes.trim(),
      });
      setShowRegister(false);
      setRegVersion('');
      setRegName('');
      setRegFilePath('');
      setRegNotes('');
      await loadModels();
      showToast('success', 'New model version registered in MySQL');
    } catch (err) {
      showToast('error', err.message || 'Registration failed');
    }
  };

  const perClass = metrics?.per_class || {};
  const bars = [
    { name: 'Benign / Valid User', value: Math.round(perClass['Benign']?.f1_pct || 0), color: '#10b981' },
    { name: 'Brute Force (SSH/FTP/Web)', value: Math.round(perClass['Brute Force']?.f1_pct || 0), color: '#f59e0b' },
    { name: 'DDoS / DoS (HOIC/LOIC/Hulk)', value: Math.round(perClass['DDoS / DoS']?.f1_pct || 0), color: '#22e6f5' },
    { name: 'Web Attack Recall (SQLi/XSS)', value: Math.round(perClass['Web Attack']?.recall_pct || 0), color: '#38bdf8' },
  ];

  const { models, activeModel, shadowModel, comparisonSummary, recentComparisons } = modelsData;
  const visibleComparisons = divergedOnly
    ? recentComparisons.filter((r) => !r.agreed)
    : recentComparisons;

  const fmtPct = (v) => (v !== undefined && v !== null ? `${v}%` : '—');
  const fmtTablePct = (v) => (v !== undefined && v !== null ? `${Number(v).toFixed(2)}%` : '—');

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">ML Threat Detection &amp; Model A/B Testing</h1>
          <p className="page-subtitle">
            {metrics
              ? `Trained on ${metrics.total_rows.toLocaleString()} ${metrics.dataset} rows • Flask ${services.ml || modelsData.flaskOnline ? 'Online (:5000)' : 'Offline (Rules Fallback)'}`
              : 'Loading model_metrics.json from backend...'}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          {toast && (
            <span className={`delta-pill ${toast.type === 'success' ? 'up' : 'down'}`}>
              {toast.type === 'success' ? <CheckCircle2 size={13} /> : <AlertCircle size={13} />}
              {toast.text}
            </span>
          )}
          <span className="delta-pill up">
            <CheckCircle2 size={13} /> Active: {activeModel?.version || 'v1.0'}
          </span>
          {shadowModel && (
            <span className="delta-pill cyan">
              <GitCompare size={13} /> Shadow: {shadowModel.version}
            </span>
          )}
          <button type="button" className="btn-3d ghost" onClick={loadModels}>
            <RefreshCw size={13} /> Refresh
          </button>
          <button type="button" className="btn-3d" onClick={() => setShowRegister(true)}>
            <Plus size={14} /> Register Version
          </button>
        </div>
      </div>

      {/* Model Versioning Registry Table */}
      <Card3D
        title="Model Version Registry (backend/ml_service/models/*.pkl)"
        disableTilt
        style={{ marginBottom: 16 }}
        headerRight={
          <span className="delta-pill cyan" style={{ fontSize: 11 }}>
            {models.length} versions • Shadow mode never blocks live users
          </span>
        }
      >
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Version</th>
                <th>Model Name &amp; File</th>
                <th>Status</th>
                <th>Accuracy</th>
                <th>Avg Latency</th>
                <th>False Positive Rate</th>
                <th>F1-Score</th>
                <th>Predictions</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {models.map((m) => (
                <tr key={m.id}>
                  <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5', fontWeight: 700 }}>
                    {m.version}
                  </td>
                  <td>
                    <div style={{ fontWeight: 600, fontSize: 13 }}>{m.name}</div>
                    <div style={{ fontSize: 11, fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                      {m.filePath}{' '}
                      {m.fileExists ? (
                        <span style={{ color: '#34d399' }}>({m.fileSizeKb} KB)</span>
                      ) : (
                        <span style={{ color: '#fbbf24' }}>(file pending)</span>
                      )}
                    </div>
                  </td>
                  <td>
                    <span
                      className={`status-chip ${
                        m.isActive ? 'blocked' : m.isShadow ? 'low' : 'medium'
                      }`}
                    >
                      {m.isActive ? 'ACTIVE' : m.isShadow ? 'SHADOW' : 'ARCHIVED'}
                    </span>
                  </td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: '#34d399', fontWeight: 600 }}>
                    {fmtTablePct(m.accuracyPct)}
                  </td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>
                    {m.predictionsCount > 0 ? `${m.avgLatencyMs.toFixed(2)} ms` : '—'}
                  </td>
                  <td
                    style={{
                      fontFamily: 'var(--font-mono)',
                      color: m.falsePositiveRatePct <= 1.2 ? '#34d399' : m.falsePositiveRatePct <= 2.5 ? '#fbbf24' : '#f87171',
                      fontWeight: 600,
                    }}
                  >
                    {fmtTablePct(m.falsePositiveRatePct)}
                  </td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>{fmtTablePct(m.f1Pct)}</td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                    {m.predictionsCount.toLocaleString()}
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'nowrap' }}>
                      {!m.isActive && (
                        <button
                          type="button"
                          className="btn-3d"
                          style={{ padding: '4px 9px', fontSize: 11 }}
                          disabled={busyId === m.id}
                          onClick={() => handleActivate(m)}
                          title="Promote this model to Active Production"
                        >
                          <Zap size={12} /> Activate
                        </button>
                      )}
                      {!m.isActive && (
                        <button
                          type="button"
                          className="btn-3d ghost"
                          style={{ padding: '4px 9px', fontSize: 11 }}
                          disabled={busyId === m.id}
                          onClick={() => handleToggleShadow(m)}
                          title={m.isShadow ? 'Disable Shadow Mode' : 'Set as Shadow A/B Candidate'}
                        >
                          {m.isShadow ? <EyeOff size={12} /> : <Eye size={12} />}
                          {m.isShadow ? 'Stop Shadow' : 'Shadow'}
                        </button>
                      )}
                      {!m.isActive && (
                        <button
                          type="button"
                          className="btn-3d ghost"
                          style={{ padding: '4px 7px', fontSize: 11, color: '#f87171' }}
                          disabled={busyId === m.id}
                          onClick={() => handleDelete(m)}
                          title="Remove from model registry"
                        >
                          <Trash2 size={12} />
                        </button>
                      )}
                      {m.isActive && (
                        <span className="delta-pill up" style={{ fontSize: 10.5 }}>
                          Serving Traffic
                        </span>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {models.length === 0 && (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}>
                    Loading registered model versions from MySQL...
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card3D>

      {/* Shadow Mode A/B Testing Comparison */}
      <div className="subpage-hero-grid">
        <Card3D
          title="Shadow Mode A/B Comparison (Active vs Candidate)"
          disableTilt
          headerRight={
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn-3d ghost"
                style={{ padding: '4px 9px', fontSize: 11 }}
                disabled={testing}
                onClick={() =>
                  handleRunShadowTest({ path: '/home', method: 'GET', userAgent: 'Mozilla/5.0 Chrome/131', failedAttempts: 0, statusCode: 200 })
                }
              >
                <Play size={11} /> Test Benign
              </button>
              <button
                type="button"
                className="btn-3d ghost"
                style={{ padding: '4px 9px', fontSize: 11 }}
                disabled={testing}
                onClick={() =>
                  handleRunShadowTest({ path: '/api/login', method: 'POST', userAgent: 'Mozilla/5.0 Chrome/131', failedAttempts: 2, statusCode: 401 })
                }
              >
                <Play size={11} /> Test Suspicious
              </button>
              <button
                type="button"
                className="btn-3d"
                style={{ padding: '4px 10px', fontSize: 11 }}
                disabled={testing}
                onClick={() =>
                  handleRunShadowTest({ path: '/api/products', method: 'GET', userAgent: 'python-requests/2.31', failedAttempts: 0, statusCode: 200 })
                }
              >
                <GitCompare size={11} /> {testing ? 'Running...' : 'Test Bot UA'}
              </button>
            </div>
          }
        >
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 8, marginBottom: 14 }}>
            <div className="ml-mini-tile">
              <div className="ml-mini-top"><span>Comparisons</span></div>
              <div className="ml-mini-val">{comparisonSummary.totalComparisons}</div>
            </div>
            <div className="ml-mini-tile">
              <div className="ml-mini-top"><span>Agreement</span></div>
              <div className="ml-mini-val" style={{ color: '#34d399' }}>
                {comparisonSummary.agreementRatePct}%
              </div>
            </div>
            <div className="ml-mini-tile">
              <div className="ml-mini-top"><span>Diverged</span></div>
              <div className="ml-mini-val" style={{ color: comparisonSummary.disagreements > 0 ? '#fbbf24' : '#eef8fa' }}>
                {comparisonSummary.disagreements}
              </div>
            </div>
            <div className="ml-mini-tile">
              <div className="ml-mini-top"><span>Avg |Δ Score|</span></div>
              <div className="ml-mini-val" style={{ color: '#22e6f5' }}>
                {comparisonSummary.avgScoreDelta}
              </div>
            </div>
          </div>

          {activeModel && shadowModel ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {[
                {
                  label: 'Accuracy (%)',
                  aVal: activeModel.accuracyPct,
                  sVal: shadowModel.accuracyPct,
                  max: 100,
                  unit: '%',
                  better: 'high',
                },
                {
                  label: 'False Positive Rate (%) — lower is better',
                  aVal: activeModel.falsePositiveRatePct,
                  sVal: shadowModel.falsePositiveRatePct,
                  max: Math.max(5, activeModel.falsePositiveRatePct, shadowModel.falsePositiveRatePct),
                  unit: '%',
                  better: 'low',
                },
                {
                  label: 'Avg Live Latency (ms) — lower is better',
                  aVal: activeModel.avgLatencyMs,
                  sVal: shadowModel.avgLatencyMs,
                  max: Math.max(10, activeModel.avgLatencyMs, shadowModel.avgLatencyMs),
                  unit: ' ms',
                  better: 'low',
                },
              ].map((row) => (
                <div key={row.label} className="ml-mini-tile">
                  <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginBottom: 6 }}>
                    {row.label}
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11.5, marginBottom: 5 }}>
                    <span style={{ width: 92, fontFamily: 'var(--font-mono)', color: '#34d399' }}>
                      {activeModel.version}
                    </span>
                    <div className="conf-bar-track" style={{ flex: 1, marginTop: 0 }}>
                      <div
                        className="conf-bar-fill"
                        style={{
                          width: `${Math.min(100, Math.max(2, (row.aVal / row.max) * 100))}%`,
                          backgroundColor: '#10b981',
                        }}
                      />
                    </div>
                    <span style={{ width: 64, textAlign: 'right', fontFamily: 'var(--font-mono)' }}>
                      {row.aVal}{row.unit}
                    </span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11.5 }}>
                    <span style={{ width: 92, fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>
                      {shadowModel.version}
                    </span>
                    <div className="conf-bar-track" style={{ flex: 1, marginTop: 0 }}>
                      <div
                        className="conf-bar-fill"
                        style={{
                          width: `${Math.min(100, Math.max(2, (row.sVal / row.max) * 100))}%`,
                          backgroundColor: '#22e6f5',
                        }}
                      />
                    </div>
                    <span style={{ width: 64, textAlign: 'right', fontFamily: 'var(--font-mono)' }}>
                      {row.sVal}{row.unit}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="ml-mini-tile" style={{ textAlign: 'center', padding: 18, color: 'var(--text-muted)' }}>
              Click <strong>Shadow</strong> on a non-active model above to start side-by-side A/B comparisons.
            </div>
          )}
        </Card3D>

        <Card3D
          title="Recent Shadow Predictions Log"
          disableTilt
          headerRight={
            <button
              type="button"
              className={`btn-3d ${divergedOnly ? '' : 'ghost'}`}
              style={{ padding: '4px 9px', fontSize: 11 }}
              onClick={() => setDivergedOnly((v) => !v)}
            >
              {divergedOnly ? 'Showing Diverged' : 'All Comparisons'}
            </button>
          }
        >
          <div style={{ maxHeight: 310, overflowY: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Path</th>
                  <th>Active</th>
                  <th>Shadow</th>
                  <th>Δ</th>
                  <th>Match</th>
                </tr>
              </thead>
              <tbody>
                {visibleComparisons.map((c) => (
                  <tr key={c.id}>
                    <td style={{ fontFamily: 'var(--font-mono)', color: '#eab308', fontSize: 12 }}>
                      {c.path}
                      <div style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>{c.ip}</div>
                    </td>
                    <td style={{ fontSize: 12 }}>
                      <strong style={{ color: '#34d399', fontFamily: 'var(--font-mono)' }}>{c.active_score}%</strong>
                      <div style={{ fontSize: 10.5, color: 'var(--text-secondary)' }}>
                        {c.active_label} • {Number(c.active_latency_ms || 0).toFixed(1)}ms
                      </div>
                    </td>
                    <td style={{ fontSize: 12 }}>
                      <strong style={{ color: '#22e6f5', fontFamily: 'var(--font-mono)' }}>{c.shadow_score}%</strong>
                      <div style={{ fontSize: 10.5, color: 'var(--text-secondary)' }}>
                        {c.shadow_label} • {Number(c.shadow_latency_ms || 0).toFixed(1)}ms
                      </div>
                    </td>
                    <td
                      style={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: 12,
                        color: c.score_delta === 0 ? 'var(--text-muted)' : c.score_delta < 0 ? '#34d399' : '#f59e0b',
                      }}
                    >
                      {c.score_delta > 0 ? `+${c.score_delta}` : c.score_delta}
                    </td>
                    <td>
                      <span className={`status-chip ${c.agreed ? 'blocked' : 'medium'}`} style={{ fontSize: 10 }}>
                        {c.agreed ? 'AGREE' : 'DIFF'}
                      </span>
                    </td>
                  </tr>
                ))}
                {visibleComparisons.length === 0 && (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 18 }}>
                      No shadow comparisons logged yet — click <strong>Test Bot UA</strong> or browse AeroTrail / NovaShop.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card3D>
      </div>

      {/* Existing 3D Feature Lattice + Auto-Block Threshold */}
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
        <Card3D title="Active Model Accuracy">
          <div className="kpi-footer">
            <span className="kpi-value">{fmtPct(activeModel?.accuracyPct ?? metrics?.accuracy_pct)}</span>
            <Cpu size={18} color="#22e6f5" />
          </div>
        </Card3D>
        <Card3D title="Active Latency (Live)">
          <div className="kpi-footer">
            <span className="kpi-value">
              {activeModel && activeModel.predictionsCount > 0 ? `${activeModel.avgLatencyMs.toFixed(1)} ms` : '—'}
            </span>
            <Activity size={18} color="#10b981" />
          </div>
        </Card3D>
        <Card3D title="Active False Positive Rate">
          <div className="kpi-footer">
            <span className="kpi-value">{fmtPct(activeModel?.falsePositiveRatePct)}</span>
            <Activity size={18} color="#f59e0b" />
          </div>
        </Card3D>
        <Card3D title="Weighted F1-Score">
          <div className="kpi-footer">
            <span className="kpi-value">{fmtPct(activeModel?.f1Pct ?? metrics?.f1_pct)}</span>
            <span className={`delta-pill ${services.ml || modelsData.flaskOnline ? 'up' : 'amber'}`}>
              {services.ml || modelsData.flaskOnline ? 'Flask Live' : 'Offline'}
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

      {/* Register Model Version Modal */}
      {showRegister && (
        <div className="modal-backdrop-3d" onClick={() => setShowRegister(false)}>
          <div className="modal-card-3d" onClick={(e) => e.stopPropagation()}>
            <div className="card-header" style={{ marginBottom: 14 }}>
              <h3 className="card-title" style={{ fontSize: 16 }}>Register New Model Version (.pkl)</h3>
              <button type="button" className="card-expand-btn" onClick={() => setShowRegister(false)}>
                <X size={14} />
              </button>
            </div>
            <form onSubmit={handleRegister} style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Version Tag *</span>
                  <input
                    required
                    placeholder="e.g. v2.0"
                    value={regVersion}
                    onChange={(e) => setRegVersion(e.target.value)}
                    className="aegis-input"
                  />
                </label>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Display Name</span>
                  <input
                    placeholder="e.g. XGBoost Retrained 2026"
                    value={regName}
                    onChange={(e) => setRegName(e.target.value)}
                    className="aegis-input"
                  />
                </label>
              </div>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Relative File Path (under backend/ml_service/)</span>
                <input
                  placeholder="models/xgb-v2.0.pkl"
                  value={regFilePath}
                  onChange={(e) => setRegFilePath(e.target.value)}
                  className="aegis-input"
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Algorithm</span>
                <input
                  value={regAlgorithm}
                  onChange={(e) => setRegAlgorithm(e.target.value)}
                  className="aegis-input"
                />
              </label>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Accuracy (%)</span>
                  <input type="number" step="0.01" value={regAccuracy} onChange={(e) => setRegAccuracy(e.target.value)} className="aegis-input" />
                </label>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>F1-Score (%)</span>
                  <input type="number" step="0.01" value={regF1} onChange={(e) => setRegF1(e.target.value)} className="aegis-input" />
                </label>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>FPR (%)</span>
                  <input type="number" step="0.01" value={regFpr} onChange={(e) => setRegFpr(e.target.value)} className="aegis-input" />
                </label>
              </div>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Notes</span>
                <input
                  placeholder="Training changes, hyperparameters, or calibration notes"
                  value={regNotes}
                  onChange={(e) => setRegNotes(e.target.value)}
                  className="aegis-input"
                />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 6 }}>
                <button type="button" className="btn-3d ghost" onClick={() => setShowRegister(false)}>Cancel</button>
                <button type="submit" className="btn-3d">
                  <Plus size={14} /> Register Model
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
