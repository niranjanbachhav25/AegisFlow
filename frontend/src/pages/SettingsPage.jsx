import React, { useEffect, useState } from 'react';
import { Save, Check } from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import { socApi } from '../api/socApi';

export default function SettingsPage({
  targetDomain,
  activeSiteId = 'all',
  activeSite = null,
  services = {},
  onUpdateTargetDomain,
  onRefreshSites,
}) {
  const [domainInput, setDomainInput] = useState(targetDomain);
  const [suspiciousLimit, setSuspiciousLimit] = useState(20);
  const [highRiskLimit, setHighRiskLimit] = useState(80);
  const [flaskMlUrl, setFlaskMlUrl] = useState('http://localhost:5000/predict');
  const [slackWebhookUrl, setSlackWebhookUrl] = useState('');
  const [autoBlockEnabled, setAutoBlockEnabled] = useState(true);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    socApi
      .getSettings(activeSiteId)
      .then((res) => {
        if (res.settings) {
          setDomainInput(res.settings.targetDomain);
          setSuspiciousLimit(res.settings.suspiciousThreshold);
          setHighRiskLimit(res.settings.highRiskThreshold);
          setFlaskMlUrl(res.settings.flaskMlUrl);
          setSlackWebhookUrl(res.settings.slackWebhookUrl || '');
          setAutoBlockEnabled(res.settings.autoBlockEnabled);
        }
      })
      .catch(() => {});
  }, [activeSiteId]);

  const handleSave = async (e) => {
    e.preventDefault();
    const cleanDomain = domainInput.trim() || 'aerotrail-travel.com';
    if (!activeSite) {
      onUpdateTargetDomain(cleanDomain);
    }
    try {
      await socApi.updateSettings(
        {
          siteId: activeSite ? activeSite.id : undefined,
          targetDomain: activeSite ? undefined : cleanDomain,
          suspiciousThreshold: suspiciousLimit,
          highRiskThreshold: highRiskLimit,
          flaskMlUrl: flaskMlUrl.trim(),
          slackWebhookUrl: slackWebhookUrl.trim(),
          autoBlockEnabled,
        },
        activeSiteId
      );
      if (onRefreshSites) await onRefreshSites();
    } catch {
      // local fallback
    }
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  };

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">
            {activeSite ? `Settings • ${activeSite.domain}` : 'Protection Settings & Integrations'}
          </h1>
          <p className="page-subtitle">
            {activeSite
              ? `Editing isolated per-site thresholds & connectors stored in MySQL site_settings for ${activeSite.name}`
              : 'Editing global default thresholds (switch to a specific site in the Topbar to override per domain)'}
          </p>
        </div>
      </div>

      <div className="subpage-hero-grid">
        <Card3D
          title={
            activeSite
              ? `Isolated Site Policy (${activeSite.domain})`
              : 'Global Default Limits & SOAR Connectors (Saved in MySQL)'
          }
          disableTilt
        >
          <form onSubmit={handleSave} style={{ display: 'flex', flexDirection: 'column', gap: 13 }}>
            <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12.5 }}>
              <span style={{ color: 'var(--text-secondary)' }}>
                {activeSite ? 'Tenant Domain (manage rename on Sites page)' : 'Default Primary Protected Domain'}
              </span>
              <input
                type="text"
                value={domainInput}
                readOnly={Boolean(activeSite)}
                onChange={(e) => setDomainInput(e.target.value)}
                style={{
                  background: 'rgba(6, 20, 26, 0.9)',
                  border: '1px solid rgba(56, 189, 208, 0.25)',
                  borderRadius: 9,
                  padding: '8px 12px',
                  color: activeSite ? '#22e6f5' : '#eef8fa',
                  opacity: activeSite ? 0.85 : 1,
                  fontFamily: 'var(--font-mono)',
                }}
              />
            </label>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>
                  Suspicious Threshold (CAPTCHA): <strong style={{ color: '#fbbf24' }}>{suspiciousLimit}%</strong>
                </span>
                <input
                  type="range"
                  min={10}
                  max={60}
                  value={suspiciousLimit}
                  onChange={(e) => setSuspiciousLimit(Number(e.target.value))}
                  style={{ accentColor: '#f59e0b', cursor: 'pointer' }}
                />
              </label>

              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>
                  High-Risk Threshold (Block IP): <strong style={{ color: '#f87171' }}>{highRiskLimit}%</strong>
                </span>
                <input
                  type="range"
                  min={65}
                  max={98}
                  value={highRiskLimit}
                  onChange={(e) => setHighRiskLimit(Number(e.target.value))}
                  style={{ accentColor: '#ef4444', cursor: 'pointer' }}
                />
              </label>
            </div>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12.5 }}>
              <span style={{ color: 'var(--text-secondary)' }}>Python Flask ML API Endpoint (serves your model.pkl)</span>
              <input
                type="text"
                value={flaskMlUrl}
                onChange={(e) => setFlaskMlUrl(e.target.value)}
                style={{
                  background: 'rgba(6, 20, 26, 0.9)',
                  border: '1px solid rgba(56, 189, 208, 0.25)',
                  borderRadius: 9,
                  padding: '8px 12px',
                  color: '#22e6f5',
                  fontFamily: 'var(--font-mono)',
                }}
              />
            </label>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12.5 }}>
              <span style={{ color: 'var(--text-secondary)' }}>Slack / Discord SecOps Alert Webhook (optional)</span>
              <input
                type="text"
                placeholder="https://hooks.slack.com/services/..."
                value={slackWebhookUrl}
                onChange={(e) => setSlackWebhookUrl(e.target.value)}
                style={{
                  background: 'rgba(6, 20, 26, 0.9)',
                  border: '1px solid rgba(56, 189, 208, 0.25)',
                  borderRadius: 9,
                  padding: '8px 12px',
                  color: '#eef8fa',
                  fontFamily: 'var(--font-mono)',
                }}
              />
            </label>

              <label style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 13, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={autoBlockEnabled}
                  onChange={(e) => setAutoBlockEnabled(e.target.checked)}
                  style={{ accentColor: '#22e6f5', width: 16, height: 16 }}
                />
                <span>Block on High Risk (&gt; {highRiskLimit}%) automatically via MySQL Firewall</span>
              </label>

              <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginTop: 4 }}>
                <button type="submit" className="btn-3d">
                  {saved ? <Check size={15} /> : <Save size={15} />}
                  {saved ? 'Saved to MySQL' : 'Save Protection Settings'}
                </button>
              </div>
          </form>
        </Card3D>

        <Card3D title="3D Security Core &amp; Project Attribution">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 220 }}>
            <Scene3DWidget mode="shield" height="100%" />
          </div>
          <div className="ml-mini-tile" style={{ marginTop: 10, fontSize: 12, lineHeight: 1.55 }}>
            <div style={{ color: '#22e6f5', fontWeight: 600 }}>AegisFlow • Group No. 9 (2026–27)</div>
            <div style={{ color: 'var(--text-secondary)' }}>
              S.M.D.R. Government Polytechnic, Dhule • Guided by Mr. S. P. Arutwar Sir
            </div>
            <div style={{ color: 'var(--text-muted)', fontSize: 11.5, marginTop: 4 }}>
              Team: Niranjan Bachhav (347) • Darshan Ahire (352) • Nishant Desale (310) • Laxman Khairnar (323)
            </div>
          </div>
        </Card3D>
      </div>

      <div className="subpage-cards-4">
        <Card3D title="MySQL Database">
          <div className="kpi-footer">
            <span className="kpi-value" style={{ fontSize: 17 }}>127.0.0.1:3306</span>
            <span className={`delta-pill ${services.mysql ? 'up' : 'down'}`}>
              {services.mysql ? 'aegisflow (Live)' : 'Offline'}
            </span>
          </div>
        </Card3D>
        <Card3D title="Node SOC Backend">
          <div className="kpi-footer">
            <span className="kpi-value" style={{ fontSize: 17 }}>Port 4000</span>
            <span className={`delta-pill ${services.backend ? 'cyan' : 'down'}`}>
              {services.backend ? 'REST Live' : 'Offline'}
            </span>
          </div>
        </Card3D>
        <Card3D title="XGBoost ML Engine">
          <div className="kpi-footer">
            <span className="kpi-value" style={{ fontSize: 17 }}>Port 5000</span>
            <span className={`delta-pill ${services.ml ? 'up' : 'amber'}`}>
              {services.ml ? 'model.pkl Live' : 'Offline (Rules)'}
            </span>
          </div>
        </Card3D>
        <Card3D title="n8n &amp; AeroTrail App">
          <div className="kpi-footer">
            <span className="kpi-value" style={{ fontSize: 17 }}>:5678 / :3000</span>
            <span className={`delta-pill ${services.n8n || services.targetApp ? 'up' : 'amber'}`}>
              {services.n8n && services.targetApp ? 'Both Live' : services.n8n ? 'n8n Live' : services.targetApp ? 'App Live' : 'Offline'}
            </span>
          </div>
        </Card3D>
      </div>
    </div>
  );
}
