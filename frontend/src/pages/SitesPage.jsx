import React, { useState } from 'react';
import {
  Layers,
  Globe,
  Plus,
  CheckCircle2,
  AlertCircle,
  ShieldBan,
  Activity,
  Settings,
  KeyRound,
  Copy,
  RefreshCw,
  Trash2,
  Pencil,
  ArrowRight,
  ExternalLink,
  Lock,
  X,
} from 'lucide-react';
import Card3D from '../components/Card3D';
import { socApi } from '../api/socApi';

const ENV_OPTIONS = [
  { value: 'production', label: 'Production', badge: 'PROD', cls: 'prod' },
  { value: 'internal', label: 'Internal', badge: 'INT', cls: 'internal' },
  { value: 'staging', label: 'Staging', badge: 'STG', cls: 'staging' },
  { value: 'development', label: 'Development', badge: 'DEV', cls: 'dev' },
];

const DEMO_SITE_URLS = {
  'aerotrail-travel.com': 'http://localhost:3000/',
  'novashop-demo.com': 'http://localhost:3001/',
};

function getEnvMeta(env) {
  return ENV_OPTIONS.find((e) => e.value === env) || ENV_OPTIONS[0];
}

export default function SitesPage({
  sites = [],
  activeSiteId = 'all',
  adminUser,
  onSelectSite,
  onRefreshSites,
  onNavigate,
}) {
  const [feedback, setFeedback] = useState(null);
  const [showCreate, setShowCreate] = useState(false);
  const [editingSite, setEditingSite] = useState(null);
  const [snippetSite, setSnippetSite] = useState(null);

  // Create form state
  const [domain, setDomain] = useState('');
  const [name, setName] = useState('');
  const [environment, setEnvironment] = useState('production');
  const [description, setDescription] = useState('');
  const [suspiciousThreshold, setSuspiciousThreshold] = useState(20);
  const [highRiskThreshold, setHighRiskThreshold] = useState(80);
  const [autoBlockEnabled, setAutoBlockEnabled] = useState(true);
  const [busy, setBusy] = useState(false);

  const showToast = (type, text) => {
    setFeedback({ type, text });
    setTimeout(() => setFeedback(null), 3500);
  };

  const resetForm = () => {
    setDomain('');
    setName('');
    setEnvironment('production');
    setDescription('');
    setSuspiciousThreshold(20);
    setHighRiskThreshold(80);
    setAutoBlockEnabled(true);
  };

  const openEdit = (site) => {
    setEditingSite(site);
    setDomain(site.domain);
    setName(site.name);
    setEnvironment(site.environment || 'production');
    setDescription(site.description || '');
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!adminUser) {
      showToast('error', 'Sign in to Admin Console first to add sites');
      return;
    }
    setBusy(true);
    try {
      const res = await socApi.createSite({
        domain: domain.trim(),
        name: name.trim() || domain.trim(),
        environment,
        description: description.trim(),
        suspiciousThreshold,
        highRiskThreshold,
        autoBlockEnabled,
      });
      await onRefreshSites();
      setShowCreate(false);
      resetForm();
      showToast('success', `Added isolated site "${res.item.domain}"`);
    } catch (err) {
      showToast('error', err.message || 'Could not create site');
    } finally {
      setBusy(false);
    }
  };

  const handleUpdate = async (e) => {
    e.preventDefault();
    if (!editingSite || !adminUser) return;
    setBusy(true);
    try {
      await socApi.updateSite(editingSite.id, {
        domain: domain.trim(),
        name: name.trim() || domain.trim(),
        environment,
        description: description.trim(),
        status: editingSite.status,
      });
      await onRefreshSites();
      setEditingSite(null);
      resetForm();
      showToast('success', 'Updated site profile in MySQL');
    } catch (err) {
      showToast('error', err.message || 'Could not update site');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleStatus = async (site) => {
    if (!adminUser) {
      showToast('error', 'Admin login required to modify site status');
      return;
    }
    try {
      const nextStatus = site.status === 'paused' ? 'active' : 'paused';
      await socApi.updateSite(site.id, { status: nextStatus });
      await onRefreshSites();
      showToast('success', `${site.domain} marked ${nextStatus.toUpperCase()}`);
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const handleDelete = async (site) => {
    if (!adminUser) {
      showToast('error', 'Admin login required to delete sites');
      return;
    }
    if (
      !window.confirm(
        `Delete "${site.domain}" and ALL isolated logs, blocks, alerts, and settings for this site?`
      )
    ) {
      return;
    }
    try {
      await socApi.deleteSite(site.id);
      if (String(activeSiteId) === String(site.id)) {
        onSelectSite('all');
      }
      await onRefreshSites();
      showToast('success', `Deleted site "${site.domain}"`);
    } catch (err) {
      showToast('error', err.message || 'Could not delete site');
    }
  };

  const handleRotateKey = async (site) => {
    if (!adminUser) {
      showToast('error', 'Admin login required to rotate API key');
      return;
    }
    try {
      const res = await socApi.rotateSiteKey(site.id);
      await onRefreshSites();
      setSnippetSite((curr) => (curr && curr.id === site.id ? { ...curr, apiKey: res.apiKey, apiKeyMasked: false } : curr));
      showToast('success', `Rotated ingestion API key for ${site.domain}`);
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const copyText = (text, label) => {
    navigator.clipboard?.writeText(text).then(() => showToast('success', `Copied ${label}`)).catch(() => {});
  };

  const activeCount = sites.filter((s) => s.status !== 'paused').length;
  const totalBlocked = sites.reduce((sum, s) => sum + Number(s.stats?.blockedCount || 0), 0);
  const totalLogs = sites.reduce((sum, s) => sum + Number(s.stats?.totalLogs || 0), 0);

  return (
    <div className="page-stage-3d">
      <div className="page-header-row">
        <div>
          <h1 className="page-title">Multi-Tenant Sites &amp; Isolation</h1>
          <p className="page-subtitle">
            Run one AegisFlow instance for multiple web properties — isolated logs, blocklists, whitelists &amp; thresholds per domain
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          {feedback && (
            <span className={`delta-pill ${feedback.type === 'success' ? 'up' : 'down'}`}>
              {feedback.type === 'success' ? <CheckCircle2 size={13} /> : <AlertCircle size={13} />}
              {feedback.text}
            </span>
          )}
          <button
            type="button"
            className={`btn-3d ${String(activeSiteId) === 'all' ? '' : 'ghost'}`}
            onClick={() => {
              onSelectSite('all');
              onNavigate('dashboard');
            }}
          >
            <Layers size={14} /> View All Sites
          </button>
          <button type="button" className="btn-3d ghost" onClick={onRefreshSites}>
            <RefreshCw size={13} /> Refresh
          </button>
          <button
            type="button"
            className="btn-3d"
            onClick={() => {
              if (!adminUser) {
                showToast('error', 'Unlock Admin Console to create new tenant sites');
                onNavigate('admin');
                return;
              }
              resetForm();
              setShowCreate(true);
            }}
          >
            {adminUser ? <Plus size={14} /> : <Lock size={13} />} Add Site
          </button>
        </div>
      </div>

      {/* Overview KPIs */}
      <div className="subpage-cards-4">
        <Card3D title="Total Properties">
          <div className="kpi-footer">
            <span className="kpi-value">{sites.length}</span>
            <Layers size={20} color="#22e6f5" />
          </div>
        </Card3D>
        <Card3D title="Active Sites">
          <div className="kpi-footer">
            <span className="kpi-value">{activeCount}</span>
            <span className="delta-pill up">Online</span>
          </div>
        </Card3D>
        <Card3D title="Isolated Blocked IPs">
          <div className="kpi-footer">
            <span className="kpi-value">{totalBlocked}</span>
            <ShieldBan size={20} color="#ef4444" />
          </div>
        </Card3D>
        <Card3D title="Total Telemetry Logs">
          <div className="kpi-footer">
            <span className="kpi-value">{totalLogs}</span>
            <Activity size={20} color="#10b981" />
          </div>
        </Card3D>
      </div>

      {/* Tenant Cards Grid */}
      <div className="sites-grid">
        {sites.map((site) => {
          const isCurrent = String(activeSiteId) === String(site.id);
          const env = getEnvMeta(site.environment);
          return (
            <Card3D
              key={site.id}
              title={site.name}
              disableTilt
              className={isCurrent ? 'site-card-selected' : ''}
              headerRight={
                <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                  <span className={`env-badge ${env.cls}`}>{env.badge}</span>
                  <span className={`status-chip ${site.status === 'paused' ? 'medium' : 'blocked'}`} style={{ fontSize: 10 }}>
                    {site.status || 'active'}
                  </span>
                </div>
              }
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Globe size={15} color="#22e6f5" />
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 13.5, color: '#22e6f5', fontWeight: 600 }}>
                    {site.domain}
                  </span>
                  {isCurrent && <span className="delta-pill cyan">ACTIVE VIEW</span>}
                </div>

                <div style={{ fontSize: 12, color: 'var(--text-secondary)', minHeight: 32, lineHeight: 1.45 }}>
                  {site.description || 'Isolated tenant workspace managed by AegisFlow WAF & ML pipeline.'}
                </div>

                <div className="site-card-stats">
                  <div className="ml-mini-tile">
                    <div className="ml-mini-top"><span>Logs</span></div>
                    <div className="ml-mini-val">{site.stats?.totalLogs ?? 0}</div>
                  </div>
                  <div className="ml-mini-tile">
                    <div className="ml-mini-top"><span>Blocked</span></div>
                    <div className="ml-mini-val" style={{ color: '#f87171' }}>{site.stats?.blockedCount ?? 0}</div>
                  </div>
                  <div className="ml-mini-tile">
                    <div className="ml-mini-top"><span>Alerts</span></div>
                    <div className="ml-mini-val" style={{ color: '#fbbf24' }}>{site.stats?.unreadAlerts ?? 0}</div>
                  </div>
                  <div className="ml-mini-tile">
                    <div className="ml-mini-top"><span>Whitelist</span></div>
                    <div className="ml-mini-val" style={{ color: '#34d399' }}>{site.stats?.whitelistCount ?? 0}</div>
                  </div>
                </div>

                <div className="site-card-meta-row">
                  <span>
                    Thresholds:{' '}
                    <strong style={{ color: '#fbbf24' }}>{site.settings?.suspiciousThreshold ?? 20}%</strong> /{' '}
                    <strong style={{ color: '#f87171' }}>{site.settings?.highRiskThreshold ?? 80}%</strong>
                  </span>
                  <span>
                    Auto-Block:{' '}
                    <strong style={{ color: site.settings?.autoBlockEnabled !== false ? '#34d399' : '#f87171' }}>
                      {site.settings?.autoBlockEnabled !== false ? 'ON' : 'OFF'}
                    </strong>
                  </span>
                </div>

                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 7, marginTop: 2 }}>
                  <button
                    type="button"
                    className="btn-3d"
                    style={{ width: 'fit-content', fontSize: 12 }}
                    onClick={() => {
                      onSelectSite(String(site.id));
                      onNavigate('dashboard');
                    }}
                  >
                    Open Dashboard <ArrowRight size={13} />
                  </button>
                  <button
                    type="button"
                    className="btn-3d ghost"
                    title="Per-site Defense Settings"
                    onClick={() => {
                      onSelectSite(String(site.id));
                      onNavigate('settings');
                    }}
                  >
                    <Settings size={13} />
                  </button>
                  <button
                    type="button"
                    className="btn-3d ghost"
                    title="Ingestion API Key & Integration Snippets"
                    onClick={() => setSnippetSite(site)}
                  >
                    <KeyRound size={13} />
                  </button>
                  {DEMO_SITE_URLS[site.domain] && (
                    <a
                      href={DEMO_SITE_URLS[site.domain]}
                      target="_blank"
                      rel="noreferrer"
                      className="btn-3d ghost"
                      style={{ textDecoration: 'none' }}
                      title={`Open live demo site (${DEMO_SITE_URLS[site.domain]})`}
                    >
                      <ExternalLink size={13} />
                    </a>
                  )}
                  {adminUser && (
                    <>
                      <button
                        type="button"
                        className="btn-3d ghost"
                        title="Edit Site"
                        onClick={() => openEdit(site)}
                      >
                        <Pencil size={13} />
                      </button>
                      <button
                        type="button"
                        className="btn-3d ghost"
                        title={site.status === 'paused' ? 'Activate Site' : 'Pause Site'}
                        onClick={() => handleToggleStatus(site)}
                        style={{ color: site.status === 'paused' ? '#34d399' : '#fbbf24' }}
                      >
                        {site.status === 'paused' ? 'Resume' : 'Pause'}
                      </button>
                      <button
                        type="button"
                        className="btn-3d ghost"
                        title="Delete Site & Isolated Data"
                        style={{ color: '#f87171' }}
                        onClick={() => handleDelete(site)}
                      >
                        <Trash2 size={13} />
                      </button>
                    </>
                  )}
                </div>
              </div>
            </Card3D>
          );
        })}
      </div>

      {/* Create Site Modal */}
      {showCreate && (
        <div className="modal-backdrop-3d" onClick={() => setShowCreate(false)}>
          <div className="modal-card-3d" onClick={(e) => e.stopPropagation()}>
            <div className="card-header" style={{ marginBottom: 14 }}>
              <h3 className="card-title" style={{ fontSize: 16 }}>Register New Tenant Site</h3>
              <button type="button" className="card-expand-btn" onClick={() => setShowCreate(false)}>
                <X size={14} />
              </button>
            </div>
            <form onSubmit={handleCreate} style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Domain *</span>
                  <input
                    type="text"
                    required
                    placeholder="e.g. shop.aerotrail.com"
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                    className="aegis-input"
                  />
                </label>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>Display Name</span>
                  <input
                    type="text"
                    placeholder="e.g. AeroTrail Checkout"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="aegis-input"
                  />
                </label>
              </div>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Environment</span>
                <select value={environment} onChange={(e) => setEnvironment(e.target.value)} className="aegis-input">
                  {ENV_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>{opt.label}</option>
                  ))}
                </select>
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Description</span>
                <input
                  type="text"
                  placeholder="Optional note about this web property"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  className="aegis-input"
                />
              </label>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>
                    CAPTCHA Threshold: <strong style={{ color: '#fbbf24' }}>{suspiciousThreshold}%</strong>
                  </span>
                  <input
                    type="range"
                    min={10}
                    max={60}
                    value={suspiciousThreshold}
                    onChange={(e) => setSuspiciousThreshold(Number(e.target.value))}
                    style={{ accentColor: '#f59e0b' }}
                  />
                </label>
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                  <span style={{ color: 'var(--text-secondary)' }}>
                    Auto-Block Threshold: <strong style={{ color: '#f87171' }}>{highRiskThreshold}%</strong>
                  </span>
                  <input
                    type="range"
                    min={60}
                    max={98}
                    value={highRiskThreshold}
                    onChange={(e) => setHighRiskThreshold(Number(e.target.value))}
                    style={{ accentColor: '#ef4444' }}
                  />
                </label>
              </div>
              <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={autoBlockEnabled}
                  onChange={(e) => setAutoBlockEnabled(e.target.checked)}
                  style={{ accentColor: '#22e6f5' }}
                />
                Enable automatic IP blocking for this site
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 6 }}>
                <button type="button" className="btn-3d ghost" onClick={() => setShowCreate(false)}>Cancel</button>
                <button type="submit" className="btn-3d" disabled={busy}>
                  <Plus size={14} /> {busy ? 'Creating...' : 'Create Site'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Edit Site Modal */}
      {editingSite && (
        <div className="modal-backdrop-3d" onClick={() => setEditingSite(null)}>
          <div className="modal-card-3d" onClick={(e) => e.stopPropagation()}>
            <div className="card-header" style={{ marginBottom: 14 }}>
              <h3 className="card-title" style={{ fontSize: 16 }}>Edit Site • {editingSite.domain}</h3>
              <button type="button" className="card-expand-btn" onClick={() => setEditingSite(null)}>
                <X size={14} />
              </button>
            </div>
            <form onSubmit={handleUpdate} style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Domain</span>
                <input type="text" required value={domain} onChange={(e) => setDomain(e.target.value)} className="aegis-input" />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Display Name</span>
                <input type="text" required value={name} onChange={(e) => setName(e.target.value)} className="aegis-input" />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Environment</span>
                <select value={environment} onChange={(e) => setEnvironment(e.target.value)} className="aegis-input">
                  {ENV_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>{opt.label}</option>
                  ))}
                </select>
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Description</span>
                <input type="text" value={description} onChange={(e) => setDescription(e.target.value)} className="aegis-input" />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 6 }}>
                <button type="button" className="btn-3d ghost" onClick={() => setEditingSite(null)}>Cancel</button>
                <button type="submit" className="btn-3d" disabled={busy}>
                  {busy ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Site API Key & Onboarding Snippet Modal */}
      {snippetSite && (
        <div className="modal-backdrop-3d" onClick={() => setSnippetSite(null)}>
          <div className="modal-card-3d" style={{ maxWidth: 620 }} onClick={(e) => e.stopPropagation()}>
            <div className="card-header" style={{ marginBottom: 14 }}>
              <h3 className="card-title" style={{ fontSize: 16 }}>
                Ingestion Setup • {snippetSite.domain}
              </h3>
              <button type="button" className="card-expand-btn" onClick={() => setSnippetSite(null)}>
                <X size={14} />
              </button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="ml-mini-tile">
                <div className="ml-mini-top">
                  <span>Site Ingestion API Key (Header: <code>X-Site-Key</code>)</span>
                  <span style={{ color: snippetSite.apiKeyMasked ? '#fbbf24' : '#34d399', fontSize: 10.5 }}>
                    {snippetSite.apiKeyMasked ? 'Masked (login as Admin to reveal)' : 'Admin Revealed'}
                  </span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 4 }}>
                  <code style={{ flex: 1, fontFamily: 'var(--font-mono)', fontSize: 12, color: '#22e6f5', wordBreak: 'break-all' }}>
                    {snippetSite.apiKey}
                  </code>
                  {!snippetSite.apiKeyMasked && (
                    <>
                      <button type="button" className="btn-3d ghost" style={{ padding: '4px 8px' }} onClick={() => copyText(snippetSite.apiKey, 'API key')}>
                        <Copy size={12} />
                      </button>
                      <button type="button" className="btn-3d ghost" style={{ padding: '4px 8px' }} onClick={() => handleRotateKey(snippetSite)} title="Rotate API key">
                        <RefreshCw size={12} />
                      </button>
                    </>
                  )}
                </div>
              </div>

              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>Option 1: Direct Request Telemetry (cURL)</span></div>
                <pre className="code-snippet-box">{`curl -X POST http://localhost:4000/api/gateway/visit \\
  -H "Content-Type: application/json" \\
  -H "X-Site-Key: ${snippetSite.apiKey}" \\
  -d '{"ip":"198.51.100.42","host":"${snippetSite.domain}","path":"/api/login","method":"POST"}'`}</pre>
              </div>

              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>Option 2: Dedicated Nginx Log Watcher</span></div>
                <pre className="code-snippet-box">{`AEGISFLOW_SITE_HOST=${snippetSite.domain} \\
AEGISFLOW_SITE_KEY=${snippetSite.apiKey} \\
NGINX_LOG_PATH=/path/to/${snippetSite.domain}.access.log \\
node backend/api/nginxWatcher.js`}</pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
