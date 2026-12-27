import React, { useCallback, useEffect, useState } from 'react';
import { X, ShieldCheck, ShieldAlert } from 'lucide-react';
import Topbar from './components/Topbar';
import Sidebar from './components/Sidebar';
import Background3D from './components/Background3D';
import AegisLogo from './components/AegisLogo';
import SocChatbot from './components/SocChatbot';
import {
  getStoredAdminToken,
  getStoredSiteId,
  setStoredAdminToken,
  setStoredSiteId,
  socApi,
} from './api/socApi';

import DashboardPage from './pages/DashboardPage';
import SitesPage from './pages/SitesPage';
import WebsiteGatewayPage from './pages/WebsiteGatewayPage';
import ThreatsPage from './pages/ThreatsPage';
import MitreAttackPage from './pages/MitreAttackPage';
import FirewallPage from './pages/FirewallPage';
import MLDetectionPage from './pages/MLDetectionPage';
import ThreatSourcesPage from './pages/ThreatSourcesPage';
import TrafficPage from './pages/TrafficPage';
import ReportsPage from './pages/ReportsPage';
import AutomationPage from './pages/AutomationPage';
import AuditHistoryPage from './pages/AuditHistoryPage';
import AdminPage from './pages/AdminPage';
import SettingsPage from './pages/SettingsPage';

export default function App() {
  const [activePage, setActivePage] = useState('dashboard');
  const [sites, setSites] = useState([]);
  const [activeSiteId, setActiveSiteId] = useState(() => getStoredSiteId());
  const [targetDomain, setTargetDomain] = useState('aerotrail-travel.com');
  const [searchQuery, setSearchQuery] = useState('');
  const [feed, setFeed] = useState([]);
  const [dbOnline, setDbOnline] = useState(false);
  const [adminUser, setAdminUser] = useState(null);
  const [unreadAlerts, setUnreadAlerts] = useState(0);
  const [liveStreamEnabled, setLiveStreamEnabled] = useState(true);
  const [liveAnalytics, setLiveAnalytics] = useState({
    kpis: {
      securityScore: 100,
      threatsBlocked: 0,
      activeIncidents: 0,
      requestsPerMin: 0,
      activeThreatSources: 0,
      nginxEvents: 0,
    },
    mlTiles: { highRisk: 0, medium: 0, low: 0, blocked: 0 },
    mlConfidence: [],
    charts: {
      timelineBars: Array(32).fill(0),
      timelineWave: Array(20).fill(0),
      nginxBars: Array(28).fill(0),
    },
    endpointStats: [],
    firewallRules: [],
    automation: { playbooks: [], totalExecutions: 0, autoBlockedCount: 0, n8nOnline: false, mlLatencyMs: null },
    services: { mysql: false, backend: false, ml: false, n8n: false, targetApp: false },
  });
  const [liveAlertBanner, setLiveAlertBanner] = useState(null);
  const [inspectedItem, setInspectedItem] = useState(null);
  const [showNotifications, setShowNotifications] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const raiseLiveAlert = useCallback((alertObj) => {
    setLiveAlertBanner(alertObj);
    setUnreadAlerts((a) => a + 1);
    setTimeout(() => {
      setLiveAlertBanner((curr) => (curr === alertObj ? null : curr));
    }, 6000);
  }, []);

  const activeSite =
    String(activeSiteId) === 'all'
      ? null
      : sites.find((s) => String(s.id) === String(activeSiteId)) || null;
  const effectiveSiteId = activeSite ? String(activeSite.id) : activeSiteId;
  const effectiveDomain = activeSite?.domain || targetDomain;

  const handleSelectSite = useCallback((nextId) => {
    const clean = nextId && String(nextId) !== 'all' ? String(nextId) : 'all';
    setActiveSiteId(clean);
    setStoredSiteId(clean);
  }, []);

  const refreshSites = useCallback(async () => {
    try {
      const res = await socApi.listSites();
      if (Array.isArray(res.items)) {
        setSites(res.items);
        if (
          String(activeSiteId) !== 'all' &&
          res.items.length > 0 &&
          !res.items.some((s) => String(s.id) === String(activeSiteId))
        ) {
          handleSelectSite('all');
        }
      }
    } catch {
      // handled gracefully when backend offline
    }
  }, [activeSiteId, handleSelectSite]);

  const refreshFromDb = useCallback(async (siteOverride = effectiveSiteId) => {
    try {
      const [data, health, cfg, siteRes] = await Promise.all([
        socApi.listBlockedIps(siteOverride),
        socApi.getHealth(siteOverride).catch(() => null),
        socApi.getSettings(siteOverride).catch(() => null),
        socApi.listSites().catch(() => null),
      ]);
      if (Array.isArray(data.items)) {
        setFeed(data.items);
      }
      if (health && typeof health.unreadAlerts === 'number') {
        setUnreadAlerts(health.unreadAlerts);
      }
      if (cfg?.settings?.targetDomain && (!siteOverride || String(siteOverride) === 'all')) {
        setTargetDomain(cfg.settings.targetDomain);
      }
      if (siteRes && Array.isArray(siteRes.items)) {
        setSites(siteRes.items);
      }
      setDbOnline(true);
    } catch {
      setDbOnline(false);
    }
  }, [effectiveSiteId]);

  const restoreAdminSession = useCallback(async () => {
    const token = getStoredAdminToken();
    if (!token) return;
    try {
      const res = await socApi.getAdminMe();
      setAdminUser(res.admin);
    } catch {
      setStoredAdminToken('');
      setAdminUser(null);
    }
  }, []);

  const fetchLiveAnalytics = useCallback(async (siteOverride = effectiveSiteId) => {
    try {
      const [live, blockedData, siteRes] = await Promise.all([
        socApi.getLiveAnalytics(siteOverride),
        socApi.listBlockedIps(siteOverride).catch(() => null),
        socApi.listSites().catch(() => null),
      ]);
      if (live && live.kpis) {
        setLiveAnalytics(live);
        setUnreadAlerts(live.kpis.activeIncidents || 0);
      }
      if (blockedData && Array.isArray(blockedData.items)) {
        setFeed(blockedData.items);
      }
      if (siteRes && Array.isArray(siteRes.items)) {
        setSites(siteRes.items);
      }
      setDbOnline(true);
    } catch {
      setDbOnline(false);
    }
  }, [effectiveSiteId]);

  useEffect(() => {
    refreshFromDb(effectiveSiteId);
    restoreAdminSession();
    fetchLiveAnalytics(effectiveSiteId);
  }, [effectiveSiteId, refreshFromDb, restoreAdminSession, fetchLiveAnalytics]);

  useEffect(() => {
    if (!liveStreamEnabled) return undefined;
    const id = setInterval(() => {
      fetchLiveAnalytics(effectiveSiteId);
    }, 1000);
    return () => clearInterval(id);
  }, [liveStreamEnabled, effectiveSiteId, fetchLiveAnalytics]);

  const handleLoginAdmin = async (username, password) => {
    if (dbOnline) {
      const res = await socApi.loginAdmin(username, password);
      setStoredAdminToken(res.token);
      setAdminUser(res.admin);
      return res.admin;
    }
    // Local fallback if backend is stopped
    if (username === 'admin' && password === 'Admin@123') {
      const fallbackAdmin = { id: 1, username: 'admin', name: 'Niranjan Bachhav', role: 'Lead SOC Admin' };
      setAdminUser(fallbackAdmin);
      return fallbackAdmin;
    }
    throw new Error('Invalid username or password');
  };

  const handleLogoutAdmin = async () => {
    try {
      if (dbOnline) await socApi.logoutAdmin();
    } catch {
      // ignore
    }
    setStoredAdminToken('');
    setAdminUser(null);
  };

  const handleUpdateProfile = async (payload) => {
    if (dbOnline) {
      const res = await socApi.updateAdminProfile(payload);
      setAdminUser(res.admin);
      return res.admin;
    }
    setAdminUser((prev) => (prev ? { ...prev, name: payload.name || prev.name } : prev));
    return null;
  };

  const handleBlockIp = async (payload) => {
    const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (dbOnline) {
      const res = await socApi.blockIp({
        ...payload,
        siteId: payload.siteId ?? (activeSite ? activeSite.id : undefined),
        time: timeStr,
      });
      await refreshFromDb();
      return res.item;
    }
    const localItem = {
      id: `rem-${Date.now()}`,
      time: timeStr,
      host: payload.host || effectiveDomain,
      path: payload.path || '',
      ip: payload.ip,
      type: payload.type || 'Manual Block',
      status: 'BLOCKED',
      country: payload.country || 'UNKNOWN',
      confidence: payload.confidence || 98,
      rule: payload.rule || 'ADMIN-WAF-01',
      source: payload.source || 'admin-manual',
      notes: payload.notes || '',
    };
    setFeed((prev) => [localItem, ...prev.filter((i) => i.ip !== localItem.ip)]);
    return localItem;
  };

  const handleToggleBlockStatus = async (row) => {
    const nextStatus = row.status === 'BLOCKED' ? 'UNBLOCKED' : 'BLOCKED';
    if (dbOnline && typeof row.id === 'number') {
      await socApi.toggleBlockedIp(row.id, nextStatus);
      await refreshFromDb();
      return;
    }
    setFeed((prev) =>
      prev.map((item) => (item.id === row.id ? { ...item, status: nextStatus } : item))
    );
  };

  const handleDeleteBlockedIp = async (id) => {
    if (dbOnline && typeof id === 'number') {
      await socApi.deleteBlockedIp(id);
      await refreshFromDb();
      return;
    }
    setFeed((prev) => prev.filter((item) => item.id !== id));
  };

  const handleTriggerAutoBlock = async () => {
    const testIp = `198.51.100.${10 + Math.floor(Math.random() * 200)}`;
    try {
      await socApi.visitWebsite({
        ip: testIp,
        siteId: activeSite ? activeSite.id : undefined,
        host: effectiveDomain,
        path: '/wp-admin',
        method: 'GET',
        userAgent: 'sqlmap/1.7',
        payload: '',
        failedAttempts: 0,
      });
      await fetchLiveAnalytics();
      await refreshFromDb();
    } catch {
      // ignore if backend offline
    }
    return testIp;
  };

  const renderPage = () => {
    switch (activePage) {
      case 'dashboard':
        return (
          <DashboardPage
            feed={feed.filter((r) => r.status === 'BLOCKED')}
            liveAnalytics={liveAnalytics}
            activeSite={activeSite}
            sites={sites}
            onSelectSite={handleSelectSite}
            liveStreamEnabled={liveStreamEnabled}
            onToggleLiveStream={() => setLiveStreamEnabled((v) => !v)}
            onTriggerAutoBlock={handleTriggerAutoBlock}
            onInspectItem={setInspectedItem}
            onNavigate={setActivePage}
            searchQuery={searchQuery}
          />
        );
      case 'sites':
        return (
          <SitesPage
            sites={sites}
            activeSiteId={effectiveSiteId}
            adminUser={adminUser}
            onSelectSite={handleSelectSite}
            onRefreshSites={refreshSites}
            onNavigate={setActivePage}
          />
        );
      case 'gateway':
        return (
          <WebsiteGatewayPage
            targetDomain={effectiveDomain}
            sites={sites}
            activeSiteId={effectiveSiteId}
            activeSite={activeSite}
            onAfterVisit={refreshFromDb}
            onNavigate={setActivePage}
            onRaiseLiveAlert={raiseLiveAlert}
          />
        );
      case 'threats':
        return (
          <ThreatsPage
            searchQuery={searchQuery}
            activeSiteId={effectiveSiteId}
            activeSite={activeSite}
            onRefreshFeed={refreshFromDb}
          />
        );
      case 'mitre':
        return (
          <MitreAttackPage
            feed={feed}
            activeSiteId={effectiveSiteId}
            activeSite={activeSite}
            searchQuery={searchQuery}
            onNavigate={setActivePage}
          />
        );
      case 'firewall':
        return (
          <FirewallPage
            feed={feed}
            activeSiteId={effectiveSiteId}
            activeSite={activeSite}
            firewallRules={liveAnalytics.firewallRules}
            onRefreshAnalytics={fetchLiveAnalytics}
            onTriggerAutoBlock={handleTriggerAutoBlock}
          />
        );
      case 'ml':
        return <MLDetectionPage services={liveAnalytics.services} />;
      case 'sources':
        return <ThreatSourcesPage feed={feed} liveAnalytics={liveAnalytics} searchQuery={searchQuery} onInspectItem={setInspectedItem} />;
      case 'traffic':
        return <TrafficPage targetDomain={activeSite ? activeSite.domain : 'All Sites'} liveAnalytics={liveAnalytics} />;
      case 'reports':
        return <ReportsPage searchQuery={searchQuery} activeSiteId={effectiveSiteId} activeSite={activeSite} />;
      case 'automation':
        return (
          <AutomationPage
            liveAnalytics={liveAnalytics}
            activeSiteId={effectiveSiteId}
            onRefreshAnalytics={fetchLiveAnalytics}
            onTriggerAutoBlock={handleTriggerAutoBlock}
          />
        );
        case 'audit':
          return <AuditHistoryPage 
            activeSiteId={effectiveSiteId} />;

      case 'admin':
        return (
          <AdminPage
            adminUser={adminUser}
            onLoginAdmin={handleLoginAdmin}
            onLogoutAdmin={handleLogoutAdmin}
            onUpdateProfile={handleUpdateProfile}
            feed={feed}
            sites={sites}
            activeSiteId={effectiveSiteId}
            activeSite={activeSite}
            dbOnline={dbOnline}
            onBlockIp={handleBlockIp}
            onToggleBlockStatus={handleToggleBlockStatus}
            onDeleteBlockedIp={handleDeleteBlockedIp}
            onRefreshFeed={async () => {
              await refreshFromDb();
              await fetchLiveAnalytics();
            }}
            onInspectItem={setInspectedItem}
            searchQuery={searchQuery}
          />
        );
      case 'settings':
        return (
          <SettingsPage
            targetDomain={effectiveDomain}
            sites={sites}
            activeSiteId={effectiveSiteId}
            activeSite={activeSite}
            services={liveAnalytics.services}
            onUpdateTargetDomain={setTargetDomain}
            onRefreshSites={refreshSites}
          />
        );
      default:
        return (
          <DashboardPage
            feed={feed.filter((r) => r.status === 'BLOCKED')}
            liveAnalytics={liveAnalytics}
            activeSite={activeSite}
            sites={sites}
            onSelectSite={handleSelectSite}
            liveStreamEnabled={liveStreamEnabled}
            onToggleLiveStream={() => setLiveStreamEnabled((v) => !v)}
            onTriggerAutoBlock={handleTriggerAutoBlock}
            onInspectItem={setInspectedItem}
            onNavigate={setActivePage}
            searchQuery={searchQuery}
          />
        );
    }
  };

  return (
    <div className="aegis-viewport">
      <Background3D />
      <div className="aegis-brand-watermark">
        <AegisLogo size={18} />
        <span>AegisFlow</span>
      </div>

      <div className="aegis-shell">
        <Topbar
          sites={sites}
          activeSiteId={effectiveSiteId}
          onSelectSite={handleSelectSite}
          adminUser={adminUser}
          dbOnline={dbOnline}
          services={liveAnalytics.services}
          onNavigate={(page) => {
            setActivePage(page);
            setMobileMenuOpen(false);
          }}
          onToggleMobileMenu={() => setMobileMenuOpen((v) => !v)}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          unreadAlerts={unreadAlerts}
          onOpenNotifications={() => {
            setShowNotifications(true);
            setUnreadAlerts(0);
          }}
        />

        <div className="aegis-body">
          <Sidebar
            activePage={activePage}
            onSelectPage={setActivePage}
            mobileOpen={mobileMenuOpen}
            onCloseMobile={() => setMobileMenuOpen(false)}
          />
          <main className="aegis-main" key={activePage}>
            {liveAlertBanner && (
              <div
                style={{
                  marginBottom: 14,
                  padding: '10px 14px',
                  borderRadius: 12,
                  background: 'linear-gradient(135deg, rgba(239, 68, 68, 0.24) 0%, rgba(45, 10, 16, 0.92) 100%)',
                  border: '1px solid rgba(239, 68, 68, 0.6)',
                  boxShadow: '0 10px 28px rgba(239, 68, 68, 0.25)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <ShieldAlert size={20} color="#f87171" />
                  <div>
                    <strong style={{ color: '#fca5a5', fontSize: 13 }}>
                      SECURITY ALERT: {liveAlertBanner.title}
                    </strong>
                    <div style={{ fontSize: 12, color: '#fecaca' }}>{liveAlertBanner.message}</div>
                  </div>
                </div>
                <button
                  type="button"
                  className="card-expand-btn"
                  onClick={() => setLiveAlertBanner(null)}
                >
                  <X size={14} />
                </button>
              </div>
            )}
            {renderPage()}
          </main>
        </div>
      </div>

      {/* 3D Threat Item Inspection Modal */}
      {inspectedItem && (
        <div className="modal-backdrop-3d" onClick={() => setInspectedItem(null)}>
          <div className="modal-card-3d" onClick={(e) => e.stopPropagation()}>
            <div className="card-header" style={{ marginBottom: 14 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <ShieldCheck size={20} color="#22e6f5" />
                <h3 className="card-title" style={{ fontSize: 16 }}>
                  Remediation Telemetry • {inspectedItem.ip}
                </h3>
              </div>
              <button
                type="button"
                className="card-expand-btn"
                onClick={() => setInspectedItem(null)}
              >
                <X size={14} />
              </button>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, fontSize: 13 }}>
              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>Target Host</span></div>
                <div style={{ color: '#eab308', fontWeight: 600 }}>
                  {inspectedItem.host}{inspectedItem.path}
                </div>
              </div>
              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>Attack Vector</span></div>
                <div style={{ fontWeight: 600 }}>{inspectedItem.type}</div>
              </div>
              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>Triggered Rule</span></div>
                <div style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5' }}>
                  {inspectedItem.rule || 'WAF-AUTO-01'}
                </div>
              </div>
              <div className="ml-mini-tile">
                <div className="ml-mini-top"><span>ML Confidence</span></div>
                <div style={{ fontFamily: 'var(--font-mono)', color: '#34d399' }}>
                  {inspectedItem.confidence ?? 0}%
                </div>
              </div>
              {inspectedItem.attackTechnique && (
                <div className="ml-mini-tile" style={{ gridColumn: '1 / -1' }}>
                  <div className="ml-mini-top"><span>MITRE ATT&amp;CK Mapping</span></div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 2, flexWrap: 'wrap' }}>
                    <span className="attack-pill">{inspectedItem.attackTechnique}</span>
                    <span style={{ fontSize: 12.5, color: '#eef8fa', fontWeight: 600 }}>
                      {inspectedItem.techniqueName || inspectedItem.attackTechnique}
                    </span>
                    {inspectedItem.tactic && (
                      <span className="delta-pill cyan">{inspectedItem.tactic}</span>
                    )}
                  </div>
                </div>
              )}
            </div>

            {inspectedItem.notes && (
              <div className="ml-mini-tile" style={{ marginTop: 10, fontSize: 12, color: 'var(--text-secondary)' }}>
                Notes: {inspectedItem.notes}
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 18 }}>
              <button
                type="button"
                className="btn-3d ghost"
                onClick={() => {
                  setInspectedItem(null);
                  setActivePage('admin');
                }}
              >
                Manage in Admin Panel
              </button>
              <button type="button" className="btn-3d" onClick={() => setInspectedItem(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 3D Notifications Modal */}
      {showNotifications && (
        <div className="modal-backdrop-3d" onClick={() => setShowNotifications(false)}>
          <div className="modal-card-3d" onClick={(e) => e.stopPropagation()}>
            <div className="card-header" style={{ marginBottom: 12 }}>
              <h3 className="card-title" style={{ fontSize: 16 }}>Live Security Alerts</h3>
              <button
                type="button"
                className="card-expand-btn"
                onClick={() => setShowNotifications(false)}
              >
                <X size={14} />
              </button>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {feed.length === 0 ? (
                <div className="ml-mini-tile" style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}>
                  No active blocked-IP alerts in MySQL yet.
                </div>
              ) : feed.slice(0, 4).map((item) => (
                <div key={item.id} className="ml-mini-tile" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <div>
                    <div style={{ fontSize: 13, fontWeight: 600 }}>
                      {item.type} blocked on {item.host}{item.path}
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                      Source IP: {item.ip} • {item.time}
                    </div>
                  </div>
                  <span className="status-chip blocked">{item.status}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      <SocChatbot
        feed={feed}
        targetDomain={activeSite ? activeSite.domain : 'All Sites'}
        activeSiteId={effectiveSiteId}
      />
    </div>
  );
}
