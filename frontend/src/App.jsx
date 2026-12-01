import React, { useCallback, useEffect, useState } from 'react';
import { X, ShieldCheck, ShieldAlert } from 'lucide-react';
import Background3D from './components/Background3D';
import Topbar from './components/Topbar';
import Sidebar from './components/Sidebar';
import AegisLogo from './components/AegisLogo';
import { INITIAL_FEED, ML_CONFIDENCE, NGINX_BARS, TIMELINE_BARS, TIMELINE_WAVE } from './data/socData';
import { getStoredAdminToken, setStoredAdminToken, socApi } from './api/socApi';

import DashboardPage from './pages/DashboardPage';
import WebsiteGatewayPage from './pages/WebsiteGatewayPage';
import ThreatsPage from './pages/ThreatsPage';
import FirewallPage from './pages/FirewallPage';
import MLDetectionPage from './pages/MLDetectionPage';
import ThreatSourcesPage from './pages/ThreatSourcesPage';
import TrafficPage from './pages/TrafficPage';
import ReportsPage from './pages/ReportsPage';
import AutomationPage from './pages/AutomationPage';
import AdminPage from './pages/AdminPage';
import SettingsPage from './pages/SettingsPage';

const SIMULATED_EVENTS = [
  { host: 'auth-edge.io', path: '/oauth', ip: '193.32.162.89', type: 'Brute Force', country: 'PL', rule: 'WAF-AUTH-09' },
  { host: 'api-service.net', path: '/v2/pay', ip: '77.91.68.144', type: 'DDoS', country: 'RO', rule: 'RL-SYN-402' },
  { host: 'mywebsite.com', path: '/admin', ip: '185.156.73.54', type: 'Port Scan', country: 'DE', rule: 'IDS-SCAN-14' },
  { host: 'portal.aegisflow.io', path: '/wp-login', ip: '45.95.147.22', type: 'Brute Force', country: 'NL', rule: 'WAF-AUTH-09' },
];

export default function App() {
  const [activePage, setActivePage] = useState('dashboard');
  const [targetDomain, setTargetDomain] = useState('mywebsite.com');
  const [searchQuery, setSearchQuery] = useState('');
  const [feed, setFeed] = useState(INITIAL_FEED);
  const [dbOnline, setDbOnline] = useState(false);
  const [adminUser, setAdminUser] = useState(null);
  const [unreadAlerts, setUnreadAlerts] = useState(3);
  const [liveStreamEnabled, setLiveStreamEnabled] = useState(true);
  const [liveAnalytics, setLiveAnalytics] = useState({
    kpis: {
      securityScore: 98,
      threatsBlocked: 142,
      activeIncidents: 3,
      requestsPerMin: 1240,
      activeThreatSources: 983,
      nginxEvents: 983431,
    },
    mlTiles: { highRisk: 89, medium: 215, low: 1203, blocked: 532 },
    mlConfidence: ML_CONFIDENCE,
    charts: {
      timelineBars: TIMELINE_BARS,
      timelineWave: TIMELINE_WAVE,
      nginxBars: NGINX_BARS,
    },
  });
  const [liveAlertBanner, setLiveAlertBanner] = useState(null);
  const [inspectedItem, setInspectedItem] = useState(null);
  const [showNotifications, setShowNotifications] = useState(false);

  const raiseLiveAlert = useCallback((alertObj) => {
    setLiveAlertBanner(alertObj);
    setUnreadAlerts((a) => a + 1);
    setTimeout(() => {
      setLiveAlertBanner((curr) => (curr === alertObj ? null : curr));
    }, 6000);
  }, []);

  const refreshFromDb = useCallback(async () => {
    try {
      const [data, health, cfg] = await Promise.all([
        socApi.listBlockedIps(),
        socApi.getHealth().catch(() => null),
        socApi.getSettings().catch(() => null),
      ]);
      if (Array.isArray(data.items)) {
        setFeed(data.items);
      }
      if (health && typeof health.unreadAlerts === 'number') {
        setUnreadAlerts(health.unreadAlerts);
      }
      if (cfg?.settings?.targetDomain) {
        setTargetDomain(cfg.settings.targetDomain);
      }
      setDbOnline(true);
    } catch {
      setDbOnline(false);
    }
  }, []);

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

  const fetchLiveAnalytics = useCallback(async () => {
    try {
      const live = await socApi.getLiveAnalytics();
      if (live && live.kpis) {
        setLiveAnalytics(live);
      }
    } catch {
      // Fallback local 1s tick if backend is offline
      setLiveAnalytics((prev) => ({
        ...prev,
        kpis: {
          ...prev.kpis,
          requestsPerMin: Math.max(900, prev.kpis.requestsPerMin + Math.round((Math.random() - 0.5) * 30)),
          nginxEvents: prev.kpis.nginxEvents + 14 + Math.floor(Math.random() * 18),
          activeThreatSources: 978 + Math.floor(Math.random() * 11),
        },
        charts: {
          timelineBars: [...prev.charts.timelineBars.slice(1), 25 + Math.floor(Math.random() * 68)],
          timelineWave: [...prev.charts.timelineWave.slice(1), 20 + Math.floor(Math.random() * 65)],
          nginxBars: [...prev.charts.nginxBars.slice(1), 30 + Math.floor(Math.random() * 64)],
        },
      }));
    }
  }, []);

  useEffect(() => {
    refreshFromDb();
    restoreAdminSession();
    fetchLiveAnalytics();
  }, [refreshFromDb, restoreAdminSession, fetchLiveAnalytics]);

  useEffect(() => {
    if (!liveStreamEnabled) return undefined;
    const id = setInterval(() => {
      fetchLiveAnalytics();
    }, 1000);
    return () => clearInterval(id);
  }, [liveStreamEnabled, fetchLiveAnalytics]);

  const handleLoginAdmin = async (username, password) => {
    if (dbOnline) {
      const res = await socApi.loginAdmin(username, password);
      setStoredAdminToken(res.token);
      setAdminUser(res.admin);
      return res.admin;
    }
    // Local fallback if backend is stopped
    if (username === 'admin' && password === 'Admin@123') {
      const fallbackAdmin = { id: 1, username: 'admin', name: 'Alex Vance', role: 'Chief SOC Admin' };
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

  const activeBlockedInFeed = feed.filter((r) => r.status === 'BLOCKED').length;
  const blockedCount = 138 + activeBlockedInFeed;

  const handleBlockIp = async (payload) => {
    const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (dbOnline) {
      const res = await socApi.blockIp({ ...payload, time: timeStr });
      await refreshFromDb();
      return res.item;
    }
    const localItem = {
      id: `rem-${Date.now()}`,
      time: timeStr,
      host: payload.host || 'mywebsite.com',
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
    const sample = SIMULATED_EVENTS[Math.floor(Math.random() * SIMULATED_EVENTS.length)];
    const parts = sample.ip.split('.');
    parts[3] = String(10 + Math.floor(Math.random() * 230));
    const uniqueIp = parts.join('.');
    try {
      await handleBlockIp({
        ...sample,
        ip: uniqueIp,
        source: 'n8n-auto',
        confidence: 95 + Math.floor(Math.random() * 4),
        notes: 'Auto-blocked by n8n Firewall API workflow',
      });
      setUnreadAlerts((a) => a + 1);
    } catch {
      // Ignore if whitelisted
    }
    return uniqueIp;
  };

  const renderPage = () => {
    switch (activePage) {
      case 'dashboard':
        return (
          <DashboardPage
            feed={feed.filter((r) => r.status === 'BLOCKED')}
            liveAnalytics={liveAnalytics}
            liveStreamEnabled={liveStreamEnabled}
            onToggleLiveStream={() => setLiveStreamEnabled((v) => !v)}
            onTriggerAutoBlock={handleTriggerAutoBlock}
            onInspectItem={setInspectedItem}
            onNavigate={setActivePage}
            searchQuery={searchQuery}
          />
        );
      case 'gateway':
        return (
          <WebsiteGatewayPage
            targetDomain={targetDomain}
            onAfterVisit={refreshFromDb}
            onNavigate={setActivePage}
            onRaiseLiveAlert={raiseLiveAlert}
          />
        );
      case 'threats':
        return <ThreatsPage searchQuery={searchQuery} />;
      case 'firewall':
        return <FirewallPage feed={feed} onTriggerAutoBlock={handleTriggerAutoBlock} />;
      case 'ml':
        return <MLDetectionPage />;
      case 'sources':
        return <ThreatSourcesPage searchQuery={searchQuery} onInspectItem={setInspectedItem} />;
      case 'traffic':
        return <TrafficPage targetDomain={targetDomain} />;
      case 'reports':
        return <ReportsPage searchQuery={searchQuery} />;
      case 'automation':
        return <AutomationPage onTriggerAutoBlock={handleTriggerAutoBlock} />;
      case 'admin':
        return (
          <AdminPage
            adminUser={adminUser}
            onLoginAdmin={handleLoginAdmin}
            onLogoutAdmin={handleLogoutAdmin}
            onUpdateProfile={handleUpdateProfile}
            feed={feed}
            dbOnline={dbOnline}
            onBlockIp={handleBlockIp}
            onToggleBlockStatus={handleToggleBlockStatus}
            onDeleteBlockedIp={handleDeleteBlockedIp}
            onRefreshFeed={refreshFromDb}
            onInspectItem={setInspectedItem}
            searchQuery={searchQuery}
          />
        );
      case 'settings':
        return <SettingsPage targetDomain={targetDomain} onUpdateTargetDomain={setTargetDomain} />;
      default:
        return (
          <DashboardPage
            feed={feed.filter((r) => r.status === 'BLOCKED')}
            liveAnalytics={liveAnalytics}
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
          targetDomain={targetDomain}
          adminUser={adminUser}
          onNavigate={setActivePage}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          unreadAlerts={unreadAlerts}
          onOpenNotifications={() => {
            setShowNotifications(true);
            setUnreadAlerts(0);
          }}
        />

        <div className="aegis-body">
          <Sidebar activePage={activePage} onSelectPage={setActivePage} />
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
                  {inspectedItem.confidence || 96}%
                </div>
              </div>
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
              {feed.slice(0, 4).map((item) => (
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
    </div>
  );
}
