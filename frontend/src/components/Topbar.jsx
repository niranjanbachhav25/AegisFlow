import React from 'react';
import { Bell, Lock, Menu, Search, UserCheck } from 'lucide-react';
import AegisLogo from './AegisLogo';

function getInitials(name) {
  if (!name) return 'AD';
  const parts = name.trim().split(/\s+/);
  return parts
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('');
}

export default function Topbar({
  targetDomain,
  adminUser,
<<<<<<< HEAD
  dbOnline = false,
=======
  dbOnline,
  services = {},
>>>>>>> 72802934f5f1f5dc21df7b6f89fde98e4b34e64b
  onNavigate,
  onToggleMobileMenu,
  searchQuery,
  onSearchChange,
  unreadAlerts,
  onOpenNotifications,
}) {
  return (
    <header className="aegis-topbar">
      <div className="topbar-left">
        <button
          type="button"
          className="icon-action-btn mobile-menu-btn"
          onClick={onToggleMobileMenu}
          title="Open Navigation Menu"
          aria-label="Open Navigation Menu"
        >
          <Menu size={17} />
        </button>
        <button
          type="button"
          className="aegis-logo-btn"
          onClick={() => onNavigate('dashboard')}
          title="Return to SOC Command Center"
        >
          <AegisLogo size={26} />
          <span className="aegis-logo-title">AegisFlow SOC</span>
        </button>
      </div>

      <div className="topbar-pills">
        <button
          type="button"
          className="status-pill"
          onClick={() => onNavigate('settings')}
          title="Configure Monitored Target"
        >
          <span>
            Target: <strong>{targetDomain}</strong>
          </span>
          <span className="online-badge">
            <span className={`pulse-dot ${services.targetApp !== false && dbOnline ? 'green' : ''}`} />
            {services.targetApp ? 'ONLINE' : dbOnline ? 'MONITORED' : 'OFFLINE'}
          </span>
        </button>

        <button
          type="button"
          className="status-pill"
          onClick={() => onNavigate('ml')}
          title="Inspect XGBoost ML Engine"
        >
          <span>
            Model: <strong>{services.ml ? 'XGBoost (.pkl)' : 'XGBoost / Rules'}</strong>
          </span>
          <span className={`pulse-dot ${services.ml ? 'green' : ''}`} />
        </button>

        <button
          type="button"
          className="status-pill"
          onClick={() => onNavigate('automation')}
          title="Open n8n Auto-Remediation Flows"
        >
          <span>
            n8n: <strong>{services.n8n ? 'Active' : 'Offline'}</strong>
          </span>
          <span className={`pulse-dot ${services.n8n ? 'green' : ''}`} />
        </button>

        <button
          type="button"
          className="status-pill"
          onClick={() => onNavigate('admin')}
          title={dbOnline ? 'MySQL Backend Connected (Port 4000)' : 'MySQL Backend Offline — start backend API on port 4000'}
        >
          <span>
            DB: <strong>{dbOnline ? 'MySQL' : 'Offline'}</strong>
          </span>
<<<<<<< HEAD
          <span className={`pulse-dot ${dbOnline ? 'green' : 'red'}`} />
=======
          <span className={`pulse-dot ${dbOnline ? 'green' : ''}`} />
>>>>>>> 72802934f5f1f5dc21df7b6f89fde98e4b34e64b
        </button>

        <button
          type="button"
          className="status-pill"
          onClick={() => onNavigate('admin')}
          title={adminUser ? `Signed in as ${adminUser.name}` : 'Sign in to Admin Panel'}
        >
          {adminUser ? (
            <>
              <UserCheck size={13} color="#22e6f5" />
              <span>
                Admin: <strong>{adminUser.name}</strong>
              </span>
              <span className="pulse-dot green" />
            </>
          ) : (
            <>
              <Lock size={13} color="#f59e0b" />
              <span>
                Admin: <strong>Locked</strong>
              </span>
            </>
          )}
        </button>
      </div>

      <div className="topbar-right">
        <div className="search-box">
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search IP, host, attack..."
            aria-label="Search threats, IPs, or pages"
          />
          <Search size={14} className="search-icon" />
        </div>

        <button
          type="button"
          className="icon-action-btn"
          onClick={onOpenNotifications}
          title="Security Notifications"
        >
          <Bell size={16} />
          {unreadAlerts > 0 && <span className="notif-count">{unreadAlerts}</span>}
        </button>

        <button
          type="button"
          className="avatar-btn"
          onClick={() => onNavigate('admin')}
          title={adminUser ? `${adminUser.name} (${adminUser.role})` : 'Admin Login'}
        >
          {adminUser ? getInitials(adminUser.name) : <Lock size={14} />}
        </button>
      </div>
    </header>
  );
}
