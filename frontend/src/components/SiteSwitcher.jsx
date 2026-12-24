import React, { useEffect, useRef, useState } from 'react';
import { Check, ChevronDown, Globe, Layers, Settings2 } from 'lucide-react';

const ENV_META = {
  production: { label: 'PROD', cls: 'prod' },
  internal: { label: 'INT', cls: 'internal' },
  staging: { label: 'STG', cls: 'staging' },
  development: { label: 'DEV', cls: 'dev' },
};

export default function SiteSwitcher({
  sites = [],
  activeSiteId = 'all',
  onSelectSite,
  onManageSites,
  dbOnline = false,
}) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef(null);

  useEffect(() => {
    const handleClickOutside = (e) => {
      if (rootRef.current && !rootRef.current.contains(e.target)) {
        setOpen(false);
      }
    };
    const handleEsc = (e) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, []);

  const isAll = !activeSiteId || String(activeSiteId) === 'all';
  const activeSite = isAll
    ? null
    : sites.find((s) => String(s.id) === String(activeSiteId)) || null;

  const totalBlocked = sites.reduce((sum, s) => sum + Number(s.stats?.blockedCount || 0), 0);
  const totalLogs = sites.reduce((sum, s) => sum + Number(s.stats?.totalLogs || 0), 0);
  const envInfo = activeSite ? (ENV_META[activeSite.environment] || ENV_META.production) : null;

  return (
    <div className="site-switcher" ref={rootRef}>
      <button
        type="button"
        className={`status-pill site-switcher-trigger ${open ? 'open' : ''}`}
        onClick={() => setOpen((v) => !v)}
        title="Switch monitored site / tenant dashboard"
        aria-haspopup="listbox"
        aria-expanded={open}
      >
        {isAll ? (
          <Layers size={13} color="#22e6f5" />
        ) : (
          <Globe size={13} color="#22e6f5" />
        )}
        <span>
          Site:{' '}
          <strong>{activeSite ? activeSite.domain : `All Sites (${sites.length || 0})`}</strong>
        </span>
        {envInfo && <span className={`env-badge ${envInfo.cls}`}>{envInfo.label}</span>}
        <span className={`pulse-dot ${dbOnline ? (activeSite?.status === 'paused' ? 'amber' : 'green') : 'red'}`} />
        <ChevronDown
          size={13}
          style={{
            color: 'var(--text-muted)',
            transform: open ? 'rotate(180deg)' : 'none',
            transition: 'transform 0.2s ease',
          }}
        />
      </button>

      {open && (
        <div className="site-switcher-menu" role="listbox">
          <div className="site-switcher-menu-head">
            <span>Tenant Workspaces</span>
            <span className="site-switcher-count">{sites.length} sites</span>
          </div>

          <button
            type="button"
            className={`site-switcher-item ${isAll ? 'active' : ''}`}
            onClick={() => {
              onSelectSite('all');
              setOpen(false);
            }}
          >
            <div className="site-switcher-item-left">
              <div className="site-switcher-icon all">
                <Layers size={14} color="#22e6f5" />
              </div>
              <div className="site-switcher-item-text">
                <div className="site-switcher-domain">All Sites (Aggregate)</div>
                <div className="site-switcher-sub">
                  {totalLogs} logs • {totalBlocked} blocked
                </div>
              </div>
            </div>
            {isAll && <Check size={14} color="#22e6f5" />}
          </button>

          <div className="site-switcher-divider" />

          <div className="site-switcher-list">
            {sites.map((site) => {
              const selected = !isAll && String(site.id) === String(activeSiteId);
              const meta = ENV_META[site.environment] || ENV_META.production;
              return (
                <button
                  key={site.id}
                  type="button"
                  className={`site-switcher-item ${selected ? 'active' : ''}`}
                  onClick={() => {
                    onSelectSite(String(site.id));
                    setOpen(false);
                  }}
                >
                  <div className="site-switcher-item-left">
                    <div className="site-switcher-icon">
                      <Globe size={14} color={site.status === 'paused' ? '#f59e0b' : '#34d399'} />
                    </div>
                    <div className="site-switcher-item-text">
                      <div className="site-switcher-domain">
                        <span>{site.domain}</span>
                        <span className={`env-badge ${meta.cls}`}>{meta.label}</span>
                      </div>
                      <div className="site-switcher-sub">
                        {site.name} • {site.stats?.totalLogs ?? 0} logs • {site.stats?.blockedCount ?? 0} blk
                      </div>
                    </div>
                  </div>
                  {selected && <Check size={14} color="#22e6f5" />}
                </button>
              );
            })}
            {sites.length === 0 && (
              <div style={{ padding: '10px 12px', fontSize: 12, color: 'var(--text-muted)' }}>
                No sites loaded yet — start MySQL backend on :4000.
              </div>
            )}
          </div>

          <div className="site-switcher-divider" />

          <button
            type="button"
            className="site-switcher-footer-btn"
            onClick={() => {
              setOpen(false);
              onManageSites?.();
            }}
          >
            <Settings2 size={13} />
            Manage Sites &amp; Isolation Settings
          </button>
        </div>
      )}
    </div>
  );
}
