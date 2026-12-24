import React, { useEffect, useState } from 'react';
import {
  Database,
  ShieldBan,
  ShieldCheck,
  Trash2,
  Unlock,
  Lock,
  Plus,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
  LogOut,
  UserCheck,
  Pencil,
  X,
  Download,
} from 'lucide-react';
import Card3D from '../components/Card3D';
import Scene3DWidget from '../components/Scene3DWidget';
import AdminLogin3D from '../components/AdminLogin3D';
import { socApi } from '../api/socApi';

export default function AdminPage({
  adminUser,
  onLoginAdmin,
  onLogoutAdmin,
  onUpdateProfile,
  feed,
  sites = [],
  activeSiteId = 'all',
  activeSite = null,
  dbOnline,
  onBlockIp,
  onToggleBlockStatus,
  onDeleteBlockedIp,
  onRefreshFeed,
  onInspectItem,
  searchQuery,
}) {
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [ipInput, setIpInput] = useState('');
  const [hostInput, setHostInput] = useState(activeSite?.domain || 'aerotrail-travel.com');
  const [attackType, setAttackType] = useState('Brute Force');
  const [ruleInput, setRuleInput] = useState('ADMIN-WAF-01');
  const [notesInput, setNotesInput] = useState('');
  const [feedback, setFeedback] = useState(null);

  const [whitelist, setWhitelist] = useState([]);
  const [wlIp, setWlIp] = useState('');
  const [wlLabel, setWlLabel] = useState('');

  const [auditLogs, setAuditLogs] = useState([]);
  const [autoRemediateEnabled, setAutoRemediateEnabled] = useState(true);

  // Admin profile edit modal state
  const [editingProfile, setEditingProfile] = useState(false);
  const [profileName, setProfileName] = useState(adminUser?.name || '');
  const [newPassword, setNewPassword] = useState('');

  useEffect(() => {
    if (adminUser) {
      setProfileName(adminUser.name);
    }
  }, [adminUser]);

  useEffect(() => {
    if (activeSite?.domain) {
      setHostInput(activeSite.domain);
    } else if (sites[0]?.domain) {
      setHostInput(sites[0].domain);
    }
  }, [activeSite, sites]);

  const loadAdminExtras = async () => {
    if (!adminUser) return;
    try {
      const [wlRes, auditRes, cfgRes] = await Promise.all([
        socApi.listWhitelist(activeSiteId),
        socApi.listAuditLogs(activeSiteId),
        socApi.getSettings(activeSiteId).catch(() => null),
      ]);
      setWhitelist(wlRes.items || []);
      setAuditLogs(auditRes.items || []);
      if (cfgRes?.settings) {
        setAutoRemediateEnabled(Boolean(cfgRes.settings.autoBlockEnabled));
      }
    } catch {
      // Handled gracefully if offline or expired
    }
  };

  useEffect(() => {
    if (adminUser) {
      loadAdminExtras();
    }
  }, [feed, adminUser, activeSiteId]);

  // Require username & password gate whenever not signed in as admin
  if (!adminUser) {
    return <AdminLogin3D onLogin={onLoginAdmin} dbOnline={dbOnline} />;
  }

  const showToast = (type, text) => {
    setFeedback({ type, text });
    setTimeout(() => setFeedback(null), 3500);
  };

  const handleResetDemoLogs = async () => {
    const scopeLabel = activeSite ? activeSite.domain : 'ALL sites';
    if (!window.confirm(`Clear blocked IPs, website logs, and alerts back to 0 for ${scopeLabel} in MySQL?`)) return;
    try {
      await socApi.resetLogs(activeSiteId);
      await onRefreshFeed();
      await loadAdminExtras();
      showToast('success', `Cleared logs and blocked IPs for ${scopeLabel}`);
    } catch (err) {
      showToast('error', err.message || 'Reset failed');
    }
  };

  const handleSaveProfile = async (e) => {
    e.preventDefault();
    try {
      await onUpdateProfile({ name: profileName.trim(), newPassword });
      setNewPassword('');
      setEditingProfile(false);
      showToast('success', 'Admin profile updated in MySQL');
      loadAdminExtras();
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const handleBackupDb = async () => {
    try {
      const snapshot = await socApi.backupDatabase(activeSiteId);
      const blob = new Blob([JSON.stringify(snapshot, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const suffix = activeSite ? `-${activeSite.domain}` : '-all-sites';
      a.download = `aegisflow-threat-db-backup${suffix}-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('success', `Threat DB backup downloaded (${activeSite ? activeSite.domain : 'all sites'})`);
      loadAdminExtras();
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const handleAddBlock = async (e) => {
    e.preventDefault();
    if (!ipInput.trim()) return;
    try {
      await onBlockIp({
        ip: ipInput.trim(),
        siteId: activeSite ? activeSite.id : sites.find((s) => s.domain === hostInput.trim())?.id,
        host: hostInput.trim() || 'aerotrail-travel.com',
        type: attackType,
        rule: ruleInput.trim() || 'ADMIN-WAF-01',
        notes: notesInput.trim(),
        source: 'admin-manual',
        confidence: 100,
      });
      setIpInput('');
      setNotesInput('');
      showToast('success', `IP saved & blocked in MySQL database`);
      loadAdminExtras();
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const handleToggle = async (row) => {
    try {
      await onToggleBlockStatus(row);
      showToast(
        'success',
        `${row.ip} marked ${row.status === 'BLOCKED' ? 'UNBLOCKED' : 'BLOCKED'}`
      );
      loadAdminExtras();
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const handleDelete = async (row) => {
    try {
      await onDeleteBlockedIp(row.id);
      showToast('success', `Removed ${row.ip} from MySQL database`);
      loadAdminExtras();
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const handleAddWhitelist = async (e) => {
    e.preventDefault();
    if (!wlIp.trim()) return;
    try {
      await socApi.addWhitelist({
        ip: wlIp.trim(),
        siteId: activeSite ? activeSite.id : undefined,
        label: wlLabel.trim() || 'Trusted Host',
      });
      setWlIp('');
      setWlLabel('');
      showToast('success', `Added ${wlIp.trim()} to Trusted Whitelist`);
      await onRefreshFeed();
      loadAdminExtras();
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const handleRemoveWhitelist = async (id) => {
    try {
      await socApi.deleteWhitelist(id);
      showToast('success', 'Removed entry from Trusted Whitelist');
      loadAdminExtras();
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const handleMoveToWhitelist = async (row) => {
    try {
      await socApi.addWhitelist({
        ip: row.ip,
        siteId: row.siteId || (activeSite ? activeSite.id : undefined),
        label: `Unblocked from ${row.host}`,
      });
      showToast('success', `${row.ip} unblocked & protected in Whitelist`);
      await onRefreshFeed();
      loadAdminExtras();
    } catch (err) {
      showToast('error', err.message);
    }
  };

  const filteredIps = feed.filter((row) => {
    const matchesStatus = statusFilter === 'ALL' || row.status === statusFilter;
    const q = searchQuery.toLowerCase().trim();
    const matchesQ =
      !q ||
      row.ip.toLowerCase().includes(q) ||
      row.host.toLowerCase().includes(q) ||
      row.type.toLowerCase().includes(q) ||
      (row.rule || '').toLowerCase().includes(q);
    return matchesStatus && matchesQ;
  });

  const activeBlockedCount = feed.filter((r) => r.status === 'BLOCKED').length;

  return (
    <div className="page-stage-3d">
      {/* Header with Signed-in Admin Name + Controls */}
      <div className="page-header-row">
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <h1 className="page-title">Admin Panel &amp; IP Blocklist Database</h1>
            <span className="delta-pill cyan" style={{ padding: '4px 10px', fontSize: 12 }}>
              <UserCheck size={13} />
              Admin: <strong>{adminUser.name}</strong> (@{adminUser.username}) • {adminUser.role}
            </span>
          </div>
          <p className="page-subtitle">
            Persistent MySQL 8.0 Storage (`aegisflow`) • Scope:{' '}
            <strong style={{ color: '#22e6f5' }}>{activeSite ? activeSite.domain : 'All Sites'}</strong>
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          {feedback && (
            <span className={`delta-pill ${feedback.type === 'success' ? 'up' : 'down'}`}>
              {feedback.type === 'success' ? <CheckCircle2 size={13} /> : <AlertCircle size={13} />}
              {feedback.text}
            </span>
          )}
          <span className={`delta-pill ${dbOnline ? 'up' : 'amber'}`}>
            <Database size={12} />
            {dbOnline ? 'MySQL Connected (aegisflow)' : 'Local Mode'}
          </span>
          <button
            type="button"
            className="btn-3d ghost"
            onClick={() => setEditingProfile(true)}
            title="Edit Admin Name or Password"
          >
            <Pencil size={13} /> Edit Admin
          </button>
          <button
            type="button"
            className="btn-3d ghost"
            onClick={handleBackupDb}
            title="Download full MySQL Threat DB backup"
          >
            <Download size={13} /> Backup DB
          </button>
          <button
            type="button"
            className="btn-3d ghost"
            style={{ borderColor: 'rgba(245, 158, 11, 0.45)', color: '#fcd34d' }}
            onClick={handleResetDemoLogs}
            title="Reset test logs & blocked IPs to 0 before live demo"
          >
            <Trash2 size={13} /> Clear Logs (0)
          </button>
          <button
            type="button"
            className="btn-3d ghost"
            onClick={() => {
              onRefreshFeed();
              loadAdminExtras();
            }}
          >
            <RefreshCw size={13} /> Sync DB
          </button>
          <button
            type="button"
            className="btn-3d"
            style={{ borderColor: 'rgba(239, 68, 68, 0.45)', color: '#fca5a5' }}
            onClick={onLogoutAdmin}
            title="Lock Admin Panel and require login"
          >
            <LogOut size={13} /> Lock / Logout
          </button>
        </div>
      </div>

      {/* Top Row: 3D Governance Core + KPIs + Manual Block Form */}
      <div className="subpage-hero-grid">
        <Card3D title="3D Admin Governance &amp; MySQL Core">
          <div className="scene-3d-canvas" style={{ flex: 1, minHeight: 205 }}>
            <Scene3DWidget mode="shield" height="100%" />
          </div>
          <div className="kpi-2x2-grid" style={{ marginTop: 10 }}>
            <div className="ml-mini-tile">
              <div className="ml-mini-top"><span>Active Blocked IPs</span></div>
              <div className="ml-mini-val" style={{ color: '#22e6f5' }}>{activeBlockedCount}</div>
            </div>
            <div className="ml-mini-tile">
              <div className="ml-mini-top"><span>Total DB Records</span></div>
              <div className="ml-mini-val">{feed.length}</div>
            </div>
            <div className="ml-mini-tile">
              <div className="ml-mini-top"><span>Whitelisted IPs</span></div>
              <div className="ml-mini-val" style={{ color: '#34d399' }}>{whitelist.length}</div>
            </div>
            <div className="ml-mini-tile">
              <div className="ml-mini-top"><span>Audit Events</span></div>
              <div className="ml-mini-val">{auditLogs.length}</div>
            </div>
          </div>
        </Card3D>

        <Card3D title="Manually Block IP Address (Persists to MySQL)" disableTilt>
          <form onSubmit={handleAddBlock} style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Attacker IP / CIDR *</span>
                <input
                  type="text"
                  required
                  placeholder="e.g. 203.0.113.42"
                  value={ipInput}
                  onChange={(e) => setIpInput(e.target.value)}
                  style={{
                    background: 'rgba(6, 20, 26, 0.9)',
                    border: '1px solid rgba(56, 189, 208, 0.25)',
                    borderRadius: 8,
                    padding: '8px 10px',
                    color: '#22e6f5',
                    fontFamily: 'var(--font-mono)',
                    fontSize: 12.5,
                  }}
                />
              </label>

              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Target Site / Host</span>
                {sites.length > 0 ? (
                  <select
                    value={hostInput}
                    onChange={(e) => setHostInput(e.target.value)}
                    style={{
                      background: 'rgba(6, 20, 26, 0.9)',
                      border: '1px solid rgba(56, 189, 208, 0.25)',
                      borderRadius: 8,
                      padding: '8px 10px',
                      color: '#eef8fa',
                      fontSize: 12.5,
                    }}
                  >
                    {sites.map((s) => (
                      <option key={s.id} value={s.domain}>{s.domain} ({s.environment})</option>
                    ))}
                  </select>
                ) : (
                  <input
                    type="text"
                    value={hostInput}
                    onChange={(e) => setHostInput(e.target.value)}
                    style={{
                      background: 'rgba(6, 20, 26, 0.9)',
                      border: '1px solid rgba(56, 189, 208, 0.25)',
                      borderRadius: 8,
                      padding: '8px 10px',
                      color: '#eef8fa',
                      fontSize: 12.5,
                    }}
                  />
                )}
              </label>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Attack Type</span>
                <select
                  value={attackType}
                  onChange={(e) => setAttackType(e.target.value)}
                  style={{
                    background: 'rgba(6, 20, 26, 0.9)',
                    border: '1px solid rgba(56, 189, 208, 0.25)',
                    borderRadius: 8,
                    padding: '8px 10px',
                    color: '#eef8fa',
                    fontSize: 12.5,
                  }}
                >
                  <option value="Brute Force">Brute Force</option>
                  <option value="DDoS">DDoS</option>
                  <option value="Port Scan">Port Scan</option>
                  <option value="SQLi Probe">SQLi Probe</option>
                  <option value="Manual Ban">Manual Ban</option>
                </select>
              </label>

              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Firewall Rule ID</span>
                <input
                  type="text"
                  value={ruleInput}
                  onChange={(e) => setRuleInput(e.target.value)}
                  style={{
                    background: 'rgba(6, 20, 26, 0.9)',
                    border: '1px solid rgba(56, 189, 208, 0.25)',
                    borderRadius: 8,
                    padding: '8px 10px',
                    color: '#eef8fa',
                    fontFamily: 'var(--font-mono)',
                    fontSize: 12.5,
                  }}
                />
              </label>
            </div>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12 }}>
              <span style={{ color: 'var(--text-secondary)' }}>Admin Reason / Notes</span>
              <input
                type="text"
                placeholder="Reason for blocking (stored in MySQL)"
                value={notesInput}
                onChange={(e) => setNotesInput(e.target.value)}
                style={{
                  background: 'rgba(6, 20, 26, 0.9)',
                  border: '1px solid rgba(56, 189, 208, 0.25)',
                  borderRadius: 8,
                  padding: '8px 10px',
                  color: '#eef8fa',
                  fontSize: 12.5,
                }}
              />
            </label>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 4 }}>
              <div style={{ display: 'flex', gap: 14, fontSize: 12, color: 'var(--text-secondary)' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={autoRemediateEnabled}
                    onChange={async (e) => {
                      const next = e.target.checked;
                      setAutoRemediateEnabled(next);
                      try {
                        await socApi.updateSettings({ autoBlockEnabled: next }, activeSiteId);
                        showToast('success', `n8n Auto-Block ${next ? 'enabled' : 'disabled'} (${activeSite ? activeSite.domain : 'global'})`);
                      } catch {
                        // ignore
                      }
                    }}
                    style={{ accentColor: '#22e6f5' }}
                  />
                  n8n Auto-Block (MySQL Setting)
                </label>
              </div>
              <button type="submit" className="btn-3d">
                <ShieldBan size={14} /> Block &amp; Store IP
              </button>
            </div>
          </form>
        </Card3D>
      </div>

      {/* MySQL Blocked IPs Table */}
      <Card3D
        title="MySQL Blocked IPs Registry"
        disableTilt
        style={{ marginBottom: 16 }}
        headerRight={
          <div style={{ display: 'flex', gap: 6 }}>
            {['ALL', 'BLOCKED', 'UNBLOCKED'].map((st) => (
              <button
                key={st}
                type="button"
                className={`btn-3d ${statusFilter === st ? '' : 'ghost'}`}
                style={{ padding: '4px 10px', fontSize: 11 }}
                onClick={() => setStatusFilter(st)}
              >
                {st}
              </button>
            ))}
          </div>
        }
      >
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>IP Address</th>
                <th>Target Host</th>
                <th>Attack Vector</th>
                <th>ATT&amp;CK</th>
                <th>Source</th>
                <th>Rule</th>
                <th>Blocked At</th>
                <th>Status</th>
                <th>Admin Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredIps.map((row) => (
                <tr key={row.id} onClick={() => onInspectItem(row)}>
                  <td style={{ fontFamily: 'var(--font-mono)', color: '#22e6f5', fontWeight: 600 }}>
                    {row.ip}
                  </td>
                  <td style={{ color: '#eab308' }}>
                    {row.host}
                    <span style={{ color: 'var(--text-secondary)' }}>{row.path}</span>
                  </td>
                  <td>{row.type}</td>
                  <td>
                    {row.attackTechnique ? (
                      <span className="attack-pill" title={row.tactic || ''}>
                        {row.attackTechnique}
                      </span>
                    ) : (
                      <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>—</span>
                    )}
                  </td>
                  <td>
                    <span className={`delta-pill ${row.source === 'admin-manual' ? 'amber' : 'cyan'}`}>
                      {row.source || 'n8n-auto'}
                    </span>
                  </td>
                  <td style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>{row.rule}</td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>
                    {row.time}
                  </td>
                  <td>
                    <span className={`status-chip ${row.status === 'BLOCKED' ? 'blocked' : 'medium'}`}>
                      {row.status}
                    </span>
                  </td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="btn-3d ghost"
                        style={{ padding: '4px 8px', fontSize: 11 }}
                        onClick={() => handleToggle(row)}
                        title={row.status === 'BLOCKED' ? 'Unblock IP' : 'Re-block IP'}
                      >
                        {row.status === 'BLOCKED' ? <Unlock size={12} /> : <Lock size={12} />}
                        {row.status === 'BLOCKED' ? 'Unblock' : 'Block'}
                      </button>
                      <button
                        type="button"
                        className="btn-3d ghost"
                        style={{ padding: '4px 8px', fontSize: 11, color: '#34d399' }}
                        onClick={() => handleMoveToWhitelist(row)}
                        title="Unblock & Add to Trusted Whitelist"
                      >
                        <ShieldCheck size={12} />
                      </button>
                      <button
                        type="button"
                        className="btn-3d ghost"
                        style={{ padding: '4px 8px', fontSize: 11, color: '#f87171' }}
                        onClick={() => handleDelete(row)}
                        title="Delete record from MySQL DB"
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {filteredIps.length === 0 && (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 20 }}>
                    No IP records match the current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card3D>

      {/* Bottom Split: Trusted Whitelist + Admin Audit Trail */}
      <div className="subpage-split-2">
        <Card3D title="Trusted IP Whitelist (Protected from Auto-Block)" disableTilt>
          <form onSubmit={handleAddWhitelist} style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
            <input
              type="text"
              placeholder="IP / CIDR (e.g. 203.0.113.10)"
              value={wlIp}
              onChange={(e) => setWlIp(e.target.value)}
              style={{
                flex: 1,
                background: 'rgba(6, 20, 26, 0.9)',
                border: '1px solid rgba(56, 189, 208, 0.25)',
                borderRadius: 8,
                padding: '7px 10px',
                color: '#eef8fa',
                fontFamily: 'var(--font-mono)',
                fontSize: 12,
              }}
            />
            <input
              type="text"
              placeholder="Label (e.g. HQ VPN)"
              value={wlLabel}
              onChange={(e) => setWlLabel(e.target.value)}
              style={{
                flex: 1,
                background: 'rgba(6, 20, 26, 0.9)',
                border: '1px solid rgba(56, 189, 208, 0.25)',
                borderRadius: 8,
                padding: '7px 10px',
                color: '#eef8fa',
                fontSize: 12,
              }}
            />
            <button type="submit" className="btn-3d" style={{ padding: '7px 12px' }}>
              <Plus size={14} /> Add
            </button>
          </form>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {whitelist.length === 0 ? (
              <div style={{ fontSize: 12.5, color: 'var(--text-muted)', textAlign: 'center', padding: 14 }}>
                No whitelisted IPs in MySQL yet.
              </div>
            ) : (
              whitelist.map((w) => (
              <div
                key={w.id}
                className="ml-mini-tile"
                style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
              >
                <div>
                  <div style={{ fontFamily: 'var(--font-mono)', color: '#34d399', fontSize: 13, fontWeight: 600 }}>
                    {w.ip}
                  </div>
                  <div style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                    {w.label}
                    {w.site_domain ? ` • ${w.site_domain}` : ''} • Added by {w.added_by}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn-3d ghost"
                  style={{ padding: '4px 8px', color: '#f87171' }}
                  onClick={() => handleRemoveWhitelist(w.id)}
                  title="Remove from whitelist"
                >
                  <Trash2 size={13} />
                </button>
              </div>
            ))
            )}
          </div>
        </Card3D>

        <Card3D title="MySQL Admin &amp; Auto-Block Audit Ledger" disableTilt>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxHeight: 270, overflowY: 'auto' }}>
            {auditLogs.length === 0 ? (
              <div style={{ fontSize: 12.5, color: 'var(--text-muted)', textAlign: 'center', padding: 14 }}>
                No audit events recorded in MySQL yet.
              </div>
            ) : (
              auditLogs.map((log) => (
              <div key={log.id} className="ml-mini-tile">
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5 }}>
                  <span style={{ color: '#22e6f5', fontWeight: 600 }}>{log.action}</span>
                  <span style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                    {log.actor}
                  </span>
                </div>
                <div style={{ fontSize: 12.5, marginTop: 3 }}>
                  Target: <strong style={{ fontFamily: 'var(--font-mono)' }}>{log.target}</strong>
                </div>
                {log.details && (
                  <div style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 2 }}>
                    {log.details}
                  </div>
                )}
              </div>
            ))
            )}
          </div>
        </Card3D>
      </div>

      {/* Edit Admin Name & Password Modal */}
      {editingProfile && (
        <div className="modal-backdrop-3d" onClick={() => setEditingProfile(false)}>
          <div className="modal-card-3d" onClick={(e) => e.stopPropagation()}>
            <div className="card-header" style={{ marginBottom: 14 }}>
              <h3 className="card-title" style={{ fontSize: 16 }}>
                Edit Admin Profile (@{adminUser.username})
              </h3>
              <button
                type="button"
                className="card-expand-btn"
                onClick={() => setEditingProfile(false)}
              >
                <X size={14} />
              </button>
            </div>
            <form onSubmit={handleSaveProfile} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12.5 }}>
                <span style={{ color: 'var(--text-secondary)' }}>Admin Display Name</span>
                <input
                  type="text"
                  required
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                  style={{
                    background: 'rgba(6, 20, 26, 0.9)',
                    border: '1px solid rgba(56, 189, 208, 0.28)',
                    borderRadius: 8,
                    padding: '9px 11px',
                    color: '#eef8fa',
                    fontSize: 13,
                  }}
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12.5 }}>
                <span style={{ color: 'var(--text-secondary)' }}>New Password (optional, min 6 chars)</span>
                <input
                  type="password"
                  placeholder="Leave blank to keep current password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  style={{
                    background: 'rgba(6, 20, 26, 0.9)',
                    border: '1px solid rgba(56, 189, 208, 0.28)',
                    borderRadius: 8,
                    padding: '9px 11px',
                    color: '#eef8fa',
                    fontFamily: 'var(--font-mono)',
                    fontSize: 13,
                  }}
                />
              </label>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 8 }}>
                <button type="button" className="btn-3d ghost" onClick={() => setEditingProfile(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn-3d">
                  Save Admin Profile
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
