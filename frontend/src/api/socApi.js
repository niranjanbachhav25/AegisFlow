const TOKEN_KEY = 'aegis_admin_token';
const SITE_KEY = 'aegis_active_site_id';

export function getStoredAdminToken() {
  return localStorage.getItem(TOKEN_KEY) || '';
}

export function setStoredAdminToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export function getStoredSiteId() {
  return localStorage.getItem(SITE_KEY) || 'all';
}

export function setStoredSiteId(siteId) {
  if (siteId && String(siteId) !== 'all') {
    localStorage.setItem(SITE_KEY, String(siteId));
  } else {
    localStorage.setItem(SITE_KEY, 'all');
  }
}

function withSite(url, siteId) {
  if (!siteId || String(siteId).toLowerCase() === 'all') return url;
  const sep = url.includes('?') ? '&' : '?';
  return `${url}${sep}siteId=${encodeURIComponent(String(siteId))}`;
}

async function request(url, options = {}) {
  const token = getStoredAdminToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };

  const res = await fetch(url, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

export const socApi = {
  // Multi-Tenant Sites
  listSites: () => request('/api/sites'),
  createSite: (payload) =>
    request('/api/sites', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateSite: (id, payload) =>
    request(`/api/sites/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteSite: (id) =>
    request(`/api/sites/${id}`, {
      method: 'DELETE',
    }),
  rotateSiteKey: (id) =>
    request(`/api/sites/${id}/rotate-key`, {
      method: 'POST',
    }),

  getHealth: (siteId) => request(withSite('/api/health', siteId)),
  getLiveAnalytics: (siteId) => request(withSite('/api/analytics/live', siteId)),
  getMlMetrics: () => request('/api/ml/metrics'),
  listMlModels: () => request('/api/ml/models'),
  registerMlModel: (payload) =>
    request('/api/ml/models', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  activateMlModel: (id) =>
    request(`/api/ml/models/${id}/activate`, {
      method: 'POST',
    }),
  toggleShadowMlModel: (id) =>
    request(`/api/ml/models/${id}/shadow`, {
      method: 'POST',
    }),
  deleteMlModel: (id) =>
    request(`/api/ml/models/${id}`, {
      method: 'DELETE',
    }),
  runShadowCompare: (payload = {}) =>
    request('/api/ml/models/compare', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getShadowLogs: (disagreementsOnly = false) =>
    request(`/api/ml/shadow-logs${disagreementsOnly ? '?disagreementsOnly=1' : ''}`),
  getMitreMatrix: (siteId) => request(withSite('/api/mitre/matrix', siteId)),

  // Admin Auth
  loginAdmin: (username, password) =>
    request('/api/admin/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  getAdminMe: () => request('/api/admin/me'),
  logoutAdmin: () => request('/api/admin/logout', { method: 'POST' }),
  updateAdminProfile: (payload) =>
    request('/api/admin/profile', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  // Blocked IPs
  listBlockedIps: (siteId) => request(withSite('/api/blocked-ips', siteId)),
  blockIp: (payload) =>
    request('/api/blocked-ips', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  toggleBlockedIp: (id, status, notes) =>
    request(`/api/blocked-ips/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status, notes }),
    }),
  deleteBlockedIp: (id) =>
    request(`/api/blocked-ips/${id}`, {
      method: 'DELETE',
    }),

  // Whitelist & Audit Logs
  listWhitelist: (siteId) => request(withSite('/api/whitelist', siteId)),
  addWhitelist: (payload) =>
    request('/api/whitelist', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteWhitelist: (id) =>
    request(`/api/whitelist/${id}`, {
      method: 'DELETE',
    }),
  listAuditLogs: (siteId) => request(withSite('/api/audit-logs', siteId)),
  backupDatabase: (siteId) => request(withSite('/api/admin/backup', siteId)),
  resetLogs: (siteId) => request(withSite('/api/admin/reset-logs', siteId), { method: 'POST' }),
  getSettings: (siteId) => request(withSite('/api/settings', siteId)),
  updateSettings: (payload, siteId) =>
    request(withSite('/api/settings', siteId), {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  toggleFirewallRule: (ruleId, siteId) =>
    request(withSite(`/api/firewall/rules/${encodeURIComponent(ruleId)}/toggle`, siteId), {
      method: 'POST',
    }),

      // Custom Firewall Rules
  listCustomRules: (siteId) =>
    request(withSite('/api/firewall/custom-rules', siteId)),

  createCustomRule: (payload) =>
    request('/api/firewall/custom-rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateCustomRule: (id, payload) =>
    request(`/api/firewall/custom-rules/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteCustomRule: (id) =>
    request(`/api/firewall/custom-rules/${id}`, {
      method: 'DELETE',
    }),

  testCustomRule: (payload) =>
    request('/api/firewall/custom-rules/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Website Log Tracking & Intrusion Gatekeeper
  visitWebsite: (payload) =>
    request('/api/gateway/visit', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  ingestNginxLogs: (logText, siteId, host) =>
    request('/api/gateway/ingest-nginx', {
      method: 'POST',
      body: JSON.stringify({ logText, siteId, host }),
    }),
  getGatewayLogs: (siteId) => request(withSite('/api/gateway/logs', siteId)),
  acknowledgeAlerts: (siteId) =>
    request(withSite('/api/gateway/alerts/ack', siteId), { method: 'POST' }),
  askSocChat: (message, siteId) =>
    request('/api/soc-chat', {
      method: 'POST',
      body: JSON.stringify({ message, siteId }),
    }),
};
