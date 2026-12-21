const TOKEN_KEY = 'aegis_admin_token';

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
  getHealth: () => request('/api/health'),
  getLiveAnalytics: () => request('/api/analytics/live'),
  getMlMetrics: () => request('/api/ml/metrics'),
  getMitreMatrix: () => request('/api/mitre/matrix'),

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
  listBlockedIps: () => request('/api/blocked-ips'),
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
  listWhitelist: () => request('/api/whitelist'),
  addWhitelist: (payload) =>
    request('/api/whitelist', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteWhitelist: (id) =>
    request(`/api/whitelist/${id}`, {
      method: 'DELETE',
    }),
  listAuditLogs: () => request('/api/audit-logs'),
  backupDatabase: () => request('/api/admin/backup'),
  resetLogs: () => request('/api/admin/reset-logs', { method: 'POST' }),
  getSettings: () => request('/api/settings'),
  updateSettings: (payload) =>
    request('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  toggleFirewallRule: (ruleId) =>
    request(`/api/firewall/rules/${encodeURIComponent(ruleId)}/toggle`, {
      method: 'POST',
    }),

  // Website Log Tracking & Intrusion Gatekeeper
  visitWebsite: (payload) =>
    request('/api/gateway/visit', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  ingestNginxLogs: (logText) =>
    request('/api/gateway/ingest-nginx', {
      method: 'POST',
      body: JSON.stringify({ logText }),
    }),
  getGatewayLogs: () => request('/api/gateway/logs'),
  acknowledgeAlerts: () => request('/api/gateway/alerts/ack', { method: 'POST' }),
  askSocChat: (message) =>
    request('/api/soc-chat', {
      method: 'POST',
      body: JSON.stringify({ message }),
    }),
};
