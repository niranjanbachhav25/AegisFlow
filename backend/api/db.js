import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DB_PATH = path.join(__dirname, 'aegisflow.db');

const db = new DatabaseSync(DB_PATH);

export function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password, storedHash) {
  const [salt, keyHex] = String(storedHash || '').split(':');
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

db.exec(`
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'Chief SOC Admin',
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS admin_sessions (
    token TEXT PRIMARY KEY,
    admin_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS blocked_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT UNIQUE NOT NULL,
    host TEXT NOT NULL,
    path TEXT DEFAULT '',
    attack_type TEXT NOT NULL,
    country TEXT DEFAULT 'UNKNOWN',
    confidence INTEGER DEFAULT 95,
    rule_id TEXT DEFAULT 'WAF-MANUAL-01',
    source TEXT DEFAULT 'n8n-auto',
    status TEXT DEFAULT 'BLOCKED',
    notes TEXT DEFAULT '',
    blocked_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS whitelist_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT UNIQUE NOT NULL,
    label TEXT NOT NULL,
    added_by TEXT DEFAULT 'SOC Admin',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS admin_audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details TEXT DEFAULT '',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS website_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    user_agent TEXT DEFAULT 'Mozilla/5.0',
    payload TEXT DEFAULT '',
    ml_score INTEGER DEFAULT 5,
    threat_type TEXT DEFAULT 'Legitimate Traffic',
    verdict TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged INTEGER DEFAULT 0,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
`);

// Seed default admin account if none exists
const adminCount = db.prepare('SELECT COUNT(*) AS count FROM admins').get();
if (adminCount.count === 0) {
  db.prepare(`
    INSERT INTO admins (username, name, role, password_hash, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(
    'admin',
    'Alex Vance',
    'Chief SOC Admin',
    hashPassword('Admin@123'),
    new Date().toISOString()
  );
}

const countRow = db.prepare('SELECT COUNT(*) AS count FROM blocked_ips').get();
if (countRow.count === 0) {
  const insertBlocked = db.prepare(`
    INSERT INTO blocked_ips (ip, host, path, attack_type, country, confidence, rule_id, source, status, notes, blocked_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const seedBlocked = [
    ['185.220.101.45', 'test-site.org', '/login', 'Brute Force', 'DE', 96, 'WAF-AUTH-09', 'n8n-auto', 'BLOCKED', 'Credential stuffing burst detected by XGBoost', '12:34 AM'],
    ['91.132.147.202', 'api-service.net', '/v1', 'DDoS', 'NL', 98, 'RL-SYN-402', 'n8n-auto', 'BLOCKED', 'HTTP/2 flood mitigation via Firewall API', '12:34 AM'],
    ['45.146.164.110', 'internal-portal.io', '/dev', 'Port Scan', 'RU', 92, 'IDS-SCAN-14', 'n8n-auto', 'BLOCKED', 'Stealth SYN sweep across dev ports', '12:34 AM'],
    ['103.75.201.18', 'backup-dev.net', '', 'Port Scan', 'SG', 91, 'IDS-SCAN-19', 'n8n-auto', 'BLOCKED', 'Automated directory & port recon probe', '13:34 AM'],
  ];

  for (const row of seedBlocked) {
    insertBlocked.run(...row);
  }
}

const wlCount = db.prepare('SELECT COUNT(*) AS count FROM whitelist_ips').get();
if (wlCount.count === 0) {
  const insertWl = db.prepare(`
    INSERT INTO whitelist_ips (ip, label, added_by, created_at)
    VALUES (?, ?, ?, ?)
  `);
  const now = new Date().toISOString();
  insertWl.run('10.0.0.1', 'Internal SOC Gateway', 'Alex Vance (admin)', now);
  insertWl.run('192.168.1.50', 'Admin Bastion Host', 'Alex Vance (admin)', now);
  insertWl.run('172.64.0.0/13', 'Cloudflare Edge Range', 'Alex Vance (admin)', now);
}

const auditCount = db.prepare('SELECT COUNT(*) AS count FROM admin_audit_logs').get();
if (auditCount.count === 0) {
  const insertAudit = db.prepare(`
    INSERT INTO admin_audit_logs (actor, action, target, details, created_at)
    VALUES (?, ?, ?, ?, ?)
  `);
  const now = new Date().toISOString();
  insertAudit.run('n8n-worker-01', 'AUTO_BLOCK', '185.220.101.45', 'Rule WAF-AUTH-09 (96% confidence)', now);
  insertAudit.run('n8n-worker-01', 'AUTO_BLOCK', '91.132.147.202', 'Rule RL-SYN-402 (98% confidence)', now);
  insertAudit.run('Alex Vance', 'SYSTEM_INIT', 'aegisflow.db', 'Initialized SQLite IP blocklist store', now);
}

const logsCount = db.prepare('SELECT COUNT(*) AS count FROM website_logs').get();
if (logsCount.count === 0) {
  const insertLog = db.prepare(`
    INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, verdict, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const now = new Date().toISOString();
  insertLog.run('172.16.42.10', 'mywebsite.com', '/home', 'GET', 'Mozilla/5.0 Chrome/131', '', 4, 'Valid Visitor', 'ALLOWED', now);
  insertLog.run('172.16.42.15', 'mywebsite.com', '/products', 'GET', 'Mozilla/5.0 Safari/18', '', 6, 'Valid Visitor', 'ALLOWED', now);
  insertLog.run('185.220.101.45', 'test-site.org', '/login', 'POST', 'python-requests/2.31', "admin' OR 1=1 --", 96, 'Brute Force / SQLi', 'HACKER_BLOCKED', now);
  insertLog.run('45.146.164.110', 'internal-portal.io', '/.env', 'GET', 'sqlmap/1.7', 'GET /.env', 98, 'Privacy Breach Probe', 'HACKER_BLOCKED', now);
}

const alertsCount = db.prepare('SELECT COUNT(*) AS count FROM security_alerts').get();
if (alertsCount.count === 0) {
  const insertAlert = db.prepare(`
    INSERT INTO security_alerts (ip, host, path, severity, title, message, acknowledged, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const now = new Date().toISOString();
  insertAlert.run(
    '185.220.101.45',
    'test-site.org',
    '/login',
    'High',
    'Intrusion Attempt Auto-Blocked',
    'Brute Force & SQLi probe from 185.220.101.45 was stopped and IP auto-blocked.',
    0,
    now
  );
  insertAlert.run(
    '45.146.164.110',
    'internal-portal.io',
    '/.env',
    'High',
    'Privacy Breach Attempt Blocked',
    'Unauthorized secret file scan (/.env) from 45.146.164.110 triggered automatic IP ban.',
    0,
    now
  );
}

const defaultSettings = {
  target_domain: 'mywebsite.com',
  suspicious_threshold: '20',
  high_risk_threshold: '80',
  flask_ml_url: 'http://localhost:5000/predict',
  slack_webhook_url: '',
  auto_block_enabled: '1',
};

const insertSetting = db.prepare('INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)');
for (const [k, v] of Object.entries(defaultSettings)) {
  insertSetting.run(k, v);
}

export default db;
