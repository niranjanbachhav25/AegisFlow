import mysql from 'mysql2/promise';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mapDetectionToAttack } from './mitreAttack.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENV_PATH = path.resolve(__dirname, '..', '.env');

// Load backend/.env if present
if (fs.existsSync(ENV_PATH)) {
  const lines = fs.readFileSync(ENV_PATH, 'utf-8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

const MYSQL_HOST = process.env.MYSQL_HOST || '127.0.0.1';
const MYSQL_PORT = Number(process.env.MYSQL_PORT || 3306);
const MYSQL_USER = process.env.MYSQL_USER || 'root';
const MYSQL_PASSWORD = process.env.MYSQL_PASSWORD || '';
const MYSQL_DATABASE = process.env.MYSQL_DATABASE || 'aegisflow';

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

let pool;

export async function initDb() {
  if (pool) return pool;

  // 1. Ensure target MySQL database exists
  const bootstrapConn = await mysql.createConnection({
    host: MYSQL_HOST,
    port: MYSQL_PORT,
    user: MYSQL_USER,
    password: MYSQL_PASSWORD,
    allowPublicKeyRetrieval: true,
  });
  await bootstrapConn.query(
    `CREATE DATABASE IF NOT EXISTS \`${MYSQL_DATABASE}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`
  );
  await bootstrapConn.end();

  // 2. Create connection pool for aegisflow database
  pool = mysql.createPool({
    host: MYSQL_HOST,
    port: MYSQL_PORT,
    user: MYSQL_USER,
    password: MYSQL_PASSWORD,
    database: MYSQL_DATABASE,
    allowPublicKeyRetrieval: true,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
  });

  // 3. Create tables
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id INT AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(100) UNIQUE NOT NULL,
      name VARCHAR(150) NOT NULL,
      role VARCHAR(100) NOT NULL DEFAULT 'Chief SOC Admin',
      password_hash VARCHAR(255) NOT NULL,
      created_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admin_sessions (
      token VARCHAR(128) PRIMARY KEY,
      admin_id INT NOT NULL,
      expires_at VARCHAR(64) NOT NULL,
      created_at VARCHAR(64) NOT NULL,
      CONSTRAINT fk_admin_session FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS blocked_ips (
      id INT AUTO_INCREMENT PRIMARY KEY,
      ip VARCHAR(64) UNIQUE NOT NULL,
      host VARCHAR(255) NOT NULL,
      path VARCHAR(255) DEFAULT '',
      attack_type VARCHAR(120) NOT NULL,
      country VARCHAR(64) DEFAULT 'UNKNOWN',
      confidence INT DEFAULT 95,
      rule_id VARCHAR(64) DEFAULT 'WAF-MANUAL-01',
      source VARCHAR(64) DEFAULT 'n8n-auto',
      status VARCHAR(32) DEFAULT 'BLOCKED',
      attack_technique VARCHAR(32) DEFAULT NULL,
      tactic VARCHAR(64) DEFAULT NULL,
      notes TEXT,
      blocked_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS whitelist_ips (
      id INT AUTO_INCREMENT PRIMARY KEY,
      ip VARCHAR(64) UNIQUE NOT NULL,
      label VARCHAR(200) NOT NULL,
      added_by VARCHAR(150) DEFAULT 'SOC Admin',
      created_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admin_audit_logs (
      id INT AUTO_INCREMENT PRIMARY KEY,
      actor VARCHAR(150) NOT NULL,
      action VARCHAR(80) NOT NULL,
      target VARCHAR(255) NOT NULL,
      details TEXT,
      created_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS website_logs (
      id INT AUTO_INCREMENT PRIMARY KEY,
      ip VARCHAR(64) NOT NULL,
      host VARCHAR(255) NOT NULL,
      path VARCHAR(255) NOT NULL,
      method VARCHAR(16) NOT NULL DEFAULT 'GET',
      user_agent TEXT,
      payload TEXT,
      ml_score INT DEFAULT 5,
      threat_type VARCHAR(120) DEFAULT 'Valid Visitor',
      attack_technique VARCHAR(32) DEFAULT NULL,
      tactic VARCHAR(64) DEFAULT NULL,
      verdict VARCHAR(48) NOT NULL,
      created_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS security_alerts (
      id INT AUTO_INCREMENT PRIMARY KEY,
      ip VARCHAR(64) NOT NULL,
      host VARCHAR(255) NOT NULL,
      path VARCHAR(255) NOT NULL,
      severity VARCHAR(32) NOT NULL,
      title VARCHAR(200) NOT NULL,
      message TEXT NOT NULL,
      acknowledged TINYINT DEFAULT 0,
      created_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS system_settings (
      setting_key VARCHAR(100) PRIMARY KEY,
      setting_value TEXT NOT NULL
    ) ENGINE=InnoDB
  `);

  // Safe schema migration for existing MySQL tables missing MITRE ATT&CK columns
  async function ensureColumn(tableName, colName, colDef) {
    const [cols] = await pool.execute(
      `SELECT COUNT(*) AS count FROM INFORMATION_SCHEMA.COLUMNS
       WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?`,
      [MYSQL_DATABASE, tableName, colName]
    );
    if (cols[0].count === 0) {
      await pool.query(`ALTER TABLE \`${tableName}\` ADD COLUMN \`${colName}\` ${colDef}`);
    }
  }
  await ensureColumn('blocked_ips', 'attack_technique', 'VARCHAR(32) DEFAULT NULL');
  await ensureColumn('blocked_ips', 'tactic', 'VARCHAR(64) DEFAULT NULL');
  await ensureColumn('website_logs', 'attack_technique', 'VARCHAR(32) DEFAULT NULL');
  await ensureColumn('website_logs', 'tactic', 'VARCHAR(64) DEFAULT NULL');

  // 4. Seed initial data if empty
  const [[adminCount]] = await pool.query('SELECT COUNT(*) AS count FROM admins');
  if (adminCount.count === 0) {
    await pool.execute(
      'INSERT INTO admins (username, name, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?)',
      ['admin', 'Niranjan Bachhav', 'Lead SOC Admin', hashPassword('Admin@123'), new Date().toISOString()]
    );
  } else {
    // Update old placeholder name if present
    await pool.execute(
      "UPDATE admins SET name = 'Niranjan Bachhav', role = 'Lead SOC Admin' WHERE username = 'admin' AND name = 'Alex Vance'"
    );
  }

  const [[blockedCount]] = await pool.query('SELECT COUNT(*) AS count FROM blocked_ips');
  if (blockedCount.count === 0) {
    const seedBlocked = [
      ['185.220.101.45', 'aerotrail-travel.com', '/api/login', 'Brute Force', 'DE', 96, 'WAF-AUTH-09', 'n8n-auto', 'BLOCKED', 'T1110', 'Credential Access', 'Credential stuffing burst detected by XGBoost', '12:34 AM'],
      ['91.132.147.202', 'aerotrail-travel.com', '/api/bookings', 'DDoS', 'NL', 98, 'RL-SYN-402', 'n8n-auto', 'BLOCKED', 'T1498', 'Impact', 'HTTP/2 flood mitigation via Firewall API', '12:34 AM'],
      ['45.146.164.110', 'aerotrail-travel.com', '/wp-admin', 'Honeypot Probe', 'RU', 97, 'TRAP-WP-01', 'n8n-auto', 'BLOCKED', 'T1595.003', 'Reconnaissance', 'Unauthorized CMS exploit probe on travel portal', '12:34 AM'],
      ['103.75.201.18', 'aerotrail-travel.com', '/.env', 'Secret File Probe', 'SG', 99, 'PRIV-01', 'n8n-auto', 'BLOCKED', 'T1552', 'Credential Access', 'Automated directory & secret recon probe', '13:34 AM'],
    ];
    for (const row of seedBlocked) {
      await pool.execute(
        'INSERT INTO blocked_ips (ip, host, path, attack_type, country, confidence, rule_id, source, status, attack_technique, tactic, notes, blocked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        row
      );
    }
  }

  const [[wlCount]] = await pool.query('SELECT COUNT(*) AS count FROM whitelist_ips');
  if (wlCount.count === 0) {
    const now = new Date().toISOString();
    await pool.execute('INSERT INTO whitelist_ips (ip, label, added_by, created_at) VALUES (?, ?, ?, ?)', ['10.0.0.1', 'Internal SOC Gateway', 'Niranjan Bachhav (admin)', now]);
    await pool.execute('INSERT INTO whitelist_ips (ip, label, added_by, created_at) VALUES (?, ?, ?, ?)', ['192.168.1.50', 'Admin Bastion Host', 'Niranjan Bachhav (admin)', now]);
    await pool.execute('INSERT INTO whitelist_ips (ip, label, added_by, created_at) VALUES (?, ?, ?, ?)', ['172.64.0.0/13', 'Cloudflare Edge Range', 'Niranjan Bachhav (admin)', now]);
  }

  const [[auditCount]] = await pool.query('SELECT COUNT(*) AS count FROM admin_audit_logs');
  if (auditCount.count === 0) {
    const now = new Date().toISOString();
    await pool.execute('INSERT INTO admin_audit_logs (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)', ['n8n-worker-01', 'AUTO_BLOCK', '185.220.101.45', 'Rule WAF-AUTH-09 (96% confidence)', now]);
    await pool.execute('INSERT INTO admin_audit_logs (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)', ['n8n-worker-01', 'AUTO_BLOCK', '91.132.147.202', 'Rule RL-SYN-402 (98% confidence)', now]);
    await pool.execute('INSERT INTO admin_audit_logs (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)', ['Niranjan Bachhav', 'SYSTEM_INIT', 'MySQL (aegisflow)', 'Initialized MySQL 8.0 threat database', now]);
  }

  const [[logsCount]] = await pool.query('SELECT COUNT(*) AS count FROM website_logs');
  if (logsCount.count === 0) {
    const now = new Date().toISOString();
    await pool.execute(
      'INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      ['172.16.42.10', 'aerotrail-travel.com', '/home', 'GET', 'Mozilla/5.0 Chrome/131', '', 4, 'Valid Visitor', null, null, 'ALLOWED', now]
    );
    await pool.execute(
      'INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      ['185.220.101.45', 'aerotrail-travel.com', '/api/login', 'POST', 'python-requests/2.31', "admin' OR 1=1 --", 96, 'Brute Force / SQLi', 'T1190', 'Initial Access', 'HACKER_BLOCKED', now]
    );
  }

  const [[alertsCount]] = await pool.query('SELECT COUNT(*) AS count FROM security_alerts');
  if (alertsCount.count === 0) {
    const now = new Date().toISOString();
    await pool.execute(
      'INSERT INTO security_alerts (ip, host, path, severity, title, message, acknowledged, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      ['185.220.101.45', 'aerotrail-travel.com', '/api/login', 'High', 'Intrusion Attempt Auto-Blocked', 'Brute Force & SQLi probe from 185.220.101.45 on aerotrail-travel.com was stopped and IP auto-blocked.', 0, now]
    );
  }

  const defaultSettings = {
    target_domain: 'aerotrail-travel.com',
    suspicious_threshold: '20',
    high_risk_threshold: '80',
    flask_ml_url: 'http://localhost:5000/predict',
    slack_webhook_url: '',
    auto_block_enabled: '1',
  };
  for (const [k, v] of Object.entries(defaultSettings)) {
    await pool.execute(
      'INSERT IGNORE INTO system_settings (setting_key, setting_value) VALUES (?, ?)',
      [k, v]
    );
  }

  // Unify any previously seeded demo hostnames to our live AeroTrail website domain
  await pool.execute(
    "UPDATE system_settings SET setting_value = 'aerotrail-travel.com' WHERE setting_key = 'target_domain' AND setting_value IN ('mywebsite.com', 'aerotrail.local')"
  );
  for (const table of ['blocked_ips', 'website_logs', 'security_alerts']) {
    await pool.execute(
      `UPDATE ${table} SET host = 'aerotrail-travel.com' WHERE host IN ('mywebsite.com', 'test-site.org', 'api-service.net', 'internal-portal.io', 'backup-dev.net', 'aerotrail.local')`
    );
  }

  // Backfill MITRE ATT&CK tags on any pre-existing records missing them
  const [untaggedBlocked] = await pool.query(
    'SELECT id, attack_type, rule_id, path FROM blocked_ips WHERE attack_technique IS NULL'
  );
  for (const row of untaggedBlocked) {
    const tag = mapDetectionToAttack({
      threatType: row.attack_type,
      ruleId: row.rule_id,
      path: row.path,
    });
    if (tag.attackTechnique) {
      await pool.execute(
        'UPDATE blocked_ips SET attack_technique = ?, tactic = ? WHERE id = ?',
        [tag.attackTechnique, tag.tactic, row.id]
      );
    }
  }

  const [untaggedLogs] = await pool.query(
    "SELECT id, threat_type, path, payload, user_agent, verdict FROM website_logs WHERE attack_technique IS NULL AND verdict != 'ALLOWED'"
  );
  for (const row of untaggedLogs) {
    const tag = mapDetectionToAttack({
      threatType: row.threat_type,
      path: row.path,
      payload: row.payload,
      userAgent: row.user_agent,
      verdict: row.verdict,
    });
    if (tag.attackTechnique) {
      await pool.execute(
        'UPDATE website_logs SET attack_technique = ?, tactic = ? WHERE id = ?',
        [tag.attackTechnique, tag.tactic, row.id]
      );
    }
  }

  return pool;
}

export function getPool() {
  if (!pool) {
    throw new Error('MySQL pool not initialized. Call initDb() first.');
  }
  return pool;
}
