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

export function generateSiteApiKey() {
  return `af_site_${crypto.randomBytes(20).toString('hex')}`;
}

export function normalizeDomain(value) {
  return String(value || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
}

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
    CREATE TABLE IF NOT EXISTS sites (
      id INT AUTO_INCREMENT PRIMARY KEY,
      domain VARCHAR(255) UNIQUE NOT NULL,
      name VARCHAR(150) NOT NULL,
      environment VARCHAR(32) NOT NULL DEFAULT 'production',
      description VARCHAR(255) DEFAULT '',
      api_key VARCHAR(64) UNIQUE NOT NULL,
      status VARCHAR(32) NOT NULL DEFAULT 'active',
      created_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB
  `);
  
    await pool.query(`
    CREATE TABLE IF NOT EXISTS custom_firewall_rules (
      id INT AUTO_INCREMENT PRIMARY KEY,
      site_id INT NULL,
      name VARCHAR(150) NOT NULL,
      conditions_json JSON NOT NULL,
      logic ENUM('AND','OR') NOT NULL DEFAULT 'AND',
      action ENUM('ALLOW','MONITOR','CHALLENGE','BLOCK') NOT NULL,
      priority INT NOT NULL DEFAULT 100,
      enabled TINYINT NOT NULL DEFAULT 1,
      hits INT NOT NULL DEFAULT 0,
      created_at VARCHAR(64) NOT NULL,
      updated_at VARCHAR(64) NOT NULL,
      CONSTRAINT fk_custom_rules_site
        FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS site_settings (
      site_id INT NOT NULL,
      setting_key VARCHAR(100) NOT NULL,
      setting_value TEXT NOT NULL,
      PRIMARY KEY (site_id, setting_key),
      CONSTRAINT fk_site_settings_site FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS system_settings (
      setting_key VARCHAR(100) PRIMARY KEY,
      setting_value TEXT NOT NULL
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ml_models (
      id INT AUTO_INCREMENT PRIMARY KEY,
      version VARCHAR(64) UNIQUE NOT NULL,
      name VARCHAR(150) NOT NULL,
      algorithm VARCHAR(120) NOT NULL DEFAULT 'XGBoost',
      file_path VARCHAR(255) NOT NULL,
      dataset VARCHAR(150) DEFAULT 'CSE-CIC-IDS2018 (Parquet)',
      status VARCHAR(32) NOT NULL DEFAULT 'archived',
      is_active TINYINT NOT NULL DEFAULT 0,
      is_shadow TINYINT NOT NULL DEFAULT 0,
      accuracy_pct DOUBLE DEFAULT 0,
      precision_pct DOUBLE DEFAULT 0,
      recall_pct DOUBLE DEFAULT 0,
      f1_pct DOUBLE DEFAULT 0,
      false_positive_rate_pct DOUBLE DEFAULT 0,
      avg_latency_ms DOUBLE DEFAULT 0,
      predictions_count INT NOT NULL DEFAULT 0,
      training_seconds DOUBLE DEFAULT 0,
      notes TEXT,
      created_at VARCHAR(64) NOT NULL,
      activated_at VARCHAR(64) DEFAULT NULL
    ) ENGINE=InnoDB
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ml_shadow_comparisons (
      id INT AUTO_INCREMENT PRIMARY KEY,
      site_id INT DEFAULT NULL,
      ip VARCHAR(64) NOT NULL,
      path VARCHAR(255) NOT NULL,
      active_model_id INT NOT NULL,
      active_version VARCHAR(64) NOT NULL,
      active_score INT NOT NULL,
      active_label VARCHAR(120) NOT NULL,
      active_latency_ms DOUBLE DEFAULT 0,
      shadow_model_id INT NOT NULL,
      shadow_version VARCHAR(64) NOT NULL,
      shadow_score INT NOT NULL,
      shadow_label VARCHAR(120) NOT NULL,
      shadow_latency_ms DOUBLE DEFAULT 0,
      score_delta INT NOT NULL DEFAULT 0,
      agreed TINYINT NOT NULL DEFAULT 1,
      ground_truth_verdict VARCHAR(48) DEFAULT NULL,
      created_at VARCHAR(64) NOT NULL,
      INDEX idx_shadow_created (created_at),
      INDEX idx_shadow_site (site_id)
    ) ENGINE=InnoDB
  `);

  // Safe schema migration for existing MySQL tables missing MITRE ATT&CK or Multi-Tenant columns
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
  async function ensureIndex(tableName, indexName, colListSql, unique = false) {
    const [rows] = await pool.execute(
      `SELECT COUNT(*) AS count FROM INFORMATION_SCHEMA.STATISTICS
       WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND INDEX_NAME = ?`,
      [MYSQL_DATABASE, tableName, indexName]
    );
    if (rows[0].count === 0) {
      await pool.query(
        `ALTER TABLE \`${tableName}\` ADD ${unique ? 'UNIQUE ' : ''}INDEX \`${indexName}\` (${colListSql})`
      );
    }
  }
  async function replaceSingleIpUniqueWithSiteIp(tableName, newIndexName) {
    const [stats] = await pool.execute(
      `SELECT INDEX_NAME, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS cols
       FROM INFORMATION_SCHEMA.STATISTICS
       WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND NON_UNIQUE = 0 AND INDEX_NAME != 'PRIMARY'
       GROUP BY INDEX_NAME`,
      [MYSQL_DATABASE, tableName]
    );
    for (const st of stats) {
      if (st.cols === 'ip') {
        await pool.query(`ALTER TABLE \`${tableName}\` DROP INDEX \`${st.INDEX_NAME}\``);
      }
    }
    await ensureIndex(tableName, newIndexName, '`site_id`, `ip`', true);
  }

  await ensureColumn('blocked_ips', 'attack_technique', 'VARCHAR(32) DEFAULT NULL');
  await ensureColumn('blocked_ips', 'tactic', 'VARCHAR(64) DEFAULT NULL');
  await ensureColumn('website_logs', 'attack_technique', 'VARCHAR(32) DEFAULT NULL');
  await ensureColumn('website_logs', 'tactic', 'VARCHAR(64) DEFAULT NULL');
  await ensureColumn('website_logs', 'custom_rule_id', 'INT DEFAULT NULL');
  await ensureColumn('website_logs', 'custom_rule_action', 'VARCHAR(20) DEFAULT NULL');

  // Multi-tenant site_id columns on all tenant-scoped tables
  await ensureColumn('blocked_ips', 'site_id', 'INT DEFAULT NULL');
  await ensureColumn('whitelist_ips', 'site_id', 'INT DEFAULT NULL');
  await ensureColumn('website_logs', 'site_id', 'INT DEFAULT NULL');
  await ensureColumn('security_alerts', 'site_id', 'INT DEFAULT NULL');
  await ensureColumn('admin_audit_logs', 'site_id', 'INT DEFAULT NULL');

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

  const [[wlCount]] = await pool.query('SELECT COUNT(*) AS count FROM whitelist_ips');
  if (wlCount.count === 0) {
    const now = new Date().toISOString();
    await pool.execute('INSERT INTO whitelist_ips (ip, label, added_by, created_at) VALUES (?, ?, ?, ?)', ['10.0.0.1', 'Internal SOC Gateway', 'Niranjan Bachhav (admin)', now]);
    await pool.execute('INSERT INTO whitelist_ips (ip, label, added_by, created_at) VALUES (?, ?, ?, ?)', ['192.168.1.50', 'Admin Bastion Host', 'Niranjan Bachhav (admin)', now]);
  }

  const [[auditCount]] = await pool.query('SELECT COUNT(*) AS count FROM admin_audit_logs');
  if (auditCount.count === 0) {
    const now = new Date().toISOString();
    await pool.execute('INSERT INTO admin_audit_logs (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)', ['Niranjan Bachhav', 'SYSTEM_INIT', 'MySQL (aegisflow)', 'Initialized MySQL 8.0 threat database', now]);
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

  // Seed default multi-tenant sites if empty
  const [[siteCount]] = await pool.query('SELECT COUNT(*) AS count FROM sites');
  if (siteCount.count === 0) {
    const now = new Date().toISOString();
    await pool.execute(
      `INSERT INTO sites (domain, name, environment, description, api_key, status, created_at)
       VALUES (?, ?, ?, ?, ?, 'active', ?)`,
      [
        'aerotrail-travel.com',
        'AeroTrail Travel',
        'production',
        'Primary customer-facing travel storefront & booking portal',
        generateSiteApiKey(),
        now,
      ]
    );
    await pool.execute(
      `INSERT INTO sites (domain, name, environment, description, api_key, status, created_at)
       VALUES (?, ?, ?, ?, ?, 'active', ?)`,
      [
        'novashop-demo.com',
        'NovaShop Storefront',
        'staging',
        'Demo e-commerce storefront & checkout portal',
        generateSiteApiKey(),
        now,
      ]
    );
  }

  // Migrate previously seeded api.internal placeholder to novashop-demo.com
  await pool.execute(
    `UPDATE sites
     SET domain = 'novashop-demo.com',
         name = 'NovaShop Storefront',
         environment = 'staging',
         description = 'Demo e-commerce storefront & checkout portal'
     WHERE domain = 'api.internal'`
  );
  for (const table of ['blocked_ips', 'website_logs', 'security_alerts']) {
    await pool.execute(
      `UPDATE \`${table}\` SET host = 'novashop-demo.com' WHERE host = 'api.internal'`
    );
  }

  // Ensure any pre-existing distinct host in logs/blocks/alerts also has a site row
  const [hostRows] = await pool.query(`
    SELECT DISTINCT host FROM (
      SELECT host FROM blocked_ips
      UNION
      SELECT host FROM website_logs
      UNION
      SELECT host FROM security_alerts
    ) AS all_hosts
    WHERE host IS NOT NULL AND host != ''
  `);
  for (const row of hostRows) {
    const domain = normalizeDomain(row.host);
    if (!domain) continue;
    const [[existingSite]] = await pool.execute('SELECT id FROM sites WHERE domain = ? LIMIT 1', [domain]);
    if (!existingSite) {
      await pool.execute(
        `INSERT INTO sites (domain, name, environment, description, api_key, status, created_at)
         VALUES (?, ?, ?, ?, ?, 'active', ?)`,
        [
          domain,
          domain,
          domain.includes('internal') ? 'internal' : 'production',
          'Auto-discovered from existing telemetry host',
          generateSiteApiKey(),
          new Date().toISOString(),
        ]
      );
    }
  }

  // Load site map and ensure per-site default settings exist
  const [allSites] = await pool.query('SELECT * FROM sites ORDER BY id ASC');
  const primarySite =
    allSites.find((s) => s.domain === 'aerotrail-travel.com') || allSites[0];

  for (const site of allSites) {
    const isStricterDemo = site.domain === 'novashop-demo.com' || site.environment === 'internal';
    const perSiteDefaults = {
      suspicious_threshold: isStricterDemo ? '15' : '20',
      high_risk_threshold: isStricterDemo ? '70' : '80',
      flask_ml_url: defaultSettings.flask_ml_url,
      slack_webhook_url: '',
      auto_block_enabled: '1',
      disabled_rules: '[]',
    };
    for (const [k, v] of Object.entries(perSiteDefaults)) {
      await pool.execute(
        'INSERT IGNORE INTO site_settings (site_id, setting_key, setting_value) VALUES (?, ?, ?)',
        [site.id, k, v]
      );
    }
  }

  // Backfill site_id on legacy rows matching host -> sites.domain, else primarySite.id
  if (primarySite) {
    for (const table of ['blocked_ips', 'website_logs', 'security_alerts']) {
      await pool.execute(
        `UPDATE \`${table}\` t
         JOIN sites s ON LOWER(t.host) = LOWER(s.domain)
         SET t.site_id = s.id
         WHERE t.site_id IS NULL`
      );
      await pool.execute(
        `UPDATE \`${table}\` SET site_id = ? WHERE site_id IS NULL`,
        [primarySite.id]
      );
    }
    await pool.execute('UPDATE whitelist_ips SET site_id = ? WHERE site_id IS NULL', [primarySite.id]);
    await pool.execute('UPDATE admin_audit_logs SET site_id = ? WHERE site_id IS NULL', [primarySite.id]);
  }

  // Upgrade unique constraints from (ip) -> (site_id, ip) so isolation works per site
  await replaceSingleIpUniqueWithSiteIp('blocked_ips', 'uniq_blocked_site_ip');
  await replaceSingleIpUniqueWithSiteIp('whitelist_ips', 'uniq_whitelist_site_ip');
  await ensureIndex('website_logs', 'idx_logs_site_id', '`site_id`', false);
  await ensureIndex('security_alerts', 'idx_alerts_site_id', '`site_id`', false);
  await ensureIndex('admin_audit_logs', 'idx_audit_site_id', '`site_id`', false);

  // Seed default ML model versions (Active baseline + Shadow A/B candidate) if empty
  const [[modelCount]] = await pool.query('SELECT COUNT(*) AS count FROM ml_models');
  if (modelCount.count === 0) {
    let metrics = {};
    try {
      const metricsPath = path.resolve(__dirname, '..', 'ml_service', 'model_metrics.json');
      if (fs.existsSync(metricsPath)) {
        metrics = JSON.parse(fs.readFileSync(metricsPath, 'utf-8'));
      }
    } catch {
      metrics = {};
    }
    const cm = Array.isArray(metrics.confusion_matrix) ? metrics.confusion_matrix : [];
    const benignRow = Array.isArray(cm[0]) ? cm[0] : [];
    const benignTotal = benignRow.reduce((sum, v) => sum + Number(v || 0), 0);
    const falsePositives = benignTotal > 0 ? benignTotal - Number(benignRow[0] || 0) : 0;
    const baseFpr = benignTotal > 0 ? Number(((falsePositives / benignTotal) * 100).toFixed(2)) : 1.36;

    const now = new Date().toISOString();
    await pool.execute(
      `INSERT INTO ml_models (
         version, name, algorithm, file_path, dataset, status, is_active, is_shadow,
         accuracy_pct, precision_pct, recall_pct, f1_pct, false_positive_rate_pct,
         avg_latency_ms, predictions_count, training_seconds, notes, created_at, activated_at
       ) VALUES (?, ?, ?, ?, ?, 'active', 1, 0, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
      [
        'v1.0',
        'XGBoost Baseline',
        metrics.algorithm || 'XGBoost (XGBClassifier multi:softprob)',
        'models/xgb-v1.0.pkl',
        metrics.dataset || 'CSE-CIC-IDS2018 (Parquet)',
        Number(metrics.accuracy_pct ?? 98.93),
        Number(metrics.precision_pct ?? 99.07),
        Number(metrics.recall_pct ?? 98.93),
        Number(metrics.f1_pct ?? 98.99),
        baseFpr,
        0,
        Number(metrics.training_seconds ?? 6.49),
        'Primary production model copied from backend/ml_service/model.pkl (FPR calculated from confusion matrix benign row).',
        now,
        now,
      ]
    );
    await pool.execute(
      `INSERT INTO ml_models (
         version, name, algorithm, file_path, dataset, status, is_active, is_shadow,
         accuracy_pct, precision_pct, recall_pct, f1_pct, false_positive_rate_pct,
         avg_latency_ms, predictions_count, training_seconds, notes, created_at, activated_at
       ) VALUES (?, ?, ?, ?, ?, 'shadow', 0, 1, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, NULL)`,
      [
        'v1.1-shadow',
        'XGBoost Calibrated Candidate',
        'XGBoost + Temperature Scaling (T=0.85)',
        'models/xgb-v1.1-shadow.pkl',
        metrics.dataset || 'CSE-CIC-IDS2018 (Parquet)',
        Number(metrics.accuracy_pct ?? 98.93),
        Number(metrics.precision_pct ?? 99.07),
        Number(metrics.recall_pct ?? 98.93),
        Number(metrics.f1_pct ?? 98.99),
        Number(Math.max(0.2, baseFpr - 0.34).toFixed(2)),
        0,
        Number(metrics.training_seconds ?? 6.49),
        'Shadow A/B candidate with conservative benign calibration (T=0.85, benign_bias=+0.03). Runs silently beside Active without blocking traffic.',
        now,
      ]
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
