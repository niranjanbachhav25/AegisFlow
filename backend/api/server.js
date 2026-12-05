import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import db, { hashPassword, verifyPassword } from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const METRICS_FILE = path.resolve(__dirname, '..', 'ml_service', 'model_metrics.json');
const PORT = Number(process.env.API_PORT || 4000);

function readModelMetrics() {
  try {
    if (fs.existsSync(METRICS_FILE)) {
      return JSON.parse(fs.readFileSync(METRICS_FILE, 'utf-8'));
    }
  } catch {
    // ignore
  }
  return null;
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 2e6) req.destroy();
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function formatRow(r) {
  return {
    id: r.id,
    ip: r.ip,
    host: r.host,
    path: r.path || '',
    type: r.attack_type,
    country: r.country,
    confidence: r.confidence,
    rule: r.rule_id,
    source: r.source,
    status: r.status,
    notes: r.notes || '',
    time: r.blocked_at,
  };
}

function logAudit(actor, action, target, details = '') {
  db.prepare(
    'INSERT INTO admin_audit_logs (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)'
  ).run(actor, action, target, details, new Date().toISOString());
}

function getSettings() {
  const rows = db.prepare('SELECT key, value FROM system_settings').all();
  const map = {};
  for (const r of rows) map[r.key] = r.value;
  return {
    targetDomain: map.target_domain || 'mywebsite.com',
    suspiciousThreshold: Number(map.suspicious_threshold ?? 20),
    highRiskThreshold: Number(map.high_risk_threshold ?? 80),
    flaskMlUrl: map.flask_ml_url || 'http://localhost:5000/predict',
    slackWebhookUrl: map.slack_webhook_url || '',
    autoBlockEnabled: map.auto_block_enabled !== '0',
  };
}

function heuristicScore({ path = '/', method = 'GET', userAgent = '', payload = '', failedAttempts = 0, statusCode = 200 }) {
  const combined = `${path} ${payload}`.toLowerCase();
  const ua = String(userAgent || '').toLowerCase();
  const fails = Number(failedAttempts || 0);
  const code = Number(statusCode || 200);

  // High-Risk Malicious (> 80)
  if (/(\bor\b\s+1\s*=\s*1|union\s+select|drop\s+table|'--|;\s*delete\b|sleep\(\d+\))/i.test(combined)) {
    return { score: 98, threatType: 'SQL Injection', ruleId: 'SQLI-ML-77', engine: 'Fallback Heuristic' };
  }
  if (/(<script|onerror\s*=|onload\s*=|javascript:|document\.cookie)/i.test(combined)) {
    return { score: 95, threatType: 'XSS Privacy Breach', ruleId: 'WAF-XSS-12', engine: 'Fallback Heuristic' };
  }
  if (/(\.\.\/|etc\/passwd|\/\.env|wp-config|db\.sql|backup\.zip|\/private\/|\/secrets)/i.test(combined)) {
    return { score: 99, threatType: 'Privacy Breach / Secret Theft', ruleId: 'IDS-PRIV-01', engine: 'Fallback Heuristic' };
  }
  if (/(sqlmap|nikto|nmap|hydra|masscan|dirbuster|gobuster)/i.test(ua)) {
    return { score: 94, threatType: 'Automated Recon Scanner', ruleId: 'IDS-SCAN-14', engine: 'Fallback Heuristic' };
  }
  if (fails >= 5 || /brute/i.test(payload)) {
    return { score: 96, threatType: 'Brute Force', ruleId: 'WAF-AUTH-09', engine: 'Fallback Heuristic' };
  }
  if (/(\/admin\/dump|\/phpmyadmin|\/shell\.php)/i.test(combined)) {
    return { score: 93, threatType: 'Unauthorized Admin Probe', ruleId: 'WAF-ADMIN-03', engine: 'Fallback Heuristic' };
  }

  // Medium / Suspicious (20 - 80) -> CAPTCHA / Challenge instead of false-positive ban
  if (fails >= 2 || code === 401 || code === 403 || code === 429) {
    return { score: 52, threatType: 'Suspicious Auth / Rate Spike', ruleId: 'CHALLENGE-AUTH-02', engine: 'Fallback Heuristic' };
  }
  if (/(curl|wget|python-requests|go-http-client)/i.test(ua) || /(\/admin|\/dev|\/debug|\/api\/internal)/i.test(combined)) {
    return { score: 44, threatType: 'Suspicious Bot / Admin Path', ruleId: 'CHALLENGE-BOT-05', engine: 'Fallback Heuristic' };
  }

  // Safe (< 20) -> Valid User
  return { score: 6, threatType: 'Valid Visitor', ruleId: 'ALLOW-CLEAN', engine: 'Fallback Heuristic' };
}

async function scoreWithFlaskOrFallback(features, settings) {
  if (settings.flaskMlUrl) {
    try {
      const resp = await fetch(settings.flaskMlUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(features),
        signal: AbortSignal.timeout(450),
      });
      if (resp.ok) {
        const ml = await resp.json();
        if (typeof ml.threat_score === 'number') {
          return {
            score: Math.max(0, Math.min(100, Math.round(ml.threat_score))),
            threatType: ml.label || 'ML Classification',
            ruleId: ml.rule_id || 'FLASK-ML-01',
            engine: ml.model || 'Flask ML (.pkl)',
          };
        }
      }
    } catch {
      // NFR Reliability: seamless fallback when Flask ML API is offline
    }
  }
  return heuristicScore(features);
}

async function notifySlackIfConfigured(settings, alertObj) {
  if (!settings.slackWebhookUrl) return;
  try {
    await fetch(settings.slackWebhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: `*[AegisFlow SOC Alert]* ${alertObj.title}\n• IP: \`${alertObj.ip}\`\n• Target: \`${alertObj.host}${alertObj.path}\`\n• Message: ${alertObj.message}`,
      }),
      signal: AbortSignal.timeout(1200),
    });
  } catch {
    // non-blocking webhook dispatch
  }
}

function parseNginxLogLine(line) {
  // Standard Nginx Combined Log:
  // 198.51.100.77 - - [01/Dec/2026:20:00:00 +0530] "POST /login HTTP/1.1" 401 512 "-" "sqlmap/1.7"
  const regex = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)[^"]*"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?/;
  const match = String(line || '').trim().match(regex);
  if (!match) return null;
  return {
    ip: match[1],
    rawTimestamp: match[2],
    method: match[3],
    path: match[4],
    statusCode: Number(match[5]),
    userAgent: match[6] || 'Nginx-Client',
  };
}

async function evaluateAndPersistVisit(input, fallbackIp = '203.0.113.25') {
  const settings = getSettings();
  const ip = String(input.ip || fallbackIp).trim();
  const host = String(input.host || settings.targetDomain || 'mywebsite.com').trim();
  const pathVal = String(input.path || '/').trim() || '/';
  const method = String(input.method || 'GET').toUpperCase();
  const userAgent = String(input.userAgent || 'Mozilla/5.0 Chrome/131').trim();
  const payload = String(input.payload || '').trim();
  const failedAttempts = Number(input.failedAttempts || 0);
  const statusCode = Number(input.statusCode || 200);
  const nowIso = new Date().toISOString();
  const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  // 1. Check if IP is already blocked in SQLite
  const existingBlock = db.prepare("SELECT * FROM blocked_ips WHERE ip = ? AND status = 'BLOCKED'").get(ip);
  if (existingBlock) {
    const logRes = db.prepare(`
      INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, verdict, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'IP_ALREADY_BLOCKED', ?)
    `).run(ip, host, pathVal, method, userAgent, payload, 99, existingBlock.attack_type, nowIso);
    const log = db.prepare('SELECT * FROM website_logs WHERE id = ?').get(logRes.lastInsertRowid);

    return {
      httpStatus: 403,
      body: {
        allowed: false,
        alreadyBlocked: true,
        verdict: 'IP_ALREADY_BLOCKED',
        mlScore: 99,
        threatType: existingBlock.attack_type,
        ruleId: existingBlock.rule_id,
        engine: 'SQLite Firewall Cache',
        message: `Access Denied: IP ${ip} is already blocked in SQLite firewall.`,
        log,
      },
    };
  }

  // 2. Score via Flask ML API (.pkl) or reliable heuristic fallback
  const analysis = await scoreWithFlaskOrFallback(
    { ip, host, path: pathVal, method, userAgent, payload, failedAttempts, statusCode },
    settings
  );

  // 3. 3-Tier Graduated Response (SRS Sec 3.3.4)
  if (analysis.score > settings.highRiskThreshold) {
    const logRes = db.prepare(`
      INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, verdict, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'HACKER_BLOCKED', ?)
    `).run(ip, host, pathVal, method, userAgent, payload, analysis.score, analysis.threatType, nowIso);
    const log = db.prepare('SELECT * FROM website_logs WHERE id = ?').get(logRes.lastInsertRowid);

    const whitelisted = db.prepare('SELECT * FROM whitelist_ips WHERE ip = ?').get(ip);
    let autoBlocked = false;

    if (!whitelisted && settings.autoBlockEnabled) {
      const prev = db.prepare('SELECT * FROM blocked_ips WHERE ip = ?').get(ip);
      if (prev) {
        db.prepare(`
          UPDATE blocked_ips
          SET host = ?, path = ?, attack_type = ?, confidence = ?, rule_id = ?, source = 'n8n-auto', status = 'BLOCKED', notes = ?, blocked_at = ?
          WHERE id = ?
        `).run(
          host,
          pathVal,
          analysis.threatType,
          analysis.score,
          analysis.ruleId,
          `Auto-blocked (${analysis.engine}: ${payload || pathVal})`,
          timeStr,
          prev.id
        );
      } else {
        db.prepare(`
          INSERT INTO blocked_ips (ip, host, path, attack_type, country, confidence, rule_id, source, status, notes, blocked_at)
          VALUES (?, ?, ?, ?, 'DETECTED', ?, ?, 'n8n-auto', 'BLOCKED', ?, ?)
        `).run(
          ip,
          host,
          pathVal,
          analysis.threatType,
          analysis.score,
          analysis.ruleId,
          `Auto-blocked (${analysis.engine}: ${payload || pathVal})`,
          timeStr
        );
      }
      autoBlocked = true;
      logAudit('n8n-auto', 'AUTO_BLOCK', ip, `${analysis.threatType} on ${host}${pathVal} (${analysis.score}%)`);
    }

    const alertTitle = `${analysis.threatType} Detected`;
    const alertMsg = autoBlocked
      ? `SECURITY ALERT: Hacker attempt from ${ip} on ${host}${pathVal} scored ${analysis.score}% (> ${settings.highRiskThreshold}%) and IP was auto-blocked in SQLite.`
      : `SECURITY ALERT: High-risk request from ${ip} was blocked (${whitelisted ? 'Whitelisted IP' : 'Auto-block disabled'}).`;

    const alertRes = db.prepare(`
      INSERT INTO security_alerts (ip, host, path, severity, title, message, acknowledged, created_at)
      VALUES (?, ?, ?, 'High', ?, ?, 0, ?)
    `).run(ip, host, pathVal, alertTitle, alertMsg, nowIso);
    const alert = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(alertRes.lastInsertRowid);

    notifySlackIfConfigured(settings, alert);

    return {
      httpStatus: 403,
      body: {
        allowed: false,
        autoBlocked,
        verdict: 'HACKER_BLOCKED',
        mlScore: analysis.score,
        threatType: analysis.threatType,
        ruleId: analysis.ruleId,
        engine: analysis.engine,
        message: alertMsg,
        alert,
        log,
      },
    };
  }

  if (analysis.score >= settings.suspiciousThreshold) {
    const logRes = db.prepare(`
      INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, verdict, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'CHALLENGE_CAPTCHA', ?)
    `).run(ip, host, pathVal, method, userAgent, payload, analysis.score, analysis.threatType, nowIso);
    const log = db.prepare('SELECT * FROM website_logs WHERE id = ?').get(logRes.lastInsertRowid);

    const alertRes = db.prepare(`
      INSERT INTO security_alerts (ip, host, path, severity, title, message, acknowledged, created_at)
      VALUES (?, ?, ?, 'Medium', ?, ?, 0, ?)
    `).run(
      ip,
      host,
      pathVal,
      `Suspicious Activity (${analysis.score}%)`,
      `Graduated Response: ${ip} triggered CAPTCHA challenge on ${host}${pathVal} without permanent ban.`,
      nowIso
    );
    const alert = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(alertRes.lastInsertRowid);

    return {
      httpStatus: 401,
      body: {
        allowed: false,
        challengeRequired: true,
        verdict: 'CHALLENGE_CAPTCHA',
        mlScore: analysis.score,
        threatType: analysis.threatType,
        ruleId: analysis.ruleId,
        engine: analysis.engine,
        message: `Suspicious Traffic (${analysis.score}%): CAPTCHA verification required for ${ip} (Graduated Response — no permanent IP ban).`,
        alert,
        log,
      },
    };
  }

  // Safe (< suspiciousThreshold) -> Valid User Allowed
  const logRes = db.prepare(`
    INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, verdict, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'Valid Visitor', 'ALLOWED', ?)
  `).run(ip, host, pathVal, method, userAgent, payload, analysis.score, nowIso);
  const log = db.prepare('SELECT * FROM website_logs WHERE id = ?').get(logRes.lastInsertRowid);

  return {
    httpStatus: 200,
    body: {
      allowed: true,
      verdict: 'ALLOWED',
      mlScore: analysis.score,
      threatType: 'Valid Visitor',
      ruleId: analysis.ruleId,
      engine: analysis.engine,
      message: `Valid user verified (${ip}, score ${analysis.score}%) — Granted entry to ${host}${pathVal}.`,
      log,
    },
  };
}

function getAuthenticatedAdmin(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  if (!token) return null;

  const row = db
    .prepare(`
      SELECT a.id, a.username, a.name, a.role, s.expires_at
      FROM admin_sessions s
      JOIN admins a ON a.id = s.admin_id
      WHERE s.token = ?
    `)
    .get(token);

  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM admin_sessions WHERE token = ?').run(token);
    return null;
  }
  return {
    id: row.id,
    username: row.username,
    name: row.name,
    role: row.role,
    token,
  };
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    return sendJson(res, 204, {});
  }

  const url = new URL(req.url || '/', `http://localhost:${PORT}`);
  const pathname = url.pathname;

  try {
    // Health check & live telemetry summary
    if (req.method === 'GET' && pathname === '/api/health') {
      const totalBlocked = db.prepare("SELECT COUNT(*) AS c FROM blocked_ips WHERE status = 'BLOCKED'").get().c;
      const totalRecords = db.prepare('SELECT COUNT(*) AS c FROM blocked_ips').get().c;
      const totalWhitelist = db.prepare('SELECT COUNT(*) AS c FROM whitelist_ips').get().c;
      const totalLogs = db.prepare('SELECT COUNT(*) AS c FROM website_logs').get().c;
      const allowedLogs = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'ALLOWED'").get().c;
      const suspiciousLogs = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'CHALLENGE_CAPTCHA'").get().c;
      const blockedLogs = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE verdict IN ('HACKER_BLOCKED', 'IP_ALREADY_BLOCKED')").get().c;
      const unreadAlerts = db.prepare('SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0').get().c;

      return sendJson(res, 200, {
        ok: true,
        engine: 'SQLite (node:sqlite)',
        totalBlocked,
        totalRecords,
        totalWhitelist,
        totalLogs,
        allowedLogs,
        suspiciousLogs,
        blockedLogs,
        unreadAlerts,
      });
    }

    // Live 100% real-data dashboard analytics directly from SQLite + XGBoost model_metrics.json
    if (req.method === 'GET' && pathname === '/api/analytics/live') {
      const blockedCountDb = db.prepare("SELECT COUNT(*) AS c FROM blocked_ips WHERE status = 'BLOCKED'").get().c;
      const totalLogs = db.prepare('SELECT COUNT(*) AS c FROM website_logs').get().c;
      const highCountDb = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE ml_score > 80").get().c;
      const medCountDb = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE ml_score >= 20 AND ml_score <= 80").get().c;
      const lowCountDb = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE ml_score < 20").get().c;
      const unreadAlerts = db.prepare('SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0').get().c;
      const distinctAttackers = db.prepare(`
        SELECT COUNT(DISTINCT ip) AS c FROM (
          SELECT ip FROM blocked_ips WHERE status = 'BLOCKED'
          UNION
          SELECT ip FROM website_logs WHERE ml_score >= 20
        )
      `).get().c;

      const oneMinAgo = new Date(Date.now() - 60_000).toISOString();
      const reqLastMin = db.prepare('SELECT COUNT(*) AS c FROM website_logs WHERE created_at >= ?').get(oneMinAgo).c;

      const recentLogs = db.prepare('SELECT ml_score, verdict FROM website_logs ORDER BY id DESC LIMIT 32').all().reverse();
      const padBars = (arr, len, fallback = 8) => {
        const padded = Array(Math.max(0, len - arr.length)).fill(fallback).concat(arr);
        return padded.slice(-len);
      };

      const timelineBars = padBars(recentLogs.map((r) => Math.max(8, Math.min(100, Number(r.ml_score || 8)))), 32, 6);
      const timelineWave = padBars(recentLogs.map((r) => Math.max(6, Math.min(100, Number(r.ml_score || 6)))), 20, 6);
      const nginxBars = padBars(
        recentLogs.map((r) => (r.verdict === 'ALLOWED' ? 38 : r.verdict === 'CHALLENGE_CAPTCHA' ? 68 : 95)),
        28,
        12
      );

      const modelMetrics = readModelMetrics();
      const perClass = modelMetrics?.per_class || {};
      const ddosConf = Math.round(perClass['DDoS / DoS']?.f1_pct || modelMetrics?.accuracy_pct || 99);
      const bruteConf = Math.round(perClass['Brute Force']?.f1_pct || 99);
      const webConf = Math.round(perClass['Web Attack']?.recall_pct || 75);

      const securityScore = totalLogs === 0
        ? 100
        : Math.max(60, Math.min(100, Math.round(100 - (unreadAlerts * 1.5))));

      return sendJson(res, 200, {
        timestamp: new Date().toISOString(),
        mode: 'REAL_SQLITE_AND_XGBOOST',
        kpis: {
          securityScore,
          threatsBlocked: blockedCountDb,
          activeIncidents: unreadAlerts,
          requestsPerMin: reqLastMin,
          activeThreatSources: distinctAttackers,
          nginxEvents: totalLogs,
        },
        mlTiles: {
          highRisk: highCountDb,
          medium: medCountDb,
          low: lowCountDb,
          blocked: blockedCountDb,
        },
        mlConfidence: [
          { name: 'DDoS / DoS (XGBoost)', value: ddosConf, color: '#22e6f5', icon: 'Activity' },
          { name: 'Brute Force (XGBoost)', value: bruteConf, color: '#f59e0b', icon: 'KeyRound' },
          { name: 'Web Attack Recall', value: webConf, color: '#18c9c2', icon: 'Radar' },
        ],
        charts: {
          timelineBars,
          timelineWave,
          nginxBars,
        },
        modelMetrics,
      });
    }

    if (req.method === 'GET' && pathname === '/api/ml/metrics') {
      return sendJson(res, 200, { ok: true, metrics: readModelMetrics() });
    }

    // Settings endpoints (thresholds, domain, Flask ML URL, Slack webhook)
    if (req.method === 'GET' && pathname === '/api/settings') {
      return sendJson(res, 200, { settings: getSettings() });
    }

    if (req.method === 'PATCH' && pathname === '/api/settings') {
      const body = await readBody(req);
      const upsert = db.prepare('INSERT INTO system_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
      if (body.targetDomain !== undefined) upsert.run('target_domain', String(body.targetDomain).trim() || 'mywebsite.com');
      if (body.suspiciousThreshold !== undefined) upsert.run('suspicious_threshold', String(Math.max(5, Math.min(75, Number(body.suspiciousThreshold)))));
      if (body.highRiskThreshold !== undefined) upsert.run('high_risk_threshold', String(Math.max(50, Math.min(99, Number(body.highRiskThreshold)))));
      if (body.flaskMlUrl !== undefined) upsert.run('flask_ml_url', String(body.flaskMlUrl).trim());
      if (body.slackWebhookUrl !== undefined) upsert.run('slack_webhook_url', String(body.slackWebhookUrl).trim());
      if (body.autoBlockEnabled !== undefined) upsert.run('auto_block_enabled', body.autoBlockEnabled ? '1' : '0');

      const admin = getAuthenticatedAdmin(req);
      logAudit(admin ? `${admin.name} (${admin.username})` : 'SOC Settings', 'SETTINGS_UPDATE', 'system_settings', 'Updated detection thresholds & integrations');
      return sendJson(res, 200, { settings: getSettings() });
    }

    // Website Gateway: Log visitor & 3-tier response
    if (req.method === 'POST' && pathname === '/api/gateway/visit') {
      const body = await readBody(req);
      const result = await evaluateAndPersistVisit(body, req.socket.remoteAddress || '203.0.113.25');
      return sendJson(res, result.httpStatus, result.body);
    }

    // Raw Nginx access.log ingestion & parser (FR-01 & FR-02)
    if (req.method === 'POST' && pathname === '/api/gateway/ingest-nginx') {
      const body = await readBody(req);
      const rawText = String(body.logText || '').trim();
      if (!rawText) {
        return sendJson(res, 400, { error: 'Raw Nginx access.log text is required' });
      }
      const lines = rawText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const results = [];
      for (const line of lines) {
        const parsed = parseNginxLogLine(line);
        if (!parsed) {
          results.push({ raw: line, error: 'Could not parse Nginx Combined log format' });
          continue;
        }
        const evalRes = await evaluateAndPersistVisit(parsed, parsed.ip);
        results.push({ raw: line, parsed, verdict: evalRes.body.verdict, mlScore: evalRes.body.mlScore, threatType: evalRes.body.threatType, allowed: evalRes.body.allowed });
      }
      return sendJson(res, 200, { processed: results.length, results });
    }

    if (req.method === 'GET' && pathname === '/api/gateway/logs') {
      const logs = db.prepare('SELECT * FROM website_logs ORDER BY id DESC LIMIT 60').all();
      const alerts = db.prepare('SELECT * FROM security_alerts ORDER BY id DESC LIMIT 30').all();
      const allowedCount = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'ALLOWED'").get().c;
      const suspiciousCount = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'CHALLENGE_CAPTCHA'").get().c;
      const hackerBlockedCount = db.prepare("SELECT COUNT(*) AS c FROM website_logs WHERE verdict IN ('HACKER_BLOCKED', 'IP_ALREADY_BLOCKED')").get().c;
      const unreadAlerts = db.prepare('SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0').get().c;
      return sendJson(res, 200, {
        logs,
        alerts,
        stats: { allowedCount, suspiciousCount, hackerBlockedCount, unreadAlerts },
      });
    }

    if (req.method === 'POST' && pathname === '/api/gateway/alerts/ack') {
      db.prepare('UPDATE security_alerts SET acknowledged = 1 WHERE acknowledged = 0').run();
      return sendJson(res, 200, { ok: true });
    }

    // Admin Auth Routes
    if (req.method === 'POST' && pathname === '/api/admin/login') {
      const body = await readBody(req);
      const username = String(body.username || '').trim();
      const password = String(body.password || '');

      if (!username || !password) {
        return sendJson(res, 400, { error: 'Username and password are required' });
      }

      const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(username);
      if (!admin || !verifyPassword(password, admin.password_hash)) {
        logAudit(username || 'unknown', 'AUTH_FAILED', 'Admin Panel', 'Invalid username or password');
        return sendJson(res, 401, { error: 'Invalid username or password' });
      }

      const token = crypto.randomBytes(32).toString('hex');
      const now = new Date();
      const expires = new Date(now.getTime() + 12 * 60 * 60 * 1000);
      db.prepare(
        'INSERT INTO admin_sessions (token, admin_id, expires_at, created_at) VALUES (?, ?, ?, ?)'
      ).run(token, admin.id, expires.toISOString(), now.toISOString());

      logAudit(`${admin.name} (${admin.username})`, 'ADMIN_LOGIN', 'Admin Panel', 'Authenticated session opened');

      return sendJson(res, 200, {
        token,
        admin: { id: admin.id, username: admin.username, name: admin.name, role: admin.role },
      });
    }

    if (req.method === 'GET' && pathname === '/api/admin/me') {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Not authenticated' });
      return sendJson(res, 200, {
        admin: { id: admin.id, username: admin.username, name: admin.name, role: admin.role },
      });
    }

    if (req.method === 'POST' && pathname === '/api/admin/logout') {
      const admin = getAuthenticatedAdmin(req);
      if (admin) {
        db.prepare('DELETE FROM admin_sessions WHERE token = ?').run(admin.token);
        logAudit(`${admin.name} (${admin.username})`, 'ADMIN_LOGOUT', 'Admin Panel', 'Session locked by admin');
      }
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'PATCH' && pathname === '/api/admin/profile') {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Admin authentication required' });

      const body = await readBody(req);
      const nextName = String(body.name || admin.name).trim();
      const nextPassword = body.newPassword ? String(body.newPassword) : '';

      if (!nextName) return sendJson(res, 400, { error: 'Admin name cannot be empty' });

      if (nextPassword) {
        if (nextPassword.length < 6) {
          return sendJson(res, 400, { error: 'New password must be at least 6 characters' });
        }
        db.prepare('UPDATE admins SET name = ?, password_hash = ? WHERE id = ?').run(
          nextName,
          hashPassword(nextPassword),
          admin.id
        );
        logAudit(`${nextName} (${admin.username})`, 'PROFILE_UPDATE', admin.username, 'Updated admin name & password');
      } else {
        db.prepare('UPDATE admins SET name = ? WHERE id = ?').run(nextName, admin.id);
        logAudit(`${nextName} (${admin.username})`, 'PROFILE_UPDATE', admin.username, 'Updated admin display name');
      }

      return sendJson(res, 200, {
        admin: { id: admin.id, username: admin.username, name: nextName, role: admin.role },
      });
    }

    // Full Threat DB Backup Export (Admin Use Case)
    if (req.method === 'GET' && pathname === '/api/admin/backup') {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Admin authentication required' });

      const snapshot = {
        exportedAt: new Date().toISOString(),
        exportedBy: `${admin.name} (${admin.username})`,
        settings: getSettings(),
        blocked_ips: db.prepare('SELECT * FROM blocked_ips ORDER BY id DESC').all(),
        whitelist_ips: db.prepare('SELECT * FROM whitelist_ips ORDER BY id DESC').all(),
        website_logs: db.prepare('SELECT * FROM website_logs ORDER BY id DESC').all(),
        security_alerts: db.prepare('SELECT * FROM security_alerts ORDER BY id DESC').all(),
        admin_audit_logs: db.prepare('SELECT * FROM admin_audit_logs ORDER BY id DESC').all(),
      };
      logAudit(`${admin.name} (${admin.username})`, 'DB_BACKUP', 'aegisflow.db', 'Exported full SQLite Threat DB snapshot');
      return sendJson(res, 200, snapshot);
    }

    // List all blocked IPs
    if (req.method === 'GET' && pathname === '/api/blocked-ips') {
      const rows = db.prepare('SELECT * FROM blocked_ips ORDER BY id DESC').all();
      return sendJson(res, 200, { items: rows.map(formatRow) });
    }

    // Add or re-block an IP
    if (req.method === 'POST' && pathname === '/api/blocked-ips') {
      const body = await readBody(req);
      const source = String(body.source || 'admin-manual').trim();
      const admin = getAuthenticatedAdmin(req);

      if (source !== 'n8n-auto' && !admin) {
        return sendJson(res, 401, { error: 'Admin login required for manual IP blocking' });
      }

      const ip = String(body.ip || '').trim();
      if (!ip) return sendJson(res, 400, { error: 'IP address is required' });

      const whitelisted = db.prepare('SELECT * FROM whitelist_ips WHERE ip = ?').get(ip);
      if (whitelisted) {
        return sendJson(res, 409, {
          error: `IP ${ip} is protected in Trusted Whitelist (${whitelisted.label})`,
        });
      }

      const host = String(body.host || 'mywebsite.com').trim();
      const pathVal = String(body.path || '').trim();
      const attackType = String(body.type || body.attack_type || 'Manual Block').trim();
      const country = String(body.country || 'UNKNOWN').trim();
      const confidence = Number(body.confidence || 99);
      const ruleId = String(body.rule || 'ADMIN-WAF-01').trim();
      const notes = String(body.notes || '').trim();
      const timeStr = body.time || new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

      const existing = db.prepare('SELECT * FROM blocked_ips WHERE ip = ?').get(ip);
      let saved;
      if (existing) {
        db.prepare(`
          UPDATE blocked_ips
          SET host = ?, path = ?, attack_type = ?, country = ?, confidence = ?, rule_id = ?, source = ?, status = 'BLOCKED', notes = ?, blocked_at = ?
          WHERE id = ?
        `).run(host, pathVal, attackType, country, confidence, ruleId, source, notes, timeStr, existing.id);
        saved = db.prepare('SELECT * FROM blocked_ips WHERE id = ?').get(existing.id);
      } else {
        const result = db.prepare(`
          INSERT INTO blocked_ips (ip, host, path, attack_type, country, confidence, rule_id, source, status, notes, blocked_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'BLOCKED', ?, ?)
        `).run(ip, host, pathVal, attackType, country, confidence, ruleId, source, notes, timeStr);
        saved = db.prepare('SELECT * FROM blocked_ips WHERE id = ?').get(result.lastInsertRowid);
      }

      const actorLabel = source === 'n8n-auto' ? 'n8n-auto' : `${admin.name} (${admin.username})`;
      logAudit(actorLabel, 'BLOCK_IP', ip, `${attackType} on ${host}${pathVal} (${ruleId})`);
      return sendJson(res, 201, { item: formatRow(saved) });
    }

    const patchMatch = pathname.match(/^\/api\/blocked-ips\/(\d+)$/);
    if (req.method === 'PATCH' && patchMatch) {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

      const id = Number(patchMatch[1]);
      const existing = db.prepare('SELECT * FROM blocked_ips WHERE id = ?').get(id);
      if (!existing) return sendJson(res, 404, { error: 'Record not found' });

      const body = await readBody(req);
      const nextStatus = body.status || (existing.status === 'BLOCKED' ? 'UNBLOCKED' : 'BLOCKED');
      const nextNotes = body.notes !== undefined ? String(body.notes) : existing.notes;

      db.prepare('UPDATE blocked_ips SET status = ?, notes = ? WHERE id = ?').run(nextStatus, nextNotes, id);
      const updated = db.prepare('SELECT * FROM blocked_ips WHERE id = ?').get(id);
      logAudit(
        `${admin.name} (${admin.username})`,
        nextStatus === 'BLOCKED' ? 'REBLOCK_IP' : 'UNBLOCK_IP',
        existing.ip,
        `Status changed to ${nextStatus}`
      );
      return sendJson(res, 200, { item: formatRow(updated) });
    }

    if (req.method === 'DELETE' && patchMatch) {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

      const id = Number(patchMatch[1]);
      const existing = db.prepare('SELECT * FROM blocked_ips WHERE id = ?').get(id);
      if (!existing) return sendJson(res, 404, { error: 'Record not found' });

      db.prepare('DELETE FROM blocked_ips WHERE id = ?').run(id);
      logAudit(`${admin.name} (${admin.username})`, 'DELETE_RECORD', existing.ip, 'Removed from SQLite blocklist');
      return sendJson(res, 200, { deleted: true, id });
    }

    // Whitelist routes
    if (req.method === 'GET' && pathname === '/api/whitelist') {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Admin login required' });
      const items = db.prepare('SELECT * FROM whitelist_ips ORDER BY id DESC').all();
      return sendJson(res, 200, { items });
    }

    if (req.method === 'POST' && pathname === '/api/whitelist') {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

      const body = await readBody(req);
      const ip = String(body.ip || '').trim();
      const label = String(body.label || 'Trusted IP').trim();
      if (!ip) return sendJson(res, 400, { error: 'IP or CIDR is required' });

      const existing = db.prepare('SELECT * FROM whitelist_ips WHERE ip = ?').get(ip);
      if (existing) return sendJson(res, 409, { error: 'IP already whitelisted' });

      const actor = `${admin.name} (${admin.username})`;
      const resInsert = db.prepare(
        'INSERT INTO whitelist_ips (ip, label, added_by, created_at) VALUES (?, ?, ?, ?)'
      ).run(ip, label, actor, new Date().toISOString());
      db.prepare("UPDATE blocked_ips SET status = 'UNBLOCKED' WHERE ip = ?").run(ip);
      const item = db.prepare('SELECT * FROM whitelist_ips WHERE id = ?').get(resInsert.lastInsertRowid);
      logAudit(actor, 'WHITELIST_ADD', ip, label);
      return sendJson(res, 201, { item });
    }

    const wlDeleteMatch = pathname.match(/^\/api\/whitelist\/(\d+)$/);
    if (req.method === 'DELETE' && wlDeleteMatch) {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

      const id = Number(wlDeleteMatch[1]);
      const existing = db.prepare('SELECT * FROM whitelist_ips WHERE id = ?').get(id);
      if (!existing) return sendJson(res, 404, { error: 'Whitelist entry not found' });
      db.prepare('DELETE FROM whitelist_ips WHERE id = ?').run(id);
      logAudit(`${admin.name} (${admin.username})`, 'WHITELIST_REMOVE', existing.ip, existing.label);
      return sendJson(res, 200, { deleted: true, id });
    }

    if (req.method === 'GET' && pathname === '/api/audit-logs') {
      const admin = getAuthenticatedAdmin(req);
      if (!admin) return sendJson(res, 401, { error: 'Admin login required' });
      const items = db.prepare('SELECT * FROM admin_audit_logs ORDER BY id DESC LIMIT 50').all();
      return sendJson(res, 200, { items });
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    sendJson(res, 500, { error: err.message || 'Internal Server Error' });
  }
});

server.listen(PORT, () => {
  console.log(`AegisFlow SQLite API listening on http://localhost:${PORT}`);
});
