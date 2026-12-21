import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { initDb, getPool, hashPassword, verifyPassword } from './db.js';
import { analyzeRequest, parseNginxLine } from './detector.js';
<<<<<<< HEAD
import { buildAttackMatrix, mapDetectionToAttack, TECHNIQUE_MAP } from './mitreAttack.js';
=======
import { askSocAssistant } from './socChat.js';
>>>>>>> 72802934f5f1f5dc21df7b6f89fde98e4b34e64b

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

async function checkHttpService(targetUrl, timeoutMs = 350) {
  const started = Date.now();
  try {
    const normalized = String(targetUrl || '').replace('://localhost', '://127.0.0.1');
    const res = await fetch(normalized, { signal: AbortSignal.timeout(timeoutMs) });
    return { ok: res.ok, ms: Date.now() - started };
  } catch {
    return { ok: false, ms: null };
  }
}

async function getDisabledRules(pool) {
  try {
    const [rows] = await pool.execute(
      "SELECT setting_value FROM system_settings WHERE setting_key = 'disabled_rules' LIMIT 1"
    );
    const raw = rows[0]?.setting_value;
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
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
    attackTechnique: r.attack_technique || null,
    techniqueName: r.attack_technique ? (TECHNIQUE_MAP[r.attack_technique]?.name || r.attack_technique) : null,
    tactic: r.tactic || null,
    notes: r.notes || '',
    time: r.blocked_at,
  };
}

async function logAudit(actor, action, target, details = '') {
  const pool = getPool();
  await pool.execute(
    'INSERT INTO admin_audit_logs (actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?)',
    [actor, action, target, details, new Date().toISOString()]
  );
}

async function getSettings() {
  const pool = getPool();
  const [rows] = await pool.query('SELECT setting_key, setting_value FROM system_settings');
  const map = {};
  for (const r of rows) map[r.setting_key] = r.setting_value;
  return {
    targetDomain: map.target_domain || 'aerotrail-travel.com',
    suspiciousThreshold: Number(map.suspicious_threshold ?? 20),
    highRiskThreshold: Number(map.high_risk_threshold ?? 80),
    flaskMlUrl: map.flask_ml_url || 'http://localhost:5000/predict',
    slackWebhookUrl: map.slack_webhook_url || '',
    autoBlockEnabled: map.auto_block_enabled !== '0',
  };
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
    // ignore webhook errors
  }
}

async function evaluateAndPersistVisit(input, fallbackIp = '203.0.113.25') {
  const pool = getPool();
  const settings = await getSettings();
  const ip = String(input.ip || fallbackIp).trim();
  const host = String(input.host || settings.targetDomain || 'aerotrail-travel.com').trim();
  const pathVal = String(input.path || '/').trim() || '/';
  const method = String(input.method || 'GET').toUpperCase();
  const userAgent = String(input.userAgent || 'Mozilla/5.0 Chrome/131').trim();
  const payload = String(input.payload || '').trim();
  const failedAttempts = Number(input.failedAttempts || 0);
  const statusCode = Number(input.statusCode || 200);
  const nowIso = new Date().toISOString();
  const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  // 1. Check if IP is already blocked in MySQL
  const [blockedRows] = await pool.execute(
    "SELECT * FROM blocked_ips WHERE ip = ? AND status = 'BLOCKED' LIMIT 1",
    [ip]
  );
  const existingBlock = blockedRows[0];
  if (existingBlock) {
    const existingTag = existingBlock.attack_technique
      ? {
          attackTechnique: existingBlock.attack_technique,
          techniqueName: TECHNIQUE_MAP[existingBlock.attack_technique]?.name || existingBlock.attack_technique,
          tactic: existingBlock.tactic || TECHNIQUE_MAP[existingBlock.attack_technique]?.tactic || null,
        }
      : mapDetectionToAttack({
          threatType: existingBlock.attack_type,
          ruleId: existingBlock.rule_id,
          path: existingBlock.path || pathVal,
          payload,
          userAgent,
          verdict: 'IP_ALREADY_BLOCKED',
        });

    const [logRes] = await pool.execute(
      `INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'IP_ALREADY_BLOCKED', ?)`,
      [ip, host, pathVal, method, userAgent, payload, 99, existingBlock.attack_type, existingTag.attackTechnique, existingTag.tactic, nowIso]
    );
    const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);
    return {
      httpStatus: 403,
      body: {
        allowed: false,
        alreadyBlocked: true,
        verdict: 'IP_ALREADY_BLOCKED',
        mlScore: 99,
        threatType: existingBlock.attack_type,
        attackTechnique: existingTag.attackTechnique,
        techniqueName: existingTag.techniqueName,
        tactic: existingTag.tactic,
        ruleId: existingBlock.rule_id,
        engine: 'MySQL Firewall Cache',
        message: `Access Denied: IP ${ip} is already blocked in MySQL firewall.`,
        log,
      },
    };
  }

  // 2. Score via Flask ML API (.pkl) or simple rules
  const analysis = await analyzeRequest(
    { ip, host, path: pathVal, method, userAgent, payload, failedAttempts, statusCode },
    settings.flaskMlUrl
  );

  // 3. 3-Tier Graduated Response
  if (analysis.score > settings.highRiskThreshold) {
    const tag = analysis.attackTechnique
      ? { attackTechnique: analysis.attackTechnique, techniqueName: analysis.techniqueName, tactic: analysis.tactic }
      : mapDetectionToAttack({ threatType: analysis.threatType, ruleId: analysis.ruleId, path: pathVal, payload, userAgent, verdict: 'HACKER_BLOCKED' });

    const [logRes] = await pool.execute(
      `INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'HACKER_BLOCKED', ?)`,
      [ip, host, pathVal, method, userAgent, payload, analysis.score, analysis.threatType, tag.attackTechnique, tag.tactic, nowIso]
    );
    const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);

    const [wlRows] = await pool.execute('SELECT * FROM whitelist_ips WHERE ip = ? LIMIT 1', [ip]);
    const whitelisted = wlRows[0];
    let autoBlocked = false;

    if (!whitelisted && settings.autoBlockEnabled) {
      const [prevRows] = await pool.execute('SELECT * FROM blocked_ips WHERE ip = ? LIMIT 1', [ip]);
      const prev = prevRows[0];
      const noteText = `Auto-blocked (${analysis.engine}: ${payload || pathVal})`;
      if (prev) {
        await pool.execute(
          `UPDATE blocked_ips
           SET host = ?, path = ?, attack_type = ?, confidence = ?, rule_id = ?, source = 'n8n-auto', status = 'BLOCKED', attack_technique = ?, tactic = ?, notes = ?, blocked_at = ?
           WHERE id = ?`,
          [host, pathVal, analysis.threatType, analysis.score, analysis.ruleId, tag.attackTechnique, tag.tactic, noteText, timeStr, prev.id]
        );
      } else {
        await pool.execute(
          `INSERT INTO blocked_ips (ip, host, path, attack_type, country, confidence, rule_id, source, status, attack_technique, tactic, notes, blocked_at)
           VALUES (?, ?, ?, ?, 'DETECTED', ?, ?, 'n8n-auto', 'BLOCKED', ?, ?, ?, ?)`,
          [ip, host, pathVal, analysis.threatType, analysis.score, analysis.ruleId, tag.attackTechnique, tag.tactic, noteText, timeStr]
        );
      }
      autoBlocked = true;
      await logAudit('n8n-auto', 'AUTO_BLOCK', ip, `${analysis.threatType} [${tag.attackTechnique || 'UNMAPPED'}] on ${host}${pathVal} (${analysis.score}%)`);
    }

    const alertTitle = `${analysis.threatType} Detected`;
    const alertMsg = autoBlocked
      ? `SECURITY ALERT: Hacker attempt from ${ip} on ${host}${pathVal} scored ${analysis.score}% (> ${settings.highRiskThreshold}%) [${tag.attackTechnique} • ${tag.tactic}] and IP was auto-blocked in MySQL.`
      : `SECURITY ALERT: High-risk request from ${ip} [${tag.attackTechnique} • ${tag.tactic}] was blocked (${whitelisted ? 'Whitelisted IP' : 'Auto-block disabled'}).`;

    const [alertRes] = await pool.execute(
      `INSERT INTO security_alerts (ip, host, path, severity, title, message, acknowledged, created_at)
       VALUES (?, ?, ?, 'High', ?, ?, 0, ?)`,
      [ip, host, pathVal, alertTitle, alertMsg, nowIso]
    );
    const [[alert]] = await pool.execute('SELECT * FROM security_alerts WHERE id = ?', [alertRes.insertId]);

    notifySlackIfConfigured(settings, alert);

    return {
      httpStatus: 403,
      body: {
        allowed: false,
        autoBlocked,
        verdict: 'HACKER_BLOCKED',
        mlScore: analysis.score,
        threatType: analysis.threatType,
        attackTechnique: tag.attackTechnique,
        techniqueName: tag.techniqueName,
        tactic: tag.tactic,
        ruleId: analysis.ruleId,
        engine: analysis.engine,
        message: alertMsg,
        alert,
        log,
      },
    };
  }

  if (analysis.score >= settings.suspiciousThreshold) {
    const tag = analysis.attackTechnique
      ? { attackTechnique: analysis.attackTechnique, techniqueName: analysis.techniqueName, tactic: analysis.tactic }
      : mapDetectionToAttack({ threatType: analysis.threatType, ruleId: analysis.ruleId, path: pathVal, payload, userAgent, verdict: 'CHALLENGE_CAPTCHA' });

    const [logRes] = await pool.execute(
      `INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CHALLENGE_CAPTCHA', ?)`,
      [ip, host, pathVal, method, userAgent, payload, analysis.score, analysis.threatType, tag.attackTechnique, tag.tactic, nowIso]
    );
    const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);

    const [alertRes] = await pool.execute(
      `INSERT INTO security_alerts (ip, host, path, severity, title, message, acknowledged, created_at)
       VALUES (?, ?, ?, 'Medium', ?, ?, 0, ?)`,
      [
        ip,
        host,
        pathVal,
        `Suspicious Activity (${analysis.score}%)`,
        `Graduated Response: ${ip} triggered CAPTCHA challenge on ${host}${pathVal} [${tag.attackTechnique} • ${tag.tactic}] without permanent ban.`,
        nowIso,
      ]
    );
    const [[alert]] = await pool.execute('SELECT * FROM security_alerts WHERE id = ?', [alertRes.insertId]);

    return {
      httpStatus: 401,
      body: {
        allowed: false,
        challengeRequired: true,
        verdict: 'CHALLENGE_CAPTCHA',
        mlScore: analysis.score,
        threatType: analysis.threatType,
        attackTechnique: tag.attackTechnique,
        techniqueName: tag.techniqueName,
        tactic: tag.tactic,
        ruleId: analysis.ruleId,
        engine: analysis.engine,
        message: `Suspicious Traffic (${analysis.score}%): CAPTCHA verification required for ${ip} [${tag.attackTechnique}] (Graduated Response — no permanent IP ban).`,
        alert,
        log,
      },
    };
  }

  const [logRes] = await pool.execute(
    `INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'Valid Visitor', NULL, NULL, 'ALLOWED', ?)`,
    [ip, host, pathVal, method, userAgent, payload, analysis.score, nowIso]
  );
  const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);

  return {
    httpStatus: 200,
    body: {
      allowed: true,
      verdict: 'ALLOWED',
      mlScore: analysis.score,
      threatType: 'Valid Visitor',
      attackTechnique: null,
      techniqueName: null,
      tactic: null,
      ruleId: analysis.ruleId,
      engine: analysis.engine,
      message: `Valid user verified (${ip}, score ${analysis.score}%) — Granted entry to ${host}${pathVal}.`,
      log,
    },
  };
}

async function getAuthenticatedAdmin(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  if (!token) return null;

  const pool = getPool();
  const [rows] = await pool.execute(
    `SELECT a.id, a.username, a.name, a.role, s.expires_at
     FROM admin_sessions s
     JOIN admins a ON a.id = s.admin_id
     WHERE s.token = ? LIMIT 1`,
    [token]
  );
  const row = rows[0];
  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) {
    await pool.execute('DELETE FROM admin_sessions WHERE token = ?', [token]);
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

async function startServer() {
  await initDb();
  const pool = getPool();

  const server = http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') return sendJson(res, 204, {});

    const url = new URL(req.url || '/', `http://localhost:${PORT}`);
    const pathname = url.pathname;

    try {
      // Health check
      if (req.method === 'GET' && pathname === '/api/health') {
        const [[{ c: totalBlocked }]] = await pool.query("SELECT COUNT(*) AS c FROM blocked_ips WHERE status = 'BLOCKED'");
        const [[{ c: totalRecords }]] = await pool.query('SELECT COUNT(*) AS c FROM blocked_ips');
        const [[{ c: totalWhitelist }]] = await pool.query('SELECT COUNT(*) AS c FROM whitelist_ips');
        const [[{ c: totalLogs }]] = await pool.query('SELECT COUNT(*) AS c FROM website_logs');
        const [[{ c: allowedLogs }]] = await pool.query("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'ALLOWED'");
        const [[{ c: suspiciousLogs }]] = await pool.query("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'CHALLENGE_CAPTCHA'");
        const [[{ c: blockedLogs }]] = await pool.query("SELECT COUNT(*) AS c FROM website_logs WHERE verdict IN ('HACKER_BLOCKED', 'IP_ALREADY_BLOCKED')");
        const [[{ c: unreadAlerts }]] = await pool.query('SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0');

        return sendJson(res, 200, {
          ok: true,
          engine: 'MySQL 8.0 (aegisflow)',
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

      // Live real-data dashboard analytics from MySQL + XGBoost metrics
      if (req.method === 'GET' && pathname === '/api/analytics/live') {
        const [[{ c: blockedCountDb }]] = await pool.query("SELECT COUNT(*) AS c FROM blocked_ips WHERE status = 'BLOCKED'");
        const [[{ c: totalLogs }]] = await pool.query('SELECT COUNT(*) AS c FROM website_logs');
        const [[{ c: highCountDb }]] = await pool.query('SELECT COUNT(*) AS c FROM website_logs WHERE ml_score > 80');
        const [[{ c: medCountDb }]] = await pool.query('SELECT COUNT(*) AS c FROM website_logs WHERE ml_score >= 20 AND ml_score <= 80');
        const [[{ c: lowCountDb }]] = await pool.query('SELECT COUNT(*) AS c FROM website_logs WHERE ml_score < 20');
        const [[{ c: unreadAlerts }]] = await pool.query('SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0');
        const [[{ c: distinctAttackers }]] = await pool.query(`
          SELECT COUNT(DISTINCT ip) AS c FROM (
            SELECT ip FROM blocked_ips WHERE status = 'BLOCKED'
            UNION
            SELECT ip FROM website_logs WHERE ml_score >= 20
          ) AS combined_ips
        `);

        const oneMinAgo = new Date(Date.now() - 60_000).toISOString();
        const [[{ c: reqLastMin }]] = await pool.execute('SELECT COUNT(*) AS c FROM website_logs WHERE created_at >= ?', [oneMinAgo]);

        const [recentRows] = await pool.query('SELECT ml_score, verdict FROM website_logs ORDER BY id DESC LIMIT 32');
        const recentLogs = recentRows.reverse();
        const padBars = (arr, len, fallback = 0) => {
          const padded = Array(Math.max(0, len - arr.length)).fill(fallback).concat(arr);
          return padded.slice(-len);
        };

        const timelineBars = padBars(recentLogs.map((r) => Math.max(4, Math.min(100, Number(r.ml_score || 4)))), 32, 0);
        const timelineWave = padBars(recentLogs.map((r) => Math.max(2, Math.min(100, Number(r.ml_score || 2)))), 20, 0);
        const nginxBars = padBars(
          recentLogs.map((r) => (r.verdict === 'ALLOWED' ? 38 : r.verdict === 'CHALLENGE_CAPTCHA' ? 68 : 95)),
          28,
          0
        );

        const [endpointRows] = await pool.query(`
          SELECT path,
                 COUNT(*) AS total,
                 SUM(CASE WHEN verdict = 'ALLOWED' THEN 1 ELSE 0 END) AS ok_count,
                 SUM(CASE WHEN verdict != 'ALLOWED' THEN 1 ELSE 0 END) AS blocked_count
          FROM website_logs
          GROUP BY path
          ORDER BY total DESC
          LIMIT 6
        `);
        const endpointStats = endpointRows.map((ep) => ({
          path: ep.path,
          total: Number(ep.total),
          okPct: ep.total ? `${Math.round((Number(ep.ok_count) / Number(ep.total)) * 100)}%` : '0%',
          blockedPct: ep.total ? `${Math.round((Number(ep.blocked_count) / Number(ep.total)) * 100)}%` : '0%',
        }));

        const settings = await getSettings();
        const mlHealthUrl = settings.flaskMlUrl.replace(/\/predict\/?$/, '/health');
        const [mlHealth, n8nHealth, appHealth, disabledRules, ruleRows, n8nAutoRow, challengeRow, auditRow] =
          await Promise.all([
            checkHttpService(mlHealthUrl),
            checkHttpService('http://127.0.0.1:5678/healthz'),
            checkHttpService('http://127.0.0.1:3000/'),
            getDisabledRules(pool),
            pool.query('SELECT rule_id, COUNT(*) AS hits FROM blocked_ips GROUP BY rule_id').then(([r]) => r),
            pool.query("SELECT COUNT(*) AS c FROM blocked_ips WHERE source = 'n8n-auto'").then(([r]) => r[0]?.c || 0),
            pool.query("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'CHALLENGE_CAPTCHA'").then(([r]) => r[0]?.c || 0),
            pool.query('SELECT COUNT(*) AS c FROM admin_audit_logs').then(([r]) => r[0]?.c || 0),
          ]);

        const ruleHitMap = {};
        for (const r of ruleRows) {
          if (r.rule_id) ruleHitMap[r.rule_id] = Number(r.hits || 0);
        }

        const baseRuleCatalog = [
          { id: 'WAF-AUTH-09', name: 'Login Velocity & Credential Guard', scope: `${settings.targetDomain}/api/login`, action: 'BLOCK + n8n Notify' },
          { id: 'WAF-SQLI-01', name: 'XGBoost SQLi / XSS Payload Inspector', scope: `${settings.targetDomain}/*`, action: 'BLOCK (403)' },
          { id: 'TRAP-WP-01', name: 'Honeypot Trap Auto-Jail (/wp-admin)', scope: `${settings.targetDomain}/wp-admin`, action: 'BLOCK (403) + Alert' },
          { id: 'PRIV-01', name: 'Sensitive File & Secret Shield (/.env)', scope: `${settings.targetDomain}/.env`, action: 'BLOCK (403) + Alert' },
          { id: 'ML-XGB-80', name: 'XGBoost Auto-Block Threshold Engine', scope: `${settings.targetDomain}/* (> ${settings.highRiskThreshold}%)`, action: 'AUTO-BLOCK' },
          { id: 'N8N-SOAR-01', name: 'n8n Webhook SOAR Auto-Remediation', scope: 'Nginx → n8n → MySQL', action: 'DROP + Audit Log' },
          { id: 'ADMIN-WAF-01', name: 'Admin Manual Blocklist Override', scope: `${settings.targetDomain}/*`, action: 'PERMANENT BAN' },
        ];
        const knownRuleIds = new Set(baseRuleCatalog.map((r) => r.id));
        const extraRules = Object.keys(ruleHitMap)
          .filter((id) => !knownRuleIds.has(id))
          .map((id) => ({
            id,
            name: `Dynamic Rule (${id})`,
            scope: `${settings.targetDomain}/*`,
            action: 'BLOCK (403)',
          }));

        const firewallRules = [...baseRuleCatalog, ...extraRules].map((rule) => ({
          ...rule,
          hits: ruleHitMap[rule.id] || 0,
          enabled: !disabledRules.includes(rule.id),
        }));

        const mlLatencyLabel = mlHealth.ms !== null ? `${mlHealth.ms} ms` : 'Offline';
        const playbooks = [
          {
            id: 'pb-autoblock',
            name: 'Auto-Block Attacker IP via n8n & MySQL',
            trigger: `ML Score > ${settings.highRiskThreshold}%`,
            steps: ['Nginx access.log', 'XGBoost (.pkl)', 'n8n Webhook', 'MySQL blocked_ips'],
            executions: Number(n8nAutoRow || 0),
            avgTime: mlLatencyLabel,
            active: settings.autoBlockEnabled,
          },
          {
            id: 'pb-challenge',
            name: 'Graduated CAPTCHA Challenge Escalation',
            trigger: `Score ${settings.suspiciousThreshold}% – ${settings.highRiskThreshold}%`,
            steps: ['Traffic Telemetry', 'Risk Scoring', 'CAPTCHA Challenge', 'Security Alert'],
            executions: Number(challengeRow || 0),
            avgTime: mlLatencyLabel,
            active: true,
          },
          {
            id: 'pb-telemetry',
            name: 'Live Nginx & AeroTrail Log Ingestion',
            trigger: 'Every HTTP Request (:8888 / :3000)',
            steps: ['Nginx / App Proxy', 'Feature Extraction', 'ML Classification', 'MySQL website_logs'],
            executions: Number(totalLogs || 0),
            avgTime: mlLatencyLabel,
            active: n8nHealth.ok || appHealth.ok || totalLogs > 0,
          },
        ];

        const modelMetrics = readModelMetrics();
        const perClass = modelMetrics?.per_class || {};
        const ddosConf = Math.round(perClass['DDoS / DoS']?.f1_pct || modelMetrics?.accuracy_pct || 0);
        const bruteConf = Math.round(perClass['Brute Force']?.f1_pct || 0);
        const webConf = Math.round(perClass['Web Attack']?.recall_pct || 0);

        const securityScore = totalLogs === 0 ? 100 : Math.max(40, Math.min(100, Math.round(100 - unreadAlerts * 1.5)));

        return sendJson(res, 200, {
          timestamp: new Date().toISOString(),
          mode: 'REAL_MYSQL_AND_XGBOOST',
          services: {
            mysql: true,
            backend: true,
            ml: mlHealth.ok,
            mlLatencyMs: mlHealth.ms,
            n8n: n8nHealth.ok,
            targetApp: appHealth.ok,
          },
          kpis: {
            securityScore,
            threatsBlocked: blockedCountDb,
            activeIncidents: unreadAlerts,
            requestsPerMin: reqLastMin,
            activeThreatSources: distinctAttackers,
            nginxEvents: totalLogs,
            auditEvents: Number(auditRow || 0),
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
          charts: { timelineBars, timelineWave, nginxBars },
          endpointStats,
          firewallRules,
          automation: {
            playbooks,
            totalExecutions: Number(n8nAutoRow || 0) + Number(challengeRow || 0) + Number(totalLogs || 0),
            autoBlockedCount: Number(n8nAutoRow || 0),
            n8nOnline: n8nHealth.ok,
            mlLatencyMs: mlHealth.ms,
          },
          modelMetrics,
        });
      }

      if (req.method === 'GET' && pathname === '/api/ml/metrics') {
        return sendJson(res, 200, { ok: true, metrics: readModelMetrics() });
      }

      // MITRE ATT&CK Matrix & Tactic Coverage Heatmap endpoint
      if (req.method === 'GET' && pathname === '/api/mitre/matrix') {
        const [websiteLogs] = await pool.query('SELECT * FROM website_logs ORDER BY id DESC LIMIT 500');
        const [blockedIps] = await pool.query('SELECT * FROM blocked_ips ORDER BY id DESC');
        const matrix = buildAttackMatrix({ websiteLogs, blockedIps });
        return sendJson(res, 200, { ok: true, ...matrix });
      }

      // Settings endpoints
      if (req.method === 'GET' && pathname === '/api/settings') {
        return sendJson(res, 200, { settings: await getSettings() });
      }

      if (req.method === 'PATCH' && pathname === '/api/settings') {
        const body = await readBody(req);
        const upsertSql =
          'INSERT INTO system_settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)';
        if (body.targetDomain !== undefined) {
          await pool.execute(upsertSql, ['target_domain', String(body.targetDomain).trim() || 'aerotrail-travel.com']);
        }
        if (body.suspiciousThreshold !== undefined) {
          await pool.execute(upsertSql, ['suspicious_threshold', String(Math.max(5, Math.min(75, Number(body.suspiciousThreshold))))]);
        }
        if (body.highRiskThreshold !== undefined) {
          await pool.execute(upsertSql, ['high_risk_threshold', String(Math.max(50, Math.min(99, Number(body.highRiskThreshold))))]);
        }
        if (body.flaskMlUrl !== undefined) {
          await pool.execute(upsertSql, ['flask_ml_url', String(body.flaskMlUrl).trim()]);
        }
        if (body.slackWebhookUrl !== undefined) {
          await pool.execute(upsertSql, ['slack_webhook_url', String(body.slackWebhookUrl).trim()]);
        }
        if (body.autoBlockEnabled !== undefined) {
          await pool.execute(upsertSql, ['auto_block_enabled', body.autoBlockEnabled ? '1' : '0']);
        }

        const admin = await getAuthenticatedAdmin(req);
        await logAudit(admin ? `${admin.name} (${admin.username})` : 'SOC Settings', 'SETTINGS_UPDATE', 'system_settings', 'Updated detection thresholds & integrations');
        return sendJson(res, 200, { settings: await getSettings() });
      }

      const ruleToggleMatch = pathname.match(/^\/api\/firewall\/rules\/([A-Za-z0-9_-]+)\/toggle$/);
      if (req.method === 'POST' && ruleToggleMatch) {
        const ruleId = ruleToggleMatch[1];
        const disabledRules = await getDisabledRules(pool);
        const nextDisabled = disabledRules.includes(ruleId)
          ? disabledRules.filter((id) => id !== ruleId)
          : [...disabledRules, ruleId];
        await pool.execute(
          'INSERT INTO system_settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)',
          ['disabled_rules', JSON.stringify(nextDisabled)]
        );
        const enabled = !nextDisabled.includes(ruleId);
        await logAudit('Firewall WAF', enabled ? 'RULE_ENABLE' : 'RULE_DISABLE', ruleId, `Firewall rule ${ruleId} ${enabled ? 'enabled' : 'disabled'}`);
        return sendJson(res, 200, { ok: true, ruleId, enabled });
      }

      // Website Gateway & Nginx ingestion
      if (req.method === 'POST' && pathname === '/api/gateway/visit') {
        const body = await readBody(req);
        const result = await evaluateAndPersistVisit(body, req.socket.remoteAddress || '203.0.113.25');
        return sendJson(res, result.httpStatus, result.body);
      }

      if (req.method === 'POST' && pathname === '/api/gateway/ingest-nginx') {
        const body = await readBody(req);
        const rawText = String(body.logText || '').trim();
        if (!rawText) return sendJson(res, 400, { error: 'Raw Nginx access.log text is required' });
        const lines = rawText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        const results = [];
        for (const line of lines) {
          const parsed = parseNginxLine(line);
          if (!parsed) {
            results.push({ raw: line, error: 'Could not parse Nginx Combined log format' });
            continue;
          }
          const evalRes = await evaluateAndPersistVisit(parsed, parsed.ip);
          results.push({
            raw: line,
            parsed,
            verdict: evalRes.body.verdict,
            mlScore: evalRes.body.mlScore,
            threatType: evalRes.body.threatType,
            attackTechnique: evalRes.body.attackTechnique || null,
            tactic: evalRes.body.tactic || null,
            allowed: evalRes.body.allowed,
          });
        }
        return sendJson(res, 200, { processed: results.length, results });
      }

      // Endpoint called directly by n8n workflow after Flask XGBoost scoring
      if (req.method === 'POST' && pathname === '/api/gateway/n8n-event') {
        const body = await readBody(req);
        const settings = await getSettings();
        const ip = String(body.ip || '0.0.0.0').trim();
        const host = String(body.host || settings.targetDomain || 'aerotrail-travel.com').trim();
        const pathVal = String(body.path || '/').trim() || '/';
        const method = String(body.method || 'GET').toUpperCase();
        const userAgent = String(body.userAgent || 'Nginx').trim();
        const mlScore = Number(body.mlScore || 0);
        const threatType = String(body.threatType || 'Valid Visitor').trim();
        const ruleId = String(body.ruleId || 'N8N-SOAR-01').trim();
        const verdict = String(body.verdict || (mlScore > settings.highRiskThreshold ? 'HACKER_BLOCKED' : mlScore >= settings.suspiciousThreshold ? 'CHALLENGE_CAPTCHA' : 'ALLOWED')).trim();
        const tag = body.attackTechnique
          ? { attackTechnique: String(body.attackTechnique).trim(), tactic: String(body.tactic || TECHNIQUE_MAP[body.attackTechnique]?.tactic || 'Reconnaissance').trim() }
          : mapDetectionToAttack({ threatType, ruleId, path: pathVal, userAgent, verdict });
        const nowIso = new Date().toISOString();
        const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

        const [logRes] = await pool.execute(
          `INSERT INTO website_logs (ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at)
           VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?)`,
          [ip, host, pathVal, method, userAgent, mlScore, threatType, tag.attackTechnique, tag.tactic, verdict, nowIso]
        );
        const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);

        let autoBlocked = false;
        if (verdict === 'HACKER_BLOCKED') {
          const [wlRows] = await pool.execute('SELECT * FROM whitelist_ips WHERE ip = ? LIMIT 1', [ip]);
          if (!wlRows[0] && settings.autoBlockEnabled) {
            const [prevRows] = await pool.execute('SELECT id FROM blocked_ips WHERE ip = ? LIMIT 1', [ip]);
            const noteText = `Blocked via n8n (${ruleId}: ${pathVal})`;
            if (prevRows[0]) {
              await pool.execute(
                `UPDATE blocked_ips SET host = ?, path = ?, attack_type = ?, confidence = ?, rule_id = ?, source = 'n8n-auto', status = 'BLOCKED', attack_technique = ?, tactic = ?, notes = ?, blocked_at = ? WHERE id = ?`,
                [host, pathVal, threatType, mlScore, ruleId, tag.attackTechnique, tag.tactic, noteText, timeStr, prevRows[0].id]
              );
            } else {
              await pool.execute(
                `INSERT INTO blocked_ips (ip, host, path, attack_type, country, confidence, rule_id, source, status, attack_technique, tactic, notes, blocked_at)
                 VALUES (?, ?, ?, ?, 'DETECTED', ?, ?, 'n8n-auto', 'BLOCKED', ?, ?, ?, ?)`,
                [ip, host, pathVal, threatType, mlScore, ruleId, tag.attackTechnique, tag.tactic, noteText, timeStr]
              );
            }
            autoBlocked = true;
            await logAudit('n8n-auto', 'AUTO_BLOCK', ip, `${threatType} [${tag.attackTechnique || 'UNMAPPED'}] on ${host}${pathVal} (${mlScore}%)`);
          }
          await pool.execute(
            `INSERT INTO security_alerts (ip, host, path, severity, title, message, acknowledged, created_at)
             VALUES (?, ?, ?, 'High', ?, ?, 0, ?)`,
            [ip, host, pathVal, `${threatType} (n8n)`, `n8n SOAR blocked ${ip} on ${host}${pathVal} (${mlScore}%) [${tag.attackTechnique}].`, nowIso]
          );
        } else if (verdict === 'CHALLENGE_CAPTCHA') {
          await pool.execute(
            `INSERT INTO security_alerts (ip, host, path, severity, title, message, acknowledged, created_at)
             VALUES (?, ?, ?, 'Medium', ?, ?, 0, ?)`,
            [ip, host, pathVal, `Suspicious Activity (${mlScore}%)`, `n8n logged challenge for ${ip} on ${host}${pathVal} [${tag.attackTechnique}].`, nowIso]
          );
        }

        return sendJson(res, 200, { ok: true, autoBlocked, verdict, attackTechnique: tag.attackTechnique, tactic: tag.tactic, log });
      }

      if (req.method === 'GET' && pathname === '/api/gateway/logs') {
        const [logs] = await pool.query('SELECT * FROM website_logs ORDER BY id DESC LIMIT 60');
        const [alerts] = await pool.query('SELECT * FROM security_alerts ORDER BY id DESC LIMIT 30');
        const [[{ c: allowedCount }]] = await pool.query("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'ALLOWED'");
        const [[{ c: suspiciousCount }]] = await pool.query("SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'CHALLENGE_CAPTCHA'");
        const [[{ c: hackerBlockedCount }]] = await pool.query("SELECT COUNT(*) AS c FROM website_logs WHERE verdict IN ('HACKER_BLOCKED', 'IP_ALREADY_BLOCKED')");
        const [[{ c: unreadAlerts }]] = await pool.query('SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0');
        return sendJson(res, 200, {
          logs,
          alerts,
          stats: { allowedCount, suspiciousCount, hackerBlockedCount, unreadAlerts },
        });
      }

      if (req.method === 'POST' && pathname === '/api/gateway/alerts/ack') {
        await pool.query('UPDATE security_alerts SET acknowledged = 1 WHERE acknowledged = 0');
        return sendJson(res, 200, { ok: true });
      }

      // Admin Auth Routes
      if (req.method === 'POST' && pathname === '/api/admin/login') {
        const body = await readBody(req);
        const username = String(body.username || '').trim();
        const password = String(body.password || '');

        if (!username || !password) return sendJson(res, 400, { error: 'Username and password are required' });

        const [rows] = await pool.execute('SELECT * FROM admins WHERE username = ? LIMIT 1', [username]);
        const admin = rows[0];
        if (!admin || !verifyPassword(password, admin.password_hash)) {
          await logAudit(username || 'unknown', 'AUTH_FAILED', 'Admin Panel', 'Invalid username or password');
          return sendJson(res, 401, { error: 'Invalid username or password' });
        }

        const token = crypto.randomBytes(32).toString('hex');
        const now = new Date();
        const expires = new Date(now.getTime() + 12 * 60 * 60 * 1000);
        await pool.execute(
          'INSERT INTO admin_sessions (token, admin_id, expires_at, created_at) VALUES (?, ?, ?, ?)',
          [token, admin.id, expires.toISOString(), now.toISOString()]
        );

        await logAudit(`${admin.name} (${admin.username})`, 'ADMIN_LOGIN', 'Admin Panel', 'Authenticated session opened');
        return sendJson(res, 200, {
          token,
          admin: { id: admin.id, username: admin.username, name: admin.name, role: admin.role },
        });
      }

      if (req.method === 'GET' && pathname === '/api/admin/me') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Not authenticated' });
        return sendJson(res, 200, {
          admin: { id: admin.id, username: admin.username, name: admin.name, role: admin.role },
        });
      }

      if (req.method === 'POST' && pathname === '/api/admin/logout') {
        const admin = await getAuthenticatedAdmin(req);
        if (admin) {
          await pool.execute('DELETE FROM admin_sessions WHERE token = ?', [admin.token]);
          await logAudit(`${admin.name} (${admin.username})`, 'ADMIN_LOGOUT', 'Admin Panel', 'Session locked by admin');
        }
        return sendJson(res, 200, { ok: true });
      }

      if (req.method === 'PATCH' && pathname === '/api/admin/profile') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin authentication required' });

        const body = await readBody(req);
        const nextName = String(body.name || admin.name).trim();
        const nextPassword = body.newPassword ? String(body.newPassword) : '';
        if (!nextName) return sendJson(res, 400, { error: 'Admin name cannot be empty' });

        if (nextPassword) {
          if (nextPassword.length < 6) return sendJson(res, 400, { error: 'New password must be at least 6 characters' });
          await pool.execute('UPDATE admins SET name = ?, password_hash = ? WHERE id = ?', [nextName, hashPassword(nextPassword), admin.id]);
          await logAudit(`${nextName} (${admin.username})`, 'PROFILE_UPDATE', admin.username, 'Updated admin name & password');
        } else {
          await pool.execute('UPDATE admins SET name = ? WHERE id = ?', [nextName, admin.id]);
          await logAudit(`${nextName} (${admin.username})`, 'PROFILE_UPDATE', admin.username, 'Updated admin display name');
        }

        return sendJson(res, 200, {
          admin: { id: admin.id, username: admin.username, name: nextName, role: admin.role },
        });
      }

      if (req.method === 'GET' && pathname === '/api/admin/backup') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin authentication required' });

        const [blocked_ips] = await pool.query('SELECT * FROM blocked_ips ORDER BY id DESC');
        const [whitelist_ips] = await pool.query('SELECT * FROM whitelist_ips ORDER BY id DESC');
        const [website_logs] = await pool.query('SELECT * FROM website_logs ORDER BY id DESC');
        const [security_alerts] = await pool.query('SELECT * FROM security_alerts ORDER BY id DESC');
        const [admin_audit_logs] = await pool.query('SELECT * FROM admin_audit_logs ORDER BY id DESC');

        const snapshot = {
          exportedAt: new Date().toISOString(),
          exportedBy: `${admin.name} (${admin.username})`,
          databaseEngine: 'MySQL 8.0 (aegisflow)',
          settings: await getSettings(),
          blocked_ips,
          whitelist_ips,
          website_logs,
          security_alerts,
          admin_audit_logs,
        };
        await logAudit(`${admin.name} (${admin.username})`, 'DB_BACKUP', 'MySQL (aegisflow)', 'Exported full MySQL Threat DB snapshot');
        return sendJson(res, 200, snapshot);
      }

      if (req.method === 'POST' && pathname === '/api/admin/reset-logs') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin authentication required' });

        await pool.query('DELETE FROM blocked_ips');
        await pool.query('DELETE FROM website_logs');
        await pool.query('DELETE FROM security_alerts');
        await logAudit(`${admin.name} (${admin.username})`, 'RESET_LOGS', 'MySQL (aegisflow)', 'Cleared test logs and blocklist to 0');
        return sendJson(res, 200, { ok: true });
      }

      // Blocked IPs CRUD
      if (req.method === 'GET' && pathname === '/api/blocked-ips') {
        const [rows] = await pool.query('SELECT * FROM blocked_ips ORDER BY id DESC');
        return sendJson(res, 200, { items: rows.map(formatRow) });
      }

      if (req.method === 'POST' && pathname === '/api/blocked-ips') {
        const body = await readBody(req);
        const source = String(body.source || 'admin-manual').trim();
        const admin = await getAuthenticatedAdmin(req);
        if (source !== 'n8n-auto' && !admin) return sendJson(res, 401, { error: 'Admin login required for manual IP blocking' });

        const ip = String(body.ip || '').trim();
        if (!ip) return sendJson(res, 400, { error: 'IP address is required' });

        const [wlRows] = await pool.execute('SELECT * FROM whitelist_ips WHERE ip = ? LIMIT 1', [ip]);
        const whitelisted = wlRows[0];
        if (whitelisted) {
          return sendJson(res, 409, { error: `IP ${ip} is protected in Trusted Whitelist (${whitelisted.label})` });
        }

        const host = String(body.host || 'aerotrail-travel.com').trim();
        const pathVal = String(body.path || '').trim();
        const attackType = String(body.type || body.attack_type || 'Manual Block').trim();
        const country = String(body.country || 'UNKNOWN').trim();
        const confidence = Number(body.confidence || 99);
        const ruleId = String(body.rule || 'ADMIN-WAF-01').trim();
        const notes = String(body.notes || '').trim();
        const timeStr = body.time || new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const tag = body.attackTechnique
          ? { attackTechnique: String(body.attackTechnique).trim(), tactic: String(body.tactic || TECHNIQUE_MAP[body.attackTechnique]?.tactic || 'Initial Access').trim() }
          : mapDetectionToAttack({ threatType: attackType, ruleId, path: pathVal });

        const [prevRows] = await pool.execute('SELECT * FROM blocked_ips WHERE ip = ? LIMIT 1', [ip]);
        const existing = prevRows[0];
        let saved;
        if (existing) {
          await pool.execute(
            `UPDATE blocked_ips
             SET host = ?, path = ?, attack_type = ?, country = ?, confidence = ?, rule_id = ?, source = ?, status = 'BLOCKED', attack_technique = ?, tactic = ?, notes = ?, blocked_at = ?
             WHERE id = ?`,
            [host, pathVal, attackType, country, confidence, ruleId, source, tag.attackTechnique, tag.tactic, notes, timeStr, existing.id]
          );
          const [[row]] = await pool.execute('SELECT * FROM blocked_ips WHERE id = ?', [existing.id]);
          saved = row;
        } else {
          const [result] = await pool.execute(
            `INSERT INTO blocked_ips (ip, host, path, attack_type, country, confidence, rule_id, source, status, attack_technique, tactic, notes, blocked_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'BLOCKED', ?, ?, ?, ?)`,
            [ip, host, pathVal, attackType, country, confidence, ruleId, source, tag.attackTechnique, tag.tactic, notes, timeStr]
          );
          const [[row]] = await pool.execute('SELECT * FROM blocked_ips WHERE id = ?', [result.insertId]);
          saved = row;
        }

        const actorLabel = source === 'n8n-auto' ? 'n8n-auto' : `${admin.name} (${admin.username})`;
        await logAudit(actorLabel, 'BLOCK_IP', ip, `${attackType} [${tag.attackTechnique || 'UNMAPPED'}] on ${host}${pathVal} (${ruleId})`);
        return sendJson(res, 201, { item: formatRow(saved) });
      }

      const patchMatch = pathname.match(/^\/api\/blocked-ips\/(\d+)$/);
      if (req.method === 'PATCH' && patchMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const id = Number(patchMatch[1]);
        const [rows] = await pool.execute('SELECT * FROM blocked_ips WHERE id = ? LIMIT 1', [id]);
        const existing = rows[0];
        if (!existing) return sendJson(res, 404, { error: 'Record not found' });

        const body = await readBody(req);
        const nextStatus = body.status || (existing.status === 'BLOCKED' ? 'UNBLOCKED' : 'BLOCKED');
        const nextNotes = body.notes !== undefined ? String(body.notes) : existing.notes;

        await pool.execute('UPDATE blocked_ips SET status = ?, notes = ? WHERE id = ?', [nextStatus, nextNotes, id]);
        const [[updated]] = await pool.execute('SELECT * FROM blocked_ips WHERE id = ?', [id]);
        await logAudit(
          `${admin.name} (${admin.username})`,
          nextStatus === 'BLOCKED' ? 'REBLOCK_IP' : 'UNBLOCK_IP',
          existing.ip,
          `Status changed to ${nextStatus}`
        );
        return sendJson(res, 200, { item: formatRow(updated) });
      }

      if (req.method === 'DELETE' && patchMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const id = Number(patchMatch[1]);
        const [rows] = await pool.execute('SELECT * FROM blocked_ips WHERE id = ? LIMIT 1', [id]);
        const existing = rows[0];
        if (!existing) return sendJson(res, 404, { error: 'Record not found' });

        await pool.execute('DELETE FROM blocked_ips WHERE id = ?', [id]);
        await logAudit(`${admin.name} (${admin.username})`, 'DELETE_RECORD', existing.ip, 'Removed from MySQL blocklist');
        return sendJson(res, 200, { deleted: true, id });
      }

      // Whitelist routes
      if (req.method === 'GET' && pathname === '/api/whitelist') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });
        const [items] = await pool.query('SELECT * FROM whitelist_ips ORDER BY id DESC');
        return sendJson(res, 200, { items });
      }

      if (req.method === 'POST' && pathname === '/api/whitelist') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const body = await readBody(req);
        const ip = String(body.ip || '').trim();
        const label = String(body.label || 'Trusted IP').trim();
        if (!ip) return sendJson(res, 400, { error: 'IP or CIDR is required' });

        const [prev] = await pool.execute('SELECT * FROM whitelist_ips WHERE ip = ? LIMIT 1', [ip]);
        if (prev[0]) return sendJson(res, 409, { error: 'IP already whitelisted' });

        const actor = `${admin.name} (${admin.username})`;
        const [resInsert] = await pool.execute(
          'INSERT INTO whitelist_ips (ip, label, added_by, created_at) VALUES (?, ?, ?, ?)',
          [ip, label, actor, new Date().toISOString()]
        );
        await pool.execute("UPDATE blocked_ips SET status = 'UNBLOCKED' WHERE ip = ?", [ip]);
        const [[item]] = await pool.execute('SELECT * FROM whitelist_ips WHERE id = ?', [resInsert.insertId]);
        await logAudit(actor, 'WHITELIST_ADD', ip, label);
        return sendJson(res, 201, { item });
      }

      const wlDeleteMatch = pathname.match(/^\/api\/whitelist\/(\d+)$/);
      if (req.method === 'DELETE' && wlDeleteMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const id = Number(wlDeleteMatch[1]);
        const [rows] = await pool.execute('SELECT * FROM whitelist_ips WHERE id = ? LIMIT 1', [id]);
        const existing = rows[0];
        if (!existing) return sendJson(res, 404, { error: 'Whitelist entry not found' });

        await pool.execute('DELETE FROM whitelist_ips WHERE id = ?', [id]);
        await logAudit(`${admin.name} (${admin.username})`, 'WHITELIST_REMOVE', existing.ip, existing.label);
        return sendJson(res, 200, { deleted: true, id });
      }

      if (req.method === 'GET' && pathname === '/api/audit-logs') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });
        const [items] = await pool.query('SELECT * FROM admin_audit_logs ORDER BY id DESC LIMIT 50');
        return sendJson(res, 200, { items });
      }

      if (req.method === 'POST' && pathname === '/api/soc-chat') {
        const body = await readBody(req);
        const msg = String(body.message || '').trim();
        if (!msg) return sendJson(res, 400, { error: 'Message is required' });
        return sendJson(res, 200, await askSocAssistant(msg, pool, readModelMetrics()));
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      sendJson(res, 500, { error: err.message || 'Internal Server Error' });
    }
  });

  server.listen(PORT, () => {
    console.log(`AegisFlow MySQL API listening on http://localhost:${PORT} (MySQL 8.0 database: aegisflow)`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start AegisFlow MySQL API:', err);
  process.exit(1);
});
