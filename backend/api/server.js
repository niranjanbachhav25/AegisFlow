import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { initDb, getPool, hashPassword, verifyPassword, generateSiteApiKey, normalizeDomain } from './db.js';
import { analyzeRequest, parseNginxLine } from './detector.js';
import { buildAttackMatrix, mapDetectionToAttack, TECHNIQUE_MAP } from './mitreAttack.js';
import { askSocAssistant } from './socChat.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const METRICS_FILE = path.resolve(__dirname, '..', 'ml_service', 'model_metrics.json');
const ML_SERVICE_DIR = path.resolve(__dirname, '..', 'ml_service');
const PORT = Number(process.env.API_PORT || 4000);

function getFlaskBaseUrl(flaskMlUrl = 'http://localhost:5000/predict') {
  return String(flaskMlUrl || 'http://localhost:5000/predict')
    .replace('://localhost', '://127.0.0.1')
    .replace(/\/predict\/?$/, '');
}

async function syncFlaskModel(flaskBaseUrl, role, filePath = '') {
  try {
    const res = await fetch(`${flaskBaseUrl}/models/switch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role, model_path: filePath }),
      signal: AbortSignal.timeout(1500),
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, ...data };
  } catch {
    return { ok: false, offline: true };
  }
}

async function fetchFlaskModels(flaskBaseUrl) {
  try {
    const res = await fetch(`${flaskBaseUrl}/models`, {
      signal: AbortSignal.timeout(600),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

function formatModelRow(r) {
  const rel = String(r.file_path || '').replace(/\\/g, '/');
  const abs = rel ? path.resolve(ML_SERVICE_DIR, rel) : '';
  const fileExists = Boolean(abs && abs.startsWith(ML_SERVICE_DIR) && fs.existsSync(abs));
  const fileSizeKb = fileExists ? Number((fs.statSync(abs).size / 1024).toFixed(1)) : null;
  return {
    id: r.id,
    version: r.version,
    name: r.name,
    algorithm: r.algorithm,
    filePath: rel,
    fileExists,
    fileSizeKb,
    dataset: r.dataset || 'CSE-CIC-IDS2018 (Parquet)',
    status: r.status,
    isActive: Boolean(r.is_active),
    isShadow: Boolean(r.is_shadow),
    accuracyPct: Number(r.accuracy_pct || 0),
    precisionPct: Number(r.precision_pct || 0),
    recallPct: Number(r.recall_pct || 0),
    f1Pct: Number(r.f1_pct || 0),
    falsePositiveRatePct: Number(r.false_positive_rate_pct || 0),
    avgLatencyMs: Number(Number(r.avg_latency_ms || 0).toFixed(2)),
    predictionsCount: Number(r.predictions_count || 0),
    trainingSeconds: Number(r.training_seconds || 0),
    notes: r.notes || '',
    createdAt: r.created_at,
    activatedAt: r.activated_at || null,
  };
}

async function syncModelsFromDbToFlask() {
  try {
    const pool = getPool();
    const settings = await getSettings(null);
    const baseUrl = getFlaskBaseUrl(settings.flaskMlUrl);
    const [[activeRow]] = await pool.query('SELECT * FROM ml_models WHERE is_active = 1 LIMIT 1');
    const [[shadowRow]] = await pool.query('SELECT * FROM ml_models WHERE is_shadow = 1 LIMIT 1');
    if (activeRow) await syncFlaskModel(baseUrl, 'active', activeRow.file_path);
    if (shadowRow) await syncFlaskModel(baseUrl, 'shadow', shadowRow.file_path);
    else await syncFlaskModel(baseUrl, 'clear_shadow');
  } catch {
    // non-fatal if Flask isn't up yet
  }
}

async function recordModelTelemetry({ siteId = null, ip, pathVal, analysis }) {
  try {
    const pool = getPool();
    const [[activeModel]] = await pool.query('SELECT * FROM ml_models WHERE is_active = 1 LIMIT 1');
    if (!activeModel) return;

    const activeLat = typeof analysis.latencyMs === 'number' ? analysis.latencyMs : null;
    if (activeLat !== null) {
      const prevCount = Number(activeModel.predictions_count || 0);
      const prevAvg = Number(activeModel.avg_latency_ms || 0);
      const nextCount = prevCount + 1;
      const nextAvg = prevCount === 0 ? activeLat : Number((((prevAvg * prevCount) + activeLat) / nextCount).toFixed(3));
      await pool.execute(
        'UPDATE ml_models SET avg_latency_ms = ?, predictions_count = ? WHERE id = ?',
        [nextAvg, nextCount, activeModel.id]
      );
    }

    const shadow = analysis.shadow;
    if (shadow && shadow.file) {
      const [[shadowModel]] = await pool.execute(
        'SELECT * FROM ml_models WHERE is_shadow = 1 OR file_path = ? ORDER BY is_shadow DESC LIMIT 1',
        [shadow.file]
      );
      if (shadowModel && shadowModel.id !== activeModel.id) {
        const sLat = typeof shadow.latency_ms === 'number' ? shadow.latency_ms : 0;
        const sPrevCount = Number(shadowModel.predictions_count || 0);
        const sPrevAvg = Number(shadowModel.avg_latency_ms || 0);
        const sNextCount = sPrevCount + 1;
        const sNextAvg = sPrevCount === 0 ? sLat : Number((((sPrevAvg * sPrevCount) + sLat) / sNextCount).toFixed(3));
        await pool.execute(
          'UPDATE ml_models SET avg_latency_ms = ?, predictions_count = ? WHERE id = ?',
          [sNextAvg, sNextCount, shadowModel.id]
        );

        await pool.execute(
          `INSERT INTO ml_shadow_comparisons (
             site_id, ip, path,
             active_model_id, active_version, active_score, active_label, active_latency_ms,
             shadow_model_id, shadow_version, shadow_score, shadow_label, shadow_latency_ms,
             score_delta, agreed, ground_truth_verdict, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            siteId,
            ip,
            pathVal,
            activeModel.id,
            activeModel.version,
            analysis.score,
            analysis.threatType,
            activeLat ?? 0,
            shadowModel.id,
            shadowModel.version,
            Number(shadow.threat_score ?? 0),
            String(shadow.label || 'Unknown'),
            sLat,
            Number(shadow.score_delta ?? (Number(shadow.threat_score ?? 0) - analysis.score)),
            shadow.agreed ? 1 : 0,
            analysis.score > 80 ? 'HACKER_BLOCKED' : analysis.score >= 20 ? 'CHALLENGE_CAPTCHA' : 'ALLOWED',
            new Date().toISOString(),
          ]
        );
      }
    }
  } catch {
    // telemetry write should never interrupt request gating
  }
}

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

async function getDisabledRules(pool, siteId = null) {
  try {
    let raw = null;
    if (siteId) {
      const [rows] = await pool.execute(
        "SELECT setting_value FROM site_settings WHERE site_id = ? AND setting_key = 'disabled_rules' LIMIT 1",
        [siteId]
      );
      raw = rows[0]?.setting_value;
    }
    if (!raw) {
      const [rows] = await pool.execute(
        "SELECT setting_value FROM system_settings WHERE setting_key = 'disabled_rules' LIMIT 1"
      );
      raw = rows[0]?.setting_value;
    }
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
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Site-Id, X-Site-Key',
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

function formatRow(r, siteMap = null) {
  const siteInfo = siteMap && r.site_id ? siteMap.get(r.site_id) : null;
  return {
    id: r.id,
    siteId: r.site_id || null,
    siteName: siteInfo?.name || r.site_name || null,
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

function maskApiKey(key) {
  if (!key) return '';
  if (key.length <= 14) return key;
  return `${key.slice(0, 12)}••••${key.slice(-4)}`;
}

async function getPrimarySite() {
  const pool = getPool();
  const [rows] = await pool.query(
    "SELECT * FROM sites ORDER BY (domain = 'aerotrail-travel.com') DESC, id ASC LIMIT 1"
  );
  return rows[0] || null;
}

async function getSiteById(id) {
  const pool = getPool();
  const [rows] = await pool.execute('SELECT * FROM sites WHERE id = ? LIMIT 1', [Number(id)]);
  return rows[0] || null;
}

async function getSiteMap() {
  const pool = getPool();
  const [rows] = await pool.query('SELECT * FROM sites ORDER BY id ASC');
  return new Map(rows.map((s) => [s.id, s]));
}

async function resolveSiteFilter(url, req) {
  const raw =
    url.searchParams.get('siteId') ||
    req.headers['x-site-id'] ||
    '';
  const cleaned = String(raw).trim().toLowerCase();
  if (!cleaned || cleaned === 'all') return null;

  const pool = getPool();
  if (/^\d+$/.test(cleaned)) {
    const [rows] = await pool.execute('SELECT * FROM sites WHERE id = ? LIMIT 1', [Number(cleaned)]);
    return rows[0] || null;
  }
  const domain = normalizeDomain(cleaned);
  const [rows] = await pool.execute('SELECT * FROM sites WHERE LOWER(domain) = ? LIMIT 1', [domain]);
  return rows[0] || null;
}

async function resolveSiteForIngest(input = {}, req = null) {
  const pool = getPool();
  const keyHeader = req?.headers?.['x-site-key'];
  const apiKey = String(input.siteKey || input.apiKey || keyHeader || '').trim();
  if (apiKey) {
    const [rows] = await pool.execute('SELECT * FROM sites WHERE api_key = ? LIMIT 1', [apiKey]);
    if (rows[0]) return rows[0];
  }

  const rawId = input.siteId ?? req?.headers?.['x-site-id'];
  if (rawId !== undefined && rawId !== null && String(rawId).trim() !== '' && String(rawId).toLowerCase() !== 'all') {
    const [rows] = await pool.execute('SELECT * FROM sites WHERE id = ? LIMIT 1', [Number(rawId)]);
    if (rows[0]) return rows[0];
  }

  const hostDomain = normalizeDomain(input.host || '');
  if (hostDomain) {
    const [rows] = await pool.execute('SELECT * FROM sites WHERE LOWER(domain) = ? LIMIT 1', [hostDomain]);
    if (rows[0]) return rows[0];
  }

  return getPrimarySite();
}

async function ensureSiteSettings(siteId, overrides = {}) {
  const pool = getPool();
  const globalCfg = await getSettings(null);
  const defaults = {
    suspicious_threshold: String(overrides.suspiciousThreshold ?? globalCfg.suspiciousThreshold ?? 20),
    high_risk_threshold: String(overrides.highRiskThreshold ?? globalCfg.highRiskThreshold ?? 80),
    flask_ml_url: String(overrides.flaskMlUrl ?? globalCfg.flaskMlUrl ?? 'http://localhost:5000/predict'),
    slack_webhook_url: String(overrides.slackWebhookUrl ?? ''),
    auto_block_enabled: overrides.autoBlockEnabled === undefined ? '1' : overrides.autoBlockEnabled ? '1' : '0',
    disabled_rules: '[]',
  };
  for (const [k, v] of Object.entries(defaults)) {
    await pool.execute(
      'INSERT IGNORE INTO site_settings (site_id, setting_key, setting_value) VALUES (?, ?, ?)',
      [siteId, k, v]
    );
  }
}

async function upsertSiteSetting(siteId, key, value) {
  const pool = getPool();
  if (siteId) {
    await pool.execute(
      'INSERT INTO site_settings (site_id, setting_key, setting_value) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)',
      [siteId, key, value]
    );
  } else {
    await pool.execute(
      'INSERT INTO system_settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)',
      [key, value]
    );
  }
}

async function logAudit(actor, action, target, details = '', siteId = null) {
  const pool = getPool();
  let resolvedSiteId = siteId;
  if (!resolvedSiteId) {
    const primary = await getPrimarySite();
    resolvedSiteId = primary?.id || null;
  }
  await pool.execute(
    'INSERT INTO admin_audit_logs (site_id, actor, action, target, details, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    [resolvedSiteId, actor, action, target, details, new Date().toISOString()]
  );
}

async function getSettings(siteId = null) {
  const pool = getPool();
  const [globalRows] = await pool.query('SELECT setting_key, setting_value FROM system_settings');
  const map = {};
  for (const r of globalRows) map[r.setting_key] = r.setting_value;

  let site = null;
  if (siteId) {
    site = await getSiteById(siteId);
    const [siteRows] = await pool.execute(
      'SELECT setting_key, setting_value FROM site_settings WHERE site_id = ?',
      [siteId]
    );
    for (const r of siteRows) map[r.setting_key] = r.setting_value;
  }

  return {
    siteId: site ? site.id : null,
    scope: site ? 'site' : 'global',
    targetDomain: site ? site.domain : (map.target_domain || 'aerotrail-travel.com'),
    siteName: site ? site.name : 'All Sites (Global Defaults)',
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

function matchCustomRule(rule, requestData) {
  const conditions = typeof rule.conditions_json === 'string'
    ? JSON.parse(rule.conditions_json)
    : rule.conditions_json;

  const checks = conditions.map((condition) => {
    const actual = String(requestData[condition.field] ?? '').toLowerCase();
    const expected = String(condition.value ?? '').toLowerCase();

    switch (condition.operator) {
      case 'equals': return actual === expected;
      case 'contains': return actual.includes(expected);
      case 'startsWith': return actual.startsWith(expected);
      case 'endsWith': return actual.endsWith(expected);
      default: return false;
    }
  });

  return rule.logic === 'OR'
    ? checks.some(Boolean)
    : checks.every(Boolean);
}

async function getMatchedCustomRules(siteId, requestData) {
  const pool = getPool();
  const [rules] = await pool.execute(
    `SELECT * FROM custom_firewall_rules
     WHERE enabled = 1 AND (site_id = ? OR site_id IS NULL)
     ORDER BY priority ASC`,
    [siteId]
  );

  const matched = rules.filter(rule => matchCustomRule(rule, requestData));

  for (const rule of matched) {
    await pool.execute(
      'UPDATE custom_firewall_rules SET hits = hits + 1 WHERE id = ?',
      [rule.id]
    );
  }

  return matched;
}

async function evaluateAndPersistVisit(input, fallbackIp = '203.0.113.25', req = null) {
  const pool = getPool();
  const site = await resolveSiteForIngest(input, req);
  const siteId = site?.id || null;
  const settings = await getSettings(siteId);
  const ip = String(input.ip || fallbackIp).trim();
  const host = String(site?.domain || input.host || settings.targetDomain || 'aerotrail-travel.com').trim();
  const pathVal = String(input.path || '/').trim() || '/';
  const method = String(input.method || 'GET').toUpperCase();
  const userAgent = String(input.userAgent || 'Mozilla/5.0 Chrome/131').trim();
  const payload = String(input.payload || '').trim();
  const failedAttempts = Number(input.failedAttempts || 0);
  const statusCode = Number(input.statusCode || 200);
  const nowIso = new Date().toISOString();
  const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  // 1. Check if IP is already blocked in MySQL for THIS site
  const [blockedRows] = siteId
    ? await pool.execute(
        "SELECT * FROM blocked_ips WHERE site_id = ? AND ip = ? AND status = 'BLOCKED' LIMIT 1",
        [siteId, ip]
      )
    : await pool.execute(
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
      `INSERT INTO website_logs (site_id, ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'IP_ALREADY_BLOCKED', ?)`,
      [siteId, ip, host, pathVal, method, userAgent, payload, 99, existingBlock.attack_type, existingTag.attackTechnique, existingTag.tactic, nowIso]
    );
    const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);
    return {
      httpStatus: 403,
      body: {
        allowed: false,
        alreadyBlocked: true,
        siteId,
        host,
        verdict: 'IP_ALREADY_BLOCKED',
        mlScore: 99,
        threatType: existingBlock.attack_type,
        attackTechnique: existingTag.attackTechnique,
        techniqueName: existingTag.techniqueName,
        tactic: existingTag.tactic,
        ruleId: existingBlock.rule_id,
        engine: 'MySQL Firewall Cache',
        message: `Access Denied: IP ${ip} is already blocked on ${host} in MySQL firewall.`,
        log,
      },
    };
  }

 const matchedRules = await getMatchedCustomRules(siteId, {
    ip, host, path: pathVal, method, userAgent, payload, statusCode,
  });

  const ruleContext = matchedRules.map(rule => ({
    id: rule.id,
    name: rule.name,
    action: rule.action,
    priority: rule.priority,
  }));

  // 2. Score via Flask ML API (.pkl) or simple rules
  const analysis = await analyzeRequest(
    { ip, host, path: pathVal, method, userAgent, payload, failedAttempts, statusCode },
    settings.flaskMlUrl
  );

  // Record active model latency & silent shadow-mode A/B comparison in MySQL
  await recordModelTelemetry({ siteId, ip, pathVal, analysis });

  // 3. 3-Tier Graduated Response using THIS site's thresholds
  if (analysis.score > settings.highRiskThreshold) {
    const tag = analysis.attackTechnique
      ? { attackTechnique: analysis.attackTechnique, techniqueName: analysis.techniqueName, tactic: analysis.tactic }
      : mapDetectionToAttack({ threatType: analysis.threatType, ruleId: analysis.ruleId, path: pathVal, payload, userAgent, verdict: 'HACKER_BLOCKED' });

        const [logRes] = await pool.execute(
      `INSERT INTO website_logs (site_id, ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, custom_rule_id, custom_rule_action, verdict, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'HACKER_BLOCKED', ?)`,
      [siteId, ip, host, pathVal, method, userAgent, payload, analysis.score, analysis.threatType, tag.attackTechnique, tag.tactic, matchedRules[0]?.id ?? null, matchedRules[0]?.action ?? null, nowIso]
    );
    const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);

    const [wlRows] = siteId
      ? await pool.execute('SELECT * FROM whitelist_ips WHERE site_id = ? AND ip = ? LIMIT 1', [siteId, ip])
      : await pool.execute('SELECT * FROM whitelist_ips WHERE ip = ? LIMIT 1', [ip]);
    const whitelisted = wlRows[0];
    let autoBlocked = false;

    if (!whitelisted && settings.autoBlockEnabled) {
      const [prevRows] = siteId
        ? await pool.execute('SELECT * FROM blocked_ips WHERE site_id = ? AND ip = ? LIMIT 1', [siteId, ip])
        : await pool.execute('SELECT * FROM blocked_ips WHERE ip = ? LIMIT 1', [ip]);
      const prev = prevRows[0];
      const noteText = `Auto-blocked on ${host} (${analysis.engine}: ${payload || pathVal})`;
      if (prev) {
        await pool.execute(
          `UPDATE blocked_ips
           SET host = ?, path = ?, attack_type = ?, confidence = ?, rule_id = ?, source = 'n8n-auto', status = 'BLOCKED', attack_technique = ?, tactic = ?, notes = ?, blocked_at = ?
           WHERE id = ?`,
          [host, pathVal, analysis.threatType, analysis.score, analysis.ruleId, tag.attackTechnique, tag.tactic, noteText, timeStr, prev.id]
        );
      } else {
        await pool.execute(
          `INSERT INTO blocked_ips (site_id, ip, host, path, attack_type, country, confidence, rule_id, source, status, attack_technique, tactic, notes, blocked_at)
           VALUES (?, ?, ?, ?, ?, 'DETECTED', ?, ?, 'n8n-auto', 'BLOCKED', ?, ?, ?, ?)`,
          [siteId, ip, host, pathVal, analysis.threatType, analysis.score, analysis.ruleId, tag.attackTechnique, tag.tactic, noteText, timeStr]
        );
      }
      autoBlocked = true;
      await logAudit('n8n-auto', 'AUTO_BLOCK', ip, `${analysis.threatType} [${tag.attackTechnique || 'UNMAPPED'}] on ${host}${pathVal} (${analysis.score}%)`, siteId);
    }

    const alertTitle = `${analysis.threatType} Detected`;
    const alertMsg = autoBlocked
      ? `SECURITY ALERT: Hacker attempt from ${ip} on ${host}${pathVal} scored ${analysis.score}% (> ${settings.highRiskThreshold}%) [${tag.attackTechnique} • ${tag.tactic}] and IP was auto-blocked in MySQL.`
      : `SECURITY ALERT: High-risk request from ${ip} on ${host} [${tag.attackTechnique} • ${tag.tactic}] was blocked (${whitelisted ? 'Whitelisted IP' : 'Auto-block disabled'}).`;

    const [alertRes] = await pool.execute(
      `INSERT INTO security_alerts (site_id, ip, host, path, severity, title, message, acknowledged, created_at)
       VALUES (?, ?, ?, ?, 'High', ?, ?, 0, ?)`,
      [siteId, ip, host, pathVal, alertTitle, alertMsg, nowIso]
    );
    const [[alert]] = await pool.execute('SELECT * FROM security_alerts WHERE id = ?', [alertRes.insertId]);

    notifySlackIfConfigured(settings, alert);

    return {
      httpStatus: 403,
      body: {
        allowed: false,
        autoBlocked,
        siteId,
        host,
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
    `INSERT INTO website_logs (site_id, ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, custom_rule_id, custom_rule_action, verdict, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Valid Visitor', NULL, NULL, ?, ?, 'ALLOWED', ?)`,
    [siteId, ip, host, pathVal, method, userAgent, payload, analysis.score, matchedRules[0]?.id ?? null, matchedRules[0]?.action ?? null, nowIso]
  );

    const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);

    const [alertRes] = await pool.execute(
      `INSERT INTO security_alerts (site_id, ip, host, path, severity, title, message, acknowledged, created_at)
       VALUES (?, ?, ?, ?, 'Medium', ?, ?, 0, ?)`,
      [
        siteId,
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
        siteId,
        host,
        verdict: 'CHALLENGE_CAPTCHA',
        mlScore: analysis.score,
        threatType: analysis.threatType,
        attackTechnique: tag.attackTechnique,
        techniqueName: tag.techniqueName,
        tactic: tag.tactic,
        ruleId: analysis.ruleId,
        engine: analysis.engine,
        message: `Suspicious Traffic (${analysis.score}%): CAPTCHA verification required for ${ip} on ${host} [${tag.attackTechnique}] (Graduated Response — no permanent IP ban).`,
        alert,
        log,
      },
    };
  }

  const [logRes] = await pool.execute(
    `INSERT INTO website_logs (site_id, ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, custom_rule_id, custom_rule_action, verdict, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Valid Visitor', NULL, NULL, ?, ?, 'ALLOWED', ?)`,
    [siteId, ip, host, pathVal, method, userAgent, payload, analysis.score, matchedRules[0]?.id ?? null, matchedRules[0]?.action ?? null, nowIso]
  );

  const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);

  return {
    httpStatus: 200,
    body: {
      allowed: true,
      siteId,
      host,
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
  syncModelsFromDbToFlask();

  const server = http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') return sendJson(res, 204, {});

    const url = new URL(req.url || '/', `http://localhost:${PORT}`);
    const pathname = url.pathname;

    try {
      // Resolve optional tenant/site scope for read & analytics routes (?siteId=1 | all)
      const scopedSite = await resolveSiteFilter(url, req);
      const scopedSiteId = scopedSite?.id || null;

      // Multi-Tenant Sites CRUD
      if (req.method === 'GET' && pathname === '/api/sites') {
        const admin = await getAuthenticatedAdmin(req);
        const [siteRows] = await pool.query('SELECT * FROM sites ORDER BY id ASC');
        const oneMinAgo = new Date(Date.now() - 60_000).toISOString();

        const [blockStats] = await pool.query(
          "SELECT site_id, COUNT(*) AS c FROM blocked_ips WHERE status = 'BLOCKED' GROUP BY site_id"
        );
        const [logStats] = await pool.query(
          `SELECT site_id,
                  COUNT(*) AS total,
                  SUM(CASE WHEN verdict = 'ALLOWED' THEN 1 ELSE 0 END) AS allowed_c,
                  SUM(CASE WHEN verdict = 'CHALLENGE_CAPTCHA' THEN 1 ELSE 0 END) AS challenge_c,
                  SUM(CASE WHEN verdict IN ('HACKER_BLOCKED', 'IP_ALREADY_BLOCKED') THEN 1 ELSE 0 END) AS blocked_c,
                  SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS rpm
           FROM website_logs
           GROUP BY site_id`,
          [oneMinAgo]
        );
        const [alertStats] = await pool.query(
          'SELECT site_id, COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0 GROUP BY site_id'
        );
        const [wlStats] = await pool.query(
          'SELECT site_id, COUNT(*) AS c FROM whitelist_ips GROUP BY site_id'
        );
        const [siteSettingsRows] = await pool.query('SELECT site_id, setting_key, setting_value FROM site_settings');

        const blockMap = new Map(blockStats.map((r) => [r.site_id, Number(r.c || 0)]));
        const logMap = new Map(logStats.map((r) => [r.site_id, r]));
        const alertMap = new Map(alertStats.map((r) => [r.site_id, Number(r.c || 0)]));
        const wlMap = new Map(wlStats.map((r) => [r.site_id, Number(r.c || 0)]));
        const cfgMap = new Map();
        for (const r of siteSettingsRows) {
          if (!cfgMap.has(r.site_id)) cfgMap.set(r.site_id, {});
          cfgMap.get(r.site_id)[r.setting_key] = r.setting_value;
        }

        const items = siteRows.map((s) => {
          const lm = logMap.get(s.id) || {};
          const cfg = cfgMap.get(s.id) || {};
          return {
            id: s.id,
            domain: s.domain,
            name: s.name,
            environment: s.environment,
            description: s.description || '',
            status: s.status,
            apiKey: admin ? s.api_key : maskApiKey(s.api_key),
            apiKeyMasked: !admin,
            createdAt: s.created_at,
            stats: {
              blockedCount: blockMap.get(s.id) || 0,
              totalLogs: Number(lm.total || 0),
              allowedLogs: Number(lm.allowed_c || 0),
              suspiciousLogs: Number(lm.challenge_c || 0),
              blockedLogs: Number(lm.blocked_c || 0),
              requestsPerMin: Number(lm.rpm || 0),
              unreadAlerts: alertMap.get(s.id) || 0,
              whitelistCount: wlMap.get(s.id) || 0,
            },
            settings: {
              suspiciousThreshold: Number(cfg.suspicious_threshold ?? 20),
              highRiskThreshold: Number(cfg.high_risk_threshold ?? 80),
              autoBlockEnabled: cfg.auto_block_enabled !== '0',
            },
          };
        });
        return sendJson(res, 200, { items });
      }

      if (req.method === 'POST' && pathname === '/api/sites') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required to add a new site' });

        const body = await readBody(req);
        const domain = normalizeDomain(body.domain);
        const name = String(body.name || domain).trim();
        const environment = String(body.environment || 'production').trim().toLowerCase();
        const description = String(body.description || '').trim();
        const status = body.status === 'paused' ? 'paused' : 'active';

        if (!domain || !domain.includes('.')) {
          return sendJson(res, 400, { error: 'A valid domain is required (e.g. aerotrail-travel.com, novashop-demo.com)' });
        }
        const [[existing]] = await pool.execute('SELECT id FROM sites WHERE LOWER(domain) = ? LIMIT 1', [domain]);
        if (existing) {
          return sendJson(res, 409, { error: `Site domain "${domain}" already exists` });
        }

        const apiKey = generateSiteApiKey();
        const nowIso = new Date().toISOString();
        const [ins] = await pool.execute(
          `INSERT INTO sites (domain, name, environment, description, api_key, status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [domain, name, environment, description, apiKey, status, nowIso]
        );
        const siteId = ins.insertId;
        await ensureSiteSettings(siteId, {
          suspiciousThreshold: body.suspiciousThreshold,
          highRiskThreshold: body.highRiskThreshold,
          autoBlockEnabled: body.autoBlockEnabled,
          slackWebhookUrl: body.slackWebhookUrl,
        });
        const created = await getSiteById(siteId);
        await logAudit(`${admin.name} (${admin.username})`, 'SITE_CREATE', domain, `Created site "${name}" (${environment})`, siteId);
        return sendJson(res, 201, {
          item: {
            id: created.id,
            domain: created.domain,
            name: created.name,
            environment: created.environment,
            description: created.description || '',
            status: created.status,
            apiKey: created.api_key,
            apiKeyMasked: false,
            createdAt: created.created_at,
          },
        });
      }

      const siteRotateMatch = pathname.match(/^\/api\/sites\/(\d+)\/rotate-key$/);
      if (req.method === 'POST' && siteRotateMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required to rotate API key' });

        const siteId = Number(siteRotateMatch[1]);
        const existing = await getSiteById(siteId);
        if (!existing) return sendJson(res, 404, { error: 'Site not found' });

        const newKey = generateSiteApiKey();
        await pool.execute('UPDATE sites SET api_key = ? WHERE id = ?', [newKey, siteId]);
        await logAudit(`${admin.name} (${admin.username})`, 'SITE_KEY_ROTATE', existing.domain, 'Rotated tenant ingestion API key', siteId);
        return sendJson(res, 200, { ok: true, id: siteId, apiKey: newKey });
      }

      const siteIdMatch = pathname.match(/^\/api\/sites\/(\d+)$/);
      if (req.method === 'PATCH' && siteIdMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required to update a site' });

        const siteId = Number(siteIdMatch[1]);
        const existing = await getSiteById(siteId);
        if (!existing) return sendJson(res, 404, { error: 'Site not found' });

        const body = await readBody(req);
        const nextDomain = body.domain !== undefined ? normalizeDomain(body.domain) : existing.domain;
        const nextName = body.name !== undefined ? String(body.name).trim() || nextDomain : existing.name;
        const nextEnv = body.environment !== undefined ? String(body.environment).trim().toLowerCase() : existing.environment;
        const nextDesc = body.description !== undefined ? String(body.description).trim() : existing.description;
        const nextStatus = body.status !== undefined ? (body.status === 'paused' ? 'paused' : 'active') : existing.status;

        if (!nextDomain || !nextDomain.includes('.')) {
          return sendJson(res, 400, { error: 'Valid domain name required' });
        }
        if (nextDomain !== existing.domain) {
          const [[dup]] = await pool.execute('SELECT id FROM sites WHERE LOWER(domain) = ? AND id != ? LIMIT 1', [nextDomain, siteId]);
          if (dup) return sendJson(res, 409, { error: `Domain "${nextDomain}" is already registered` });
        }

        await pool.execute(
          'UPDATE sites SET domain = ?, name = ?, environment = ?, description = ?, status = ? WHERE id = ?',
          [nextDomain, nextName, nextEnv, nextDesc, nextStatus, siteId]
        );
        const updated = await getSiteById(siteId);
        await logAudit(`${admin.name} (${admin.username})`, 'SITE_UPDATE', updated.domain, `Updated site settings (${updated.status})`, siteId);
        return sendJson(res, 200, {
          item: {
            id: updated.id,
            domain: updated.domain,
            name: updated.name,
            environment: updated.environment,
            description: updated.description || '',
            status: updated.status,
            apiKey: updated.api_key,
            apiKeyMasked: false,
            createdAt: updated.created_at,
          },
        });
      }

      if (req.method === 'DELETE' && siteIdMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required to delete a site' });

        const siteId = Number(siteIdMatch[1]);
        const existing = await getSiteById(siteId);
        if (!existing) return sendJson(res, 404, { error: 'Site not found' });

        const [[{ c: siteTotal }]] = await pool.query('SELECT COUNT(*) AS c FROM sites');
        if (siteTotal <= 1) {
          return sendJson(res, 400, { error: 'Cannot delete the last remaining monitored site' });
        }

        await pool.execute('DELETE FROM blocked_ips WHERE site_id = ?', [siteId]);
        await pool.execute('DELETE FROM whitelist_ips WHERE site_id = ?', [siteId]);
        await pool.execute('DELETE FROM website_logs WHERE site_id = ?', [siteId]);
        await pool.execute('DELETE FROM security_alerts WHERE site_id = ?', [siteId]);
        await pool.execute('DELETE FROM admin_audit_logs WHERE site_id = ?', [siteId]);
        await pool.execute('DELETE FROM sites WHERE id = ?', [siteId]);

        await logAudit(`${admin.name} (${admin.username})`, 'SITE_DELETE', existing.domain, `Deleted site "${existing.name}" and isolated tenant records`);
        return sendJson(res, 200, { deleted: true, id: siteId });
      }

      // Health check (optionally scoped by ?siteId=)
      if (req.method === 'GET' && pathname === '/api/health') {
        const whereSite = scopedSiteId ? 'WHERE site_id = ?' : '';
        const andSite = scopedSiteId ? 'AND site_id = ?' : '';
        const p = scopedSiteId ? [scopedSiteId] : [];
        const [[{ c: totalSites }]] = await pool.query('SELECT COUNT(*) AS c FROM sites');
        const [[{ c: totalBlocked }]] = await pool.execute(`SELECT COUNT(*) AS c FROM blocked_ips WHERE status = 'BLOCKED' ${andSite}`, p);
        const [[{ c: totalRecords }]] = await pool.execute(`SELECT COUNT(*) AS c FROM blocked_ips ${whereSite}`, p);
        const [[{ c: totalWhitelist }]] = await pool.execute(`SELECT COUNT(*) AS c FROM whitelist_ips ${whereSite}`, p);
        const [[{ c: totalLogs }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs ${whereSite}`, p);
        const [[{ c: allowedLogs }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'ALLOWED' ${andSite}`, p);
        const [[{ c: suspiciousLogs }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'CHALLENGE_CAPTCHA' ${andSite}`, p);
        const [[{ c: blockedLogs }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE verdict IN ('HACKER_BLOCKED', 'IP_ALREADY_BLOCKED') ${andSite}`, p);
        const [[{ c: unreadAlerts }]] = await pool.execute(`SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0 ${andSite}`, p);

        return sendJson(res, 200, {
          ok: true,
          engine: 'MySQL 8.0 (aegisflow)',
          siteId: scopedSiteId,
          siteDomain: scopedSite?.domain || 'ALL',
          totalSites,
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

      // Live real-data dashboard analytics from MySQL + XGBoost metrics (scoped by ?siteId=)
      if (req.method === 'GET' && pathname === '/api/analytics/live') {
        const whereSite = scopedSiteId ? 'WHERE site_id = ?' : '';
        const andSite = scopedSiteId ? 'AND site_id = ?' : '';
        const p = scopedSiteId ? [scopedSiteId] : [];

        const [[{ c: blockedCountDb }]] = await pool.execute(`SELECT COUNT(*) AS c FROM blocked_ips WHERE status = 'BLOCKED' ${andSite}`, p);
        const [[{ c: totalLogs }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs ${whereSite}`, p);
        const [[{ c: highCountDb }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE ml_score > 80 ${andSite}`, p);
        const [[{ c: medCountDb }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE ml_score >= 20 AND ml_score <= 80 ${andSite}`, p);
        const [[{ c: lowCountDb }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE ml_score < 20 ${andSite}`, p);
        const [[{ c: unreadAlerts }]] = await pool.execute(`SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0 ${andSite}`, p);
        const [[{ c: distinctAttackers }]] = scopedSiteId
          ? await pool.execute(`
              SELECT COUNT(DISTINCT ip) AS c FROM (
                SELECT ip FROM blocked_ips WHERE status = 'BLOCKED' AND site_id = ?
                UNION
                SELECT ip FROM website_logs WHERE ml_score >= 20 AND site_id = ?
              ) AS combined_ips
            `, [scopedSiteId, scopedSiteId])
          : await pool.query(`
              SELECT COUNT(DISTINCT ip) AS c FROM (
                SELECT ip FROM blocked_ips WHERE status = 'BLOCKED'
                UNION
                SELECT ip FROM website_logs WHERE ml_score >= 20
              ) AS combined_ips
            `);

        const oneMinAgo = new Date(Date.now() - 60_000).toISOString();
        const [[{ c: reqLastMin }]] = scopedSiteId
          ? await pool.execute('SELECT COUNT(*) AS c FROM website_logs WHERE created_at >= ? AND site_id = ?', [oneMinAgo, scopedSiteId])
          : await pool.execute('SELECT COUNT(*) AS c FROM website_logs WHERE created_at >= ?', [oneMinAgo]);

        const [recentRows] = await pool.execute(
          `SELECT ml_score, verdict FROM website_logs ${whereSite} ORDER BY id DESC LIMIT 32`,
          p
        );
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

        const [endpointRows] = await pool.execute(`
          SELECT path,
                 COUNT(*) AS total,
                 SUM(CASE WHEN verdict = 'ALLOWED' THEN 1 ELSE 0 END) AS ok_count,
                 SUM(CASE WHEN verdict != 'ALLOWED' THEN 1 ELSE 0 END) AS blocked_count
          FROM website_logs
          ${whereSite}
          GROUP BY path
          ORDER BY total DESC
          LIMIT 6
        `, p);
        const endpointStats = endpointRows.map((ep) => ({
          path: ep.path,
          total: Number(ep.total),
          okPct: ep.total ? `${Math.round((Number(ep.ok_count) / Number(ep.total)) * 100)}%` : '0%',
          blockedPct: ep.total ? `${Math.round((Number(ep.blocked_count) / Number(ep.total)) * 100)}%` : '0%',
        }));

        const settings = await getSettings(scopedSiteId);
        const mlHealthUrl = settings.flaskMlUrl.replace(/\/predict\/?$/, '/health');
        const [mlHealth, n8nHealth, appHealth, disabledRules, ruleRows, n8nAutoRow, challengeRow, auditRow] =
          await Promise.all([
            checkHttpService(mlHealthUrl),
            checkHttpService('http://127.0.0.1:5678/healthz'),
            checkHttpService('http://127.0.0.1:3000/'),
            getDisabledRules(pool, scopedSiteId),
            pool.execute(`SELECT rule_id, COUNT(*) AS hits FROM blocked_ips ${whereSite} GROUP BY rule_id`, p).then(([r]) => r),
            pool.execute(`SELECT COUNT(*) AS c FROM blocked_ips WHERE source = 'n8n-auto' ${andSite}`, p).then(([r]) => r[0]?.c || 0),
            pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'CHALLENGE_CAPTCHA' ${andSite}`, p).then(([r]) => r[0]?.c || 0),
            pool.execute(`SELECT COUNT(*) AS c FROM admin_audit_logs ${whereSite}`, p).then(([r]) => r[0]?.c || 0),
          ]);

        const scopeDomain = scopedSite ? scopedSite.domain : 'All Sites';
        const ruleHitMap = {};
        for (const r of ruleRows) {
          if (r.rule_id) ruleHitMap[r.rule_id] = Number(r.hits || 0);
        }

        const baseRuleCatalog = [
          { id: 'WAF-AUTH-09', name: 'Login Velocity & Credential Guard', scope: `${scopeDomain}/api/login`, action: 'BLOCK + n8n Notify' },
          { id: 'WAF-SQLI-01', name: 'XGBoost SQLi / XSS Payload Inspector', scope: `${scopeDomain}/*`, action: 'BLOCK (403)' },
          { id: 'TRAP-WP-01', name: 'Honeypot Trap Auto-Jail (/wp-admin)', scope: `${scopeDomain}/wp-admin`, action: 'BLOCK (403) + Alert' },
          { id: 'PRIV-01', name: 'Sensitive File & Secret Shield (/.env)', scope: `${scopeDomain}/.env`, action: 'BLOCK (403) + Alert' },
          { id: 'ML-XGB-80', name: 'XGBoost Auto-Block Threshold Engine', scope: `${scopeDomain}/* (> ${settings.highRiskThreshold}%)`, action: 'AUTO-BLOCK' },
          { id: 'N8N-SOAR-01', name: 'n8n Webhook SOAR Auto-Remediation', scope: 'Nginx → n8n → MySQL', action: 'DROP + Audit Log' },
          { id: 'ADMIN-WAF-01', name: 'Admin Manual Blocklist Override', scope: `${scopeDomain}/*`, action: 'PERMANENT BAN' },
        ];
        const knownRuleIds = new Set(baseRuleCatalog.map((r) => r.id));
        const extraRules = Object.keys(ruleHitMap)
          .filter((id) => !knownRuleIds.has(id))
          .map((id) => ({
            id,
            name: `Dynamic Rule (${id})`,
            scope: `${scopeDomain}/*`,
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
          activeSite: scopedSite
            ? { id: scopedSite.id, domain: scopedSite.domain, name: scopedSite.name, environment: scopedSite.environment }
            : { id: 'all', domain: 'All Sites', name: 'All Monitored Sites', environment: 'aggregate' },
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

      // ML Model Versioning & Shadow A/B Testing Endpoints
      if (req.method === 'GET' && pathname === '/api/ml/models') {
        const settings = await getSettings(scopedSiteId);
        const flaskBase = getFlaskBaseUrl(settings.flaskMlUrl);
        const [rows] = await pool.query('SELECT * FROM ml_models ORDER BY is_active DESC, is_shadow DESC, id ASC');
        const models = rows.map(formatModelRow);
        const activeModel = models.find((m) => m.isActive) || null;
        const shadowModel = models.find((m) => m.isShadow) || null;

        const [recentComparisons] = await pool.query(
          'SELECT * FROM ml_shadow_comparisons ORDER BY id DESC LIMIT 30'
        );
        const [[agg]] = await pool.query(`
          SELECT COUNT(*) AS total,
                 SUM(CASE WHEN agreed = 1 THEN 1 ELSE 0 END) AS agreed_c,
                 SUM(CASE WHEN agreed = 0 THEN 1 ELSE 0 END) AS disagreed_c,
                 AVG(ABS(score_delta)) AS avg_abs_delta,
                 AVG(active_latency_ms) AS avg_active_lat,
                 AVG(shadow_latency_ms) AS avg_shadow_lat
          FROM ml_shadow_comparisons
        `);

        const totalComp = Number(agg?.total || 0);
        const agreedCount = Number(agg?.agreed_c || 0);
        const flaskStatus = await fetchFlaskModels(flaskBase);

        return sendJson(res, 200, {
          ok: true,
          models,
          activeModel,
          shadowModel,
          flaskOnline: Boolean(flaskStatus?.ok),
          flaskModels: flaskStatus?.models || [],
          comparisonSummary: {
            totalComparisons: totalComp,
            agreedCount,
            disagreements: Number(agg?.disagreed_c || 0),
            agreementRatePct: totalComp > 0 ? Number(((agreedCount / totalComp) * 100).toFixed(1)) : 100,
            avgScoreDelta: totalComp > 0 ? Number(Number(agg?.avg_abs_delta || 0).toFixed(2)) : 0,
            avgActiveLatencyMs: totalComp > 0 ? Number(Number(agg?.avg_active_lat || 0).toFixed(2)) : 0,
            avgShadowLatencyMs: totalComp > 0 ? Number(Number(agg?.avg_shadow_lat || 0).toFixed(2)) : 0,
          },
          recentComparisons,
        });
      }

      if (req.method === 'POST' && pathname === '/api/ml/models') {
        const body = await readBody(req);
        const version = String(body.version || '').trim();
        const name = String(body.name || `XGBoost ${version}`).trim();
        const algorithm = String(body.algorithm || 'XGBoost (XGBClassifier multi:softprob)').trim();
        let filePath = String(body.filePath || body.file_path || '').trim().replace(/\\/g, '/');
        if (!version) return sendJson(res, 400, { error: 'Model version is required (e.g. v2.0)' });
        if (!filePath) filePath = `models/xgb-${version}.pkl`;
        if (!filePath.startsWith('models/') && !filePath.includes('/')) filePath = `models/${filePath}`;

        const [[dup]] = await pool.execute('SELECT id FROM ml_models WHERE version = ? LIMIT 1', [version]);
        if (dup) return sendJson(res, 409, { error: `Model version "${version}" is already registered` });

        const now = new Date().toISOString();
        const [ins] = await pool.execute(
          `INSERT INTO ml_models (
             version, name, algorithm, file_path, dataset, status, is_active, is_shadow,
             accuracy_pct, precision_pct, recall_pct, f1_pct, false_positive_rate_pct,
             avg_latency_ms, predictions_count, training_seconds, notes, created_at
           ) VALUES (?, ?, ?, ?, ?, 'archived', 0, 0, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`,
          [
            version,
            name,
            algorithm,
            filePath,
            String(body.dataset || 'CSE-CIC-IDS2018 (Parquet)').trim(),
            Number(body.accuracyPct ?? 0),
            Number(body.precisionPct ?? body.accuracyPct ?? 0),
            Number(body.recallPct ?? body.accuracyPct ?? 0),
            Number(body.f1Pct ?? body.accuracyPct ?? 0),
            Number(body.falsePositiveRatePct ?? 0),
            Number(body.trainingSeconds ?? 0),
            String(body.notes || '').trim(),
            now,
          ]
        );
        const [[created]] = await pool.execute('SELECT * FROM ml_models WHERE id = ?', [ins.insertId]);
        await logAudit('ML Registry', 'MODEL_REGISTER', version, `Registered ${filePath}`);
        return sendJson(res, 201, { ok: true, model: formatModelRow(created) });
      }

      const activateModelMatch = pathname.match(/^\/api\/ml\/models\/(\d+)\/activate$/);
      if ((req.method === 'POST' || req.method === 'PATCH') && activateModelMatch) {
        const modelId = Number(activateModelMatch[1]);
        const [[target]] = await pool.execute('SELECT * FROM ml_models WHERE id = ? LIMIT 1', [modelId]);
        if (!target) return sendJson(res, 404, { error: 'Model version not found' });

        const settings = await getSettings(scopedSiteId);
        const flaskSync = await syncFlaskModel(getFlaskBaseUrl(settings.flaskMlUrl), 'active', target.file_path);

        const now = new Date().toISOString();
        await pool.query(
          "UPDATE ml_models SET is_active = 0, status = CASE WHEN is_shadow = 1 THEN 'shadow' ELSE 'archived' END WHERE is_active = 1"
        );
        await pool.execute(
          "UPDATE ml_models SET is_active = 1, is_shadow = 0, status = 'active', activated_at = ? WHERE id = ?",
          [now, modelId]
        );

        const [rows] = await pool.query('SELECT * FROM ml_models ORDER BY is_active DESC, is_shadow DESC, id ASC');
        const models = rows.map(formatModelRow);
        const activeModel = models.find((m) => m.id === modelId) || null;
        await logAudit('ML Registry', 'MODEL_ACTIVATE', target.version, `Promoted ${target.file_path} to active production model`);
        return sendJson(res, 200, {
          ok: true,
          activeModel,
          models,
          flaskSynced: Boolean(flaskSync?.ok),
        });
      }

      const shadowModelMatch = pathname.match(/^\/api\/ml\/models\/(\d+)\/shadow$/);
      if ((req.method === 'POST' || req.method === 'PATCH') && shadowModelMatch) {
        const modelId = Number(shadowModelMatch[1]);
        const [[target]] = await pool.execute('SELECT * FROM ml_models WHERE id = ? LIMIT 1', [modelId]);
        if (!target) return sendJson(res, 404, { error: 'Model version not found' });
        if (target.is_active) {
          return sendJson(res, 400, { error: 'Cannot set the currently active production model as shadow' });
        }

        const settings = await getSettings(scopedSiteId);
        const flaskBase = getFlaskBaseUrl(settings.flaskMlUrl);
        let flaskSync;

        if (target.is_shadow) {
          await pool.execute("UPDATE ml_models SET is_shadow = 0, status = 'archived' WHERE id = ?", [modelId]);
          flaskSync = await syncFlaskModel(flaskBase, 'clear_shadow');
          await logAudit('ML Registry', 'MODEL_SHADOW_OFF', target.version, 'Disabled shadow mode comparison');
        } else {
          await pool.query("UPDATE ml_models SET is_shadow = 0, status = CASE WHEN is_active = 1 THEN 'active' ELSE 'archived' END WHERE is_shadow = 1");
          await pool.execute("UPDATE ml_models SET is_shadow = 1, status = 'shadow' WHERE id = ?", [modelId]);
          flaskSync = await syncFlaskModel(flaskBase, 'shadow', target.file_path);
          await logAudit('ML Registry', 'MODEL_SHADOW_ON', target.version, `Enabled shadow A/B testing for ${target.file_path}`);
        }

        const [rows] = await pool.query('SELECT * FROM ml_models ORDER BY is_active DESC, is_shadow DESC, id ASC');
        const models = rows.map(formatModelRow);
        return sendJson(res, 200, {
          ok: true,
          shadowModel: models.find((m) => m.isShadow) || null,
          models,
          flaskSynced: Boolean(flaskSync?.ok),
        });
      }

      if (req.method === 'POST' && pathname === '/api/ml/models/compare') {
        const body = await readBody(req);
        const settings = await getSettings(scopedSiteId);
        const sampleInput = {
          ip: String(body.ip || `198.51.100.${20 + Math.floor(Math.random() * 180)}`),
          host: scopedSite?.domain || settings.targetDomain || 'aerotrail-travel.com',
          path: String(body.path || '/api/login'),
          method: String(body.method || 'POST'),
          userAgent: String(body.userAgent || 'Mozilla/5.0 Chrome/131'),
          payload: String(body.payload || ''),
          failedAttempts: Number(body.failedAttempts ?? 2),
          statusCode: Number(body.statusCode ?? 401),
        };
        const analysis = await analyzeRequest(sampleInput, settings.flaskMlUrl);
        await recordModelTelemetry({
          siteId: scopedSiteId,
          ip: sampleInput.ip,
          pathVal: sampleInput.path,
          analysis,
        });
        return sendJson(res, 200, {
          ok: true,
          sampleInput,
          active: {
            score: analysis.score,
            label: analysis.threatType,
            latencyMs: analysis.latencyMs,
            engine: analysis.engine,
          },
          shadow: analysis.shadow || null,
        });
      }

      const deleteModelMatch = pathname.match(/^\/api\/ml\/models\/(\d+)$/);
      if (req.method === 'DELETE' && deleteModelMatch) {
        const modelId = Number(deleteModelMatch[1]);
        const [[target]] = await pool.execute('SELECT * FROM ml_models WHERE id = ? LIMIT 1', [modelId]);
        if (!target) return sendJson(res, 404, { error: 'Model version not found' });
        if (target.is_active) return sendJson(res, 400, { error: 'Cannot delete the active production model' });

        if (target.is_shadow) {
          const settings = await getSettings(scopedSiteId);
          await syncFlaskModel(getFlaskBaseUrl(settings.flaskMlUrl), 'clear_shadow');
        }
        await pool.execute('DELETE FROM ml_models WHERE id = ?', [modelId]);
        await logAudit('ML Registry', 'MODEL_DELETE', target.version, `Removed ${target.file_path} from registry`);
        return sendJson(res, 200, { deleted: true, id: modelId });
      }

      if (req.method === 'GET' && pathname === '/api/ml/shadow-logs') {
        const disagreementsOnly = url.searchParams.get('disagreementsOnly') === '1';
        const [items] = disagreementsOnly
          ? await pool.query('SELECT * FROM ml_shadow_comparisons WHERE agreed = 0 ORDER BY id DESC LIMIT 50')
          : await pool.query('SELECT * FROM ml_shadow_comparisons ORDER BY id DESC LIMIT 50');
        return sendJson(res, 200, { ok: true, items });
      }

      // MITRE ATT&CK Matrix & Tactic Coverage Heatmap endpoint (scoped by ?siteId=)
      if (req.method === 'GET' && pathname === '/api/mitre/matrix') {
        const whereSite = scopedSiteId ? 'WHERE site_id = ?' : '';
        const p = scopedSiteId ? [scopedSiteId] : [];
        const [websiteLogs] = await pool.execute(`SELECT * FROM website_logs ${whereSite} ORDER BY id DESC LIMIT 500`, p);
        const [blockedIps] = await pool.execute(`SELECT * FROM blocked_ips ${whereSite} ORDER BY id DESC`, p);
        const matrix = buildAttackMatrix({ websiteLogs, blockedIps });
        return sendJson(res, 200, {
          ok: true,
          siteId: scopedSiteId,
          siteDomain: scopedSite?.domain || 'ALL',
          ...matrix,
        });
      }

      // Settings endpoints (global defaults when no siteId, per-site isolated settings when siteId provided)
      if (req.method === 'GET' && pathname === '/api/settings') {
        return sendJson(res, 200, { settings: await getSettings(scopedSiteId) });
      }

      if (req.method === 'PATCH' && pathname === '/api/settings') {
        const body = await readBody(req);
        const targetSiteId = body.siteId && String(body.siteId).toLowerCase() !== 'all'
          ? Number(body.siteId)
          : scopedSiteId;

        if (!targetSiteId && body.targetDomain !== undefined) {
          await upsertSiteSetting(null, 'target_domain', String(body.targetDomain).trim() || 'aerotrail-travel.com');
        }
        if (body.suspiciousThreshold !== undefined) {
          await upsertSiteSetting(targetSiteId, 'suspicious_threshold', String(Math.max(5, Math.min(75, Number(body.suspiciousThreshold)))));
        }
        if (body.highRiskThreshold !== undefined) {
          await upsertSiteSetting(targetSiteId, 'high_risk_threshold', String(Math.max(50, Math.min(99, Number(body.highRiskThreshold)))));
        }
        if (body.flaskMlUrl !== undefined) {
          await upsertSiteSetting(targetSiteId, 'flask_ml_url', String(body.flaskMlUrl).trim());
        }
        if (body.slackWebhookUrl !== undefined) {
          await upsertSiteSetting(targetSiteId, 'slack_webhook_url', String(body.slackWebhookUrl).trim());
        }
        if (body.autoBlockEnabled !== undefined) {
          await upsertSiteSetting(targetSiteId, 'auto_block_enabled', body.autoBlockEnabled ? '1' : '0');
        }

        const admin = await getAuthenticatedAdmin(req);
        const targetLabel = targetSiteId ? (await getSiteById(targetSiteId))?.domain || `site#${targetSiteId}` : 'system_settings (global)';
        await logAudit(
          admin ? `${admin.name} (${admin.username})` : 'SOC Settings',
          'SETTINGS_UPDATE',
          targetLabel,
          `Updated detection thresholds & integrations (${targetSiteId ? 'per-site' : 'global'})`,
          targetSiteId
        );
        return sendJson(res, 200, { settings: await getSettings(targetSiteId) });
      }

      const ruleToggleMatch = pathname.match(/^\/api\/firewall\/rules\/([A-Za-z0-9_-]+)\/toggle$/);
      if (req.method === 'POST' && ruleToggleMatch) {
        const ruleId = ruleToggleMatch[1];
        const disabledRules = await getDisabledRules(pool, scopedSiteId);
        const nextDisabled = disabledRules.includes(ruleId)
          ? disabledRules.filter((id) => id !== ruleId)
          : [...disabledRules, ruleId];
        await upsertSiteSetting(scopedSiteId, 'disabled_rules', JSON.stringify(nextDisabled));
        const enabled = !nextDisabled.includes(ruleId);
        const scopeLabel = scopedSite ? scopedSite.domain : 'All Sites';
        await logAudit('Firewall WAF', enabled ? 'RULE_ENABLE' : 'RULE_DISABLE', ruleId, `Firewall rule ${ruleId} ${enabled ? 'enabled' : 'disabled'} for ${scopeLabel}`, scopedSiteId);
        return sendJson(res, 200, { ok: true, ruleId, enabled, siteId: scopedSiteId });
      }

          // Custom Firewall Rules - List & Create
      if (req.method === 'GET' && pathname === '/api/firewall/custom-rules') {
        const siteId = scopedSiteId;
        const [rows] = siteId
          ? await pool.execute(
              'SELECT * FROM custom_firewall_rules WHERE site_id = ? OR site_id IS NULL ORDER BY priority ASC, id DESC',
              [siteId]
            )
          : await pool.query(
              'SELECT * FROM custom_firewall_rules WHERE site_id IS NULL ORDER BY priority ASC, id DESC'
            );

        return sendJson(res, 200, {
          items: rows.map((r) => ({
            ...r,
            conditions: typeof r.conditions_json === 'string'
              ? JSON.parse(r.conditions_json)
              : r.conditions_json,
            enabled: Boolean(r.enabled),
          })),
        });
      }

      if (req.method === 'POST' && pathname === '/api/firewall/custom-rules') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const body = await readBody(req);
        const name = String(body.name || '').trim();
        const logic = String(body.logic || 'AND').toUpperCase();
        const action = String(body.action || '').toUpperCase();
        const conditions = body.conditions;
        const priority = Math.max(1, Math.min(9999, Number(body.priority) || 100));

        const allowedFields = ['ip', 'host', 'path', 'method', 'userAgent', 'payload', 'statusCode'];
        const allowedOperators = ['equals', 'contains', 'startsWith', 'endsWith'];

        if (!name) return sendJson(res, 400, { error: 'Rule name is required' });
        if (!['AND', 'OR'].includes(logic)) return sendJson(res, 400, { error: 'Logic must be AND or OR' });
        if (!['ALLOW', 'MONITOR', 'CHALLENGE', 'BLOCK'].includes(action)) {
          return sendJson(res, 400, { error: 'Invalid rule action' });
        }
        if (!Array.isArray(conditions) || !conditions.length) {
          return sendJson(res, 400, { error: 'At least one condition is required' });
        }

        for (const condition of conditions) {
          if (
            !allowedFields.includes(condition.field) ||
            !allowedOperators.includes(condition.operator) ||
            condition.value === undefined ||
            String(condition.value).length > 500
          ) {
            return sendJson(res, 400, { error: 'Invalid rule condition' });
          }
        }

        const rawSiteId = body.siteId ?? scopedSiteId;
        const siteId = rawSiteId && String(rawSiteId).toLowerCase() !== 'all'
          ? Number(rawSiteId)
          : null;

        if (siteId !== null && (!Number.isInteger(siteId) || !(await getSiteById(siteId)))) {
          return sendJson(res, 400, { error: 'Invalid site ID' });
        }

        const now = new Date().toISOString();
        const [result] = await pool.execute(
          `INSERT INTO custom_firewall_rules
           (site_id, name, conditions_json, logic, action, priority, enabled, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
          [siteId, name, JSON.stringify(conditions), logic, action, priority, now, now]
        );

        await logAudit(
          `${admin.name} (${admin.username})`,
          'RULE_CREATED',
          name,
          `Created ${logic} rule with ${action} action`,
          siteId
        );

        return sendJson(res, 201, { ok: true, id: result.insertId, message: 'Custom rule created' });
      }

            // Custom Firewall Rules - Update
      const customRuleMatch = pathname.match(/^\/api\/firewall\/custom-rules\/(\d+)$/);

      if (req.method === 'PATCH' && customRuleMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const id = Number(customRuleMatch[1]);
        const body = await readBody(req);
        const [[existing]] = await pool.execute(
          'SELECT * FROM custom_firewall_rules WHERE id = ?',
          [id]
        );
        if (!existing) return sendJson(res, 404, { error: 'Custom rule not found' });

        const name = body.name !== undefined ? String(body.name).trim() : existing.name;
        const logic = String(body.logic || existing.logic).toUpperCase();
        const action = String(body.action || existing.action).toUpperCase();
        const priority = body.priority !== undefined
          ? Math.max(1, Math.min(9999, Number(body.priority) || 100))
          : existing.priority;
        const enabled = body.enabled !== undefined
          ? (body.enabled ? 1 : 0)
          : existing.enabled;
        const conditions = body.conditions !== undefined
          ? body.conditions
          : (typeof existing.conditions_json === 'string'
              ? JSON.parse(existing.conditions_json)
              : existing.conditions_json);

        const allowedFields = ['ip', 'host', 'path', 'method', 'userAgent', 'payload', 'statusCode'];
        const allowedOperators = ['equals', 'contains', 'startsWith', 'endsWith'];

        if (!name || !['AND', 'OR'].includes(logic) ||
            !['ALLOW', 'MONITOR', 'CHALLENGE', 'BLOCK'].includes(action) ||
            !Array.isArray(conditions) || !conditions.length ||
            conditions.some(c =>
              !allowedFields.includes(c.field) ||
              !allowedOperators.includes(c.operator) ||
              c.value === undefined ||
              String(c.value).length > 500
            )) {
          return sendJson(res, 400, { error: 'Invalid custom rule data' });
        }

        await pool.execute(
          `UPDATE custom_firewall_rules
           SET name = ?, conditions_json = ?, logic = ?, action = ?,
               priority = ?, enabled = ?, updated_at = ?
           WHERE id = ?`,
          [name, JSON.stringify(conditions), logic, action, priority, enabled,
            new Date().toISOString(), id]
        );

        const statusChanged = Number(existing.enabled) !== Number(enabled);

const auditAction = statusChanged
  ? (Number(enabled) ? 'RULE_ENABLED' : 'RULE_DISABLED')
  : 'RULE_UPDATED';

const auditDetails = statusChanged
  ? (Number(enabled) ? 'Enabled custom firewall rule' : 'Disabled custom firewall rule')
  : 'Updated custom firewall rule';

await logAudit(
  `${admin.name} (${admin.username})`,
  auditAction,
  name,
  auditDetails,
  existing.site_id
);
        return sendJson(res, 200, { ok: true, message: 'Custom rule updated' });
      }

      // Custom Firewall Rules - Delete
      if (req.method === 'DELETE' && customRuleMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const id = Number(customRuleMatch[1]);
        const [[existing]] = await pool.execute(
          'SELECT * FROM custom_firewall_rules WHERE id = ?',
          [id]
        );
        if (!existing) return sendJson(res, 404, { error: 'Custom rule not found' });

        await pool.execute('DELETE FROM custom_firewall_rules WHERE id = ?', [id]);

        await logAudit(
          `${admin.name} (${admin.username})`,
          'RULE_DELETED',
          existing.name,
          'Deleted custom firewall rule',
          existing.site_id
        );

        return sendJson(res, 200, { ok: true, message: 'Custom rule deleted' });
      }

          // Custom Firewall Rules - Test
      if (req.method === 'POST' && pathname === '/api/firewall/custom-rules/test') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const body = await readBody(req);
        const conditions = body.conditions;
        const logic = String(body.logic || 'AND').toUpperCase();
        const sample = body.sample || {};

        const allowedFields = ['ip', 'host', 'path', 'method', 'userAgent', 'payload', 'statusCode'];
        const allowedOperators = ['equals', 'contains', 'startsWith', 'endsWith'];

        if (!Array.isArray(conditions) || !conditions.length ||
            !['AND', 'OR'].includes(logic)) {
          return sendJson(res, 400, { error: 'Valid conditions and AND/OR logic are required' });
        }

        for (const c of conditions) {
          if (!allowedFields.includes(c.field) ||
              !allowedOperators.includes(c.operator) ||
              c.value === undefined) {
            return sendJson(res, 400, { error: 'Invalid condition' });
          }
        }

        const results = conditions.map((c) => {
          const actual = String(sample[c.field] ?? '').toLowerCase();
          const expected = String(c.value).toLowerCase();

          let matched = false;
          if (c.operator === 'equals') matched = actual === expected;
          if (c.operator === 'contains') matched = actual.includes(expected);
          if (c.operator === 'startsWith') matched = actual.startsWith(expected);
          if (c.operator === 'endsWith') matched = actual.endsWith(expected);

          return {
            field: c.field,
            operator: c.operator,
            expected: c.value,
            actual: sample[c.field] ?? null,
            matched,
          };
        });

        const matched = logic === 'AND'
          ? results.every((r) => r.matched)
          : results.some((r) => r.matched);

        return sendJson(res, 200, {
          ok: true,
          logic,
          matched,
          action: matched ? String(body.action || 'BLOCK').toUpperCase() : null,
          results,
          message: matched ? 'Custom rule matched' : 'Custom rule did not match',
        });
      }
      
      // Website Gateway & Nginx ingestion (tenant-aware via siteId / host / x-site-key)
      if (req.method === 'POST' && pathname === '/api/gateway/visit') {
        const body = await readBody(req);
        const result = await evaluateAndPersistVisit(body, req.socket.remoteAddress || '203.0.113.25', req);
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
          const evalRes = await evaluateAndPersistVisit(
            { ...parsed, siteId: body.siteId, host: body.host, siteKey: body.siteKey },
            parsed.ip,
            req
          );
          results.push({
            raw: line,
            parsed,
            siteId: evalRes.body.siteId,
            host: evalRes.body.host,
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
        const site = await resolveSiteForIngest(body, req);
        const siteId = site?.id || null;
        const settings = await getSettings(siteId);
        const ip = String(body.ip || '0.0.0.0').trim();
        const host = String(site?.domain || body.host || settings.targetDomain || 'aerotrail-travel.com').trim();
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
          `INSERT INTO website_logs (site_id, ip, host, path, method, user_agent, payload, ml_score, threat_type, attack_technique, tactic, verdict, created_at)
           VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?)`,
          [siteId, ip, host, pathVal, method, userAgent, mlScore, threatType, tag.attackTechnique, tag.tactic, verdict, nowIso]
        );
        const [[log]] = await pool.execute('SELECT * FROM website_logs WHERE id = ?', [logRes.insertId]);

        let autoBlocked = false;
        if (verdict === 'HACKER_BLOCKED') {
          const [wlRows] = siteId
            ? await pool.execute('SELECT * FROM whitelist_ips WHERE site_id = ? AND ip = ? LIMIT 1', [siteId, ip])
            : await pool.execute('SELECT * FROM whitelist_ips WHERE ip = ? LIMIT 1', [ip]);
          if (!wlRows[0] && settings.autoBlockEnabled) {
            const [prevRows] = siteId
              ? await pool.execute('SELECT id FROM blocked_ips WHERE site_id = ? AND ip = ? LIMIT 1', [siteId, ip])
              : await pool.execute('SELECT id FROM blocked_ips WHERE ip = ? LIMIT 1', [ip]);
            const noteText = `Blocked via n8n on ${host} (${ruleId}: ${pathVal})`;
            if (prevRows[0]) {
              await pool.execute(
                `UPDATE blocked_ips SET host = ?, path = ?, attack_type = ?, confidence = ?, rule_id = ?, source = 'n8n-auto', status = 'BLOCKED', attack_technique = ?, tactic = ?, notes = ?, blocked_at = ? WHERE id = ?`,
                [host, pathVal, threatType, mlScore, ruleId, tag.attackTechnique, tag.tactic, noteText, timeStr, prevRows[0].id]
              );
            } else {
              await pool.execute(
                `INSERT INTO blocked_ips (site_id, ip, host, path, attack_type, country, confidence, rule_id, source, status, attack_technique, tactic, notes, blocked_at)
                 VALUES (?, ?, ?, ?, ?, 'DETECTED', ?, ?, 'n8n-auto', 'BLOCKED', ?, ?, ?, ?)`,
                [siteId, ip, host, pathVal, threatType, mlScore, ruleId, tag.attackTechnique, tag.tactic, noteText, timeStr]
              );
            }
            autoBlocked = true;
            await logAudit('n8n-auto', 'AUTO_BLOCK', ip, `${threatType} [${tag.attackTechnique || 'UNMAPPED'}] on ${host}${pathVal} (${mlScore}%)`, siteId);
          }
          await pool.execute(
            `INSERT INTO security_alerts (site_id, ip, host, path, severity, title, message, acknowledged, created_at)
             VALUES (?, ?, ?, ?, 'High', ?, ?, 0, ?)`,
            [siteId, ip, host, pathVal, `${threatType} (n8n)`, `n8n SOAR blocked ${ip} on ${host}${pathVal} (${mlScore}%) [${tag.attackTechnique}].`, nowIso]
          );
        } else if (verdict === 'CHALLENGE_CAPTCHA') {
          await pool.execute(
            `INSERT INTO security_alerts (site_id, ip, host, path, severity, title, message, acknowledged, created_at)
             VALUES (?, ?, ?, ?, 'Medium', ?, ?, 0, ?)`,
            [siteId, ip, host, pathVal, `Suspicious Activity (${mlScore}%)`, `n8n logged challenge for ${ip} on ${host}${pathVal} [${tag.attackTechnique}].`, nowIso]
          );
        }

        return sendJson(res, 200, { ok: true, siteId, host, autoBlocked, verdict, attackTechnique: tag.attackTechnique, tactic: tag.tactic, log });
      }

      if (req.method === 'GET' && pathname === '/api/gateway/logs') {
        const whereSite = scopedSiteId ? 'WHERE site_id = ?' : '';
        const andSite = scopedSiteId ? 'AND site_id = ?' : '';
        const p = scopedSiteId ? [scopedSiteId] : [];
        const [logs] = await pool.execute(`SELECT * FROM website_logs ${whereSite} ORDER BY id DESC LIMIT 60`, p);
        const [alerts] = await pool.execute(`SELECT * FROM security_alerts ${whereSite} ORDER BY id DESC LIMIT 30`, p);
        const [[{ c: allowedCount }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'ALLOWED' ${andSite}`, p);
        const [[{ c: suspiciousCount }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE verdict = 'CHALLENGE_CAPTCHA' ${andSite}`, p);
        const [[{ c: hackerBlockedCount }]] = await pool.execute(`SELECT COUNT(*) AS c FROM website_logs WHERE verdict IN ('HACKER_BLOCKED', 'IP_ALREADY_BLOCKED') ${andSite}`, p);
        const [[{ c: unreadAlerts }]] = await pool.execute(`SELECT COUNT(*) AS c FROM security_alerts WHERE acknowledged = 0 ${andSite}`, p);
        return sendJson(res, 200, {
          siteId: scopedSiteId,
          logs,
          alerts,
          stats: { allowedCount, suspiciousCount, hackerBlockedCount, unreadAlerts },
        });
      }

      if (req.method === 'POST' && pathname === '/api/gateway/alerts/ack') {
        if (scopedSiteId) {
          await pool.execute('UPDATE security_alerts SET acknowledged = 1 WHERE acknowledged = 0 AND site_id = ?', [scopedSiteId]);
        } else {
          await pool.query('UPDATE security_alerts SET acknowledged = 1 WHERE acknowledged = 0');
        }
        return sendJson(res, 200, { ok: true, siteId: scopedSiteId });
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

        const whereSite = scopedSiteId ? 'WHERE site_id = ?' : '';
        const p = scopedSiteId ? [scopedSiteId] : [];
        const [sites] = await pool.query('SELECT id, domain, name, environment, description, status, created_at FROM sites ORDER BY id ASC');
        const [site_settings] = scopedSiteId
          ? await pool.execute('SELECT * FROM site_settings WHERE site_id = ?', [scopedSiteId])
          : await pool.query('SELECT * FROM site_settings');
        const [blocked_ips] = await pool.execute(`SELECT * FROM blocked_ips ${whereSite} ORDER BY id DESC`, p);
        const [whitelist_ips] = await pool.execute(`SELECT * FROM whitelist_ips ${whereSite} ORDER BY id DESC`, p);
        const [website_logs] = await pool.execute(`SELECT * FROM website_logs ${whereSite} ORDER BY id DESC`, p);
        const [security_alerts] = await pool.execute(`SELECT * FROM security_alerts ${whereSite} ORDER BY id DESC`, p);
        const [admin_audit_logs] = await pool.execute(`SELECT * FROM admin_audit_logs ${whereSite} ORDER BY id DESC`, p);

        const snapshot = {
          exportedAt: new Date().toISOString(),
          exportedBy: `${admin.name} (${admin.username})`,
          databaseEngine: 'MySQL 8.0 (aegisflow)',
          scope: scopedSite ? scopedSite.domain : 'ALL_SITES',
          settings: await getSettings(scopedSiteId),
          sites,
          site_settings,
          blocked_ips,
          whitelist_ips,
          website_logs,
          security_alerts,
          admin_audit_logs,
        };
        await logAudit(`${admin.name} (${admin.username})`, 'DB_BACKUP', scopedSite ? scopedSite.domain : 'MySQL (aegisflow)', 'Exported MySQL Threat DB snapshot', scopedSiteId);
        return sendJson(res, 200, snapshot);
      }

      if (req.method === 'POST' && pathname === '/api/admin/reset-logs') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin authentication required' });

        if (scopedSiteId) {
          await pool.execute('DELETE FROM blocked_ips WHERE site_id = ?', [scopedSiteId]);
          await pool.execute('DELETE FROM website_logs WHERE site_id = ?', [scopedSiteId]);
          await pool.execute('DELETE FROM security_alerts WHERE site_id = ?', [scopedSiteId]);
          await logAudit(`${admin.name} (${admin.username})`, 'RESET_LOGS', scopedSite.domain, `Cleared logs and blocklist for ${scopedSite.domain}`, scopedSiteId);
        } else {
          await pool.query('DELETE FROM blocked_ips');
          await pool.query('DELETE FROM website_logs');
          await pool.query('DELETE FROM security_alerts');
          await logAudit(`${admin.name} (${admin.username})`, 'RESET_LOGS', 'MySQL (aegisflow)', 'Cleared test logs and blocklist across all sites');
        }
        return sendJson(res, 200, { ok: true, siteId: scopedSiteId });
      }

      // Blocked IPs CRUD (isolated per site_id)
      if (req.method === 'GET' && pathname === '/api/blocked-ips') {
        const siteMap = await getSiteMap();
        const [rows] = scopedSiteId
          ? await pool.execute('SELECT * FROM blocked_ips WHERE site_id = ? ORDER BY id DESC', [scopedSiteId])
          : await pool.query('SELECT * FROM blocked_ips ORDER BY id DESC');
        return sendJson(res, 200, { items: rows.map((r) => formatRow(r, siteMap)) });
      }

      if (req.method === 'POST' && pathname === '/api/blocked-ips') {
        const body = await readBody(req);
        const source = String(body.source || 'admin-manual').trim();
        const admin = await getAuthenticatedAdmin(req);
        if (source !== 'n8n-auto' && !admin) return sendJson(res, 401, { error: 'Admin login required for manual IP blocking' });

        const ip = String(body.ip || '').trim();
        if (!ip) return sendJson(res, 400, { error: 'IP address is required' });

        const site = await resolveSiteForIngest(body, req);
        const siteId = site?.id || null;

        const [wlRows] = siteId
          ? await pool.execute('SELECT * FROM whitelist_ips WHERE site_id = ? AND ip = ? LIMIT 1', [siteId, ip])
          : await pool.execute('SELECT * FROM whitelist_ips WHERE ip = ? LIMIT 1', [ip]);
        const whitelisted = wlRows[0];
        if (whitelisted) {
          return sendJson(res, 409, { error: `IP ${ip} is protected in Trusted Whitelist for ${site?.domain || 'this site'} (${whitelisted.label})` });
        }

        const host = String(site?.domain || body.host || 'aerotrail-travel.com').trim();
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

        const [prevRows] = siteId
          ? await pool.execute('SELECT * FROM blocked_ips WHERE site_id = ? AND ip = ? LIMIT 1', [siteId, ip])
          : await pool.execute('SELECT * FROM blocked_ips WHERE ip = ? LIMIT 1', [ip]);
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
            `INSERT INTO blocked_ips (site_id, ip, host, path, attack_type, country, confidence, rule_id, source, status, attack_technique, tactic, notes, blocked_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'BLOCKED', ?, ?, ?, ?)`,
            [siteId, ip, host, pathVal, attackType, country, confidence, ruleId, source, tag.attackTechnique, tag.tactic, notes, timeStr]
          );
          const [[row]] = await pool.execute('SELECT * FROM blocked_ips WHERE id = ?', [result.insertId]);
          saved = row;
        }

        
        const actorLabel = source === 'n8n-auto' ? 'n8n-auto' : `${admin.name} (${admin.username})`;
        await logAudit(actorLabel, 'BLOCK_IP', ip, `${attackType} [${tag.attackTechnique || 'UNMAPPED'}] on ${host}${pathVal} (${ruleId})`, siteId);
        return sendJson(res, 201, { item: formatRow(saved, siteMap) });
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
        const siteMap = await getSiteMap();
        return sendJson(res, 200, { item: formatRow(updated, siteMap) });
      }

      if (req.method === 'DELETE' && patchMatch) {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });
        const id = Number(patchMatch[1]);
        const [rows] = await pool.execute('SELECT * FROM blocked_ips WHERE id = ? LIMIT 1', [id]);
        const existing = rows[0];
        if (!existing) return sendJson(res, 404, { error: 'Record not found' });

        await pool.execute('DELETE FROM blocked_ips WHERE id = ?', [id]);
        await logAudit(`${admin.name} (${admin.username})`, 'DELETE_RECORD', existing.ip, `Removed from MySQL blocklist (${existing.host})`, existing.site_id);
        return sendJson(res, 200, { deleted: true, id });
      }

      // Whitelist routes (isolated per site_id)
      if (req.method === 'GET' && pathname === '/api/whitelist') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });
        const [items] = scopedSiteId
          ? await pool.execute(
              `SELECT w.*, s.domain AS site_domain, s.name AS site_name
               FROM whitelist_ips w
               LEFT JOIN sites s ON s.id = w.site_id
               WHERE w.site_id = ?
               ORDER BY w.id DESC`,
              [scopedSiteId]
            )
          : await pool.query(
              `SELECT w.*, s.domain AS site_domain, s.name AS site_name
               FROMconst siteMap = await getSiteMap(); whitelist_ips w
               LEFT JOIN sites s ON s.id = w.site_id
               ORDER BY w.id DESC`
            );
        return sendJson(res, 200, { items });
      }

      if (req.method === 'POST' && pathname === '/api/whitelist') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });

        const body = await readBody(req);
        const ip = String(body.ip || '').trim();
        const label = String(body.label || 'Trusted IP').trim();
        if (!ip) return sendJson(res, 400, { error: 'IP or CIDR is required' });

        const site = body.siteId && String(body.siteId).toLowerCase() !== 'all'
          ? await getSiteById(body.siteId)
          : scopedSite || (await resolveSiteForIngest(body, req));
        const siteId = site?.id || null;

        const [prev] = siteId
          ? await pool.execute('SELECT * FROM whitelist_ips WHERE site_id = ? AND ip = ? LIMIT 1', [siteId, ip])
          : await pool.execute('SELECT * FROM whitelist_ips WHERE ip = ? LIMIT 1', [ip]);
        if (prev[0]) return sendJson(res, 409, { error: `IP already whitelisted for ${site?.domain || 'this site'}` });

        const actor = `${admin.name} (${admin.username})`;
        const [resInsert] = await pool.execute(
          'INSERT INTO whitelist_ips (site_id, ip, label, added_by, created_at) VALUES (?, ?, ?, ?, ?)',
          [siteId, ip, label, actor, new Date().toISOString()]
        );
        if (siteId) {
          await pool.execute("UPDATE blocked_ips SET status = 'UNBLOCKED' WHERE site_id = ? AND ip = ?", [siteId, ip]);
        } else {
          await pool.execute("UPDATE blocked_ips SET status = 'UNBLOCKED' WHERE ip = ?", [ip]);
        }
        const [[item]] = await pool.execute(
          `SELECT w.*, s.domain AS site_domain, s.name AS site_name
           FROM whitelist_ips w
           LEFT JOIN sites s ON s.id = w.site_id
           WHERE w.id = ?`,
          [resInsert.insertId]
        );
        await logAudit(actor, 'WHITELIST_ADD', ip, `${label} (${site?.domain || 'global'})`, siteId);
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
        await logAudit(`${admin.name} (${admin.username})`, 'WHITELIST_REMOVE', existing.ip, existing.label, existing.site_id);
        return sendJson(res, 200, { deleted: true, id });
      }

      if (req.method === 'GET' && pathname === '/api/audit-logs') {
        const admin = await getAuthenticatedAdmin(req);
        if (!admin) return sendJson(res, 401, { error: 'Admin login required' });
        const [items] = scopedSiteId
          ? await pool.execute(
              `SELECT a.*, s.domain AS site_domain
               FROM admin_audit_logs a
               LEFT JOIN sites s ON s.id = a.site_id
               WHERE a.site_id = ?
               ORDER BY a.id DESC LIMIT 50`,
              [scopedSiteId]
            )
          : await pool.query(
              `SELECT a.*, s.domain AS site_domain
               FROM admin_audit_logs a
               LEFT JOIN sites s ON s.id = a.site_id
               ORDER BY a.id DESC LIMIT 50`
            );
        return sendJson(res, 200, { items });
      }

      if (req.method === 'POST' && pathname === '/api/soc-chat') {
        const body = await readBody(req);
        const msg = String(body.message || '').trim();
        if (!msg) return sendJson(res, 400, { error: 'Message is required' });
        const chatSite = body.siteId && String(body.siteId).toLowerCase() !== 'all'
          ? await getSiteById(body.siteId)
          : scopedSite;
        return sendJson(res, 200, await askSocAssistant(msg, pool, readModelMetrics(), chatSite));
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
