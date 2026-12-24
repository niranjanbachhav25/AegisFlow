/**
 * detector.js — Request Threat Analyzer & Raw Nginx Log Parser
 * Checks incoming traffic using:
 *   1. Python Flask XGBoost API (model.pkl) if running on port 5000
 *   2. Simple pattern rules as a reliable fallback
 *   3. MITRE ATT&CK Enterprise technique & tactic tagging (mitreAttack.js)
 */
import { mapDetectionToAttack } from './mitreAttack.js';

const SQLI_PATTERN = /(\bor\b\s+1\s*=\s*1|union\s+select|drop\s+table|'--|;\s*delete\b|sleep\(\d+\))/i;
const XSS_PATTERN = /(<script|onerror\s*=|onload\s*=|javascript:|document\.cookie)/i;
const SECRET_PATTERN = /(\.\.\/|etc\/passwd|\/\.env|\/\.git|wp-config|db\.sql|backup\.zip|\/private\/|\/secrets)/i;
const HONEYPOT_PATTERN = /(\/wp-admin|\/wp-login|\/xmlrpc\.php|\/phpmyadmin|\/config\.php|\/admin\/dump|\/shell\.php)/i;
const SCANNER_PATTERN = /(sqlmap|nikto|nmap|hydra|masscan|dirbuster|gobuster)/i;

// Simple fallback rules when Flask ML API is offline
export function fallbackThreatScore({ path = '/', userAgent = '', payload = '', failedAttempts = 0, statusCode = 200 }) {
  const text = `${path} ${payload}`;
  const fails = Number(failedAttempts || 0);
  const code = Number(statusCode || 200);

  let base;
  if (SQLI_PATTERN.test(text)) {
    base = { score: 98, threatType: 'SQL Injection', ruleId: 'SQLI-01', engine: 'Rule Fallback' };
  } else if (XSS_PATTERN.test(text)) {
    base = { score: 95, threatType: 'XSS Attack', ruleId: 'XSS-01', engine: 'Rule Fallback' };
  } else if (SECRET_PATTERN.test(text)) {
    base = { score: 99, threatType: 'Secret File Probe', ruleId: 'PRIV-01', engine: 'Rule Fallback' };
  } else if (HONEYPOT_PATTERN.test(text)) {
    base = { score: 97, threatType: 'CMS / Honeypot Probe', ruleId: 'TRAP-WP-01', engine: 'Rule Fallback' };
  } else if (SCANNER_PATTERN.test(userAgent)) {
    base = { score: 94, threatType: 'Automated Scanner', ruleId: 'SCAN-01', engine: 'Rule Fallback' };
  } else if (fails >= 5 || /brute/i.test(payload)) {
    base = { score: 96, threatType: 'Brute Force', ruleId: 'AUTH-BRUTE', engine: 'Rule Fallback' };
  } else if (fails >= 2 || code === 401 || code === 403 || code === 429) {
    base = { score: 52, threatType: 'Suspicious Login Activity', ruleId: 'CHALLENGE-01', engine: 'Rule Fallback' };
  } else if (/(curl|wget|python-requests)/i.test(userAgent)) {
    base = { score: 40, threatType: 'Automated Bot', ruleId: 'BOT-CHECK', engine: 'Rule Fallback' };
  } else {
    base = { score: 5, threatType: 'Valid Visitor', ruleId: 'ALLOW', engine: 'Rule Fallback' };
  }

  const tag = mapDetectionToAttack({
    threatType: base.threatType,
    ruleId: base.ruleId,
    path,
    payload,
    userAgent,
    verdict: base.score < 20 ? 'ALLOWED' : '',
  });
  return { ...base, ...tag };
}

// Ask Flask XGBoost API first; if offline, fall back to simple rules
export async function analyzeRequest(features, flaskMlUrl) {
  if (flaskMlUrl) {
    try {
      const response = await fetch(flaskMlUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(features),
        signal: AbortSignal.timeout(450),
      });
      if (response.ok) {
        const ml = await response.json();
        if (typeof ml.threat_score === 'number') {
          const score = Math.max(0, Math.min(100, Math.round(ml.threat_score)));
          const threatType = ml.label || 'ML Classification';
          const ruleId = ml.rule_id || 'XGB-ML';
          const tag = mapDetectionToAttack({
            threatType,
            ruleId,
            path: features.path,
            payload: features.payload,
            userAgent: features.userAgent,
            verdict: score < 20 ? 'ALLOWED' : '',
          });
          return {
            score,
            threatType,
            ruleId,
            engine: ml.model || 'XGBoost (.pkl)',
            latencyMs: typeof ml.latency_ms === 'number' ? ml.latency_ms : null,
            activeModel: ml.active_model || null,
            shadow: ml.shadow || null,
            ...tag,
          };
        }
      }
    } catch {
      // Flask is offline; continue with fallback rules
    }
  }
  return fallbackThreatScore(features);
}

// Parse one line of Nginx Combined access.log into JSON
export function parseNginxLine(line) {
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
