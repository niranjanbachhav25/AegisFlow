/**
 * detector.js — Request Threat Analyzer & Raw Nginx Log Parser
 * Checks incoming traffic using:
 *   1. Python Flask XGBoost API (model.pkl) if running on port 5000
 *   2. Simple pattern rules as a reliable fallback
 */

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

  if (SQLI_PATTERN.test(text)) {
    return { score: 98, threatType: 'SQL Injection', ruleId: 'SQLI-01', engine: 'Rule Fallback' };
  }
  if (XSS_PATTERN.test(text)) {
    return { score: 95, threatType: 'XSS Attack', ruleId: 'XSS-01', engine: 'Rule Fallback' };
  }
  if (SECRET_PATTERN.test(text)) {
    return { score: 99, threatType: 'Secret File Probe', ruleId: 'PRIV-01', engine: 'Rule Fallback' };
  }
  if (HONEYPOT_PATTERN.test(text)) {
    return { score: 97, threatType: 'CMS / Honeypot Probe', ruleId: 'TRAP-WP-01', engine: 'Rule Fallback' };
  }
  if (SCANNER_PATTERN.test(userAgent)) {
    return { score: 94, threatType: 'Automated Scanner', ruleId: 'SCAN-01', engine: 'Rule Fallback' };
  }
  if (fails >= 5 || /brute/i.test(payload)) {
    return { score: 96, threatType: 'Brute Force', ruleId: 'AUTH-BRUTE', engine: 'Rule Fallback' };
  }
  if (fails >= 2 || code === 401 || code === 403 || code === 429) {
    return { score: 52, threatType: 'Suspicious Login Activity', ruleId: 'CHALLENGE-01', engine: 'Rule Fallback' };
  }
  if (/(curl|wget|python-requests)/i.test(userAgent)) {
    return { score: 40, threatType: 'Automated Bot', ruleId: 'BOT-CHECK', engine: 'Rule Fallback' };
  }
  return { score: 5, threatType: 'Valid Visitor', ruleId: 'ALLOW', engine: 'Rule Fallback' };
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
          return {
            score: Math.max(0, Math.min(100, Math.round(ml.threat_score))),
            threatType: ml.label || 'ML Classification',
            ruleId: ml.rule_id || 'XGB-ML',
            engine: ml.model || 'XGBoost (.pkl)',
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
