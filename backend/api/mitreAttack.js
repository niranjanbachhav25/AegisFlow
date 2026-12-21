/**
 * mitreAttack.js — MITRE ATT&CK Enterprise Tagging & Technique Catalog
 * Maps AegisFlow ML / rule detections to standardized ATT&CK Tactics & Techniques.
 * Reference: https://attack.mitre.org/matrices/enterprise/
 */

export const ATTACK_TACTICS = [
  {
    id: 'TA0043',
    name: 'Reconnaissance',
    shortName: 'Recon',
    color: '#38bdf8',
    description: 'Adversary gathers information about the target host, endpoints, and vulnerabilities.',
  },
  {
    id: 'TA0001',
    name: 'Initial Access',
    shortName: 'Initial Access',
    color: '#f87171',
    description: 'Adversary exploits public-facing web applications or APIs to gain a foothold.',
  },
  {
    id: 'TA0002',
    name: 'Execution',
    shortName: 'Execution',
    color: '#fb923c',
    description: 'Adversary attempts to execute attacker-controlled commands or scripts on the server.',
  },
  {
    id: 'TA0003',
    name: 'Persistence',
    shortName: 'Persistence',
    color: '#e879f9',
    description: 'Adversary attempts to plant web shells or backdoors to maintain access across restarts.',
  },
  {
    id: 'TA0006',
    name: 'Credential Access',
    shortName: 'Credential Access',
    color: '#facc15',
    description: 'Adversary attempts to steal, guess, or harvest login credentials and secret keys.',
  },
  {
    id: 'TA0007',
    name: 'Discovery',
    shortName: 'Discovery',
    color: '#2dd4bf',
    description: 'Adversary enumerates files, directories, and server structure to plan further attacks.',
  },
  {
    id: 'TA0011',
    name: 'Command and Control',
    shortName: 'C2',
    color: '#818cf8',
    description: 'Adversary uses automated HTTP/S clients, bots, or scripts to communicate with target endpoints.',
  },
  {
    id: 'TA0040',
    name: 'Impact',
    shortName: 'Impact',
    color: '#ef4444',
    description: 'Adversary disrupts service availability via volumetric floods or endpoint exhaustion.',
  },
];

export const ATTACK_TECHNIQUES = [
  {
    id: 'T1595',
    name: 'Active Scanning',
    tacticId: 'TA0043',
    tactic: 'Reconnaissance',
    severity: 'Medium',
    description:
      'Adversary scans public IP ranges and web services with tools such as Nmap, Nikto, or Masscan to discover open ports and software versions.',
    detectionSignals: ['Scanner User-Agent (nmap, nikto, sqlmap, masscan)', 'Rapid multi-path probing'],
    aegisRules: ['SCAN-01', 'XGB+SCAN-14'],
    mitigation: 'Throttle/block scanner signatures at Nginx WAF and hide server version banners.',
    url: 'https://attack.mitre.org/techniques/T1595/',
  },
  {
    id: 'T1595.003',
    name: 'Wordlist Scanning',
    tacticId: 'TA0043',
    tactic: 'Reconnaissance',
    severity: 'High',
    description:
      'Adversary uses wordlists or CMS path probes (/wp-admin, /phpmyadmin, /xmlrpc.php) to locate hidden admin portals and honeypot routes.',
    detectionSignals: ['Honeypot routes (/wp-admin, /wp-login, /phpmyadmin, /xmlrpc.php)', 'DirBuster / GoBuster UA'],
    aegisRules: ['TRAP-WP-01', 'XGB+HONEYPOT-WP'],
    mitigation: 'Deploy decoy honeypot traps and auto-ban requesting IPs in the MySQL firewall registry.',
    url: 'https://attack.mitre.org/techniques/T1595/003/',
  },
  {
    id: 'T1190',
    name: 'Exploit Public-Facing Application',
    tacticId: 'TA0001',
    tactic: 'Initial Access',
    severity: 'Critical',
    description:
      'Adversary takes advantage of web application flaws (such as SQL Injection or Cross-Site Scripting) on internet-facing routes.',
    detectionSignals: ["SQLi payloads (OR 1=1, UNION SELECT, '--)", 'XSS payloads (<script>, onerror=, document.cookie)'],
    aegisRules: ['SQLI-01', 'XSS-01', 'SQLI-ML-77', 'XGB+SQLI-77', 'XGB+XSS-12'],
    mitigation: 'Use parameterized queries, strict output encoding, CSP headers, and automated WAF/ML blocking.',
    url: 'https://attack.mitre.org/techniques/T1190/',
  },
  {
    id: 'T1059',
    name: 'Command and Scripting Interpreter',
    tacticId: 'TA0002',
    tactic: 'Execution',
    severity: 'Critical',
    description:
      'Adversary attempts to execute OS shell commands or malicious scripts via unsanitized input parameters.',
    detectionSignals: ['Shell metacharacters or script execution payloads', 'Command injection probes'],
    aegisRules: ['CMD-01', 'XGB+CMD-01'],
    mitigation: 'Never pass user input to shell interpreters; enforce strict allowlists and sandboxing.',
    url: 'https://attack.mitre.org/techniques/T1059/',
  },
  {
    id: 'T1505',
    name: 'Server Software Component',
    tacticId: 'TA0003',
    tactic: 'Persistence',
    severity: 'Critical',
    description:
      'Adversary attempts to access or upload web shells (e.g., /shell.php) on the application server to maintain persistent control.',
    detectionSignals: ['Requests targeting /shell.php, /cmd.php, /webshell', 'Suspicious upload paths'],
    aegisRules: ['SHELL-01', 'TRAP-SHELL-01'],
    mitigation: 'Disable script execution in upload directories and alert immediately on webshell probes.',
    url: 'https://attack.mitre.org/techniques/T1505/',
  },
  {
    id: 'T1110',
    name: 'Brute Force',
    tacticId: 'TA0006',
    tactic: 'Credential Access',
    severity: 'High',
    description:
      'Adversary systematically guesses passwords or replays leaked credentials against authentication endpoints like /api/login.',
    detectionSignals: ['Repeated HTTP 401/403 login failures', 'High auth attempt velocity (≥5 failures)'],
    aegisRules: ['AUTH-BRUTE', 'WAF-AUTH-09', 'XGB+AUTH-09', 'CHALLENGE-01', 'XGB+CHALLENGE-02'],
    mitigation: 'Apply graduated CAPTCHA challenges (score 20–80) and auto-ban persistent IPs (score > 80).',
    url: 'https://attack.mitre.org/techniques/T1110/',
  },
  {
    id: 'T1552',
    name: 'Unsecured Credentials',
    tacticId: 'TA0006',
    tactic: 'Credential Access',
    severity: 'Critical',
    description:
      'Adversary probes exposed environment files, Git metadata, or configuration backups (/.env, /.git, wp-config, /etc/passwd) to steal secrets.',
    detectionSignals: ['Requests for /.env, /.git, wp-config, /secrets, /private/', 'Secret file leakage attempts'],
    aegisRules: ['PRIV-01', 'XGB+PRIV-01'],
    mitigation: 'Deny dotfile and config access at Nginx edge; keep secrets in environment/vault managers.',
    url: 'https://attack.mitre.org/techniques/T1552/',
  },
  {
    id: 'T1083',
    name: 'File and Directory Discovery',
    tacticId: 'TA0007',
    tactic: 'Discovery',
    severity: 'Medium',
    description:
      'Adversary traverses directories (../) or requests backup archives (db.sql, backup.zip) to map server files and locate sensitive data.',
    detectionSignals: ['Path traversal (../) sequences', 'Backup archive requests (db.sql, backup.zip)'],
    aegisRules: ['DISC-01', 'PRIV-01'],
    mitigation: 'Normalize paths at reverse proxy, disable directory listings, and restrict archive downloads.',
    url: 'https://attack.mitre.org/techniques/T1083/',
  },
  {
    id: 'T1071',
    name: 'Application Layer Protocol',
    tacticId: 'TA0011',
    tactic: 'Command and Control',
    severity: 'Medium',
    description:
      'Adversary utilizes automated HTTP/S clients (curl, wget, python-requests, headless browsers) to interact programmatically with APIs.',
    detectionSignals: ['Automated bot / scraper User-Agents', 'Non-browser API polling behavior'],
    aegisRules: ['BOT-CHECK', 'XGB+BOT-CHECK'],
    mitigation: 'Challenge suspicious automated HTTP clients with CAPTCHA and enforce per-IP rate limits.',
    url: 'https://attack.mitre.org/techniques/T1071/',
  },
  {
    id: 'T1498',
    name: 'Network Denial of Service',
    tacticId: 'TA0040',
    tactic: 'Impact',
    severity: 'Critical',
    description:
      'Adversary sends high-volume network/HTTP flood traffic to exhaust bandwidth or server capacity (CICIDS DDoS / DoS class).',
    detectionSignals: ['XGBoost DDoS / DoS flow classification', 'Abnormal packet/byte rates & SYN bursts'],
    aegisRules: ['RL-SYN-402'],
    mitigation: 'Enable edge rate-limiting, SYN flood protection, and automated firewall IP blocking.',
    url: 'https://attack.mitre.org/techniques/T1498/',
  },
  {
    id: 'T1499',
    name: 'Endpoint Denial of Service',
    tacticId: 'TA0040',
    tactic: 'Impact',
    severity: 'High',
    description:
      'Adversary targets specific application endpoints (/api/bookings, /api/login) with rapid HTTP request floods to degrade availability.',
    detectionSignals: ['≥15 requests from one IP inside 30s sliding window', 'Repeated HTTP 429 bursts'],
    aegisRules: ['XGB+RL-402'],
    mitigation: 'Apply per-endpoint request throttling, caching, and automated n8n IP ban escalation.',
    url: 'https://attack.mitre.org/techniques/T1499/',
  },
];

export const TECHNIQUE_MAP = Object.fromEntries(ATTACK_TECHNIQUES.map((t) => [t.id, t]));
export const TACTIC_MAP = Object.fromEntries(ATTACK_TACTICS.map((t) => [t.id, t]));

const BENIGN_TYPES = new Set(['valid visitor', 'benign', 'allowed', 'normal', '']);

function buildTag(techniqueId) {
  const tech = TECHNIQUE_MAP[techniqueId];
  if (!tech) return { attackTechnique: null, techniqueName: null, tacticId: null, tactic: null };
  return {
    attackTechnique: tech.id,
    techniqueName: tech.name,
    tacticId: tech.tacticId,
    tactic: tech.tactic,
  };
}

/**
 * Determine the primary MITRE ATT&CK technique & tactic for an AegisFlow detection.
 * Returns nulls for legitimate/benign visitor traffic so coverage metrics stay accurate.
 */
export function mapDetectionToAttack({
  threatType = '',
  ruleId = '',
  path = '',
  payload = '',
  userAgent = '',
  verdict = '',
} = {}) {
  const type = String(threatType || '').trim().toLowerCase();
  const rule = String(ruleId || '').trim().toUpperCase();
  const text = `${path} ${payload}`.toLowerCase();
  const ua = String(userAgent || '').toLowerCase();
  const v = String(verdict || '').toUpperCase();

  // Normal benign traffic should not be tagged with an ATT&CK technique
  const hasExplicitAttackSignal =
    /shell\.php|cmd\.php|webshell|;\s*(ls|cat|id|whoami|uname|wget|curl)\b|\$\(|`[^`]+`|(\bor\b\s+1\s*=\s*1|union\s+select|drop\s+table|'--|;\s*delete\b|sleep\(\d+\)|<script|onerror\s*=|onload\s*=|javascript:|document\.cookie)|(\/\.env|\/\.git|wp-config|\/secrets|\/private\/|etc\/passwd)|(\.\.\/|db\.sql|backup\.zip)|(\/wp-admin|\/wp-login|\/xmlrpc\.php|\/phpmyadmin|\/config\.php|\/admin\/dump)/i.test(text) ||
    /(sqlmap|nikto|nmap|hydra|masscan|dirbuster|gobuster|curl|wget|python-requests|scrapy|puppeteer|playwright|selenium|headless)/i.test(ua);

  if (v === 'ALLOWED' || (BENIGN_TYPES.has(type) && !hasExplicitAttackSignal && !rule.includes('XGB+') && rule !== 'SCAN-01')) {
    return { attackTechnique: null, techniqueName: null, tacticId: null, tactic: null };
  }

  // 1. High-specificity payload / path checks first
  if (/shell\.php|cmd\.php|webshell/i.test(text) || rule.includes('SHELL')) {
    return buildTag('T1505');
  }
  if (/;\s*(ls|cat|id|whoami|uname|wget|curl)\b|\$\(|`[^`]+`/i.test(payload) || rule.includes('CMD-')) {
    return buildTag('T1059');
  }
  if (
    /(\bor\b\s+1\s*=\s*1|union\s+select|drop\s+table|'--|;\s*delete\b|sleep\(\d+\)|<script|onerror\s*=|onload\s*=|javascript:|document\.cookie)/i.test(text) ||
    type.includes('sql') ||
    type.includes('xss') ||
    type.includes('web attack') ||
    rule.includes('SQLI') ||
    rule.includes('XSS')
  ) {
    return buildTag('T1190');
  }

  // 2. Credential & secret probes vs directory discovery
  if (
    /(\/\.env|\/\.git|wp-config|\/secrets|\/private\/|etc\/passwd)/i.test(text) ||
    type.includes('secret') ||
    type.includes('privacy') ||
    rule.includes('PRIV')
  ) {
    return buildTag('T1552');
  }
  if (/(\.\.\/|db\.sql|backup\.zip)/i.test(text) || type.includes('directory') || rule.includes('DISC')) {
    return buildTag('T1083');
  }

  // 3. Honeypot / Wordlist / CMS scanning
  if (
    /(\/wp-admin|\/wp-login|\/xmlrpc\.php|\/phpmyadmin|\/config\.php|\/admin\/dump)/i.test(text) ||
    type.includes('honeypot') ||
    type.includes('cms') ||
    type.includes('wordlist') ||
    rule.includes('TRAP-WP') ||
    rule.includes('HONEYPOT')
  ) {
    return buildTag('T1595.003');
  }

  // 4. Denial of Service (Network vs Endpoint HTTP flood)
  if (type.includes('http flood') || rule.includes('XGB+RL-402')) {
    return buildTag('T1499');
  }
  if (type.includes('ddos') || type.includes('dos') || rule.includes('RL-SYN-402')) {
    return buildTag('T1498');
  }

  // 5. Brute force & suspicious login activity
  if (
    type.includes('brute') ||
    type.includes('credential') ||
    type.includes('suspicious login') ||
    type.includes('suspicious auth') ||
    rule.includes('AUTH') ||
    rule.includes('CHALLENGE')
  ) {
    return buildTag('T1110');
  }

  // 6. Active scanning (Nmap/Nikto/Sqlmap/Port Scan)
  if (
    type.includes('scan') ||
    type.includes('recon') ||
    type.includes('port') ||
    rule.includes('SCAN') ||
    /(sqlmap|nikto|nmap|hydra|masscan|dirbuster|gobuster)/i.test(ua)
  ) {
    return buildTag('T1595');
  }

  // 7. Automated bots & programmatic HTTP clients
  if (
    type.includes('bot') ||
    type.includes('scraper') ||
    rule.includes('BOT-CHECK') ||
    /(curl|wget|python-requests|scrapy|puppeteer|playwright|selenium|headless)/i.test(ua)
  ) {
    return buildTag('T1071');
  }

  // 8. Generic blocked / manual block fallback
  if (type.includes('manual') || rule.includes('ADMIN-WAF')) {
    return buildTag('T1190');
  }

  return buildTag('T1595');
}

/**
 * Compute heatmap level (0..4) from detection hit count using logarithmic-friendly thresholds.
 */
export function getHeatLevel(count) {
  const n = Number(count || 0);
  if (n <= 0) return 0;
  if (n <= 2) return 1;
  if (n <= 5) return 2;
  if (n <= 12) return 3;
  return 4;
}

/**
 * Build the complete ATT&CK Matrix structure enriched with live DB counts.
 */
export function buildAttackMatrix({ websiteLogs = [], blockedIps = [] } = {}) {
  const techStats = {};
  for (const tech of ATTACK_TECHNIQUES) {
    techStats[tech.id] = {
      ...tech,
      logHits: 0,
      blockedCount: 0,
      totalHits: 0,
      heatLevel: 0,
      lastSeen: null,
      sampleIps: new Set(),
      samplePaths: new Set(),
    };
  }

  let totalTaggedLogs = 0;
  for (const row of websiteLogs) {
    const techId = row.attack_technique;
    if (!techId || !techStats[techId]) continue;
    const s = techStats[techId];
    s.logHits += 1;
    s.totalHits += 1;
    totalTaggedLogs += 1;
    if (row.ip && s.sampleIps.size < 5) s.sampleIps.add(row.ip);
    if (row.path && s.samplePaths.size < 5) s.samplePaths.add(row.path);
    if (row.created_at && (!s.lastSeen || row.created_at > s.lastSeen)) {
      s.lastSeen = row.created_at;
    }
  }

  let totalTaggedBlocks = 0;
  for (const row of blockedIps) {
    const techId = row.attack_technique;
    if (!techId || !techStats[techId]) continue;
    const s = techStats[techId];
    if (row.status === 'BLOCKED') {
      s.blockedCount += 1;
    }
    s.totalHits += 1;
    totalTaggedBlocks += 1;
    if (row.ip && s.sampleIps.size < 5) s.sampleIps.add(row.ip);
    if (row.path && s.samplePaths.size < 5) s.samplePaths.add(row.path);
    if (!s.lastSeen && row.blocked_at) {
      s.lastSeen = row.blocked_at;
    }
  }

  const techniques = ATTACK_TECHNIQUES.map((t) => {
    const s = techStats[t.id];
    return {
      ...t,
      logHits: s.logHits,
      blockedCount: s.blockedCount,
      totalHits: s.totalHits,
      heatLevel: getHeatLevel(s.totalHits),
      lastSeen: s.lastSeen,
      sampleIps: Array.from(s.sampleIps),
      samplePaths: Array.from(s.samplePaths),
    };
  });

  const tactics = ATTACK_TACTICS.map((tactic) => {
    const colTechs = techniques.filter((t) => t.tacticId === tactic.id);
    const coveredCount = colTechs.filter((t) => t.totalHits > 0).length;
    const totalHits = colTechs.reduce((sum, t) => sum + t.totalHits, 0);
    const blockedCount = colTechs.reduce((sum, t) => sum + t.blockedCount, 0);
    const logHits = colTechs.reduce((sum, t) => sum + t.logHits, 0);
    const coveragePct = colTechs.length > 0 ? Math.round((coveredCount / colTechs.length) * 100) : 0;
    return {
      ...tactic,
      techniqueCount: colTechs.length,
      coveredCount,
      coveragePct,
      logHits,
      blockedCount,
      totalHits,
      heatLevel: getHeatLevel(totalHits),
      techniques: colTechs,
    };
  });

  const coveredTechniques = techniques.filter((t) => t.totalHits > 0).length;
  const coveredTactics = tactics.filter((t) => t.totalHits > 0).length;
  const sortedByHits = [...techniques].sort((a, b) => b.totalHits - a.totalHits);
  const topTechnique = sortedByHits[0]?.totalHits > 0 ? sortedByHits[0] : null;
  const sortedTactics = [...tactics].sort((a, b) => b.totalHits - a.totalHits);
  const topTactic = sortedTactics[0]?.totalHits > 0 ? sortedTactics[0] : null;

  const recentTagged = websiteLogs
    .filter((r) => r.attack_technique)
    .slice(0, 25)
    .map((r) => ({
      id: r.id,
      ip: r.ip,
      host: r.host,
      path: r.path,
      method: r.method,
      threatType: r.threat_type,
      attackTechnique: r.attack_technique,
      techniqueName: TECHNIQUE_MAP[r.attack_technique]?.name || r.attack_technique,
      tactic: r.tactic || TECHNIQUE_MAP[r.attack_technique]?.tactic || 'Reconnaissance',
      mlScore: r.ml_score,
      verdict: r.verdict,
      createdAt: r.created_at,
    }));

  return {
    generatedAt: new Date().toISOString(),
    summary: {
      totalTaggedLogs,
      totalTaggedBlocks,
      totalTaggedEvents: totalTaggedLogs + totalTaggedBlocks,
      coveredTechniques,
      totalTechniques: techniques.length,
      coveragePct: techniques.length > 0 ? Math.round((coveredTechniques / techniques.length) * 100) : 0,
      coveredTactics,
      totalTactics: tactics.length,
      topTechnique: topTechnique ? { id: topTechnique.id, name: topTechnique.name, totalHits: topTechnique.totalHits } : null,
      topTactic: topTactic ? { id: topTactic.id, name: topTactic.name, totalHits: topTactic.totalHits } : null,
    },
    tactics,
    techniques,
    recentTagged,
  };
}
