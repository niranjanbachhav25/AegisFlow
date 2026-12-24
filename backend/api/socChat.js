/**
 * socChat.js — AegisFlow AI Assistant (General Gemini Q&A + Live MySQL SOC Data)
 */

const FORMAT_GUIDE =
  'Format cleanly: start with a short **bold title**, then concise `- ` bullet points (one item per line).';

const SOC_QUESTION_RE =
  /\b(ip|ips|block|blocked|unblock|alert|alerts|log|logs|traffic|nginx|n8n|whitelist|aegisflow|xgboost|model\.pkl|accuracy|f1|incident|hacker|firewall|scan|brute|ddos|wp-admin|aerotrail|monitored)\b/i;

async function fetchSocData(pool, siteContext = null) {
  const siteId = siteContext?.id || null;
  if (siteId) {
    const [blocked] = await pool.execute(
      "SELECT ip, attack_type, confidence FROM blocked_ips WHERE status = 'BLOCKED' AND site_id = ? ORDER BY id DESC LIMIT 8",
      [siteId]
    );
    const [logs] = await pool.execute(
      'SELECT ip, path, verdict, ml_score, threat_type FROM website_logs WHERE site_id = ? ORDER BY id DESC LIMIT 6',
      [siteId]
    );
    const [alerts] = await pool.execute(
      'SELECT title, message, severity FROM security_alerts WHERE site_id = ? ORDER BY id DESC LIMIT 5',
      [siteId]
    );
    const [whitelist] = await pool.execute(
      'SELECT ip, label FROM whitelist_ips WHERE site_id = ? ORDER BY id DESC LIMIT 6',
      [siteId]
    );
    return { scope: siteContext.domain, blocked, logs, alerts, whitelist };
  }
  const [blocked] = await pool.query("SELECT ip, host, attack_type, confidence FROM blocked_ips WHERE status = 'BLOCKED' ORDER BY id DESC LIMIT 8");
  const [logs] = await pool.query('SELECT ip, host, path, verdict, ml_score, threat_type FROM website_logs ORDER BY id DESC LIMIT 6');
  const [alerts] = await pool.query('SELECT host, title, message, severity FROM security_alerts ORDER BY id DESC LIMIT 5');
  const [whitelist] = await pool.query('SELECT ip, label FROM whitelist_ips ORDER BY id DESC LIMIT 6');
  return { scope: 'All Sites', blocked, logs, alerts, whitelist };
}

function localSummary(question, { scope, blocked, logs, alerts, whitelist }, metrics) {
  const q = question.toLowerCase();
  if (q.includes('block') || q.includes('ip') || q.includes('hacker')) {
    const items = blocked.slice(0, 5).map((b) => `- \`${b.ip}\` — ${b.attack_type} (\`${b.confidence}%\`)`).join('\n') || '- None';
    return `**Active Blocked IPs — ${scope} (${blocked.length})**\n${items}`;
  }
  if (q.includes('alert') || q.includes('last') || q.includes('incident')) {
    const last = alerts[0];
    return last
      ? `**Latest Alert — ${scope} (${last.severity})**\n- **Title:** ${last.title}\n- **Detail:** ${last.message}`
      : `**Security Alerts — ${scope}**\n- No active alerts right now.`;
  }
  if (q.includes('log') || q.includes('traffic') || q.includes('visit')) {
    const recent = logs.slice(0, 4).map((l) => `- \`${l.ip}\` \`${l.path}\` → **${l.verdict}** (\`${l.ml_score}%\`)`).join('\n') || '- No logs yet';
    return `**Recent Traffic — ${scope}**\n${recent}`;
  }
  if (q.includes('ml') || q.includes('model') || q.includes('accuracy') || q.includes('xgb')) {
    return `**XGBoost ML Engine**\n- **Accuracy:** \`${metrics?.accuracy_pct ?? 98.93}%\`\n- **F1-Score:** \`${metrics?.f1_pct ?? 98.99}%\``;
  }
  if (q.includes('white') || q.includes('safe')) {
    const list = whitelist.map((w) => `- \`${w.ip}\` (${w.label})`).join('\n') || '- None';
    return `**Trusted Whitelist — ${scope} (${whitelist.length})**\n${list}`;
  }
  return `**Offline Mode — ${scope} (API Busy / No Internet)**\n- **Blocked IPs:** \`${blocked.length}\` | **Alerts:** \`${alerts.length}\`\n- Ask about Blocked IPs, Alerts, Logs, or ML while offline.`;
}

export async function askSocAssistant(question, pool, metrics, siteContext = null) {
  const isSoc = SOC_QUESTION_RE.test(question);
  const socData = isSoc ? await fetchSocData(pool, siteContext) : null;

  const geminiKey = process.env.GEMINI_API_KEY;
  if (geminiKey && !geminiKey.startsWith('your_')) {
    const prompt = isSoc
      ? `You are AegisFlow SOC Assistant. Answer using this live MySQL security data (scoped to ${socData.scope}). ${FORMAT_GUIDE}\nData: ${JSON.stringify({ accuracy: metrics?.accuracy_pct ?? 98.93, ...socData })}\n\nQuestion: ${question}`
      : `You are a helpful AI assistant. Answer the user's question directly and accurately on ANY topic (never refuse as out-of-scope or bring up SOC logs). ${FORMAT_GUIDE}\n\nQuestion: ${question}`;

    const models = [...new Set([process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite', 'gemini-2.5-flash-lite', 'gemini-flash-lite-latest'])];
    for (const model of models) {
      try {
        const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(geminiKey)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] }),
          signal: AbortSignal.timeout(7000),
        });
        const data = await res.json();
        const reply = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
        if (reply) return { reply, mode: 'gemini' };
        if (data?.error?.message) console.warn(`[SOC Chat ${model}]`, res.status, data.error.message);
      } catch (err) {
        console.warn(`[SOC Chat ${model} Failed]`, err.message);
      }
    }
  }

  return { reply: localSummary(question, socData || (await fetchSocData(pool, siteContext)), metrics), mode: 'local-db' };
}
