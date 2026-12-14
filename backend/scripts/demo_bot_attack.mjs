/**
 * AegisFlow Live Bot Attack Simulator (for College Presentation / Viva)
 * Run: cd backend && npm run bot-demo
 *
 * Tests 3 realistic bot scenarios using simulated external attacker IPs
 * (so your own localhost browser is not locked out during the demo):
 *   1. Automated Scraper Bot (python-requests -> CAPTCHA Challenge)
 *   2. Brute-Force Login Bot (6 rapid attempts on AeroTrail /api/login -> Auto-Block)
 *   3. Honeypot & Scanner Bot via n8n Webhook -> XGBoost -> MySQL Block
 */

const AEROTRAIL_URL = process.env.AEROTRAIL_URL || 'http://127.0.0.1:3000';
const N8N_WEBHOOK_URL = process.env.N8N_WEBHOOK_URL || 'http://127.0.0.1:5678/webhook/aegisflow-nginx-ingest';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const randOctet = () => Math.floor(20 + Math.random() * 200);

async function runBotDemo() {
  console.log('\n=== AegisFlow Live Bot Attack Demo ===\n');

  // Scenario 1: Scraper Bot (python-requests User-Agent)
  const scraperIp = `198.51.100.${randOctet()}`;
  console.log(`[1] Scraper Bot (${scraperIp}) scanning /api/destinations with python-requests...`);
  try {
    const res = await fetch(`${AEROTRAIL_URL}/api/destinations?q=goa`, {
      headers: {
        'User-Agent': 'python-requests/2.31.0',
        'X-Forwarded-For': scraperIp,
      },
    });
    const data = await res.json();
    console.log(`    HTTP ${res.status} -> Verdict: ${data.verdict} (${data.message || 'Checked'})\n`);
  } catch (err) {
    console.log(`    Failed to reach AeroTrail (${err.message}). Make sure :3000 and :4000 are running.\n`);
  }

  await sleep(700);

  // Scenario 2: Brute-Force Login Bot (6 wrong passwords)
  const bruteIp = `45.95.147.${randOctet()}`;
  console.log(`[2] Brute-Force Bot (${bruteIp}) attacking AeroTrail /api/login (6 attempts)...`);
  for (let i = 1; i <= 6; i++) {
    try {
      const res = await fetch(`${AEROTRAIL_URL}/api/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Mozilla/5.0 BruteBot/1.0',
          'X-Forwarded-For': bruteIp,
        },
        body: JSON.stringify({ email: 'alice@aerotrail.com', password: `wrongpass${i}` }),
      });
      const data = await res.json();
      console.log(`    Attempt ${i}: HTTP ${res.status} | Verdict: ${data.verdict || 'INVALID'} | ${data.threatType || data.message}`);
    } catch (err) {
      console.log(`    Attempt ${i}: Error (${err.message})`);
    }
    await sleep(450);
  }
  console.log('');

  // Scenario 3: Honeypot / sqlmap Bot through n8n -> XGBoost -> MySQL
  const scannerIp = `185.220.101.${randOctet()}`;
  const rawNginxLog = `${scannerIp} - - [14/Dec/2026:21:40:00 +0530] "GET /wp-admin HTTP/1.1" 403 180 "-" "sqlmap/1.7"`;
  console.log(`[3] Scanner Bot (${scannerIp}) hitting /wp-admin via n8n Webhook -> XGBoost...`);
  try {
    const res = await fetch(N8N_WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rawLog: rawNginxLog, host: 'aerotrail-travel.com' }),
      signal: AbortSignal.timeout(3000),
    });
    const data = await res.json();
    console.log(`    n8n Response -> Verdict: ${data.verdict} | Auto-Blocked in MySQL: ${data.autoBlocked} | Score: ${data.log?.ml_score}%`);
  } catch (err) {
    console.log(`    n8n Webhook skipped (${err.message}) — start n8n & publish workflow to include n8n stage.`);
  }

  console.log('\nDemo complete! Check http://localhost:5173 (SOC Dashboard) and http://localhost:5678 (n8n Executions).\n');
}

runBotDemo();
