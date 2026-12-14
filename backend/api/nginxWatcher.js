import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Watches an Nginx access.log file and forwards each new log line
 * to n8n Webhook (primary) or directly to AegisFlow Backend (fallback).
 */
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_LOG = path.resolve(__dirname, '..', 'nginx', 'logs', 'access.log');
const LOG_FILE = path.resolve(process.env.NGINX_LOG_PATH || DEFAULT_LOG);
const N8N_WEBHOOK = process.env.N8N_WEBHOOK_URL || 'http://localhost:5678/webhook/aegisflow-nginx-ingest';
const FALLBACK_API = process.env.AEGISFLOW_INGEST_URL || 'http://localhost:4000/api/gateway/ingest-nginx';

fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
if (!fs.existsSync(LOG_FILE)) {
  fs.writeFileSync(LOG_FILE, '', 'utf-8');
}

let offset = fs.statSync(LOG_FILE).size;
let partial = '';

async function forwardLine(rawLog) {
  // 1. Try sending to n8n webhook first: Nginx -> n8n -> Flask ML -> MySQL
  try {
    const res = await fetch(N8N_WEBHOOK, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rawLog, host: 'aerotrail-travel.com' }),
      signal: AbortSignal.timeout(1800),
    });
    if (res.ok) {
      console.log(`[n8n] Forwarded log -> ${rawLog.slice(0, 90)}`);
      return;
    }
  } catch {
    // n8n not running yet; use direct backend fallback
  }

  // 2. Fallback directly to Node SOC API: Nginx -> AegisFlow API -> Flask ML -> MySQL
  try {
    const res = await fetch(FALLBACK_API, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ logText: rawLog }),
      signal: AbortSignal.timeout(2500),
    });
    const data = await res.json();
    const first = data?.results?.[0];
    console.log(
      `[AegisFlow] ${first?.verdict || res.status} | score=${first?.mlScore ?? '-'}% | ${first?.parsed?.path || ''}`
    );
  } catch (err) {
    console.error(`[Watcher Error] ${err.message}`);
  }
}

function readNewChunks() {
  const stats = fs.statSync(LOG_FILE);
  if (stats.size < offset) offset = 0; // log rotated/truncated
  if (stats.size === offset) return;

  const stream = fs.createReadStream(LOG_FILE, { start: offset, end: stats.size - 1, encoding: 'utf-8' });
  let chunkData = '';
  stream.on('data', (c) => { chunkData += c; });
  stream.on('end', () => {
    offset = stats.size;
    const lines = (partial + chunkData).split(/\r?\n/);
    partial = lines.pop() || '';
    for (const line of lines) {
      const clean = line.trim();
      if (clean) forwardLine(clean);
    }
  });
}

console.log('=== AegisFlow Nginx -> n8n Log Watcher ===');
console.log(`Watching log : ${LOG_FILE}`);
console.log(`Primary (n8n): ${N8N_WEBHOOK}`);
console.log(`Fallback API : ${FALLBACK_API}`);

fs.watchFile(LOG_FILE, { interval: 750 }, readNewChunks);
