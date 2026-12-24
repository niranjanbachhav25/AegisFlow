import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.NOVASHOP_PORT || 3001);
const SITE_HOST = process.env.NOVASHOP_SITE_HOST || 'novashop-demo.com';
const SITE_KEY = process.env.NOVASHOP_SITE_KEY || '';
const AEGISFLOW_GATEWAY = process.env.AEGISFLOW_URL || 'http://localhost:4000/api/gateway/visit';

const PRODUCTS = [
  { id: 'NS-101', name: 'Pulse ANC Headphones', category: 'Audio', price: 6499, rating: 4.8, badge: 'Bestseller', stock: 18, desc: 'Adaptive noise cancellation, 42-hour battery, Bluetooth 5.4.' },
  { id: 'NS-102', name: 'Orbit Mechanical Keyboard', category: 'Accessories', price: 4299, rating: 4.9, badge: 'Hot', stock: 24, desc: 'Hot-swappable tactile switches, aluminum frame, compact 75% layout.' },
  { id: 'NS-103', name: 'Lumen 4K Webcam', category: 'Workspace', price: 5199, rating: 4.7, badge: 'New', stock: 12, desc: 'Auto-framing HDR optics, dual studio mics, magnetic privacy shutter.' },
  { id: 'NS-104', name: 'Volt 100W GaN Charger', category: 'Power', price: 2899, rating: 4.8, badge: 'Popular', stock: 41, desc: 'Triple USB-C fast charging compact adapter for laptop & phone.' },
  { id: 'NS-105', name: 'Arc Ultralight Smart Watch', category: 'Wearables', price: 8999, rating: 4.6, badge: 'Trending', stock: 9, desc: 'AMOLED display, GPS tracking, SpO2 monitor, 10-day battery life.' },
  { id: 'NS-106', name: 'Drift Ergonomic Mouse', category: 'Accessories', price: 2499, rating: 4.7, badge: 'Value', stock: 33, desc: 'Dual-mode wireless precision sensor with silent micro-switches.' },
];

const USERS = new Map([
  ['maya@novashop.com', { email: 'maya@novashop.com', password: 'maya123', name: 'Maya Kulkarni', city: 'Nashik' }],
  ['ryan@novashop.com', { email: 'ryan@novashop.com', password: 'ryan123', name: 'Ryan Verma', city: 'Mumbai' }],
]);

const ORDERS = [
  { id: 'ORD-50281', email: 'maya@novashop.com', items: 'Pulse ANC Headphones (x1)', total: 6499, date: '2026-12-20', status: 'Delivered' },
];

const failedByIp = new Map();

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  });
  res.end(JSON.stringify(data));
}

function sendBlockedHtml(res, info) {
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>403 Access Denied — NovaShop Security</title>
  <style>
    body { margin:0; min-height:100vh; display:grid; place-items:center; font-family:system-ui,-apple-system,sans-serif; background:#111315; color:#fff7ed; padding:24px; }
    .box { max-width:540px; width:100%; background:#181c20; border:1px solid #f43f5e; border-radius:16px; padding:28px; box-shadow:0 24px 60px rgba(0,0,0,0.55); }
    h1 { margin:0 0 8px; color:#fda4af; font-size:21px; }
    p { color:#cbd5e1; line-height:1.55; font-size:14px; }
    .meta { margin-top:16px; padding:12px; border-radius:10px; background:#111315; font-family:monospace; font-size:12.5px; color:#b8b2a6; }
    .meta strong { color:#fdba74; }
  </style>
</head>
<body>
  <div class="box">
    <h1>403 — Blocked by AegisFlow Firewall</h1>
    <p>Suspicious or unauthorized activity was detected from your IP address while accessing <strong>NovaShop Storefront (${SITE_HOST})</strong>. Your IP has been isolated and blocked for this site.</p>
    <div class="meta">
      <div>Site: <strong>${SITE_HOST}</strong></div>
      <div>Client IP: <strong>${info.ip}</strong></div>
      <div>Reason: <strong>${info.threatType || 'Security Policy Violation'}</strong></div>
      <div>Verdict: <strong>${info.verdict || 'BLOCKED'}</strong></div>
      ${info.attackTechnique ? `<div>MITRE ATT&CK: <strong>${info.attackTechnique}</strong></div>` : ''}
    </div>
    <p style="margin-top:16px; font-size:12.5px; color:#94a3b8;">Notice: this block is isolated to <strong>${SITE_HOST}</strong> inside AegisFlow Multi-Tenant SOC.</p>
  </div>
</body>
</html>`;
  res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function readBody(req) {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => {
      raw += c;
      if (raw.length > 1e6) req.destroy();
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        resolve({ raw });
      }
    });
  });
}

function getClientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  if (xff) return xff;
  return (req.socket.remoteAddress || '127.0.0.1').replace('::ffff:', '');
}

async function monitorWithAegisFlow({ ip, pathVal, method, userAgent, payload, failedAttempts, statusCode }) {
  try {
    const headers = {
      'Content-Type': 'application/json',
      ...(SITE_KEY ? { 'X-Site-Key': SITE_KEY } : {}),
    };
    const resp = await fetch(AEGISFLOW_GATEWAY, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        ip,
        host: SITE_HOST,
        path: pathVal,
        method,
        userAgent,
        payload,
        failedAttempts,
        statusCode,
      }),
      signal: AbortSignal.timeout(2000),
    });
    const data = await resp.json();
    return { status: resp.status, data };
  } catch {
    return { status: 200, data: { allowed: true, verdict: 'ALLOWED' } };
  }
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return sendJson(res, 204, {});

  const url = new URL(req.url || '/', `http://localhost:${PORT}`);
  const pathname = url.pathname;
  const clientIp = getClientIp(req);
  const userAgent = String(req.headers['user-agent'] || 'Mozilla/5.0');

  // 1. Main Storefront HTML
  if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/shop',
      method: 'GET',
      userAgent,
      payload: url.search || '',
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed && gate.status === 403) {
      return sendBlockedHtml(res, { ip: clientIp, ...gate.data });
    }
    const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf-8');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }

  // 2. Product Catalog Search
  if (req.method === 'GET' && pathname === '/api/products') {
    const q = (url.searchParams.get('q') || '').trim();
    const category = (url.searchParams.get('category') || 'All').trim();
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/products',
      method: 'GET',
      userAgent,
      payload: q ? `q=${q}` : '',
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, {
        ok: false,
        verdict: gate.data.verdict,
        threatType: gate.data.threatType,
        message: gate.data.message || 'Request blocked by AegisFlow.',
      });
    }
    const items = PRODUCTS.filter((p) => {
      const matchCat = category === 'All' || p.category === category;
      const matchQ =
        !q ||
        p.name.toLowerCase().includes(q.toLowerCase()) ||
        p.desc.toLowerCase().includes(q.toLowerCase()) ||
        p.category.toLowerCase().includes(q.toLowerCase());
      return matchCat && matchQ;
    });
    return sendJson(res, 200, { ok: true, items });
  }

  // 3. Customer Registration
  if (req.method === 'POST' && pathname === '/api/register') {
    const body = await readBody(req);
    const name = String(body.name || '').trim();
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/register',
      method: 'POST',
      userAgent,
      payload: `name=${name}&email=${email}`,
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, {
        ok: false,
        verdict: gate.data.verdict,
        threatType: gate.data.threatType,
        message: gate.data.message,
      });
    }
    if (!name || !email || password.length < 4) {
      return sendJson(res, 400, { ok: false, message: 'Enter name, email, and password (4+ characters).' });
    }
    if (USERS.has(email)) {
      return sendJson(res, 409, { ok: false, message: 'An account already exists with this email.' });
    }
    const user = { email, password, name, city: 'India' };
    USERS.set(email, user);
    return sendJson(res, 201, { ok: true, user: { email, name, city: user.city } });
  }

  // 4. Customer Login (tracks failed attempts per IP)
  if (req.method === 'POST' && pathname === '/api/login') {
    const body = await readBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const userRec = USERS.get(email);
    const isValid = Boolean(userRec && userRec.password === password);

    const prevFails = failedByIp.get(clientIp) || 0;
    const nextFails = isValid ? 0 : prevFails + 1;
    failedByIp.set(clientIp, nextFails);

    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/login',
      method: 'POST',
      userAgent,
      payload: `email=${email}&password=${password}`,
      failedAttempts: nextFails,
      statusCode: isValid ? 200 : 401,
    });

    if (!gate.data.allowed) {
      return sendJson(res, gate.status, {
        ok: false,
        verdict: gate.data.verdict,
        threatType: gate.data.threatType,
        message:
          gate.data.verdict === 'CHALLENGE_CAPTCHA'
            ? 'Unusual login activity detected on NovaShop. Security challenge required.'
            : 'Access blocked on NovaShop due to suspicious activity from your IP.',
      });
    }
    if (!isValid) {
      return sendJson(res, 401, { ok: false, message: 'Invalid email or password.' });
    }
    failedByIp.set(clientIp, 0);
    return sendJson(res, 200, { ok: true, user: { email: userRec.email, name: userRec.name, city: userRec.city } });
  }

  // 5. Orders & Checkout
  if (req.method === 'GET' && pathname === '/api/orders') {
    const email = (url.searchParams.get('email') || '').trim().toLowerCase();
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/orders',
      method: 'GET',
      userAgent,
      payload: '',
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Blocked by AegisFlow firewall.' });
    }
    const items = email ? ORDERS.filter((o) => o.email === email) : [];
    return sendJson(res, 200, { ok: true, items });
  }

  if (req.method === 'POST' && pathname === '/api/checkout') {
    const body = await readBody(req);
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/checkout',
      method: 'POST',
      userAgent,
      payload: `items=${body.items || ''}&coupon=${body.coupon || ''}`,
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, {
        ok: false,
        verdict: gate.data.verdict,
        threatType: gate.data.threatType,
        message: 'Checkout blocked by AegisFlow firewall.',
      });
    }
    const order = {
      id: `ORD-${Math.floor(10000 + Math.random() * 89999)}`,
      email: String(body.email || 'guest@novashop.com').toLowerCase(),
      items: String(body.items || 'NovaShop Order'),
      total: Number(body.total || 0),
      date: new Date().toISOString().slice(0, 10),
      status: 'Confirmed',
    };
    ORDERS.unshift(order);
    return sendJson(res, 201, { ok: true, order });
  }

  // 6. Customer Support Inquiry
  if (req.method === 'POST' && pathname === '/api/support') {
    const body = await readBody(req);
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/support',
      method: 'POST',
      userAgent,
      payload: String(body.message || ''),
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Message blocked by AegisFlow firewall.' });
    }
    return sendJson(res, 200, { ok: true, message: 'Thanks! NovaShop Support will reply within 24 hours.' });
  }

  // 7. Catch-all routes (including honeypots: /wp-admin, /.env, /phpmyadmin, etc.)
  const gate = await monitorWithAegisFlow({
    ip: clientIp,
    pathVal: pathname,
    method: req.method || 'GET',
    userAgent,
    payload: url.search || '',
    failedAttempts: 0,
    statusCode: 404,
  });
  if (!gate.data.allowed) {
    return sendBlockedHtml(res, { ip: clientIp, ...gate.data });
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('404 Page Not Found — NovaShop');
});

server.listen(PORT, () => {
  console.log(`NovaShop Storefront (${SITE_HOST}, monitored by AegisFlow) running at http://localhost:${PORT}`);
});
