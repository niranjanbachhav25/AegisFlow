import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.DUMMY_PORT || 3000);
const AEGISFLOW_GATEWAY = process.env.AEGISFLOW_URL || 'http://localhost:4000/api/gateway/visit';

const PRODUCTS = [
  { id: 1, name: 'AeroPulse Wireless Headphones', category: 'Audio', price: 4999, rating: 4.8, tag: 'Bestseller', img: 'https://images.unsplash.com/photo-1505740420928-5e560c06d30e?auto=format&fit=crop&w=600&q=80' },
  { id: 2, name: 'ChronoX Smart Watch Pro', category: 'Wearables', price: 8499, rating: 4.9, tag: 'New', img: 'https://images.unsplash.com/photo-1523275335684-37898b6baf30?auto=format&fit=crop&w=600&q=80' },
  { id: 3, name: 'UrbanTrail Travel Backpack 32L', category: 'Travel', price: 2799, rating: 4.7, tag: 'Travel Pick', img: 'https://images.unsplash.com/photo-1553062407-98eeb64c6a62?auto=format&fit=crop&w=600&q=80' },
  { id: 4, name: 'StrideRunner Sneakers', category: 'Fashion', price: 3599, rating: 4.6, tag: 'Trending', img: 'https://images.unsplash.com/photo-1542291026-7eec264c27ff?auto=format&fit=crop&w=600&q=80' },
  { id: 5, name: 'Lumina Mechanical Keyboard', category: 'Tech', price: 5499, rating: 4.9, tag: 'Pro', img: 'https://images.unsplash.com/photo-1511467687858-23d96c32e4ae?auto=format&fit=crop&w=600&q=80' },
  { id: 6, name: 'Polaris Polarized Sunglasses', category: 'Travel', price: 1899, rating: 4.5, tag: 'Summer', img: 'https://images.unsplash.com/photo-1572635196237-14b3f281503f?auto=format&fit=crop&w=600&q=80' },
];

const USERS = new Map([
  ['alice@novamart.com', { email: 'alice@novamart.com', password: 'alice123', name: 'Alice Sharma', city: 'Pune' }],
  ['bob@novamart.com', { email: 'bob@novamart.com', password: 'bob123', name: 'Bob Patil', city: 'Dhule' }],
]);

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
  <title>403 Access Denied — NovaMart Security</title>
  <style>
    body { margin:0; min-height:100vh; display:grid; place-items:center; font-family:system-ui,-apple-system,sans-serif; background:#0f172a; color:#e2e8f0; padding:24px; }
    .box { max-width:540px; width:100%; background:#1e293b; border:1px solid #ef4444; border-radius:16px; padding:28px; box-shadow:0 24px 60px rgba(0,0,0,0.45); }
    h1 { margin:0 0 8px; color:#fca5a5; font-size:22px; }
    p { color:#cbd5e1; line-height:1.55; font-size:14px; }
    .meta { margin-top:16px; padding:12px; border-radius:10px; background:#0f172a; font-family:monospace; font-size:12.5px; color:#94a3b8; }
    .meta strong { color:#38bdf8; }
  </style>
</head>
<body>
  <div class="box">
    <h1>403 — Access Blocked by Security Firewall</h1>
    <p>Suspicious or malicious activity was detected from your IP address while accessing <strong>NovaMart</strong>. Your request has been blocked to protect customer data and privacy.</p>
    <div class="meta">
      <div>Client IP: <strong>${info.ip}</strong></div>
      <div>Reason: <strong>${info.threatType || 'Security Policy Violation'}</strong></div>
      <div>Status: <strong>${info.verdict || 'BLOCKED'}</strong></div>
    </div>
    <p style="margin-top:16px; font-size:12.5px; color:#94a3b8;">If you believe this is an error, please contact the site administrator to review and unblock your IP.</p>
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
    const resp = await fetch(AEGISFLOW_GATEWAY, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ip,
        host: 'novamart-shop.com',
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

  // 1. Serve main shopping storefront (silently monitored!)
  if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/',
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

  // 2. Customer Sign Up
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
      return sendJson(res, 400, { ok: false, message: 'Please enter name, email, and a password (4+ chars).' });
    }
    if (USERS.has(email)) {
      return sendJson(res, 409, { ok: false, message: 'An account with this email already exists.' });
    }
    const user = { email, password, name, city: 'India' };
    USERS.set(email, user);
    return sendJson(res, 201, { ok: true, user: { email, name, city: user.city } });
  }

  // 3. Customer Login (silently monitored by AegisFlow + XGBoost .pkl)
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
            ? 'Unusual login activity detected. Please complete security verification.'
            : 'Access blocked due to suspicious activity from your IP address.',
      });
    }

    if (!isValid) {
      return sendJson(res, 401, {
        ok: false,
        message: 'Invalid email or password. Please try again.',
      });
    }

    failedByIp.set(clientIp, 0);
    return sendJson(res, 200, {
      ok: true,
      user: { email: userRec.email, name: userRec.name, city: userRec.city },
    });
  }

  // 4. Product Catalog & Search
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
        message: 'Request blocked by security policy.',
      });
    }

    const items = PRODUCTS.filter((p) => {
      const matchCat = category === 'All' || p.category === category;
      const matchQ = !q || p.name.toLowerCase().includes(q.toLowerCase()) || p.category.toLowerCase().includes(q.toLowerCase());
      return matchCat && matchQ;
    });

    return sendJson(res, 200, { ok: true, items });
  }

  // 5. Order Checkout
  if (req.method === 'POST' && pathname === '/api/checkout') {
    const body = await readBody(req);
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/checkout',
      method: 'POST',
      userAgent,
      payload: JSON.stringify(body || {}),
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Checkout blocked by firewall.' });
    }
    return sendJson(res, 200, {
      ok: true,
      orderId: `NM-${Math.floor(100000 + Math.random() * 900000)}`,
      message: 'Order placed successfully! Confirmation sent.',
    });
  }

  // 6. Any other path (e.g. /.env, /admin, /wp-login) -> silently evaluated & blocked if hacker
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
  res.end('404 Page Not Found');
});

server.listen(PORT, () => {
  console.log(`NovaMart Real Storefront (monitored by AegisFlow) running at http://localhost:${PORT}`);
});
