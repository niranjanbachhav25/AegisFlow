import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.DUMMY_PORT || 3000);
const AEGISFLOW_GATEWAY = process.env.AEGISFLOW_URL || 'http://localhost:4000/api/gateway/visit';

const DESTINATIONS = [
  { id: 1, name: 'Goa Beach Escape', city: 'Goa', category: 'Beach', days: '4D / 3N', price: 11999, rating: 4.8, tag: 'Popular', desc: 'Sunsets, coastal forts, water sports, and boutique beach stays.' },
  { id: 2, name: 'Manali Snow Retreat', city: 'Manali', category: 'Mountain', days: '5D / 4N', price: 14499, rating: 4.9, tag: 'Winter Pick', desc: 'Solang Valley, Rohtang pass views, and riverside pine cottages.' },
  { id: 3, name: 'Royal Jaipur Heritage', city: 'Jaipur', category: 'Heritage', days: '3D / 2N', price: 9499, rating: 4.7, tag: 'Culture', desc: 'Amber Fort, Hawa Mahal, traditional bazaars, and palace dining.' },
  { id: 4, name: 'Kerala Backwaters Cruise', city: 'Alleppey', category: 'Nature', days: '4D / 3N', price: 15999, rating: 4.9, tag: 'Top Rated', desc: 'Private houseboat cruise, Munnar tea gardens, and Ayurvedic spa.' },
  { id: 5, name: 'Ladakh High Passes', city: 'Leh', category: 'Adventure', days: '6D / 5N', price: 22999, rating: 4.8, tag: 'Adventure', desc: 'Pangong Lake, Nubra Valley, and scenic Himalayan bike routes.' },
  { id: 6, name: 'Andaman Island Hop', city: 'Port Blair', category: 'Beach', days: '5D / 4N', price: 24499, rating: 4.8, tag: 'Honeymoon', desc: 'Radhanagar Beach, coral snorkeling, and ferry island transfers.' },
];

const FLIGHTS = [
  { id: 'AT-204', from: 'Mumbai', to: 'Goa', airline: 'AeroIndia', depart: '07:15 AM', arrive: '08:30 AM', duration: '1h 15m', price: 4299 },
  { id: 'AT-418', from: 'Delhi', to: 'Manali (Bhuntar)', airline: 'SkyVista', depart: '09:40 AM', arrive: '11:05 AM', duration: '1h 25m', price: 6899 },
  { id: 'AT-512', from: 'Pune', to: 'Jaipur', airline: 'AeroIndia', depart: '01:20 PM', arrive: '03:10 PM', duration: '1h 50m', price: 4999 },
  { id: 'AT-709', from: 'Bengaluru', to: 'Kochi', airline: 'CloudJet', depart: '04:45 PM', arrive: '05:55 PM', duration: '1h 10m', price: 3799 },
  { id: 'AT-881', from: 'Delhi', to: 'Leh', airline: 'SkyVista', depart: '06:30 AM', arrive: '07:55 AM', duration: '1h 25m', price: 7499 },
];

const HOTELS = [
  { id: 'H-101', name: 'Palm Breeze Resort', city: 'Goa', stars: 4.7, room: 'Ocean View Suite', pricePerNight: 4800 },
  { id: 'H-102', name: 'Pinecrest Chalet', city: 'Manali', stars: 4.9, room: 'Mountain Balcony', pricePerNight: 5200 },
  { id: 'H-103', name: 'Haveli Courtyard Inn', city: 'Jaipur', stars: 4.6, room: 'Heritage Deluxe', pricePerNight: 3900 },
  { id: 'H-104', name: 'Lagoon Lotus Villa', city: 'Alleppey', stars: 4.8, room: 'Waterfront Cottage', pricePerNight: 6100 },
];

const USERS = new Map([
  ['alice@aerotrail.com', { email: 'alice@aerotrail.com', password: 'alice123', name: 'Alice Sharma', city: 'Pune' }],
  ['bob@aerotrail.com', { email: 'bob@aerotrail.com', password: 'bob123', name: 'Bob Patil', city: 'Dhule' }],
]);

const BOOKINGS = [
  { id: 'BK-90412', email: 'alice@aerotrail.com', item: 'Goa Beach Escape (4D / 3N)', travelers: 2, date: '2026-12-22', total: 23998, status: 'Confirmed' },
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
  <title>403 Access Denied — AeroTrail Security</title>
  <style>
    body { margin:0; min-height:100vh; display:grid; place-items:center; font-family:system-ui,-apple-system,sans-serif; background:#0f172a; color:#e2e8f0; padding:24px; }
    .box { max-width:540px; width:100%; background:#1e293b; border:1px solid #ef4444; border-radius:16px; padding:28px; box-shadow:0 24px 60px rgba(0,0,0,0.45); }
    h1 { margin:0 0 8px; color:#fca5a5; font-size:21px; }
    p { color:#cbd5e1; line-height:1.55; font-size:14px; }
    .meta { margin-top:16px; padding:12px; border-radius:10px; background:#0f172a; font-family:monospace; font-size:12.5px; color:#94a3b8; }
    .meta strong { color:#38bdf8; }
  </style>
</head>
<body>
  <div class="box">
    <h1>403 — Access Blocked by Security Firewall</h1>
    <p>Suspicious or unauthorized activity was detected from your IP address while accessing <strong>AeroTrail Travel</strong>. Your IP has been blocked to protect customer bookings and privacy.</p>
    <div class="meta">
      <div>Client IP: <strong>${info.ip}</strong></div>
      <div>Reason: <strong>${info.threatType || 'Security Policy Violation'}</strong></div>
      <div>Status: <strong>${info.verdict || 'BLOCKED'}</strong></div>
    </div>
    <p style="margin-top:16px; font-size:12.5px; color:#94a3b8;">Contact the site administrator if you believe this block was triggered in error.</p>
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
        host: 'aerotrail-travel.com',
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

  // 1. Main Travel Storefront HTML
  if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/home',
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

  // 2. Customer Registration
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
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, threatType: gate.data.threatType, message: gate.data.message });
    }
    if (!name || !email || password.length < 4) {
      return sendJson(res, 400, { ok: false, message: 'Enter full name, email, and a password (4+ chars).' });
    }
    if (USERS.has(email)) {
      return sendJson(res, 409, { ok: false, message: 'Account already exists for this email.' });
    }
    const user = { email, password, name, city: 'India' };
    USERS.set(email, user);
    return sendJson(res, 201, { ok: true, user: { email, name, city: user.city } });
  }

  // 3. Customer Login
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
            ? 'Unusual login activity detected. Complete security verification.'
            : 'Access blocked due to suspicious activity from your IP address.',
      });
    }
    if (!isValid) {
      return sendJson(res, 401, { ok: false, message: 'Invalid email or password.' });
    }
    failedByIp.set(clientIp, 0);
    return sendJson(res, 200, { ok: true, user: { email: userRec.email, name: userRec.name, city: userRec.city } });
  }

  // 4. Destinations / Packages Search
  if (req.method === 'GET' && pathname === '/api/destinations') {
    const q = (url.searchParams.get('q') || '').trim();
    const category = (url.searchParams.get('category') || 'All').trim();
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/destinations',
      method: 'GET',
      userAgent,
      payload: q ? `q=${q}` : '',
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Request blocked by security firewall.' });
    }
    const items = DESTINATIONS.filter((d) => {
      const matchCat = category === 'All' || d.category === category;
      const matchQ = !q || d.name.toLowerCase().includes(q.toLowerCase()) || d.city.toLowerCase().includes(q.toLowerCase());
      return matchCat && matchQ;
    });
    return sendJson(res, 200, { ok: true, items });
  }

  // 5. Flights Search
  if (req.method === 'GET' && pathname === '/api/flights') {
    const q = (url.searchParams.get('q') || '').trim();
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/flights',
      method: 'GET',
      userAgent,
      payload: q ? `route=${q}` : '',
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Request blocked by security firewall.' });
    }
    const items = FLIGHTS.filter((f) => !q || `${f.from} ${f.to} ${f.airline}`.toLowerCase().includes(q.toLowerCase()));
    return sendJson(res, 200, { ok: true, items });
  }

  // 6. Hotels Browse
  if (req.method === 'GET' && pathname === '/api/hotels') {
    const q = (url.searchParams.get('q') || '').trim();
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/hotels',
      method: 'GET',
      userAgent,
      payload: q ? `city=${q}` : '',
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Request blocked by security firewall.' });
    }
    const items = HOTELS.filter((h) => !q || `${h.name} ${h.city}`.toLowerCase().includes(q.toLowerCase()));
    return sendJson(res, 200, { ok: true, items });
  }

  // 7. My Bookings & New Trip Booking
  if (req.method === 'GET' && pathname === '/api/bookings') {
    const email = (url.searchParams.get('email') || '').trim().toLowerCase();
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/my-bookings',
      method: 'GET',
      userAgent,
      payload: '',
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Request blocked by security firewall.' });
    }
    const items = email ? BOOKINGS.filter((b) => b.email === email) : [];
    return sendJson(res, 200, { ok: true, items });
  }

  if (req.method === 'POST' && pathname === '/api/bookings') {
    const body = await readBody(req);
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/bookings/create',
      method: 'POST',
      userAgent,
      payload: `item=${body.item || ''}`,
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Booking blocked by security firewall.' });
    }
    const booking = {
      id: `BK-${Math.floor(10000 + Math.random() * 89999)}`,
      email: String(body.email || 'guest@aerotrail.com').toLowerCase(),
      item: String(body.item || 'Holiday Trip'),
      travelers: Number(body.travelers || 1),
      date: String(body.date || '2026-12-28'),
      total: Number(body.total || 9999),
      status: 'Confirmed',
    };
    BOOKINGS.unshift(booking);
    return sendJson(res, 201, { ok: true, booking });
  }

  // 8. Travel Support Inquiry
  if (req.method === 'POST' && pathname === '/api/contact') {
    const body = await readBody(req);
    const gate = await monitorWithAegisFlow({
      ip: clientIp,
      pathVal: '/contact',
      method: 'POST',
      userAgent,
      payload: String(body.message || ''),
      failedAttempts: 0,
      statusCode: 200,
    });
    if (!gate.data.allowed) {
      return sendJson(res, gate.status, { ok: false, verdict: gate.data.verdict, message: 'Message blocked by security firewall.' });
    }
    return sendJson(res, 200, { ok: true, message: 'Thank you! Our travel desk will reach out within 2 hours.' });
  }

  // 9. Any other URL (including Honeypot traps like /wp-admin, /wp-login.php, /.env, /phpmyadmin)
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
  console.log(`AeroTrail Travel Website (monitored by AegisFlow) running at http://localhost:${PORT}`);
});
