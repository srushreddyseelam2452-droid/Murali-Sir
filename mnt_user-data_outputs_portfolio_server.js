// Backend for Dr. Murali's portfolio. Zero dependencies: only Node 16+ built-ins.
// Run:  ADMIN_PASSWORD="choose-a-strong-one" node server.js   then open http://localhost:3000
// Keep index.html in the same folder. Data is stored in data.json beside this file.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), zlib = require('zlib');
// Optional env vars: NOTIFY_WEBHOOK_URL (forwards each contact message to Slack/Discord/Make/Zapier so none are lost on free hosting), ADMIN_PASSWORD, PORT, SITE_URL (public https URL, no trailing slash), DATA_DIR (folder on a persistent disk), TRUST_PROXY=1 (when behind Render/Cloudflare).
const PORT = process.env.PORT || 3000, SITE = (process.env.SITE_URL || '').replace(/\/+$/, '');
const DATA_DIR = process.env.DATA_DIR || __dirname; fs.mkdirSync(DATA_DIR, { recursive: true });
const DB = path.join(DATA_DIR, 'data.json');
const sha = (s) => crypto.createHash('sha256').update(s).digest();
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const safeEq = (a, b) => crypto.timingSafeEqual(sha(String(a)), sha(String(b)));

let db;
try { db = JSON.parse(fs.readFileSync(DB, 'utf8')); } catch {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  const salt = crypto.randomBytes(16).toString('hex');
  db = { secret: crypto.randomBytes(32).toString('hex'), user: { name: 'admin', salt, hash: hashPw(pw, salt) }, content: null, messages: [] };
  save();
  console.log(`\nFirst run. Admin login -> username: admin   password: ${pw}\n(Change it from the Admin panel after signing in.)\n`);
}
function save() { fs.writeFileSync(DB + '.tmp', JSON.stringify(db, null, 2)); fs.renameSync(DB + '.tmp', DB); }

// Signed session tokens (HMAC-SHA256), 2 hour lifetime, HttpOnly + SameSite=Strict cookie.
const sign = (p) => { const b = Buffer.from(JSON.stringify(p)).toString('base64url'); return b + '.' + crypto.createHmac('sha256', db.secret).update(b).digest('base64url'); };
function verify(t) {
  if (!t) return null; const [b, s] = t.split('.'); if (!b || !s) return null;
  const good = crypto.createHmac('sha256', db.secret).update(b).digest('base64url');
  if (!safeEq(s, good)) return null;
  try { const p = JSON.parse(Buffer.from(b, 'base64url')); return p.exp > Date.now() ? p : null; } catch { return null; }
}
const cookie = (req) => Object.fromEntries((req.headers.cookie || '').split(';').map((c) => c.trim().split('=')).filter((c) => c[0]));
const authed = (req) => verify(cookie(req).sid);

// Simple in-memory rate limiter.
const hits = new Map();
setInterval(() => { const now = Date.now(); for (const [k, a] of hits) if (!a.some((t) => now - t < 3600000)) hits.delete(k); }, 600000).unref();
function limited(key, max, ms) {
  const now = Date.now(), a = (hits.get(key) || []).filter((t) => now - t < ms);
  a.push(now); hits.set(key, a); return a.length > max;
}

const send = (res, code, obj, extra = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...extra }); res.end(JSON.stringify(obj)); };
const body = (req) => new Promise((ok, no) => {
  let d = ''; req.on('data', (c) => { d += c; if (d.length > 200000) { req.destroy(); no(new Error('Too large')); } });
  req.on('end', () => { try { ok(d ? JSON.parse(d) : {}); } catch { no(new Error('Invalid JSON')); } });
});
const MIME = { '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp' };
const pageCache = new Map();
function page(req) { // index.html with __SITE__ filled in, gzipped; cached when SITE_URL is set
  const base = SITE || 'http://' + (req.headers.host || 'localhost');
  if (pageCache.has(base)) return pageCache.get(base);
  const buf = Buffer.from(fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8').split('__SITE__').join(base));
  const v = { buf, gz: zlib.gzipSync(buf, { level: 9 }) }; if (SITE) pageCache.set(base, v); return v;
}
const clean = (s, n) => String(s || '').replace(/[\u0000-\u0008\u000B-\u001F]/g, '').trim().slice(0, n);

http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin'); res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");
  if (req.headers['x-forwarded-proto'] === 'https') res.setHeader('Strict-Transport-Security', 'max-age=15552000');
  const fwd = process.env.TRUST_PROXY ? String(req.headers['x-forwarded-for'] || '').split(',').pop().trim() : '';
  const ip = fwd || req.socket.remoteAddress, url = new URL(req.url, 'http://x').pathname, m = req.method;
  try {
    if (url === '/healthz') return send(res, 200, { ok: true });
    if (m === 'GET' && (url === '/' || url === '/index.html')) {
      const p = page(req), gz = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=300', Vary: 'Accept-Encoding', ...(gz ? { 'Content-Encoding': 'gzip' } : {}) });
      return res.end(gz ? p.gz : p.buf);
    }
    if (m === 'GET' && url === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
      return res.end(`User-agent: *\nAllow: /\nDisallow: /api/\n\n${SITE ? 'Sitemap: ' + SITE + '/sitemap.xml\n' : ''}`);
    }
    if (m === 'GET' && url === '/sitemap.xml') {
      const base = SITE || 'http://' + (req.headers.host || 'localhost'), d = fs.statSync(path.join(__dirname, 'index.html')).mtime.toISOString().slice(0, 10);
      res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
      return res.end(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>${base}/</loc><lastmod>${d}</lastmod></url>\n</urlset>\n`);
    }
    if (m === 'GET' && /^\/portrait\.(jpg|jpeg|png|webp)$/.test(url)) {
      const f = path.join(__dirname, url.slice(1));
      if (!fs.existsSync(f)) return send(res, 404, { error: 'Not found' });
      res.writeHead(200, { 'Content-Type': MIME[path.extname(f)], 'Cache-Control': 'public, max-age=604800' });
      return res.end(fs.readFileSync(f));
    }
    if (!url.startsWith('/api/')) return send(res, 404, { error: 'Not found' });
    res.setHeader('Cache-Control', 'no-store');
    if (m !== 'GET' && !(req.headers['content-type'] || '').includes('application/json')) return send(res, 415, { error: 'JSON only' });

    if (url === '/api/content' && m === 'GET') return send(res, 200, db.content || null); // null = page keeps its built-in content
    if (url === '/api/contact' && m === 'POST') {
      if (limited('c' + ip, 5, 3600000)) return send(res, 429, { error: 'Too many messages. Please try again later.' });
      const b = await body(req), name = clean(b.name, 80), email = clean(b.email, 120), message = clean(b.message, 2000);
      if (!name || !message || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return send(res, 400, { error: 'Please fill in all fields with a valid email.' });
      db.messages.unshift({ id: crypto.randomUUID(), name, email, message, at: new Date().toISOString() }); db.messages = db.messages.slice(0, 2000); save();
      if (process.env.NOTIFY_WEBHOOK_URL) fetch(process.env.NOTIFY_WEBHOOK_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, email, message, text: `New portfolio message from ${name} <${email}>: ${message}`, content: `New portfolio message from ${name} <${email}>: ${message}` }), signal: AbortSignal.timeout(8000) }).catch((e) => console.error('Webhook failed:', e.message));
      return send(res, 201, { ok: true });
    }
    if (url === '/api/login' && m === 'POST') {
      if (limited('l' + ip, 5, 900000)) return send(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
      const b = await body(req), ok = safeEq(clean(b.username, 40), db.user.name) & safeEq(hashPw(String(b.password || ''), db.user.salt), db.user.hash);
      if (!ok) return send(res, 401, { error: 'Incorrect username or password.' });
      const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
      return send(res, 200, { ok: true }, { 'Set-Cookie': `sid=${sign({ u: db.user.name, exp: Date.now() + 7200000 })}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7200${secure}` });
    }
    if (url === '/api/logout' && m === 'POST') return send(res, 200, { ok: true }, { 'Set-Cookie': 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });

    // Everything below requires a valid admin session.
    if (!authed(req)) return send(res, 401, { error: 'Please sign in.' });
    if (url === '/api/me') return send(res, 200, { user: db.user.name });
    if (url === '/api/export' && m === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="portfolio-backup.json"', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify({ exportedAt: new Date().toISOString(), content: db.content, messages: db.messages }, null, 2));
    }
    if (url === '/api/messages' && m === 'GET') return send(res, 200, { messages: db.messages });
    if (url.startsWith('/api/messages/') && m === 'DELETE') { const id = url.split('/').pop(); db.messages = db.messages.filter((x) => x.id !== id); save(); return send(res, 200, { ok: true }); }
    if (url === '/api/content' && m === 'PUT') {
      const c = await body(req);
      if (!c.name || !Array.isArray(c.timeline) || !Array.isArray(c.stats) || !Array.isArray(c.books) || !Array.isArray(c.expertise) || !c.patent) return send(res, 400, { error: 'Content is missing required fields.' });
      db.content = c; save(); return send(res, 200, { ok: true });
    }
    if (url === '/api/password' && m === 'POST') {
      const b = await body(req);
      if (!safeEq(hashPw(String(b.old || ''), db.user.salt), db.user.hash)) return send(res, 403, { error: 'Current password is incorrect.' });
      if (String(b.next || '').length < 10) return send(res, 400, { error: 'New password must be at least 10 characters.' });
      db.user.salt = crypto.randomBytes(16).toString('hex'); db.user.hash = hashPw(b.next, db.user.salt);
      db.secret = crypto.randomBytes(32).toString('hex'); save(); // rotating the secret signs out every old session
      return send(res, 200, { ok: true }, { 'Set-Cookie': `sid=${sign({ u: db.user.name, exp: Date.now() + 7200000 })}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7200` });
    }
    send(res, 404, { error: 'Not found' });
  } catch (e) {
    const known = ['Too large', 'Invalid JSON'].includes(e.message);
    if (!known) console.error(e);
    if (!res.headersSent) send(res, e.message === 'Too large' ? 413 : known ? 400 : 500, { error: known ? e.message : 'Something went wrong. Please try again.' });
  }
}).listen(PORT, () => console.log(`Portfolio running at http://localhost:${PORT}`));
