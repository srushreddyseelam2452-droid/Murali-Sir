// Backend for Dr. Murali's portfolio. Zero dependencies: only Node 16+ built-ins.
// Run:  ADMIN_PASSWORD="choose-a-strong-one" node server.js   then open http://localhost:3000
// Keep index.html in the same folder. Data is stored in data.json beside this file.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000, DB = path.join(__dirname, 'data.json');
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
function limited(key, max, ms) {
  const now = Date.now(), a = (hits.get(key) || []).filter((t) => now - t < ms);
  a.push(now); hits.set(key, a); return a.length > max;
}

const send = (res, code, obj, extra = {}) => { res.writeHead(code, { 'Content-Type': 'application/json', ...extra }); res.end(JSON.stringify(obj)); };
const body = (req) => new Promise((ok, no) => {
  let d = ''; req.on('data', (c) => { d += c; if (d.length > 200000) { req.destroy(); no(new Error('Too large')); } });
  req.on('end', () => { try { ok(d ? JSON.parse(d) : {}); } catch { no(new Error('Invalid JSON')); } });
});
const clean = (s, n) => String(s || '').replace(/[\u0000-\u0008\u000B-\u001F]/g, '').trim().slice(0, n);

http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  const ip = req.socket.remoteAddress, url = new URL(req.url, 'http://x').pathname, m = req.method;
  try {
    if (m === 'GET' && (url === '/' || url === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
    }
    if (!url.startsWith('/api/')) return send(res, 404, { error: 'Not found' });
    if (m !== 'GET' && !(req.headers['content-type'] || '').includes('application/json')) return send(res, 415, { error: 'JSON only' });

    if (url === '/api/content' && m === 'GET') return db.content ? send(res, 200, db.content) : send(res, 404, { error: 'Default content' });
    if (url === '/api/contact' && m === 'POST') {
      if (limited('c' + ip, 5, 3600000)) return send(res, 429, { error: 'Too many messages. Please try again later.' });
      const b = await body(req), name = clean(b.name, 80), email = clean(b.email, 120), message = clean(b.message, 2000);
      if (!name || !message || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return send(res, 400, { error: 'Please fill in all fields with a valid email.' });
      db.messages.unshift({ id: crypto.randomUUID(), name, email, message, at: new Date().toISOString() }); save();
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
  } catch (e) { send(res, 400, { error: e.message || 'Bad request' }); }
}).listen(PORT, () => console.log(`Portfolio running at http://localhost:${PORT}`));
