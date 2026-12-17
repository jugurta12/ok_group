'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

function loadEnv() {
  const file = path.join(__dirname, '.env');
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
}
loadEnv();

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(UPLOAD_DIR, { recursive: true, mode: 0o700 });

const sessionSecret = process.env.SESSION_SECRET;
const encryptionHex = process.env.ENCRYPTION_KEY;
if (!sessionSecret || sessionSecret.length < 32 || !encryptionHex || !/^[a-f0-9]{64}$/i.test(encryptionHex)) {
  console.error('Configuration manquante. Copiez .env.example en .env et définissez SESSION_SECRET et ENCRYPTION_KEY.');
  process.exit(1);
}
const encryptionKey = Buffer.from(encryptionHex, 'hex');
const db = new DatabaseSync(path.join(DATA_DIR, 'forum.sqlite'));
db.exec(`PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL, password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
  avatar TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS stories (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL, body TEXT NOT NULL, sensitive_enc TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS stories_created_idx ON stories(created_at DESC);
CREATE INDEX IF NOT EXISTS stories_user_idx ON stories(user_id);`);

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}
function verifyPassword(password, stored) {
  try {
    const [, saltHex, hashHex] = stored.split('$');
    const actual = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), 64, { N: 16384, r: 8, p: 1 });
    return crypto.timingSafeEqual(actual, Buffer.from(hashHex, 'hex'));
  } catch { return false; }
}
const DUMMY_PASSWORD_HASH = hashPassword(crypto.randomBytes(32).toString('hex'));
function encrypt(text) {
  if (!text) return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey, iv);
  const data = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return `${iv.toString('hex')}.${cipher.getAuthTag().toString('hex')}.${data.toString('hex')}`;
}
function decrypt(value) {
  if (!value) return '';
  const [iv, tag, data] = value.split('.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey, Buffer.from(iv, 'hex'));
  decipher.setAuthTag(Buffer.from(tag, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'hex')), decipher.final()]).toString('utf8');
}

if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD && !db.prepare('SELECT id FROM users WHERE email = ?').get(process.env.ADMIN_EMAIL)) {
  const email = process.env.ADMIN_EMAIL.trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD;
  if (email.length <= 254 && password.length >= 12) {
    db.prepare('INSERT INTO users(email,display_name,password_hash,role) VALUES(?,?,?,?)')
      .run(email, 'Administrateur', hashPassword(password), 'admin');
    console.log(`Compte administrateur créé : ${email}`);
  } else console.warn('Compte admin non créé : email ou mot de passe invalide (12 caractères minimum).');
}

const sessions = new Map();
const attempts = new Map();
const loginFailures = new Map();
const storyPostTimes = new Map();
const trustedProxyIps = new Set((process.env.TRUSTED_PROXY_IPS || '').split(',').map(ip => ip.trim()).filter(Boolean));
const MAX_BODY = 128 * 1024;
const MIME = { '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.html': 'text/html; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.webp': 'image/webp' };

function safeEqual(a, b) {
  const aa = Buffer.from(a); const bb = Buffer.from(b);
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function parseCookies(header = '') {
  const cookies = {};
  for (const part of header.split(';')) {
    const [name, value, ...rest] = part.trim().split('=');
    if (!name || value === undefined || rest.length) continue;
    try { cookies[name] = decodeURIComponent(value); } catch { /* Ignore malformed cookie values. */ }
  }
  return cookies;
}
function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`;
}
function send(res, status, data, headers = {}) {
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': typeof data === 'string' ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'", 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', ...headers });
  res.end(payload);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = ''; req.on('data', chunk => { raw += chunk; if (raw.length > MAX_BODY) { reject(new Error('Trop de données')); req.destroy(); } });
    req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error('JSON invalide')); } });
    req.on('error', reject);
  });
}
function userView(row) { return row && { id: row.id, email: row.email, displayName: row.display_name, role: row.role, avatar: row.avatar }; }
function storyView(row, reveal = false) {
  return { id: row.id, title: row.title, body: row.body, sensitive: reveal ? decrypt(row.sensitive_enc) : Boolean(row.sensitive_enc), author: row.display_name, avatar: row.avatar, createdAt: row.created_at, updatedAt: row.updated_at, mine: row.mine === 1 };
}
function auth(req) {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies.sid;
  if (!token) return null;
  const [id, signature] = token.split('.');
  const expected = crypto.createHmac('sha256', sessionSecret).update(id || '').digest('hex');
  if (!id || !signature || !safeEqual(signature, expected)) return null;
  const session = sessions.get(id);
  if (!session || session.expires < Date.now()) { sessions.delete(id); return null; }
  return { ...session, id };
}
function requireAuth(req, res) {
  const session = auth(req);
  if (!session) { send(res, 401, { error: 'Connectez-vous pour continuer.' }); return null; }
  const csrf = req.headers['x-csrf-token'];
  if (req.method !== 'GET' && (!csrf || !safeEqual(csrf, session.csrf))) { send(res, 403, { error: 'Jeton de sécurité invalide. Rechargez la page.' }); return null; }
  return session;
}
function userById(id) { return db.prepare('SELECT id,email,display_name,password_hash,role,avatar FROM users WHERE id=?').get(id); }
function storyRow(id, viewerId) {
  return db.prepare(`SELECT s.*,u.display_name,u.avatar, (s.user_id=?) AS mine
    FROM stories s JOIN users u ON u.id=s.user_id WHERE s.id=?`).get(viewerId || -1, id);
}
function allowAuthAttempt(ip, kind, max = 10) {
  const key = `${kind}:${ip}`;
  const now = Date.now();
  const limiter = attempts.get(key) || { count: 0, reset: now + 15 * 60_000 };
  if (now > limiter.reset) { limiter.count = 0; limiter.reset = now + 15 * 60_000; }
  if (limiter.count >= max) return false;
  limiter.count += 1;
  attempts.set(key, limiter);
  return true;
}
function normalizeIp(ip) { return ip?.startsWith('::ffff:') ? ip.slice(7) : (ip || 'unknown'); }
function clientIp(req) {
  const remote = normalizeIp(req.socket.remoteAddress);
  if (!trustedProxyIps.has(remote)) return remote;
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded !== 'string') return remote;
  const chain = forwarded.split(',').map(ip => normalizeIp(ip.trim())).filter(Boolean);
  return chain.at(-1) || remote;
}
function failureKey(email) {
  return crypto.createHash('sha256').update(email).digest('hex');
}
function failureBlocked(key) {
  const bucket = loginFailures.get(key);
  if (!bucket) return false;
  const now = Date.now();
  if (now >= bucket.resetAt) { loginFailures.delete(key); return false; }
  return bucket.blockedUntil > now;
}
function recordLoginFailure(key, threshold, maxDelayMs) {
  const now = Date.now();
  let bucket = loginFailures.get(key);
  if (!bucket || now >= bucket.resetAt) bucket = { count: 0, resetAt: now + 15 * 60_000, blockedUntil: 0 };
  bucket.count += 1;
  if (bucket.count >= threshold) {
    const exponent = Math.min(bucket.count - threshold, 10);
    bucket.blockedUntil = now + Math.min(1000 * (2 ** exponent), maxDelayMs);
  }
  loginFailures.set(key, bucket);
}

async function route(req, res) {
  const url = new URL(req.url, 'http://localhost');
  let pathname;
  try { pathname = decodeURIComponent(url.pathname); }
  catch { return send(res, 400, { error: 'URL invalide.' }); }
  const session = auth(req);
  if (pathname.startsWith('/api/')) {
    if (req.method === 'GET' && pathname === '/api/me') {
      const current = session && userById(session.userId);
      return send(res, 200, { user: userView(current), csrf: session?.csrf || null });
    }
    if (req.method === 'POST' && ['/api/register', '/api/login'].includes(pathname)) {
      const ip = clientIp(req);
      const kind = pathname === '/api/register' ? 'register' : 'login';
      const max = kind === 'register' ? 5 : 30;
      if (!allowAuthAttempt(ip, kind, max)) return send(res, 429, { error: 'Trop de tentatives. Réessayez dans quelques minutes.' });
      let data; try { data = await readBody(req); } catch (e) { return send(res, 400, { error: e.message }); }
      if (pathname === '/api/register') {
        const email = String(data.email || '').trim().toLowerCase();
        const display = String(data.displayName || '').trim(); const password = String(data.password || '');
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || display.length < 2 || display.length > 40 || password.length < 12 || password.length > 128 || !/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/[0-9]/.test(password)) return send(res, 400, { error: 'Vérifiez votre email, pseudo et mot de passe (12 caractères minimum avec majuscule, minuscule et chiffre).' });
        const passwordHash = hashPassword(password);
        db.prepare('INSERT INTO users(email,display_name,password_hash) VALUES(?,?,?) ON CONFLICT(email) DO NOTHING').run(email, display, passwordHash);
        return send(res, 200, { message: 'Si cette adresse était disponible, le compte a été créé. Tu peux maintenant essayer de te connecter.' });
      }
      const email = String(data.email || '').trim().toLowerCase(); const row = db.prepare('SELECT * FROM users WHERE email=?').get(email);
      const password = String(data.password || '');
      const accountKey = `account:${failureKey(email)}`;
      const ipKey = `ip:${ip}`;
      if (failureBlocked(accountKey) || failureBlocked(ipKey)) return send(res, 429, { error: 'Trop de tentatives. Réessaie plus tard.' });
      const matches = verifyPassword(password.slice(0, 128), row?.password_hash || DUMMY_PASSWORD_HASH);
      if (!row || password.length > 128 || !matches) {
        recordLoginFailure(accountKey, 5, 60_000);
        recordLoginFailure(ipKey, 18, 15 * 60_000);
        return send(res, 401, { error: 'Email ou mot de passe incorrect.' });
      }
      loginFailures.delete(accountKey);
      return createSession(res, row.id);
    }
    if (req.method === 'POST' && pathname === '/api/logout') {
      const current = requireAuth(req, res); if (!current) return;
      sessions.delete(current.id); return send(res, 200, { ok: true }, { 'Set-Cookie': cookie('sid', '', 0) });
    }
    if (req.method === 'GET' && pathname === '/api/stories') {
      const q = String(url.searchParams.get('q') || '').trim().slice(0, 80);
      const offset = Math.max(0, Math.min(10000, Number.parseInt(url.searchParams.get('offset') || '0', 10) || 0));
      const like = `%${q.replace(/[\\%_]/g, '\\$&')}%`;
      const rows = q ? db.prepare(`SELECT s.*,u.display_name,u.avatar,(s.user_id=? ) AS mine FROM stories s JOIN users u ON u.id=s.user_id WHERE s.title LIKE ? ESCAPE '\\' OR s.body LIKE ? ESCAPE '\\' ORDER BY s.created_at DESC LIMIT 7 OFFSET ?`).all(session?.userId || -1, like, like, offset) : db.prepare(`SELECT s.*,u.display_name,u.avatar,(s.user_id=?) AS mine FROM stories s JOIN users u ON u.id=s.user_id ORDER BY s.created_at DESC LIMIT 7 OFFSET ?`).all(session?.userId || -1, offset);
      const hasMore = rows.length > 6;
      return send(res, 200, { stories: rows.slice(0, 6).map(x => storyView(x, Boolean(session && (x.mine || userById(session.userId)?.role === 'admin')))), hasMore });
    }
    if (req.method === 'POST' && pathname === '/api/stories') {
      const current = requireAuth(req, res); if (!current) return;
      let data; try { data = await readBody(req); } catch (e) { return send(res, 400, { error: e.message }); }
      const title = String(data.title || '').trim(); const body = String(data.body || '').trim(); const sensitive = String(data.sensitive || '').trim();
      if (title.length < 3 || title.length > 120 || body.length < 10 || body.length > 5000 || sensitive.length > 1000) return send(res, 400, { error: 'Titre (3–120 caractères), histoire (10–5000 caractères) ou note privée invalide.' });
      const now = Date.now();
      if ((storyPostTimes.get(current.userId) || 0) > now) return send(res, 429, { error: 'Attends quelques secondes avant de publier une autre histoire.' });
      const recentCount = db.prepare(`SELECT COUNT(*) AS count FROM stories WHERE user_id=? AND created_at >= datetime('now','-1 day')`).get(current.userId).count;
      if (recentCount >= 50) return send(res, 429, { error: 'Tu as atteint la limite de 50 histoires sur 24 heures.' });
      const result = db.prepare('INSERT INTO stories(user_id,title,body,sensitive_enc) VALUES(?,?,?,?)').run(current.userId, title, body, encrypt(sensitive));
      storyPostTimes.set(current.userId, now + 10_000);
      return send(res, 201, { story: storyView(storyRow(Number(result.lastInsertRowid), current.userId), true) });
    }
    const match = pathname.match(/^\/api\/stories\/(\d+)$/);
    if (match && req.method === 'GET') {
      const row = storyRow(Number(match[1]), session?.userId); if (!row) return send(res, 404, { error: 'Histoire introuvable.' });
      const isAdmin = session && userById(session.userId)?.role === 'admin';
      return send(res, 200, { story: storyView(row, Boolean(row.mine || isAdmin)) });
    }
    if (match && ['PUT', 'DELETE'].includes(req.method)) {
      const current = requireAuth(req, res); if (!current) return;
      const row = storyRow(Number(match[1]), current.userId); if (!row) return send(res, 404, { error: 'Histoire introuvable.' });
      const isAdmin = userById(current.userId)?.role === 'admin';
      if (!row.mine && !isAdmin) return send(res, 403, { error: 'Vous ne pouvez modifier que vos histoires.' });
      if (req.method === 'DELETE') { db.prepare('DELETE FROM stories WHERE id=?').run(row.id); return send(res, 200, { ok: true }); }
      let data; try { data = await readBody(req); } catch (e) { return send(res, 400, { error: e.message }); }
      const title = String(data.title || '').trim(); const body = String(data.body || '').trim(); const sensitive = String(data.sensitive || '').trim();
      if (title.length < 3 || title.length > 120 || body.length < 10 || body.length > 5000 || sensitive.length > 1000) return send(res, 400, { error: 'Titre, histoire ou note privée invalide.' });
      db.prepare('UPDATE stories SET title=?,body=?,sensitive_enc=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(title, body, encrypt(sensitive), row.id);
      return send(res, 200, { story: storyView(storyRow(row.id, current.userId), true) });
    }
    if (pathname === '/api/admin' && req.method === 'GET') {
      if (!session) return send(res, 401, { error: 'Connectez-vous.' });
      const current = userById(session.userId); if (current?.role !== 'admin') return send(res, 403, { error: 'Accès réservé à l’administration.' });
      const users = db.prepare(`SELECT id,email,display_name,role,created_at FROM users ORDER BY created_at DESC LIMIT 100`).all();
      const stories = db.prepare(`SELECT s.id,s.title,s.created_at,u.display_name FROM stories s JOIN users u ON u.id=s.user_id ORDER BY s.created_at DESC LIMIT 100`).all();
      return send(res, 200, { users, stories });
    }
    return send(res, 404, { error: 'Route API introuvable.' });
  }

  if (pathname === '/avatar' && req.method === 'POST') {
    const current = requireAuth(req, res); if (!current) return;
    const chunks = []; let size = 0;
    try { for await (const chunk of req) { size += chunk.length; if (size > 2 * 1024 * 1024) return send(res, 413, 'Image trop volumineuse (2 Mo max).'); chunks.push(chunk); } }
    catch { return send(res, 400, 'Envoi invalide.'); }
    const raw = Buffer.concat(chunks).toString('latin1'); const boundary = (req.headers['content-type'] || '').match(/boundary=(?:"([^"]+)"|([^;]+))/)?.slice(1).find(Boolean);
    if (!boundary) return send(res, 400, 'Format multipart attendu.');
    const part = raw.split(`--${boundary}`).find(p => p.includes('filename='));
    if (!part) return send(res, 400, 'Choisissez une image.');
    const sep = part.indexOf('\r\n\r\n'); const header = part.slice(0, sep); const bytes = Buffer.from(part.slice(sep + 4).replace(/\r\n$/, ''), 'latin1');
    const ext = bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff ? '.jpg' : bytes.toString('ascii', 0, 8) === '\x89PNG\r\n\x1a\n' ? '.png' : bytes.toString('ascii', 0, 4) === 'RIFF' && bytes.toString('ascii', 8, 12) === 'WEBP' ? '.webp' : null;
    if (!ext || bytes.length > 2 * 1024 * 1024 || !header.includes('name="avatar"')) return send(res, 400, 'Image JPEG, PNG ou WebP requise (2 Mo max).');
    const name = `${crypto.randomBytes(16).toString('hex')}${ext}`;
    fs.writeFileSync(path.join(UPLOAD_DIR, name), bytes, { flag: 'wx', mode: 0o600 });
    const old = userById(current.userId).avatar; db.prepare('UPDATE users SET avatar=? WHERE id=?').run(name, current.userId);
    if (old) try { fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(old))); } catch {}
    return send(res, 200, { avatar: `/uploads/${name}` });
  }

  if (pathname.startsWith('/uploads/')) {
    const name = path.basename(pathname.slice(9));
    if (!/^[a-f0-9]{32}\.(jpg|png|webp)$/.test(name)) return send(res, 404, 'Introuvable.');
    const file = path.join(UPLOAD_DIR, name); if (!fs.existsSync(file)) return send(res, 404, 'Introuvable.');
    res.writeHead(200, { 'Content-Type': MIME[path.extname(name)], 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=86400', 'Content-Security-Policy': "default-src 'none'; sandbox" }); return fs.createReadStream(file).pipe(res);
  }
  if (pathname === '/') return serveFile(res, path.join(ROOT, 'public', 'index.html'));
  if (pathname === '/app.css' || pathname === '/app.js') return serveFile(res, path.join(ROOT, 'public', pathname.slice(1)));
  return send(res, 404, 'Page introuvable.');
}
function createSession(res, userId) {
  for (const [sessionId, saved] of sessions) if (saved.expires < Date.now()) sessions.delete(sessionId);
  if (sessions.size >= 5000) sessions.delete(sessions.keys().next().value);
  const id = crypto.randomBytes(32).toString('hex'); const csrf = crypto.randomBytes(24).toString('hex');
  sessions.set(id, { userId, csrf, expires: Date.now() + 8 * 60 * 60 * 1000 });
  const signature = crypto.createHmac('sha256', sessionSecret).update(id).digest('hex');
  return send(res, 200, { user: userView(userById(userId)), csrf }, { 'Set-Cookie': cookie('sid', `${id}.${signature}`, 8 * 60 * 60) });
}
function serveFile(res, file) {
  try { const data = fs.readFileSync(file); res.writeHead(200, { 'Content-Type': MIME[path.extname(file)], 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'" }); res.end(data); }
  catch { send(res, 404, 'Fichier introuvable.'); }
}

const server = http.createServer((req, res) => {
  if (!['GET', 'POST', 'PUT', 'DELETE'].includes(req.method)) return send(res, 405, { error: 'Méthode non autorisée.' }, { Allow: 'GET, POST, PUT, DELETE' });
  route(req, res).catch(err => { console.error(err); if (!res.headersSent) send(res, 500, { error: 'Une erreur est survenue.' }); });
});
const port = Number(process.env.PORT || 3000);
server.listen(port, '127.0.0.1', () => console.log(`Récits entre nous disponible sur http://localhost:${port}`));
setInterval(() => {
  const now = Date.now();
  for (const [sessionId, saved] of sessions) if (saved.expires < now) sessions.delete(sessionId);
  for (const [key, limiter] of attempts) if (limiter.reset < now) attempts.delete(key);
  for (const [key, bucket] of loginFailures) if (bucket.resetAt < now) loginFailures.delete(key);
  for (const [userId, nextAllowed] of storyPostTimes) if (nextAllowed < now) storyPostTimes.delete(userId);
}, 60_000).unref();
