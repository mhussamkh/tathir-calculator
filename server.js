const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');
const { OAuth2Client } = require('google-auth-library');

const PORT = process.env.PORT || 3000;
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const ROOT = path.join(__dirname, 'public');
const SESSION_DAYS = 180;
const MAX_ITEMS = 5000;
const KINDS = new Set(['settings', 'tx', 'div', 'split', 'rate', 'pay']);
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

const pool = process.env.DATABASE_URL ? new Pool({ connectionString: process.env.DATABASE_URL, max: 5 }) : null;
const google = new OAuth2Client(CLIENT_ID);

async function migrate() {
  if (!pool) return console.warn('DATABASE_URL not set: accounts are disabled');
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      google_sub TEXT UNIQUE NOT NULL,
      email TEXT,
      name TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      last_login_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE TABLE IF NOT EXISTS items (
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      id TEXT NOT NULL,
      data JSONB NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (user_id, id)
    );
    CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
  `);
  console.log('Database ready');
}

const hash = t => crypto.createHash('sha256').update(t).digest('hex');

function cookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function send(res, code, body, headers = {}) {
  const json = body === undefined ? '' : JSON.stringify(body);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(json);
}

function readJson(req, limit = 1e6) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > limit) { reject(Object.assign(new Error('too large'), { code: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch (e) { reject(Object.assign(new Error('bad json'), { code: 400 })); } });
    req.on('error', reject);
  });
}

async function currentUser(req) {
  if (!pool) return null;
  const t = cookies(req).sid;
  if (!t) return null;
  const { rows } = await pool.query(
    `SELECT u.id, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > now()`, [hash(t)]);
  return rows[0] || null;
}

function sessionCookie(token, maxAge) {
  return `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

function cleanItem(id, body) {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) return null;
  if (!body || typeof body !== 'object' || Array.isArray(body) || !KINDS.has(body.kind)) return null;
  const data = { ...body };
  delete data.id;
  if (JSON.stringify(data).length > 20000) return null;
  return data;
}

async function api(req, res, url) {
  const p = url.pathname;
  const m = req.method;

  // Simple CSRF guard: every state-changing call must come from our own script.
  if (m !== 'GET' && req.headers['x-requested-with'] !== 'tathir') return send(res, 403, { error: 'forbidden' });

  if (p === '/api/config' && m === 'GET') return send(res, 200, { googleClientId: CLIENT_ID, accounts: !!(pool && CLIENT_ID) });

  if (p === '/api/auth/google' && m === 'POST') {
    if (!pool || !CLIENT_ID) return send(res, 503, { error: 'accounts not configured' });
    const { credential } = await readJson(req, 10000);
    let payload;
    try {
      const ticket = await google.verifyIdToken({ idToken: String(credential || ''), audience: CLIENT_ID });
      payload = ticket.getPayload();
    } catch (e) { return send(res, 401, { error: 'invalid google token' }); }
    const { rows } = await pool.query(
      `INSERT INTO users (google_sub, email, name) VALUES ($1, $2, $3)
       ON CONFLICT (google_sub) DO UPDATE SET email = EXCLUDED.email, name = EXCLUDED.name, last_login_at = now()
       RETURNING id, email, name`, [payload.sub, payload.email || null, payload.name || null]);
    const user = rows[0];
    const token = crypto.randomBytes(32).toString('base64url');
    await pool.query(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '${SESSION_DAYS} days')`, [hash(token), user.id]);
    await pool.query(`DELETE FROM sessions WHERE expires_at < now()`);
    return send(res, 200, { user: { email: user.email, name: user.name } }, { 'Set-Cookie': sessionCookie(token, SESSION_DAYS * 86400) });
  }

  if (p === '/api/logout' && m === 'POST') {
    const t = cookies(req).sid;
    if (t && pool) await pool.query('DELETE FROM sessions WHERE token_hash = $1', [hash(t)]);
    return send(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
  }

  const user = await currentUser(req);
  if (!user) return send(res, 401, { error: 'not signed in' });

  if (p === '/api/me' && m === 'GET') return send(res, 200, { user: { email: user.email, name: user.name } });

  if (p === '/api/account' && m === 'DELETE') {
    await pool.query('DELETE FROM users WHERE id = $1', [user.id]);
    return send(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
  }

  if (p === '/api/items' && m === 'GET') {
    const { rows } = await pool.query('SELECT id, data FROM items WHERE user_id = $1', [user.id]);
    return send(res, 200, { items: rows.map(r => ({ ...r.data, id: r.id })) });
  }

  const im = p.match(/^\/api\/items\/([^/]+)$/);
  if (im) {
    const id = decodeURIComponent(im[1]);
    if (m === 'PUT') {
      const data = cleanItem(id, await readJson(req, 30000));
      if (!data) return send(res, 400, { error: 'invalid item' });
      const { rows } = await pool.query('SELECT count(*)::int AS n FROM items WHERE user_id = $1', [user.id]);
      if (rows[0].n >= MAX_ITEMS) {
        const exists = await pool.query('SELECT 1 FROM items WHERE user_id = $1 AND id = $2', [user.id, id]);
        if (!exists.rowCount) return send(res, 409, { error: 'item limit reached' });
      }
      await pool.query(
        `INSERT INTO items (user_id, id, data) VALUES ($1, $2, $3)
         ON CONFLICT (user_id, id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()`, [user.id, id, data]);
      return send(res, 200, { ok: true });
    }
    if (m === 'DELETE') {
      await pool.query('DELETE FROM items WHERE user_id = $1 AND id = $2', [user.id, id]);
      return send(res, 200, { ok: true });
    }
  }
  return send(res, 404, { error: 'not found' });
}

function serveStatic(req, res, url) {
  let p = decodeURIComponent(url.pathname);
  if (p === '/' || !path.extname(p)) p = '/index.html';
  const file = path.normalize(path.join(ROOT, p));
  if (!file.startsWith(ROOT)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(buf);
  });
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  if (!url.pathname.startsWith('/api/')) return serveStatic(req, res, url);
  try { await api(req, res, url); }
  catch (e) { console.error(e); send(res, e.code === 413 ? 413 : e.code === 400 ? 400 : 500, { error: 'server error' }); }
}).listen(PORT, () => console.log('Listening on', PORT));

migrate().catch(e => console.error('Migration failed', e));
