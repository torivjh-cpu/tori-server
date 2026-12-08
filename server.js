/* Operation: Wes server.
 *
 * Serves the app from ./public and runs the live session API that the facilitator screen and the phones talk to.
 * The session rules live in public/core.js and are shared by this server and the app in the browser.
 *
 * Environment variables (set these in Render > Environment):
 *   FACILITATOR_KEY  Required. Your private password for opening the facilitator screen. At least 16 characters in production.
 *                    (HOST_KEY is accepted as a fallback name.)
 *   DATABASE_URL     Optional but recommended. The Postgres INTERNAL connection URL. Without it, sessions live in memory only,
 *                    which means a restart, redeploy or free-tier spin-down loses them.
 *   NODE_ENV         production
 *   PORT             Set by Render. Defaults to 3000 locally.
 *
 * Run ONE instance only: live session state is held in this process (and saved to Postgres so it survives restarts).
 */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

let C;
try { C = require('./public/core.js'); }
catch (e) { console.error('FATAL: could not load public/core.js. Make sure the file exists in the public folder.\n' + e.message); process.exit(1); }

const PORT = Number(process.env.PORT) || 3000;
const PROD = process.env.NODE_ENV === 'production';
const PUB = path.join(__dirname, 'public');
const MAX_BODY = 200 * 1024;

/* ---------- facilitator key ---------- */
let KEY = process.env.FACILITATOR_KEY || process.env.HOST_KEY || '';
if (!KEY) {
  if (PROD) { console.error('FATAL: FACILITATOR_KEY is not set. Add it in Render > Environment (at least 16 characters) and redeploy.'); process.exit(1); }
  KEY = crypto.randomBytes(9).toString('base64url');
  console.warn('No FACILITATOR_KEY set. For this local run the key is: ' + KEY);
}
if (PROD && KEY.length < 16) { console.error('FATAL: FACILITATOR_KEY must be at least 16 characters (yours is ' + KEY.length + '). Change it in Render > Environment and redeploy.'); process.exit(1); }
const KEY_HASH = crypto.createHash('sha256').update(KEY).digest();
const keyOk = (given) => {
  if (typeof given !== 'string' || !given) return false;
  return crypto.timingSafeEqual(crypto.createHash('sha256').update(given).digest(), KEY_HASH);
};

/* ---------- slow down anyone guessing the facilitator key ---------- */
const fails = new Map(); // ip -> { n, until }
const clientIp = (req) => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim() || 'unknown';
function throttled(ip) { const f = fails.get(ip); if (!f) return false; if (Date.now() > f.until) { fails.delete(ip); return false; } return f.n >= 10; }
function noteFail(ip) { const f = fails.get(ip) || { n: 0, until: 0 }; f.n++; f.until = Date.now() + 15 * 60 * 1000; fails.set(ip, f); }
setInterval(() => { const now = Date.now(); for (const [k, v] of fails) if (now > v.until) fails.delete(k); }, 5 * 60 * 1000).unref();

/* ---------- storage: memory, saved to Postgres when DATABASE_URL is set ---------- */
const sessions = new Map();   // code -> session object (the live copy)
const loading = new Map();    // code -> Promise (so two requests never load the same session twice)
const dirty = new Set();      // codes waiting to be saved
let pool = null, dbReady = false, dbConnecting = null, saveTimer = null, flushing = null;

async function connectDb() {
  const url = process.env.DATABASE_URL;
  if (!url) return false;
  if (dbReady) return true;
  if (dbConnecting) return dbConnecting;
  dbConnecting = (async () => {
    try {
      if (!pool) {
        let pg;
        try { pg = require('pg'); } catch { console.error('DATABASE_URL is set but the "pg" package is not installed. Check package.json and redeploy.'); return false; }
        const external = /\.render\.com/i.test(url) || process.env.DATABASE_SSL === 'true';
        pool = new pg.Pool({ connectionString: url, max: 4, connectionTimeoutMillis: 8000, idleTimeoutMillis: 30000, ssl: external ? { rejectUnauthorized: false } : undefined });
        pool.on('error', (e) => console.error('Postgres pool error:', e.message));
      }
      await pool.query('create table if not exists operation_sessions (code text primary key, data jsonb not null, updated_at timestamptz not null default now())');
      await pool.query("delete from operation_sessions where updated_at < now() - interval '60 days'");
      dbReady = true;
      console.log('Postgres connected. Sessions are saved to the database.');
      return true;
    } catch (e) {
      console.error('Postgres is not available (' + e.message + '). Running from memory; will retry on the next save.');
      return false;
    } finally { dbConnecting = null; }
  })();
  return dbConnecting;
}

async function loadSession(code) {
  if (sessions.has(code)) return sessions.get(code);
  if (loading.has(code)) return loading.get(code);
  const p = (async () => {
    if (!process.env.DATABASE_URL) return null;
    if (!dbReady && !(await connectDb())) return null;
    try {
      const r = await pool.query('select data from operation_sessions where code = $1', [code]);
      if (!r.rows.length) return null;
      const s = typeof r.rows[0].data === 'string' ? JSON.parse(r.rows[0].data) : r.rows[0].data;
      sessions.set(code, s);
      return s;
    } catch (e) { console.error('Could not load session ' + code + ':', e.message); return null; }
  })().finally(() => loading.delete(code));
  loading.set(code, p);
  return p;
}

function markDirty(code) {
  if (!process.env.DATABASE_URL) return;
  dirty.add(code);
  if (!saveTimer) saveTimer = setTimeout(() => { saveTimer = null; flush().catch(() => {}); }, 400);
}
async function flush() {
  if (flushing) return flushing;
  flushing = (async () => {
    if (!dirty.size) return;
    if (!dbReady && !(await connectDb())) return;       // keeps the codes in `dirty`, so the next save retries
    const codes = [...dirty]; dirty.clear();
    for (const code of codes) {
      const s = sessions.get(code); if (!s) continue;
      try { await pool.query('insert into operation_sessions (code, data, updated_at) values ($1, $2::jsonb, now()) on conflict (code) do update set data = excluded.data, updated_at = now()', [code, JSON.stringify(s)]); }
      catch (e) { console.error('Could not save session ' + code + ':', e.message); dirty.add(code); }
    }
  })().finally(() => { flushing = null; if (dirty.size && !saveTimer) saveTimer = setTimeout(() => { saveTimer = null; flush().catch(() => {}); }, 3000); });
  return flushing;
}

/* ---------- helpers ---------- */
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function newCode() { let c; do { c = Array.from({ length: 7 }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join(''); } while (sessions.has(c)); return c; }
const TOKEN_RE = /^[a-f0-9]{24}$/;

function readBody(req) {
  return new Promise((resolve, reject) => {
    let n = 0, tooBig = false; const chunks = [];
    req.on('data', (c) => {
      n += c.length;
      if (tooBig) { if (n > 2 * 1024 * 1024) req.destroy(); return; }          // keep draining a little so the client can read our 413, but never accept unlimited data
      if (n > MAX_BODY) { tooBig = true; chunks.length = 0; reject(Object.assign(new Error('Request too large'), { status: 413 })); } else chunks.push(c);
    });
    req.on('end', () => { if (tooBig) return; try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch { reject(Object.assign(new Error('Invalid JSON'), { status: 400 })); } });
    req.on('error', reject);
  });
}
function send(res, status, body, type = 'application/json; charset=utf-8', extra = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(type.startsWith('application/json') ? JSON.stringify(body) : String(body));
  res.writeHead(status, { 'Content-Type': type, 'Content-Length': buf.length, ...extra });
  res.end(buf);
}
const fail = (res, status, message) => send(res, status, { error: message }, 'application/json; charset=utf-8', { 'Cache-Control': 'no-store' });

/* ---------- the session API ---------- */
async function api(req, res, u) {
  const NS = { 'Cache-Control': 'no-store' };
  const ip = clientIp(req);
  const admin = () => {
    if (throttled(ip)) { fail(res, 429, 'Too many wrong keys. Try again in 15 minutes.'); return false; }
    if (!keyOk(req.headers['x-facilitator-key'])) { noteFail(ip); fail(res, 401, 'Wrong facilitator key.'); return false; }
    return true;
  };

  if (u.pathname === '/api/session') {
    if (req.method !== 'POST') return fail(res, 405, 'Use POST.');
    if (!admin()) return;
    const b = await readBody(req);
    const code = newCode();
    const s = C.create(code, b.config);          // throws a 400 if the configuration is invalid
    sessions.set(code, s); markDirty(code);
    return send(res, 200, C.hostView(s), 'application/json; charset=utf-8', NS);
  }

  const m = u.pathname.match(/^\/api\/session\/([A-Z2-9]{7})\/(host|state|join|response|control|export)$/);
  if (!m) return fail(res, 404, 'Not found.');
  const [, code, act] = m;
  const method = { host: 'GET', state: 'GET', export: 'GET', join: 'POST', response: 'POST', control: 'POST' }[act];
  if (req.method !== method) return fail(res, 405, 'Use ' + method + '.');
  if (['host', 'control', 'export'].includes(act) && !admin()) return;

  const s = await loadSession(code);
  if (!s) return fail(res, 404, 'No such session. Check the code, or create a new session.');
  const rawTok = String(req.headers['x-participant-token'] || '');
  const tok = TOKEN_RE.test(rawTok) ? rawTok : '';

  switch (act) {
    case 'host': return send(res, 200, C.hostView(s), 'application/json; charset=utf-8', NS);
    case 'state': return send(res, 200, C.publicView(s, tok), 'application/json; charset=utf-8', NS);
    case 'export': return send(res, 200, C.csv(s), 'text/csv; charset=utf-8', { ...NS, 'Content-Disposition': 'attachment; filename="operation-' + code + '.csv"' });
    case 'join': {
      const t = tok || crypto.randomBytes(12).toString('hex');
      const out = C.join(s, t, crypto.randomBytes(5).toString('hex'));
      markDirty(code); return send(res, 200, out, 'application/json; charset=utf-8', NS);
    }
    case 'response': {
      const b = await readBody(req);
      const out = C.respond(s, tok, b);
      markDirty(code); return send(res, 200, out, 'application/json; charset=utf-8', NS);
    }
    case 'control': {
      const b = await readBody(req);
      const out = C.control(s, b);
      markDirty(code); return send(res, 200, out, 'application/json; charset=utf-8', NS);
    }
  }
}

/* ---------- static files (compressed once, cached in memory, revalidated when the file changes) ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8' };
const TEXTY = new Set(['.html', '.js', '.css', '.json', '.svg', '.txt']);
const fileCache = new Map();
function serveStatic(req, res, u) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'Method not allowed', 'text/plain; charset=utf-8');
  let p; try { p = decodeURIComponent(u.pathname); } catch { return send(res, 400, 'Bad request', 'text/plain; charset=utf-8'); }
  if (p.includes('\0') || p.split('/').some((seg) => seg.startsWith('.'))) return send(res, 404, 'Not found', 'text/plain; charset=utf-8');
  if (p.endsWith('/')) p += 'index.html';
  let f = path.normalize(path.join(PUB, p));
  if (f !== PUB && !f.startsWith(PUB + path.sep)) return send(res, 403, 'Forbidden', 'text/plain; charset=utf-8');
  let st; try { st = fs.statSync(f); } catch { return send(res, 404, 'Not found', 'text/plain; charset=utf-8'); }
  if (st.isDirectory()) { f = path.join(f, 'index.html'); try { st = fs.statSync(f); } catch { return send(res, 404, 'Not found', 'text/plain; charset=utf-8'); } }
  const ext = path.extname(f).toLowerCase(), type = MIME[ext] || 'application/octet-stream';
  let e = fileCache.get(f);
  if (!e || e.mtime !== st.mtimeMs || e.size !== st.size) {
    const buf = fs.readFileSync(f);
    e = { mtime: st.mtimeMs, size: st.size, buf, gz: TEXTY.has(ext) && buf.length > 1024 ? zlib.gzipSync(buf, { level: 9 }) : null, etag: 'W/"' + st.size.toString(16) + '-' + Math.round(st.mtimeMs).toString(16) + '"' };
    fileCache.set(f, e);
  }
  const headers = { 'Content-Type': type, ETag: e.etag, 'Cache-Control': TEXTY.has(ext) ? 'no-cache' : 'public, max-age=86400', Vary: 'Accept-Encoding' };
  if (req.headers['if-none-match'] === e.etag) { res.writeHead(304, headers); return res.end(); }
  const useGz = e.gz && /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''));
  const body = useGz ? e.gz : e.buf;
  if (useGz) headers['Content-Encoding'] = 'gzip';
  headers['Content-Length'] = body.length;
  res.writeHead(200, headers);
  res.end(req.method === 'HEAD' ? undefined : body);
}

/* ---------- server ---------- */
const server = http.createServer((req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (String(req.headers['x-forwarded-proto'] || '') === 'https') res.setHeader('Strict-Transport-Security', 'max-age=15552000');
  let u; try { u = new URL(req.url, 'http://localhost'); } catch { return send(res, 400, 'Bad request', 'text/plain; charset=utf-8'); }
  if (u.pathname === '/health') return send(res, 200, 'ok', 'text/plain; charset=utf-8', { 'Cache-Control': 'no-store' });
  const run = u.pathname.startsWith('/api/') ? api(req, res, u) : Promise.resolve(serveStatic(req, res, u));
  run.catch((e) => {
    if (res.headersSent) return res.end();
    const status = e && Number.isInteger(e.status) ? e.status : 500;
    if (status >= 500) console.error('Request failed:', e);
    if (status === 413) res.setHeader('Connection', 'close');
    fail(res, status, status >= 500 ? 'Something went wrong on the server.' : e.message);
  });
});
server.keepAliveTimeout = 65000;   // longer than Render's load balancer, so connections are not dropped mid-request
server.headersTimeout = 66000;
server.requestTimeout = 30000;

/* ---------- start, and save everything before shutting down ---------- */
async function start() {
  if (process.env.DATABASE_URL) await connectDb(); else console.warn('DATABASE_URL is not set: sessions are kept in memory only and are lost on restart.');
  server.listen(PORT, () => console.log('Operation: Wes is running on port ' + PORT));
}
let closing = false;
async function shutdown(sig) {
  if (closing) return; closing = true;
  console.log(sig + ' received: saving sessions and shutting down.');
  server.close();
  if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
  const cap = setTimeout(() => process.exit(0), 6000); cap.unref();
  try { for (let i = 0; i < 3 && dirty.size; i++) await flush(); } catch {}
  try { if (pool) await pool.end(); } catch {}
  process.exit(0);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', (e) => console.error('Unhandled rejection:', e));
start();

