// AI Bridge — hosted shared-memory MCP server with OAuth 2.1.
//
// One process, no npm dependencies (Node >= 22 built-ins only):
//   - user accounts (email + scrypt-hashed password, opaque session cookies)
//   - OAuth 2.1 authorization server: dynamic client registration (RFC 7591),
//     client ID metadata documents, authorization code + PKCE (S256),
//     resource indicators (RFC 8707), refresh-token rotation, revocation
//   - MCP resource server: protected resource metadata (RFC 9728),
//     bearer-token validation with audience + scope checks
//   - per-user notes/projects in SQLite (node:sqlite)
//   - ChatGPT/Claude export import: heuristic candidate extraction with a
//     review step; raw exports are parsed in memory and never stored
//   - Phase A live core: append-only per-user event log (monotonic seq),
//     presence, publish_event/get_live_context/what_changed MCP tools, and
//     an SSE live stream with in-process fan-out (single instance only)
//
// Config via environment:
//   BASE_URL   public origin, e.g. https://bridge.example.com (required in prod)
//   PORT       listen port (default 8080)
//   DB_PATH    sqlite file (default ./data/ai-bridge.db)
//   TRUST_PROXY=1  honour x-forwarded-proto/host when BASE_URL is unset
//   ADMIN_TOKEN    bearer token for the action-queue admin API (unset = disabled)
//   ADMIN_USER_EMAIL  when set, the admin API only sees/completes this
//                     user's actions (strongly recommended in production)
//   SIGNUPS_CLOSED=1  refuse new account registration (login still works)

import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.PORT || 8080);
const DB_PATH = process.env.DB_PATH ||
  path.join(path.dirname(fileURLToPath(import.meta.url)), 'data', 'ai-bridge.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT DEFAULT '',
    password_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY, client_name TEXT DEFAULT '',
    redirect_uris TEXT NOT NULL, secret_hash TEXT, auth_method TEXT NOT NULL DEFAULT 'none',
    created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL, code_challenge TEXT NOT NULL, scope TEXT NOT NULL,
    resource TEXT NOT NULL, expires_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL,
    user_id TEXT NOT NULL, scope TEXT NOT NULL, resource TEXT NOT NULL,
    expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, text TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'fact', source TEXT DEFAULT '',
    created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL,
    status TEXT DEFAULT 'active', summary TEXT DEFAULT '',
    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, type TEXT NOT NULL,
    payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
    result TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL, seq INTEGER NOT NULL,
    ts INTEGER NOT NULL, source_kind TEXT NOT NULL DEFAULT 'ai',
    source_name TEXT NOT NULL DEFAULT '', client_id TEXT DEFAULT '',
    type TEXT NOT NULL, profile TEXT NOT NULL DEFAULT 'personal',
    entities TEXT NOT NULL DEFAULT '[]', payload TEXT NOT NULL DEFAULT '{}',
    confidence REAL, supersedes TEXT,
    UNIQUE(user_id, seq));
  CREATE INDEX IF NOT EXISTS events_user_seq ON events(user_id, seq);
  CREATE TABLE IF NOT EXISTS presence (
    user_id TEXT NOT NULL, client_id TEXT NOT NULL,
    source_name TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '',
    last_seen INTEGER NOT NULL,
    PRIMARY KEY(user_id, client_id));
`);

const SCOPES = ['memory:read', 'memory:write', 'offline_access', 'openid', 'email', 'profile'];
const now = () => Math.floor(Date.now() / 1000);
const rand = (n = 32) => crypto.randomBytes(n).toString('base64url');
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64);
  return `scrypt:${salt.toString('base64')}:${hash.toString('base64')}`;
}
function verifyPassword(pw, stored) {
  const [, salt, hash] = stored.split(':');
  const got = crypto.scryptSync(pw, Buffer.from(salt, 'base64'), 64);
  return crypto.timingSafeEqual(got, Buffer.from(hash, 'base64'));
}

function baseUrl(req) {
  if (process.env.BASE_URL) return process.env.BASE_URL.replace(/\/$/, '');
  const proto = process.env.TRUST_PROXY ? (req.headers['x-forwarded-proto'] || 'http') : 'http';
  const host = process.env.TRUST_PROXY
    ? (req.headers['x-forwarded-host'] || req.headers.host) : req.headers.host;
  return `${proto}://${host}`;
}
const resourceUrl = (req) => `${baseUrl(req)}/mcp`;

function send(res, code, body, headers = {}) {
  const payload = typeof body === 'string' ? body : JSON.stringify(body);
  res.writeHead(code, {
    'content-type': typeof body === 'string' ? 'text/html; charset=utf-8' : 'application/json',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    // The consent page and dashboard must never be framed (clickjacking).
    'x-frame-options': 'DENY',
    'content-security-policy': "frame-ancestors 'none'",
    ...((process.env.BASE_URL || '').startsWith('https://')
      ? { 'strict-transport-security': 'max-age=31536000; includeSubDomains' }
      : {}),
    ...headers,
  });
  res.end(payload);
}
const jsonError = (res, code, error, description) =>
  send(res, code, { error, error_description: description }, { 'cache-control': 'no-store' });

async function readBody(req, limit = 256 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw new Error('body too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}
async function parseBody(req) {
  const raw = await readBody(req);
  const type = req.headers['content-type'] || '';
  if (type.includes('application/json')) return raw ? JSON.parse(raw) : {};
  return Object.fromEntries(new URLSearchParams(raw));
}
async function readRawBody(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) {
      const e = new Error('body too large');
      e.code = 'TOO_LARGE';
      throw e;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function cookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';')
    .map((c) => c.trim().split('=').map(decodeURIComponent)).filter((p) => p.length === 2));
}
function sessionUser(req) {
  const token = cookies(req).session;
  if (!token) return null;
  const row = db.prepare(
    `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`).get(sha256(token), now());
  return row || null;
}
function startSession(res, userId, req) {
  const token = rand();
  db.prepare('INSERT INTO sessions VALUES (?, ?, ?)')
    .run(sha256(token), userId, now() + 30 * 24 * 3600);
  const secure = baseUrl(req).startsWith('https://') ? '; Secure' : '';
  res.setHeader('set-cookie',
    `session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${30 * 24 * 3600}${secure}`);
}

// Basic per-IP rate limit for credential endpoints. Behind Fly's proxy,
// req.socket.remoteAddress is the proxy, not the visitor, so every visitor
// would share one bucket (one attacker could lock out everyone). Fly sets
// (and strips any client-supplied) Fly-Client-IP, so prefer it when present.
function clientIp(req) {
  const flyIp = req.headers['fly-client-ip'];
  if (typeof flyIp === 'string' && flyIp.trim()) {
    return flyIp.split(',')[0].trim().slice(0, 64);
  }
  return req.socket.remoteAddress || 'unknown';
}
const hits = new Map();
function rateLimited(req, bucket, max = 30, windowSec = 600) {
  const key = `${bucket}:${clientIp(req)}`;
  const t = now();
  const list = (hits.get(key) || []).filter((x) => t - x < windowSec);
  list.push(t);
  hits.set(key, list);
  return list.length > max;
}

// ---------- Phase A live core: event log, presence, SSE fan-out ----------
// Append-only per-user event log. seq is per-user monotonic and is the
// backbone for what_changed and stream resume. Fan-out is in-process, so
// this assumes a single server instance (see DEPLOY.md).
const streamClients = new Map(); // userId -> Set<res>
const PUBLISHABLE_EVENT_TYPES = [
  'fact.asserted', 'fact.corrected', 'decision.made', 'task.created',
  'context.captured',
];

function eventSummary(row) {
  let entities = [];
  let payload = {};
  try { entities = JSON.parse(row.entities); } catch { /* keep [] */ }
  try { payload = JSON.parse(row.payload); } catch { /* keep {} */ }
  return {
    id: row.id, seq: row.seq,
    ts: new Date(row.ts * 1000).toISOString(),
    type: row.type, profile: row.profile,
    source: { kind: row.source_kind, name: row.source_name, client_id: row.client_id || null },
    entities, payload,
    summary: payload.summary || payload.text || payload.subject || payload.name || '',
    confidence: row.confidence, supersedes: row.supersedes,
  };
}

function broadcastEvent(userId, summary) {
  const clients = streamClients.get(userId);
  if (!clients || !clients.size) return;
  const frame = `id: ${summary.seq}\nevent: bridge-event\ndata: ${JSON.stringify(summary)}\n\n`;
  for (const res of clients) {
    try { res.write(frame); } catch { clients.delete(res); }
  }
}

// Append one event, assigning the next per-user seq atomically (single
// process + immediate transaction), then fan out to live stream clients.
function appendEvent(userId, {
  type, sourceKind = 'ai', sourceName = '', clientId = '',
  profile = 'personal', entities = [], payload = {},
  confidence = null, supersedes = null,
}) {
  const id = `evt_${rand(12)}`;
  const ts = now();
  db.exec('BEGIN IMMEDIATE');
  let seq;
  try {
    seq = db.prepare(
      'SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM events WHERE user_id = ?')
      .get(userId).next;
    db.prepare(`INSERT INTO events
      (id, user_id, seq, ts, source_kind, source_name, client_id, type,
       profile, entities, payload, confidence, supersedes)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, userId, seq, ts, sourceKind, String(sourceName).slice(0, 120),
        String(clientId || '').slice(0, 200), type,
        String(profile || 'personal').slice(0, 80),
        JSON.stringify(entities), JSON.stringify(payload),
        confidence, supersedes);
    db.exec('COMMIT');
  } catch (e) {
    try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
    throw e;
  }
  const row = db.prepare('SELECT * FROM events WHERE id = ?').get(id);
  const summary = eventSummary(row);
  broadcastEvent(userId, summary);
  return summary;
}

const currentSeq = (userId) => db.prepare(
  'SELECT COALESCE(MAX(seq), 0) AS seq FROM events WHERE user_id = ?').get(userId).seq;

function clientDisplayName(clientId) {
  if (!clientId) return 'MCP client';
  const row = db.prepare('SELECT client_name FROM oauth_clients WHERE client_id = ?')
    .get(clientId);
  if (row?.client_name) return row.client_name;
  try { return new URL(clientId).hostname; } catch { return 'MCP client'; }
}

function touchPresence(userId, clientId, sourceName, label) {
  if (!userId || !clientId) return;
  db.prepare(`INSERT INTO presence (user_id, client_id, source_name, label, last_seen)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(user_id, client_id) DO UPDATE SET
      source_name = excluded.source_name, label = excluded.label,
      last_seen = excluded.last_seen`)
    .run(userId, String(clientId).slice(0, 200), String(sourceName).slice(0, 120),
      String(label || '').slice(0, 120), now());
}

function presenceList(userId) {
  const t = now();
  return db.prepare(
    'SELECT client_id, source_name, label, last_seen FROM presence WHERE user_id = ? ORDER BY last_seen DESC')
    .all(userId)
    .map((r) => ({
      client_id: r.client_id, name: r.source_name || 'MCP client', label: r.label,
      last_seen: new Date(r.last_seen * 1000).toISOString(),
      state: t - r.last_seen < 120 ? 'active' : t - r.last_seen < 1800 ? 'idle' : 'away',
    }));
}

function page(title, inner) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · AI Bridge</title>
<style>body{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;line-height:1.5}
input,button,textarea{font:inherit;padding:.55rem .7rem;width:100%;margin:.3rem 0 .9rem;box-sizing:border-box}
input[type=checkbox],input[type=file]{width:auto}label.cand{display:block;margin:.4rem 0}
button{background:#111;color:#fff;border:0;border-radius:.5rem;cursor:pointer}
.secondary{background:#eee;color:#111}.card{border:1px solid #ddd;border-radius:.8rem;padding:1rem;margin:.7rem 0}
small{color:#666}code{background:#f3f3f3;padding:.1rem .3rem;border-radius:.3rem}</style></head>
<body><h1>AI Bridge</h1>${inner}</body></html>`;
}

// ---------- OAuth clients: DCR + Client ID Metadata Documents ----------
const cimdCache = new Map();
async function resolveClient(clientId) {
  const row = db.prepare('SELECT * FROM oauth_clients WHERE client_id = ?').get(clientId);
  if (row) return { ...row, redirect_uris: JSON.parse(row.redirect_uris) };

  // CIMD: client_id is an https URL with a path, hosting a JSON document.
  let url;
  try { url = new URL(clientId); } catch { return null; }
  if (url.protocol !== 'https:' || url.pathname === '/' || url.username) return null;
  const cached = cimdCache.get(clientId);
  if (cached && cached.expires > now()) return cached.client;
  let doc;
  try {
    const r = await fetch(clientId, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(5000), redirect: 'error',
    });
    if (!r.ok) return null;
    doc = await r.json();
  } catch { return null; }
  if (doc.client_id !== clientId || !Array.isArray(doc.redirect_uris)) return null;
  const client = {
    client_id: clientId,
    client_name: doc.client_name || new URL(clientId).hostname,
    redirect_uris: doc.redirect_uris,
    secret_hash: null,
    auth_method: doc.token_endpoint_auth_method || 'none',
  };
  cimdCache.set(clientId, { client, expires: now() + 3600 });
  return client;
}

const validRedirectUri = (u) => {
  try {
    const url = new URL(u);
    if (url.hash) return false;
    return url.protocol === 'https:' ||
      (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname));
  } catch { return false; }
};

async function handleRegister(req, res) {
  if (rateLimited(req, 'register')) return jsonError(res, 429, 'rate_limited', 'too many requests');
  const body = await parseBody(req);
  const uris = body.redirect_uris;
  if (!Array.isArray(uris) || !uris.length || !uris.every(validRedirectUri)) {
    return jsonError(res, 400, 'invalid_redirect_uri', 'redirect_uris must be https (or localhost) URLs without fragments');
  }
  const method = body.token_endpoint_auth_method || 'none';
  if (!['none', 'client_secret_basic', 'client_secret_post'].includes(method)) {
    return jsonError(res, 400, 'invalid_client_metadata', `unsupported token_endpoint_auth_method: ${method}`);
  }
  const clientId = rand(18);
  const secret = method === 'none' ? null : rand(32);
  db.prepare('INSERT INTO oauth_clients VALUES (?, ?, ?, ?, ?, ?)')
    .run(clientId, String(body.client_name || 'MCP client').slice(0, 120),
      JSON.stringify(uris), secret ? sha256(secret) : null, method, now());
  send(res, 201, {
    client_id: clientId,
    ...(secret ? { client_secret: secret } : {}),
    client_name: body.client_name || 'MCP client',
    redirect_uris: uris,
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: method,
    scope: SCOPES.join(' '),
  }, { 'cache-control': 'no-store' });
}

// ---------- Authorization endpoint ----------
function oauthRedirectError(res, redirectUri, error, description, state, iss) {
  const u = new URL(redirectUri);
  u.searchParams.set('error', error);
  u.searchParams.set('error_description', description);
  if (state) u.searchParams.set('state', state);
  if (iss) u.searchParams.set('iss', iss);
  send(res, 302, '', { location: u.toString() });
}

async function validateAuthorizeParams(req, q) {
  const client = q.client_id ? await resolveClient(q.client_id) : null;
  if (!client) return { error: 'unknown client_id' };
  if (!q.redirect_uri || !client.redirect_uris.includes(q.redirect_uri)) {
    return { error: 'redirect_uri does not match the registered client' };
  }
  const fail = (error, description) => ({ redirectError: [error, description] });
  if (q.response_type !== 'code') return fail('unsupported_response_type', 'only code is supported');
  if (!q.code_challenge || q.code_challenge_method !== 'S256') {
    return fail('invalid_request', 'PKCE with S256 is required');
  }
  const resource = q.resource || resourceUrl(req);
  if (resource !== resourceUrl(req)) return fail('invalid_target', 'resource must be this MCP server');
  const scope = (q.scope ? q.scope.split(' ') : ['memory:read']).filter(Boolean);
  if (!scope.every((s) => SCOPES.includes(s))) return fail('invalid_scope', 'unknown scope requested');
  return { client, resource, scope: scope.join(' ') };
}

const scopeLabel = {
  'memory:read': 'Read your saved context, notes, and projects',
  'memory:write': 'Save and update notes and projects, and queue actions (such as emails) for your assistant to review and carry out',
  offline_access: 'Stay connected without asking you to sign in again',
  openid: 'Confirm your identity', email: 'See your email address', profile: 'See your name',
};

async function handleAuthorize(req, res, url) {
  const q = Object.fromEntries(url.searchParams);
  const v = await validateAuthorizeParams(req, q);
  if (v.error) return send(res, 400, page('Error', `<p>${esc(v.error)}</p>`));
  if (v.redirectError) {
    return oauthRedirectError(res, q.redirect_uri, ...v.redirectError, q.state, baseUrl(req));
  }
  const user = sessionUser(req);
  if (!user) {
    const next = encodeURIComponent(url.pathname + url.search);
    return send(res, 302, '', { location: `/login?next=${next}` });
  }
  const csrf = sha256(cookies(req).session + ':consent');
  const hidden = Object.entries(q)
    .map(([k, val]) => `<input type="hidden" name="${esc(k)}" value="${esc(val)}">`).join('');
  const items = v.scope.split(' ')
    .map((s) => `<li>${esc(scopeLabel[s] || s)}</li>`).join('');
  // The client name is self-chosen at registration, so show where access
  // will actually be sent: a lookalike "Claude" client cannot hide its
  // redirect domain.
  let redirectHost = '';
  try { redirectHost = new URL(q.redirect_uri).host; } catch { /* validated earlier */ }
  send(res, 200, page('Connect', `
    <p><strong>${esc(v.client.client_name)}</strong> wants to connect to your AI Bridge memory
    as ${esc(user.email)}.</p>
    <p>Access will be sent to <strong>${esc(redirectHost)}</strong>.
    Only allow this if you started this connection from that service —
    the name above is chosen by whoever registered the client.</p>
    <div class="card"><p>It will be able to:</p><ul>${items}</ul></div>
    <form method="post" action="/oauth/authorize">${hidden}
      <input type="hidden" name="csrf" value="${csrf}">
      <button name="decision" value="approve">Allow</button>
      <button class="secondary" name="decision" value="deny">Deny</button>
    </form>`), { 'cache-control': 'no-store' });
}

async function handleAuthorizePost(req, res) {
  const q = await parseBody(req);
  const user = sessionUser(req);
  if (!user) return send(res, 302, '', { location: '/login' });
  if (q.csrf !== sha256(cookies(req).session + ':consent')) {
    return send(res, 403, page('Error', '<p>Invalid form token. Go back and try again.</p>'));
  }
  const v = await validateAuthorizeParams(req, q);
  if (v.error) return send(res, 400, page('Error', `<p>${esc(v.error)}</p>`));
  if (v.redirectError) {
    return oauthRedirectError(res, q.redirect_uri, ...v.redirectError, q.state, baseUrl(req));
  }
  if (q.decision !== 'approve') {
    return oauthRedirectError(res, q.redirect_uri, 'access_denied', 'user denied access', q.state, baseUrl(req));
  }
  const code = rand();
  db.prepare('INSERT INTO auth_codes VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(sha256(code), q.client_id, user.id, q.redirect_uri, q.code_challenge,
      v.scope, v.resource, now() + 300);
  const u = new URL(q.redirect_uri);
  u.searchParams.set('code', code);
  if (q.state) u.searchParams.set('state', q.state);
  u.searchParams.set('iss', baseUrl(req));
  send(res, 302, '', { location: u.toString(), 'cache-control': 'no-store' });
}

// ---------- Token endpoint ----------
function issueTokens(userId, clientId, scope, resource) {
  const access = rand();
  db.prepare('INSERT INTO tokens VALUES (?, ?, ?, ?, ?, ?, ?, 0)')
    .run(sha256(access), 'access', clientId, userId, scope, resource, now() + 3600);
  const out = { access_token: access, token_type: 'Bearer', expires_in: 3600, scope };
  if (scope.split(' ').includes('offline_access')) {
    const refresh = rand();
    db.prepare('INSERT INTO tokens VALUES (?, ?, ?, ?, ?, ?, ?, 0)')
      .run(sha256(refresh), 'refresh', clientId, userId, scope, resource, now() + 30 * 24 * 3600);
    out.refresh_token = refresh;
  }
  return out;
}

async function authenticateClient(req, body) {
  let clientId = body.client_id;
  let secret = body.client_secret;
  const basic = (req.headers.authorization || '').match(/^Basic (.+)$/);
  if (basic) {
    const [id, pw] = Buffer.from(basic[1], 'base64').toString().split(':');
    clientId = decodeURIComponent(id || '');
    secret = decodeURIComponent(pw || '');
  }
  if (!clientId) return null;
  const client = await resolveClient(clientId);
  if (!client) return null;
  if (client.auth_method === 'none') return client;
  if (!secret || !client.secret_hash ||
      !crypto.timingSafeEqual(Buffer.from(sha256(secret)), Buffer.from(client.secret_hash))) {
    return null;
  }
  return client;
}

async function handleToken(req, res) {
  if (rateLimited(req, 'token')) return jsonError(res, 429, 'rate_limited', 'too many requests');
  const body = await parseBody(req);
  const client = await authenticateClient(req, body);
  if (!client) return jsonError(res, 401, 'invalid_client', 'client authentication failed');
  const resource = body.resource || resourceUrl(req);
  if (resource !== resourceUrl(req)) {
    return jsonError(res, 400, 'invalid_target', 'resource must be this MCP server');
  }

  if (body.grant_type === 'authorization_code') {
    const row = body.code && db.prepare(
      'SELECT * FROM auth_codes WHERE code_hash = ?').get(sha256(body.code));
    if (row) db.prepare('DELETE FROM auth_codes WHERE code_hash = ?').run(sha256(body.code));
    if (!row || row.expires_at < now() || row.client_id !== client.client_id ||
        row.redirect_uri !== body.redirect_uri || row.resource !== resource) {
      return jsonError(res, 400, 'invalid_grant', 'authorization code is invalid or expired');
    }
    const challenge = crypto.createHash('sha256')
      .update(body.code_verifier || '').digest('base64url');
    if (challenge !== row.code_challenge) {
      return jsonError(res, 400, 'invalid_grant', 'PKCE verification failed');
    }
    return send(res, 200, issueTokens(row.user_id, client.client_id, row.scope, resource),
      { 'cache-control': 'no-store' });
  }

  if (body.grant_type === 'refresh_token') {
    const row = body.refresh_token && db.prepare(
      `SELECT * FROM tokens WHERE token_hash = ? AND kind = 'refresh' AND revoked = 0`)
      .get(sha256(body.refresh_token));
    if (!row || row.expires_at < now() || row.client_id !== client.client_id ||
        row.resource !== resource) {
      return jsonError(res, 400, 'invalid_grant', 'refresh token is invalid or expired');
    }
    // Rotate: the presented refresh token can never be used again.
    db.prepare('UPDATE tokens SET revoked = 1 WHERE token_hash = ?').run(sha256(body.refresh_token));
    return send(res, 200, issueTokens(row.user_id, client.client_id, row.scope, resource),
      { 'cache-control': 'no-store' });
  }

  return jsonError(res, 400, 'unsupported_grant_type', 'use authorization_code or refresh_token');
}

async function handleRevoke(req, res) {
  const body = await parseBody(req);
  const client = await authenticateClient(req, body);
  if (!client) return jsonError(res, 401, 'invalid_client', 'client authentication failed');
  if (body.token) {
    db.prepare('UPDATE tokens SET revoked = 1 WHERE token_hash = ? AND client_id = ?')
      .run(sha256(body.token), client.client_id);
  }
  send(res, 200, {}, { 'cache-control': 'no-store' });
}

function bearerToken(req) {
  const m = (req.headers.authorization || '').match(/^Bearer (.+)$/);
  if (!m) return null;
  const row = db.prepare(
    `SELECT * FROM tokens WHERE token_hash = ? AND kind = 'access' AND revoked = 0`)
    .get(sha256(m[1]));
  if (!row || row.expires_at < now() || row.resource !== resourceUrl(req)) return null;
  return row;
}

function challenge(req, res, code, error, scope) {
  const meta = `${baseUrl(req)}/.well-known/oauth-protected-resource`;
  send(res, code, { error, error_description: code === 401 ? 'authentication required' : 'insufficient scope' }, {
    'www-authenticate': `Bearer resource_metadata="${meta}", scope="${scope}", error="${error}"`,
    'cache-control': 'no-store',
  });
}

// ---------- MCP tools (always scoped to the token's user) ----------
const TOOLS = [
  { name: 'get_context', scope: 'memory:read',
    description: "Get the user's profile, active projects, and recent saved context. Call this first so you don't ask for things already known.",
    inputSchema: { type: 'object', properties: {} } },
  { name: 'search_notes', scope: 'memory:read',
    description: "Search the user's saved notes, preferences, and decisions by keyword.",
    inputSchema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] } },
  { name: 'list_projects', scope: 'memory:read',
    description: "List the user's projects and their status.",
    inputSchema: { type: 'object', properties: {} } },
  { name: 'save_note', scope: 'memory:write',
    description: 'Save a durable fact, preference, or decision about the user so their other assistants can use it. Only save things that will still matter in a month.',
    inputSchema: { type: 'object', properties: {
      text: { type: 'string' },
      kind: { type: 'string', enum: ['fact', 'preference', 'decision'] },
      source: { type: 'string', description: 'Which assistant is saving this' },
    }, required: ['text'] } },
  { name: 'add_project', scope: 'memory:write',
    description: "Add or update one of the user's projects.",
    inputSchema: { type: 'object', properties: {
      name: { type: 'string' }, status: { type: 'string' }, summary: { type: 'string' },
    }, required: ['name'] } },
  { name: 'queue_email', scope: 'memory:write',
    description: "Ask the user's personal assistant (Muse) to send an email on the user's behalf. This does NOT send the email: it queues the draft, the assistant shows it to the user for approval, then sends it and marks the action done. Use this whenever the user asks you to send an email. Tell the user it is queued for review, not sent yet.",
    inputSchema: { type: 'object', properties: {
      to: { type: 'string', description: 'Recipient email address' },
      subject: { type: 'string' },
      body: { type: 'string', description: 'Full email body, ready to send as-is after approval' },
      cc: { type: 'string', description: 'Optional cc email address' },
    }, required: ['to', 'subject', 'body'] } },
  { name: 'list_actions', scope: 'memory:read',
    description: "List actions you have queued for the user's assistant (such as emails via queue_email) and their status: pending, done, rejected, or failed. Use this to check whether a queued email was sent.",
    inputSchema: { type: 'object', properties: {
      status: { type: 'string', enum: ['pending', 'done', 'rejected', 'failed'],
        description: 'Optional status filter' },
    } } },
  { name: 'publish_event', scope: 'memory:write',
    description: "Publish a live event to the user's shared context so their other assistants and dashboard see it immediately: a fact learned, a correction, a decision made, a task created, or context captured. Publish decisions and durable facts as they happen, not at the end. Returns the event seq; remember it to ask what_changed later.",
    inputSchema: { type: 'object', properties: {
      type: { type: 'string', enum: ['fact.asserted', 'fact.corrected', 'decision.made', 'task.created', 'context.captured'] },
      summary: { type: 'string', description: 'One clear sentence describing the fact, decision, task, or context' },
      text: { type: 'string', description: 'Alias for summary' },
      entities: { type: 'array', items: { type: 'string' },
        description: 'Optional entity tags, e.g. ["project:ai-bridge", "goal:gate-2027"]' },
      profile: { type: 'string', description: "Context profile, default 'personal'" },
      confidence: { type: 'number', description: 'Optional 0-1 confidence' },
    }, required: ['type'] } },
  { name: 'get_live_context', scope: 'memory:read',
    description: "Get the user's live shared context: current sequence number, recent events from all their assistants, open queued actions, projects, and which assistants are active right now. Call this FIRST in every conversation before acting, and publish decisions/facts with publish_event as they happen. Never assume your memory of the user is current without checking here.",
    inputSchema: { type: 'object', properties: {
      profile: { type: 'string', description: 'Optional profile filter for recent events' },
    } } },
  { name: 'what_changed', scope: 'memory:read',
    description: "Ask what changed in the user's shared context since a sequence number you saw earlier (from get_live_context or publish_event). Returns newer events from all assistants, oldest first. The returned seq is safe to resume from: if truncated is true, call again with since_seq set to it to get the next page. Use this to catch up instead of re-asking the user.",
    inputSchema: { type: 'object', properties: {
      since_seq: { type: 'integer', description: 'Sequence number to start after' },
    }, required: ['since_seq'] } },
];

const ACTION_STATUSES = ['pending', 'done', 'rejected', 'failed'];
const validEmail = (s) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s);
function parsePayload(row) {
  try { return JSON.parse(row.payload); } catch { return {}; }
}
function actionSummary(row) {
  const payload = parsePayload(row);
  return {
    id: row.id, type: row.type, status: row.status,
    to: payload.to ?? null, subject: payload.subject ?? null,
    result: row.result, created_at: row.created_at, updated_at: row.updated_at,
  };
}

const toolHits = new Map(); // `${tool}:${userId}:${clientId}` -> timestamps
function toolRateLimited(tool, userId, clientId) {
  const key = `${tool}:${userId}:${clientId || ''}`;
  const t = now();
  const list = (toolHits.get(key) || []).filter((x) => t - x < 60);
  list.push(t);
  toolHits.set(key, list);
  return list.length > 60; // max 60 write-tool calls per minute per client
}
const MAX_PENDING_ACTIONS = 20;

function callTool(userId, name, args = {}, ctx = {}) {
  const sourceName = ctx.clientName || 'MCP client';
  const clientId = ctx.clientId || '';
  if (name === 'get_context') {
    const user = db.prepare('SELECT email, name FROM users WHERE id = ?').get(userId);
    return {
      profile: user,
      projects: db.prepare('SELECT name, status, summary FROM projects WHERE user_id = ? ORDER BY updated_at DESC').all(userId),
      recent_notes: db.prepare('SELECT text, kind, source, created_at FROM notes WHERE user_id = ? ORDER BY created_at DESC LIMIT 20').all(userId),
    };
  }
  if (name === 'search_notes') {
    const q = `%${String(args.query || '').replace(/[%_]/g, '')}%`;
    return { matches: db.prepare(
      'SELECT text, kind, source, created_at FROM notes WHERE user_id = ? AND text LIKE ? ORDER BY created_at DESC LIMIT 50')
      .all(userId, q) };
  }
  if (name === 'list_projects') {
    return { projects: db.prepare(
      'SELECT name, status, summary, updated_at FROM projects WHERE user_id = ? ORDER BY updated_at DESC').all(userId) };
  }
  if (name === 'save_note') {
    const text = String(args.text || '').trim().slice(0, 4000);
    if (!text) throw new Error('text is required');
    if (toolRateLimited('save_note', userId, clientId)) {
      throw new Error('rate limited: too many notes saved in the last minute');
    }
    const id = rand(9);
    const kind = ['fact', 'preference', 'decision'].includes(args.kind) ? args.kind : 'fact';
    db.prepare('INSERT INTO notes VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, userId, text, kind,
        String(args.source || '').slice(0, 60), now());
    const event = appendEvent(userId, {
      type: kind === 'decision' ? 'decision.made' : 'fact.asserted',
      sourceKind: 'ai', sourceName: String(args.source || sourceName).slice(0, 60),
      clientId, payload: { summary: text, text, kind, note_id: id },
    });
    return { saved: { id, text }, seq: event.seq };
  }
  if (name === 'add_project') {
    const name2 = String(args.name || '').trim().slice(0, 200);
    if (!name2) throw new Error('name is required');
    const status = String(args.status || 'active').slice(0, 60);
    const summary = String(args.summary || '').slice(0, 2000);
    const existing = db.prepare('SELECT id FROM projects WHERE user_id = ? AND name = ?').get(userId, name2);
    if (existing) {
      db.prepare('UPDATE projects SET status = ?, summary = ?, updated_at = ? WHERE id = ?')
        .run(status, summary, now(), existing.id);
    } else {
      db.prepare('INSERT INTO projects VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(rand(9), userId, name2, status, summary, now(), now());
    }
    const event = appendEvent(userId, {
      type: 'entity.updated', sourceKind: 'ai', sourceName, clientId,
      entities: [`project:${name2.toLowerCase().replace(/\s+/g, '-')}`.slice(0, 120)],
      payload: { summary: `Project "${name2}" (${status})${summary ? `: ${summary}` : ''}`,
        name: name2, status, project_summary: summary },
    });
    return { saved: { name: name2 }, seq: event.seq };
  }
  if (name === 'queue_email') {
    const to = String(args.to || '').trim().toLowerCase();
    const subject = String(args.subject || '').trim().slice(0, 500);
    const body = String(args.body || '').trim().slice(0, 50000);
    const cc = args.cc ? String(args.cc).trim().toLowerCase() : null;
    if (!validEmail(to)) throw new Error('to must be a valid email address');
    if (cc && !validEmail(cc)) throw new Error('cc must be a valid email address');
    if (!subject) throw new Error('subject is required');
    if (!body) throw new Error('body is required');
    if (toolRateLimited('queue_email', userId, clientId)) {
      throw new Error('rate limited: too many emails queued in the last minute');
    }
    // Cap the approval queue so a connected/compromised client cannot flood
    // the user into rubber-stamping drafts.
    const pendingCount = db.prepare(
      "SELECT COUNT(*) AS c FROM actions WHERE user_id = ? AND status = 'pending'")
      .get(userId).c;
    if (pendingCount >= MAX_PENDING_ACTIONS) {
      throw new Error(
        `approval queue is full (${MAX_PENDING_ACTIONS} pending actions); ` +
        'wait for the user to review them before queueing more');
    }
    const id = rand(12);
    const payload = { to, subject, body, ...(cc ? { cc } : {}) };
    db.prepare('INSERT INTO actions (id, user_id, type, payload, status, result, created_at, updated_at) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)')
      .run(id, userId, 'send_email', JSON.stringify(payload), 'pending', now(), now());
    const event = appendEvent(userId, {
      type: 'action.queued', sourceKind: 'ai', sourceName, clientId,
      payload: { summary: `Email queued to ${to}: ${subject}`,
        action_id: id, action_type: 'send_email', to, subject },
    });
    return {
      queued: { id, type: 'send_email', status: 'pending', to, subject },
      seq: event.seq,
      message: 'Email QUEUED for the user\'s assistant to review with the user and send. It has NOT been sent yet. Tell the user it is queued for approval.',
    };
  }
  if (name === 'list_actions') {
    const status = args.status ? String(args.status) : null;
    if (status && !ACTION_STATUSES.includes(status)) {
      throw new Error(`status must be one of: ${ACTION_STATUSES.join(', ')}`);
    }
    const rows = status
      ? db.prepare('SELECT * FROM actions WHERE user_id = ? AND status = ? ORDER BY created_at DESC, rowid DESC LIMIT 20').all(userId, status)
      : db.prepare('SELECT * FROM actions WHERE user_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 20').all(userId);
    return { actions: rows.map(actionSummary) };
  }
  if (name === 'publish_event') {
    const type = String(args.type || '');
    if (!PUBLISHABLE_EVENT_TYPES.includes(type)) {
      throw new Error(`type must be one of: ${PUBLISHABLE_EVENT_TYPES.join(', ')}`);
    }
    const summary = String(args.summary || args.text || '').trim().slice(0, 4000);
    if (!summary) throw new Error('summary is required');
    if (toolRateLimited('publish_event', userId, clientId)) {
      throw new Error('rate limited: too many events published in the last minute');
    }
    const entities = Array.isArray(args.entities)
      ? args.entities.filter((e) => typeof e === 'string')
        .map((e) => e.trim().slice(0, 120)).filter(Boolean).slice(0, 20)
      : [];
    const profile = String(args.profile || 'personal').trim().slice(0, 80) || 'personal';
    if (!/^[a-z0-9][a-z0-9:_-]*$/i.test(profile)) throw new Error('invalid profile');
    let confidence = null;
    if (args.confidence != null) {
      confidence = Number(args.confidence);
      if (!Number.isFinite(confidence) || confidence < 0 || confidence > 1) {
        throw new Error('confidence must be a number between 0 and 1');
      }
    }
    const event = appendEvent(userId, {
      type, sourceKind: 'ai', sourceName, clientId, profile, entities,
      payload: { summary, text: summary }, confidence,
    });
    return { published: { id: event.id, seq: event.seq, type },
      seq: event.seq, id: event.id };
  }
  if (name === 'get_live_context') {
    const profile = args.profile ? String(args.profile).slice(0, 80) : null;
    const user = db.prepare('SELECT email, name FROM users WHERE id = ?').get(userId);
    const recent = (profile
      ? db.prepare('SELECT * FROM events WHERE user_id = ? AND profile = ? ORDER BY seq DESC LIMIT 20').all(userId, profile)
      : db.prepare('SELECT * FROM events WHERE user_id = ? ORDER BY seq DESC LIMIT 20').all(userId))
      .reverse().map(eventSummary);
    const pending = db.prepare(
      "SELECT * FROM actions WHERE user_id = ? AND status = 'pending' ORDER BY created_at ASC, rowid ASC")
      .all(userId);
    const projects = db.prepare(
      'SELECT name, status, summary, updated_at FROM projects WHERE user_id = ? ORDER BY updated_at DESC')
      .all(userId);
    const presence = presenceList(userId);
    const active = presence.filter((p) => p.state === 'active').map((p) => p.name);
    const latest = recent[recent.length - 1];
    const nowSummary = [
      `${projects.filter((p) => p.status === 'active').length} active project(s)`,
      `${pending.length} pending approval(s)`,
      active.length ? `active now: ${[...new Set(active)].join(', ')}` : 'no assistants active right now',
      latest ? `latest: ${latest.summary}` : 'no events yet',
    ].join('; ') + '.';
    return {
      seq: currentSeq(userId),
      now: nowSummary,
      profile: user,
      recent_events: recent,
      open_actions: {
        count: pending.length,
        subjects: pending.map((r) => parsePayload(r).subject ?? null),
        actions: pending.map(actionSummary),
      },
      projects,
      presence,
    };
  }
  if (name === 'what_changed') {
    const since = Number(args.since_seq);
    if (!Number.isInteger(since) || since < 0) {
      throw new Error('since_seq must be a non-negative integer');
    }
    const rows = db.prepare(
      'SELECT * FROM events WHERE user_id = ? AND seq > ? ORDER BY seq ASC LIMIT 101')
      .all(userId, since);
    const truncated = rows.length > 100;
    const returned = rows.slice(0, 100);
    const latestSeq = currentSeq(userId);
    return {
      since_seq: since,
      // `seq` must be safe to resume from: when truncated it is the last
      // returned event's seq, NOT the latest, or the client would skip the
      // events between the two. `latest_seq` is informational only.
      seq: truncated ? returned[returned.length - 1].seq : latestSeq,
      latest_seq: latestSeq,
      truncated,
      events: returned.map(eventSummary),
    };
  }
  throw new Error(`unknown tool: ${name}`);
}

async function handleMcp(req, res) {
  const token = bearerToken(req);
  if (!token) return challenge(req, res, 401, 'invalid_token', 'memory:read');
  const scopes = token.scope.split(' ');
  let msg;
  try { msg = await parseBody(req); } catch { return jsonError(res, 400, 'invalid_request', 'invalid JSON'); }
  const clientName = clientDisplayName(token.client_id);
  touchPresence(token.user_id, token.client_id, clientName,
    msg.method === 'tools/call' ? `tool:${msg.params?.name || ''}` : String(msg.method || ''));
  const reply = (result) => send(res, 200, { jsonrpc: '2.0', id: msg.id ?? null, result });
  switch (msg.method) {
    case 'initialize':
      return reply({
        protocolVersion: msg.params?.protocolVersion || '2025-03-26',
        capabilities: { tools: {} },
        serverInfo: { name: 'ai-bridge', version: '1.0.0' },
      });
    case 'notifications/initialized':
    case 'notifications/cancelled':
      return send(res, 202, '');
    case 'ping':
      return reply({});
    case 'tools/list':
      return reply({ tools: TOOLS.map(({ scope, ...t }) => t) });
    case 'tools/call': {
      const tool = TOOLS.find((t) => t.name === msg.params?.name);
      if (!tool) {
        return reply({ content: [{ type: 'text', text: `error: unknown tool ${msg.params?.name}` }], isError: true });
      }
      if (!scopes.includes(tool.scope)) return challenge(req, res, 403, 'insufficient_scope', tool.scope);
      try {
        const out = callTool(token.user_id, tool.name, msg.params.arguments || {},
          { clientId: token.client_id, clientName });
        return reply({ content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] });
      } catch (e) {
        return reply({ content: [{ type: 'text', text: `error: ${e.message}` }], isError: true });
      }
    }
    default:
      return send(res, 200, { jsonrpc: '2.0', id: msg.id ?? null,
        error: { code: -32601, message: `method not found: ${msg.method}` } });
  }
}

// ---------- Action-queue admin API (for the user's assistant) ----------
// Authenticated by a shared ADMIN_TOKEN env var, not OAuth: this is a
// machine-to-machine channel for one trusted assistant polling for work
// the user queued via queue_email. Unset token disables the API entirely.
//
// IMPORTANT: the server only queues drafts; it does not send anything and
// cannot enforce human approval. Approval is enforced by the assistant
// workflow that polls this API (show the exact draft, send only on the
// user's explicit go-ahead, then complete the action).
//
// Set ADMIN_USER_EMAIL to scope this API to one account: pending then
// returns only that user's actions and complete only works on theirs, so a
// stranger who registers and queues an email can never reach the operator's
// assistant (or their mailbox). Unset keeps the legacy all-users behaviour
// and logs a startup warning.
const adminUserEmail = () =>
  String(process.env.ADMIN_USER_EMAIL || '').trim().toLowerCase() || null;

function adminAuthorized(req, res, label) {
  const expected = process.env.ADMIN_TOKEN;
  if (!expected) {
    jsonError(res, 503, 'admin_disabled', 'ADMIN_TOKEN is not configured on this server');
    return false;
  }
  const m = (req.headers.authorization || '').match(/^Bearer (.+)$/);
  const ok = m && crypto.timingSafeEqual(
    Buffer.from(sha256(m[1])), Buffer.from(sha256(expected)));
  if (!ok) {
    jsonError(res, 401, 'unauthorized', 'a valid ADMIN_TOKEN bearer token is required');
    return false;
  }
  // Presence: the assistant polling this API (rather than MCP) should still
  // show as active on the dashboard. Tie it to the scoped admin user; with
  // no ADMIN_USER_EMAIL there is no single user to attribute it to.
  const email = adminUserEmail();
  if (email) {
    const user = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (user) touchPresence(user.id, 'admin:Muse', 'Muse (admin)', label || 'admin API');
  }
  return true;
}

function handleAdminPending(req, res) {
  if (!adminAuthorized(req, res, 'GET /api/actions/pending')) return;
  const email = adminUserEmail();
  const rows = email
    ? db.prepare(
      `SELECT a.*, u.email AS user_email FROM actions a
       JOIN users u ON u.id = a.user_id
       WHERE a.status = 'pending' AND u.email = ?
       ORDER BY a.created_at ASC, a.rowid ASC`).all(email)
    : db.prepare(
      `SELECT a.*, u.email AS user_email FROM actions a
       JOIN users u ON u.id = a.user_id
       WHERE a.status = 'pending' ORDER BY a.created_at ASC, a.rowid ASC`).all();
  send(res, 200, {
    actions: rows.map((row) => ({
      id: row.id, user_email: row.user_email, type: row.type, status: row.status,
      payload: parsePayload(row), created_at: row.created_at, updated_at: row.updated_at,
    })),
  }, { 'cache-control': 'no-store' });
}

async function handleAdminComplete(req, res, id) {
  if (!adminAuthorized(req, res, 'POST /api/actions/:id/complete')) return;
  let body;
  try { body = await parseBody(req); } catch {
    return jsonError(res, 400, 'invalid_request', 'invalid JSON');
  }
  const status = String(body.status || '');
  if (!['done', 'rejected', 'failed'].includes(status)) {
    return jsonError(res, 400, 'invalid_request', "status must be 'done', 'rejected', or 'failed'");
  }
  const result = body.result == null ? null : String(body.result).slice(0, 4000);
  const before = db.prepare(
    `SELECT a.*, u.email AS user_email FROM actions a
     JOIN users u ON u.id = a.user_id WHERE a.id = ?`).get(id);
  const email = adminUserEmail();
  // With ADMIN_USER_EMAIL set, another user's action is indistinguishable
  // from a nonexistent one (404, no existence leak).
  if (!before || (email && before.user_email !== email)) {
    return jsonError(res, 404, 'not_found', 'unknown action id');
  }
  if (before.status !== 'pending') {
    return jsonError(res, 409, 'already_completed',
      `action is already ${before.status}; only pending actions can be completed`);
  }
  // Guard the transition atomically too, so a race cannot double-complete
  // (and double-emit approval/execution events).
  const updated = db.prepare(
    "UPDATE actions SET status = ?, result = ?, updated_at = ? WHERE id = ? AND status = 'pending'")
    .run(status, result, now(), id);
  if (!updated.changes) {
    return jsonError(res, 409, 'already_completed',
      'action was already completed; only pending actions can be completed');
  }
  const row = db.prepare('SELECT * FROM actions WHERE id = ?').get(id);
  const payload = parsePayload(row);
  const basePayload = {
    action_id: id, action_type: row.type,
    to: payload.to ?? null, subject: payload.subject ?? null, result,
  };
  if (status === 'done') {
    appendEvent(row.user_id, {
      type: 'action.approved', sourceKind: 'user', sourceName: 'user',
      payload: { ...basePayload,
        summary: `Approved: ${payload.subject || row.type}` },
    });
    appendEvent(row.user_id, {
      type: 'action.executed', sourceKind: 'system', sourceName: 'assistant',
      payload: { ...basePayload,
        summary: `Executed: ${payload.subject || row.type}${result ? ` — ${result}` : ''}` },
    });
  } else {
    appendEvent(row.user_id, {
      type: status === 'rejected' ? 'action.rejected' : 'action.failed',
      sourceKind: 'system', sourceName: 'assistant',
      payload: { ...basePayload,
        summary: `${status === 'rejected' ? 'Rejected' : 'Failed'}: ${payload.subject || row.type}${result ? ` — ${result}` : ''}` },
    });
  }
  send(res, 200, { ok: true, action: actionSummary(row) }, { 'cache-control': 'no-store' });
}

// ---------- Import from ChatGPT / Claude exports ----------
// Heuristic, transparent distillation — no LLM is involved. The raw export
// is parsed in memory only and discarded; nothing is saved until the user
// reviews the candidates and explicitly saves the selected ones.
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 1000;
const MAX_CANDIDATES = 100;
const importStash = new Map(); // importId -> { userId, candidates, expires }

function parseMultipart(buf, contentType) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/.exec(contentType || '');
  if (!m) throw new Error('missing multipart boundary');
  const boundary = Buffer.from(`--${(m[1] || m[2]).trim()}`);
  const fields = {};
  const files = {};
  let pos = buf.indexOf(boundary);
  while (pos !== -1) {
    let start = pos + boundary.length;
    if (buf[start] === 45 && buf[start + 1] === 45) break; // closing --
    if (buf[start] === 13 && buf[start + 1] === 10) start += 2;
    const headerEnd = buf.indexOf('\r\n\r\n', start);
    if (headerEnd === -1) break;
    const headers = buf.subarray(start, headerEnd).toString('utf8');
    const dataStart = headerEnd + 4;
    const next = buf.indexOf(boundary, dataStart);
    if (next === -1) break;
    // Part data ends at the CRLF immediately before the next boundary.
    let dataEnd = next;
    if (buf[dataEnd - 2] === 13 && buf[dataEnd - 1] === 10) dataEnd -= 2;
    const name = /name="([^"]+)"/.exec(headers)?.[1];
    const filename = /filename="([^"]*)"/.exec(headers)?.[1];
    if (name) {
      if (filename) files[name] = { filename, data: buf.subarray(dataStart, dataEnd) };
      else fields[name] = buf.subarray(dataStart, dataEnd).toString('utf8');
    }
    pos = next;
  }
  return { fields, files };
}

// Minimal ZIP reader (stored + deflate) over the central directory.
// In-memory only; entry names are never used as filesystem paths.
function unzipConversations(buf) {
  // Find End Of Central Directory record (scan the trailing comment window).
  let eocd = -1;
  const scanFrom = Math.max(0, buf.length - 22 - 65536);
  for (let i = buf.length - 22; i >= scanFrom; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd === -1) throw new Error('not a valid ZIP file');
  const entryCount = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);
  if (entryCount === 0xffff || cdOffset === 0xffffffff || cdSize === 0xffffffff) {
    throw new Error('ZIP64 archives are not supported; upload conversations.json directly');
  }
  if (entryCount > MAX_ZIP_ENTRIES) {
    throw new Error(`ZIP has too many entries (limit ${MAX_ZIP_ENTRIES})`);
  }
  if (cdOffset + cdSize > buf.length) throw new Error('corrupt ZIP central directory');

  const wanted = [];
  let totalUncompressed = 0;
  let p = cdOffset;
  for (let i = 0; i < entryCount; i++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) {
      throw new Error('corrupt ZIP central directory');
    }
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const uncompSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    if (name.startsWith('/') || name.split('/').includes('..')) {
      throw new Error('ZIP contains an unsafe entry name');
    }
    totalUncompressed += uncompSize;
    if (totalUncompressed > MAX_UNCOMPRESSED_BYTES) {
      throw new Error('ZIP expands to more than 100MB; upload conversations.json directly');
    }
    const base = name.split('/').pop().toLowerCase();
    if (/^conversations(-\d+)?\.json$/.test(base)) {
      wanted.push({ name, method, compSize, uncompSize, localOffset });
    }
    p += 46 + nameLen + extraLen + commentLen;
  }
  if (!wanted.length) {
    throw new Error('No conversations.json found in that ZIP. Upload the export ZIP from ChatGPT or Claude, or its conversations.json file.');
  }
  wanted.sort((a, b) => a.name.localeCompare(b.name));
  const conversations = [];
  for (const entry of wanted) {
    const lp = entry.localOffset;
    if (lp + 30 > buf.length || buf.readUInt32LE(lp) !== 0x04034b50) {
      throw new Error('corrupt ZIP local header');
    }
    const localNameLen = buf.readUInt16LE(lp + 26);
    const localExtraLen = buf.readUInt16LE(lp + 28);
    const dataStart = lp + 30 + localNameLen + localExtraLen;
    const comp = buf.subarray(dataStart, dataStart + entry.compSize);
    if (comp.length !== entry.compSize) throw new Error('truncated ZIP entry');
    let data;
    if (entry.method === 0) data = Buffer.from(comp);
    else if (entry.method === 8) {
      data = zlib.inflateRawSync(comp, { maxOutputLength: MAX_UNCOMPRESSED_BYTES });
    } else {
      throw new Error(`unsupported ZIP compression method ${entry.method}`);
    }
    if (data.length !== entry.uncompSize) throw new Error('ZIP entry size mismatch');
    const parsed = parseExportJson(data.toString('utf8'));
    conversations.push(...parsed);
  }
  return conversations;
}

function parseExportJson(text) {
  let data;
  try { data = JSON.parse(text); } catch { throw new Error('That file is not valid JSON.'); }
  if (data && !Array.isArray(data) && Array.isArray(data.conversations)) data = data.conversations;
  if (!Array.isArray(data)) {
    throw new Error('Unrecognised export format: expected a ChatGPT or Claude conversations array.');
  }
  return data;
}

const cleanText = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();
function fmtDate(value) {
  if (value == null) return '';
  const d = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString().slice(0, 10);
}

// Normalise both export shapes to { title, date, userMessages[] } + source.
function normaliseExport(conversations) {
  const isChatGpt = conversations.some((c) => c && typeof c === 'object' && c.mapping && typeof c.mapping === 'object');
  const isClaude = conversations.some((c) => c && Array.isArray(c.chat_messages));
  if (!isChatGpt && !isClaude) {
    throw new Error('Unrecognised export format: no ChatGPT mapping or Claude chat_messages found.');
  }
  const source = isChatGpt ? 'ChatGPT' : 'Claude';
  const out = [];
  for (const conv of conversations) {
    if (!conv || typeof conv !== 'object') continue;
    const userMessages = [];
    if (isChatGpt) {
      const nodes = Object.values(conv.mapping || {})
        .map((node) => node?.message)
        .filter((msg) => msg && msg.author?.role === 'user');
      nodes.sort((a, b) => (a.create_time || 0) - (b.create_time || 0));
      for (const msg of nodes) {
        const parts = msg.content?.parts;
        if (Array.isArray(parts)) {
          const text = cleanText(parts.filter((x) => typeof x === 'string').join('\n'));
          if (text) userMessages.push(text);
        } else if (typeof msg.content?.text === 'string') {
          const text = cleanText(msg.content.text);
          if (text) userMessages.push(text);
        }
      }
      out.push({
        title: cleanText(conv.title),
        date: fmtDate(conv.create_time ?? conv.update_time),
        sortKey: typeof conv.create_time === 'number' ? conv.create_time : 0,
        userMessages,
      });
    } else {
      for (const msg of conv.chat_messages || []) {
        if (msg?.sender !== 'human') continue;
        let text = '';
        if (typeof msg.text === 'string') text = msg.text;
        else if (Array.isArray(msg.content)) {
          text = msg.content.filter((b) => b?.type === 'text' && typeof b.text === 'string')
            .map((b) => b.text).join('\n');
        }
        text = cleanText(text);
        if (text) userMessages.push(text);
      }
      const ts = Date.parse(conv.created_at || conv.updated_at || '');
      out.push({
        title: cleanText(conv.name || conv.title),
        date: fmtDate(conv.created_at || conv.updated_at),
        sortKey: Number.isNaN(ts) ? 0 : ts / 1000,
        userMessages,
      });
    }
  }
  return { source, conversations: out };
}

const FACT_PATTERNS = [
  /\bmy name is\b/i, /\bi am\b/i, /\bi'm\b/i, /\bi live\b/i, /\bi work\b/i,
  /\bi study\b/i, /\bi prefer\b/i, /\bi like\b/i, /\bi love\b/i, /\bi use\b/i,
  /\bi(?:'m| am) preparing for\b/i, /\bmy goal is\b/i,
  /\bi(?:'m| am) building\b/i, /\bi(?:'m| am) learning\b/i,
  /\bi(?:'m| am) working on\b/i, /\bi want to\b/i,
];
const codeLike = (s) =>
  /[`{}<>]|=>|https?:\/\/|function\s*\(|;\s*$|\bSELECT\b.*\bFROM\b/i.test(s) ||
  (s.match(/[^a-zA-Z0-9 ,.'’\-:()]/g) || []).length > 6;
const GENERIC_TITLES = new Set([
  'new chat', 'untitled', 'untitled chat', 'conversation', 'chat', 'hi', 'hello',
  'hey', 'help', 'question', 'test', 'new conversation',
]);

function extractCandidates(source, conversations) {
  const facts = [];
  const projects = [];
  const seen = new Set();
  const key = (t) => t.toLowerCase().replace(/[^a-z0-9 ]/g, '').replace(/\s+/g, ' ').trim();
  const push = (list, type, text) => {
    const k = `${type}:${key(text)}`;
    if (!key(text) || seen.has(k)) return;
    seen.add(k);
    list.push({ type, text, source });
  };

  for (const conv of conversations) {
    for (const msg of conv.userMessages) {
      for (let sentence of msg.split(/(?<=[.!?])\s+/)) {
        sentence = cleanText(sentence).replace(/^(hi|hello|hey)[,!.]?\s+/i, '');
        if (sentence.length < 12 || sentence.length > 240) continue;
        if (sentence.endsWith('?') || codeLike(sentence)) continue;
        if (!FACT_PATTERNS.some((re) => re.test(sentence))) continue;
        // Keep only the fact clause when a request trails after it.
        sentence = sentence.replace(/[,;]?\s+(can you|could you|please|help me|tell me|write|explain)\b.*$/i, '').trim();
        if (sentence.length < 12) continue;
        sentence = sentence.charAt(0).toUpperCase() + sentence.slice(1);
        if (!/[.!]$/.test(sentence)) sentence += '.';
        push(facts, 'fact', sentence);
        if (facts.length >= 50) break;
      }
      if (facts.length >= 50) break;
    }
    if (facts.length >= 50) break;
  }

  const byRecency = [...conversations].sort((a, b) => b.sortKey - a.sortKey);
  for (const conv of byRecency) {
    const title = conv.title;
    if (title.length < 3 || title.length > 120) continue;
    if (GENERIC_TITLES.has(title.toLowerCase())) continue;
    push(projects, 'project', title);
    if (projects.length >= 30) break;
  }

  const recent = [];
  for (const conv of byRecency) {
    if (recent.length >= 20) break;
    const first = conv.userMessages.find((m) => m.length >= 20 && !codeLike(m));
    if (!first || !conv.title) continue;
    const excerpt = first.length > 180 ? `${first.slice(0, 177).trimEnd()}…` : first;
    push(recent, 'recent',
      `Discussed "${conv.title}"${conv.date ? ` on ${conv.date}` : ''}: ${excerpt}`);
  }

  return [...facts, ...projects, ...recent].slice(0, MAX_CANDIDATES);
}

function importErrorPage(res, message) {
  return send(res, 400, page('Import failed', `
    <p style="color:#b00">${esc(message)}</p>
    <p><a href="/">Back to your memory</a></p>`), { 'cache-control': 'no-store' });
}

async function handleImport(req, res) {
  const user = sessionUser(req);
  if (!user) return send(res, 302, '', { location: '/login' });
  if (rateLimited(req, 'import', 10)) {
    return send(res, 429, page('Slow down', '<p>Too many imports. Try again in a few minutes.</p>'));
  }
  let fields = {};
  let file = null;
  try {
    const type = req.headers['content-type'] || '';
    if (type.includes('multipart/form-data')) {
      const buf = await readRawBody(req, MAX_UPLOAD_BYTES + 1024 * 1024);
      ({ fields, files: { export: file } } = parseMultipart(buf, type));
    } else {
      fields = await parseBody(req);
    }
  } catch (e) {
    if (e.code === 'TOO_LARGE') {
      return send(res, 413, page('Import failed',
        '<p style="color:#b00">That upload is over the 50MB limit. Upload just conversations.json from inside the ZIP instead.</p><p><a href="/">Back</a></p>'));
    }
    return importErrorPage(res, 'Could not read that upload.');
  }
  if (fields.csrf !== sha256(cookies(req).session + ':dashboard')) {
    return send(res, 403, page('Error', '<p>Invalid form token. Go back and try again.</p>'));
  }

  let conversations;
  try {
    if (file && file.filename && file.data.length) {
      if (file.data.length > MAX_UPLOAD_BYTES) {
        return send(res, 413, page('Import failed',
          '<p style="color:#b00">That file is over the 50MB limit. Upload just conversations.json from inside the ZIP instead.</p><p><a href="/">Back</a></p>'));
      }
      const isZip = file.data.length > 4 && file.data.readUInt32LE(0) === 0x04034b50;
      conversations = isZip ? unzipConversations(file.data)
        : parseExportJson(file.data.toString('utf8'));
    } else if (fields.pasted_json && String(fields.pasted_json).trim()) {
      conversations = parseExportJson(String(fields.pasted_json));
    } else {
      return importErrorPage(res, 'Choose an export ZIP or conversations.json file, or paste the JSON.');
    }
  } catch (e) {
    return importErrorPage(res, e.message);
  }

  let source, candidates;
  try {
    const normalised = normaliseExport(conversations);
    source = normalised.source;
    candidates = extractCandidates(source, normalised.conversations);
  } catch (e) {
    return importErrorPage(res, e.message);
  }
  // Raw export goes out of scope here and is never persisted.
  if (!candidates.length) {
    return importErrorPage(res,
      `We parsed your ${source} export but found no candidate memories. Nothing was saved.`);
  }

  for (const [id, stash] of importStash) if (stash.expires < now()) importStash.delete(id);
  const importId = rand(12);
  importStash.set(importId, { userId: user.id, candidates, expires: now() + 30 * 60 });
  const csrf = sha256(cookies(req).session + ':dashboard');
  const group = (type, heading, preChecked) => {
    const items = candidates.map((c, i) => ({ ...c, i })).filter((c) => c.type === type);
    if (!items.length) return '';
    return `<h2>${heading}</h2>` + items.map((c) => `
      <label class="cand"><input type="checkbox" name="cand" value="${c.i}"${preChecked ? ' checked' : ''}>
      ${esc(c.text)} <small>via ${esc(c.source)}</small></label>`).join('');
  };
  return send(res, 200, page('Review import', `
    <p>We found <strong>${candidates.length}</strong> candidate memories in your ${esc(source)} export
    using simple pattern matching — no AI summarisation. Nothing is saved yet, and your raw
    export has already been discarded. Untick anything wrong, then save.</p>
    <form method="post" action="/import/save">
      <input type="hidden" name="csrf" value="${csrf}">
      <input type="hidden" name="import_id" value="${esc(importId)}">
      ${group('fact', 'About you', true)}
      ${group('project', 'Projects & topics', true)}
      ${group('recent', 'Recent context', false)}
      <button>Save selected to memory</button>
    </form>
    <p><a href="/">Cancel and save nothing</a></p>`), { 'cache-control': 'no-store' });
}

async function handleImportSave(req, res) {
  const user = sessionUser(req);
  if (!user) return send(res, 302, '', { location: '/login' });
  const raw = await readBody(req);
  const params = new URLSearchParams(raw);
  if (params.get('csrf') !== sha256(cookies(req).session + ':dashboard')) {
    return send(res, 403, page('Error', '<p>Invalid form token. Go back and try again.</p>'));
  }
  const importId = params.get('import_id') || '';
  const stash = importStash.get(importId);
  if (!stash || stash.userId !== user.id || stash.expires < now()) {
    importStash.delete(importId);
    return importErrorPage(res, 'That import review expired. Please upload the export again.');
  }
  importStash.delete(importId);
  const selected = [...new Set(params.getAll('cand').map(Number))]
    .filter((i) => Number.isInteger(i) && i >= 0 && i < stash.candidates.length)
    .slice(0, MAX_CANDIDATES);

  const existingNotes = new Set(
    db.prepare('SELECT text FROM notes WHERE user_id = ?').all(user.id)
      .map((r) => r.text.trim().toLowerCase()));
  const existingProjects = new Set(
    db.prepare('SELECT name FROM projects WHERE user_id = ?').all(user.id)
      .map((r) => r.name.trim().toLowerCase()));
  let saved = 0;
  let skipped = 0;
  for (const i of selected) {
    const c = stash.candidates[i];
    const text = String(c.text).slice(0, 4000);
    if (c.type === 'project') {
      const name = text.slice(0, 200);
      if (existingProjects.has(name.trim().toLowerCase())) { skipped++; continue; }
      existingProjects.add(name.trim().toLowerCase());
      db.prepare('INSERT INTO projects VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(rand(9), user.id, name, 'active', '', now(), now());
      appendEvent(user.id, {
        type: 'entity.updated', sourceKind: 'connector',
        sourceName: `import:${c.source}`,
        entities: [`project:${name.toLowerCase().replace(/\s+/g, '-')}`.slice(0, 120)],
        payload: { summary: `Project "${name}" imported from ${c.source}`,
          name, status: 'active', imported_from: c.source },
      });
      saved++;
    } else {
      if (existingNotes.has(text.trim().toLowerCase())) { skipped++; continue; }
      existingNotes.add(text.trim().toLowerCase());
      const noteId = rand(9);
      db.prepare('INSERT INTO notes VALUES (?, ?, ?, ?, ?, ?)')
        .run(noteId, user.id, text, 'fact', `import:${c.source}`, now());
      appendEvent(user.id, {
        type: 'fact.asserted', sourceKind: 'connector',
        sourceName: `import:${c.source}`,
        payload: { summary: text, text, kind: 'fact', note_id: noteId,
          imported_from: c.source },
      });
      saved++;
    }
  }
  return send(res, 200, page('Import complete', `
    <p>Saved <strong>${saved}</strong> ${saved === 1 ? 'memory' : 'memories'} to your bridge${skipped ? `, skipped ${skipped} already in your memory` : ''}.</p>
    <p>Your connected assistants can now use them. <a href="/">Back to your memory</a></p>`),
    { 'cache-control': 'no-store' });
}

// ---------- Live stream (SSE) ----------
// Session-cookie auth for the dashboard, or OAuth bearer (memory:read) for
// apps/assistants. Scoped to the authenticated user only. Resume with
// Last-Event-ID or ?since=<seq>: missed events replay, then live frames.
// Fan-out is in-process (single instance); see DEPLOY.md.
function handleStream(req, res, url) {
  let userId = null;
  const user = sessionUser(req);
  if (user) {
    userId = user.id;
    touchPresence(userId, 'dashboard', 'Dashboard', 'watching live timeline');
  } else {
    const token = bearerToken(req);
    if (token && token.scope.split(' ').includes('memory:read')) {
      userId = token.user_id;
      touchPresence(userId, token.client_id, clientDisplayName(token.client_id),
        'watching live stream');
    }
  }
  if (!userId) {
    return jsonError(res, 401, 'unauthorized',
      'sign in or present a memory:read bearer token');
  }
  // Cap concurrent streams per user: each holds a socket + heartbeat, so an
  // unbounded count is a cheap DoS on a small machine.
  if ((streamClients.get(userId)?.size || 0) >= 5) {
    return jsonError(res, 429, 'too_many_streams',
      'too many live stream connections for this account (max 5)');
  }
  const sinceParam = url.searchParams.get('since') ?? req.headers['last-event-id'];
  let since = Number(sinceParam);
  if (!Number.isInteger(since) || since < 0) since = currentSeq(userId);

  res.writeHead(200, {
    'content-type': 'text/event-stream',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'content-security-policy': "frame-ancestors 'none'",
    ...((process.env.BASE_URL || '').startsWith('https://')
      ? { 'strict-transport-security': 'max-age=31536000; includeSubDomains' }
      : {}),
    'x-accel-buffering': 'no',
  });
  res.write(`: connected seq=${currentSeq(userId)}\n\n`);
  // Replay anything missed since the client's last seq, then go live.
  // Register first so events appended during replay are not lost; frames
  // may arrive slightly out of order in that race, clients dedupe by seq.
  if (!streamClients.has(userId)) streamClients.set(userId, new Set());
  const clients = streamClients.get(userId);
  clients.add(res);
  for (const row of db.prepare(
    'SELECT * FROM events WHERE user_id = ? AND seq > ? ORDER BY seq ASC LIMIT 500')
    .all(userId, since)) {
    const s = eventSummary(row);
    res.write(`id: ${s.seq}\nevent: bridge-event\ndata: ${JSON.stringify(s)}\n\n`);
  }
  const heartbeat = setInterval(() => {
    try { res.write(': heartbeat\n\n'); } catch { cleanup(); }
  }, 25000);
  heartbeat.unref?.();
  function cleanup() {
    clearInterval(heartbeat);
    clients.delete(res);
    if (!clients.size) streamClients.delete(userId);
  }
  req.on('close', cleanup);
  res.on('close', cleanup);
  res.on('error', cleanup);
}

// ---------- Web pages ----------
function authForm(kind, next, error = '') {
  const isLogin = kind === 'login';
  if (!isLogin && signupsClosed()) {
    return page('Sign-ups closed', `
    <p>Sign-ups are currently closed. If you already have an account,
    you can still <a href="/login">sign in</a>.</p>`);
  }
  return page(isLogin ? 'Sign in' : 'Create account', `
    ${error ? `<p style="color:#b00">${esc(error)}</p>` : ''}
    <form method="post" action="/${kind}">
      <input type="hidden" name="next" value="${esc(next || '/')}">
      ${isLogin ? '' : '<label>Name<input name="name" autocomplete="name"></label>'}
      <label>Email<input name="email" type="email" required autocomplete="email"></label>
      <label>Password<input name="password" type="password" required minlength="10"
        autocomplete="${isLogin ? 'current-password' : 'new-password'}"></label>
      <button>${isLogin ? 'Sign in' : 'Create account'}</button>
    </form>
    <p>${isLogin
      ? (signupsClosed() ? 'Sign-ups are currently closed.'
        : `New here? <a href="/register?next=${encodeURIComponent(next || '/')}">Create an account</a>`)
      : `Already have an account? <a href="/login?next=${encodeURIComponent(next || '/')}">Sign in</a>`}</p>`);
}
// Only same-site absolute paths may be redirect targets. Reject
// protocol-relative (//evil.example), backslash tricks (/\evil.example —
// browsers treat \ as / in URLs, so this was an open redirect), and
// control characters (header splitting / parser confusion).
const safeNext = (n) => (
  typeof n === 'string' &&
  n.startsWith('/') &&
  !n.startsWith('//') &&
  !n.includes('\\') &&
  !/[\u0000-\u001f\u007f]/.test(n)
    ? n : '/');
const signupsClosed = () => process.env.SIGNUPS_CLOSED === '1';

async function handleAuthPost(req, res, kind) {
  if (rateLimited(req, kind)) return send(res, 429, page('Slow down', '<p>Too many attempts. Try again in a few minutes.</p>'));
  const body = await parseBody(req);
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  const next = safeNext(body.next);
  if (kind === 'register' && signupsClosed()) {
    return send(res, 403, authForm(kind, next));
  }
  if (kind === 'register') {
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 10) {
      return send(res, 400, authForm(kind, next, 'Use a valid email and a password of at least 10 characters.'));
    }
    if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
      return send(res, 400, authForm(kind, next, 'An account with that email already exists.'));
    }
    const id = rand(12);
    db.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?)')
      .run(id, email, String(body.name || '').slice(0, 120), hashPassword(password), now());
    startSession(res, id, req);
  } else {
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return send(res, 401, authForm(kind, next, 'Email or password is incorrect.'));
    }
    startSession(res, user.id, req);
  }
  send(res, 302, '', { location: next });
}

function handleHome(req, res) {
  const user = sessionUser(req);
  const mcp = resourceUrl(req);
  if (!user) {
    return send(res, 200, page('Home', `
      <p>One memory for every AI. Connect AI Bridge to Claude and ChatGPT, and
      they share the context you choose to save — projects, preferences, decisions —
      instead of each starting from zero.</p>
      <div class="card"><p><strong>Connect it</strong></p>
      <p>Add this MCP server URL in Claude (Customize → Connectors → Add custom connector)
      or ChatGPT (Plugins → Add custom MCP server):</p>
      <p><code>${esc(mcp)}</code></p></div>
      <p>${signupsClosed() ? '' : '<a href="/register">Create an account</a> · '}<a href="/login">Sign in</a></p>`));
  }
  const notes = db.prepare('SELECT * FROM notes WHERE user_id = ? ORDER BY created_at DESC LIMIT 100').all(user.id);
  const projects = db.prepare('SELECT * FROM projects WHERE user_id = ? ORDER BY updated_at DESC').all(user.id);
  const actions = db.prepare(
    'SELECT * FROM actions WHERE user_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 20').all(user.id)
    .map((row) => ({ ...row, payload: parsePayload(row) }));
  const csrf = sha256(cookies(req).session + ':dashboard');
  touchPresence(user.id, 'dashboard', 'Dashboard', 'viewing dashboard');
  const presence = presenceList(user.id);
  const liveEvents = db.prepare(
    'SELECT * FROM events WHERE user_id = ? ORDER BY seq DESC LIMIT 20')
    .all(user.id).map(eventSummary);
  const liveSeq = currentSeq(user.id);
  const pendingCount = db.prepare(
    "SELECT COUNT(*) AS c FROM actions WHERE user_id = ? AND status = 'pending'")
    .get(user.id).c;
  const fmtEventTime = (iso) => iso.slice(0, 16).replace('T', ' ');
  send(res, 200, page('Your memory', `
    <p>Signed in as ${esc(user.email)}. Your MCP server URL is <code>${esc(mcp)}</code></p>
    <h2>Live</h2>
    <div class="card">
      <p id="presence-row">${presence.length
        ? presence.map((pr) => `${esc(pr.name)} <small>(${esc(pr.state)}${pr.label ? ` · ${esc(pr.label)}` : ''})</small>`).join(' · ')
        : '<small>No assistants connected yet.</small>'}</p>
      <p><strong>${pendingCount}</strong> open approval${pendingCount === 1 ? '' : 's'}
      · live sequence <code id="live-seq">${liveSeq}</code>
      <button type="button" class="secondary" id="live-pause"
        style="width:auto;padding:.2rem .6rem">Pause</button></p>
      <ul id="live-timeline" style="padding-left:1.1rem;margin:.5rem 0">
      ${liveEvents.length ? liveEvents.map((e) =>
        `<li><small>#${e.seq} · ${esc(fmtEventTime(e.ts))} UTC · ${esc(e.source.name || e.source.kind)} · ${esc(e.type)}</small><br>${esc(e.summary)}</li>`).join('')
        : '<li><small>No events yet. Ask a connected assistant to publish one.</small></li>'}
      </ul>
    </div>
    <script>
    (function () {
      var list = document.getElementById('live-timeline');
      var seqEl = document.getElementById('live-seq');
      var pauseBtn = document.getElementById('live-pause');
      var paused = false;
      var buffered = [];
      var seen = {};
      function render(e) {
        if (seen[e.seq]) return;
        seen[e.seq] = true;
        var li = document.createElement('li');
        var meta = document.createElement('small');
        meta.textContent = '#' + e.seq + ' · ' + String(e.ts).slice(0, 16).replace('T', ' ') +
          ' UTC · ' + ((e.source && e.source.name) || '') + ' · ' + e.type;
        li.appendChild(meta);
        li.appendChild(document.createElement('br'));
        li.appendChild(document.createTextNode(e.summary || ''));
        if (list.firstChild) list.insertBefore(li, list.firstChild);
        else list.appendChild(li);
        while (list.children.length > 50) list.removeChild(list.lastChild);
        if (seqEl) seqEl.textContent = e.seq;
      }
      pauseBtn.addEventListener('click', function () {
        paused = !paused;
        pauseBtn.textContent = paused ? 'Resume' : 'Pause';
        if (!paused) { buffered.forEach(render); buffered = []; }
      });
      var source = new EventSource('/api/stream?since=${liveSeq}');
      source.addEventListener('bridge-event', function (msg) {
        try {
          var e = JSON.parse(msg.data);
          if (paused) buffered.push(e); else render(e);
        } catch (err) { /* ignore malformed frames */ }
      });
    })();
    </script>
    <h2>Import your past</h2>
    <div class="card">
      <p>Bring your history from ChatGPT or Claude. Export your data first —
      ChatGPT: Settings → Data controls → Export data; Claude: Settings →
      Privacy → Export data — then upload the ZIP (or just its
      <code>conversations.json</code>), up to 50MB.</p>
      <p><small>We use simple pattern matching (no AI summarisation) to suggest
      candidate memories for you to review. Nothing is saved until you approve
      it, and your raw export is discarded after parsing — never stored.</small></p>
      <form method="post" action="/import" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="${csrf}">
        <label>Export file<input type="file" name="export" accept=".zip,.json,application/zip,application/json"></label>
        <label>…or paste conversations.json
          <textarea name="pasted_json" rows="4" placeholder='[{"title": …}]'></textarea></label>
        <button>Find candidate memories</button>
      </form>
    </div>
    <h2>Projects</h2>
    ${projects.length ? projects.map((p) =>
      `<div class="card"><strong>${esc(p.name)}</strong> <small>${esc(p.status)}</small><br>${esc(p.summary)}</div>`).join('')
      : '<p><small>No projects yet. Ask a connected assistant to add one.</small></p>'}
    <h2>Saved notes</h2>
    ${notes.length ? notes.map((n) => `<div class="card">${esc(n.text)}
      <br><small>${esc(n.kind)}${n.source ? ` · via ${esc(n.source)}` : ''}</small>
      <form method="post" action="/notes/delete" style="display:inline">
        <input type="hidden" name="id" value="${esc(n.id)}">
        <input type="hidden" name="csrf" value="${csrf}">
        <button class="secondary" style="width:auto;padding:.2rem .6rem">Delete</button></form></div>`).join('')
      : '<p><small>Nothing saved yet.</small></p>'}
    <h2>Queued actions</h2>
    ${actions.length ? actions.map((a) => `<div class="card">
      <strong>${esc(a.type)}</strong> <small>${esc(a.status)} · ${esc(new Date(a.created_at * 1000).toISOString().slice(0, 16).replace('T', ' '))} UTC</small>
      ${a.payload.to ? `<br>To: ${esc(a.payload.to)}` : ''}
      ${a.payload.subject ? `<br>Subject: ${esc(a.payload.subject)}` : ''}
      ${a.result ? `<br><small>${esc(a.result)}</small>` : ''}</div>`).join('')
      : '<p><small>No queued actions. Ask a connected assistant to queue an email for your assistant to send.</small></p>'}
    <p><a href="/export">Export everything (JSON)</a></p>
    <form method="post" action="/logout"><button class="secondary">Sign out</button></form>`),
    { 'cache-control': 'no-store' });
}

// ---------- Router ----------
export function createApp() {
  return createServer(async (req, res) => {
    const url = new URL(req.url, baseUrl(req));
    const p = url.pathname;
    try {
      if (p === '/healthz') return send(res, 200, { ok: true });
      if (p === '/.well-known/oauth-protected-resource' ||
          p === '/.well-known/oauth-protected-resource/mcp') {
        return send(res, 200, {
          resource: resourceUrl(req),
          authorization_servers: [baseUrl(req)],
          scopes_supported: SCOPES,
          bearer_methods_supported: ['header'],
          resource_name: 'AI Bridge memory',
        });
      }
      if (p === '/.well-known/oauth-authorization-server' ||
          p === '/.well-known/openid-configuration') {
        const base = baseUrl(req);
        return send(res, 200, {
          issuer: base,
          authorization_endpoint: `${base}/oauth/authorize`,
          token_endpoint: `${base}/oauth/token`,
          registration_endpoint: `${base}/oauth/register`,
          revocation_endpoint: `${base}/oauth/revoke`,
          userinfo_endpoint: `${base}/oauth/userinfo`,
          response_types_supported: ['code'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          code_challenge_methods_supported: ['S256'],
          token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
          scopes_supported: SCOPES,
          client_id_metadata_document_supported: true,
          authorization_response_iss_parameter_supported: true,
        });
      }
      if (p === '/oauth/register' && req.method === 'POST') return await handleRegister(req, res);
      if (p === '/oauth/authorize' && req.method === 'GET') return await handleAuthorize(req, res, url);
      if (p === '/oauth/authorize' && req.method === 'POST') return await handleAuthorizePost(req, res);
      if (p === '/oauth/token' && req.method === 'POST') return await handleToken(req, res);
      if (p === '/oauth/revoke' && req.method === 'POST') return await handleRevoke(req, res);
      if (p === '/oauth/userinfo') {
        const token = bearerToken(req);
        if (!token) return challenge(req, res, 401, 'invalid_token', 'openid');
        const user = db.prepare('SELECT id, email, name FROM users WHERE id = ?').get(token.user_id);
        return send(res, 200, { sub: user.id, email: user.email, name: user.name },
          { 'cache-control': 'no-store' });
      }
      if (p === '/api/stream' && req.method === 'GET') return handleStream(req, res, url);
      if (p === '/api/actions/pending' && req.method === 'GET') return handleAdminPending(req, res);
      const completeMatch = p.match(/^\/api\/actions\/([^/]+)\/complete$/);
      if (completeMatch && req.method === 'POST') {
        return await handleAdminComplete(req, res, decodeURIComponent(completeMatch[1]));
      }
      if (p === '/mcp') {
        if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' }, { allow: 'POST' });
        return await handleMcp(req, res);
      }
      if (p === '/' && req.method === 'GET') return handleHome(req, res);
      if ((p === '/login' || p === '/register') && req.method === 'GET') {
        return send(res, 200, authForm(p.slice(1), safeNext(url.searchParams.get('next'))));
      }
      if ((p === '/login' || p === '/register') && req.method === 'POST') {
        return await handleAuthPost(req, res, p.slice(1));
      }
      if (p === '/import' && req.method === 'POST') return await handleImport(req, res);
      if (p === '/import/save' && req.method === 'POST') return await handleImportSave(req, res);
      if (p === '/logout' && req.method === 'POST') {
        const token = cookies(req).session;
        if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
        res.setHeader('set-cookie', 'session=; Path=/; HttpOnly; Max-Age=0');
        return send(res, 302, '', { location: '/' });
      }
      if (p === '/notes/delete' && req.method === 'POST') {
        const user = sessionUser(req);
        const body = await parseBody(req);
        if (!user || body.csrf !== sha256(cookies(req).session + ':dashboard')) {
          return send(res, 403, page('Error', '<p>Not allowed.</p>'));
        }
        db.prepare('DELETE FROM notes WHERE id = ? AND user_id = ?').run(body.id, user.id);
        return send(res, 302, '', { location: '/' });
      }
      if (p === '/export' && req.method === 'GET') {
        const user = sessionUser(req);
        if (!user) return send(res, 302, '', { location: '/login' });
        return send(res, 200, {
          profile: { email: user.email, name: user.name },
          notes: db.prepare('SELECT text, kind, source, created_at FROM notes WHERE user_id = ?').all(user.id),
          projects: db.prepare('SELECT name, status, summary FROM projects WHERE user_id = ?').all(user.id),
        }, { 'content-disposition': 'attachment; filename="ai-bridge-export.json"' });
      }
      return send(res, 404, page('Not found', '<p>That page does not exist.</p>'));
    } catch (e) {
      console.error(e);
      if (!res.headersSent) jsonError(res, 500, 'server_error', 'something went wrong');
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  if (process.env.ADMIN_TOKEN && !adminUserEmail()) {
    console.warn('WARNING: ADMIN_TOKEN is set but ADMIN_USER_EMAIL is not — ' +
      'the admin API will return EVERY user\'s queued actions. ' +
      'Set ADMIN_USER_EMAIL to scope it to one account.');
  }
  createApp().listen(PORT, () => console.log(`AI Bridge listening on :${PORT}`));
}
