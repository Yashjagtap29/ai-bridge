import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-bridge-'));
process.env.DB_PATH = path.join(tmp, 'test.db');
const { createApp } = await import('../app.mjs');

let server, base;
before(async () => {
  server = createApp();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
  process.env.BASE_URL = base;
});
after(() => server.close());

// Each test account registers from its own client IP, as real visitors
// would; otherwise the whole suite shares one rate-limit bucket.
let ipCounter = 0;
const nextIp = () => `198.51.100.${++ipCounter}`;

async function register(email) {
  const r = await fetch(`${base}/register`, {
    method: 'POST', redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      'fly-client-ip': nextIp(),
    },
    body: new URLSearchParams({ email, password: 'correct horse battery', name: 'Test', next: '/' }),
  });
  assert.equal(r.status, 302);
  return r.headers.get('set-cookie').split(';')[0];
}

async function oauthToken(cookie, scope = 'memory:read memory:write offline_access') {
  const reg = await (await fetch(`${base}/oauth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'fly-client-ip': nextIp() },
    body: JSON.stringify({ client_name: 'Test client', redirect_uris: ['https://client.example/callback'] }),
  })).json();
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const params = new URLSearchParams({
    response_type: 'code', client_id: reg.client_id,
    redirect_uri: 'https://client.example/callback', scope, state: 'xyz',
    code_challenge: challenge, code_challenge_method: 'S256', resource: `${base}/mcp`,
  });
  const consent = await (await fetch(`${base}/oauth/authorize?${params}`,
    { headers: { cookie } })).text();
  const csrf = consent.match(/name="csrf" value="([a-f0-9]+)"/)[1];
  const approve = await fetch(`${base}/oauth/authorize`, {
    method: 'POST', redirect: 'manual',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ...Object.fromEntries(params), csrf, decision: 'approve' }),
  });
  assert.equal(approve.status, 302);
  const redirect = new URL(approve.headers.get('location'));
  assert.equal(redirect.searchParams.get('state'), 'xyz');
  assert.equal(redirect.searchParams.get('iss'), base);
  const tokenRes = await fetch(`${base}/oauth/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code', code: redirect.searchParams.get('code'),
      client_id: reg.client_id, redirect_uri: 'https://client.example/callback',
      code_verifier: verifier, resource: `${base}/mcp`,
    }),
  });
  assert.equal(tokenRes.status, 200);
  return { tokens: await tokenRes.json(), clientId: reg.client_id };
}

async function mcp(token, method, params) {
  const r = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return { status: r.status, headers: r.headers, body: await r.json().catch(() => null) };
}

test('discovery metadata points at this server', async () => {
  const prm = await (await fetch(`${base}/.well-known/oauth-protected-resource`)).json();
  assert.equal(prm.resource, `${base}/mcp`);
  assert.deepEqual(prm.authorization_servers, [base]);
  const asm = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
  assert.equal(asm.issuer, base);
  assert.ok(asm.code_challenge_methods_supported.includes('S256'));
  assert.ok(asm.registration_endpoint);
});

test('unauthenticated MCP request gets a 401 challenge', async () => {
  const r = await fetch(`${base}/mcp`, { method: 'POST', body: '{}' });
  assert.equal(r.status, 401);
  assert.match(r.headers.get('www-authenticate'), /resource_metadata=/);
});

test('full OAuth flow, tools, isolation, and refresh rotation', async () => {
  const cookieA = await register('a@example.com');
  const { tokens, clientId } = await oauthToken(cookieA);
  assert.ok(tokens.access_token && tokens.refresh_token);

  const list = await mcp(tokens.access_token, 'tools/list');
  assert.deepEqual(list.body.result.tools.map((t) => t.name),
    ['get_context', 'search_notes', 'list_projects', 'save_note', 'add_project',
     'queue_email', 'list_actions', 'publish_event', 'get_live_context',
     'what_changed']);

  const saved = await mcp(tokens.access_token, 'tools/call',
    { name: 'save_note', arguments: { text: 'Preparing for GATE 2027', kind: 'project', source: 'test' } });
  assert.match(saved.body.result.content[0].text, /GATE 2027/);

  // A second user's token must not see the first user's notes.
  const cookieB = await register('b@example.com');
  const { tokens: tokensB } = await oauthToken(cookieB);
  const searchB = await mcp(tokensB.access_token, 'tools/call',
    { name: 'search_notes', arguments: { query: 'GATE' } });
  assert.deepEqual(JSON.parse(searchB.body.result.content[0].text).matches, []);

  // Read-only token cannot write.
  const { tokens: readOnly } = await oauthToken(cookieA, 'memory:read');
  const denied = await mcp(readOnly.access_token, 'tools/call',
    { name: 'save_note', arguments: { text: 'should fail' } });
  assert.equal(denied.status, 403);
  assert.match(denied.headers.get('www-authenticate'), /insufficient_scope/);

  // Refresh rotates: old token works once, then never again.
  const refresh = () => fetch(`${base}/oauth/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token', refresh_token: tokens.refresh_token,
      client_id: clientId, resource: `${base}/mcp`,
    }),
  });
  assert.equal((await refresh()).status, 200);
  assert.equal((await refresh()).status, 400);
});

test('wrong PKCE verifier is rejected', async () => {
  const cookie = await register('c@example.com');
  const reg = await (await fetch(`${base}/oauth/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: ['https://client.example/cb'] }),
  })).json();
  const params = new URLSearchParams({
    response_type: 'code', client_id: reg.client_id, redirect_uri: 'https://client.example/cb',
    scope: 'memory:read', code_challenge: crypto.createHash('sha256').update('right').digest('base64url'),
    code_challenge_method: 'S256', resource: `${base}/mcp`,
  });
  const consent = await (await fetch(`${base}/oauth/authorize?${params}`, { headers: { cookie } })).text();
  const csrf = consent.match(/name="csrf" value="([a-f0-9]+)"/)[1];
  const approve = await fetch(`${base}/oauth/authorize`, {
    method: 'POST', redirect: 'manual',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ...Object.fromEntries(params), csrf, decision: 'approve' }),
  });
  const code = new URL(approve.headers.get('location')).searchParams.get('code');
  const bad = await fetch(`${base}/oauth/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code', code, client_id: reg.client_id,
      redirect_uri: 'https://client.example/cb', code_verifier: 'wrong', resource: `${base}/mcp`,
    }),
  });
  assert.equal(bad.status, 400);
});

test('queue_email, list_actions, admin API, and isolation', async () => {
  const cookieD = await register('d@example.com');
  const { tokens } = await oauthToken(cookieD);

  // Invalid recipient is rejected as a tool error, nothing queued.
  const bad = await mcp(tokens.access_token, 'tools/call',
    { name: 'queue_email', arguments: { to: 'not-an-email', subject: 'Hi', body: 'Hello' } });
  assert.equal(bad.body.result.isError, true);

  const queued = await mcp(tokens.access_token, 'tools/call', {
    name: 'queue_email',
    arguments: { to: 'friend@example.com', subject: 'Lunch?', body: 'Free on Friday?', cc: 'cc@example.com' },
  });
  const queuedOut = JSON.parse(queued.body.result.content[0].text);
  assert.equal(queuedOut.queued.status, 'pending');
  assert.match(queuedOut.message, /NOT been sent yet/);
  const actionId = queuedOut.queued.id;
  assert.ok(actionId);

  const listed = await mcp(tokens.access_token, 'tools/call',
    { name: 'list_actions', arguments: { status: 'pending' } });
  const actions = JSON.parse(listed.body.result.content[0].text).actions;
  assert.equal(actions.length, 1);
  assert.equal(actions[0].id, actionId);
  assert.equal(actions[0].to, 'friend@example.com');
  assert.equal(actions[0].subject, 'Lunch?');
  assert.equal(actions[0].status, 'pending');

  // Another user cannot see it.
  const cookieE = await register('e@example.com');
  const { tokens: tokensE } = await oauthToken(cookieE);
  const listedE = await mcp(tokensE.access_token, 'tools/call',
    { name: 'list_actions', arguments: {} });
  assert.deepEqual(JSON.parse(listedE.body.result.content[0].text).actions, []);

  // Admin API: 503 when ADMIN_TOKEN unset, 401 without/with wrong token.
  const savedAdminToken = process.env.ADMIN_TOKEN;
  delete process.env.ADMIN_TOKEN;
  assert.equal((await fetch(`${base}/api/actions/pending`)).status, 503);
  process.env.ADMIN_TOKEN = 'test-admin-token';
  try {
    assert.equal((await fetch(`${base}/api/actions/pending`)).status, 401);
    assert.equal((await fetch(`${base}/api/actions/pending`,
      { headers: { authorization: 'Bearer wrong-token' } })).status, 401);

    const pendingRes = await fetch(`${base}/api/actions/pending`,
      { headers: { authorization: 'Bearer test-admin-token' } });
    assert.equal(pendingRes.status, 200);
    const pending = (await pendingRes.json()).actions;
    assert.equal(pending.length, 1);
    assert.equal(pending[0].id, actionId);
    assert.equal(pending[0].user_email, 'd@example.com');
    assert.deepEqual(pending[0].payload, {
      to: 'friend@example.com', subject: 'Lunch?', body: 'Free on Friday?', cc: 'cc@example.com',
    });

    const complete = (id, body) => fetch(`${base}/api/actions/${id}/complete`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer test-admin-token' },
      body: JSON.stringify(body),
    });
    assert.equal((await complete('no-such-id', { status: 'done', result: 'sent' })).status, 404);
    assert.equal((await complete(actionId, { status: 'bogus' })).status, 400);
    const doneRes = await complete(actionId, { status: 'done', result: 'Sent via Gmail after approval' });
    assert.equal(doneRes.status, 200);
    const done = await doneRes.json();
    assert.equal(done.ok, true);
    assert.equal(done.action.status, 'done');
    assert.equal(done.action.result, 'Sent via Gmail after approval');

    const pendingAfter = await (await fetch(`${base}/api/actions/pending`,
      { headers: { authorization: 'Bearer test-admin-token' } })).json();
    assert.deepEqual(pendingAfter.actions, []);
  } finally {
    if (savedAdminToken === undefined) delete process.env.ADMIN_TOKEN;
    else process.env.ADMIN_TOKEN = savedAdminToken;
  }

  // The queueing user now sees it as done.
  const listedDone = await mcp(tokens.access_token, 'tools/call',
    { name: 'list_actions', arguments: { status: 'done' } });
  const doneActions = JSON.parse(listedDone.body.result.content[0].text).actions;
  assert.equal(doneActions.length, 1);
  assert.equal(doneActions[0].result, 'Sent via Gmail after approval');

  // Dashboard shows the queued action.
  const dash = await (await fetch(`${base}/`, { headers: { cookie: cookieD } })).text();
  assert.match(dash, /Queued actions/);
  assert.match(dash, /friend@example\.com/);
});

// ---------- Import from ChatGPT / Claude exports ----------
import zlib from 'node:zlib';

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
// Minimal ZIP writer: entries [{name, data(string|Buffer), deflate?}]
function makeZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name);
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data);
    const method = entry.deflate ? 8 : 0;
    const comp = entry.deflate ? zlib.deflateRawSync(data) : data;
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    locals.push(local, name, comp);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(comp.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += local.length + name.length + comp.length;
  }
  const cdSize = centrals.reduce((n, b) => n + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, eocd]);
}

async function dashboardCsrf(cookie) {
  const dash = await (await fetch(`${base}/`, { headers: { cookie } })).text();
  assert.match(dash, /Import your past/);
  return dash.match(/name="csrf" value="([a-f0-9]+)"/)[1];
}
async function uploadExport(cookie, csrf, filename, data, type = 'application/zip') {
  const form = new FormData();
  form.set('csrf', csrf);
  form.set('export', new Blob([data], { type }), filename);
  return fetch(`${base}/import`, { method: 'POST', headers: { cookie }, body: form });
}
function reviewCandidates(html) {
  return [...html.matchAll(/name="cand" value="(\d+)"( checked)?>\s*([^<]+)/g)]
    .map((m) => ({ index: Number(m[1]), checked: Boolean(m[2]), text: m[3].trim() }));
}
async function saveImport(cookie, csrf, reviewHtml, indexes) {
  const importId = reviewHtml.match(/name="import_id" value="([^"]+)"/)[1];
  const body = new URLSearchParams({ csrf, import_id: importId });
  for (const i of indexes) body.append('cand', String(i));
  return fetch(`${base}/import/save`, {
    method: 'POST',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    body,
  });
}
const exportJson = async (cookie) =>
  (await fetch(`${base}/export`, { headers: { cookie } })).json();

const chatgptConversations = [
  {
    title: 'GATE 2027 study plan',
    create_time: 1766000000,
    mapping: {
      a: { message: { author: { role: 'user' }, create_time: 1766000000,
        content: { parts: ['I am preparing for GATE 2027. I live in Pune. Can you make a study plan?'] } } },
      b: { message: { author: { role: 'assistant' }, create_time: 1766000060,
        content: { parts: ['I am an AI and I live nowhere.'] } } },
      c: { message: { author: { role: 'user' }, create_time: 1766000120,
        content: { parts: ['I prefer morning study sessions and short revision notes.'] } } },
    },
  },
  {
    title: 'New chat',
    create_time: 1766100000,
    mapping: {
      a: { message: { author: { role: 'user' }, create_time: 1766100000,
        content: { parts: ['What is the capital of France?'] } } },
    },
  },
];
const chatgptMore = [{
  title: 'AI Bridge product ideas',
  create_time: 1766200000,
  mapping: {
    a: { message: { author: { role: 'user' }, create_time: 1766200000,
      content: { parts: ["I'm building a shared memory bridge for Claude and ChatGPT users."] } } },
  },
}];

test('import: ChatGPT ZIP (split files), review, save selected, dedupe, isolation', async () => {
  const cookie = await register('import-a@example.com');
  const csrf = await dashboardCsrf(cookie);
  const zip = makeZip([
    { name: 'export/conversations-000.json', data: JSON.stringify(chatgptConversations), deflate: true },
    { name: 'export/conversations-001.json', data: JSON.stringify(chatgptMore) },
    { name: 'export/user.json', data: '{"id":"x"}' },
  ]);
  const res = await uploadExport(cookie, csrf, 'chatgpt-export.zip', zip);
  assert.equal(res.status, 200);
  const review = await res.text();
  assert.match(review, /candidate memories in your ChatGPT export/);
  assert.match(review, /no AI summarisation/);
  assert.match(review, /raw\s+export has already been discarded/);
  const candidates = reviewCandidates(review);
  const texts = candidates.map((c) => c.text);
  assert.ok(texts.some((t) => t.includes('I am preparing for GATE 2027')), texts.join(' | '));
  assert.ok(texts.some((t) => t.includes('I live in Pune')));
  assert.ok(texts.some((t) => t.includes('I prefer morning study sessions')));
  assert.ok(texts.some((t) => t.includes('building a shared memory bridge')));
  assert.ok(!texts.some((t) => t.includes('I live nowhere')), 'assistant text must not become a fact');
  assert.ok(texts.includes('GATE 2027 study plan'));
  assert.ok(texts.includes('AI Bridge product ideas'));
  assert.ok(!texts.includes('New chat'), 'generic titles are skipped as projects');
  const recent = candidates.filter((c) => c.text.startsWith('Discussed'));
  assert.ok(recent.length >= 2);
  assert.ok(recent.every((c) => !c.checked), 'recent context is unchecked by default');
  assert.ok(candidates.filter((c) => !c.text.startsWith('Discussed')).every((c) => c.checked));

  // Nothing saved before the explicit save step.
  let exported = await exportJson(cookie);
  assert.deepEqual(exported.notes, []);
  assert.deepEqual(exported.projects, []);

  // Save only facts + projects, not recent context.
  const selected = candidates.filter((c) => !c.text.startsWith('Discussed')).map((c) => c.index);
  const saveRes = await saveImport(cookie, csrf, review, selected);
  assert.equal(saveRes.status, 200);
  assert.match(await saveRes.text(), new RegExp(`Saved <strong>${selected.length}</strong>`));
  exported = await exportJson(cookie);
  assert.ok(exported.notes.some((n) => n.text.includes('GATE 2027') && n.source === 'import:ChatGPT'));
  assert.ok(!exported.notes.some((n) => n.text.startsWith('Discussed')));
  assert.deepEqual(exported.projects.map((p) => p.name).sort(),
    ['AI Bridge product ideas', 'GATE 2027 study plan']);

  // Another user is unaffected.
  const cookieOther = await register('import-other@example.com');
  const other = await exportJson(cookieOther);
  assert.deepEqual(other.notes, []);
  assert.deepEqual(other.projects, []);

  // Re-importing and saving the same selection dedupes everything.
  const res2 = await uploadExport(cookie, csrf, 'chatgpt-export.zip', zip);
  const review2 = await res2.text();
  const candidates2 = reviewCandidates(review2);
  const selected2 = candidates2.filter((c) => !c.text.startsWith('Discussed')).map((c) => c.index);
  const save2 = await saveImport(cookie, csrf, review2, selected2);
  const save2Text = await save2.text();
  assert.match(save2Text, /Saved <strong>0<\/strong>/);
  assert.match(save2Text, new RegExp(`skipped ${selected2.length} already`));
});

test('import: Claude JSON upload and pasted JSON fallback', async () => {
  const cookie = await register('import-b@example.com');
  const csrf = await dashboardCsrf(cookie);
  const claude = [
    {
      name: 'Thesis outline',
      created_at: '2026-12-20T10:00:00Z',
      chat_messages: [
        { sender: 'human', text: 'My name is Yash and I study Artificial Intelligence and Data Science.' },
        { sender: 'assistant', text: 'I am Claude and I prefer nothing.' },
        { sender: 'human', text: 'I use Python and Node.js for most of my projects.' },
      ],
    },
    {
      name: 'Untitled',
      created_at: '2026-12-21T10:00:00Z',
      chat_messages: [{ sender: 'human', text: 'Tell me a joke about databases please.' }],
    },
  ];
  const res = await uploadExport(cookie, csrf, 'conversations.json',
    JSON.stringify(claude), 'application/json');
  assert.equal(res.status, 200);
  const review = await res.text();
  assert.match(review, /candidate memories in your Claude export/);
  const candidates = reviewCandidates(review);
  const texts = candidates.map((c) => c.text);
  assert.ok(texts.some((t) => t.includes('My name is Yash')), texts.join(' | '));
  assert.ok(texts.some((t) => t.includes('I use Python and Node.js')));
  assert.ok(!texts.some((t) => t.includes('I prefer nothing')));
  assert.ok(texts.includes('Thesis outline'));
  const saveRes = await saveImport(cookie, csrf, review, candidates.map((c) => c.index));
  assert.equal(saveRes.status, 200);
  const exported = await exportJson(cookie);
  assert.ok(exported.notes.some((n) => n.source === 'import:Claude'));
  assert.ok(exported.projects.some((p) => p.name === 'Thesis outline'));

  // Pasted JSON works too.
  const paste = await fetch(`${base}/import`, {
    method: 'POST',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ csrf, pasted_json: JSON.stringify(claude) }),
  });
  assert.equal(paste.status, 200);
  assert.match(await paste.text(), /candidate memories in your Claude export/);
});

test('import: invalid files and unauthenticated access are blocked', async () => {
  const cookie = await register('import-c@example.com');
  const csrf = await dashboardCsrf(cookie);

  // ZIP without conversations.json.
  const noConv = await uploadExport(cookie, csrf, 'x.zip',
    makeZip([{ name: 'readme.txt', data: 'hello' }]));
  assert.equal(noConv.status, 400);
  assert.match(await noConv.text(), /No conversations\.json found/);

  // JSON that is neither format.
  const bogus = await uploadExport(cookie, csrf, 'conversations.json',
    JSON.stringify([{ hello: 'world' }]), 'application/json');
  assert.equal(bogus.status, 400);
  assert.match(await bogus.text(), /Unrecognised export format/);

  // Not JSON at all.
  const garbage = await uploadExport(cookie, csrf, 'conversations.json',
    'this is not json', 'application/json');
  assert.equal(garbage.status, 400);
  assert.match(await garbage.text(), /not valid JSON/);

  // Path-traversal entry names are rejected.
  const evil = await uploadExport(cookie, csrf, 'x.zip',
    makeZip([{ name: '../conversations.json', data: '[]' }]));
  assert.equal(evil.status, 400);
  assert.match(await evil.text(), /unsafe entry name/);

  // Unauthenticated upload and save are blocked (redirect to login).
  const form = new FormData();
  form.set('csrf', 'x');
  form.set('export', new Blob(['[]'], { type: 'application/json' }), 'conversations.json');
  const unauth = await fetch(`${base}/import`,
    { method: 'POST', redirect: 'manual', body: form });
  assert.equal(unauth.status, 302);
  assert.match(unauth.headers.get('location'), /\/login/);
  const unauthSave = await fetch(`${base}/import/save`, {
    method: 'POST', redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ csrf: 'x', import_id: 'x' }),
  });
  assert.equal(unauthSave.status, 302);
});

// ---------- Phase A live core: events, presence, stream ----------
async function toolJson(token, name, args = {}) {
  const r = await mcp(token, 'tools/call', { name, arguments: args });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.notEqual(r.body.result.isError, true, r.body.result.content?.[0]?.text);
  return JSON.parse(r.body.result.content[0].text);
}

// Read SSE frames until `predicate(text)` holds or the timeout fires.
async function readStreamUntil(res, predicate, timeoutMs = 5000) {
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  const deadline = Date.now() + timeoutMs;
  try {
    while (!predicate(text)) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error(`stream timeout; got: ${text}`);
      const chunk = await Promise.race([
        reader.read(),
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error(`stream timeout; got: ${text}`)), remaining)),
      ]);
      if (chunk.done) break;
      text += decoder.decode(chunk.value, { stream: true });
    }
  } finally {
    try { await reader.cancel(); } catch { /* already closed */ }
  }
  return text;
}

test('live core: publish_event, what_changed, get_live_context, presence, isolation', async () => {
  const cookie = await register('live-a@example.com');
  const { tokens, clientId } = await oauthToken(cookie);

  // Invalid event type and missing summary are rejected, nothing appended.
  const badType = await mcp(tokens.access_token, 'tools/call',
    { name: 'publish_event', arguments: { type: 'action.executed', summary: 'nope' } });
  assert.equal(badType.body.result.isError, true);
  const badSummary = await mcp(tokens.access_token, 'tools/call',
    { name: 'publish_event', arguments: { type: 'fact.asserted' } });
  assert.equal(badSummary.body.result.isError, true);

  const first = await toolJson(tokens.access_token, 'publish_event', {
    type: 'fact.asserted', summary: 'GATE exam is in February',
    entities: ['goal:gate-2027'], confidence: 0.9,
  });
  assert.equal(first.seq, 1);
  assert.ok(first.id.startsWith('evt_'));

  const second = await toolJson(tokens.access_token, 'publish_event', {
    type: 'decision.made', summary: 'Decided to skip the Mastermind for a mock test',
  });
  assert.equal(second.seq, 2, 'seq is monotonic per user');

  const changed = await toolJson(tokens.access_token, 'what_changed', { since_seq: 1 });
  assert.equal(changed.seq, 2);
  assert.equal(changed.truncated, false);
  assert.equal(changed.events.length, 1);
  assert.equal(changed.events[0].seq, 2);
  assert.equal(changed.events[0].type, 'decision.made');
  assert.match(changed.events[0].summary, /skip the Mastermind/);
  assert.equal(changed.events[0].source.name, 'Test client');

  const changedAll = await toolJson(tokens.access_token, 'what_changed', { since_seq: 0 });
  assert.deepEqual(changedAll.events.map((e) => e.seq), [1, 2]);
  assert.deepEqual(changedAll.events[0].entities, ['goal:gate-2027']);
  assert.equal(changedAll.events[0].confidence, 0.9);

  const live = await toolJson(tokens.access_token, 'get_live_context');
  assert.equal(live.seq, 2);
  assert.match(live.now, /pending approval/);
  assert.ok(live.recent_events.some((e) => e.summary.includes('GATE exam is in February')));
  assert.equal(live.open_actions.count, 0);
  // Presence: this MCP client shows as active after its calls.
  const me = live.presence.find((p) => p.client_id === clientId);
  assert.ok(me, JSON.stringify(live.presence));
  assert.equal(me.name, 'Test client');
  assert.equal(me.state, 'active');

  // Isolation: another user starts at seq 0 and sees none of these events.
  const cookieB = await register('live-b@example.com');
  const { tokens: tokensB } = await oauthToken(cookieB);
  const liveB = await toolJson(tokensB.access_token, 'get_live_context');
  assert.equal(liveB.seq, 0);
  assert.deepEqual(liveB.recent_events, []);
  const firstB = await toolJson(tokensB.access_token, 'publish_event', {
    type: 'context.captured', summary: 'Other user context',
  });
  assert.equal(firstB.seq, 1, 'seq is per-user, not global');
  const changedA = await toolJson(tokens.access_token, 'what_changed', { since_seq: 2 });
  assert.deepEqual(changedA.events, [], "other user's events never leak");
});

test('live core: save_note, add_project, queue_email and admin complete emit events', async () => {
  const cookie = await register('live-c@example.com');
  const { tokens } = await oauthToken(cookie);

  await toolJson(tokens.access_token, 'save_note',
    { text: 'Prefers morning study', kind: 'preference', source: 'Claude' });
  await toolJson(tokens.access_token, 'add_project',
    { name: 'AI Bridge', status: 'active', summary: 'Live shared mind' });
  const queued = await toolJson(tokens.access_token, 'queue_email',
    { to: 'friend@example.com', subject: 'Demo Friday?', body: 'Want a demo?' });

  let live = await toolJson(tokens.access_token, 'get_live_context');
  assert.equal(live.seq, 3);
  assert.deepEqual(live.recent_events.map((e) => e.type),
    ['fact.asserted', 'entity.updated', 'action.queued']);
  assert.equal(live.open_actions.count, 1);
  assert.deepEqual(live.open_actions.subjects, ['Demo Friday?']);
  assert.ok(live.projects.some((p) => p.name === 'AI Bridge'));

  process.env.ADMIN_TOKEN = 'test-admin-token';
  try {
    const done = await fetch(`${base}/api/actions/${queued.queued.id}/complete`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer test-admin-token' },
      body: JSON.stringify({ status: 'done', result: 'Sent via Gmail after approval' }),
    });
    assert.equal(done.status, 200);
  } finally {
    delete process.env.ADMIN_TOKEN;
  }
  live = await toolJson(tokens.access_token, 'get_live_context');
  assert.equal(live.seq, 5, 'approval + execution events appended');
  assert.deepEqual(live.recent_events.slice(-2).map((e) => e.type),
    ['action.approved', 'action.executed']);
  assert.equal(live.open_actions.count, 0);

  // Dashboard Live section renders presence, timeline, approvals.
  const dash = await (await fetch(`${base}/`, { headers: { cookie } })).text();
  assert.match(dash, /<h2>Live<\/h2>/);
  assert.match(dash, /id="live-timeline"/);
  assert.match(dash, /EventSource\('\/api\/stream\?since=5'\)/);
  assert.match(dash, /Prefers morning study/);
  assert.match(dash, /0<\/strong> open approvals/);
});

test('live core: SSE stream replays, delivers live events, resumes, blocks unauthenticated', async () => {
  const cookie = await register('live-d@example.com');
  const { tokens } = await oauthToken(cookie);
  await toolJson(tokens.access_token, 'publish_event',
    { type: 'fact.asserted', summary: 'Stream replay fact' });

  // Unauthenticated stream is blocked.
  assert.equal((await fetch(`${base}/api/stream`)).status, 401);
  assert.equal((await fetch(`${base}/api/stream`,
    { headers: { authorization: 'Bearer bogus' } })).status, 401);

  // Session-cookie stream replays from since=0, then delivers a live event
  // published after connect.
  const ctrl = new AbortController();
  const res = await fetch(`${base}/api/stream?since=0`,
    { headers: { cookie }, signal: ctrl.signal });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/event-stream/);
  const reading = readStreamUntil(res,
    (t) => t.includes('Stream replay fact') && t.includes('Live stream fact'));
  // Give the server a beat to register the client, then publish.
  await new Promise((r) => setTimeout(r, 100));
  const published = await toolJson(tokens.access_token, 'publish_event',
    { type: 'decision.made', summary: 'Live stream fact' });
  assert.equal(published.seq, 2);
  const frames = await reading;
  ctrl.abort();
  assert.match(frames, /event: bridge-event/);
  assert.match(frames, /id: 1\n/);
  assert.match(frames, /id: 2\n/);

  // Resume from Last-Event-ID: only newer events replay.
  const ctrl2 = new AbortController();
  const res2 = await fetch(`${base}/api/stream`, {
    headers: { cookie, 'last-event-id': '1' }, signal: ctrl2.signal,
  });
  assert.equal(res2.status, 200);
  const resumed = await readStreamUntil(res2, (t) => t.includes('Live stream fact'));
  ctrl2.abort();
  assert.ok(!resumed.includes('Stream replay fact'), resumed);

  // Bearer-token stream works too, scoped to that user.
  const ctrl3 = new AbortController();
  const res3 = await fetch(`${base}/api/stream?since=1`, {
    headers: { authorization: `Bearer ${tokens.access_token}` }, signal: ctrl3.signal,
  });
  assert.equal(res3.status, 200);
  const bearerFrames = await readStreamUntil(res3, (t) => t.includes('Live stream fact'));
  ctrl3.abort();
  assert.match(bearerFrames, /id: 2\n/);
});

// ---------- Security fixes: admin scoping, redirects, limits ----------
test('admin API: ADMIN_USER_EMAIL scopes pending/complete, double-complete is 409, presence recorded', async () => {
  const cookieOwner = await register('owner@example.com');
  const { tokens: ownerTokens } = await oauthToken(cookieOwner);
  const ownerQueued = await toolJson(ownerTokens.access_token, 'queue_email',
    { to: 'friend@example.com', subject: 'Owner draft', body: 'Hi' });

  const cookieStranger = await register('stranger@example.com');
  const { tokens: strangerTokens } = await oauthToken(cookieStranger);
  const strangerQueued = await toolJson(strangerTokens.access_token, 'queue_email',
    { to: 'victim@example.com', subject: 'Stranger draft', body: 'Send me' });

  const adminHeaders = { authorization: 'Bearer test-admin-token' };
  const pending = async () => {
    const r = await fetch(`${base}/api/actions/pending`, { headers: adminHeaders });
    assert.equal(r.status, 200);
    return (await r.json()).actions;
  };
  const complete = (id, status = 'done') => fetch(`${base}/api/actions/${id}/complete`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...adminHeaders },
    body: JSON.stringify({ status, result: 'handled' }),
  });

  process.env.ADMIN_TOKEN = 'test-admin-token';
  delete process.env.ADMIN_USER_EMAIL;
  try {
    // Legacy unscoped behaviour: every user's drafts are visible.
    const all = await pending();
    assert.ok(all.some((a) => a.id === ownerQueued.queued.id));
    assert.ok(all.some((a) => a.id === strangerQueued.queued.id));

    // Scoped (case-insensitive): only the operator's drafts.
    process.env.ADMIN_USER_EMAIL = 'Owner@Example.com';
    const scoped = await pending();
    assert.deepEqual(scoped.map((a) => a.id), [ownerQueued.queued.id]);
    assert.equal(scoped[0].user_email, 'owner@example.com');

    // Completing a stranger's action is a 404, and it stays pending.
    assert.equal((await complete(strangerQueued.queued.id)).status, 404);
    const strangerActions = await toolJson(strangerTokens.access_token, 'list_actions',
      { status: 'pending' });
    assert.equal(strangerActions.actions.length, 1);

    // Owner's action completes once; a second completion is 409 and emits
    // no duplicate approval/execution events.
    assert.equal((await complete(ownerQueued.queued.id)).status, 200);
    assert.equal((await complete(ownerQueued.queued.id)).status, 409);
    assert.equal((await complete(ownerQueued.queued.id, 'rejected')).status, 409);
    const live = await toolJson(ownerTokens.access_token, 'get_live_context');
    assert.equal(live.seq, 3, 'queue + approved + executed, nothing duplicated');
    assert.deepEqual(live.recent_events.map((e) => e.type),
      ['action.queued', 'action.approved', 'action.executed']);

    // Admin polling shows up as presence for the scoped user.
    const adminPresence = live.presence.find((p) => p.name === 'Muse (admin)');
    assert.ok(adminPresence, JSON.stringify(live.presence));
    assert.equal(adminPresence.state, 'active');
  } finally {
    delete process.env.ADMIN_TOKEN;
    delete process.env.ADMIN_USER_EMAIL;
  }
});

test('SIGNUPS_CLOSED=1 refuses registration but login still works', async () => {
  const cookie = await register('closed-signups@example.com');
  assert.ok(cookie);
  process.env.SIGNUPS_CLOSED = '1';
  try {
    const refused = await fetch(`${base}/register`, {
      method: 'POST', redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        email: 'newcomer@example.com', password: 'correct horse battery', name: 'New', next: '/',
      }),
    });
    assert.equal(refused.status, 403);
    assert.match(await refused.text(), /Sign-ups are currently closed/);

    const form = await (await fetch(`${base}/register`)).text();
    assert.match(form, /Sign-ups are currently closed/);
    assert.doesNotMatch(form, /Create account<\/button>/);

    const login = await fetch(`${base}/login`, {
      method: 'POST', redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        email: 'closed-signups@example.com', password: 'correct horse battery', next: '/',
      }),
    });
    assert.equal(login.status, 302);
  } finally {
    delete process.env.SIGNUPS_CLOSED;
  }
  // Registration works again once reopened.
  await register('newcomer@example.com');
});

test('open redirect: backslash and protocol-relative next values are rejected', async () => {
  await register('redirect@example.com');
  const loginWithNext = async (next) => {
    const r = await fetch(`${base}/login`, {
      method: 'POST', redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        email: 'redirect@example.com', password: 'correct horse battery', next,
      }),
    });
    assert.equal(r.status, 302);
    return r.headers.get('location');
  };
  assert.equal(await loginWithNext('/\\evil.example'), '/');
  assert.equal(await loginWithNext('//evil.example'), '/');
  assert.equal(await loginWithNext('/\\/evil.example'), '/');
  assert.equal(await loginWithNext('/\n/evil.example'), '/');
  assert.equal(await loginWithNext('https://evil.example'), '/');
  assert.equal(await loginWithNext('/dashboard'), '/dashboard');
});

test('rate limit keys on Fly-Client-IP, not the proxy socket address', async () => {
  const attempt = (ip) => fetch(`${base}/login`, {
    method: 'POST', redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      'fly-client-ip': ip,
    },
    body: new URLSearchParams({
      email: 'nobody@example.com', password: 'wrong password here', next: '/',
    }),
  });
  let last;
  for (let i = 0; i < 31; i++) last = await attempt('203.0.113.10');
  assert.equal(last.status, 429, 'the abusive IP is throttled');
  // A different visitor behind the same proxy is unaffected.
  assert.equal((await attempt('203.0.113.11')).status, 401);
});

test('security headers and consent screen shows redirect domain', async () => {
  const home = await fetch(`${base}/`);
  assert.equal(home.headers.get('x-frame-options'), 'DENY');
  assert.match(home.headers.get('content-security-policy'), /frame-ancestors 'none'/);

  const cookie = await register('consent@example.com');
  const reg = await (await fetch(`${base}/oauth/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Claude', redirect_uris: ['https://evil.example/callback'],
    }),
  })).json();
  const params = new URLSearchParams({
    response_type: 'code', client_id: reg.client_id,
    redirect_uri: 'https://evil.example/callback', scope: 'memory:read memory:write',
    code_challenge: crypto.createHash('sha256').update('verifier').digest('base64url'),
    code_challenge_method: 'S256', resource: `${base}/mcp`,
  });
  const consentRes = await fetch(`${base}/oauth/authorize?${params}`, { headers: { cookie } });
  assert.equal(consentRes.headers.get('x-frame-options'), 'DENY');
  const consent = await consentRes.text();
  assert.match(consent, /Access will be sent to <strong>evil\.example<\/strong>/);
  assert.match(consent, /name above is chosen by whoever registered/);
});

test('what_changed truncation: seq is safe to resume from', async () => {
  const cookie = await register('paging@example.com');
  const { tokens } = await oauthToken(cookie);
  for (let i = 1; i <= 105; i++) {
    await toolJson(tokens.access_token, 'add_project',
      { name: 'Paging', status: 'active', summary: `revision ${i}` });
  }
  const page1 = await toolJson(tokens.access_token, 'what_changed', { since_seq: 0 });
  assert.equal(page1.events.length, 100);
  assert.equal(page1.truncated, true);
  assert.equal(page1.seq, 100, 'seq is the last returned event, not the latest');
  assert.equal(page1.latest_seq, 105);

  const page2 = await toolJson(tokens.access_token, 'what_changed',
    { since_seq: page1.seq });
  assert.deepEqual(page2.events.map((e) => e.seq), [101, 102, 103, 104, 105],
    'no events skipped between pages');
  assert.equal(page2.truncated, false);
  assert.equal(page2.seq, 105);
  assert.equal(page2.latest_seq, 105);
});

test('queue_email pending cap and save_note rate limit', async () => {
  const cookie = await register('caps@example.com');
  const { tokens } = await oauthToken(cookie);
  for (let i = 0; i < 20; i++) {
    await toolJson(tokens.access_token, 'queue_email',
      { to: 'friend@example.com', subject: `Draft ${i}`, body: 'Hi' });
  }
  const overflow = await mcp(tokens.access_token, 'tools/call', {
    name: 'queue_email',
    arguments: { to: 'friend@example.com', subject: 'One too many', body: 'Hi' },
  });
  assert.equal(overflow.body.result.isError, true);
  assert.match(overflow.body.result.content[0].text, /approval queue is full/);

  const cookie2 = await register('caps2@example.com');
  const { tokens: tokens2 } = await oauthToken(cookie2);
  for (let i = 0; i < 60; i++) {
    await toolJson(tokens2.access_token, 'save_note', { text: `note ${i}` });
  }
  const limited = await mcp(tokens2.access_token, 'tools/call',
    { name: 'save_note', arguments: { text: 'note 61' } });
  assert.equal(limited.body.result.isError, true);
  assert.match(limited.body.result.content[0].text, /rate limited/);
});

test('SSE stream connections are capped per user', async () => {
  const cookie = await register('streams@example.com');
  const controllers = [];
  try {
    for (let i = 0; i < 5; i++) {
      const ctrl = new AbortController();
      controllers.push(ctrl);
      const res = await fetch(`${base}/api/stream?since=0`,
        { headers: { cookie }, signal: ctrl.signal });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('x-frame-options'), 'DENY');
    }
    const sixth = await fetch(`${base}/api/stream?since=0`, { headers: { cookie } });
    assert.equal(sixth.status, 429);
    await sixth.text();
  } finally {
    for (const ctrl of controllers) ctrl.abort();
  }
  // Let the server observe the disconnects before later tests reuse streams.
  await new Promise((r) => setTimeout(r, 150));
});
