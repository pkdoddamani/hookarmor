// Regression suite for the hardening pass. Each case covers one defect found in review.
// Runs every case and reports all failures instead of stopping at the first.
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const WebSocket = require('ws');
const { createServer } = require('../src/server');
const Storage = require('../src/storage');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function stripeSig(secret, body, t = Math.floor(Date.now() / 1000)) {
  const v1 = crypto.createHmac('sha256', secret).update(`${t}.${body}`).digest('hex');
  return { t, v1, header: `t=${t},v1=${v1}` };
}

function svixSig(secret, id, ts, body) {
  const key = Buffer.from(secret.replace(/^whsec_/, ''), 'base64');
  return 'v1,' + crypto.createHmac('sha256', key).update(`${id}.${ts}.${body}`).digest('base64');
}

// Local HTTP target that records requests. Optionally holds responses until released.
async function startTarget({ status = 200, hold = false } = {}) {
  const requests = [];
  const pending = [];
  const target = { status, requests };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => { chunks.push(c); });
    req.on('end', () => {
      const bodyBuffer = Buffer.concat(chunks);
      requests.push({ headers: req.headers, body: bodyBuffer.toString('utf8'), bodyBuffer });
      const respond = () => { res.writeHead(target.status); res.end('ok'); };
      if (hold) pending.push(respond); else respond();
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  target.url = `http://127.0.0.1:${server.address().port}/hook`;
  target.release = () => { while (pending.length) pending.shift()(); };
  target.close = () => { target.release(); server.close(); };
  return target;
}

async function startHA(options = {}) {
  const ha = createServer({ dbPath: ':memory:', autoStartWorker: false, ...options });
  await new Promise((r) => ha.server.listen(0, '127.0.0.1', r));
  ha.base = `http://127.0.0.1:${ha.server.address().port}`;
  ha.close = () => new Promise((r) => { ha.worker.stop(); ha.server.close(() => r()); ha.server.closeAllConnections?.(); });
  return ha;
}

async function waitFor(fn, timeoutMs = 5000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const v = fn();
    if (v) return v;
    await sleep(20);
  }
  return fn();
}

// Shift a stored timestamp while keeping whatever format the code wrote.
function shiftStored(str, seconds) {
  const isIso = str.includes('T');
  const d = new Date(isIso ? str : str.replace(' ', 'T') + 'Z');
  const shifted = new Date(d.getTime() + seconds * 1000);
  return isIso ? shifted.toISOString() : shifted.toISOString().slice(0, 19).replace('T', ' ');
}

const JSON_HEADERS = { 'Content-Type': 'application/json' };
const cases = [];
const test = (name, fn) => cases.push({ name, fn });

// ---------------------------------------------------------------- retries & replay

test('failed event becomes due for retry once its backoff has elapsed', async () => {
  const target = await startTarget({ status: 500 });
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url, maxRetries: 5 });
    const res = await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body: '{"id":"a1"}' });
    const { hookarmor_id } = await res.json();
    const ev = await waitFor(() => { const e = ha.storage.getEvent(hookarmor_id); return e.status === 'failed' && e; });
    assert.ok(ev && ev.next_retry_at, 'next_retry_at must be set after a failure');
    // Move the stored backoff 60s into the past, preserving the format the dispatcher wrote
    ha.storage.db.prepare('UPDATE events SET next_retry_at = ? WHERE id = ?').run(shiftStored(ev.next_retry_at, -3600), hookarmor_id);
    const due = ha.storage.getEventsDueForRetry(25).map((e) => e.id);
    assert.ok(due.includes(hookarmor_id), `event with elapsed backoff must be due (stored next_retry_at=${ev.next_retry_at})`);
  } finally { await ha.close(); target.close(); }
});

test('replay-all re-delivers events that exhausted their automatic retries', async () => {
  const target = await startTarget({ status: 500 });
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url, maxRetries: 1 });
    const res = await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body: '{"id":"b1"}' });
    const { hookarmor_id } = await res.json();
    await waitFor(() => ha.storage.getEvent(hookarmor_id).status === 'failed');
    target.status = 200; // downstream fixed
    await fetch(`${ha.base}/api/events/replay-all`, { method: 'POST', headers: JSON_HEADERS, body: '{}' });
    const ev = await waitFor(() => { const e = ha.storage.getEvent(hookarmor_id); return e.status === 'delivered' && e; });
    assert.ok(ev, 'exhausted dead-letter event must be delivered by replay-all');
  } finally { await ha.close(); target.close(); }
});

test('events left mid-delivery by a crash are recovered on restart', async () => {
  const dbPath = path.join(os.tmpdir(), `ha_reg_${process.pid}_${Date.now()}.db`);
  const first = createServer({ dbPath, autoStartWorker: false });
  first.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: 'http://127.0.0.1:9/never' });
  first.storage.saveEvent({ id: 'evt_crash', endpointId: 'ep', provider: 'generic', headers: {}, rawBody: '{}' });
  first.storage.db.prepare("UPDATE events SET status = 'replaying' WHERE id = 'evt_crash'").run();
  first.storage.db.close();
  const second = createServer({ dbPath, autoStartWorker: false });
  try {
    const ev = second.storage.getEvent('evt_crash');
    assert.notStrictEqual(ev.status, 'replaying', 'stranded in-flight event must be returned to the retry queue on startup');
  } finally {
    second.storage.db.close();
    for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) fs.rmSync(f, { force: true });
  }
});

test('slow first delivery is not dispatched a second time by the retry sweep', async () => {
  const target = await startTarget({ hold: true });
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url });
    const res = await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body: '{"id":"c1"}' });
    const { hookarmor_id } = await res.json();
    await waitFor(() => target.requests.length === 1);
    // Age the event past the 20s pending sweep while the first delivery is still in flight
    ha.storage.db.prepare("UPDATE events SET created_at = datetime('now', '-60 seconds') WHERE id = ?").run(hookarmor_id);
    await ha.worker.tick();
    await sleep(200);
    target.release();
    await sleep(200);
    target.release();
    assert.strictEqual(target.requests.length, 1, `target must receive exactly one delivery, got ${target.requests.length}`);
  } finally { await ha.close(); target.close(); }
});

test('manual replay of an event already in flight is refused', async () => {
  const target = await startTarget({ hold: true });
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url });
    const res = await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body: '{"id":"d1"}' });
    const { hookarmor_id } = await res.json();
    await waitFor(() => target.requests.length === 1);
    const replay = await fetch(`${ha.base}/api/events/${hookarmor_id}/replay`, { method: 'POST', headers: JSON_HEADERS, body: '{}' });
    assert.strictEqual(replay.status, 409, 'replaying an in-flight event must return 409');
  } finally { await ha.close(); target.close(); }
});

test('provider re-send of an event still in the dead-letter queue is deduplicated', async () => {
  const target = await startTarget({ status: 500 });
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url });
    const body = JSON.stringify({ id: 'evt_resend_1', type: 'invoice.paid' });
    const first = await (await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body })).json();
    await waitFor(() => ha.storage.getEvent(first.hookarmor_id).status === 'failed');
    const second = await (await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body })).json();
    assert.strictEqual(second.status, 'deduplicated', 'second copy must not create a new delivery');
    const count = ha.storage.db.prepare("SELECT count(*) AS n FROM events WHERE idempotency_key = 'evt_resend_1'").get().n;
    assert.strictEqual(count, 1);
  } finally { await ha.close(); target.close(); }
});

// ---------------------------------------------------------------- signature verification

test('Stripe signature header with two v1 values (secret rotation) is accepted', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    const secret = 'whsec_rotation_new';
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url, secret });
    const body = JSON.stringify({ id: 'evt_rot', type: 'charge.succeeded' });
    const good = stripeSig(secret, body);
    const old = stripeSig('whsec_rotation_old', body, good.t);
    const res = await fetch(`${ha.base}/in/ep`, {
      method: 'POST',
      headers: { ...JSON_HEADERS, 'Stripe-Signature': `t=${good.t},v1=${good.v1},v1=${old.v1}` },
      body
    });
    assert.strictEqual(res.status, 200, 'a matching v1 in any position must verify');
  } finally { await ha.close(); target.close(); }
});

test('endpoint with a secret rejects events that carry no recognised signature', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url, secret: 'whsec_x' });
    const res = await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body: '{"id":"evt_nosig"}' });
    assert.strictEqual(res.status, 400, 'unsigned event on a secret-protected endpoint must be rejected');
    await sleep(100);
    assert.strictEqual(target.requests.length, 0);
  } finally { await ha.close(); target.close(); }
});

test('Clerk/Svix signatures are verified on ingress and re-signed on delivery', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    const secret = 'whsec_' + Buffer.from('clerk-test-key-0123456789').toString('base64');
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url, secret });
    const body = JSON.stringify({ type: 'user.created', data: { id: 'user_1' } });
    const ts = String(Math.floor(Date.now() / 1000));
    const bad = await fetch(`${ha.base}/in/ep`, {
      method: 'POST',
      headers: { ...JSON_HEADERS, 'svix-id': 'msg_bad', 'svix-timestamp': ts, 'svix-signature': 'v1,AAAA' },
      body
    });
    assert.strictEqual(bad.status, 400, 'invalid svix signature must be rejected');
    const good = await fetch(`${ha.base}/in/ep`, {
      method: 'POST',
      headers: { ...JSON_HEADERS, 'svix-id': 'msg_good', 'svix-timestamp': ts, 'svix-signature': svixSig(secret, 'msg_good', ts, body) },
      body
    });
    assert.strictEqual(good.status, 200, 'valid svix signature must be accepted');
    await waitFor(() => target.requests.length === 1);
    const fwd = target.requests[0].headers;
    const expected = svixSig(secret, fwd['svix-id'], fwd['svix-timestamp'], body);
    assert.ok(fwd['svix-signature'].split(' ').includes(expected), 'forwarded svix signature must be valid for the forwarded timestamp');
  } finally { await ha.close(); target.close(); }
});

test('internal HookArmor signature is only attached to events verified at ingress', async () => {
  const target = await startTarget();
  const ha = await startHA({ signingSecret: 'internal_relay_secret' });
  try {
    ha.storage.createEndpoint({ id: 'open', name: 'open', targetUrl: target.url });
    await fetch(`${ha.base}/in/open`, { method: 'POST', headers: JSON_HEADERS, body: '{"id":"evt_open"}' });
    await waitFor(() => target.requests.length === 1);
    assert.strictEqual(target.requests[0].headers['x-hookarmor-signature'], undefined, 'unverified event must not be vouched for');

    const secret = 'whsec_verified';
    ha.storage.createEndpoint({ id: 'signed', name: 'signed', targetUrl: target.url, secret });
    const body = JSON.stringify({ id: 'evt_signed', type: 'charge.succeeded' });
    await fetch(`${ha.base}/in/signed`, { method: 'POST', headers: { ...JSON_HEADERS, 'Stripe-Signature': stripeSig(secret, body).header }, body });
    await waitFor(() => target.requests.length === 2);
    assert.ok(target.requests[1].headers['x-hookarmor-signature'], 'verified event must carry the internal signature');
  } finally { await ha.close(); target.close(); }
});

// ---------------------------------------------------------------- outbound URL validation

test('strict mode blocks loopback, private and IPv6 internal target URLs', async () => {
  const ha = await startHA({ strictSSRF: true });
  try {
    const urls = [
      'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://2130706433/', 'http://10.0.0.5/',
      'http://[fd00::1]/', 'http://[fe80::1]/', 'http://100.64.0.1/', 'http://0.0.0.0/'
    ];
    for (const targetUrl of urls) {
      const res = await fetch(`${ha.base}/api/endpoints`, { method: 'POST', headers: JSON_HEADERS, body: JSON.stringify({ id: 'x', name: 'x', targetUrl }) });
      assert.strictEqual(res.status, 400, `${targetUrl} must be rejected in strict mode`);
    }
  } finally { await ha.close(); }
});

test('alert webhook URL is validated like the target URL', async () => {
  const ha = await startHA();
  try {
    const res = await fetch(`${ha.base}/api/endpoints`, {
      method: 'POST', headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'x', name: 'x', targetUrl: 'https://example.com/hook', alertWebhookUrl: 'http://169.254.169.254/latest' })
    });
    assert.strictEqual(res.status, 400, 'metadata address in alertWebhookUrl must be rejected');
  } finally { await ha.close(); }
});

test('strict mode re-checks the resolved address at delivery time', async () => {
  const target = await startTarget();
  const ha = await startHA({ strictSSRF: true });
  try {
    // Stored directly, bypassing the API check: simulates a hostname that later resolves internally
    const port = new URL(target.url).port;
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: `http://localhost:${port}/hook`, autoRetry: 0 });
    const { hookarmor_id } = await (await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body: '{}' })).json();
    await waitFor(() => ha.storage.getEvent(hookarmor_id).status === 'failed');
    assert.strictEqual(target.requests.length, 0, 'delivery to an address that resolves internally must be blocked');
    // DNS path: a hostname resolving to loopback is refused by the request-time lookup
    const { guardedLookup } = require('../src/netguard');
    const lookupErr = await new Promise((r) => guardedLookup(true)('localhost', {}, (err) => r(err)));
    assert.ok(lookupErr && lookupErr.code === 'EBLOCKEDADDRESS', 'resolved loopback address must be refused');
  } finally { await ha.close(); target.close(); }
});

// ---------------------------------------------------------------- management API & dashboard

test('endpoint listing does not expose signing secrets', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: 'https://example.com/h', secret: 'whsec_do_not_leak' });
    const text = await (await fetch(`${ha.base}/api/endpoints`)).text();
    assert.ok(!text.includes('whsec_do_not_leak'), 'secret must not appear in API output');
  } finally { await ha.close(); }
});

test('updating an endpoint without a secret keeps the existing secret', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: 'https://example.com/h', secret: 'whsec_keep' });
    await fetch(`${ha.base}/api/endpoints`, { method: 'POST', headers: JSON_HEADERS, body: JSON.stringify({ id: 'ep', name: 'renamed', targetUrl: 'https://example.com/h2' }) });
    assert.strictEqual(ha.storage.getEndpoint('ep').secret, 'whsec_keep');
  } finally { await ha.close(); }
});

test('live WebSocket feed requires the API key when one is configured', async () => {
  const target = await startTarget();
  const ha = await startHA({ apiKey: 'k_live_feed' });
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: target.url });
    const wsUrl = ha.base.replace('http', 'ws') + '/ws';
    const anon = new WebSocket(wsUrl);
    const authed = new WebSocket(wsUrl);
    const anonMsgs = [], authedMsgs = [];
    anon.on('message', (m) => anonMsgs.push(String(m)));
    authed.on('message', (m) => authedMsgs.push(String(m)));
    await Promise.all([anon, authed].map((s) => new Promise((r) => s.on('open', r))));
    authed.send(JSON.stringify({ type: 'auth', token: 'k_live_feed' }));
    await sleep(100);
    await fetch(`${ha.base}/in/ep`, { method: 'POST', headers: JSON_HEADERS, body: '{"id":"ws1"}' });
    await sleep(300);
    anon.close(); authed.close();
    assert.ok(authedMsgs.some((m) => m.includes('ws1') || m.includes('event:received')), 'authenticated client must receive events');
    assert.strictEqual(anonMsgs.filter((m) => !m.includes('auth')).length, 0, 'unauthenticated client must not receive events');
  } finally { await ha.close(); target.close(); }
});

test('demo mode is read-only (no replays)', async () => {
  const ha = await startHA({ apiKey: 'k_demo', demoMode: true });
  try {
    const res = await fetch(`${ha.base}/api/events/replay-all`, { method: 'POST', headers: JSON_HEADERS, body: '{}' });
    assert.strictEqual(res.status, 401, 'unauthenticated replay must be refused in demo mode');
  } finally { await ha.close(); }
});

test('management API does not send permissive CORS headers', async () => {
  const ha = await startHA();
  try {
    const res = await fetch(`${ha.base}/api/stats`, { headers: { Origin: 'https://other.example' } });
    assert.strictEqual(res.headers.get('access-control-allow-origin'), null);
  } finally { await ha.close(); }
});

test('state-changing API calls require a JSON content type', async () => {
  const ha = await startHA();
  try {
    const res = await fetch(`${ha.base}/api/events/replay-all`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'x' });
    assert.strictEqual(res.status, 415, 'form/plain-text POSTs (cross-site requests) must be refused');
  } finally { await ha.close(); }
});

test('without an API key the management API only answers to localhost host names', async () => {
  const ha = await startHA();
  try {
    const port = ha.server.address().port;
    const status = await new Promise((resolve, reject) => {
      http.get({ host: '127.0.0.1', port, path: '/api/stats', headers: { Host: `rebind.example:${port}` } }, (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject);
    });
    assert.strictEqual(status, 403);
  } finally { await ha.close(); }
});

test('production mode refuses to start without an API key', async () => {
  assert.throws(() => createServer({ dbPath: ':memory:', autoStartWorker: false, production: true }), /HOOKARMOR_API_KEY/);
});

test('mock receiver routes are not mounted in production', async () => {
  const ha = await startHA({ production: true, apiKey: 'k_prod' });
  try {
    const res = await fetch(`${ha.base}/mock/config`, { method: 'POST', headers: JSON_HEADERS, body: '{"statusCode":500}' });
    assert.strictEqual(res.status, 404);
  } finally { await ha.close(); }
});

test('waitlist signups are rate limited per client', async () => {
  const ha = await startHA({ waitlistRateLimit: 3, enableWaitlist: true });
  try {
    const codes = [];
    for (let i = 0; i < 5; i++) {
      const res = await fetch(`${ha.base}/api/waitlist`, { method: 'POST', headers: JSON_HEADERS, body: JSON.stringify({ email: `u${i}@example.com` }) });
      codes.push(res.status);
    }
    assert.ok(codes.includes(429), `expected a 429 after the limit, got ${codes.join(',')}`);
  } finally { await ha.close(); }
});

test('dashboard escapes untrusted values before inserting HTML', async () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'src', 'public', 'index.html'), 'utf8');
  assert.ok(/function esc\(/.test(html), 'dashboard must define an esc() helper');
  const untrusted = ['raw_body', 'response_body', 'error_message', 'l.email', 'l.source', 'ep.name', 'ep.target_url', 'event_type', 'evt.provider', 'evt.endpoint_id', 'evt.headers'];
  const exprs = html.match(/\$\{[^}]*\}/g) || [];
  for (const field of untrusted) {
    for (const e of exprs.filter((x) => x.includes(field))) {
      assert.ok(e.startsWith('${esc('), `${e} must be escaped`);
    }
  }
  assert.ok(/csvCell|=\+\-@/.test(html), 'CSV export must neutralise formula prefixes');
});

// ---------------------------------------------------------------- storage

test('SQLite fsyncs every commit (synchronous=FULL)', async () => {
  const ha = await startHA();
  try {
    assert.strictEqual(ha.storage.db.pragma('synchronous', { simple: true }), 2);
  } finally { await ha.close(); }
});

test('retention pruning removes old delivered events but keeps failed ones', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep', name: 'ep', targetUrl: 'https://example.com/h' });
    for (const [id, status] of [['old_ok', 'delivered'], ['old_bad', 'failed'], ['new_ok', 'delivered']]) {
      ha.storage.saveEvent({ id, endpointId: 'ep', provider: 'generic', headers: {}, rawBody: '{}', status });
    }
    ha.storage.db.prepare("UPDATE events SET created_at = datetime('now', '-40 days') WHERE id IN ('old_ok','old_bad')").run();
    ha.storage.pruneEvents(30);
    assert.strictEqual(ha.storage.getEvent('old_ok'), null);
    assert.ok(ha.storage.getEvent('old_bad'));
    assert.ok(ha.storage.getEvent('new_ok'));
  } finally { await ha.close(); }
});

test('DELETE /api/endpoints/:id and /api/events/:id remove rows and delivery attempts', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_del', name: 'ep_del', targetUrl: 'https://example.com/del' });
    ha.storage.saveEvent({ id: 'evt_del', endpointId: 'ep_del', provider: 'generic', headers: {}, rawBody: '{}', status: 'failed' });
    ha.storage.recordAttempt({ eventId: 'evt_del', statusCode: 500, responseBody: 'fail', errorMessage: 'err', latencyMs: 10 });
    
    // Delete event
    const resEvt = await fetch(`${ha.base}/api/events/evt_del`, { method: 'DELETE' });
    assert.strictEqual(resEvt.status, 200);
    assert.strictEqual(ha.storage.getEvent('evt_del'), null);
    assert.strictEqual(ha.storage.getAttempts('evt_del').length, 0);

    // Delete endpoint
    const resEp = await fetch(`${ha.base}/api/endpoints/ep_del`, { method: 'DELETE' });
    assert.strictEqual(resEp.status, 200);
    assert.strictEqual(ha.storage.getEndpoint('ep_del'), null);
  } finally { await ha.close(); }
});

test('outbound x-hookarmor-original-timestamp is formatted with UTC Z suffix', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_ts', name: 'ep_ts', targetUrl: target.url });
    await fetch(`${ha.base}/in/ep_ts`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ping: true })
    });
    await sleep(60);
    assert.strictEqual(target.requests.length, 1);
    const ts = target.requests[0].headers['x-hookarmor-original-timestamp'];
    assert.ok(ts && ts.endsWith('Z'), `Must end with Z: ${ts}`);
    assert.ok(!isNaN(Date.parse(ts)));
  } finally {
    await ha.close();
    target.close();
  }
});

test('arbitrary non-UTF-8 bytes (61 ff 62) are preserved byte-for-byte on dispatch without mutation', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_bin', name: 'ep_bin', targetUrl: target.url });
    const rawPayload = Buffer.from([0x61, 0xff, 0x62]);
    await fetch(`${ha.base}/in/ep_bin`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: rawPayload
    });
    await sleep(60);
    assert.strictEqual(target.requests.length, 1);
    assert.deepStrictEqual(target.requests[0].bodyBuffer, rawPayload, 'Must preserve exact bytes 61 ff 62 without Unicode replacement corruption');
  } finally {
    await ha.close();
    target.close();
  }
});

test('ingress rate limiting throttles requests per client IP when limit is reached', async () => {
  const orig = process.env.HOOKARMOR_INGRESS_RATE_LIMIT;
  process.env.HOOKARMOR_INGRESS_RATE_LIMIT = '3';
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_rl', name: 'ep_rl', targetUrl: 'https://example.com/h' });
    const statuses = [];
    for (let i = 0; i < 4; i++) {
      const res = await fetch(`${ha.base}/in/ep_rl`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ i })
      });
      statuses.push(res.status);
    }
    assert.deepStrictEqual(statuses, [200, 200, 200, 429]);
  } finally {
    process.env.HOOKARMOR_INGRESS_RATE_LIMIT = orig || '';
    await ha.close();
  }
});

test('endpoint secrets are encrypted with AES-256-GCM at rest when HOOKARMOR_ENCRYPTION_KEY is set', async () => {
  const encKey = 'test_master_encryption_key_abcdef123456';
  const ha = await startHA({ encryptionKey: encKey });
  try {
    ha.storage.createEndpoint({
      id: 'ep_enc',
      name: 'Encrypted Endpoint',
      targetUrl: 'https://example.com/enc',
      secret: 'whsec_very_secret_signing_token_999'
    });

    // 1. Raw database row must store authenticated ciphertext, not plaintext
    const rawRow = ha.storage.db.prepare("SELECT secret FROM endpoints WHERE id = 'ep_enc'").get();
    assert.ok(rawRow.secret.startsWith('enc:v1:'), 'Stored secret must be prefixed with enc:v1:');
    assert.strictEqual(rawRow.secret.includes('whsec_very_secret'), false, 'Plaintext secret must not appear in SQLite database');

    // 2. getEndpoint transparently decrypts using the key
    const ep = ha.storage.getEndpoint('ep_enc');
    assert.strictEqual(ep.secret, 'whsec_very_secret_signing_token_999');

    // 3. Tampering with ciphertext fails authentication
    const tampered = rawRow.secret.slice(0, -4) + '0000';
    ha.storage.db.prepare("UPDATE endpoints SET secret = ? WHERE id = 'ep_enc'").run(tampered);
    assert.throws(() => ha.storage.getEndpoint('ep_enc'), /Unsupported state or unable to authenticate data|authentication failed/i);
  } finally {
    await ha.close();
  }
});

test('Prometheus /metrics endpoint returns standard exposition format', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_m1', name: 'ep_m1', targetUrl: 'https://example.com/1', secret: 'whsec_1' });
    ha.storage.createEndpoint({ id: 'ep_m2', name: 'ep_m2', targetUrl: 'https://example.com/2' }); // unverified
    const res = await fetch(`${ha.base}/metrics`);
    assert.strictEqual(res.status, 200);
    assert.ok(res.headers.get('content-type').includes('text/plain'));
    const body = await res.text();
    assert.ok(body.includes('hookarmor_uptime_seconds'));
    assert.ok(body.includes('hookarmor_events_total{status="delivered"}'));
    assert.ok(body.includes('hookarmor_endpoints_total 2'));
    assert.ok(body.includes('hookarmor_endpoints_unverified_total 1'));
  } finally {
    await ha.close();
  }
});

test('ingress on endpoints without secrets records x-hookarmor-unverified diagnostic header', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_no_sec', name: 'No Secret', targetUrl: target.url });
    const res = await fetch(`${ha.base}/in/ep_no_sec`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hello: 'world' })
    });
    assert.strictEqual(res.status, 200);
    const { hookarmor_id } = await res.json();
    const ev = await waitFor(() => ha.storage.getEvent(hookarmor_id));
    assert.strictEqual(ev.verified, 0);
    await waitFor(() => target.requests.length === 1);
    assert.strictEqual(target.requests[0].headers['x-hookarmor-unverified'], 'true');
  } finally {
    await ha.close();
    target.close();
  }
});

test('B1: multi-instance lease claims prevent active peer delivery theft while recovering dead instances', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_multi', name: 'Multi', targetUrl: 'https://example.com' });
    ha.storage.saveEvent({ id: 'evt_peer_active', endpointId: 'ep_multi', headers: {}, rawBody: 'ping' });
    ha.storage.saveEvent({ id: 'evt_dead_worker', endpointId: 'ep_multi', headers: {}, rawBody: 'ping2' });

    // Register active peer instance and dead peer instance
    ha.storage.registerInstance({ id: 'inst_active', hostname: 'host1', pid: 1001 });
    ha.storage.registerInstance({ id: 'inst_dead', hostname: 'host2', pid: 1002 });
    // Backdate dead instance heartbeat to 60 seconds ago
    ha.storage.db.prepare("UPDATE instances SET last_heartbeat = datetime('now', '-60 seconds') WHERE id = 'inst_dead'").run();

    // Claim one event by active peer, and one by dead peer
    ha.storage.claimEventForRetry('evt_peer_active', 'inst_active');
    ha.storage.claimEventForRetry('evt_dead_worker', 'inst_dead');

    // Instance 3 starts up and runs recovery
    const recovered = ha.storage.recoverInterruptedDeliveries('inst_3');
    assert.strictEqual(recovered, 1, 'Must recover exactly 1 dead worker event, leaving active peer claim untouched');

    const evActive = ha.storage.getEvent('evt_peer_active');
    assert.strictEqual(evActive.status, 'replaying', 'Active peer delivery must remain in-flight');

    const evDead = ha.storage.getEvent('evt_dead_worker');
    // Never attempted, so it goes back to 'pending' (retried even when auto-retry is off)
    assert.strictEqual(evDead.status, 'pending', 'Dead worker delivery must be re-queued');
  } finally {
    await ha.close();
  }
});

test('B2: cascading endpoint deletion succeeds even when endpoint has events and attempts history', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_cascade', name: 'Cascade Test', targetUrl: 'https://example.com' });
    ha.storage.saveEvent({ id: 'evt_hist_1', endpointId: 'ep_cascade', headers: {}, rawBody: 'test1' });
    ha.storage.recordAttempt({ eventId: 'evt_hist_1', statusCode: 500, errorMessage: 'Failed' });

    // Deleting endpoint directly must cascade and not throw SQLite FK error
    const deleted = ha.storage.deleteEndpoint('ep_cascade');
    assert.strictEqual(deleted, true);

    assert.strictEqual(ha.storage.getEndpoint('ep_cascade'), null);
    assert.strictEqual(ha.storage.getEvent('evt_hist_1'), null);
    assert.strictEqual(ha.storage.getAttempts('evt_hist_1').length, 0);
  } finally {
    await ha.close();
  }
});

test('B3: outbound dispatch strips spoofable routing and trust headers', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_strip', name: 'Header Strip', targetUrl: target.url });
    await fetch(`${ha.base}/in/ep_strip`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '10.0.0.99',
        'X-Real-IP': '10.0.0.99',
        'X-Original-URL': '/admin/delete',
        'CF-Connecting-IP': '10.0.0.99',
        'X-Custom-Header': 'keep-me'
      },
      body: JSON.stringify({ ok: true })
    });

    await waitFor(() => target.requests.length === 1);
    const receivedHeaders = target.requests[0].headers;
    assert.strictEqual(receivedHeaders['x-custom-header'], 'keep-me');
    assert.strictEqual(receivedHeaders['x-forwarded-for'], undefined);
    assert.strictEqual(receivedHeaders['x-real-ip'], undefined);
    assert.strictEqual(receivedHeaders['x-original-url'], undefined);
    assert.strictEqual(receivedHeaders['cf-connecting-ip'], undefined);
  } finally {
    await ha.close();
    target.close();
  }
});

test('B4: /mock/config route requires authentication when API key is configured', async () => {
  const apiKey = 'test_mock_secret_key_777';
  const ha = await startHA({ apiKey, enableMock: true });
  try {
    // Unauthenticated write must fail with 401
    const resNoAuth = await fetch(`${ha.base}/mock/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ statusCode: 503 })
    });
    assert.strictEqual(resNoAuth.status, 401);

    // Authenticated write must succeed with 200
    const resAuth = await fetch(`${ha.base}/mock/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${apiKey}` },
      body: JSON.stringify({ statusCode: 503 })
    });
    assert.strictEqual(resAuth.status, 200);
    const data = await resAuth.json();
    assert.strictEqual(data.config.statusCode, 503);
  } finally {
    await ha.close();
  }
});

test('B5: unique index on events(endpoint_id, idempotency_key) enforces cross-instance dedup', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_idem_idx', name: 'Idem Index', targetUrl: 'https://example.com' });
    const ev1 = ha.storage.saveEvent({
      id: 'evt_idem_1',
      endpointId: 'ep_idem_idx',
      idempotencyKey: 'dup_key_999',
      headers: {},
      rawBody: 'one'
    });
    assert.strictEqual(ev1.id, 'evt_idem_1');

    // Second insert with exact same idempotency key must not throw or insert a duplicate
    const ev2 = ha.storage.saveEvent({
      id: 'evt_idem_2',
      endpointId: 'ep_idem_idx',
      idempotencyKey: 'dup_key_999',
      headers: {},
      rawBody: 'two'
    });
    assert.strictEqual(ev2.id, 'evt_idem_1', 'Must return existing event on collision');
  } finally {
    await ha.close();
  }
});

test('B7: HTTP response includes security headers and disables X-Powered-By', async () => {
  const ha = await startHA();
  try {
    const res = await fetch(`${ha.base}/dashboard`);
    assert.strictEqual(res.headers.get('x-frame-options'), 'DENY');
    assert.strictEqual(res.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(res.headers.get('content-security-policy'));
    assert.strictEqual(res.headers.get('x-powered-by'), null);
  } finally {
    await ha.close();
  }
});

test('N1: active heartbeating instance claims within lease are not stolen, but expire if hung', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_n1', name: 'ep_n1', targetUrl: 'http://127.0.0.1:4999/hook' });
    ha.storage.registerInstance({ id: 'inst_live', hostname: 'host1', pid: 1111 });
    
    ha.storage.saveEvent({
      id: 'evt_n1',
      endpointId: 'ep_n1',
      headers: {},
      rawBody: 'n1',
      status: 'replaying',
      claimedBy: 'inst_live'
    });
    // Claim is active within valid lease (e.g. 15s ago, well within 60s lease)
    ha.storage.db.prepare("UPDATE events SET claimed_at = datetime('now', '-15 seconds') WHERE id = 'evt_n1'").run();

    // inst_live heartbeats now
    ha.storage.heartbeatInstance('inst_live');

    // recoverInterruptedDeliveries must NOT reclaim this event because inst_live is heartbeating and lease is active
    const recovered = ha.storage.recoverInterruptedDeliveries(60);
    assert.strictEqual(recovered, 0, 'Must not steal claim from an active heartbeating instance during its lease');
    
    const ev = ha.storage.getEvent('evt_n1');
    assert.strictEqual(ev.status, 'replaying');
    assert.strictEqual(ev.claimed_by, 'inst_live');

    // When the lease has expired (e.g. delivery hung for 120s), it MUST be reclaimed to prevent permanent stall (F-12)
    ha.storage.db.prepare("UPDATE events SET claimed_at = datetime('now', '-120 seconds') WHERE id = 'evt_n1'").run();
    const reclaimedHung = ha.storage.recoverInterruptedDeliveries(60);
    assert.strictEqual(reclaimedHung, 1, 'Hung claim with expired lease must be reclaimed to prevent permanent stall');
    const evReclaimed = ha.storage.getEvent('evt_n1');
    assert.strictEqual(evReclaimed.status, 'pending');
  } finally {
    await ha.close();
  }
});

test('N3: /metrics requires API key when configured and rejects unauthorized requests with 401', async () => {
  const ha = await startHA({ apiKey: 'secret-key-123' });
  try {
    const unauthed = await fetch(`${ha.base}/metrics`);
    assert.strictEqual(unauthed.status, 401, 'Unauthenticated /metrics should return 401');

    const authed = await fetch(`${ha.base}/metrics`, {
      headers: { Authorization: 'Bearer secret-key-123' }
    });
    assert.strictEqual(authed.status, 200, 'Authenticated /metrics should return 200');
    const body = await authed.text();
    assert.ok(body.includes('hookarmor_uptime_seconds'));
  } finally {
    await ha.close();
  }
});

test('N4: assertSecretsReadable fails fast when encryption key cannot decrypt stored secrets', async () => {
  const Storage = require('../src/storage');
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ha-n4-'));
  const dbFile = path.join(tempDir, 'n4.db');
  let s1 = null;
  let s2 = null;
  try {
    s1 = new Storage(dbFile, { encryptionKey: 'key-alpha-32-chars-long-test-pass' });
    s1.createEndpoint({ id: 'ep_enc', name: 'ep_enc', targetUrl: 'https://example.com', secret: 'whsec_secret_val' });
    s1.close();
    s1 = null;

    s2 = new Storage(dbFile, { encryptionKey: 'key-bravo-32-chars-long-test-fail' });
    assert.throws(() => {
      s2.assertSecretsReadable(false);
    }, /Failed to decrypt signing secrets/);

    assert.strictEqual(s2.assertSecretsReadable(true), false);
  } finally {
    if (s1) { try { s1.close(); } catch (_) {} }
    if (s2) { try { s2.close(); } catch (_) {} }
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch (_) {}
  }
});

test('N5: releaseClaimsOwnedBy and deregisterInstance clean up instance state on shutdown', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_n5', name: 'ep_n5', targetUrl: 'http://127.0.0.1:4999/hook' });
    ha.storage.registerInstance({ id: 'inst_n5', hostname: 'host_n5', pid: 5555 });
    ha.storage.saveEvent({
      id: 'evt_n5',
      endpointId: 'ep_n5',
      headers: {},
      rawBody: 'n5',
      status: 'replaying',
      claimedBy: 'inst_n5'
    });

    const released = ha.storage.releaseClaimsOwnedBy('inst_n5');
    assert.strictEqual(released, 1);
    const ev = ha.storage.getEvent('evt_n5');
    assert.strictEqual(ev.status, 'pending');
    assert.strictEqual(ev.claimed_by, null);

    const dereg = ha.storage.deregisterInstance('inst_n5');
    assert.strictEqual(dereg, 1);
    const remaining = ha.storage.db.prepare('SELECT count(*) as c FROM instances WHERE id = ?').get('inst_n5').c;
    assert.strictEqual(remaining, 0);
  } finally {
    await ha.close();
  }
});

test('healthz: /healthz returns status 200, version, and uptime', async () => {
  const ha = await startHA();
  try {
    const res = await fetch(`${ha.base}/healthz`);
    assert.strictEqual(res.status, 200);
    const data = await res.json();
    assert.strictEqual(data.status, 'ok');
    assert.ok(data.version);
    assert.strictEqual(typeof data.uptime, 'number');
  } finally {
    await ha.close();
  }
});

test('custom_headers: outbound dispatch includes configured destination headers', async () => {
  const target = await startTarget({ status: 200 });
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({
      id: 'ep_cust_h',
      name: 'Custom Headers Endpoint',
      targetUrl: target.url,
      customHeaders: {
        'x-internal-secret': 'sec_abc123',
        'authorization': 'Bearer backend-jwt-token'
      }
    });

    const res = await fetch(`${ha.base}/in/ep_cust_h`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hello: 'world' })
    });
    assert.strictEqual(res.status, 200);

    const received = await waitFor(() => target.requests.find((r) => r.body.includes('hello')));
    assert.ok(received, 'Target must receive dispatched request');
    assert.strictEqual(received.headers['x-internal-secret'], 'sec_abc123');
    assert.strictEqual(received.headers['authorization'], 'Bearer backend-jwt-token');
  } finally {
    await ha.close();
    target.close();
  }
});

test('inbound sensitive headers (authorization, cookie, x-api-key) are delivered to target but redacted in API output', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_redact', name: 'ep_redact', targetUrl: target.url });
    const res = await fetch(`${ha.base}/in/ep_redact`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer real-customer-token',
        'Cookie': 'session=customer-cookie',
        'X-Api-Key': 'key-12345'
      },
      body: JSON.stringify({ event: 'ping' })
    });
    assert.strictEqual(res.status, 200);
    const body = await res.json();

    // 1. Delivered downstream to target uncorrupted:
    const delivered = await waitFor(() => target.requests[0]);
    assert.ok(delivered, 'Target must receive request');
    assert.strictEqual(delivered.headers['authorization'], 'Bearer real-customer-token');
    assert.strictEqual(delivered.headers['cookie'], 'session=customer-cookie');
    assert.strictEqual(delivered.headers['x-api-key'], 'key-12345');

    // 2. Redacted in API output:
    const apiRes = await fetch(`${ha.base}/api/events/${body.hookarmor_id}`);
    const apiEvent = await apiRes.json();
    assert.strictEqual(apiEvent.headers['authorization'], '[REDACTED]');
    assert.strictEqual(apiEvent.headers['cookie'], '[REDACTED]');
    assert.strictEqual(apiEvent.headers['x-api-key'], '[REDACTED]');
  } finally {
    await ha.close();
    target.close();
  }
});

test('unsigned endpoint dedupe does not suppress conflicting payloads with the same ID', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_poison', name: 'ep_poison', targetUrl: target.url });
    // First: attacker sends an unverified event with ID 'evt_clash'
    const res1 = await fetch(`${ha.base}/in/ep_poison`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'evt_clash', amount: 10 })
    });
    const b1 = await res1.json();
    assert.strictEqual(b1.received, true);

    // Second: legitimate provider delivers real payload with same ID 'evt_clash' but different amount
    const res2 = await fetch(`${ha.base}/in/ep_poison`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'evt_clash', amount: 50000 })
    });
    const b2 = await res2.json();
    assert.notStrictEqual(b2.status, 'deduplicated', 'Conflicting payload must not be suppressed by unverified pre-occupation');
    assert.strictEqual(b2.received, true);
  } finally {
    await ha.close();
    target.close();
  }
});

test('F-00: dashboard index.html inline script parses without syntax errors', async () => {
  const htmlPath = path.join(__dirname, '..', 'src', 'public', 'index.html');
  const html = fs.readFileSync(htmlPath, 'utf8');
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/i);
  assert.ok(scriptMatch, 'index.html must contain an inline script block');
  const scriptContent = scriptMatch[1];
  assert.doesNotThrow(() => {
    new Function(scriptContent);
  }, 'Dashboard inline script must parse without syntax errors');
});

test('F-01: unverified events ingested without secret are not re-signed with real secret on replay', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    // Ingest without secret
    ha.storage.createEndpoint({ id: 'ep_unverified', name: 'ep_unverified', targetUrl: target.url });
    const payload = JSON.stringify({ id: 'evt_fake_checkout', type: 'checkout.session.completed' });
    const res1 = await fetch(`${ha.base}/in/ep_unverified`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Stripe-Signature': 'fake_signature' },
      body: payload
    });
    const body1 = await res1.json();
    assert.strictEqual(res1.status, 200);
    await waitFor(() => target.requests.length >= 1);

    // Later: owner configures a real Stripe webhook secret
    const realSecret = 'whsec_test_secret_12345';
    ha.storage.createEndpoint({ id: 'ep_unverified', name: 'ep_unverified', targetUrl: target.url, secret: realSecret });

    // Clear target requests and trigger manual replay
    target.requests.length = 0;
    const replayRes = await fetch(`${ha.base}/api/events/${body1.hookarmor_id}/replay`, { method: 'POST', headers: JSON_HEADERS });
    assert.strictEqual(replayRes.status, 200);

    const replayed = await waitFor(() => target.requests[0]);
    // Provider signature header must be stripped so downstream SDKs cannot accept unverified signatures (N9)
    const sig = replayed.headers['stripe-signature'];
    assert.strictEqual(sig, undefined, 'Unverified event must strip provider signature header (N9)');
    assert.strictEqual(replayed.headers['x-hookarmor-unverified'], 'true', 'Unverified event must be flagged with x-hookarmor-unverified header');
    assert.strictEqual(replayed.headers['x-hookarmor-original-stripe-signature'], 'fake_signature', 'Original signature must be preserved in x-hookarmor-original-* for forensic audit');
  } finally {
    await ha.close();
    target.close();
  }
});

test('F-02: manual replay sets claimed_by and does not trigger duplicate delivery by recovery', async () => {
  const target = await startTarget({ status: 200 });
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_replay', name: 'ep_replay', targetUrl: target.url });
    const res = await fetch(`${ha.base}/in/ep_replay`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'evt_once' })
    });
    const { hookarmor_id } = await res.json();
    await waitFor(() => target.requests.length >= 1);

    // Claim event for replay via dispatcher
    target.requests.length = 0;
    const replayPromise = ha.dispatcher.replayEvent(hookarmor_id);

    // Trigger recoverInterruptedDeliveries while replay is in progress/just claimed
    const recovered = ha.storage.recoverInterruptedDeliveries();
    assert.strictEqual(recovered, 0, 'In-flight manual replay with active instance claim must not be reclaimed as interrupted');

    await replayPromise;
    assert.strictEqual(target.requests.length, 1, 'Manual replay must result in exactly one delivery');
  } finally {
    await ha.close();
    target.close();
  }
});

test('F-03: endpoint configured with provider rejects payloads with mismatched signature schemes', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({
      id: 'ep_stripe_only',
      name: 'ep_stripe_only',
      targetUrl: target.url,
      provider: 'stripe',
      secret: 'whsec_secret'
    });

    // Send github headers to stripe-pinned endpoint
    const res = await fetch(`${ha.base}/in/ep_stripe_only`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
        'X-Hub-Signature-256': 'sha256=123'
      },
      body: JSON.stringify({ ref: 'main' })
    });
    assert.strictEqual(res.status, 400);
    const body = await res.json();
    assert.ok(body.error.includes('Signature scheme mismatch'));
  } finally {
    await ha.close();
    target.close();
  }
});

test('F-05: sensitive custom_headers are masked in public endpoint API', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({
      id: 'ep_custom_h',
      name: 'ep_custom_h',
      targetUrl: 'http://127.0.0.1:9999/hook',
      customHeaders: {
        'X-Normal-Header': 'public-value',
        'Authorization': 'Bearer secret-key-downstream',
        'X-Api-Key': 'secret-downstream-api-key'
      }
    });

    const res = await fetch(`${ha.base}/api/endpoints`);
    const endpoints = await res.json();
    const ep = endpoints.find(e => e.id === 'ep_custom_h');
    assert.ok(ep);
    assert.strictEqual(ep.custom_headers['X-Normal-Header'], 'public-value');
    assert.strictEqual(ep.custom_headers['Authorization'], '••••••••');
    assert.strictEqual(ep.custom_headers['X-Api-Key'], '••••••••');
  } finally {
    await ha.close();
  }
});

test('F-06: websocket rejects connection with untrusted Origin in local no-auth mode', async () => {
  const ha = await startHA({ apiKey: null });
  try {
    const wsUrl = ha.base.replace(/^http/, 'ws') + '/ws';
    const client = new WebSocket(wsUrl, {
      headers: {
        'Origin': 'https://malicious-attacker-website.com'
      }
    });

    const result = await new Promise((resolve) => {
      client.on('open', () => resolve('opened'));
      client.on('error', () => resolve('rejected'));
    });
    assert.strictEqual(result, 'rejected', 'WebSocket handshake must be rejected for cross-site origin');
  } finally {
    await ha.close();
  }
});

test('N9: unverified events strip provider signature headers on outbound delivery and replay', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_n9', name: 'ep_n9', targetUrl: target.url });
    // Inbound request carries forged/unverified signature headers for Stripe, Shopify, Svix, GitHub
    const res = await fetch(`${ha.base}/in/ep_n9`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': 't=1,v1=forged_stripe',
        'X-Shopify-Hmac-Sha256': 'forged_shopify',
        'X-Hub-Signature-256': 'sha256=forged_gh',
        'Svix-Id': 'msg_123',
        'Svix-Signature': 'v1,forged_svix',
        'Svix-Timestamp': '123456'
      },
      body: JSON.stringify({ hello: 'world' })
    });
    assert.strictEqual(res.status, 200);
    const { hookarmor_id } = await res.json();

    const delivered = await waitFor(() => target.requests[0]);
    assert.ok(delivered);
    assert.strictEqual(delivered.headers['stripe-signature'], undefined);
    assert.strictEqual(delivered.headers['x-shopify-hmac-sha256'], undefined);
    assert.strictEqual(delivered.headers['x-hub-signature-256'], undefined);
    assert.strictEqual(delivered.headers['svix-signature'], undefined);
    assert.strictEqual(delivered.headers['x-hookarmor-unverified'], 'true');
    assert.strictEqual(delivered.headers['x-hookarmor-original-stripe-signature'], 't=1,v1=forged_stripe');
    assert.strictEqual(delivered.headers['x-hookarmor-original-shopify-hmac'], 'forged_shopify');
    assert.strictEqual(delivered.headers['x-hookarmor-original-svix-signature'], 'v1,forged_svix');

    // Also verify on manual replay
    target.requests.length = 0;
    const replayRes = await fetch(`${ha.base}/api/events/${hookarmor_id}/replay`, { method: 'POST', headers: JSON_HEADERS });
    assert.strictEqual(replayRes.status, 200);

    const replayed = await waitFor(() => target.requests[0]);
    assert.ok(replayed);
    assert.strictEqual(replayed.headers['stripe-signature'], undefined);
    assert.strictEqual(replayed.headers['x-hookarmor-unverified'], 'true');
  } finally {
    await ha.close();
    target.close();
  }
});

test('F-09: DELETE /api/endpoints/:id returns 409 if endpoint has events in DLQ unless force=true', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_dlq_guard', name: 'ep_dlq_guard', targetUrl: 'http://127.0.0.1:9999/hook' });

    // Seed a failed event into DLQ
    ha.storage.saveEvent({
      id: 'evt_dlq_guard_1',
      endpointId: 'ep_dlq_guard',
      status: 'failed',
      rawBody: '{"test":1}',
      headers: {}
    });

    assert.strictEqual(ha.storage.countFailed('ep_dlq_guard'), 1);

    // Attempt delete without force -> 409 Conflict
    const delRes1 = await fetch(`${ha.base}/api/endpoints/ep_dlq_guard`, {
      method: 'DELETE',
      headers: JSON_HEADERS
    });
    assert.strictEqual(delRes1.status, 409);
    const delBody1 = await delRes1.json();
    assert.strictEqual(delBody1.failedCount, 1);
    assert.ok(delBody1.error.includes('data loss'));

    // Endpoint still exists
    assert.ok(ha.storage.getEndpoint('ep_dlq_guard'));

    // Attempt delete with force=true -> 200 OK
    const delRes2 = await fetch(`${ha.base}/api/endpoints/ep_dlq_guard?force=true`, {
      method: 'DELETE',
      headers: JSON_HEADERS
    });
    assert.strictEqual(delRes2.status, 200);
    assert.strictEqual(ha.storage.getEndpoint('ep_dlq_guard'), null);
  } finally {
    await ha.close();
  }
});

test('Lease Expiry: recoverInterruptedDeliveries reclaims stalled replaying events whose lease expired', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_lease', name: 'ep_lease', targetUrl: 'http://127.0.0.1:9999/hook' });
    const instanceId = 'inst_live_active';
    ha.storage.registerInstance({ id: instanceId, hostname: 'localhost', pid: 1234 });

    // Seed an event claimed by the active instance
    ha.storage.saveEvent({
      id: 'evt_lease_stalled',
      endpointId: 'ep_lease',
      status: 'replaying',
      claimedBy: instanceId,
      rawBody: '{"test":1}',
      headers: {}
    });

    // Make the claim timestamp ancient (e.g. 120 seconds ago)
    ha.storage.db.prepare("UPDATE events SET claimed_at = datetime('now', '-120 seconds') WHERE id = ?").run('evt_lease_stalled');

    // Instance heartbeat is fresh (0s ago)
    ha.storage.heartbeatInstance(instanceId);

    // Normal recovery with default 60s lease timeout should reclaim this stalled event
    const reclaimed = ha.storage.recoverInterruptedDeliveries(60);
    assert.strictEqual(reclaimed, 1, 'Stalled delivery with expired lease must be reclaimed');

    const recovered = ha.storage.getEvent('evt_lease_stalled');
    assert.strictEqual(recovered.status, 'pending');
    assert.strictEqual(recovered.claimed_by, null);
    assert.ok(recovered.last_error.includes('lease expired'));
  } finally {
    await ha.close();
  }
});

test('legacy [REDACTED] headers from pre-1.2.3 rows are not forwarded downstream on replay', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_redacted_row', name: 'ep_redacted_row', targetUrl: target.url });
    // Simulate legacy pre-1.2.3 stored event with literal [REDACTED] string
    ha.storage.saveEvent({
      id: 'evt_legacy_redacted',
      endpointId: 'ep_redacted_row',
      status: 'failed',
      rawBody: '{"test":1}',
      headers: {
        'authorization': '[REDACTED]',
        'cookie': '[REDACTED]',
        'x-api-key': '[REDACTED]',
        'content-type': 'application/json'
      }
    });

    const replayRes = await fetch(`${ha.base}/api/events/evt_legacy_redacted/replay`, {
      method: 'POST',
      headers: JSON_HEADERS
    });
    assert.strictEqual(replayRes.status, 200);

    const replayed = await waitFor(() => target.requests[0]);
    assert.ok(replayed);
    assert.strictEqual(replayed.headers['authorization'], undefined);
    assert.strictEqual(replayed.headers['cookie'], undefined);
    assert.strictEqual(replayed.headers['x-api-key'], undefined);
  } finally {
    await ha.close();
    target.close();
  }
});

test('custom_headers are encrypted with AES-256-GCM at rest when key is set', async () => {
  const encKey = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
  const ha = await startHA({ encryptionKey: encKey });
  try {
    ha.storage.createEndpoint({
      id: 'ep_enc_custom',
      name: 'ep_enc_custom',
      targetUrl: 'https://example.com/webhook',
      customHeaders: {
        'Authorization': 'Bearer super-secret-token',
        'X-Service-Key': 'my-custom-key'
      }
    });

    // Check raw SQLite database row
    const rawRow = ha.storage.db.prepare('SELECT custom_headers FROM endpoints WHERE id = ?').get('ep_enc_custom');
    assert.ok(rawRow.custom_headers.startsWith('enc:v1:'), 'custom_headers in database must be AES-256-GCM encrypted');
    assert.ok(!rawRow.custom_headers.includes('super-secret-token'), 'Plaintext secret must not appear in database row');

    // Decryption via storage API
    const ep = ha.storage.getEndpoint('ep_enc_custom');
    assert.strictEqual(ep.custom_headers['Authorization'], 'Bearer super-secret-token');
    assert.strictEqual(ep.custom_headers['X-Service-Key'], 'my-custom-key');
  } finally {
    await ha.close();
  }
});

test('websocket rejects connection with missing Origin in local no-auth mode', async () => {
  const ha = await startHA({ apiKey: null });
  try {
    const wsUrl = ha.base.replace(/^http/, 'ws') + '/ws';
    // Connect with NO Origin header
    const client = new WebSocket(wsUrl);

    const result = await new Promise((resolve) => {
      client.on('open', () => resolve('opened'));
      client.on('error', () => resolve('rejected'));
    });
    assert.strictEqual(result, 'rejected', 'WebSocket without Origin must be rejected in local no-auth mode');
  } finally {
    await ha.close();
  }
});

test('ingressPreflight rejects request exceeding maxBody early via Content-Length', async () => {
  const ha = await startHA({ maxBodySize: '1kb' });
  try {
    ha.storage.createEndpoint({ id: 'ep_body_limit', name: 'ep_body_limit', targetUrl: 'http://127.0.0.1:9999/hook' });

    const res = await fetch(`${ha.base}/in/ep_body_limit`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': '2048' // 2KB > 1KB limit
      },
      body: 'x'.repeat(2048)
    });
    assert.strictEqual(res.status, 413, 'Oversized Content-Length must be rejected with 413');
  } finally {
    await ha.close();
  }
});

test('unpinned endpoint auto-pins provider on first verified webhook', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    const secret = 'whsec_auto_pin_secret_123';
    // Endpoint created without an explicit provider
    ha.storage.createEndpoint({ id: 'ep_unpinned', name: 'ep_unpinned', targetUrl: target.url, secret });
    const epInitial = ha.storage.getEndpoint('ep_unpinned');
    assert.strictEqual(epInitial.provider, null);

    // Send valid Stripe webhook
    const now = Math.floor(Date.now() / 1000);
    const body = JSON.stringify({ id: 'evt_stripe_pin' });
    const sig = crypto.createHmac('sha256', secret).update(`${now}.${body}`).digest('hex');

    const res = await fetch(`${ha.base}/in/ep_unpinned`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': `t=${now},v1=${sig}`
      },
      body
    });
    assert.strictEqual(res.status, 200);

    // Endpoint must now be pinned to 'stripe' in database
    const epPinned = ha.storage.getEndpoint('ep_unpinned');
    assert.strictEqual(epPinned.provider, 'stripe', 'Endpoint must auto-pin to stripe');

    // Attempt to send a Shopify webhook to this endpoint should now be rejected as mismatched scheme
    const shopifyHmac = crypto.createHmac('sha256', secret).update(Buffer.from(body)).digest('base64');
    const resMismatched = await fetch(`${ha.base}/in/ep_unpinned`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Shopify-Hmac-Sha256': shopifyHmac,
        'X-Shopify-Topic': 'orders/create'
      },
      body
    });
    assert.strictEqual(resMismatched.status, 400);
    const bodyMismatched = await resMismatched.json();
    assert.ok(bodyMismatched.error.includes('mismatch'));
  } finally {
    await ha.close();
    target.close();
  }
});
test('CLI replay: --dry-run prints event and destination preview without dispatching', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_cli_prev', name: 'CLI Preview Target', targetUrl: target.url });
    ha.storage.saveEvent({
      id: 'evt_cli_preview_1',
      endpointId: 'ep_cli_prev',
      provider: 'stripe',
      eventType: 'payment_intent.succeeded',
      headers: {},
      rawBody: JSON.stringify({ amount: 9900 }),
      status: 'failed'
    });

    const { execFile } = require('child_process');
    const out = await new Promise((resolve, reject) => {
      execFile(process.execPath, ['bin/hookarmor.js', 'replay', 'evt_cli_preview_1', '-u', ha.base, '--dry-run'], (err, stdout, stderr) => {
        if (err) return reject(new Error(stderr || err.message));
        resolve(stdout);
      });
    });

    assert.ok(out.includes('Webhook Replay Preview'), 'Must include preview header');
    assert.ok(out.includes('CLI Preview Target'), 'Must include destination endpoint name');
    assert.ok(out.includes(target.url), 'Must include destination target URL');
    assert.ok(out.includes('payment_intent.succeeded'), 'Must include event type');
    assert.ok(out.includes('Dry-run mode'), 'Must indicate dry-run mode');
    assert.strictEqual(target.requests.length, 0, 'Must NOT dispatch any request in dry-run mode');
  } finally {
    await ha.close();
    target.close();
  }
});

test('CLI replay: -y confirms and dispatches replay in non-interactive mode', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_cli_yes', name: 'CLI Yes Target', targetUrl: target.url });
    ha.storage.saveEvent({
      id: 'evt_cli_yes_1',
      endpointId: 'ep_cli_yes',
      provider: 'generic',
      eventType: 'customer.created',
      headers: {},
      rawBody: JSON.stringify({ id: 'cus_123' }),
      status: 'failed'
    });

    const { execFile } = require('child_process');
    const out = await new Promise((resolve, reject) => {
      execFile(process.execPath, ['bin/hookarmor.js', 'replay', 'evt_cli_yes_1', '-u', ha.base, '-y'], (err, stdout, stderr) => {
        if (err) return reject(new Error(stderr || err.message));
        resolve(stdout);
      });
    });

    assert.ok(out.includes('Webhook Replay Preview'), 'Must show preview even with -y');
    assert.ok(out.includes('Replay successful'), 'Must execute and succeed');
    assert.strictEqual(target.requests.length, 1, 'Target must receive replayed request');
  } finally {
    await ha.close();
    target.close();
  }
});

test('N10: replay-all route honors { ids } array and only replays specified events', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_n10', name: 'N10 Target', targetUrl: target.url });
    for (let i = 1; i <= 4; i++) {
      ha.storage.saveEvent({
        id: `evt_n10_${i}`,
        endpointId: 'ep_n10',
        provider: 'generic',
        eventType: 'invoice.payment_failed',
        headers: {},
        rawBody: JSON.stringify({ index: i }),
        status: 'failed'
      });
    }

    // Request replay for only 2 specific IDs
    const res = await fetch(`${ha.base}/api/events/replay-all`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids: ['evt_n10_1', 'evt_n10_3'] })
    });
    assert.strictEqual(res.status, 200);
    const data = await res.json();
    assert.strictEqual(data.replayedCount, 2, 'Must replay exactly 2 events');
    assert.deepStrictEqual(data.eventIds.sort(), ['evt_n10_1', 'evt_n10_3']);

    // Wait for async dispatch to complete
    await sleep(250);
    assert.strictEqual(target.requests.length, 2, 'Target must receive exactly 2 requests');

    // Remaining events must still be in failed status
    assert.strictEqual(ha.storage.getEvent('evt_n10_2').status, 'failed');
    assert.strictEqual(ha.storage.getEvent('evt_n10_4').status, 'failed');
  } finally {
    await ha.close();
    target.close();
  }
});

test('N10: CLI replay --failed bounds replay to previewed IDs and respects --limit', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_n10_cli', name: 'N10 CLI Target', targetUrl: target.url });
    for (let i = 1; i <= 3; i++) {
      ha.storage.saveEvent({
        id: `evt_n10_cli_${i}`,
        endpointId: 'ep_n10_cli',
        provider: 'generic',
        eventType: 'order.failed',
        headers: {},
        rawBody: JSON.stringify({ item: i }),
        status: 'failed'
      });
    }

    const { execFile } = require('child_process');
    const out = await new Promise((resolve, reject) => {
      execFile(process.execPath, ['bin/hookarmor.js', 'replay', '--failed', '--limit', '2', '-u', ha.base, '-y'], (err, stdout, stderr) => {
        if (err) return reject(new Error(stderr || err.message));
        resolve(stdout);
      });
    });

    assert.ok(out.includes('Total in batch: 2 event(s)'), 'Must preview only 2 events');
    assert.ok(out.includes('Dispatched replay for 2 events'), 'Must dispatch only 2 events');
    assert.ok(out.includes('1 failed events still remaining in DLQ'), 'Must report remaining 1 failed event');

    await sleep(250);
    assert.strictEqual(target.requests.length, 2, 'Target must receive exactly 2 requests, not all 3');
  } finally {
    await ha.close();
    target.close();
  }
});

test('CLI replay: payload preview redacts PII by default and unmasks with --show-payload', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_pii', name: 'PII Target', targetUrl: target.url });
    ha.storage.saveEvent({
      id: 'evt_pii_1',
      endpointId: 'ep_pii',
      provider: 'generic',
      eventType: 'customer.subscription.created',
      headers: {},
      rawBody: JSON.stringify({
        email: 'secret_user@example.com',
        card: { last4: '4242' },
        token: 'tok_live_abc123'
      }),
      status: 'failed'
    });

    const { execFile } = require('child_process');
    // Default dry-run must redact sensitive fields
    const redactedOut = await new Promise((resolve, reject) => {
      execFile(process.execPath, ['bin/hookarmor.js', 'replay', 'evt_pii_1', '-u', ha.base, '--dry-run'], (err, stdout, stderr) => {
        if (err) return reject(new Error(stderr || err.message));
        resolve(stdout);
      });
    });

    assert.ok(redactedOut.includes('sensitive PII redacted'), 'Must notify user of redaction');
    assert.ok(!redactedOut.includes('secret_user@example.com'), 'Must not contain plaintext email');
    assert.ok(!redactedOut.includes('tok_live_abc123'), 'Must not contain plaintext token');
    assert.ok(!redactedOut.includes('"last4": "4242"'), 'Must not contain plaintext last4');
    assert.ok(redactedOut.includes('[REDACTED]'), 'Must contain [REDACTED]');

    // With --show-payload, raw values must be visible
    const unredactedOut = await new Promise((resolve, reject) => {
      execFile(process.execPath, ['bin/hookarmor.js', 'replay', 'evt_pii_1', '-u', ha.base, '--dry-run', '--show-payload'], (err, stdout, stderr) => {
        if (err) return reject(new Error(stderr || err.message));
        resolve(stdout);
      });
    });

    assert.ok(unredactedOut.includes('secret_user@example.com'), 'Must reveal email with --show-payload');
    assert.ok(unredactedOut.includes('tok_live_abc123'), 'Must reveal token with --show-payload');
    assert.ok(unredactedOut.includes('4242'), 'Must reveal last4 with --show-payload');
  } finally {
    await ha.close();
    target.close();
  }
});

test('N11: /api/events honors limits exceeding 500 up to 5000 ceiling', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_n11', name: 'N11 Target', targetUrl: 'http://127.0.0.1:9999/hook' });
    const insert = ha.storage.db.prepare(`
      INSERT INTO events (id, endpoint_id, provider, event_type, headers, raw_body, status, created_at)
      VALUES (?, 'ep_n11', 'generic', 'test', '{}', '{}', 'failed', '2026-10-10 12:00:00')
    `);
    const tx = ha.storage.db.transaction(() => {
      for (let i = 1; i <= 600; i++) {
        insert.run(`evt_n11_${i}`);
      }
    });
    tx();

    const res = await fetch(`${ha.base}/api/events?limit=600`);
    assert.strictEqual(res.status, 200);
    const events = await res.json();
    assert.strictEqual(events.length, 600, 'Must return all 600 events without being clamped to 500');
  } finally {
    await ha.close();
  }
});

test('Sentinel: assessDisablementRisk calculates provider cutoff thresholds accurately', async () => {
  const { assessDisablementRisk } = require('../src/sentinel');

  // Healthy
  assert.strictEqual(assessDisablementRisk(null).level, 'healthy');
  assert.strictEqual(assessDisablementRisk({ consecutive_failures: 0 }).level, 'healthy');

  // Shopify thresholds. No "cutoff"/"remaining": Shopify only sees HookArmor's 200 responses,
  // so a failing destination is not a countdown to subscription removal.
  assert.strictEqual(assessDisablementRisk({ provider: 'shopify', consecutive_failures: 4 }).level, 'healthy');
  const shopifyWarn = assessDisablementRisk({ provider: 'shopify', consecutive_failures: 5 });
  assert.strictEqual(shopifyWarn.level, 'warning');
  assert.strictEqual(shopifyWarn.providerSubscriptionAtRisk, false);
  assert.strictEqual(shopifyWarn.cutoff, undefined);
  assert.strictEqual(shopifyWarn.remaining, undefined);
  assert.ok(!/cutoff/i.test(shopifyWarn.message), 'must not claim a provider cutoff countdown');

  const shopifyDanger = assessDisablementRisk({ provider: 'shopify', consecutive_failures: 10 });
  assert.strictEqual(shopifyDanger.level, 'danger');
  assert.strictEqual(shopifyDanger.remaining, undefined);

  const shopifyCrit = assessDisablementRisk({ provider: 'shopify', consecutive_failures: 15 });
  assert.strictEqual(shopifyCrit.level, 'critical');
  assert.strictEqual(shopifyCrit.remaining, undefined);

  // Razorpay policy (24h cutoff)
  const now = new Date();
  const past20h = new Date(now.getTime() - 20 * 3600 * 1000).toISOString();
  const rzCrit = assessDisablementRisk({ provider: 'razorpay', consecutive_failures: 8, streak_started_at: past20h });
  assert.strictEqual(rzCrit.level, 'critical');
  assert.strictEqual(rzCrit.streakHours, 20);
  assert.strictEqual(rzCrit.cutoffHours, undefined);

  // Generic policy
  assert.strictEqual(assessDisablementRisk({ provider: 'generic', consecutive_failures: 5 }).level, 'warning');
  assert.strictEqual(assessDisablementRisk({ provider: 'generic', consecutive_failures: 10 }).level, 'danger');
  assert.strictEqual(assessDisablementRisk({ provider: 'generic', consecutive_failures: 20 }).level, 'critical');
});

test('Sentinel: recordAttempt increments consecutive failures and resets on 200 OK', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_streak', name: 'Streak Test', targetUrl: 'http://127.0.0.1:9999/hook', provider: 'shopify' });
    ha.storage.saveEvent({ id: 'evt_s_1', endpointId: 'ep_streak', provider: 'shopify', headers: {}, rawBody: '{}' });

    // 1st failure
    const res1 = ha.storage.recordAttempt({ eventId: 'evt_s_1', statusCode: 500, errorMessage: 'Boom 1' });
    assert.strictEqual(res1._endpointStreak.consecutiveFailures, 1);
    let ep = ha.storage.getEndpoint('ep_streak');
    assert.strictEqual(ep.consecutive_failures, 1);
    assert.ok(ep.streak_started_at);

    // 2nd failure
    ha.storage.saveEvent({ id: 'evt_s_2', endpointId: 'ep_streak', provider: 'shopify', headers: {}, rawBody: '{}' });
    const res2 = ha.storage.recordAttempt({ eventId: 'evt_s_2', statusCode: 502, errorMessage: 'Boom 2' });
    assert.strictEqual(res2._endpointStreak.consecutiveFailures, 2);
    ep = ha.storage.getEndpoint('ep_streak');
    assert.strictEqual(ep.consecutive_failures, 2);

    // Set alerted level to test recovery flag
    ha.storage.updateEndpointAlertLevel('ep_streak', 2);
    ep = ha.storage.getEndpoint('ep_streak');
    assert.strictEqual(ep.last_alerted_level, 2);

    // Delivery success (200 OK) -> streak resets, recovered = true
    ha.storage.saveEvent({ id: 'evt_s_3', endpointId: 'ep_streak', provider: 'shopify', headers: {}, rawBody: '{}' });
    const res3 = ha.storage.recordAttempt({ eventId: 'evt_s_3', statusCode: 200, latencyMs: 42 });
    assert.strictEqual(res3._endpointStreak.consecutiveFailures, 0);
    assert.strictEqual(res3._endpointStreak.recovered, true);

    ep = ha.storage.getEndpoint('ep_streak');
    assert.strictEqual(ep.consecutive_failures, 0);
    assert.strictEqual(ep.streak_started_at, null);
    assert.strictEqual(ep.last_alerted_level, 0);
  } finally {
    await ha.close();
  }
});

test('Sentinel: dispatcher fires escalated disablement alerts and recovery alerts', async () => {
  const alertTarget = await startTarget();
  const hookTarget = await startTarget({ status: 500 });
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({
      id: 'ep_sentinel_alert',
      name: 'Shopify Alerts',
      targetUrl: hookTarget.url,
      provider: 'shopify',
      alertWebhookUrl: alertTarget.url,
      autoRetry: 0
    });

    // Simulate 4 failures manually
    for (let i = 1; i <= 4; i++) {
      const eid = `evt_sa_${i}`;
      ha.storage.saveEvent({ id: eid, endpointId: 'ep_sentinel_alert', provider: 'shopify', headers: {}, rawBody: '{}' });
      ha.storage.recordAttempt({ eventId: eid, statusCode: 500, errorMessage: 'Fail' });
    }
    assert.strictEqual(alertTarget.requests.length, 0);

    // 5th failure via dispatcher -> reaches warning threshold (level 1), alert fires!
    const ev5 = ha.storage.saveEvent({ id: 'evt_sa_5', endpointId: 'ep_sentinel_alert', provider: 'shopify', headers: {}, rawBody: '{}' });
    await ha.dispatcher.dispatch(ev5, ha.storage.getEndpoint('ep_sentinel_alert'));

    await waitFor(() => alertTarget.requests.length >= 2, 2000); // 1 normal failure alert + 1 sentinel alert
    const sentinelAlert1 = alertTarget.requests.find(r => r.body.includes('HookArmor Sentinel') || r.body.includes('WARNING: Webhook Delivery Errors'));
    assert.ok(sentinelAlert1, 'Must dispatch Sentinel warning alert');
    const epAfter5 = ha.storage.getEndpoint('ep_sentinel_alert');
    assert.strictEqual(epAfter5.last_alerted_level, 1);

    // 6th failure via dispatcher -> still level 1, no duplicate sentinel alert
    const ev6 = ha.storage.saveEvent({ id: 'evt_sa_6', endpointId: 'ep_sentinel_alert', provider: 'shopify', headers: {}, rawBody: '{}' });
    await ha.dispatcher.dispatch(ev6, ha.storage.getEndpoint('ep_sentinel_alert'));
    await sleep(100);
    // Sentinel alert should NOT have fired again
    const sentinelAlertsAfter6 = alertTarget.requests.filter(r => r.body.includes('WARNING: Webhook Delivery Errors'));
    assert.strictEqual(sentinelAlertsAfter6.length, 1, 'Must not duplicate alert at same risk level');

    // Switch hook target to 200 OK -> recovery alert!
    hookTarget.status = 200;
    const ev7 = ha.storage.saveEvent({ id: 'evt_sa_7', endpointId: 'ep_sentinel_alert', provider: 'shopify', headers: {}, rawBody: '{}' });
    await ha.dispatcher.dispatch(ev7, ha.storage.getEndpoint('ep_sentinel_alert'));

    await waitFor(() => alertTarget.requests.some(r => r.body.includes('Endpoint Recovered') || r.body.includes('back online')), 2000);
    const recoveryAlert = alertTarget.requests.find(r => r.body.includes('Endpoint Recovered') || r.body.includes('back online'));
    assert.ok(recoveryAlert, 'Must dispatch recovery alert when destination returns 200 OK');

    const epAfterRecovery = ha.storage.getEndpoint('ep_sentinel_alert');
    assert.strictEqual(epAfterRecovery.consecutive_failures, 0);
    assert.strictEqual(epAfterRecovery.last_alerted_level, 0);
  } finally {
    await ha.close();
    alertTarget.close();
    hookTarget.close();
  }
});

test('Sentinel: GET /api/endpoints and /api/endpoints/:id expose disablementRisk', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({
      id: 'ep_api_sentinel',
      name: 'API Risk Target',
      targetUrl: 'http://127.0.0.1:9999/hook',
      provider: 'shopify'
    });

    for (let i = 1; i <= 5; i++) {
      const eid = `evt_apis_${i}`;
      ha.storage.saveEvent({ id: eid, endpointId: 'ep_api_sentinel', provider: 'shopify', headers: {}, rawBody: '{}' });
      ha.storage.recordAttempt({ eventId: eid, statusCode: 500, errorMessage: 'Fail' });
    }

    const listRes = await fetch(`${ha.base}/api/endpoints`);
    assert.strictEqual(listRes.status, 200);
    const list = await listRes.json();
    const epInList = list.find(e => e.id === 'ep_api_sentinel');
    assert.ok(epInList.disablementRisk, 'Endpoint in list must contain disablementRisk');
    assert.strictEqual(epInList.disablementRisk.level, 'warning');
    assert.strictEqual(epInList.disablementRisk.consecutiveFailures, 5);
    assert.strictEqual(epInList.disablementRisk.providerSubscriptionAtRisk, false);

    const singleRes = await fetch(`${ha.base}/api/endpoints/ep_api_sentinel`);
    assert.strictEqual(singleRes.status, 200);
    const single = await singleRes.json();
    assert.strictEqual(single.disablementRisk.level, 'warning');
  } finally {
    await ha.close();
  }
});

test('Sentinel: CLI status displays disablement warnings when failure streak is active', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({
      id: 'ep_cli_status',
      name: 'CLI Status Risk',
      targetUrl: 'http://127.0.0.1:9999/hook',
      provider: 'shopify'
    });

    for (let i = 1; i <= 10; i++) {
      const eid = `evt_cs_${i}`;
      ha.storage.saveEvent({ id: eid, endpointId: 'ep_cli_status', provider: 'shopify', headers: {}, rawBody: '{}' });
      ha.storage.recordAttempt({ eventId: eid, statusCode: 500, errorMessage: 'Down' });
    }

    const { execFile } = require('child_process');
    const out = await new Promise((resolve, reject) => {
      execFile(process.execPath, ['bin/hookarmor.js', 'status', '-u', ha.base], (err, stdout, stderr) => {
        if (err) return reject(new Error(stderr || err.message));
        resolve(stdout);
      });
    });

    assert.ok(out.includes('WEBHOOK DISABLEMENT SENTINEL WARNINGS'), 'Must display sentinel warning header');
    assert.ok(out.includes('CLI Status Risk'), 'Must display failing endpoint name');
    assert.ok(out.includes('Consecutive Failures: 10'), 'Must display failure count');
  } finally {
    await ha.close();
  }
});

test('Sentinel N12: timestamp and timezone offsets are parsed without NaN or resetting streak', async () => {
  const { assessDisablementRisk } = require('../src/sentinel');
  const now = Date.now();
  const pastMs = now - 5 * 3600 * 1000; // 5 hours ago

  // 1. Numeric timestamp
  const riskNum = assessDisablementRisk({
    provider: 'razorpay',
    consecutive_failures: 5,
    streak_started_at: pastMs
  });
  assert.strictEqual(riskNum.streakHours, 5);

  // 2. ISO timestamp with offset or UTC
  const d = new Date(pastMs);
  const isoUtc = d.toISOString();
  const riskIso = assessDisablementRisk({
    provider: 'razorpay',
    consecutive_failures: 5,
    streak_started_at: isoUtc
  });
  assert.strictEqual(riskIso.streakHours, 5);

  // 3. SQLite datetime string 'YYYY-MM-DD HH:MM:SS'
  const sqliteStr = isoUtc.replace('T', ' ').substring(0, 19);
  const riskSqlite = assessDisablementRisk({
    provider: 'razorpay',
    consecutive_failures: 5,
    streak_started_at: sqliteStr
  });
  assert.strictEqual(riskSqlite.streakHours, 5);
});

test('Sentinel N13: claimAlertLevelEscalation enforces atomic CAS against concurrent alert races', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({
      id: 'ep_cas_test',
      name: 'CAS Test',
      targetUrl: 'http://127.0.0.1:9999/hook',
      provider: 'shopify'
    });
    // First claim of level 1 should succeed
    const firstClaim = ha.storage.claimAlertLevelEscalation('ep_cas_test', 1);
    assert.strictEqual(firstClaim, true);

    // Second claim of level 1 should fail
    const duplicateClaim = ha.storage.claimAlertLevelEscalation('ep_cas_test', 1);
    assert.strictEqual(duplicateClaim, false);

    // Claim of higher level (2) should succeed
    const higherClaim = ha.storage.claimAlertLevelEscalation('ep_cas_test', 2);
    assert.strictEqual(higherClaim, true);

    // Claim of lower level (1) should fail
    const lowerClaim = ha.storage.claimAlertLevelEscalation('ep_cas_test', 1);
    assert.strictEqual(lowerClaim, false);
  } finally {
    await ha.close();
  }
});

test('N14: razorpay scheme verifies HMAC-SHA256 signature, accepts traffic, and re-signs on delivery', async () => {
  const target = await startTarget();
  const ha = await startHA();
  const SECRET = 'whsec_rzp_test_99999';
  try {
    ha.storage.createEndpoint({
      id: 'ep_rzp_reg',
      name: 'Razorpay Reg Endpoint',
      targetUrl: target.url,
      provider: 'razorpay',
      secret: SECRET
    });

    const payload = JSON.stringify({
      entity: 'event',
      account_id: 'acc_123',
      event: 'payment.captured',
      payload: { payment: { entity: { id: 'pay_123' } } }
    });
    const validSig = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');

    // 1. Valid signature passes and returns 200 (not 400 mismatch)
    const resValid = await fetch(`${ha.base}/in/ep_rzp_reg`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Razorpay-Signature': validSig,
        'X-Razorpay-Event-Id': 'evt_rzp_reg_1'
      },
      body: payload
    });
    assert.strictEqual(resValid.status, 200);

    const delivered = await waitFor(() => target.requests[0]);
    assert.ok(delivered, 'Target must receive request');
    assert.strictEqual(delivered.headers['x-razorpay-event-id'], 'evt_rzp_reg_1');
    assert.strictEqual(delivered.headers['x-razorpay-signature'], validSig);

    // 2. Invalid signature is rejected with 400
    const resInvalid = await fetch(`${ha.base}/in/ep_rzp_reg`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Razorpay-Signature': 'bogus_sig',
        'X-Razorpay-Event-Id': 'evt_rzp_reg_2'
      },
      body: payload
    });
    assert.strictEqual(resInvalid.status, 400);

    // 3. Unverified Razorpay event strips provider signature (N9)
    ha.storage.createEndpoint({
      id: 'ep_rzp_unsec',
      name: 'Razorpay Unsecured',
      targetUrl: target.url
    });
    target.requests.length = 0;
    const resUnsec = await fetch(`${ha.base}/in/ep_rzp_unsec`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Razorpay-Signature': validSig,
        'X-Razorpay-Event-Id': 'evt_rzp_reg_3'
      },
      body: payload
    });
    assert.strictEqual(resUnsec.status, 200);
    const unsecDelivered = await waitFor(() => target.requests[0]);
    assert.ok(unsecDelivered);
    assert.strictEqual(unsecDelivered.headers['x-razorpay-signature'], undefined, 'Must strip signature on unverified event');
    assert.strictEqual(unsecDelivered.headers['x-hookarmor-unverified'], 'true');
  } finally {
    await ha.close();
    target.close();
  }
});

// ---------------------------------------------------------------- review 2026-10-12

function runCli(args) {
  const { execFile } = require('child_process');
  return new Promise((resolve) => {
    execFile(process.execPath, [path.join(__dirname, '..', 'bin', 'hookarmor.js'), ...args], (err, stdout, stderr) => {
      resolve({ code: err ? err.code : 0, stdout, stderr });
    });
  });
}

const apiPost = (ha, body) => fetch(`${ha.base}/api/endpoints`, { method: 'POST', headers: JSON_HEADERS, body: JSON.stringify(body) });

test('R1: dashboard default provider "generic" is unpinned, accepts Stripe signatures and auto-pins', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    const r = await apiPost(ha, { id: 'ep_r1', name: 'r1', targetUrl: target.url, provider: 'generic', secret: 'whsec_r1' });
    assert.strictEqual(r.status, 200);
    const body = JSON.stringify({ id: 'evt_r1', type: 'charge.succeeded' });
    const res = await fetch(`${ha.base}/in/ep_r1`, { method: 'POST', headers: { ...JSON_HEADERS, 'Stripe-Signature': stripeSig('whsec_r1', body).header }, body });
    assert.strictEqual(res.status, 200);
    assert.ok(await waitFor(() => target.requests[0]));
    assert.strictEqual(ha.storage.getEndpoint('ep_r1').provider, 'stripe');
  } finally {
    await ha.close();
    target.close();
  }
});

test('R2: provider aliases svix/clerk normalise to clerk/svix; legacy "svix" rows accept Clerk traffic; unknown names rejected', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    const secret = 'whsec_' + crypto.randomBytes(24).toString('base64');
    const r = await apiPost(ha, { id: 'ep_r2', name: 'r2', targetUrl: target.url, provider: 'svix', secret });
    assert.strictEqual((await r.json()).provider, 'clerk/svix');
    const bad = await apiPost(ha, { id: 'ep_r2b', name: 'r2b', targetUrl: target.url, provider: 'stripe-ish' });
    assert.strictEqual(bad.status, 400);

    // Row written by an older dashboard with the raw value 'svix'
    ha.storage.db.prepare("UPDATE endpoints SET provider = 'svix' WHERE id = 'ep_r2'").run();
    const body = JSON.stringify({ type: 'user.created' });
    const ts = String(Math.floor(Date.now() / 1000));
    const res = await fetch(`${ha.base}/in/ep_r2`, {
      method: 'POST',
      headers: { ...JSON_HEADERS, 'svix-id': 'msg_r2', 'svix-timestamp': ts, 'svix-signature': svixSig(secret, 'msg_r2', ts, body) },
      body
    });
    assert.strictEqual(res.status, 200);
  } finally {
    await ha.close();
    target.close();
  }
});

test('R3: endpoint update keeps omitted name, retries, concurrency and custom headers (API and CLI)', async () => {
  const ha = await startHA();
  try {
    let r = await apiPost(ha, { id: 'ep_r3', name: 'Orders', targetUrl: 'https://example.com/a', maxRetries: 20, concurrencyLimit: 9, customHeaders: { 'X-Api-Key': 'abc' } });
    assert.strictEqual(r.status, 200);
    r = await apiPost(ha, { id: 'ep_r3', targetUrl: 'https://example.com/b' });
    assert.strictEqual(r.status, 200);
    let ep = ha.storage.getEndpoint('ep_r3');
    assert.deepStrictEqual([ep.name, ep.target_url, ep.max_retries, ep.concurrency_limit, ep.custom_headers['X-Api-Key']], ['Orders', 'https://example.com/b', 20, 9, 'abc']);

    const cli = await runCli(['endpoints', 'add', '-i', 'ep_r3', '-t', 'https://example.com/c', '-u', ha.base]);
    assert.strictEqual(cli.code, 0, cli.stderr);
    ep = ha.storage.getEndpoint('ep_r3');
    assert.deepStrictEqual([ep.name, ep.target_url, ep.max_retries, ep.custom_headers['X-Api-Key']], ['Orders', 'https://example.com/c', 20, 'abc']);

    // A brand-new endpoint without a name is still rejected by the API
    r = await apiPost(ha, { id: 'ep_r3_new', targetUrl: 'https://example.com/a' });
    assert.strictEqual(r.status, 400);
  } finally {
    await ha.close();
  }
});

test('R4: custom headers with CR/LF, reserved names or non-string values are rejected at save time', async () => {
  const ha = await startHA();
  try {
    for (const customHeaders of [{ 'X-Token': 'a\r\nX-Evil: 1' }, { 'Content-Length': '1' }, { 'X-HookArmor-Signature': 'x' }, { 'Bad Name': 'x' }, { 'X-Obj': { a: 1 } }, 'not-an-object']) {
      const r = await apiPost(ha, { id: 'ep_r4', name: 'r4', targetUrl: 'https://example.com/h', customHeaders });
      assert.strictEqual(r.status, 400, `expected 400 for ${JSON.stringify(customHeaders)}`);
    }
    const ok = await apiPost(ha, { id: 'ep_r4', name: 'r4', targetUrl: 'https://example.com/h', customHeaders: { 'X-Tenant': 'acme' } });
    assert.strictEqual(ok.status, 200);
  } finally {
    await ha.close();
  }
});

test('R5: worker tick renews leases on events still held in memory and reclaims lost ones', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_r5', name: 'r5', targetUrl: 'http://127.0.0.1:9/h', autoRetry: 0 });
    for (const id of ['evt_r5_held', 'evt_r5_lost']) {
      ha.storage.saveEvent({ id, endpointId: 'ep_r5', status: 'replaying', claimedBy: ha.instanceId, rawBody: '{}', headers: {} });
    }
    ha.storage.db.prepare("UPDATE events SET claimed_at = datetime('now', '-3600 seconds')").run();
    ha.dispatcher.heldEvents.add('evt_r5_held');
    await ha.worker.tick();
    ha.dispatcher.heldEvents.delete('evt_r5_held');
    assert.strictEqual(ha.storage.getEvent('evt_r5_held').status, 'replaying', 'held event must keep its claim');
    assert.strictEqual(ha.storage.getEvent('evt_r5_lost').status, 'pending', 'lost event must be reclaimed once its lease expires');
  } finally {
    await ha.close();
  }
});

test('R6: a backed-up endpoint parks new events in SQLite instead of queueing them in memory', async () => {
  const target = await startTarget({ hold: true });
  const ha = await startHA({ maxQueuedPerEndpoint: 10 });
  try {
    ha.storage.createEndpoint({ id: 'ep_r6', name: 'r6', targetUrl: target.url, concurrencyLimit: 1 });
    for (let i = 0; i < 40; i++) {
      const res = await fetch(`${ha.base}/in/ep_r6`, { method: 'POST', headers: JSON_HEADERS, body: JSON.stringify({ id: `r6_${i}` }) });
      assert.strictEqual(res.status, 200);
    }
    assert.ok(ha.dispatcher.queuedFor('ep_r6') <= 10, `queue ${ha.dispatcher.queuedFor('ep_r6')} exceeds cap`);
    const parked = ha.storage.listEvents({ endpointId: 'ep_r6', limit: 100 }).filter((e) => e.status === 'pending' && !e.claimed_by).length;
    assert.ok(parked >= 25, `expected parked events, got ${parked}`);
  } finally {
    target.release();
    await ha.close();
    target.close();
  }
});

test('R7: a destination that trickles its response is cut off at the hard delivery deadline', async () => {
  const server = http.createServer((req, res) => {
    req.resume();
    res.writeHead(200);
    const t = setInterval(() => res.write('.'), 50);
    res.on('close', () => clearInterval(t));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const ha = await startHA({ defaultTimeoutMs: 200, maxDeliveryMs: 600 });
  try {
    ha.storage.createEndpoint({ id: 'ep_r7', name: 'r7', targetUrl: `http://127.0.0.1:${server.address().port}/h`, autoRetry: 0 });
    await fetch(`${ha.base}/in/ep_r7`, { method: 'POST', headers: JSON_HEADERS, body: '{"id":"r7"}' });
    const ev = await waitFor(() => {
      const e = ha.storage.listEvents({ endpointId: 'ep_r7' })[0];
      return e && e.status === 'failed' ? e : null;
    }, 4000);
    assert.ok(ev, 'delivery must fail instead of hanging');
    assert.match(ev.last_error, /exceeded|closed|aborted/i);
  } finally {
    await ha.close();
    server.closeAllConnections();
    server.close();
  }
});

test('R8: CLI "endpoints rm" explains the DLQ guard and deletes with --force', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_r8', name: 'r8', targetUrl: 'https://example.com/h' });
    ha.storage.saveEvent({ id: 'evt_r8', endpointId: 'ep_r8', headers: {}, rawBody: '{}', status: 'failed' });
    const refused = await runCli(['endpoints', 'rm', 'ep_r8', '-u', ha.base]);
    assert.notStrictEqual(refused.code, 0);
    assert.match(refused.stderr, /--force/);
    assert.ok(ha.storage.getEndpoint('ep_r8'));
    const forced = await runCli(['endpoints', 'rm', 'ep_r8', '--force', '-u', ha.base]);
    assert.strictEqual(forced.code, 0, forced.stderr);
    assert.strictEqual(ha.storage.getEndpoint('ep_r8'), null);
  } finally {
    await ha.close();
  }
});

const backdate = (ha, seconds) => ha.storage.db.prepare(`UPDATE events SET created_at = datetime('now', '-${seconds} seconds')`).run();

test('R9: worker delivers pending events even with auto-retry off, and a saturated endpoint does not starve others', async () => {
  const target = await startTarget();
  const ha = await startHA({ maxQueuedPerEndpoint: 10, retryBatchSize: 5 });
  try {
    ha.storage.createEndpoint({ id: 'ep_r9_busy', name: 'busy', targetUrl: target.url });
    ha.storage.createEndpoint({ id: 'ep_r9_ok', name: 'ok', targetUrl: target.url, autoRetry: 0 });
    // Oldest events belong to the saturated endpoint
    for (let i = 0; i < 20; i++) ha.storage.saveEvent({ id: `evt_r9_busy_${i}`, endpointId: 'ep_r9_busy', headers: {}, rawBody: '{}', status: 'pending' });
    backdate(ha, 120);
    ha.storage.saveEvent({ id: 'evt_r9_ok', endpointId: 'ep_r9_ok', headers: {}, rawBody: '{"ok":1}', status: 'pending' });
    ha.storage.db.prepare("UPDATE events SET created_at = datetime('now', '-60 seconds') WHERE id = 'evt_r9_ok'").run();
    ha.dispatcher.waitQueues.set('ep_r9_busy', Array(10).fill(() => {}));
    await ha.worker.tick();
    ha.dispatcher.waitQueues.delete('ep_r9_busy');
    const ok = await waitFor(() => ha.storage.getEvent('evt_r9_ok').status === 'delivered');
    assert.ok(ok, `pending event on auto_retry=0 endpoint must be delivered, status ${ha.storage.getEvent('evt_r9_ok').status}`);
    assert.strictEqual(ha.storage.getEvent('evt_r9_busy_0').status, 'pending', 'saturated endpoint must be skipped');
  } finally {
    await ha.close();
    target.close();
  }
});

test('R10: alert payloads mask credentials and query values in the target URL', async () => {
  const Alerter = require('../src/alerter');
  const masked = Alerter.safeUrl('https://user:pw@api.example.com/hook?token=sk_live_123&x=1#frag');
  assert.ok(!masked.includes('sk_live_123') && !masked.includes('pw@'), masked);
  assert.strictEqual(masked, 'https://api.example.com/…');
  assert.strictEqual(Alerter.safeUrl('https://hooks.example.com/services/T000/B000/XXXXSECRET'), 'https://hooks.example.com/…');
  assert.strictEqual(Alerter.safeUrl('http://app:3000'), 'http://app:3000');
});

test('R11: public waitlist signup is off on self-hosted instances unless enabled', async () => {
  const ha = await startHA();
  try {
    const res = await fetch(`${ha.base}/api/waitlist`, { method: 'POST', headers: JSON_HEADERS, body: JSON.stringify({ email: 'a@example.com' }) });
    assert.strictEqual(res.status, 404);
    assert.strictEqual(ha.storage.listWaitlist().length, 0);
  } finally {
    await ha.close();
  }
});

test('R12: HOOKARMOR_ENCRYPT_BODIES stores bodies encrypted, delivers and shows plaintext, and fails fast without the key', async () => {
  const target = await startTarget();
  const dbPath = path.join(os.tmpdir(), `ha_r12_${Date.now()}.db`);
  const ha = await startHA({ dbPath, encryptionKey: 'k'.repeat(32), encryptBodies: true });
  let closed = false;
  try {
    ha.storage.createEndpoint({ id: 'ep_r12', name: 'r12', targetUrl: target.url });
    const body = JSON.stringify({ id: 'r12', email: 'customer@example.com' });
    await fetch(`${ha.base}/in/ep_r12`, { method: 'POST', headers: JSON_HEADERS, body });
    const delivered = await waitFor(() => target.requests[0]);
    assert.strictEqual(delivered.body, body);
    const row = ha.storage.db.prepare("SELECT raw_body, body_encrypted FROM events WHERE endpoint_id = 'ep_r12'").get();
    assert.strictEqual(row.body_encrypted, 1);
    assert.ok(!Buffer.from(row.raw_body).toString('latin1').includes('customer@example.com'), 'body must not be stored in plaintext');
    const listed = await (await fetch(`${ha.base}/api/events?endpointId=ep_r12`)).json();
    assert.strictEqual(listed[0].raw_body, body);
    await ha.close();
    ha.storage.close();
    closed = true;

    assert.throws(() => createServer({ dbPath, autoStartWorker: false, encryptionKey: null, production: false }), /event bodies/);
    const Storage = require('../src/storage');
    const keyless = new Storage(dbPath, { encryptionKey: null });
    const ev = keyless.listEvents({ endpointId: 'ep_r12' })[0];
    assert.strictEqual(ev.body_unreadable, true, 'undecryptable body must be flagged, never returned as garbage');
    keyless.close();
  } finally {
    if (!closed) await ha.close();
    target.close();
    // Best effort: on Windows a handle from the failed startup above can keep the file locked
    for (const suffix of ['', '-wal', '-shm']) {
      try { fs.rmSync(dbPath + suffix, { force: true }); } catch (_) {}
    }
  }
});

test('R13: a captured Shopify webhook re-sent under a new webhook id is deduplicated by its signed body', async () => {
  const target = await startTarget();
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_r13', name: 'r13', targetUrl: target.url, provider: 'shopify', secret: 'shpss_r13' });
    const body = JSON.stringify({ id: 42, total_price: '100.00' });
    const hmac = crypto.createHmac('sha256', 'shpss_r13').update(body).digest('base64');
    const send = (id, b = body, h = hmac, topic = 'orders/paid') => fetch(`${ha.base}/in/ep_r13`, {
      method: 'POST',
      headers: { ...JSON_HEADERS, 'X-Shopify-Hmac-Sha256': h, 'X-Shopify-Topic': topic, 'X-Shopify-Webhook-Id': id },
      body: b
    });
    assert.strictEqual((await (await send('wh-1')).json()).status, 'buffered');
    assert.strictEqual((await (await send('wh-replayed')).json()).status, 'deduplicated');
    // Shopify sends byte-identical bodies for different topics: those are distinct events
    assert.strictEqual((await (await send('wh-3', body, hmac, 'orders/updated')).json()).status, 'buffered');
    // A genuinely different order is still accepted
    const body2 = JSON.stringify({ id: 43, total_price: '5.00' });
    const hmac2 = crypto.createHmac('sha256', 'shpss_r13').update(body2).digest('base64');
    assert.strictEqual((await (await send('wh-2', body2, hmac2)).json()).status, 'buffered');
    await waitFor(() => target.requests.length >= 3);
    await sleep(200);
    assert.strictEqual(target.requests.length, 3);
  } finally {
    await ha.close();
    target.close();
  }
});

test('R14: turning on body encryption also encrypts bodies stored before it, and body dedupe ignores unverified rows', async () => {
  const dbPath = path.join(os.tmpdir(), `ha_r14_${Date.now()}.db`);
  const Storage = require('../src/storage');
  try {
    const plain = new Storage(dbPath, { encryptionKey: 'k'.repeat(32) });
    plain.createEndpoint({ id: 'ep_r14', name: 'r14', targetUrl: 'https://example.com/h' });
    plain.saveEvent({ id: 'evt_r14_old', endpointId: 'ep_r14', provider: 'shopify', eventType: 'orders/paid', headers: {}, rawBody: '{"email":"old@example.com"}', status: 'failed' });
    // Unverified row with the same fingerprint must not suppress a later verified event
    assert.strictEqual(plain.findRecentEventByBodyHash('ep_r14', plain.hashBody('{"email":"old@example.com"}', 'shopify', 'orders/paid'), 24), null);
    plain.close();

    const ha = createServer({ dbPath, autoStartWorker: false, production: false, encryptionKey: 'k'.repeat(32), encryptBodies: true });
    try {
      const row = ha.storage.db.prepare("SELECT raw_body, body_encrypted FROM events WHERE id = 'evt_r14_old'").get();
      assert.strictEqual(row.body_encrypted, 1);
      assert.ok(!Buffer.from(row.raw_body).toString('latin1').includes('old@example.com'));
      assert.strictEqual(ha.storage.getEvent('evt_r14_old').raw_body.toString(), '{"email":"old@example.com"}');
    } finally {
      ha.worker.stop();
      ha.storage.close();
    }
  } finally {
    for (const suffix of ['', '-wal', '-shm']) {
      try { fs.rmSync(dbPath + suffix, { force: true }); } catch (_) {}
    }
  }
});

test('R15: URL credentials in targetUrl and alertWebhookUrl are masked in API output', async () => {
  const ha = await startHA();
  try {
    const res = await fetch(`${ha.base}/api/endpoints`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        id: 'ep_r15',
        name: 'Sensitive URL EP',
        targetUrl: 'https://webhookuser:supersecretpass@destination.example.com/hook',
        alertWebhookUrl: 'https://botuser:slacktokenpass@hooks.slack.com/services/T123/B456/XYZ789'
      })
    });
    assert.strictEqual(res.status, 200);
    const data = await res.json();
    assert.strictEqual(data.target_url, 'https://webhookuser:********@destination.example.com/hook');
    assert.strictEqual(data.alert_webhook_url, 'https://botuser:********@hooks.slack.com/services/T123/B456/XYZ789');

    // Storage still keeps the unmasked target_url for actual dispatch
    const stored = ha.storage.getEndpoint('ep_r15');
    assert.strictEqual(stored.target_url, 'https://webhookuser:supersecretpass@destination.example.com/hook');
    assert.strictEqual(stored.alert_webhook_url, 'https://botuser:slacktokenpass@hooks.slack.com/services/T123/B456/XYZ789');
  } finally {
    await ha.close();
  }
});

test('R16: autoRetry string values "false" and "0" disable retries correctly', async () => {
  const ha = await startHA();
  try {
    await fetch(`${ha.base}/api/endpoints`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'ep_r16_str_false', name: 'Off', targetUrl: 'https://example.com/off', autoRetry: 'false' })
    });
    await fetch(`${ha.base}/api/endpoints`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'ep_r16_num_zero', name: 'Zero', targetUrl: 'https://example.com/zero', autoRetry: 0 })
    });
    await fetch(`${ha.base}/api/endpoints`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'ep_r16_str_zero', name: 'StrZero', targetUrl: 'https://example.com/strzero', autoRetry: '0' })
    });
    assert.strictEqual(ha.storage.getEndpoint('ep_r16_str_false').auto_retry, 0);
    assert.strictEqual(ha.storage.getEndpoint('ep_r16_num_zero').auto_retry, 0);
    assert.strictEqual(ha.storage.getEndpoint('ep_r16_str_zero').auto_retry, 0);
  } finally {
    await ha.close();
  }
});

test('R17: WebSocket authentication rate-limiting locks out brute-force attempts with code 4029', async () => {
  const ha = await startHA({ apiKey: 'secret-vault-key-12345', authFailureLimit: 3 });
  try {
    const wsUrl = ha.base.replace('http', 'ws') + '/ws';
    // Send 3 invalid auth frames to exhaust allowance
    for (let i = 0; i < 3; i++) {
      await new Promise((resolve) => {
        const ws = new WebSocket(wsUrl);
        ws.on('open', () => {
          ws.send(JSON.stringify({ type: 'auth', token: 'wrong-key-' + i }));
        });
        ws.on('close', (code) => {
          resolve(code);
        });
      });
    }

    // Next connection attempt is rejected with 4029
    const blockedCode = await new Promise((resolve) => {
      const ws = new WebSocket(wsUrl);
      ws.on('open', () => {
        ws.send(JSON.stringify({ type: 'auth', token: 'wrong-key-final' }));
      });
      ws.on('close', (code) => {
        resolve(code);
      });
    });
    assert.strictEqual(blockedCode, 4029, 'Locked out IP must receive WebSocket close code 4029');
  } finally {
    await ha.close();
  }
});

test('R18: Storage.backup creates a consistent online hot-backup of the SQLite database', async () => {
  const dbPath = path.join(os.tmpdir(), `r18-src-${Date.now()}.db`);
  const backupPath = path.join(os.tmpdir(), `r18-backup-${Date.now()}.db`);
  try {
    const s1 = new Storage(dbPath);
    s1.createEndpoint({ id: 'ep_r18', name: 'Backup Test EP', targetUrl: 'https://example.com/backup' });
    await s1.backup(backupPath);
    s1.close();

    assert.ok(fs.existsSync(backupPath), 'Backup database file must exist');
    const s2 = new Storage(backupPath);
    const ep = s2.getEndpoint('ep_r18');
    assert.ok(ep);
    assert.strictEqual(ep.name, 'Backup Test EP');
    s2.close();
  } finally {
    for (const p of [dbPath, backupPath]) {
      for (const suffix of ['', '-wal', '-shm']) {
        try { fs.rmSync(p + suffix, { force: true }); } catch (_) {}
      }
    }
  }
});

test('R19: HOOKARMOR_REQUIRE_SECRETS enforces mandatory signing secrets on creation and ingress', async () => {
  const ha = await startHA({ requireSecrets: true });
  try {
    // 1. Refuses to create endpoint without a secret
    const resNoSecret = await fetch(`${ha.base}/api/endpoints`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'ep_r19_nosecret', name: 'No Secret', targetUrl: 'https://example.com/wh' })
    });
    assert.strictEqual(resNoSecret.status, 400, 'Creation without secret must be rejected');
    const dataNoSecret = await resNoSecret.json();
    assert.ok(dataNoSecret.error.includes('HOOKARMOR_REQUIRE_SECRETS'), 'Must explain HOOKARMOR_REQUIRE_SECRETS requirement');

    // 2. Allows creation with valid secret
    const resSecret = await fetch(`${ha.base}/api/endpoints`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ id: 'ep_r19_ok', name: 'With Secret', targetUrl: 'https://example.com/wh', secret: 'whsec_test_123' })
    });
    assert.strictEqual(resSecret.status, 200);

    // 3. Bypass direct in SQLite to simulate a legacy unauthenticated endpoint: ingress must be rejected
    ha.storage.createEndpoint({ id: 'ep_r19_legacy', name: 'Legacy Insecure', targetUrl: 'https://example.com/wh', secret: '' });
    const ingressRes = await fetch(`${ha.base}/in/ep_r19_legacy`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: '{"test":1}'
    });
    assert.strictEqual(ingressRes.status, 400, 'Ingress without secret must be rejected when requireSecrets is active');
    const ingressData = await ingressRes.json();
    assert.ok(ingressData.error.includes('HOOKARMOR_REQUIRE_SECRETS'));
  } finally {
    await ha.close();
  }
});

test('R20: SECURITY.md policy document integrity and disclosure contacts', async () => {
  const secPath = path.join(__dirname, '../SECURITY.md');
  assert.ok(fs.existsSync(secPath), 'SECURITY.md must exist in repository root');
  const content = fs.readFileSync(secPath, 'utf8');
  assert.ok(content.includes('security@hookarmour.dev'), 'Must include security reporting email');
  assert.ok(content.includes('1.4.x'), 'Must list current 1.4.x branch as supported');
  assert.ok(content.includes('Response SLA'), 'Must define vulnerability response SLA');
});

// ---- Second audit pass (v1.4.4 review) ----

test('A1: new endpoints get a retry budget that outlasts Stripe\'s 3-day window', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_a1', name: 'a1', targetUrl: 'https://example.com/a' });
    const r = await fetch(`${ha.base}/api/endpoints`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'ep_a1_api', name: 'a1', targetUrl: 'https://example.com/a' }) });
    assert.strictEqual(r.status, 200);
    for (const id of ['ep_a1', 'ep_a1_api']) {
      const ep = ha.storage.getEndpoint(id);
      let windowSeconds = 0;
      // Same condition the dispatcher uses: a retry is scheduled while (attempts + 1) < max_retries
      for (let attempts = 0; (attempts + 1) < ep.max_retries; attempts++) {
        windowSeconds += (new Date(ha.dispatcher.calculateNextRetry(attempts).replace(' ', 'T') + 'Z').getTime() - Date.now()) / 1000;
      }
      assert.ok(windowSeconds >= 72 * 3600, `${id}: automatic retries must span at least 72h, got ${(windowSeconds / 3600).toFixed(1)}h with max_retries=${ep.max_retries}`);
    }
  } finally {
    await ha.close();
  }
});

test('A2: writing a masked URL back does not overwrite the stored credential', async () => {
  const ha = await startHA({ strictSSRF: false });
  const post = (body) => fetch(`${ha.base}/api/endpoints`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  try {
    const real = 'https://hookuser:S3cretPass@example.com/hook';
    const realAlert = 'https://alerts:Al3rtPass@example.com/alert';
    assert.strictEqual((await post({ id: 'ep_a2', name: 'a2', targetUrl: real, alertWebhookUrl: realAlert })).status, 200);
    const shown = await (await fetch(`${ha.base}/api/endpoints/ep_a2`)).json();
    assert.ok(!shown.target_url.includes('S3cretPass') && !shown.alert_webhook_url.includes('Al3rtPass'), 'credentials must be masked in the API');
    assert.strictEqual((await post({ id: 'ep_a2', targetUrl: shown.target_url, alertWebhookUrl: shown.alert_webhook_url, maxRetries: 7 })).status, 200);
    const stored = ha.storage.getEndpoint('ep_a2');
    assert.strictEqual(stored.target_url, real, 'stored target must keep the real password');
    assert.strictEqual(stored.alert_webhook_url, realAlert, 'stored alert URL must keep the real password');
    assert.strictEqual(stored.max_retries, 7);
    const fresh = await post({ id: 'ep_a2_new', name: 'n', targetUrl: 'https://user:********@example.com/hook' });
    assert.strictEqual(fresh.status, 400, 'a masked URL with nothing stored to restore must be refused');
  } finally {
    await ha.close();
  }
});

test('A3: API-key-as-username and (on the public demo) query tokens are masked', async () => {
  const ha = await startHA({ demoMode: true, apiKey: 'k'.repeat(64) });
  try {
    ha.storage.createEndpoint({ id: 'ep_a3_user', name: 'u', targetUrl: 'https://sk_live_KEYASUSER@example.com/hook' });
    ha.storage.createEndpoint({ id: 'ep_a3_query', name: 'q', targetUrl: 'https://example.com/hook?token=sk_live_QUERYTOKEN' });
    const text = await (await fetch(`${ha.base}/api/endpoints`)).text();
    assert.ok(!text.includes('sk_live_KEYASUSER'), 'username-only credential leaked');
    assert.ok(!text.includes('sk_live_QUERYTOKEN'), 'query token leaked on the public demo');
  } finally {
    await ha.close();
  }
});

test('A4: WebSocket login throttle cannot be dodged by forging X-Forwarded-For', async () => {
  const orig = process.env.HOOKARMOR_TRUST_PROXY;
  process.env.HOOKARMOR_TRUST_PROXY = '1';
  const KEY = 'k'.repeat(64);
  const ha = await startHA({ apiKey: KEY });
  const attempt = (xff, token) => new Promise((resolve) => {
    const ws = new WebSocket(ha.base.replace('http', 'ws') + '/ws', { headers: { 'x-forwarded-for': xff } });
    ws.on('open', () => ws.send(JSON.stringify({ type: 'auth', token })));
    ws.on('message', () => { resolve('ok'); ws.close(); });
    ws.on('close', (code) => resolve(code));
    ws.on('error', () => resolve('error'));
  });
  try {
    const codes = [];
    // The proxy appends the real client (203.0.113.7); the first value is whatever the client typed
    for (let i = 0; i < 40; i++) codes.push(await attempt(`10.9.${i}.1, 203.0.113.7`, 'wrong'));
    assert.ok(codes.includes(4029), 'rotating the forged first value must not reset the throttle');
    // ...and forging somebody else's address must not lock that person out
    for (let i = 0; i < 35; i++) await attempt('198.51.100.5, 203.0.113.7', 'wrong');
    assert.strictEqual(await attempt('198.51.100.5', KEY), 'ok', 'the genuine client at the forged address must still get in');
  } finally {
    process.env.HOOKARMOR_TRUST_PROXY = orig || '';
    if (!orig) delete process.env.HOOKARMOR_TRUST_PROXY;
    await ha.close();
  }
});

test('A5: a captured Stripe webhook cannot be re-sent as GitHub on an unpinned endpoint', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_a5', name: 'a5', targetUrl: 'https://example.com/a', secret: 'whsec_shared_secret' });
    const body = JSON.stringify({ id: 'evt_old', type: 'invoice.paid' });
    const old = stripeSig('whsec_shared_secret', body, Math.floor(Date.now() / 1000) - 30 * 86400);
    const res = await fetch(`${ha.base}/in/ep_a5`, {
      method: 'POST',
      headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'guid-1', 'X-Hub-Signature-256': `sha256=${old.v1}` },
      body: `${old.t}.${body}`
    });
    assert.strictEqual(res.status, 400, 'stale Stripe signature must not verify under the GitHub scheme');
    assert.ok(!ha.storage.getEndpoint('ep_a5').provider, 'endpoint must not be pinned to the wrong provider');
    const fresh = stripeSig('whsec_shared_secret', body);
    const ok = await fetch(`${ha.base}/in/ep_a5`, { method: 'POST', headers: { 'Stripe-Signature': fresh.header }, body });
    assert.strictEqual(ok.status, 200, 'genuine Stripe traffic must still be accepted');
    // A GitHub endpoint (secret without the whsec_ prefix) is unaffected
    ha.storage.createEndpoint({ id: 'ep_a5_gh', name: 'gh', targetUrl: 'https://example.com/a', secret: 'plain-github-secret' });
    const sig = crypto.createHmac('sha256', 'plain-github-secret').update(body).digest('hex');
    const gh = await fetch(`${ha.base}/in/ep_a5_gh`, { method: 'POST', headers: { 'X-GitHub-Event': 'push', 'X-GitHub-Delivery': 'guid-2', 'X-Hub-Signature-256': `sha256=${sig}` }, body });
    assert.strictEqual(gh.status, 200);
  } finally {
    await ha.close();
  }
});

test('A6: an event interrupted before its first attempt is retried even when auto-retry is off', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_a6', name: 'a6', targetUrl: 'https://example.com/a', autoRetry: 0 });
    ha.storage.saveEvent({ id: 'evt_a6', endpointId: 'ep_a6', provider: 'generic', headers: {}, rawBody: '{}', status: 'replaying', claimedBy: 'inst_dead' });
    ha.storage.db.prepare("UPDATE events SET claimed_at = datetime('now','-120 seconds'), created_at = datetime('now','-120 seconds') WHERE id = 'evt_a6'").run();
    ha.storage.recoverInterruptedDeliveries(60);
    const due = ha.storage.getEventsDueForRetry(50).map((e) => e.id);
    assert.ok(due.includes('evt_a6'), 'recovered event must be picked up by the worker');
  } finally {
    await ha.close();
  }
});

test('A7: CLI backup refuses a path with no database instead of saving an empty one', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ha-backup-'));
  const { execFile } = require('child_process');
  const run = (args) => new Promise((resolve) => execFile(process.execPath, ['bin/hookarmor.js', 'backup', ...args], (err, stdout, stderr) => resolve({ code: err ? err.code : 0, out: stdout + stderr })));
  const missing = await run([path.join(dir, 'out.db'), '--db', path.join(dir, 'typo.db')]);
  assert.notStrictEqual(missing.code, 0, 'backup of a missing database must fail');
  assert.deepStrictEqual(fs.readdirSync(dir), [], 'no database files may be created');
  const src = new Storage(path.join(dir, 'real.db'));
  src.createEndpoint({ id: 'ep_a7', name: 'a7', targetUrl: 'https://example.com/a' });
  src.saveEvent({ id: 'evt_a7', endpointId: 'ep_a7', provider: 'generic', headers: {}, rawBody: '{}', status: 'delivered' });
  src.close();
  const ok = await run([path.join(dir, 'copy.db'), '--db', path.join(dir, 'real.db')]);
  assert.strictEqual(ok.code, 0, ok.out);
  assert.ok(ok.out.includes('1 events'), ok.out);
  const copy = new Storage(path.join(dir, 'copy.db'));
  assert.ok(copy.getEvent('evt_a7'));
  copy.close();
});

// ---- Third audit pass (v1.4.5 review) ----

test('C1: a previous process on this host that no longer exists is recovered at startup, not a minute later', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ha-c1-'));
  const dbPath = path.join(dir, 'h.db');
  const { spawnSync } = require('child_process');
  const gone = spawnSync(process.execPath, ['-e', '']).pid; // a pid that has already exited
  const seed = new Storage(dbPath);
  seed.createEndpoint({ id: 'ep_c1', name: 'c1', targetUrl: 'https://example.com/a' });
  seed.registerInstance({ id: 'inst_killed', hostname: os.hostname(), pid: gone });   // heartbeat = now
  seed.registerInstance({ id: 'inst_elsewhere', hostname: 'some-other-host', pid: gone });
  seed.saveEvent({ id: 'evt_c1_local', endpointId: 'ep_c1', provider: 'generic', headers: {}, rawBody: '{}', status: 'replaying', claimedBy: 'inst_killed' });
  seed.saveEvent({ id: 'evt_c1_remote', endpointId: 'ep_c1', provider: 'generic', headers: {}, rawBody: '{}', status: 'replaying', claimedBy: 'inst_elsewhere' });
  seed.close();
  const ha = await startHA({ dbPath });
  try {
    assert.strictEqual(ha.storage.getEvent('evt_c1_local').status, 'pending', 'event of the dead local process must be re-queued on start');
    assert.strictEqual(ha.storage.getEvent('evt_c1_remote').status, 'replaying', 'a fresh heartbeat from another host must still be respected');
  } finally {
    await ha.close();
  }
});

test('C2: endpoints left on the old hard-coded 5 attempts are upgraded once; chosen values are kept', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ha-c2-'));
  const dbPath = path.join(dir, 'h.db');
  const old = new Storage(dbPath);
  old.createEndpoint({ id: 'ep_c2_old', name: 'old', targetUrl: 'https://example.com/a', maxRetries: 5 });
  old.createEndpoint({ id: 'ep_c2_three', name: 'three', targetUrl: 'https://example.com/a', maxRetries: 3 });
  old.db.pragma('user_version = 0'); // as written by 1.4.5 and earlier
  old.close();
  const upgraded = new Storage(dbPath);
  assert.strictEqual(upgraded.getEndpoint('ep_c2_old').max_retries, Storage.DEFAULT_MAX_RETRIES);
  assert.strictEqual(upgraded.getEndpoint('ep_c2_three').max_retries, 3);
  upgraded.createEndpoint({ id: 'ep_c2_five', name: 'five', targetUrl: 'https://example.com/a', maxRetries: 5 });
  upgraded.close();
  const again = new Storage(dbPath);
  assert.strictEqual(again.getEndpoint('ep_c2_five').max_retries, 5, 'a 5 chosen after the upgrade must be kept');
  again.close();
});

test('C3: failed-event retention is off by default and only removes events with no retry left', async () => {
  const ha = await startHA();
  try {
    ha.storage.createEndpoint({ id: 'ep_c3', name: 'c3', targetUrl: 'https://example.com/a' });
    const save = (id, status) => ha.storage.saveEvent({ id, endpointId: 'ep_c3', provider: 'generic', headers: {}, rawBody: '{}', status });
    save('evt_c3_dead', 'failed'); save('evt_c3_retrying', 'failed'); save('evt_c3_recent', 'failed'); save('evt_c3_pending', 'pending');
    ha.storage.db.prepare("UPDATE events SET updated_at = datetime('now','-100 days'), created_at = datetime('now','-100 days') WHERE id IN ('evt_c3_dead','evt_c3_retrying','evt_c3_pending')").run();
    ha.storage.db.prepare("UPDATE events SET next_retry_at = datetime('now','+1 hour') WHERE id = 'evt_c3_retrying'").run();
    assert.strictEqual(ha.worker.failedRetentionDays, 0, 'must be opt-in');
    assert.strictEqual(ha.storage.pruneFailedEvents(0), 0);
    assert.strictEqual(ha.storage.pruneFailedEvents(90), 1);
    assert.ok(!ha.storage.getEvent('evt_c3_dead'), 'exhausted event past retention must be removed');
    for (const id of ['evt_c3_retrying', 'evt_c3_recent', 'evt_c3_pending']) assert.ok(ha.storage.getEvent(id), `${id} must be kept`);
  } finally {
    await ha.close();
  }
});

test('C4: API responses are not cacheable', async () => {
  const ha = await startHA();
  try {
    const res = await fetch(`${ha.base}/api/stats`);
    assert.strictEqual(res.headers.get('cache-control'), 'no-store');
  } finally {
    await ha.close();
  }
});

// ---- Fourth audit pass (v1.4.6 hardening & website cleanup) ----

test('D1: replay-all accepts 4500 event IDs (>100KB JSON) without HTTP 413', async () => {
  const ha = await startHA();
  try {
    const ids = Array.from({ length: 4500 }, (_, i) => `evt_1795000000000_${String(i).padStart(12, '0')}`);
    assert.ok(Buffer.byteLength(JSON.stringify({ ids })) > 100 * 1024, 'payload must exceed 100KB default limit');
    const res = await fetch(`${ha.base}/api/events/replay-all`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ ids })
    });
    assert.strictEqual(res.status, 200);
    const data = await res.json();
    assert.strictEqual(data.replayedCount, 0);
  } finally {
    await ha.close();
  }
});

test('D2: masked customHeaders are restored on update, unknown masks refused, and secret/token headers masked', async () => {
  const ha = await startHA();
  const post = (body) => fetch(`${ha.base}/api/endpoints`, { method: 'POST', headers: JSON_HEADERS, body: JSON.stringify(body) });
  try {
    const create = await post({
      id: 'ep_d2',
      name: 'd2',
      targetUrl: 'https://example.com/hook',
      customHeaders: {
        'Authorization': 'Bearer real-secret-token',
        'X-Webhook-Secret': 'wh_internal_sec',
        'X-Custom-Tag': 'ok-value'
      }
    });
    assert.strictEqual(create.status, 200);
    const shown = await (await fetch(`${ha.base}/api/endpoints/ep_d2`)).json();
    assert.strictEqual(shown.custom_headers['Authorization'], '••••••••');
    assert.strictEqual(shown.custom_headers['X-Webhook-Secret'], '••••••••');
    assert.strictEqual(shown.custom_headers['X-Custom-Tag'], 'ok-value');

    // Submitting returned masked custom_headers back preserves stored secrets
    const update = await post({
      id: 'ep_d2',
      targetUrl: 'https://example.com/hook2',
      customHeaders: shown.custom_headers
    });
    assert.strictEqual(update.status, 200);
    const stored = ha.storage.getEndpoint('ep_d2');
    assert.strictEqual(stored.custom_headers['Authorization'], 'Bearer real-secret-token');
    assert.strictEqual(stored.custom_headers['X-Webhook-Secret'], 'wh_internal_sec');

    // Submitting placeholder for a header that does not exist in storage is refused
    const forgedMask = await post({
      id: 'ep_d2_new',
      name: 'new',
      targetUrl: 'https://example.com/hook',
      customHeaders: { 'Authorization': '••••••••' }
    });
    assert.strictEqual(forgedMask.status, 400);
  } finally {
    await ha.close();
  }
});

test('D3: netguard blocks deprecated IPv4-compatible, local NAT64, and 6to4 SSRF addresses', async () => {
  const { classifyIp, checkUrl } = require('../src/netguard');
  assert.strictEqual(classifyIp('::169.254.169.254'), 'metadata');
  assert.strictEqual(classifyIp('::127.0.0.1'), 'private');
  assert.strictEqual(classifyIp('64:ff9b:1::127.0.0.1'), 'private');
  assert.strictEqual(classifyIp('2002:a9fe:a9fe::1'), 'metadata');
  assert.strictEqual(classifyIp('2002:7f00:1::1'), 'private');
  assert.strictEqual(checkUrl('http://[::169.254.169.254]/latest', false).ok, false);
  assert.strictEqual(checkUrl('http://[2002:a9fe:a9fe::1]/latest', false).ok, false);
  assert.strictEqual(checkUrl('http://[2002:7f00:1::1]/admin', true).ok, false);
});

test('IPv6 cloud metadata addresses are blocked even when strict SSRF mode is off', async () => {
  const { classifyIp, checkUrl, isBlockedIp } = require('../src/netguard');
  // AWS IMDS and GCP metadata IPv6 endpoints live inside fc00::/7 (unique local),
  // so they must not fall through to the 'private' classification that
  // non-strict mode deliberately allows for same-network delivery targets.
  for (const ip of ['fd00:ec2::254', 'fd20:ce::254']) {
    assert.strictEqual(classifyIp(ip), 'metadata', `${ip} must classify as metadata`);
    assert.strictEqual(isBlockedIp(ip, false), true, `${ip} must be blocked without strict mode`);
    assert.strictEqual(checkUrl(`http://[${ip}]/latest/meta-data/`, false).ok, false);
  }
  assert.strictEqual(checkUrl('http://metadata.goog/computeMetadata/v1/', false).ok, false);
  // Ordinary unique-local targets stay allowed in non-strict mode.
  assert.strictEqual(classifyIp('fd00::1'), 'private');
  assert.strictEqual(checkUrl('http://[fd00::1]/hook', false).ok, true);
});

test('D4: Stripe and Svix signature verification reject non-digit timestamps', async () => {
  const Dispatcher = require('../src/dispatcher');
  const body = JSON.stringify({ id: 'evt_d4' });
  const good = stripeSig('whsec_d4', body);
  const badStripe = Dispatcher.verifyIngressSignature('stripe', body, { 'stripe-signature': `t=${good.t}abc,v1=${good.v1}` }, 'whsec_d4');
  assert.strictEqual(badStripe.valid, false);
  const badSvix = Dispatcher.verifyIngressSignature('clerk/svix', body, {
    'svix-id': 'msg_1',
    'svix-timestamp': `${good.t}xyz`,
    'svix-signature': 'v1,dummy'
  }, 'whsec_d4');
  assert.strictEqual(badSvix.valid, false);
});

test('D5: public HTML pages do not depend on external Google Fonts blocked by CSP', async () => {
  const pubDir = path.join(__dirname, '..', 'src', 'public');
  const htmlFiles = [
    path.join(pubDir, 'landing.html'),
    path.join(pubDir, 'index.html'),
    ...fs.readdirSync(path.join(pubDir, 'blog')).filter((f) => f.endsWith('.html')).map((f) => path.join(pubDir, 'blog', f))
  ];
  for (const file of htmlFiles) {
    const html = fs.readFileSync(file, 'utf8');
    assert.ok(!html.includes('fonts.googleapis.com') && !html.includes('fonts.gstatic.com'), `${path.basename(file)} must not reference external Google Fonts blocked by CSP`);
  }
});

(async () => {
  let failed = 0;
  for (const c of cases) {
    try {
      await c.fn();
      console.log(`  PASS  ${c.name}`);
    } catch (err) {
      failed++;
      console.log(`  FAIL  ${c.name}\n        ${err.stack || err.message}`);
    }
  }
  console.log(`\n${cases.length - failed}/${cases.length} regression checks passed`);
  process.exit(failed ? 1 : 0);
})();
