// Unit + integration tests for the Unbound Connect webhook receiver.
//
// These guard the security-critical bits: the HMAC must verify over
// (rawBody || timestamp) exactly as the LifeDB dispatcher signs, a tampered body
// or wrong secret must fail, stale timestamps must be rejected, the constant-time
// compare must never throw on malformed input, repeats must dedup, and unknown
// event types must be accepted (forward-compatible). node:test + node:assert
// only — no new dependencies.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'

import express from 'express'

import { __test__, registerWebhookRoutes } from './webhooks.js'

const { verifySignature, freshTimestamp, timingSafeEqualHex, seenEventIds } = __test__

const SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'

// sign mirrors the LifeDB dispatcher: hex(HMAC-SHA256(secret, body || ts)).
function sign(secret, body, ts) {
  const mac = createHmac('sha256', secret)
  mac.update(body)
  mac.update(ts)
  return `sha256=${mac.digest('hex')}`
}

test('verifySignature: accepts a correctly signed payload', () => {
  const body = Buffer.from('{"type":"grant.activated"}')
  const ts = '1700000000'
  assert.equal(verifySignature(SECRET, body, sign(SECRET, body, ts), ts), true)
})

test('verifySignature: rejects a tampered body', () => {
  const body = Buffer.from('{"type":"grant.activated"}')
  const ts = '1700000000'
  const sig = sign(SECRET, body, ts)
  const tampered = Buffer.from('{"type":"grant.revoked"}')
  assert.equal(verifySignature(SECRET, tampered, sig, ts), false)
})

test('verifySignature: rejects a wrong secret', () => {
  const body = Buffer.from('{"x":1}')
  const ts = '1700000000'
  const sig = sign(SECRET, body, ts)
  assert.equal(verifySignature('wrong-secret-also-64-chars-long-wrong-secret-also-64-chars', body, sig, ts), false)
})

test('verifySignature: tolerates a missing sha256= prefix', () => {
  const body = Buffer.from('{}')
  const ts = '1700000000'
  const withPrefix = sign(SECRET, body, ts)
  const bare = withPrefix.slice('sha256='.length)
  assert.equal(verifySignature(SECRET, body, bare, ts), true)
})

test('verifySignature: returns false (never throws) on malformed signature', () => {
  const body = Buffer.from('{}')
  assert.equal(verifySignature(SECRET, body, 'sha256=not-hex!!', '1700000000'), false)
  assert.equal(verifySignature(SECRET, body, undefined, '1700000000'), false)
})

test('freshTimestamp: accepts now, rejects stale and future', () => {
  const now = 1700000000
  assert.equal(freshTimestamp(String(now), now), true)
  assert.equal(freshTimestamp(String(now - 299), now), true)
  assert.equal(freshTimestamp(String(now - 301), now), false, 'older than 5min rejected')
  assert.equal(freshTimestamp(String(now + 301), now), false, 'future-dated rejected')
  assert.equal(freshTimestamp('not-a-number', now), false)
})

test('timingSafeEqualHex: false on length mismatch and bad hex', () => {
  assert.equal(timingSafeEqualHex('abcd', 'abcdef'), false)
  assert.equal(timingSafeEqualHex('', ''), false)
  assert.equal(timingSafeEqualHex('zz', 'zz'), false)
  assert.equal(timingSafeEqualHex('abcd', 'abcd'), true)
})

// --- handleWebhook route integration tests ---
//
// These start a real express app via registerWebhookRoutes — exercising the
// raw-body parser ordering (express.raw scoped to the route, registered before
// any express.json) and the full accept/reject state machine of the handler.

// startServer boots an app with ONLY the webhook routes plus a downstream
// express.json() to prove the raw parser claims the webhook body first. Returns
// { base, close }.
async function startServer() {
  const app = express()
  registerWebhookRoutes(app)
  // Registered AFTER the webhook routes, exactly as index.js does — if the raw
  // parser were not scoped/first, this would consume the body and break the MAC.
  app.use(express.json())
  const server = await new Promise((resolve) => {
    const s = app.listen(0, () => resolve(s))
  })
  const { port } = server.address()
  return {
    base: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  }
}

function postWebhook(base, body, { sig, ts, eventId } = {}) {
  // Connection: close so the server's keep-alive socket frees immediately and
  // server.close() in the test teardown resolves without waiting out the idle
  // timeout.
  const headers = { 'Content-Type': 'application/json', Connection: 'close' }
  if (sig !== undefined) headers['X-Signature'] = sig
  if (ts !== undefined) headers['X-Timestamp'] = ts
  if (eventId !== undefined) headers['X-Unbound-Event-Id'] = eventId
  return fetch(`${base}/webhooks/unbound`, { method: 'POST', headers, body })
}

// signed builds a valid (body, ts, sig) triple for the configured secret.
function signed(body, ts = String(Math.floor(Date.now() / 1000))) {
  return { body, ts, sig: sign(SECRET, body, ts) }
}

// configureSecret sets UNBOUND_WEBHOOK_SECRET for one test and restores the prior
// value (or absence) on teardown, so the env mutation is symmetric and never
// leaks into the next test. Pass null to simulate an unconfigured receiver.
function configureSecret(t, value) {
  const prior = process.env.UNBOUND_WEBHOOK_SECRET
  if (value === null) delete process.env.UNBOUND_WEBHOOK_SECRET
  else process.env.UNBOUND_WEBHOOK_SECRET = value
  t.after(() => {
    if (prior === undefined) delete process.env.UNBOUND_WEBHOOK_SECRET
    else process.env.UNBOUND_WEBHOOK_SECRET = prior
  })
}

test('handleWebhook: accepts a valid signature (raw-body verified)', async (t) => {
  configureSecret(t, SECRET)
  seenEventIds.clear()
  const { base, close } = await startServer()
  t.after(close)

  const event = { type: 'grant.activated', source: 'imessage', end_user_id: 'opaque-user-1', occurred_at: '2026-06-10T00:00:00Z' }
  const { body, ts, sig } = signed(JSON.stringify(event))
  const eventId = randomUUID()

  const res = await postWebhook(base, body, { sig, ts, eventId })
  assert.equal(res.status, 200)
  // The raw-body parser ran first, so the MAC verified over the exact bytes.
  assert.equal((await res.json()).ok, true)
})

test('handleWebhook: accepts an unknown event type (forward-compatible)', async (t) => {
  configureSecret(t, SECRET)
  seenEventIds.clear()
  const { base, close } = await startServer()
  t.after(close)

  // A type the kit has never heard of must still be accepted (2xx) and ignored.
  const event = JSON.stringify({ type: 'grant.future_event_type', source: 'gmail', end_user_id: 'u' })
  const { body, ts, sig } = signed(event)
  const res = await postWebhook(base, body, { sig, ts, eventId: randomUUID() })
  assert.equal(res.status, 200)
  assert.equal((await res.json()).ok, true)
})

test('handleWebhook: rejects a bad signature with 401', async (t) => {
  configureSecret(t, SECRET)
  seenEventIds.clear()
  const { base, close } = await startServer()
  t.after(close)

  const event = JSON.stringify({ type: 'grant.activated', source: 'imessage', end_user_id: 'u' })
  const ts = String(Math.floor(Date.now() / 1000))
  const res = await postWebhook(base, event, { sig: 'sha256=deadbeef', ts, eventId: randomUUID() })
  assert.equal(res.status, 401)
  assert.deepEqual((await res.json()).error, 'bad_signature')
})

test('handleWebhook: rejects a missing X-Signature header with 401', async (t) => {
  configureSecret(t, SECRET)
  seenEventIds.clear()
  const { base, close } = await startServer()
  t.after(close)

  const event = JSON.stringify({ type: 'grant.activated', source: 'imessage', end_user_id: 'u' })
  const ts = String(Math.floor(Date.now() / 1000))
  // No sig header at all (distinct code path from a present-but-wrong value):
  // verifySignature sees a non-string header and returns false → 401.
  const res = await postWebhook(base, event, { ts, eventId: randomUUID() })
  assert.equal(res.status, 401)
  assert.deepEqual((await res.json()).error, 'bad_signature')
})

test('handleWebhook: rejects a stale timestamp with 401 before checking signature', async (t) => {
  configureSecret(t, SECRET)
  seenEventIds.clear()
  const { base, close } = await startServer()
  t.after(close)

  const event = JSON.stringify({ type: 'grant.activated', source: 'imessage', end_user_id: 'u' })
  const staleTs = String(Math.floor(Date.now() / 1000) - 3600) // 1h old
  // A correctly-signed-but-stale delivery is still rejected as stale.
  const res = await postWebhook(base, event, { sig: sign(SECRET, event, staleTs), ts: staleTs, eventId: randomUUID() })
  assert.equal(res.status, 401)
  assert.deepEqual((await res.json()).error, 'stale_timestamp')
})

test('handleWebhook: rejects a future-dated timestamp with 401', async (t) => {
  configureSecret(t, SECRET)
  seenEventIds.clear()
  const { base, close } = await startServer()
  t.after(close)

  const event = JSON.stringify({ type: 'grant.activated', source: 'imessage', end_user_id: 'u' })
  const futureTs = String(Math.floor(Date.now() / 1000) + 3600) // 1h ahead
  // A correctly-signed-but-future-dated delivery is rejected as stale too: the
  // freshness window bounds replay in both directions.
  const res = await postWebhook(base, event, { sig: sign(SECRET, event, futureTs), ts: futureTs, eventId: randomUUID() })
  assert.equal(res.status, 401)
  assert.deepEqual((await res.json()).error, 'stale_timestamp')
})

test('handleWebhook: dedups on X-Unbound-Event-Id', async (t) => {
  configureSecret(t, SECRET)
  seenEventIds.clear()
  const { base, close } = await startServer()
  t.after(close)

  const event = JSON.stringify({ type: 'grant.activated', source: 'imessage', end_user_id: 'u' })
  const { ts, sig } = signed(event)
  const eventId = randomUUID()

  const first = await postWebhook(base, event, { sig, ts, eventId })
  assert.equal(first.status, 200)
  assert.equal((await first.json()).deduped, undefined)

  // Re-deliver the SAME event id (at-least-once) → no-op, flagged deduped.
  const { ts: ts2, sig: sig2 } = signed(event)
  const second = await postWebhook(base, event, { sig: sig2, ts: ts2, eventId })
  assert.equal(second.status, 200)
  assert.equal((await second.json()).deduped, true)
})

test('handleWebhook: 503 when the secret is not configured', async (t) => {
  configureSecret(t, null)
  seenEventIds.clear()
  const { base, close } = await startServer()
  t.after(close)

  const res = await postWebhook(base, '{}', { sig: 'x', ts: '0', eventId: randomUUID() })
  assert.equal(res.status, 503)
})
