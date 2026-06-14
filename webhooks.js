// Unbound Connect webhook receiver.
//
// Unbound POSTs HMAC-signed, PII-free grant-lifecycle events to
// POST /webhooks/unbound. This module verifies the signature over the RAW
// request body (re-serialization would change the bytes and break the MAC),
// rejects stale timestamps to bound replay, dedups on the stable event id, and
// returns 2xx only after the event has been durably accepted. Unknown event
// types are accepted and ignored (forward-compatible).
//
// The signing recipe matches the contract in
// https://docs.unbound.tools/guides/connect-webhooks/:
//   X-Signature: sha256=hex(HMAC-SHA256(secret, rawBody || X-Timestamp))
//   X-Timestamp: <unix-seconds>
//   X-Unbound-Event-Id: <uuid>   (dedup key)
//
// The signing secret is the per-endpoint token minted by
// `lifedb admin customer webhook register`; set it as UNBOUND_WEBHOOK_SECRET.

import { createHmac, timingSafeEqual } from 'node:crypto'

import express from 'express'

// Reject deliveries whose timestamp is more than this far from now (past OR
// future), bounding replay. Matches the 5-minute window the consumer guide
// recommends.
const FRESHNESS_WINDOW_SECONDS = 5 * 60

// ─── SWAP THIS FOR YOUR DATASTORE ──────────────────────────────────────────
// In-memory dedup set of processed event ids. At-least-once delivery means the
// same event can arrive more than once; a repeat is a no-op. This set is
// PER-PROCESS and DROPS ON RESTART, and it GROWS UNBOUNDED in a long-lived
// process (every distinct event id is retained forever) — like the tokenStore
// TTL disclaimer, this is a demo shortcut. For production, persist processed
// event ids (and your derived state) in your own datastore with appropriate
// retention so dedup survives restarts and spans multiple instances. Return 2xx
// only once the event is durably recorded.
// ───────────────────────────────────────────────────────────────────────────
const seenEventIds = new Set()

// timingSafeEqualHex compares two hex strings in constant time, returning false
// (never throwing) on any length mismatch so a malformed signature is just a
// rejection, not a 500. Note: Buffer.from(x, 'hex') does NOT throw on invalid
// hex — it stops at the first non-hex pair and returns the bytes decoded so far —
// so a tampered/odd-length signature simply yields a shorter buffer that fails
// the length check below. The provided hex (a) is decoded from the request; the
// expected hex (b) is our own freshly computed digest, so b is always valid hex.
function timingSafeEqualHex(aHex, bHex) {
  const a = Buffer.from(aHex, 'hex')
  const b = Buffer.from(bHex, 'hex')
  if (a.length === 0 || a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

// verifySignature recomputes the MAC over (rawBody || timestamp) and compares it
// in constant time against the sha256=-stripped X-Signature header.
function verifySignature(secret, rawBody, sigHeader, tsHeader) {
  if (typeof sigHeader !== 'string' || typeof tsHeader !== 'string') return false
  const provided = sigHeader.startsWith('sha256=') ? sigHeader.slice('sha256='.length) : sigHeader
  const mac = createHmac('sha256', secret)
  mac.update(rawBody)
  mac.update(tsHeader)
  return timingSafeEqualHex(provided, mac.digest('hex'))
}

// freshTimestamp reports whether tsHeader (decimal unix seconds) is within the
// freshness window of now.
function freshTimestamp(tsHeader, nowSeconds) {
  const ts = Number.parseInt(tsHeader, 10)
  if (!Number.isFinite(ts)) return false
  return Math.abs(nowSeconds - ts) <= FRESHNESS_WINDOW_SECONDS
}

// processEvent is the seam where you act on an accepted, verified, deduped event.
// Replace the console.log with your own durable handling (enqueue a job, update a
// projection, etc.). It MUST complete (or durably enqueue) before the handler
// returns 2xx — the 2xx is the at-least-once acknowledgement. Unknown event
// types are accepted upstream and reach here too; ignore the ones you don't
// recognize rather than rejecting (the vocabulary only grows within a major
// version).
function processEvent(event) {
  // Demo seam: a real backend would resolve event.end_user_id against its own
  // records and update durable state. We only log the type/source — never any
  // payload field that could carry data (the envelope is PII-free, but keep the
  // habit of not dumping whole bodies to logs).
  console.log(`[connect] webhook accepted: type=${event.type} source=${event.source ?? ''}`)
}

// makeHandleWebhook builds the POST /webhooks/unbound handler, capturing the
// signing secret ONCE at wiring time rather than reading process.env per request.
// req.body is the RAW Buffer (registered with express.raw before express.json, so
// the MAC verifies over the exact received bytes).
function makeHandleWebhook(secret) {
  return function handleWebhook(req, res) {
    if (!secret) {
      // Misconfiguration, not a client error: we cannot verify anything. Don't
      // log the secret (there is none) — just flag the misconfiguration.
      console.error('[connect] UNBOUND_WEBHOOK_SECRET not set — rejecting webhook')
      res.status(503).json({ error: 'webhook_not_configured' })
      return
    }

    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from('')
    const sigHeader = req.get('X-Signature')
    const tsHeader = req.get('X-Timestamp')

    if (!freshTimestamp(tsHeader, Math.floor(Date.now() / 1000))) {
      res.status(401).json({ error: 'stale_timestamp' })
      return
    }
    if (!verifySignature(secret, rawBody, sigHeader, tsHeader)) {
      res.status(401).json({ error: 'bad_signature' })
      return
    }

    // Dedup before parsing the body: the event id is also sent as a header.
    const headerEventId = req.get('X-Unbound-Event-Id')
    if (headerEventId && seenEventIds.has(headerEventId)) {
      // Already processed — at-least-once delivery, treat the repeat as a no-op.
      res.status(200).json({ ok: true, deduped: true })
      return
    }

    let event
    try {
      event = JSON.parse(rawBody.toString('utf8'))
    } catch {
      // Malformed JSON is genuinely unprocessable: a 4xx stops redelivery (a
      // retry would re-send the same bad bytes).
      res.status(400).json({ error: 'invalid_json' })
      return
    }

    const eventId = headerEventId || event.event_id
    if (eventId && seenEventIds.has(eventId)) {
      res.status(200).json({ ok: true, deduped: true })
      return
    }

    // Durably accept BEFORE returning 2xx. Here that means recording the event id
    // (so a retry is deduped) and handing the event to processEvent. Swap both
    // for your datastore in production.
    if (eventId) seenEventIds.add(eventId)
    processEvent(event)

    res.status(200).json({ ok: true })
  }
}

// registerWebhookRoutes wires the receiver. The signing secret is read ONCE here
// (not per request) — a starter kit should not silently hot-swap its secret
// mid-process. The raw-body parser is scoped to the webhook route ONLY and
// registered here; index.js MUST call this BEFORE app.use(express.json()) so the
// JSON parser does not consume the body first.
export function registerWebhookRoutes(app) {
  const handleWebhook = makeHandleWebhook(process.env.UNBOUND_WEBHOOK_SECRET || '')
  app.post('/webhooks/unbound', express.raw({ type: '*/*', limit: '64kb' }), handleWebhook)
}

// Exported for unit tests.
export const __test__ = {
  verifySignature,
  freshTimestamp,
  timingSafeEqualHex,
  makeHandleWebhook,
  seenEventIds,
}
