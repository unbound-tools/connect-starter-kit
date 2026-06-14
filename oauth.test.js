// Route tests for the Connect handshake.
//
// Boots an Express app with ONLY the Connect routes (plus the same JSON + cookie
// middleware index.js installs) and exercises the BFF surface end-to-end:
//   - POST /api/connect/session mints a token and stores a per-session state nonce;
//   - POST /api/oauth/exchange rejects a state mismatch (400) and never calls the
//     token endpoint on mismatch;
//   - a matching state exchanges the code, stores the token, and rotates the
//     session id (anti session-fixation);
//   - GET /api/connection degrades gracefully when LifeDB is unreachable;
//   - secrets (the client secret and the cct_ token) NEVER appear in any /api/*
//     response.
//
// node:test + node:assert + express only — no new dependencies. The LifeDB HTTP
// calls are mocked by replacing global.fetch; the test client's own /api/*
// requests pass through to the real server.

import { test } from 'node:test'
import assert from 'node:assert/strict'

import express from 'express'

const CLIENT_ID = 'example-client-id'
const CLIENT_SECRET = 'example-client-secret'
const SESSION_COOKIE = 'ubc_sid'

// withFetch swaps global.fetch for a stub that intercepts ONLY the LifeDB calls
// (paths NOT under /api/). The test client's requests to the express server hit
// the real fetch so the routes actually run. Every intercepted call is recorded.
async function withFetch(stub, fn) {
  const original = globalThis.fetch
  const calls = []
  globalThis.fetch = async (url, opts) => {
    if (new URL(String(url)).pathname.startsWith('/api/')) {
      return original(url, opts)
    }
    calls.push({ url, opts })
    return stub(url, opts)
  }
  try {
    return await fn(calls)
  } finally {
    globalThis.fetch = original
  }
}

function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  }
}

// registerOAuthRoutes reads OAUTH_CLIENT_ID/SECRET at import time, so set them
// before importing oauth.js. A dynamic import inside startServer keeps that
// ordering explicit.
async function startServer() {
  process.env.OAUTH_CLIENT_ID = CLIENT_ID
  process.env.OAUTH_CLIENT_SECRET = CLIENT_SECRET
  process.env.OAUTH_REDIRECT_URI = 'http://localhost:8787/api/oauth/exchange'
  const { registerOAuthRoutes } = await import('./oauth.js')

  const app = express()
  app.use(express.json())
  // Minimal cookie reader, mirroring index.js — including the malformed
  // percent-encoding guard, so the test harness exercises the same parser a
  // customer copying this file would run (no unguarded variant slips through).
  app.use((req, _res, next) => {
    const header = req.headers.cookie
    const cookies = {}
    if (header) {
      for (const part of header.split(';')) {
        const idx = part.indexOf('=')
        if (idx < 0) continue
        const name = part.slice(0, idx).trim()
        if (!name) continue
        const raw = part.slice(idx + 1).trim()
        try {
          cookies[name] = decodeURIComponent(raw)
        } catch {
          cookies[name] = raw
        }
      }
    }
    req.cookies = cookies
    next()
  })
  registerOAuthRoutes(app)

  const server = await new Promise((resolve) => {
    const s = app.listen(0, () => resolve(s))
  })
  const { port } = server.address()
  return {
    base: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  }
}

// Extract the session-cookie value a response Set-Cookie established.
function sidFromSetCookie(res) {
  const sc = res.headers.get('set-cookie') || ''
  const m = sc.match(new RegExp(`${SESSION_COOKIE}=([^;]+)`))
  return m ? m[1] : null
}

test('POST /api/connect/session mints a token and stores per-session state', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  await withFetch(
    () => jsonResponse(200, { connect_token: 'cnt_route' }),
    async (calls) => {
      const res = await fetch(`${base}/api/connect/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Connection: 'close' },
        body: JSON.stringify({ mode: 'connect', sources: ['gmail', 'google_calendar', 'imessage'] }),
      })
      assert.equal(res.status, 200)
      const data = await res.json()
      assert.equal(data.connect_token, 'cnt_route')
      // A session cookie was minted and the BFF forwarded explicit sources + a
      // state nonce + the registered redirect_uri to LifeDB.
      assert.ok(sidFromSetCookie(res))
      const body = JSON.parse(calls[0].opts.body)
      assert.deepEqual(body.sources, ['gmail', 'google_calendar', 'imessage'])
      assert.equal(body.redirect_uri, 'http://localhost:8787/api/oauth/exchange')
      assert.equal(typeof body.state, 'string')
      assert.ok(body.state.length > 0)
    },
  )
})

test('POST /api/oauth/exchange: rejects a state mismatch with 400', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  // Mint a session so a pending state exists for this cookie.
  let sid
  await withFetch(
    (url) => {
      if (String(url).endsWith('/connect/sessions')) {
        return jsonResponse(200, { connect_token: 'cnt_x' })
      }
      throw new Error('unexpected fetch')
    },
    async () => {
      const res = await fetch(`${base}/api/connect/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Connection: 'close' },
        body: JSON.stringify({ mode: 'connect' }),
      })
      sid = sidFromSetCookie(res)
    },
  )
  assert.ok(sid)

  // A wrong state must be rejected before any token exchange happens.
  await withFetch(
    () => {
      throw new Error('exchangeCode must not be called on a state mismatch')
    },
    async () => {
      const res = await fetch(`${base}/api/oauth/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
        body: JSON.stringify({ code: 'auth_code', state: 'WRONG-state' }),
      })
      assert.equal(res.status, 400)
      const data = await res.json()
      assert.equal(data.connected, false)
      assert.equal(data.error, 'state_mismatch')
    },
  )
})

test('POST /api/oauth/exchange: a matching state exchanges the code and rotates the session', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  let sid
  let realState
  await withFetch(
    (url, opts) => {
      realState = JSON.parse(opts.body).state
      return jsonResponse(200, { connect_token: 'cnt_y' })
    },
    async () => {
      const res = await fetch(`${base}/api/connect/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Connection: 'close' },
        body: JSON.stringify({ mode: 'connect' }),
      })
      sid = sidFromSetCookie(res)
    },
  )

  await withFetch(
    (url) => {
      assert.match(String(url), /\/oauth\/token$/)
      return jsonResponse(200, { access_token: 'cct_example', end_user_id: 'starter-kit-user' })
    },
    async () => {
      const res = await fetch(`${base}/api/oauth/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
        body: JSON.stringify({ code: 'auth_code', state: realState }),
      })
      assert.equal(res.status, 200)
      const data = await res.json()
      assert.equal(data.connected, true)
      // Anti session-fixation: a fresh, different session id is bound on success.
      const newSid = sidFromSetCookie(res)
      assert.ok(newSid)
      assert.notEqual(newSid, sid)
    },
  )
})

test('GET /api/connection: degrades gracefully when LifeDB is unreachable', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  // Connect first so a token is stored for this session.
  let sid
  let realState
  await withFetch(
    (url, opts) => {
      realState = JSON.parse(opts.body).state
      return jsonResponse(200, { connect_token: 'cnt_z' })
    },
    async () => {
      const res = await fetch(`${base}/api/connect/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Connection: 'close' },
        body: JSON.stringify({ mode: 'connect' }),
      })
      sid = sidFromSetCookie(res)
    },
  )
  await withFetch(
    () => jsonResponse(200, { access_token: 'cct_example', end_user_id: 'starter-kit-user' }),
    async () => {
      const res = await fetch(`${base}/api/oauth/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
        body: JSON.stringify({ code: 'auth_code', state: realState }),
      })
      sid = sidFromSetCookie(res) // rotated id holds the token
    },
  )

  // Now the viewer fetch fails — the route must not crash; it reports a 502 with
  // a graceful envelope rather than throwing.
  await withFetch(
    () => { throw new Error('ECONNREFUSED') },
    async () => {
      const res = await fetch(`${base}/api/connection`, {
        headers: { Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
      })
      assert.equal(res.status, 502)
      const data = await res.json()
      assert.equal(data.connected, true)
      assert.equal(data.error, 'lifedb_unreachable')
      assert.deepEqual(data.grants, [])
    },
  )
})

// Negative criterion: secrets must NEVER reach the browser. Drive the full
// handshake and viewer fetch, capture every /api/* response body + headers, and
// assert neither the OAuth client secret nor the cct_ token appears anywhere.
test('secrets never appear in any /api/* response (client secret, cct_ token)', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  const responses = []
  const capture = async (res) => {
    // Capture EVERY response header (not just Set-Cookie) plus the body, so the
    // negative criterion covers any header a secret could accidentally ride on.
    const headers = [...res.headers.entries()].map(([k, v]) => `${k}: ${v}`).join('\n')
    const text = await res.text()
    responses.push({ headers, text })
    return text
  }

  // 1. mint a session
  let sid
  let realState
  await withFetch(
    (url, opts) => {
      realState = JSON.parse(opts.body).state
      return jsonResponse(200, { connect_token: 'cnt_secret_check' })
    },
    async () => {
      const res = await fetch(`${base}/api/connect/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Connection: 'close' },
        body: JSON.stringify({ mode: 'connect' }),
      })
      sid = sidFromSetCookie(res)
      await capture(res)
    },
  )

  // 2. exchange the code (LifeDB returns the cct_ token, which must stay server-side)
  await withFetch(
    () => jsonResponse(200, { access_token: 'cct_super_secret_token', end_user_id: 'starter-kit-user' }),
    async () => {
      const res = await fetch(`${base}/api/oauth/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
        body: JSON.stringify({ code: 'auth_code', state: realState }),
      })
      sid = sidFromSetCookie(res)
      await capture(res)
    },
  )

  // 3. read the connection (viewer echoes back; the token still must not leak)
  await withFetch(
    () => jsonResponse(200, { data: { viewer: { endUserId: 'starter-kit-user', customer: { displayName: 'Acme' }, grants: [] } } }),
    async () => {
      const res = await fetch(`${base}/api/connection`, {
        headers: { Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
      })
      await capture(res)
    },
  )

  assert.ok(responses.length >= 3)
  for (const { headers, text } of responses) {
    const haystack = headers + '\n' + text
    assert.ok(!haystack.includes(CLIENT_SECRET), 'client secret must never reach the browser')
    assert.ok(!haystack.includes('cct_super_secret_token'), 'cct_ token must never reach the browser')
    assert.ok(!haystack.includes('cct_'), 'no cct_ token prefix should appear in any response')
  }
})

// Mint a connect session and return { sid, state } so exchange tests can drive a
// valid handshake. Captures the real state nonce the BFF forwarded to LifeDB.
async function mintSession(base) {
  let sid
  let state
  await withFetch(
    (url, opts) => {
      state = JSON.parse(opts.body).state
      return jsonResponse(200, { connect_token: 'cnt_helper' })
    },
    async () => {
      const res = await fetch(`${base}/api/connect/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Connection: 'close' },
        body: JSON.stringify({ mode: 'connect' }),
      })
      sid = sidFromSetCookie(res)
    },
  )
  return { sid, state }
}

test('POST /api/oauth/exchange: rejects a missing state (400) and consumes the nonce', async (t) => {
  const { base, close } = await startServer()
  t.after(close)
  const { sid, state } = await mintSession(base)

  // First attempt: no state at all → rejected, and the single-use nonce is
  // consumed by the read-and-delete.
  await withFetch(
    () => { throw new Error('exchangeCode must not run without a valid state') },
    async () => {
      const res = await fetch(`${base}/api/oauth/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
        body: JSON.stringify({ code: 'auth_code' }),
      })
      assert.equal(res.status, 400)
      assert.equal((await res.json()).error, 'state_mismatch')
    },
  )

  // The now-consumed nonce can't be replayed even with the originally-valid value.
  await withFetch(
    () => { throw new Error('a consumed nonce must not be replayable') },
    async () => {
      const res = await fetch(`${base}/api/oauth/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
        body: JSON.stringify({ code: 'auth_code', state }),
      })
      assert.equal(res.status, 400)
      assert.equal((await res.json()).error, 'state_mismatch')
    },
  )
})

test('POST /api/oauth/exchange: rejects a missing code (400) after state passes', async (t) => {
  const { base, close } = await startServer()
  t.after(close)
  const { sid, state } = await mintSession(base)

  await withFetch(
    () => { throw new Error('exchangeCode must not run when the code is missing') },
    async () => {
      const res = await fetch(`${base}/api/oauth/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
        body: JSON.stringify({ state }),
      })
      assert.equal(res.status, 400)
      assert.equal((await res.json()).error, 'missing_code')
    },
  )
})

test('GET /api/oauth/exchange: redirect-mode 302s home on success, ?error= on failure', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  // Success: valid state + code → exchange → 302 to "/".
  const ok = await mintSession(base)
  await withFetch(
    () => jsonResponse(200, { access_token: 'cct_example', end_user_id: 'starter-kit-user' }),
    async () => {
      const res = await fetch(
        `${base}/api/oauth/exchange?code=auth_code&state=${encodeURIComponent(ok.state)}`,
        { headers: { Cookie: `${SESSION_COOKIE}=${ok.sid}`, Connection: 'close' }, redirect: 'manual' },
      )
      assert.equal(res.status, 302)
      assert.equal(res.headers.get('location'), '/')
    },
  )

  // Failure: wrong state → 302 to "/?error=state_mismatch", no token exchange.
  const bad = await mintSession(base)
  await withFetch(
    () => { throw new Error('exchangeCode must not run on a state mismatch') },
    async () => {
      const res = await fetch(
        `${base}/api/oauth/exchange?code=auth_code&state=WRONG`,
        { headers: { Cookie: `${SESSION_COOKIE}=${bad.sid}`, Connection: 'close' }, redirect: 'manual' },
      )
      assert.equal(res.status, 302)
      assert.equal(res.headers.get('location'), '/?error=state_mismatch')
    },
  )
})

test('GET /api/connection: unauthenticated (no cookie) reports disconnected without minting', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  const res = await fetch(`${base}/api/connection`, { headers: { Connection: 'close' } })
  assert.equal(res.status, 200)
  assert.equal((await res.json()).connected, false)
  // No session cookie is minted for a read-only probe.
  assert.equal(sidFromSetCookie(res), null)
})

test('POST /api/oauth/disconnect: drops the token, then /api/connection is disconnected', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  // Connect first so a token is stored on the rotated session id.
  const { sid: initialSid, state } = await mintSession(base)
  let sid
  await withFetch(
    () => jsonResponse(200, { access_token: 'cct_example', end_user_id: 'starter-kit-user' }),
    async () => {
      const res = await fetch(`${base}/api/oauth/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: `${SESSION_COOKIE}=${initialSid}`, Connection: 'close' },
        body: JSON.stringify({ code: 'auth_code', state }),
      })
      sid = sidFromSetCookie(res) // rotated id holds the token
    },
  )

  // Disconnect drops it.
  const disc = await fetch(`${base}/api/oauth/disconnect`, {
    method: 'POST',
    headers: { Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
  })
  assert.equal(disc.status, 200)
  assert.equal((await disc.json()).connected, false)

  // Connection now reads disconnected (no viewer fetch needed).
  const conn = await fetch(`${base}/api/connection`, {
    headers: { Cookie: `${SESSION_COOKIE}=${sid}`, Connection: 'close' },
  })
  assert.equal((await conn.json()).connected, false)
})

test('POST /api/oauth/disconnect: cookieless request is a no-op and mints nothing', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  const res = await fetch(`${base}/api/oauth/disconnect`, {
    method: 'POST',
    headers: { Connection: 'close' },
  })
  assert.equal(res.status, 200)
  assert.equal((await res.json()).connected, false)
  assert.equal(sidFromSetCookie(res), null)
})

test('malformed cookie (%ZZ) does not 500 the request', async (t) => {
  const { base, close } = await startServer()
  t.after(close)

  // A bad percent-encoding makes decodeURIComponent throw a URIError; the cookie
  // parser's try/catch must fall back to the raw value rather than crashing the
  // request. /api/connection is a read-only probe with no token, so the response
  // is a clean 200 disconnected — proving the request survived the bad cookie.
  const res = await fetch(`${base}/api/connection`, {
    headers: { Cookie: `${SESSION_COOKIE}=%ZZ`, Connection: 'close' },
  })
  assert.equal(res.status, 200)
  assert.equal((await res.json()).connected, false)
})
