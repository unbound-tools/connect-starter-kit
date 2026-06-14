// Unit tests for the LifeDB HTTP client.
//
// Guards the three public surfaces the BFF talks to:
//   - mintConnectSession() — HTTP Basic creds + the expected JSON body to
//     POST /connect/sessions; omits redirect_uri/state in manage mode.
//   - exchangeCode() — HTTP Basic + form-urlencoded grant to POST /oauth/token;
//     returns the access token; surfaces an opaque error without the secret.
//   - fetchViewer() — POSTs the viewer query with a Bearer token; throws (so the
//     route can degrade gracefully) when LifeDB is unreachable.
//
// node:test + node:assert only — no new dependencies. The LifeDB HTTP calls are
// mocked by replacing global.fetch for the duration of a test.

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { exchangeCode, fetchViewer, graphql, mintConnectSession } from './lifedb.js'

const CLIENT_ID = 'example-client-id'
const CLIENT_SECRET = 'example-client-secret'

// withFetch swaps global.fetch for a stub that records every call, then restores
// the original. The stub returns whatever `stub(url, opts)` produces.
async function withFetch(stub, fn) {
  const original = globalThis.fetch
  const calls = []
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, opts })
    return stub(url, opts)
  }
  try {
    return await fn(calls)
  } finally {
    globalThis.fetch = original
  }
}

// jsonResponse builds a minimal fetch Response-like object the client consumes.
function jsonResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  }
}

// --- mintConnectSession() ---

test('mintConnectSession: sends HTTP Basic creds + the expected connect-mode body', async () => {
  await withFetch(
    () => jsonResponse(200, { connect_token: 'cnt_abc', expires_in_seconds: 900 }),
    async (calls) => {
      const out = await mintConnectSession({
        endUserId: 'starter-kit-user',
        mode: 'connect',
        sources: ['gmail', 'google_calendar', 'imessage'],
        redirectUri: 'http://localhost:8787/api/oauth/exchange',
        state: 'nonce-123',
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
      })

      assert.equal(out.connect_token, 'cnt_abc')
      assert.equal(calls.length, 1)
      const { url, opts } = calls[0]
      assert.match(url, /\/connect\/sessions$/)
      assert.equal(opts.method, 'POST')

      // HTTP Basic with the client credentials — never the customer UUID.
      const expectedBasic = 'Basic ' + Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')
      assert.equal(opts.headers.Authorization, expectedBasic)
      assert.equal(opts.headers['Content-Type'], 'application/json')

      const body = JSON.parse(opts.body)
      assert.equal(body.end_user_id, 'starter-kit-user')
      assert.equal(body.mode, 'connect')
      assert.deepEqual(body.sources, ['gmail', 'google_calendar', 'imessage'])
      assert.equal(body.redirect_uri, 'http://localhost:8787/api/oauth/exchange')
      assert.equal(body.state, 'nonce-123')
    },
  )
})

test('mintConnectSession: manage mode omits redirect_uri and state', async () => {
  await withFetch(
    () => jsonResponse(200, { connect_token: 'cnt_manage' }),
    async (calls) => {
      await mintConnectSession({
        endUserId: 'starter-kit-user',
        mode: 'manage',
        sources: ['gmail'],
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
      })
      const body = JSON.parse(calls[0].opts.body)
      assert.equal(body.mode, 'manage')
      assert.equal('redirect_uri' in body, false)
      assert.equal('state' in body, false)
    },
  )
})

test('mintConnectSession: throws on a non-2xx response', async () => {
  await withFetch(
    () => jsonResponse(401, { error: 'invalid_client' }),
    async () => {
      await assert.rejects(
        () =>
          mintConnectSession({
            endUserId: 'u',
            mode: 'connect',
            sources: ['gmail'],
            redirectUri: 'http://localhost:8787/api/oauth/exchange',
            state: 's',
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
          }),
        /connect session mint failed: invalid_client/,
      )
    },
  )
})

test('mintConnectSession: throws when client credentials are missing', async () => {
  await assert.rejects(
    () => mintConnectSession({ endUserId: 'u', mode: 'connect', sources: ['gmail'] }),
    /client credentials are not configured/,
  )
})

// --- exchangeCode() ---

test('exchangeCode: sends HTTP Basic + form-urlencoded grant, returns the token', async () => {
  await withFetch(
    () => jsonResponse(200, { access_token: 'cct_example', end_user_id: 'starter-kit-user' }),
    async (calls) => {
      const out = await exchangeCode({ code: 'auth_code', clientId: CLIENT_ID, clientSecret: CLIENT_SECRET })

      assert.equal(out.accessToken, 'cct_example')
      assert.equal(out.endUserId, 'starter-kit-user')

      const { url, opts } = calls[0]
      assert.match(url, /\/oauth\/token$/)
      assert.equal(opts.method, 'POST')
      const expectedBasic = 'Basic ' + Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')
      assert.equal(opts.headers.Authorization, expectedBasic)
      assert.equal(opts.headers['Content-Type'], 'application/x-www-form-urlencoded')

      const params = new URLSearchParams(opts.body)
      assert.equal(params.get('grant_type'), 'authorization_code')
      assert.equal(params.get('code'), 'auth_code')
    },
  )
})

test('exchangeCode: surfaces the opaque RFC error without leaking inputs or the secret', async () => {
  await withFetch(
    () => jsonResponse(400, { error: 'invalid_grant' }),
    async () => {
      await assert.rejects(
        () => exchangeCode({ code: 'bad_code', clientId: CLIENT_ID, clientSecret: CLIENT_SECRET }),
        (err) => {
          assert.match(err.message, /token exchange failed: invalid_grant/)
          assert.ok(!err.message.includes(CLIENT_SECRET), 'error must not include the secret')
          assert.ok(!err.message.includes('bad_code'), 'error must not echo the code')
          return true
        },
      )
    },
  )
})

test('exchangeCode: throws when client credentials are missing', async () => {
  await assert.rejects(
    () => exchangeCode({ code: 'auth_code' }),
    /client credentials are not configured/,
  )
})

// --- graphql() ---

test('graphql: throws when no token is supplied', async () => {
  await assert.rejects(
    () => graphql({ query: 'query { viewer { endUserId } }' }),
    /not connected: no customer token/,
  )
})

test('graphql: throws on a non-2xx HTTP status', async () => {
  await withFetch(
    () => jsonResponse(503, { error: 'unavailable' }),
    async () => {
      await assert.rejects(
        () => graphql({ token: 'cct_example', query: 'query { viewer { endUserId } }' }),
        /graphql request failed: http_503/,
      )
    },
  )
})

test('graphql: throws and surfaces the first message on a GraphQL errors array', async () => {
  await withFetch(
    () => jsonResponse(200, { errors: [{ message: 'field "nope" does not exist' }] }),
    async () => {
      await assert.rejects(
        () => graphql({ token: 'cct_example', query: 'query { nope }' }),
        /graphql error: field "nope" does not exist/,
      )
    },
  )
})

test('graphql: throws on a malformed body (missing data object)', async () => {
  await withFetch(
    () => jsonResponse(200, { unexpected: true }),
    async () => {
      await assert.rejects(
        () => graphql({ token: 'cct_example', query: 'query { viewer { endUserId } }' }),
        /graphql request failed: malformed response/,
      )
    },
  )
})

// --- fetchViewer() ---

test('fetchViewer: POSTs the viewer query with a Bearer token and returns viewer', async () => {
  await withFetch(
    () => jsonResponse(200, { data: { viewer: { endUserId: 'starter-kit-user', customer: { displayName: 'Acme' }, grants: [] } } }),
    async (calls) => {
      const viewer = await fetchViewer('cct_example')
      assert.equal(viewer.endUserId, 'starter-kit-user')
      assert.equal(viewer.customer.displayName, 'Acme')

      const { url, opts } = calls[0]
      assert.match(url, /\/graphql\/v1$/)
      assert.equal(opts.headers.Authorization, 'Bearer cct_example')
    },
  )
})

test('fetchViewer: throws when LifeDB is unreachable (caller degrades gracefully)', async () => {
  await withFetch(
    () => { throw new Error('ECONNREFUSED') },
    async () => {
      await assert.rejects(() => fetchViewer('cct_example'))
    },
  )
})
