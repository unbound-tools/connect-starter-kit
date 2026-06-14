// LifeDB HTTP client for the Connect BFF.
//
// Wraps the three public LifeDB HTTP surfaces a Connect integration talks to:
//   - POST ${LIFEDB_URL}/connect/sessions — mint a Connect session for the
//     hosted flow (HTTP Basic with OAUTH_CLIENT_ID:OAUTH_CLIENT_SECRET).
//   - POST ${LIFEDB_URL}/oauth/token   — exchange an authorization code for a
//     customer token (HTTP Basic with OAUTH_CLIENT_ID:OAUTH_CLIENT_SECRET).
//   - POST ${LIFEDB_URL}/graphql/v1     — authenticated GraphQL (Bearer cct_*).
//
// The customer token (`cct_*`) and OAuth client secret are read here from
// arguments/env and are NEVER returned to the browser.
//
// Node 18+ provides a global `fetch`, so there is no HTTP-client dependency.

const LIFEDB_URL = (process.env.LIFEDB_URL || 'http://localhost:8080').replace(/\/+$/, '')

// Exchange an OAuth authorization code for a LifeDB customer token.
//
// Implements RFC 6749 §4.1.3 against POST /oauth/token using HTTP Basic auth
// (OAUTH_CLIENT_ID:OAUTH_CLIENT_SECRET). The body is form-urlencoded:
// grant_type=authorization_code&code=...
//
// Returns { accessToken, endUserId } on success. Throws on any failure
// (network, non-2xx, or malformed body) so the caller can surface a clear
// error and stay disconnected — the error message never includes the secret.
export async function exchangeCode({ code, clientId, clientSecret }) {
  if (!clientId || !clientSecret) {
    throw new Error('OAuth client credentials are not configured (OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET)')
  }

  const basic = Buffer.from(`${clientId}:${clientSecret}`).toString('base64')
  const res = await fetch(`${LIFEDB_URL}/oauth/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${basic}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ grant_type: 'authorization_code', code }).toString(),
  })

  let body
  try {
    body = await res.json()
  } catch {
    body = null
  }

  if (!res.ok) {
    // RFC 6749 §5.2 error envelope: { "error": "invalid_grant" }. Surface the
    // opaque error code only — never any caller input or the secret.
    const errCode = body && typeof body.error === 'string' ? body.error : `http_${res.status}`
    throw new Error(`token exchange failed: ${errCode}`)
  }
  if (!body || typeof body.access_token !== 'string') {
    throw new Error('token exchange failed: malformed token response')
  }

  return { accessToken: body.access_token, endUserId: body.end_user_id || '' }
}

// Mint a Connect session for the hosted flow. POST /connect/sessions with HTTP
// Basic (OAUTH_CLIENT_ID:OAUTH_CLIENT_SECRET) — the same client credentials and
// auth style as exchangeCode, so they never reach the browser. The returned
// `connect_token` is handed to the JS loader, which builds the popup URL from
// it; the customer never constructs the flow URL itself.
//
// In `connect` mode `redirect_uri` + `state` are required (the flow delivers a
// code there); in `manage` mode both are omitted (no code to deliver). `sources`
// is sent explicitly so the flow offers exactly the configured sources —
// omitting it would offer "all available", which the hosted picker does not yet
// render.
//
// Returns the parsed session object ({ connect_token, connect_url,
// expires_in_seconds }). Throws on any failure so the caller can surface a clear
// error — the message never includes the secret.
export async function mintConnectSession({ endUserId, mode, sources, redirectUri, state, clientId, clientSecret }) {
  if (!clientId || !clientSecret) {
    throw new Error('OAuth client credentials are not configured (OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET)')
  }

  const payload = { end_user_id: endUserId, mode: mode || 'connect', sources }
  // Manage sessions carry neither redirect_uri nor state — there is no code to
  // deliver, so only include them in connect mode.
  if (redirectUri) payload.redirect_uri = redirectUri
  if (state) payload.state = state

  const basic = Buffer.from(`${clientId}:${clientSecret}`).toString('base64')
  const res = await fetch(`${LIFEDB_URL}/connect/sessions`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${basic}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  })

  let body
  try {
    body = await res.json()
  } catch {
    body = null
  }

  if (!res.ok) {
    const errCode = body && typeof body.error === 'string' ? body.error : `http_${res.status}`
    throw new Error(`connect session mint failed: ${errCode}`)
  }
  if (!body || typeof body.connect_token !== 'string') {
    throw new Error('connect session mint failed: malformed session response')
  }

  return body
}

// Run an authenticated GraphQL query against LifeDB with a customer token.
//
// Returns the `data` object on success. Throws on transport failure, non-2xx,
// or a GraphQL `errors` array so callers can degrade gracefully.
export async function graphql({ token, query, variables }) {
  if (!token) {
    throw new Error('not connected: no customer token')
  }

  const res = await fetch(`${LIFEDB_URL}/graphql/v1`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ query, variables }),
  })

  let body
  try {
    body = await res.json()
  } catch {
    body = null
  }

  if (!res.ok) {
    throw new Error(`graphql request failed: http_${res.status}`)
  }
  if (body && Array.isArray(body.errors) && body.errors.length > 0) {
    const first = body.errors[0]?.message || 'unknown error'
    throw new Error(`graphql error: ${first}`)
  }
  if (!body || typeof body.data !== 'object' || body.data === null) {
    throw new Error('graphql request failed: malformed response')
  }
  return body.data
}

// The viewer query used to render "what's connected" in the UI. Field set
// matches the public LifeDB schema (GrantStatus). `state` is the GrantState enum
// (ACTIVE / SYNCING / REVOKED).
const VIEWER_QUERY = `
  query Viewer {
    viewer {
      endUserId
      customer { displayName }
      grants {
        source
        state
        grantedAt
        revokedAt
        lastSyncedAt
        messageCount
        conversationCount
      }
    }
  }
`

// Fetch the viewer (end user + customer + per-source grants) for a token.
// Returns the `viewer` object. Throws on failure (see `graphql`).
export async function fetchViewer(token) {
  const data = await graphql({ token, query: VIEWER_QUERY })
  return data.viewer
}
