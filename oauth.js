// Connect flow for the BFF (Unbound Connect handshake).
//
// The hosted Connect flow is embedded via the JS loader. The BFF's job is the
// two customer-side responsibilities the loader can't do:
//
//   POST /api/connect/session  — mint a Connect session (client credentials stay
//                                server-side); returns { connect_token } for the
//                                loader to open the popup.
//   POST /api/oauth/exchange   — the loader's onSuccess({code,state}) posts here;
//                                verify state, exchange the code, store the token.
//   GET  /api/oauth/exchange   — the popup-blocked redirect-mode fallback: the
//                                loader full-page-redirects to the registered
//                                redirect_uri with ?code&state; same exchange,
//                                then 302 back to the app.
//
// plus the connection plumbing:
//   POST /api/oauth/disconnect — drops the stored token
//   GET  /api/connection       — { connected, endUserId, customer, grants }
//
// The customer token (`cct_*`) and OAuth client secret live ONLY on the server
// (see lifedb.js + tokenStore.js). The browser holds nothing but an opaque
// httpOnly session-id cookie and the short-lived connect_token.

import { exchangeCode, fetchViewer, mintConnectSession } from './lifedb.js'
import {
  SESSION_COOKIE,
  clearSession,
  clearToken,
  getToken,
  isConnected,
  newSessionId,
  newStateNonce,
  setPendingState,
  setToken,
  takePendingState,
} from './tokenStore.js'

const OAUTH_CLIENT_ID = process.env.OAUTH_CLIENT_ID || ''
const OAUTH_CLIENT_SECRET = process.env.OAUTH_CLIENT_SECRET || ''

// The redirect URI is sourced from ONE env var and used both when minting the
// session (so the flow knows where to deliver the code) and as the registered
// callback the GET fallback handles, so the two can never drift apart. The
// hosted flow postMessages completion ONLY to this URI's origin, which is why
// the page that calls Unbound.connect must be served same-origin as this value.
const OAUTH_REDIRECT_URI = process.env.OAUTH_REDIRECT_URI || 'http://localhost:8787/api/oauth/exchange'

// Per-end-user identifier you pass to the flow. In a real integration this is
// the id of the signed-in user in YOUR app; the starter kit uses a single fixed
// value because it has no auth of its own.
const END_USER_ID = process.env.END_USER_ID || 'starter-kit-user'

// Sources the kit connects through the flow. Sent explicitly on every connect
// session: the hosted picker renders an empty list when `sources` is omitted (a
// known not-yet-implemented "offer all available" semantic), so we never rely on
// omission. Env-overridable as a comma-separated list (CONNECT_SOURCES).
const CONNECT_SOURCES = (process.env.CONNECT_SOURCES || 'gmail,google_calendar,imessage')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean)

// Session cookie options. httpOnly (no JS access) + SameSite=Lax (survives the
// redirect-mode round-trip). Secure defaults ON in production / over HTTPS, so a
// copy-pasted deployment doesn't accidentally send the session id over plain
// http; it stays off for local http dev only.
const SECURE_COOKIES = process.env.NODE_ENV === 'production' || process.env.HTTPS === 'true'
const COOKIE_OPTS = {
  httpOnly: true,
  sameSite: 'lax',
  secure: SECURE_COOKIES,
  path: '/',
  maxAge: 1000 * 60 * 60 * 24, // 24h
}

// Read the session id from the request cookie, minting + setting a fresh one
// when absent.
function sessionId(req, res) {
  const existing = req.cookies?.[SESSION_COOKIE]
  if (existing) return existing
  const sid = newSessionId()
  res.cookie(SESSION_COOKIE, sid, COOKIE_OPTS)
  // Reflect onto req so a later read in the same request sees the new id.
  req.cookies = { ...(req.cookies || {}), [SESSION_COOKIE]: sid }
  return sid
}

// Mint a fresh server-side session id, set it as the cookie, and return it.
// Used at successful exchange to bind the customer token to an id the client
// never chose (anti session-fixation). The prior id's stored state is dropped.
function rotateSession(oldSid, res) {
  const sid = newSessionId()
  if (oldSid) clearSession(oldSid)
  res.cookie(SESSION_COOKIE, sid, COOKIE_OPTS)
  return sid
}

// POST /api/connect/session — mint a Connect session for the loader.
//
// connect mode: mint a fresh `state` nonce, store it per session (verified at
// /api/oauth/exchange), and pass redirect_uri + state so the flow can deliver a
// code. manage mode: omit redirect_uri/state (there is no code to deliver). The
// browser receives only the opaque connect_token; the loader builds the popup
// URL from it. A fresh session is minted per click (single-use).
async function connectSession(req, res) {
  const mode = req.body?.mode === 'manage' ? 'manage' : 'connect'
  // Honor an explicit source set from the client, else the default set. Always
  // explicit — never omitted (see CONNECT_SOURCES). Only accept a non-empty
  // array of strings; anything else falls back to the configured default rather
  // than forwarding malformed input to LifeDB.
  const requested = req.body?.sources
  const sources = Array.isArray(requested) && requested.length > 0 && requested.every((s) => typeof s === 'string')
    ? requested
    : CONNECT_SOURCES

  const sid = sessionId(req, res)
  // connect mode carries a state nonce we verify on exchange; manage carries none.
  let state
  if (mode === 'connect') {
    state = newStateNonce()
    setPendingState(sid, state)
  }

  try {
    const session = await mintConnectSession({
      endUserId: END_USER_ID,
      mode,
      sources,
      redirectUri: mode === 'connect' ? OAUTH_REDIRECT_URI : undefined,
      state,
      clientId: OAUTH_CLIENT_ID,
      clientSecret: OAUTH_CLIENT_SECRET,
    })
    res.json({ connect_token: session.connect_token })
  } catch (err) {
    console.error('[connect] connect session mint failed:', err.message)
    res.status(502).json({ error: 'session_mint_failed' })
  }
}

// Exchange a delivered authorization code for a customer token, verifying the
// per-session state nonce first. Shared by the POST (loader onSuccess) and the
// GET (redirect-mode fallback) entry points. Returns true on success (token
// stored, session rotated), or an error code string on failure.
async function exchangeAndStore(sid, code, state, res) {
  // Single-use anti-replay: takePendingState reads-and-deletes the nonce, so the
  // very first exchange attempt consumes it — including one that arrives with a
  // missing/mismatched state. That makes a failed attempt non-retriable by
  // design (a fresh /api/connect/session mints a new nonce); we never leave a
  // consumed nonce available for a replay.
  const expected = takePendingState(sid)
  if (!state || !expected || state !== expected) {
    return 'state_mismatch'
  }
  if (!code || typeof code !== 'string') {
    return 'missing_code'
  }
  try {
    const { accessToken, endUserId } = await exchangeCode({
      code,
      clientId: OAUTH_CLIENT_ID,
      clientSecret: OAUTH_CLIENT_SECRET,
    })
    // Anti session-fixation: bind the token to a FRESH server-side session id,
    // set as the cookie, rather than the one that initiated the flow.
    const boundSid = rotateSession(sid, res)
    setToken(boundSid, accessToken, endUserId)
    return true
  } catch (err) {
    // Log server-side (without the secret — exchangeCode never includes it) and
    // report a generic failure to the caller. Stay disconnected.
    console.error('[connect] oauth exchange failed:', err.message)
    return 'exchange_failed'
  }
}

// POST /api/oauth/exchange — the loader's onSuccess({code,state}) posts here.
// Verify state, exchange the code, store the token, and return JSON so the page
// stays put (no redirect). The token never touches the response body.
async function exchangePost(req, res) {
  const sid = sessionId(req, res)
  const { code, state } = req.body || {}
  const result = await exchangeAndStore(sid, code, state, res)
  if (result !== true) {
    res.status(400).json({ connected: false, error: result })
    return
  }
  res.json({ connected: true })
}

// GET /api/oauth/exchange — the popup-blocked redirect-mode floor. The loader
// full-page-redirects to the registered redirect_uri with ?code&state; we do the
// same exchange, then 302 back to the app (same-origin in the production-style
// single-origin run).
async function exchangeGet(req, res) {
  // Uses sessionId() (mint-if-absent), NOT the cookieless guard connection/
  // disconnect use, on purpose: a cookieless GET here means the session that
  // minted the pending state is gone, so a fresh id has no pending state →
  // takePendingState returns undefined → state_mismatch, which short-circuits
  // before any token store write. The minted id is therefore an empty,
  // never-written session that the TTL sweep reaps — not an orphan token. Do
  // not "optimize" this into a real session-creation path.
  const sid = sessionId(req, res)
  const { code, state } = req.query
  const result = await exchangeAndStore(sid, code, state, res)
  if (result !== true) {
    res.redirect(`/?error=${encodeURIComponent(result)}`)
    return
  }
  res.redirect('/')
}

// POST /api/oauth/disconnect — drop the stored token, return to disconnected.
// A request with no session cookie has nothing to disconnect: no-op, and don't
// mint a session just to clear it (avoids creating orphan entries on cookieless
// calls).
function disconnect(req, res) {
  const sid = req.cookies?.[SESSION_COOKIE]
  if (sid) clearToken(sid)
  res.json({ connected: false })
}

// GET /api/connection — current connection state + grants from viewer{grants}.
// Returns { connected: false } when there's no token, and degrades gracefully
// (no crash) when LifeDB is unreachable.
async function connection(req, res) {
  // Read-only probe: don't mint a session for an unauthenticated caller (no
  // cookie => not connected, and minting would leave an orphan entry).
  const sid = req.cookies?.[SESSION_COOKIE]
  if (!sid || !isConnected(sid)) {
    res.json({ connected: false })
    return
  }
  try {
    const viewer = await fetchViewer(getToken(sid))
    res.json({
      connected: true,
      endUserId: viewer?.endUserId ?? '',
      customer: viewer?.customer ?? null,
      grants: viewer?.grants ?? [],
    })
  } catch (err) {
    // The token exists but LifeDB rejected it or is unreachable. Report
    // connected-with-error so the UI can prompt a reconnect rather than
    // silently showing a disconnected state that contradicts the stored token.
    console.error('[connect] /api/connection viewer fetch failed:', err.message)
    res.status(502).json({ connected: true, error: 'lifedb_unreachable', grants: [] })
  }
}

// Register the Connect + connection routes on an Express app.
//
// These routes assume the browser calls them SAME-ORIGIN (the front-end is
// served by the same app, and the session id rides an httpOnly SameSite=Lax
// cookie). Do NOT add permissive CORS here — in particular never `cors('*')`
// (let alone with credentials), which would let any site drive the connected
// session from the user's browser. If you must serve the front-end from a
// different origin, scope CORS to that exact origin and set credentials true.
export function registerOAuthRoutes(app) {
  app.post('/api/connect/session', connectSession)
  app.post('/api/oauth/exchange', exchangePost)
  app.get('/api/oauth/exchange', exchangeGet)
  app.post('/api/oauth/disconnect', disconnect)
  app.get('/api/connection', connection)
}
