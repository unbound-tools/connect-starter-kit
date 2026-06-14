// Server-side session + token store for the Connect BFF.
//
// The LifeDB customer token (`cct_*`) and the short-lived OAuth `state` nonce
// must NEVER reach the browser. We keep them in a process-local Map keyed by an
// opaque session id that the browser only ever sees as an httpOnly cookie.
//
// ─── SWAP THIS FOR YOUR DATASTORE ──────────────────────────────────────────
// This in-memory Map is the demo seam. It is PER-PROCESS and DROPS ON RESTART,
// and it does not survive across multiple server instances. For production,
// replace the storage backing the functions below (setToken / getToken /
// clearToken / setPendingState / takePendingState) with your own datastore
// (Redis, Postgres, an encrypted KV, etc.), keeping the same contract:
//   - keyed by the opaque session id (never exposed to the browser except as the
//     httpOnly cookie value);
//   - the `cct_*` token is readable only server-side;
//   - the pending `state` nonce is single-use (read-and-delete) and short-lived.
// The function signatures are the contract; only the storage changes.
// ───────────────────────────────────────────────────────────────────────────

import { randomBytes } from 'node:crypto'

// sessionId -> { token?, endUserId?, pendingState?, pendingStateAt?, touchedAt }
const sessions = new Map()

// Idle session TTL: a session not touched within this window is evicted. Abandoned
// OAuth attempts (pendingState set but never completed) expire faster. These keep
// the in-memory Map from growing without bound over a long-running process.
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 // 24h — matches the cookie maxAge
const PENDING_STATE_TTL_MS = 1000 * 60 * 10 // 10m — an OAuth round-trip is short

// Drop stale entries: expired pendingState nonces (abandoned consent attempts)
// and whole sessions idle past the TTL. Cheap O(n) sweep run opportunistically
// before each mutation.
function sweep(now = Date.now()) {
  for (const [id, s] of sessions) {
    if (s.pendingState && now - (s.pendingStateAt || 0) > PENDING_STATE_TTL_MS) {
      delete s.pendingState
      delete s.pendingStateAt
    }
    if (now - (s.touchedAt || 0) > SESSION_TTL_MS) {
      sessions.delete(id)
    }
  }
}

// Name of the httpOnly cookie carrying the opaque session id.
export const SESSION_COOKIE = 'ubc_sid'

// Generate a fresh, unguessable session id (256 bits of entropy, hex).
export function newSessionId() {
  return randomBytes(32).toString('hex')
}

// Generate an OAuth `state` / CSRF nonce.
export function newStateNonce() {
  return randomBytes(32).toString('hex')
}

function ensure(sessionId) {
  sweep()
  let s = sessions.get(sessionId)
  if (!s) {
    s = {}
    sessions.set(sessionId, s)
  }
  s.touchedAt = Date.now()
  return s
}

// Record the pending OAuth state nonce for a session (set at /api/connect/session,
// verified at /api/oauth/exchange).
export function setPendingState(sessionId, state) {
  const s = ensure(sessionId)
  s.pendingState = state
  s.pendingStateAt = Date.now()
}

// Read-and-delete the pending state nonce (single-use): once taken it cannot be
// replayed, even by the same session.
export function takePendingState(sessionId) {
  const s = sessions.get(sessionId)
  if (!s) return undefined
  const { pendingState } = s
  delete s.pendingState
  delete s.pendingStateAt
  return pendingState
}

// Store the exchanged customer token for a session.
export function setToken(sessionId, token, endUserId) {
  const s = ensure(sessionId)
  s.token = token
  s.endUserId = endUserId
}

// Read the current customer token for a session (used by /api/connection).
// Returns undefined when disconnected.
export function getToken(sessionId) {
  const s = sessions.get(sessionId)
  if (!s) return undefined
  // Keep an actively-used session alive: refresh its idle clock on each read so
  // the TTL sweep only evicts genuinely abandoned sessions.
  s.touchedAt = Date.now()
  return s.token
}

// True when the session holds a customer token.
export function isConnected(sessionId) {
  return Boolean(getToken(sessionId))
}

// Drop the stored token (disconnect), keeping the session id itself valid.
export function clearToken(sessionId) {
  const s = sessions.get(sessionId)
  if (s) {
    delete s.token
    delete s.endUserId
  }
}

// Remove a session entry entirely. Called when a session is rotated (anti
// session-fixation): the old id keeps nothing of value, so drop it immediately
// rather than leaving an orphan entry to age out via the TTL sweep. A datastore
// swap should likewise delete the old key on rotation.
export function clearSession(sessionId) {
  sessions.delete(sessionId)
}
