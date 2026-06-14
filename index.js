// Unbound Connect starter-kit BFF (backend-for-frontend).
//
// A minimal Express server that implements the Connect handshake: it mints a
// Connect session server-side, exchanges the returned authorization code for a
// customer token, and holds that token (plus the OAuth client secret) entirely
// server-side. The browser never sees a secret.
//
// It also receives signed webhooks (POST /webhooks/unbound) and serves the
// minimal example front-end (public/) same-origin as the registered redirect_uri.
//
// Swap in your own datastore at tokenStore.js for production (see the seam note
// there).

import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

import 'dotenv/config'
import express from 'express'

import { registerOAuthRoutes } from './oauth.js'
import { registerWebhookRoutes } from './webhooks.js'

const __dirname = dirname(fileURLToPath(import.meta.url))

const PORT = Number(process.env.PORT) || 8787

// The four env vars from the provisioning packet, plus the redirect URI:
//   LIFEDB_URL          — base URL of the LifeDB API (read by lifedb.js)
//   CUSTOMER_ID         — your customer id; the front-end passes it to the loader
//   OAUTH_CLIENT_ID     — OAuth client id (read by oauth.js)
//   OAUTH_CLIENT_SECRET — OAuth client secret (server-side only; never echoed)
//   OAUTH_REDIRECT_URI  — the registered callback; must be same-origin as the
//                         page that calls Unbound.connect
const config = {
  lifedbUrl: process.env.LIFEDB_URL || '',
  customerId: process.env.CUSTOMER_ID || '',
  oauthClientId: process.env.OAUTH_CLIENT_ID || '',
  // Secret intentionally NOT logged or echoed.
  hasOauthSecret: Boolean(process.env.OAUTH_CLIENT_SECRET),
}

// Connect is "configured" when the customer id and all OAuth credentials are set.
const connectConfigured = Boolean(
  config.customerId && config.oauthClientId && config.hasOauthSecret,
)

const app = express()

// The webhook receiver MUST register BEFORE express.json(): it parses the RAW
// body (express.raw, scoped to the webhook route) so the HMAC verifies over the
// exact received bytes. A JSON parser running first would re-serialize the body
// and break the signature.
registerWebhookRoutes(app)

app.use(express.json())

// Minimal cookie parser — populates req.cookies from the Cookie header. We avoid
// the cookie-parser dependency: the kit only needs to read one opaque session-id
// cookie, and minimal deps is a design constraint.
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
      // A malformed percent-encoding (e.g. `%ZZ`) makes decodeURIComponent throw
      // a URIError. Don't let one bad cookie 500 the request — fall back to the
      // raw value (our session id is hex, so it round-trips either way).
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

// Health check. Booleans only — never echo secret values.
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, connectConfigured })
})

// Public front-end config. The browser needs the LifeDB origin to load the
// Connect JS loader (<script src="${LIFEDB_URL}/connect/v1/connect.js">) and the
// customer id to pass to Unbound.connect. Neither is a secret. (The flow's
// postMessage targetOrigin is pinned server-side to the registered redirect_uri,
// not derived from this echo.)
app.get('/api/config', (_req, res) => {
  res.json({ lifedbUrl: config.lifedbUrl, customerId: config.customerId })
})

// Connect flow + connection state: POST /api/connect/session (mint a hosted-flow
// session for the JS loader), POST|GET /api/oauth/exchange (loader onSuccess /
// redirect-mode code exchange), POST /api/oauth/disconnect, and GET
// /api/connection. All secrets stay server-side.
registerOAuthRoutes(app)

// The Connect loader is fetched cross-origin from the LifeDB host, so script-src
// must allow that origin. Derive it (origin only, no path) for the CSP below;
// fall back to 'self' when LIFEDB_URL is unset so the header stays valid.
function lifedbOrigin() {
  try {
    return new URL(config.lifedbUrl).origin
  } catch {
    return ''
  }
}

// Minimal Content-Security-Policy on the example front-end. It reduces the blast
// radius of any markup injection and models good practice for adapters. The page
// uses an inline module script and inline <style>, so 'unsafe-inline' is required
// here; a production app should prefer external files or nonces. script-src also
// allows the LifeDB origin (the Connect loader) and connect-src 'self' (the BFF
// API calls). The loader opens its own window for the flow, so no extra
// directives are needed for that.
function contentSecurityPolicy() {
  const origin = lifedbOrigin()
  const scriptSrc = ["'self'", "'unsafe-inline'", origin].filter(Boolean).join(' ')
  return [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    "style-src 'self' 'unsafe-inline'",
    "connect-src 'self'",
    "img-src 'self' data:",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join('; ')
}

const CSP = contentSecurityPolicy()

// Serve the minimal example front-end SAME-ORIGIN as the API and the registered
// redirect_uri. This is required, not a convenience: the hosted Connect flow
// postMessages completion ONLY to the origin of the registered redirect_uri.
// Serving the page here on the same origin as /api/oauth/exchange is what makes
// the popup relay land where the loader expects it. See README.md.
app.use(
  express.static(join(__dirname, 'public'), {
    setHeaders: (res) => {
      res.setHeader('Content-Security-Policy', CSP)
    },
  }),
)

app.listen(PORT, () => {
  console.log(`[connect] starter-kit BFF listening on http://localhost:${PORT}`)
  if (!connectConfigured) {
    console.log('[connect] not configured — set CUSTOMER_ID / OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET (and LIFEDB_URL / OAUTH_REDIRECT_URI)')
  }
})
