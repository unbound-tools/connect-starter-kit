# Unbound Connect — starter kit

A minimal, copyable **backend-for-frontend (BFF)** for Unbound Connect: a small
Express server that mints a Connect session, runs the OAuth code exchange, holds
the resulting customer token (and your client secret) entirely server-side, and
receives signed webhooks. It ships with a tiny example front-end so it runs
end-to-end out of the box.

Clone it, set a handful of env vars, run it.

> This directory is the canonical source for the standalone
> **`unbound-tools/connect-starter-kit`** repo. Edit it here.

## Read this first: the same-origin / redirect-URI contract

The single most common integration mistake is an origin mismatch. The hosted
Connect flow `postMessage`s its completion **only to the origin of the registered
`redirect_uri`** — that `targetOrigin` is computed server-side by parsing the
origin (per RFC 6454) of your registered `redirect_uri`, never from anything the
browser supplies. Two consequences follow:

1. **The page that calls `Unbound.connect` must be served same-origin as the
   registered `redirect_uri`.** If your front-end runs on
   `http://localhost:5173` but your `redirect_uri` is
   `http://localhost:8787/api/oauth/exchange`, the popup's completion message
   lands on the wrong origin and is dropped.
2. **The kit runs single-origin by default.** The BFF serves the example
   front-end (`public/`) on the same port (`:8787`) as the API and the
   `redirect_uri`, so the popup relay lands where the loader expects it. Keep
   this property when you adapt it: serve your front-end same-origin as your
   `redirect_uri`, or register the front-end's origin as the `redirect_uri`.

There are two completion paths, and both depend on this:

- **Popup (default):** the flow opens in a popup and `postMessage`s `{code, state}`
  to the opener, which the front-end posts to `POST /api/oauth/exchange`.
- **Full-page redirect (popup blocked):** the flow full-page-redirects to the
  registered `redirect_uri` with `?code&state`. That URL **is**
  `GET /api/oauth/exchange` — the BFF does the same exchange and redirects back
  to the app. This is why the redirect URI points at the BFF.

The `redirect_uri` is sourced from **one** env var (`OAUTH_REDIRECT_URI`) and
used both when minting the session and as the registered callback, so the two
cannot drift apart.

## Environment variables

Copy `.env.example` to `.env` (gitignored) and fill in the values. The first four
come straight from your **provisioning packet** (issue #541, emitted by
`lifedb admin customer create`); the sandbox provisioning flow (#543) produces the
same shape. Examples below are obviously synthetic — do **not** commit real
credentials.

| Var | Source | Used by | Purpose |
|---|---|---|---|
| `LIFEDB_URL` | packet | BFF + front-end | Base URL of the LifeDB API and the Connect loader host. |
| `CUSTOMER_ID` | packet | BFF | Your customer id. BFF-read; echoed to the browser via `/api/config` (informational — the loader uses the connect token). |
| `OAUTH_CLIENT_ID` | packet | BFF | HTTP Basic id for `/connect/sessions` and `/oauth/token`. |
| `OAUTH_CLIENT_SECRET` | packet | BFF only | HTTP Basic secret, an opaque `cst_<short-id>_<secret>` envelope (ADR-027). **Never sent to the browser.** |
| `OAUTH_REDIRECT_URI` | you (must be registered) | BFF | The registered callback. Same-origin as the front-end (see above). |
| `END_USER_ID` | you | BFF | Opaque id of the signed-in user in *your* app. The kit uses one fixed value. |
| `CONNECT_SOURCES` | you | BFF | Comma-separated sources offered in the picker (e.g. `gmail,google_calendar,imessage`). |
| `UNBOUND_WEBHOOK_SECRET` | `webhook register` | BFF | HMAC signing secret for the webhook receiver. Unset → receiver returns 503. |

The `OAUTH_REDIRECT_URI` must be one of the `--redirect-uris` registered for your
customer. For the default single-origin run it is
`http://localhost:8787/api/oauth/exchange`.

## Quick start

Requires **Node ≥ 18** (the kit uses the global `fetch` and `node --test`; deps
are just `express` + `dotenv`).

```bash
cp .env.example .env     # then edit .env with your provisioning-packet values
npm install
npm start                # BFF + front-end on http://localhost:8787
```

Open <http://localhost:8787>, click **Connect your data**, complete the hosted
flow, and the page shows your connection state and per-source grants.

```bash
npm test                 # node --test (oauth, lifedb, webhooks)
npm run dev              # node --watch for local iteration
```

## Endpoint surface

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Liveness + `connectConfigured` boolean. Never echoes a secret. |
| `GET` | `/api/config` | Public config (`{ lifedbUrl, customerId }`) the front-end needs to load the loader. |
| `POST` | `/api/connect/session` | Mints a Connect session; returns `{ connect_token }`. Client creds stay server-side. |
| `POST` | `/api/oauth/exchange` | Loader `onSuccess({code,state})` posts here; verifies state, exchanges code, stores token. |
| `GET` | `/api/oauth/exchange` | Redirect-mode fallback (popup blocked); same exchange, then 302 back to the app. |
| `POST` | `/api/oauth/disconnect` | Drops the stored token. |
| `GET` | `/api/connection` | `{ connected, endUserId, customer, grants }` from the LifeDB `viewer` query. |
| `POST` | `/webhooks/unbound` | Signed grant-lifecycle webhook receiver (see below). |

The `cct_*` customer token and `OAUTH_CLIENT_SECRET` live **only** on the server
(`lifedb.js` + `tokenStore.js`). The browser holds nothing but an opaque
httpOnly session cookie and the short-lived connect token.

## Webhooks

Unbound pushes PII-free grant-lifecycle events (e.g. `grant.activated`,
`sync.initial_completed`) to `POST /webhooks/unbound`. Register an endpoint and
get the signing secret:

```bash
lifedb admin customer webhook register <customer-id> \
  --url https://your.app/webhooks/unbound
# prints WEBHOOK_SECRET once — set it as UNBOUND_WEBHOOK_SECRET
```

The receiver (`webhooks.js`):

- **Verifies the HMAC over the raw body** —
  `X-Signature: sha256=hex(HMAC-SHA256(secret, rawBody || X-Timestamp))` — with a
  constant-time compare. The route is registered with `express.raw` **before**
  `express.json()` in `index.js`, so the MAC verifies over the exact received
  bytes (re-serializing the JSON would change them and break the signature).
- **Rejects stale timestamps** (±5 min) to bound replay.
- **Dedups on `event_id` / `X-Unbound-Event-Id`** — delivery is at-least-once, so
  a repeat is a no-op. It returns `2xx` only after the event is durably accepted.
- **Tolerates unknown event types** — the vocabulary only grows within a major
  version, so unrecognized types are accepted (`2xx`) and ignored.

See the [Connect webhooks guide](https://docs.unbound.tools/guides/connect-webhooks/)
for the full contract, rotation, and retry/backoff semantics.

## Production: swap the datastore

`tokenStore.js` keeps sessions, the `cct_*` token, and the single-use `state`
nonce in a **per-process in-memory Map** — it drops on restart and does not span
multiple instances. It is the clearly-marked demo seam. For production, replace
the storage behind its functions (`setToken` / `getToken` / `clearToken` /
`setPendingState` / `takePendingState`) with your own datastore (Redis, Postgres,
an encrypted KV, …), keeping the same contract:

- keyed by the opaque session id (only ever exposed to the browser as the
  httpOnly cookie);
- the `cct_*` token is readable only server-side;
- the pending `state` nonce is single-use (read-and-delete) and short-lived.

`webhooks.js`'s in-memory `seenEventIds` dedup set is the same kind of seam:
persist processed event ids so dedup survives restarts and spans instances.

## Related Documents

- [Connect loader guide](https://docs.unbound.tools/guides/connect-loader/) — the JS loader, the `Unbound.connect` API, the event vocabulary, and the origin-pinning model.
- [Connect webhooks guide](https://docs.unbound.tools/guides/connect-webhooks/) — the webhook event vocabulary, signature recipe, rotation, and dedup contract.
