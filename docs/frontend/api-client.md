# API client (`components/api.ts`)

Single source of truth for the backend base URL, auth headers, and the
success-response contract. This is what every page calls — there is no
per-page re-derivation.

## Base URL resolution — first non-empty wins

`getApiBase()`:

1. `window.__VMR_API_URL` — the **runtime override** from
   `/runtime-config.js` (served by the Next app from `frontend/public/`; a
   Docker/on-prem operator can override the API base at runtime, subject to the
   build-time CSP origin constraint below).
2. `process.env.NEXT_PUBLIC_API_URL` — the **build-time default** (a Docker
   build `arg`, passed in `docker-compose.yml`; must equal
   `<VMR_PUBLIC_URL>/api/v1`).
3. `http://localhost:3001/api/v1` — local dev fallback.

The console CSP is generated at build time from the same
`NEXT_PUBLIC_API_URL`. A runtime override must therefore use the **same origin**
as that baked value. Pointing `/runtime-config.js` at a different API origin does
not widen `connect-src`: the browser blocks the request. Rebuild the frontend (or
deliberately change its CSP) when moving API origins. AI chat/test/model calls
use this VMR API transport; no AI provider origin is ever added to the console.

`API` is a lazy `Proxy` over the base, so every read
(`` `${API}/path` ``, `.replace`, …) re-resolves — a runtime override set
after import still applies (a frozen import-time string is the bug it fixed).
New code should prefer `getApiBase()` directly.

## Auth

- `authHeaders()` returns `{ Authorization: "Bearer <token>" }` when a token
  is in `localStorage["vmr_token"]`; the token feeds the header only.
- `fetchApi`/`fetchNoContent`/`fetchRaw` send `credentials: "include"`, so the
  backend's **HttpOnly `vmr_token` cookie** rides along too (either
  credential suffices).
- `notifyAuthChange()` dispatches the `vmr-auth-change` event the auth
  provider listens to (login, logout, stale-session wipe).

## The success contract

A 2xx is not success until the body is usable. `fetchApi` rejects a
`API_CONTRACT_ERROR_CODE` (`INVALID_API_RESPONSE`) when the body is:

- not parseable JSON, or is JSON `null`/`undefined`
- a non-JSON content type (a proxy's HTML 200)
- a bodiless 204/205 on a route that promises a JSON body

`requireArrayField(body, field, path)` / `requireArrayBody(body, path)` are
the shape checks for lists — a **missing** key is a failure, never an empty
list, so a broken transport cannot render as a healthy empty table.
`describeApiFailure` gives one operator-readable line per failure class.

## Error envelope

Non-2xx throws `Error` with `.status`, plus the server's machine-readable
`.code` and `.details` when present (flat shape from `middleware/errorHandler.ts`).
`httpError` deliberately never echoes the body (it may carry a session cookie
or internal URL).

## 401 bounce

`bounceToLoginOn401` — on a 401, `fetchApi` drops the stale `vmr_token` and
`vmr_user` from localStorage and navigates to
`/login?next=<path+search>`. Auth flows (login, session watchdog) must NOT use
`fetchApi` — they read 401s as data and would loop.

## Raw + no-content siblings

- `fetchRaw(path, init)` — same base/auth/credentials, returns the raw
  `Response` (CSV export, evidence-bundle download, and the AI normalized-SSE
  transport).
- `fetchNoContent` — for routes DECLARED 204-only; the AI credential Modal uses
  it for `DELETE /ai/credentials/me` and
  `DELETE /ai/credentials/tenant-default`.

## Usage notes

- `init.json` sets `Content-Type: application/json` and serializes.
- A caller-supplied `init.signal` reaches `fetch` (the one supported
  cancellation path — for stale reads; see `lib/latest-request.ts`).
- See `components/api.test.ts` for the behaviour contract.
