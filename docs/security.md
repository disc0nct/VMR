# Security

One gate, three credentials. Console-facing documentation; for backend files
use `backend/src/lib/*` paths.

## Authentication model — `backend/src/main.ts` + `backend/src/lib/session.ts`

Three credentials, one gate:

| Credential | Used by | How it is proved |
|---|---|---|
| User JWT (+ HttpOnly session cookie) | Console (`components/api.ts`), `vmrctl` | HS256 signature, revocation check, live session row |
| Device identity | Agent (Go) | `X-VMR-Cert-Fingerprint` pinned to the enrolled `Device.certFingerprint`, or verified TLS client cert when `MTLS_CA_PATH` is set |
| Enroll token | First contact | Pre-auth route, IP-guarded, single-use claim |

- **Reads** require a valid session unless `VMR_PUBLIC_READ=true`. **Writes**
  require a write role (`WRITE_ROLES = ['SuperAdmin','TenantAdmin','Analyst','Operator']`
  in `main.ts:226`); `Auditor`/`Viewer` are read-only.
- **Session liveness is a DB check** (`lib/session.ts`): a token is
  authorized only when the current `User` row exists, is `enabled`, and its
  `sessionVersion` matches the JWT claim. Deletion, disable, role or
  password change, or logout rotation → 401. Tokens without a `ver` claim are
  rejected (upgrade path, fail-closed).
- **Agent-path JWT fallback is narrower than a user session** (`main.ts`):
  requires a write role, a live session, and a JWT whose tenant matches the
  device. A read-only Viewer/Auditor token gets 403, not a device identity.
- **Device failure semantics are deliberate**: unknown device → route 404
  (no existence disclosure); resolvable task ID with unknown device → 401;
  unreadable DB/CRL/tenant → **503**.
- **Session cookie**: `HttpOnly`, `SameSite=Lax` everywhere (correct even for
  `:3000 → :3001`; `None` would reopen cross-site CSRF). `Secure` only when
  the transport is genuinely HTTPS.
- **Legacy alias**: `/agents` = device router; `/enroll` = enrollment-only.

## CSRF — `backend/src/lib/csrf.ts`

The session cookie is `SameSite=Lax`, so browsers won't attach it to
cross-site POSTs — that is the primary defense. `csrf.ts` adds the layer on
top: for cookie-authenticated **writes** it requires `Origin`/`Referer` to be
on the allow-list when present; non-browser clients (curl with cookie jar,
Bearer/device-cert) are untouched.

## CSP — `backend/src/lib/csp.ts` (via helmet)

Helmet with HSTS (2y, includeSubDomains, preload) + CSP `default-src 'self'`,
`styleSrc 'self'`, `fontSrc 'self'`, `scriptSrc 'self'`,
`frameAncestors 'none'`, `objectSrc 'none'`. The console self-hosts its fonts;
no external style/font host is allowed. Air-gapped by default.

## Origin allow-lists — `backend/src/lib/deploy-contract.ts` + `lib/net.ts`

- **CORS allow-list** is derived from the deployment contract; the loopback
  console origins (`http://localhost:3000`, `http://127.0.0.1:3000`,
  `http://[::1]:3000`) are always allowed, and `CORS_ORIGIN` can only add.
  A disallowed origin gets a clean 403, not a headerless 500.
- **Agent-facing origin list** (`lib/net.ts` `agentServerOrigins`) and the
  console enrollment list (`lib/net.ts` `enrollmentAddresses`) are
  deliberately separate — see `lib/net.ts` comments (the wizard never infers
  trust from a label; an agent enrolled with an unlisted `?serverUrl=` gets
  exactly ONE origin in its failover pool).

## PKI — `backend/src/lib/pki.ts` (CA, command key, CRL)

Trust material (`data/pki/ca.crt`, `ca.key`, `commands.ed25519.json`;
overridable via `VMR_CA_DIR`) is validated at **module import** in
production: missing/malformed material aborts the boot
(`Refusing to boot: TRUST_MATERIAL_MISSING|MALFORMED|UNSUPPORTED`). A
forward-only v0→v1 upgrade of a pre-version command key rewrites the same
validated halves; malformed or half-disagreeing records are refused and
left untouched. `isRevoked` reads the file CRL; the CRL distribution point is
`VMR_CRL_DP_URL` (async consult, stale-cache + warning on outage).

## mTLS — `backend/src/lib/mtls.ts`

Default OFF. `MTLS_CA_PATH` set = server **requests** (not requires) client
certificates via TLS `requestCert`; the app-layer fingerprint gate stays
authoritative. The agent dials with its EST-issued device cert
(`agent/supervisor/est.go`); CRL revocations are enforced server-side.

## Vault — `backend/src/lib/vault.ts` + `secret-box.ts`

New `SecretVault` values are AES-256-GCM envelopes with a fresh DEK per secret:
`v2.<kid>.<payload-iv>/<payload-ciphertext>/<payload-tag>.<wrapped-dek-iv>/<wrapped-dek-ciphertext>/<wrapped-dek-tag>`.
Legacy `iv:ciphertext:tag` values remain readable under kid 1 until rewrap.
`VAULT_KEYS` + `VAULT_ACTIVE_KEY_ID` is authoritative when present; otherwise
`VAULT_MASTER_KEY` remains kid 1. Production refuses placeholders and ring
entries made from one repeated byte, and the backend deployment preflight
validates the same ring while still requiring `VAULT_MASTER_KEY`.

Integration credentials are a first-class vault consumer. `PUT
/api/v1/settings/integrations/:provider` writes provider fields under
`integration:<provider>:<field>` and commits the corresponding
`integration.credential_set` audit in the same transaction; an empty string
deletes the row and restores the environment fallback. Adapters resolve the
vault row before the environment value, so an operator rotation takes effect
without an environment edit or restart. Status reads never return secret
plaintext. The authenticated SuperAdmin `POST /api/v1/settings/vault/rotate`
route is the key-ring rewrap entry point and records `vault.keys_rewrapped`.
A run with any failed or conflicting row answers `409 VAULT_ROTATION_INCOMPLETE`,
records `vault.rotation_incomplete`, and must not be treated as safe to retire
the previous key.

On a cache hit, a secret may be served for up to five minutes. On a cache miss,
a configured database outage, read error, missing `SecretVault` model, or
existing unopenable row fails closed; only a genuinely missing row may use the
environment fallback. Durable set/delete/rewrap also refuse when the configured
database is unavailable or its model is missing. With both `DATABASE_URL` and
`REDIS_URL` configured, Redis `GET`/`SETEX`/`DEL`/`SCAN` failures fail closed
rather than silently using process-local plaintext. The per-key lock is
process-local, so cross-process races remain. Invalidation on set/delete/rewrap
is immediate in the writing process and for the shared Redis key, but another
backend process that already holds a plaintext memory entry may serve it for up
to the five-minute TTL; immediate cross-instance revocation needs pub/sub or
versioned cache keys, which remain out of scope. A post-commit `SETEX` failure
leaves the new row durable but reports an ambiguous failure to the caller.
Rotation guidance and the exact residuals are in
[`decisions/2026-11-25-secret-key-hierarchy.md`](decisions/2026-11-25-secret-key-hierarchy.md).

## Deploy contract — `backend/src/lib/deploy-contract.ts`

Resolved once at boot (`resolveDeploymentContract`) and the single source for
CORS, `/health`, installer origins, and the production refusal. Production
(`NODE_ENV=production`) refuses to boot on any contract violation;
`run-windows.ps1 -Production` runs a separate prerequisite gate **before**
install/build. That launcher gate does not yet validate `VAULT_KEYS`; the
backend contract validates the authoritative ring before listening.
See [`docs/deployment.md`](deployment.md) for the surface area and
[`backend/src/lib/deploy-contract.ts`](../backend/src/lib/deploy-contract.ts) for
the exact checks.
