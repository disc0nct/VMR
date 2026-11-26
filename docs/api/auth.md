# VMR API — Auth, Sessions, Enrollment, Heartbeat

Auth semantics for the `/api/v1` surface. Reference: route map in [README.md](README.md).

## 1. Authentication models — user JWT vs device identity

Two credentials exist, and the global gate (`backend/src/main.ts`) routes by URL shape:

| Model | How it authenticates | Typical paths |
|---|---|---|
| **User JWT** | HS256 JWT signed with the server `JWT_SECRET`, issued at login, `Authorization: Bearer <token>` or the `vmr_token` cookie | `/api/v1/auth/me`, all write routes, most read routes |
| **Device identity** | `X-VMR-Cert-Fingerprint` header pinned to the enrolled `Device.certFingerprint` (colon/case-blind compare), or the presented mTLS client cert (`req.socket.authorized`), or a user-JWT fallback | `/api/v1/agents/:id/heartbeat`, `/api/v1/agents/:id/inventory`, `/api/v1/agents/:id/result`, `/api/v1/agents/:id/posture`, `/api/v1/remediations/:id/result`, `/api/v1/agent/*` discovery mirrors |

The `agentPath` regex (`backend/src/main.ts:209`):

```
/^\/api\/v1\/(agents\/[^/]+\/(heartbeat|inventory|result|posture)|remediations\/[^/]+\/result($|\?)|agent\/)/
```

Notes:

- `/api/v1/enroll*` is deliberately **not** an agent path — the enrollment alias accepts the enroll token in the body, not the gate.
- Resolvable task ids on result paths fail closed (401); unknown device ids fall through to a uniform route 404 (no existence leak).
- The fingerprint pin is compared against `Device.certFingerprint` in the DB; a revoked cert is refused by `lib/pki.ts` and `lib/mtls.ts`.

## 2. Login — `POST /api/v1/auth/login`

Body: `{ email, password, totpCode? }` (Zod-validated; 400 on bad shape).

Semantics:

1. Brute-force guard: 5 attempts / 5 min per `${ip}:${email}` (`RateLimiterMemory`, Redis-backed when `REDIS_URL` is set). Rejection is HTTP 429 with `Retry-After` + `X-RateLimit-Limit/Remaining`.
2. Constant-time compare: `bcrypt.compare(password, user.passwordHash || DUMMY_HASH)` — an unknown email still compares against a fixed dummy hash so timing does not enumerate accounts.
3. MFA: if `user.mfaEnabled`, a valid TOTP code is mandatory — missing code answers `401 { mfaRequired: true }`, invalid code answers `401 { error: 'Invalid MFA code', mfaRequired: true }`.
4. On success: a JWT is signed `{ sub: user.id, email, role, tenantId, ver: user.sessionVersion }` with 8h expiry. The body returns `{ token, user }`; the token is also set as the HttpOnly `vmr_token` cookie (maxAge 8h, `SameSite=Lax`, `Secure` only over TLS; dev HTTP stays without Secure).

Session-binding: `ver` binds the token to the user's current session version. Every authenticated surface reloads the user (`resolveSessionUser`) and requires the match, so a password change, role change, demote or user delete revokes all tokens immediately.

## 3. Logout — `POST /api/v1/auth/logout`

Pre-auth by design. Revokes whichever credential the caller presented (Bearer header first, then cookie), and clears the `vmr_token` cookie mirroring the login cookie attributes (including `Secure`). SameSite=Lax means a foreign page cannot log a victim out via a cross-site POST.

## 4. MFA (`/api/v1/auth/mfa/*`)

All three are user-authenticated writes (`mfaVerify` = JWT + revocation check + session-version check):

- `POST /mfa/setup` — generates a new TOTP secret (`generateMfaSecret`) + `otpauth://` URL (`otpauthUrl(secret, email)`). For an MFA-disabled account it stores the seed in `mfaSecret` with `mfaEnabled: false` until confirmed. For an MFA-enabled account it requires the account password or a valid current TOTP in the body, and stages the replacement only in `mfaPendingSecret`; the active seed and `mfaEnabled: true` remain untouched. Requires DB (503 when unavailable).
- `POST /mfa/enable` — requires a valid TOTP code against the pending seed when present (otherwise the stored seed); 400 "Run /mfa/setup first" if missing. Promotion is one conditional write that copies the pending seed to `mfaSecret`, clears pending, and keeps MFA enabled; a superseded pending seed answers `409 MFA_SETUP_CHANGED`.
- `POST /mfa/disable` — requires the current password, clears both the active and pending seeds, and reads the persisted row back before answering `{ ok: true, mfaEnabled: false }`.

MFA state changes are identity mutations: the current-state check (`resolveSessionUser`) means a token minted before a demote/disable/delete cannot change MFA state.

## 5. Enrollment token — `POST /api/v1/auth/enroll-token`

User write with roles SuperAdmin|TenantAdmin|Operator. Issues a single-use enroll token used by the agent's enrollment endpoints.

## 6. Device enrollment — `POST /api/v1/enroll`, `/api/v1/auth/enroll`, `/api/v1/auth/enroll/validate`

Two entry points (both pre-auth, both guarded by the 10/5-min-per-IP enroll limiter): the legacy `POST /api/v1/enroll` and the alias `enrollRouter` mounted at `/api/v1/enroll` (`POST /`, `POST /enroll`, `POST /enroll/validate`).

Flow (agent side: `agent/supervisor/main.go enroll()`):

1. **Agent generates a real RSA-2048 keypair + CSR** (`x509.CreateCertificateRequest`, CN = hostname, O = VMR, OU = device).
2. The agent **pre-generates its Ed25519 result key** (`loadResultIdentity`) before the request goes out (AG-003).
3. `POST /api/v1/enroll` with body `{ enrollToken, csr, ...basicSystemInfo() }` (os, osVersion, arch, hostname, ipAddress, collectors).
4. Server responds `{ deviceId, deviceCert, caChain, serverPublicKey, certFingerprint, resultKeyChallenge }`.
5. The agent **persists the identity set atomically**: `device.key`, `device.crt`, `ca.crt`, `device_fingerprint`, plus the result key files (`result.key`, `result_key_fingerprint`). Failure = refuse to run.
6. The agent derives a leaf SPKI pin from the chain's first (leaf) cert if none is configured (`enrollPinForChainPEM`).
7. The agent redeems `resultKeyChallenge` via `POST /api/v1/agent/result-key` with `{ deviceId, challenge, resultKeyId, resultPublicKeyB64, resultKeyProof }` (AG-003). The proof binds `enroll-result-key-v1|<challenge>|<deviceId>|<tenantId>`. On `RESULT_KEY_ALREADY_BOUND` (cloned VM image), the agent generates a fresh key and retries once (`registerResultKeyWithRotation`).
8. If the server advertises a `serverKeyFingerprint` and the configured pin mismatches it, the agent refuses all commands until the operator corrects trust.

### EST enrollment (mTLS)

`POST /api/v1/agent/est/simpleenroll` and `/simplereenenroll` — the agent presents a client cert + CSR (`est.go`). Used by agents with `-server` EST mode; `estRouter` is mounted at `/api/v1/agent/est`.

## 7. Heartbeat — `POST /api/v1/agents/:id/heartbeat?wait=25000`

The agent's long-poll liveness + command-delivery channel (`heartbeat()` in main.go). Client: `tryPostPoll` with a 45s client timeout (server holds up to 25s, TLS/handler headroom on top).

Request body (agent → server): `{ status: "online", agentSha256, agentVersion, inventoryHash?, disk?: {freeMb}, provision?, postureLastAuditAt/Tool/ToolVersion?, certRenewalOverdue?, unresolvedAttempts? }`.

Server response: `{ commands: CommandEnvelopeV1[], serverPublicKey, serverUrls? }` — pushed commands plus the self-healing server key + advertised failover addresses.

Semantics:

- Device identity gate via `X-VMR-Cert-Fingerprint` (or cert, or write-role JWT fallback).
- `serverUrls` merge is fail-safe: only origins the operator already configured can be advertised (AG-007; `failover.go merge()`).
- 4xx/5xx handling: `noteDeviceStatus` (404×3 → os.Exit for re-enroll), `heartbeatShouldBackoff` on 4xx, backoff ladder 30s→480s on repeated failures (`heartbeatBackoff`).
- Commands in the heartbeat are processed per the AG-001 order (verify → allow-list → dedup → execute); see [contracts.md](contracts.md) and `docs/agent/command-verification.md`.

## 8. Read gate and RBAC

- **Read gate** (`backend/src/main.ts:225`): `PUBLIC_READ = process.env.VMR_PUBLIC_READ === 'true'` — opt-in. When false, GETs require auth. Applies globally at the `/api/v1` gate.
- **PRE_AUTH_ROUTES** (exact method+path allow-list): `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/enroll`, `POST /api/v1/auth/enroll/validate`, `POST /api/v1/enroll`, `POST /api/v1/enroll/enroll`, `POST /api/v1/enroll/enroll/validate`.
- **RBAC** (`WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator']`): writes require the write roles; **Auditor and Viewer are read-only**. Router-level RBAC is noted per route in the route map.
- **Agent-path JWT fallback**: device-identity paths also accept a write-role user JWT (dashboard acting for a device). Read-only JWTs get 403 on agent paths.
