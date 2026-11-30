# Security

The trust-bearing modules: PKI/mTLS, secrets vault, sessions, crypto helpers,
and the deployment/network boundary modules.

## `pki.ts`

Purpose: the on-prem embedded CA and the server command key.

Key exports:

- `TrustMaterialError` (codes `TRUST_MATERIAL_MISSING|MALFORMED|UNSUPPORTED`),
  `loadTrustMaterial(dir)` — strict load, never creates or repairs.
- `getOrCreateCa()` — RSA-2048 self-signed CA ("VMR On-Prem CA", 10-y validity,
  `keyUsage: keyCertSign, cRLSign, digitalSignature`); dev may generate,
  production refuses. A half-present trust directory is refused in every
  environment.
- `issueDeviceCert(csrPem, deviceId)` — 1-year X.509 device cert from a
  CSR (clientAuth, CN = device id); fingerprint = sha256 over the DER.
- `validateDeviceCsr(csrInput, deviceId?)` — THE device-CSR validator
  (P1 Task 4/BE-007): parseable PKCS#10 + valid SELF-SIGNATURE + RSA only
  + ≥ 2048 bits + CN equals the device id (or a sane self-declared name on
  first enrollment); machine-readable `.code` and `.status = 400`.
- `assertIssuedCertMatchesCsr(certPem, validated)` — SPKI comparison of the
  issued cert against the CSR (500 `CERT_PUBLIC_KEY_MISMATCH` on failure).
- `ed25519PublicKeyBytes`, `keyFingerprintHex` — the one Ed25519 public-half
  validator (sha256 over decoded bytes, not base64 text) shared by
  `result-proof.ts` and the artifact paths.
- `signCommand(payloadHash)`, `verifyCommandSig(payloadHash, sig)`,
  `serverKeyId()`, `serverKeyFingerprint()` — the Ed25519 server command
  signing (`ed25519:<base64url>` format).
- `verifyPin(rawDer, expectedPin)`, `fingerprintsEqual(a, b)` — constant-time
  compares (colon/case blind).
- CRL: `revocationStateFor(serial)` /
  `revocationStateForAny(candidates)` / boolean `isRevoked(serial)` —
  THREE-state answers (`crl | crl-stale | unavailable`); `revokeDeviceCert`
  is atomic-write + propagating errors; `crl.json` cache refreshes on mtime
  or 60 s TTL, a failed read serves last-known-good for 5 s and never
  reports "not revoked" for an unreadable file.
- `getOrCreateSigningKey()`, `serverPublicKeyB64()`,
  `commandKeyRecordOnDisk(dir)`.

Invariants:

- Production boot is fail-closed: a missing/malformed trust directory
  aborts import (`Refusing to boot: TRUST_MATERIAL_MISSING|MALFORMED`).
  The one permitted write is a forward-only v0→v1 upgrade of a legacy
  command-key record (same validated key halves, non-fatal on write
  failure).
- `isRevoked` still fails open; the tri-state `revocationStateFor*` is the
  honest form, and the device gate in `main.ts` turns `unavailable` into a
  retryable 503.

## `mtls.ts`

Purpose: mTLS/EST flag gating — transport-only; the app-layer fingerprint
gate stays authoritative (default OFF, additive).

Key exports:

- `mtlsCaPath()`, `isMtlsEnabled()` — `MTLS_CA_PATH` trimmed or null.
- `tlsTerminatedAtNode({keyPath, certPath, exists})` — pure predicate
  (drives HSTS scoping).
- `mtlsServerOptions(caBundlePem)` — `{requestCert: true,
  rejectUnauthorized: false, ca}` when enabled, else `{}`.
- `isClientCertRevoked(serial, check=isRevoked)` — sync hook, never throws.
- CRL-DP: `crlDpUrl()`, `isCrlDpEnabled()`, `parseCrlDpPayload` (strict;
  anything but a JSON array of non-empty serials is `CRL_DP_MALFORMED`),
  `isClientCertRevokedAsync`, `refreshCrlDpCache` — DP list cached 5 min,
  outage backoff 60 s; on outage serves stale + emits
  `mtls.crl_dp_stale` audit event (best-effort, never throws).
- Enforce: `mtlsEnforceTenants()`, `mtlsEnforceStrictTenants()`,
  `isMtlsEnforceGlobal()`, `isMtlsEnforcedForTenant(tenantId)`,
  `isMtlsStrictForTenant`, `isLegacyExemptDevice(host, tenantId)`
  (family routing via `agentBinaryFile` — never string-equality on
  osBuild), `mtlsEnforceDeniesDevice(host, tenantId, authMethod)` — the
  deny verdict (cert presentations never denied here).

## `csp.ts`

Purpose: Helmet CSP directives for the air-gapped console. `defaultSrc`,
`styleSrc`, `fontSrc`, and `scriptSrc` are `'self'` only; the console self-hosts
its fonts and no external CDN is allowed.

Key exports: `cspDirectives` and `getCspConfig()`.

The Next console's `frontend/csp.js` separately allows `'self'` plus the
build-time `NEXT_PUBLIC_API_URL` origin in `connect-src`. No AI provider origin
is added. A runtime API override must match that baked origin; changing origins
requires a rebuild or an explicit CSP change.

## `csrf.ts`

Purpose: CSRF origin check for cookie-authenticated writes (FE-032).

Key exports:

- `cookieValue(rawCookie, name)` — parses the Cookie header.
- `isCookieAuthenticated(headers)` — true when cookie `vmr_token` is the
  credential (Bearer/cert clients are excluded).
- `csrfOriginVerdict({method, headers, allowedOrigins})` — verdict
  `{blocked, code:'CSRF_ORIGIN_REFUSED', message}` or `{blocked:false}`.
  The primary defense is the `SameSite=Lax` cookie; this guard only adds
  strictness when a `Origin`/`Referer` is present and disallowed, and
  allows cookie-less non-browser clients (Origin+Referer present is what a
  cross-site browser write always carries).

## `vault.ts`

Purpose: at-rest envelope encryption for `SecretVault` rows. New values use
AES-256-GCM with a fresh 32-byte DEK per seal and a KEK from the configured key
ring. The stored shape is
`v2.<kid>.<payload-iv>/<payload-ciphertext>/<payload-tag>.<wrapped-dek-iv>/<wrapped-dek-ciphertext>/<wrapped-dek-tag>`;
legacy `iv:ciphertext:tag` rows remain readable under kid 1 until rewrap.

Key exports:

- `seal(plaintext, keyName?)` / `open(ciphertext, keyName?)` — seal a v2
  envelope or open v2/legacy ciphertext. The vault row key is payload AAD; the
  kid is DEK-wrap AAD. Opening failures are typed and carry no secret material.
- `setSecret(key, plaintext)` / `getSecret(key)` / `deleteSecret(key)` — durable
  `SecretVault` persistence with a five-minute Redis/memory plaintext cache.
- `clearVaultCache(key?)` — invalidate one entry or the `vmr:vault:*` namespace.
- `rewrapAllSecrets()` — compare-and-set rewrap under the active ring key.
- `isVaultConfigured()` — true only for a present, valid configured key source;
  the lab fallback is deliberately not reported as configured.
- Secret readers: `getJwtSecret()`, `getEnrollSecret()`,
  `getWebhookSecret()` — lazy, fail-closed in production.

Invariants:

- `VAULT_KEYS="<kid>:<64-hex>,..."` plus `VAULT_ACTIVE_KEY_ID` is authoritative
  when present. Without it, `VAULT_MASTER_KEY` remains kid 1 (64-hex decoded
  byte-identically; other strings keep the legacy SHA-256 derivation). The
  `JWT_SECRET` derivation is lab-only. Production refuses placeholders and ring
  entries made from one repeated byte; deployment preflight validates the same
  authoritative ring and still requires `VAULT_MASTER_KEY`.
- On a cache hit, `getSecret` may serve within the TTL. On a cache miss, a
  configured database that is unavailable, unreadable, or missing its
  `SecretVault` model fails closed. An existing unopenable row also fails closed;
  only a genuinely missing row may use the environment fallback. Durable
  set/delete/rewrap operations also refuse when the configured database is
  unavailable or its model is missing.
- With `DATABASE_URL` and `REDIS_URL` both configured, a Redis outage or failed
  `GET`/`SETEX`/`DEL`/`SCAN` throws `VAULT_CACHE_UNAVAILABLE`; plaintext is not
  silently served from process-local state. No-database demo mode and an
  explicitly single-instance deployment without Redis may use memory.
- `DEL` precedes durable set/delete/rewrap, so failed invalidation aborts before
  the mutation. Whole-cache invalidation requires `SCAN` and refuses success on
  `SCAN`/`DEL` failure. A post-commit `SETEX` failure reports failure even though
  the new row is durable and the cache is cold.
- Get/set/delete/rewrap share a per-key **process-local** lock. Cross-process
  read/write races remain; multi-instance deployments need a distributed lock or
  versioned cache keys. See
  [`decisions/2026-11-25-secret-key-hierarchy.md`](../decisions/2026-11-25-secret-key-hierarchy.md).

## `modules/ai/crypto.ts` + `credentials.ts`

Purpose: provider-key envelope sealing/opening and scope-bound credential
resolution for `AiCredential`, using the existing secret-box v2/key-ring
hierarchy without the generic plaintext cache.

Key exports:

- `aiCredentialAad(tenantId, scopeKey, provider)` — exactly
  `ai:<tenantId>:<scopeKey>:<provider>`; validates tenant/scope/provider shape.
- `sealAiCredential(plaintext, aad, ring)` — fresh-DEK v2 seal; rejects generic
  vault AAD.
- `openAiCredential(ciphertext, aad, ring)` — v2-only open; legacy
  `iv:ciphertext:tag` is rejected.
- `rewrapAiCredentials(ring, db)` — scans non-null `secretEnc`, authenticates
  active-kid rows, rewraps old-kid rows, and updates by `id` plus exact old
  ciphertext. Returns the existing
  `{scanned,rewrapped,alreadyActive,conflicts,failed}` counts.
- `resolveAiCredential` / `resolveAiCredentialForScope` — enabled personal →
  enabled team → optional environment, or one exact saved scope for save-and-test.

Invariants:

- Persisted AI secrets live only in `AiCredential.secretEnc`, never
  `SecretVault`, `PlatformSetting`, logs, audit, API responses, or a plaintext
  cache. The optional environment fallback remains process configuration and is
  not persisted by the AI module.
- Personal rows cannot store `baseUrl`/`networkMode`; custom/local personal
  credentials inherit only an enabled matching team endpoint. A tenant key is
  never paired with a personal URL.
- Blank key updates preserve ciphertext. A provider change opens with old AAD
  and re-seals with new provider AAD before the durable update.
- `rewrapAllSecrets()` merges AI counts; any AI failure/conflict preserves
  `VAULT_ROTATION_INCOMPLETE`.
- Full team endpoint metadata is TenantAdmin/SuperAdmin-only and is omitted from
  the stricter audit projection.

Pins: `backend/src/modules/ai/crypto.test.ts`,
`backend/src/modules/ai/credentials.test.ts`.

## `vault-transit.ts`

Purpose: flag surface for HashiCorp Vault transit behind
`VAULT_TRANSIT_URL` (default OFF, stubbed).

Key exports: `transitUrl()`, `isTransitEnabled()`, `transitSeal(pt)` →
`{ciphertext, via:'local', stub}`, `transitOpen(ct)`, `__resetTransitForTests()`.
With the env set it warns once and still seals with the LOCAL AES-GCM
backend — no network attempted, air-gap safe.

## `session.ts`

Purpose: current-state session resolution (P1 Task 3/BE-005).

Key exports:

- `resolveSessionUser(payload)` — `SessionVerdict`
  (`{ok:true,user}|{ok:false,status,code}`); never throws — infra failure
  answers `{status:503, code:'AUTH_SESSION_UNAVAILABLE'}`.
- `DEFAULT_SESSION_VERSION = 1`.
- The revocation tuple is UNCONDITIONAL: row exists, `enabled !== false`,
  `sessionVersion === ver`, role matches the claim. A claim-less token is
  rejected (`AUTH_SESSION_UNVERIFIED`).
- `resolveMissingRow(sub, ver, payload)` — the one deliberate exception:
  the non-production demo identities from `lib/demo-users.ts`
  (`isDemoFallbackEnabled()` false in production).

## `totp.ts`

Purpose: RFC 4648 base32 + RFC 6238 TOTP (SHA-1, 6 digits, 30 s, ±1 step
drift).

Key exports: `base32Encode`, `base32Decode`, `verifyTotp(secretB32, code,
now?)` (constant-time compare), `totpAt(key, step)`, `generateMfaSecret()`
(20 random bytes), `otpauthUrl(secret, email, issuer='VMR')`.

## `cap.ts`

Purpose: fallback-store bound — in-memory arrays that stand in for DB
tables during an outage must not grow without limit.

Key exports: `FALLBACK_STORE_CAP = 10000`,
`capArray(arr, max?, store?)` (shifts oldest, warns, increments
`getFallbackDroppedTotal()`), `getFallbackDroppedTotal()`.

## `idempotency.ts`

Purpose: `IdempotencyKey` header handling (key+hash(payload), 24 h TTL,
409 duplicate).

Key exports:

- `checkIdempotency(key, payload)` — returns `IdempotencyCheck`
  (`{duplicate, existing?, payloadHash, composite, state, durable}`).
  THE RESERVATION IS TAKEN BEFORE THE SIDE EFFECT: `create` (never
  `upsert`) so the DB unique index arbitrates; a losing racer gets
  `duplicate:true` with `state: 'in_flight' | 'completed'` (and `durable`).
  A lease expires after `CLAIM_LEASE_MS` (60 s, exported); `storeIdempotency`
  promotes the lease to a full 24 h record (`TTL_MS`).
- `storeIdempotency(key, payload, responseJson?)` — memory + durable upsert.
- `getIdempotencyKeyFromReq(req)`, `extractPayloadForIdempotency(req)`,
  `cleanupMemStore()`, `__resetMemStoreForTests()`.

Invariants:

- BE-014: the reservation happens in `checkIdempotency` itself (before the
  business write), so two identical overlapping requests cannot both pass.

## `errors.ts`

Purpose: error taxonomy + the funnel body.

Key exports:

- `VmrError` with `CODE_STATUS` table (VALIDATION 400, NOT_FOUND 404,
  CONFLICT 409, DUPLICATE_OPEN_TASK/FINDING_NOT_REMEDIABLE 409,
  WINDOW_BLOCKED/FROZEN 423, RATE_LIMITED 429, TIMEOUT 408, UPSTREAM_UNAVAILABLE
  502, DB_UNAVAILABLE/BREAKER_OPEN/OPERATION_RUN_* 503, INTERNAL 500 …).
  Constructed at the raise site (see `operation-run.ts` for why).
- `toErrorBody(e)` — the flat `{error, code}` body: `VmrError` passes
  through; Prisma "can retry" codes
  (P1001/P1002/P1008/P1011/P1017/P2024/P2028/P2034/P2037, and
  `PrismaClientInitializationError`) → `503 DB_UNAVAILABLE`; Zod errors →
  VALIDATION/400; legacy `{status, error}` shapes mapped to codes; else 500
  INTERNAL.
- `warn(tag, err, maxLen)` — the structured console.warn replacement.

## `deploy-contract.ts`

Purpose: THE ONE deployment contract (P1 Task 33).

Key exports:

- `resolveDeploymentContract(env, now)` — resolves mode
  (`production|development|test`), `publicUrl` (`VMR_PUBLIC_URL`, legacy
  `SERVER_URL`), `consoleUrl` (`VMR_CONSOLE_URL` or a single `CORS_ORIGIN`
  entry), `apiBase`, `agentServerUrl`, `corsOrigins` (+ always-on
  `LOOPBACK_CONSOLE_ORIGINS`), `tls` (with `coversPublicHost/coversConsoleHost`
  via `certificateCoversHost`, which handles IP literals through SAN
  comparison), `problems` (production blockers: missing/malformed
  origins, `*_NOT_HTTPS`, scheme mismatch, API-base mismatch, TLS missing
  or mismatched/expired/not-yet-valid, TLS SAN missing, secret problems —
  `JWT_SECRET`/`ENROLL_TOKEN_SECRET` forbidden-default, too short,
  `VAULT_MASTER_KEY` missing, `VAULT_KEY_INVALID` for an invalid authoritative
  `VAULT_KEYS` ring (including placeholders, malformed ids, and production
  repeated-byte keys), required `WEBHOOK_SECRET` when `N8N_WEBHOOK_URL` is set,
  `DEPLOY_MODE_AMBIGUOUS` for near-miss `prod` values), `warnings`
  (development honesty).
- `deploymentBlocked`, `corsOriginAllowed`, `deploymentHealth` (no paths),
  `formatPreflightReport`, `enforceDeploymentContract` (the boot gate,
  throws `DeploymentContractError`).

Invariants:

- Dev deployments never collect problems (refusing a local launcher would
  be a bug; calling it a security boundary would be a lie).
- Production refuses to boot on any problem; the exact-string 'production'
  matters (near-miss `prod` is refused, not downgraded).

## `net.ts`

Purpose: origin/address seam for what agents may be told (AG-007).

Key exports:

- `getLanUrls(port, ifaces?, preferredIp?)` — LAN-reachable IPv4 URLs for
  this host, ranking: default-route address > physical NICs > private
  ranges; skips loopback/link-local/non-IPv4; `preferredIp` is ORDERING
  ONLY (never membership) because the OS routing table names the adapter
  the host actually uses.
- `probeDefaultRouteAddress(timeoutMs=750)` — UDP `connect` to 1.1.1.1 +
  `address()` (no packet sent); never rejects — answers null on failure.
- `agentServerOrigins(port?, ifaces?, preferredIp?)` /
  `agentServerAddresses(...)` — the agent-facing allow-list: ONE
  configured origin, or (dev only) LAN discovery; production with no
  configured origin answers EMPTY (fail closed).
- `enrollmentAddresses(port?, ifaces?, preferredIp?)` /
  `enrollmentServerUrls(...)` — the CONSOLE wizard's widened list (never
  the agent allow-list; non-virtual adapters only while a physical NIC
  exists); `widening` is published in the payload via `widensOrigin()`.
- `enrollmentPayload(opts)` — the route's whole decision, injectable
  `probe` (test seam `VMR_TEST_ROUTE_PROBE_IP` honored only in test).
- `isAllowedServerOrigin(candidate, configured, primaryScheme)` — exact
  origin equality (scheme + host + effective port); `https` primary never
  admits `http`.
- `normalizePublicOrigin`, `configuredPublicUrl` (production answers null
  for a non-https origin), `resolveBootstrapOrigin`,
  `assertBootstrapOriginQuery` (rejects caller-selected `?serverUrl=` in
  production with `BOOTSTRAP_ORIGIN_CONFLICT`), `resolveServerUrl`
  (dev: Host/loopback/LAN fallbacks; production: configured-or-throw
  `BOOTSTRAP_ORIGIN_UNCONFIGURED`), `isLoopbackOrigin`.
- `BootstrapOriginError` (`BOOTSTRAP_ORIGIN_CONFLICT | UNCONFIGURED`),
  `scriptOneLine`/`escapePsDoubleQuoted`/`escapePsSingleQuoted`/
  `escapeShDoubleQuoted`/`escapeShSingleQuoted` — newline-free,
  length-capped escapes for install-script bakes (Host-header values are
  attacker-controlled too).

Invariants:

- Two origin lists that must not be merged: `agentServerOrigins` (pinned)
  vs `enrollmentAddresses` (offered-only widening, bounded by production +
  https).

## `public-destination.ts` + `modules/ai/egress.ts`

Purpose: the pinned direct dial used for AI discovery/chat. It is the streaming
sibling of the validated-public destination path, not an unvalidated `fetch`.

Key exports:

- `requestPinnedPublicUrlStream(...)` — public-only call-time DNS resolution,
  socket-address pinning, connected-peer re-check, redirect refusal,
  abort/timeout propagation, and a web-standard `Response`/byte stream. The AI
  caller enforces HTTPS before invoking it.
- `requestPinnedLocalUrlStream(...)` — the local-mode sibling used only after
  the AI exact-origin/operator-switch gate; private/loopback targets are allowed
  only there, while metadata/link-local remain blocked.
- `requestAiUrl(url, init, policy, networkMode, provider, allowQuery?)` — AI URL
  validation, selected-preset/custom-host authorization, local exact-origin
  authorization, timeout/byte-cap wrapping, and sanitized AI error mapping.

Invariants:

- Public AI egress is HTTPS-only. Only the selected preset contributes an
  implicit fixed host; `custom` contributes none and needs
  `VMR_AI_EGRESS_ALLOWLIST`.
- Every request resolves and pins again. A host that was public at save time but
  is private now is refused.
- Redirects are never followed; a caller-supplied `Host` header is removed so
  the validated URL remains authoritative.
- Local mode requires `VMR_AI_ALLOW_LOCAL_EGRESS=1` and an exact origin in
  `VMR_AI_LOCAL_ORIGINS`. The list is operator-managed and cannot be widened by a
  tenant admin.
- The response cap counts bytes actually read, not only `Content-Length`.
- The direct path does not inherit `HTTPS_PROXY` and never falls back to an
  unvalidated proxy.
- AI tests use the in-process `VMR_TEST_AI_FIXTURE=1` transport or an injected
  transport; production refuses the fixture before transport/network use.

Pins: `backend/src/lib/public-destination-streaming.test.ts`,
`backend/src/lib/public-destination-inspection.test.ts`,
`backend/src/modules/ai/egress.test.ts`, `backend/src/modules/ai/models.test.ts`.

## `realtime.ts`

Purpose: realtime command push — agent long-poll (`waitForCommands`) woken
instantly on dispatch (`pushCommands`); optional Redis pub/sub fan-out for
multi-instance HA.

Key exports:

- `waitForCommands(deviceId, timeoutMs)` — blocks up to `timeoutMs`
  (capped at 30 s), resolves `null` on timeout; registers a local waiter.
- `pushCommands(deviceId, commands)` — resolves local waiters, returns
  `delivered`; `publishCommands` is fire-and-forget to Redis. This is the only
  source of `delivered:true` in the command bus.
- `hasWaiter(deviceId)`; `realtimeChannel`, `serializeCommands`,
  `parseCommands`.

Invariants: no Redis → behavior identical to in-process; every Redis path
is best-effort and never throws into callers; `delivered:false` means
"still queued", not "lost".

## `oidc.ts`

Purpose: OIDC/SAML + SCIM flag surface (default OFF).

Key exports:

- `oidcIssuer()`, `oidcClientId()`, `isOidcEnabled()`, `oidcStatus()`
  (`{enabled, issuer, localJwt:'unchanged', mode:'off'|'stub',
  scim:'stub'}`), `oidcRoutes()` — always `[]`: no half-wired auth path is
  mounted. `AUTH_OIDC_ISSUER` + `AUTH_OIDC_CLIENT_ID` enable the flag;
  local JWT auth stays the only verifier (see
  `docs/adr/0017-spec-drift-closure.md`).
