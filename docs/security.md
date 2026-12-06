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

The Next console has its own CSP: `connect-src` is `'self'` plus the origin of
the build-time `NEXT_PUBLIC_API_URL`. It never includes an AI provider origin.
A runtime `/runtime-config.js` API override must match that baked origin or the
browser blocks the request; moving the API origin requires a frontend rebuild
(or an explicit CSP change). Provider calls are backend-only.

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

## Ask AI credentials and outbound egress

Durable AI provider keys are `AiCredential.secretEnc` secret-box v2 envelopes,
not `SecretVault` or `PlatformSetting` rows. The optional environment fallback
remains process configuration and is not persisted by AI. Payload AAD is
`ai:<tenantId>:<scopeKey>:<provider>`; opening accepts only v2 envelopes, and
AI does not use the generic plaintext vault cache. `rewrapAiCredentials` is part
of `rewrapAllSecrets()` and uses `id` plus the exact old ciphertext as its
compare-and-set predicate. Thread titles/messages participate through the same
rotation pass with their `ai-thread:` AAD chain. Any AI credential/thread
failure or conflict keeps rotation incomplete. Keys and thread text are never
returned, logged, or audited. The full team endpoint is visible only to
TenantAdmin/SuperAdmin, while audit metadata omits endpoint fields entirely.

The browser sends a finding/device pointer, never record JSON or a system
prompt. The backend re-resolves it in the authenticated tenant and applies
`off | metadata_only | full` (default `metadata_only`; `full` is an explicit
tenant-admin opt-in). **`off` means zero record-context bytes, not zero provider
traffic:** the user's message and server-owned prompt still go to the selected
provider. AI has no finding/remediation/policy/scan/agent-command write path.
Conversation history is off by default and is never a tenant-wide transcript.

### Ask AI conversation history

- **Two explicit opt-ins.** A TenantAdmin/SuperAdmin must enable the tenant
  `historyEnabled` capability, and each user must turn on **Save this
  conversation** for that thread. Otherwise prompts and answers stay in browser
  memory. The tenant default is false.
- **Owner-only, not admin-visible.** Every list/detail/delete is scoped by
  `tenantId + userId`. No admin listing exists. Foreign, unknown and
  already-deleted ids return the same `404`, so delete is not an existence
  oracle.
- **Encrypted text.** `AiThread.titleEnc` and `AiThreadMessage.textEnc` are
  secret-box v2 envelopes with AAD
  `ai-thread:<tenantId>:<userId>:<threadId>[:<messageId>]`. Rotation includes
  them and remains incomplete if any row cannot be rewrapped. Plaintext titles,
  prompts, answers and context values are never logged or audited; create/delete
  audit rows carry only `{ messageCount }`.
- **Bounded storage.** A normal message turn reserves two rows before provider
  work: the encrypted user message and a hidden leased assistant placeholder.
  Retry reuses the stored user row and reserves only an assistant placeholder;
  regenerate leases the existing assistant row in place and restores/keeps it on
  failure or Stop. A thread is capped at 500 physical messages (250 complete
  turns); a normal send with no room or a retry at 500 refuses with `409` before
  provider work, while regenerate does not consume an extra row. At most one turn
  is in flight. The assistant lease is at least 10 minutes or the effective
  provider timeout plus drain and a 60-second grace; stop/error deletes a retry
  placeholder or clears a regenerate lease and retains the previous answer.
- **Expiry and deletion.** A startup/hourly maintenance pass reaps expired
  placeholders, then deletes threads whose `updatedAt` is older than 30 days.
  Owners can delete immediately; the cascade removes messages. `?ifEmpty=1`
  refuses with 409 `CONFLICT` when the thread holds any message or reservation,
  which is how the console removes a just-created thread without racing a turn.
  Disabling tenant
  history stops new creates, appends and mode turns but deliberately leaves owner
  reads/deletes available so an admin cannot trap encrypted data, and does not
  erase it; a turn already reserved under the lock finishes and persists.
- **Bounded reads.** The owner list is keyset-paginated at 100 threads
  (`updatedAt desc, id desc`) and follows `nextCursor`. Detail returns the newest
  messages within 500 rows and a 1 MiB pre-decrypt byte budget, ascending, with
  `truncated` naming omitted older turns and the full count reported separately.
  Invalid/foreign cursors are
  `400`; cached responses are forbidden by `Cache-Control: no-store` on every
  thread outcome.
- **Stored citations are manifests only.** Each assistant row may store the
  exact `AiContextPreview` manifest (pointer identity, label, policy, truncation,
  field names, grounding links) as validated scalar JSON text. It never stores
  context values, evidence JSON, command output, credentials or host IPs.
  Resumed answers render that stored manifest; a new prompt still uses the
  current page pointer and never a historical pointer automatically.
- **Persistence failure is explicit.** Pre-provider storage failure fails
  closed. Post-stream failure retains the delivered answer and reports
  `done.persisted:false`; it never claims the answer was saved.

Outbound controls (`backend/src/modules/ai/egress.ts` plus
`backend/src/lib/public-destination.ts`):

- Public endpoints require HTTPS. The selected preset contributes one fixed
  host; a custom host must be operator-listed in `VMR_AI_EGRESS_ALLOWLIST`.
- DNS is resolved and the socket IP pinned on every request, then the connected
  peer is re-checked. Save-time DNS approval is not trusted.
- Redirects are disabled. Timeout and response-byte caps apply to discovery and
  chat, including bytes actually read.
- Local mode requires exact `VMR_AI_ALLOW_LOCAL_EGRESS=1` and an exact
  scheme/host/port origin in operator-managed `VMR_AI_LOCAL_ORIGINS`.
  Metadata/link-local destinations stay blocked in both modes.
- Tenant admins cannot widen either operator list. The pinned direct path does
  not inherit `HTTPS_PROXY` and never falls back to an unvalidated proxy.
- Model discovery uses the saved credential and the same pinned transport. Its
  HTTP responses are `no-store` before auth/validation, and its five-minute
  server cache uses non-secret identity, never the API key.
- `VMR_TEST_AI_FIXTURE=1` selects an in-process transport and is refused in
  production. Tests otherwise inject an explicit transport; no test reaches a
  provider.

No raw prompt, response, or provider error is written to logs/audit. The console
CSP never gains a provider origin. The decidable contract is
[`decisions/2026-11-27-ai-assistant-credentials-and-egress.md`](decisions/2026-11-27-ai-assistant-credentials-and-egress.md).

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

## Supply-chain gates and evidence

The network-bound `.github/workflows/supply-chain.yml` workflow is separate from
the application and deployment workflows. Its gates are deliberately different:

| Surface | Fails when | Evidence retained |
|---|---|---|
| Production npm graph | Any CRITICAL advisory | Full `npm-audit.json`, including HIGH/MODERATE/LOW |
| Go module | `govulncheck` reports a reachable vulnerability or errors | `govulncheck.txt` |
| Trivy filesystem | A CRITICAL finding has a fixed version | `trivy-fs.json` + summary |
| Backend/frontend images | A CRITICAL **OS-package** finding has a fixed version | Per-image Trivy JSON + CycloneDX |

HIGH findings and unfixed CRITICAL findings remain visible in reports and CI
artifacts. They are not silently filtered out of the evidence; the narrower gate
is a stated risk decision, not a claim that those findings are safe.

### Stage 1 dependency baseline (2026-11-29)

Stage 1 adds the gates without changing dependencies. The read-only production
audit before dependency remediation reports **2 critical, 7 high, 7 moderate and
1 low** advisory (17 total):

| Severity | Affected package(s) |
|---|---|
| Critical | `next`, `proxy-addr` |
| High | `body-parser`, `brace-expansion`, `node-forge`, `sharp`, `source-map-js`, `undici`, `zod` |
| Moderate | `archiver`/`archiver-utils`/`glob`/`minimatch`/`zip-stream`, `express`/`qs` |
| Low | `fast-xml-parser` |

The `archiver` chain currently offers a semver-major fix; `zod` offers v4.
Those are not safe non-major updates. Zod v4 and Multer v2 are explicitly out of
scope for the planned remediation. Stage 2 applies only compatible non-major
updates and records the residual advisories rather than suppressing them.

### Stage 2 dependency baseline (2026-12-05)

`npm audit fix` (non-force) updated Next 16.3.4 → 16.5.0, undici 8.10.2 →
8.14.1, node-forge 1.4.0 → 1.4.4, express 4.22.1 → 4.22.3, body-parser
1.20.6 → 1.20.9, proxy-addr 2.0.7 → 2.0.8, sharp 0.35.4 → 0.35.6 and
source-map-js 1.2.1 → 1.3.0. The lockfile was then refreshed with
`npm update --package-lock-only` so the single tracked lockfile matches the
resolved tree; that also picked up within-range updates to React 19.3.1,
Playwright 1.65.2, HeroUI 3.2.8 and other transitive packages. No direct
dependency range in `package.json` was changed, and no `--force`/semver-major
upgrade was used. The remaining production graph is **0 critical,
1 high, 5 moderate** (6 total); the full graph is **0 critical, 1 high, 14
moderate** (15 total). The high advisory is `zod <4.6.6`; a v4 upgrade needs a
separate Zod `z.record` migration and is deliberately not bundled here. The
moderate advisories are the `archiver`/`glob`/`minimatch`/`zip-stream` chain.
`npm run audit:security` passes because its gate is CRITICAL-only, and the full
JSON artifact still lists every residual advisory.

`npm run scan:fs` passes with **0 fixed CRITICAL** and 12 HIGH findings (10 in
the pinned Multer 1.x line, 2 in the unrelated `docs/rapport-pfe/build/deck`
lockfile). `npm run audit:go` passes. `npm run scan:images` cannot run on this
Windows host because Docker is unavailable; the supply-chain workflow builds and
scans both real images in CI, where any fixed CRITICAL OS-package finding fails
the job. `artifacts/supply-chain/` holds the machine-readable evidence.

### SBOM scope and limitations

- `sbom-npm-cyclonedx.json` comes from npm's built-in `npm sbom
  --sbom-format=cyclonedx`; stdout is redirected because npm 12 does not support
  `--sbom-output`.
- `sbom-trivy-fs-cyclonedx.json` is a separate Trivy filesystem inventory. It
  covers package ecosystems Trivy recognizes in the checkout, not running
  processes, host packages outside the scan target, or unscanned proprietary
  dependencies.
- Each application image has its own Trivy CycloneDX inventory. Image contents
  can differ from a workstation checkout because the Dockerfiles install from
  the root lockfile in a Node 22.23.5 Alpine build environment.
- These inventories are **not merged or deduplicated**. A component appearing in
  two files is two scoped observations, not proof of one reconciled inventory.
- Reports reflect the vulnerability database at scan time. They are not a
  signature, provenance attestation, or guarantee that a later registry change
  is harmless. Keep the workflow artifacts with the commit/run that produced
  them.

Local commands, prerequisites and artifact locations are in
[`docs/deployment.md`](deployment.md#supply-chain-verification). The decidable
policy and its guards are in
[`decisions/2026-11-29-supply-chain-gates.md`](decisions/2026-11-29-supply-chain-gates.md).
