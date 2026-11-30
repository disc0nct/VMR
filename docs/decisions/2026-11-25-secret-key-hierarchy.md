# Secret encryption uses a versioned key ring with one fresh DEK per secret

Date: 2026-11-25
Updated: 2026-11-27 — AI credential envelopes and rewrap contract
Status: Accepted — crypto/vault core, integration and AI credential writers/readers, and trusted rotation route implemented; distributed locking and KMS remain out of scope
Finding: F-14 — integration secrets not encrypted at rest; Ask AI extends the same envelope hierarchy with scope-bound AAD
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/lib/secret-box.ts`, `backend/src/lib/vault.ts`,
`backend/src/lib/deploy-contract.ts`, `backend/src/lib/integration-credentials.ts`,
`backend/src/modules/ai/crypto.ts`, `backend/src/modules/ai/credentials.ts`,
`backend/src/modules/settings/routes.ts`, adapter reads in
`backend/src/modules/integration/routes.ts`,
`backend/src/modules/integration/dispatcher.ts`,
`backend/src/modules/integration/adapters/wazuh.ts`,
`backend/src/modules/integration/adapters/glpi.ts`,
`backend/src/modules/integration/adapters/grafana.ts`,
`backend/src/modules/integration/adapters/ocs.ts`,
`backend/src/modules/integration/adapters/tactical.ts`,
`backend/src/modules/remediation/awx.ts`
Pinned by: `backend/src/lib/secret-box.test.ts`, `backend/src/lib/vault.test.ts`,
`backend/src/lib/deploy-contract.test.ts`, `backend/src/lib/integration-credentials.test.ts`,
`backend/src/modules/settings/integration-credentials.test.ts`,
`backend/src/modules/integration/credential-read.test.ts`,
`backend/src/modules/ai/crypto.test.ts`, `backend/src/modules/ai/credentials.test.ts`
Verification: these suites execute in the full backend gate; final-QA
fail-closed, cache-outage, key-validation, and cache-race regressions are
included. No frozen test count is asserted here.

```json
{
  "id": "secret-key-hierarchy",
  "date": "2026-11-25",
  "envelope": {
    "format": "v2.<kid>.<payload-iv>/<payload-ciphertext>/<payload-tag>.<wrapped-dek-iv>/<wrapped-dek-ciphertext>/<wrapped-dek-tag>",
    "cipher": "AES-256-GCM",
    "payloadIvBytes": 12,
    "payloadTagBytes": 16,
    "dekBytes": 32,
    "freshDekPerSeal": true,
    "payloadAad": "vmr:secret-box:v2:payload:<SecretVault.key>",
    "aiCredentialPayloadAad": "ai:<tenantId>:<scopeKey>:<provider>",
    "dekWrapAad": "vmr:secret-box:v2:dek:<kid>"
  },
  "keyRing": {
    "source": "VAULT_KEYS",
    "entryFormat": "<kid>:<64-hex-key>,...",
    "activeKey": "VAULT_ACTIVE_KEY_ID must name an entry in VAULT_KEYS",
    "authority": "VAULT_KEYS is authoritative when present; VAULT_MASTER_KEY is not merged or read on that path",
    "productionPreflight": "VAULT_MASTER_KEY remains required, and preflight validates the authoritative VAULT_KEYS ring with production rules",
    "legacy": "when VAULT_KEYS is absent, VAULT_MASTER_KEY maps to kid 1 byte-identically (64-hex decoded; other strings keep the legacy SHA-256 derivation)",
    "developmentFallback": "SHA-256 of JWT_SECRET, or the shipped lab default, only outside production",
    "productionPlaceholders": "refused for every VAULT_KEYS entry and for VAULT_MASTER_KEY",
    "productionLowEntropy": "every VAULT_KEYS entry made from one repeated byte is refused"
  },
  "openingErrors": ["MALFORMED", "UNKNOWN_KEY_ID", "TAMPERED"],
  "errorDisclosure": "opening errors contain neither plaintext nor ciphertext",
  "legacyCiphertext": {
    "format": "iv:ciphertext:tag",
    "key": "kid 1",
    "aad": "none, because the historical format carried no SecretVault key context",
    "migration": "open for compatibility, then rewrap to v2 before relying on relocation resistance"
  },
  "rewrap": {
    "entryPoint": "vault.rewrapAllSecrets",
    "compareAndSet": {
      "secretVault": ["SecretVault.key", "SecretVault.value read before rewrap"],
      "aiCredential": ["AiCredential.id", "AiCredential.secretEnc read before rewrap"]
    },
    "counts": ["scanned", "rewrapped", "alreadyActive", "conflicts", "failed"],
    "activeRows": "authenticated before being counted as alreadyActive",
    "aiFailures": "merged into the same counts and VAULT_ROTATION_INCOMPLETE refusal",
    "schemaChange": false
  },
  "deletion": {
    "removes": ["SecretVault row", "no-database fallback copy", "memory cache entry", "Redis cache entry"],
    "configuredDatabaseUnavailable": "fail closed; do not report a durable secret as deleted"
  },
  "write": {
    "configuredDatabaseUnavailable": "fail closed; no memory fallback and no plaintext cache entry",
    "cacheAfterCommit": true,
    "setexFailureAfterCommit": "the durable row is committed, but the caller receives VAULT_CACHE_UNAVAILABLE; old cache entries were removed and a cold read recovers the new row"
  },
  "read": {
    "cacheHit": "may serve within the five-minute TTL without a database read",
    "configuredDatabaseUnavailable": "on a cache miss, fail closed; no environment or memory substitute",
    "missingModel": "fail closed",
    "readError": "fail closed",
    "persistedRowUnopenable": "fail closed with SecretOpeningError; never substitute or cache the environment value",
    "missingRow": "environment fallback remains allowed",
    "serialization": "get, set, delete and per-key rewrap share one in-process lock so a stale reader cannot repopulate replaced or deleted plaintext",
    "lockScope": "process-local only; cross-process read/write races remain unless a distributed lock or versioned cache keys are added"
  },
  "cache": {
    "ttlMs": 300000,
    "redisNamespace": "vmr:vault:*",
    "configuredRedisOutageWithDatabase": "fail closed with VAULT_CACHE_UNAVAILABLE; never silently substitute process-local plaintext",
    "singleInstanceWithoutRedis": "memory cache allowed",
    "noDatabaseDemo": "memory fallback allowed even when REDIS_URL is configured but unavailable",
    "invalidateBeforeMutation": "a failed Redis DEL aborts set, delete, or rewrap before the durable mutation",
    "wholeInvalidation": "SCAN is required; missing SCAN, SCAN failure, or DEL failure refuses success and may leave partial Redis deletions",
    "disclosure": "cache errors and values never disclose plaintext"
  },
  "integrationCredentials": {
    "registry": "backend/src/lib/integration-credentials.ts",
    "vaultKey": "integration:<provider>:<field>",
    "precedence": "a durable vault row wins; the documented environment variable is the fallback only when the row is absent",
    "writeBoundary": "setSecretAudited/deleteSecretAudited commit the SecretVault mutation and integration.credential_* audit in one transaction",
    "settingsRoutes": ["GET /api/v1/settings/integrations", "PUT /api/v1/settings/integrations/:provider"],
    "rotationRoute": "POST /api/v1/settings/vault/rotate",
    "statusDisclosure": "configured/source/field metadata only; secret field values are never returned",
    "clearSemantics": "an empty value deletes the vault row and restores the environment fallback"
  },
  "aiCredentials": {
    "table": "AiCredential.secretEnc",
    "aad": "ai:<tenantId>:<scopeKey>:<provider>",
    "scopeKey": ["tenant:<tenantId>", "user:<tenantId>:<userId>"],
    "opening": "openEnvelope only; legacy iv:ciphertext:tag is rejected",
    "plaintextCache": false,
    "platformSettingStorage": false,
    "providerChange": "decrypt with old provider AAD, re-seal with new provider AAD before the durable update",
    "rewrap": "rewrapAiCredentials scans non-null secretEnc and updates by id + exact old ciphertext",
    "disclosure": "no plaintext/ciphertext in API, logs, or audit; full endpoint is also excluded from audit"
  }
}
```

## What was decided

**A key encrypts keys; a fresh DEK encrypts each secret.** Every `sealEnvelope`
call generates a new 32-byte DEK. AES-256-GCM protects the payload with that DEK,
and a second AES-256-GCM operation wraps the DEK under the active key-encryption
key (KEK). Reusing a DEK, deriving it from the plaintext, or encrypting the
payload directly with a KEK is rejected by this contract.

**The context is authenticated twice.** For `SecretVault`, payload AAD is
`vmr:secret-box:v2:payload:<SecretVault.key>`, so moving a valid envelope to a
different vault row fails authentication. AI credentials use the distinct
payload AAD `ai:<tenantId>:<scopeKey>:<provider>`, binding ciphertext to its
tenant, personal/team scope, and provider. DEK-wrap AAD is
`vmr:secret-box:v2:dek:<kid>`, so changing the kid fails even when two ring
entries happen to contain identical key bytes. The version and kid are carried
in the stored value; no schema column is added.

**The ring is explicit.** `VAULT_KEYS="1:<64-hex>,2:<64-hex>"` plus
`VAULT_ACTIVE_KEY_ID="2"` selects the sealing key while retaining older keys for
opening and rotation. Key ids are stable labels, not array positions. A ring
without an active id, an active id absent from the ring, duplicate ids, invalid
ids, and non-64-hex key material are configuration errors. Production checks
every entry, not only the active one: shipped placeholders and a 32-byte key
made from one repeated byte are refused. The deployment preflight calls the
same loader with production rules, so a strong but ignored `VAULT_MASTER_KEY`
cannot hide an unsafe active or retired ring entry. `VAULT_MASTER_KEY` is still
required by the production deployment contract even when a ring is present.

**Legacy configuration keeps working.** When `VAULT_KEYS` is absent,
`VAULT_MASTER_KEY` is kid 1 and its bytes do not change: a 64-hex value is
decoded exactly as before, and any other value keeps the historical SHA-256
derivation. The non-production `JWT_SECRET` fallback is also unchanged. When
`VAULT_KEYS` is present it is authoritative; a stale `VAULT_MASTER_KEY` is not
merged into kid 1. An operator who needs old ciphertext must put the old key in
ring entry `1` explicitly.

**Opening failures are typed and quiet.** `SecretOpeningError.code` is one of
`MALFORMED`, `UNKNOWN_KEY_ID`, or `TAMPERED`. Messages are fixed and contain no
plaintext or ciphertext. Structural validation happens before key lookup;
authentication failures do not expose Node's underlying crypto error. On a
cache miss, a configured database that is unavailable, unreadable, or missing
its `SecretVault` model fails closed. An existing row that cannot be opened
also fails closed: `getSecret` neither returns nor caches an environment
substitute. Only a genuinely missing row may use the environment fallback. A
still-valid cache hit may serve without touching the database.

**Cache mutation is serialized per secret, with explicit outage semantics.**
Get, set, delete and each rewrap operation take the same in-process lock for a
vault key. Without it, a reader could decrypt an old row, a writer could replace
or delete it and clear the cache, and the reader could then repopulate stale
plaintext for five minutes. The lock is process-local; it does not serialize
multiple backend processes. Multi-instance deployments still need a distributed
lock or versioned cache keys to eliminate cross-process read/write races.

Redis is optional for the no-database demo and for an explicitly single-instance
deployment that does not configure it. Once `DATABASE_URL` and `REDIS_URL` are
both configured, an unavailable client or a failed `GET`, `SETEX`, `DEL`, or
`SCAN` fails closed with `VAULT_CACHE_UNAVAILABLE`; process-local plaintext is
not silently substituted. `setSecret`, `deleteSecret`, and rewrap invalidate
the known Redis entry before the durable mutation, so a failed `DEL` leaves the
old row and cache consistent. Whole-cache invalidation requires `SCAN`; a
missing/failed `SCAN` or a failed `DEL` of a discovered key refuses success and
can leave partial Redis deletions. A `SETEX` failure after the database upsert
has committed is deliberately reported as an error: the new durable row exists,
the old cache entries are gone, and a cold read recovers the new value, but the
caller cannot tell from its failed call whether a retry is needed.

**Rotation is compare-and-set, not blind overwrite.** `rewrapAllSecrets()`
reads each `SecretVault` value, opens legacy or old-kid ciphertext with the row
key as AAD, seals under the active kid, then updates with a predicate containing
both `key` and the exact old `value`. A concurrent `setSecret` therefore wins and
the loser is counted as `conflicts`. Malformed, unreadable, or failed writes are
counted as `failed` without aborting the remaining rows. Active-kid rows are
authenticated and left byte-identical. The returned counts are exactly
`{scanned, rewrapped, alreadyActive, conflicts, failed}`.

**Integration credentials use the same vault and preserve environment fallback.**
`lib/integration-credentials.ts` owns the provider/field registry. Adapters read
the `integration:<provider>:<field>` row first and use the documented environment
variable only when no row exists. `PUT /api/v1/settings/integrations/:provider`
(SuperAdmin) writes or clears one field at a time; `setSecretAudited` and
`deleteSecretAudited` put the `SecretVault` mutation and its audit event in the
same transaction. `GET` returns configured/source metadata and never a secret
value. `POST /api/v1/settings/vault/rotate` (SuperAdmin) is the trusted
`rewrapAllSecrets()` entry point and records `vault.keys_rewrapped`. Ticketing,
SIEM, AWX, tactical, OCS, GLPI, Grafana, and the outbound webhook signer all read
through this registry.

**AI credentials use the same envelope hierarchy with a separate AAD and no
plaintext cache.** `backend/src/modules/ai/crypto.ts` seals `AiCredential.secretEnc`
as a v2 envelope under `ai:<tenantId>:<scopeKey>:<provider>` and opens only v2
values. A provider change decrypts with the old provider AAD and re-seals with
the new one before the row update. AI keys are never stored in `PlatformSetting`
or `SecretVault`, and neither API responses, logs, nor audit events contain the
key or ciphertext. `rewrapAiCredentials` joins `rewrapAllSecrets()`: it
authenticates active-kid rows, rewraps old-kid rows, and updates by `id` plus the
exact old ciphertext so a concurrent credential save wins. Its
`scanned/rewrapped/alreadyActive/conflicts/failed` counts merge into the existing
rotation result; any AI failure or conflict keeps
`VAULT_ROTATION_INCOMPLETE` authoritative.

## What was rejected

- **One permanent master key.** It cannot rotate without either re-encrypting
  everything at once or retaining no opening path for older data.
- **A `kid` database column.** It would require a dual-dialect migration for data
  that can self-describe in its existing string value.
- **A deterministic or plaintext-derived DEK.** It defeats the purpose of a
  per-secret DEK and makes equal plaintext produce related cryptographic state.
- **Hashing `VAULT_KEYS` material.** Ring entries are exact 32-byte keys; silent
  normalization makes cross-deployment key comparison unreliable.
- **Defaulting the active ring key.** Rotation must be an operator choice, not a
  side effect of map ordering or whichever entry appears first.
- **Treating legacy ciphertext as row-bound.** The historical format had no AAD;
  claiming relocation resistance before rewrap would be false.
- **Reporting success while a configured database is unavailable.** Secret
  writes, deletion, and keyset rotation fail closed in that state; only true
  no-database demo mode uses the in-memory fallback. A durable write populates
  the plaintext cache only after its database upsert succeeds.

## Check a change against this

- A new persisted secret is not a structurally valid v2 envelope: **reject**.
- A seal reuses a DEK, payload IV, wrap IV, or derives a DEK from plaintext:
  **reject**.
- Payload AAD omits or changes the `SecretVault.key` context: **reject**.
- DEK-wrap AAD omits or changes the kid: **reject**.
- A valid envelope opens under a different `SecretVault.key`: **reject**.
- A valid envelope opens after its kid is changed to another present key:
  **reject**.
- `VAULT_KEYS` is set without `VAULT_ACTIVE_KEY_ID`, or the active id is absent:
  **reject**.
- Any production ring entry is a shipped placeholder, is not 64 hex, or is
  made from one repeated byte: **reject**.
- Production preflight validates only `VAULT_MASTER_KEY` while ignoring an
  invalid authoritative `VAULT_KEYS` ring: **reject**.
- A legacy 64-hex `VAULT_MASTER_KEY` produces different key bytes on the no-ring
  path: **reject**.
- Opening a legacy row succeeds only after inventing AAD it never had:
  **reject**; legacy remains AAD-free until rewrap.
- Rewrap updates by key alone and can overwrite a concurrent writer: **reject**.
- Rewrap reports an active-kid row as `alreadyActive` without authenticating it:
  **reject**.
- A durable `setSecret` reports success, caches plaintext, or uses the memory
  fallback while `DATABASE_URL` is configured but unavailable: **reject**.
- A configured database read error or missing `SecretVault` model is treated as
  a missing row and returns an environment substitute: **reject**.
- An existing persisted row that cannot be opened returns or caches an
  environment substitute: **reject**.
- A configured database plus Redis outage silently falls back to process-local
  plaintext: **reject**.
- A failed Redis `DEL` is followed by a durable set, delete, or rewrap: **reject**.
- Whole-cache invalidation reports success after failed/missing `SCAN` or a
  failed `DEL`: **reject**.
- A post-commit `SETEX` failure is reported as a successful cache publish:
  **reject**; report the ambiguous caller outcome instead.
- A get/set/delete/rewrap cache race can repopulate replaced or deleted
  plaintext: **reject**.
- Delete or keyset rewrap reports success while `DATABASE_URL` is configured but
  unavailable: **reject**.
- An integration adapter reads a stale environment credential while a newer
  vault row exists: **reject**.
- `GET /api/v1/settings/integrations` returns a secret field's plaintext:
  **reject**.
- A credential write commits without its `integration.credential_set` audit, or
  the audit contains the plaintext: **reject**.
- Clearing a credential reports success while the vault row remains: **reject**.
- A non-SuperAdmin can rewrite provider credentials or rewrap the key ring:
  **reject**.
- An AI credential omits/changes tenant, scope, or provider AAD, accepts legacy
  hex, uses the generic plaintext cache, or is stored in `PlatformSetting`:
  **reject**.
- An AI provider change reuses ciphertext without opening under the old AAD and
  re-sealing under the new provider AAD: **reject**.
- AI rows are omitted from rotation, an active AI row is not authenticated, or
  an AI conflict/failure is dropped from the rotation-incomplete counts:
  **reject**.
- AI rewrap updates by id alone and can overwrite a concurrent credential save:
  **reject**.
- An AI API/log/audit path contains plaintext or ciphertext: **reject**.
- A change adds key-id, wrapped-DEK, or rotation-state schema columns:
  **reject as out of scope** for this decision.

## Rotation runbook

The ring remains optional for launcher compatibility: an existing
`VAULT_MASTER_KEY` deployment and the lab fallback continue to work. Production
still requires `VAULT_MASTER_KEY`, and `deploy-contract.ts` validates the
authoritative ring when either vault variable is present.

1. Keep accepting `VAULT_MASTER_KEY` unchanged when no ring is configured.
2. When `VAULT_KEYS` is present, require `VAULT_ACTIVE_KEY_ID` to name an entry
   and every entry to be non-placeholder 64-hex material. Production also
   refuses an entry made from one repeated byte. Runtime loading and deployment
   preflight enforce the same rules.
3. Keep `VAULT_MASTER_KEY` set during ring cutover. The ring loader ignores its
   bytes when `VAULT_KEYS` is present, but the production deployment contract
   still requires the variable.
4. Build ring entry `1` from the current legacy key without changing its bytes.
   If `VAULT_MASTER_KEY` is already 64 hex, insert that value directly. If it is
   a supported raw string, entry `1` must be the 64-hex encoding of
   `SHA-256(exact UTF-8 bytes of VAULT_MASTER_KEY)` — the same derivation the
   legacy path uses. Never insert the raw string itself into `VAULT_KEYS`.
5. Back up the database, including `SecretVault` and `AiCredential`, then set
   `VAULT_KEYS="1:<legacy 64-hex key>,2:<new random 64-hex>"` with
   `VAULT_ACTIVE_KEY_ID="2"` and restart. Generate the new key with
   `openssl rand -hex 32`; do not use a repeated-byte value. Escrow the master/ring
   keys separately: backup env-file copies are redacted and do **not** contain
   `VAULT_MASTER_KEY` or `VAULT_KEYS`.
6. Run `POST /api/v1/settings/vault/rotate` as a SuperAdmin (or
   `rewrapAllSecrets()` in a trusted maintenance process). The route includes AI
   rows in the same counts and records `vault.keys_rewrapped`; a post-rotation
   audit failure answers `AUDIT_UNAVAILABLE` with the completed counts.
7. Require `conflicts === 0`, `failed === 0`, and `rewrapped + alreadyActive ===
   scanned` before removing kid 1. Keep the old key until the backup and rollback
   window have expired.

## Boundaries and out of scope

- Integration credential writers/readers now use the vault registry and the
  authenticated settings/rotation routes. Ticketing and scheduled report
  delivery remain separate product work (F-07/F-16), not blockers for F-14's
  credential storage.
- There is no KMS, HSM, remote Vault transit, automatic key generation, or
  scheduled rotation. KEKs still come from process configuration.
- The five-minute plaintext cache in memory/Redis is unchanged in purpose.
  `clearVaultCache` invalidates Redis as well as memory, but Redis remains a
  sensitive dependency and must be protected accordingly.
- The per-key lock is process-local. Shared Redis prevents silent local fallback
  when configured with a durable database, but it does **not** eliminate
  cross-process read/write races; a distributed lock or versioned cache keys are
  still required for that guarantee.
- A Redis `SETEX` failure after the durable upsert leaves an ambiguous outcome
  for the caller: the row is committed, the cache is cold, and the operation
  reports failure. This is intentional and is not claimed as an atomic commit.
- Legacy rows remain readable but not relocation-resistant until rewrap. A ring
  that omits kid 1 deliberately cannot open them.
- This decision adds no vault schema columns. Integration adapter/settings
  migration and a trusted operator rotation route remain outside F-14a-1.
