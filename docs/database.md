# Database

Two providers, one schema per provider: `backend/prisma/schema.sqlite.prisma`
(provider sqlite — used by Windows dev via `DATABASE_URL=file:./dev.db`) and
`backend/prisma/schema.prisma` (provider postgresql — used by the Docker stack).
They differ; new persisted fields must handle both (see below).

## Duality rules

- **JSON columns**: sqlite stores them as `String` (`varchar`), Postgres uses
  native `Json`. Writers use `stringifyJsonField`/`parseJsonField` from
  `lib/json-field.ts` (or `isSqliteUrl()` ternaries), never raw casts.
- **`pg-parity` tests** (`src/lib/pg-parity.test.ts` + friends) fail the build on
  JSON-text WHEREs (no substring filters over JSON columns on the pg profile) and
  on dialect drift in the derived packages logic.
- **Migrations**: `prisma/migrations/` is locked to sqlite
  (`migration_lock.toml` provider sqlite). On a running checkout, generate with
  `npx prisma migrate dev --schema=prisma/schema.sqlite.prisma --name <change>`
  from `backend/` and sync the pg twin manually. `prisma generate` must run per
  checkout (sqlite + postgres twins: `npm run prisma:generate:sqlite`).

## PostgreSQL parity gate

`npm run test:pg` is the focused, no-skip PostgreSQL gate. It generates the
SQLite Prisma client, provisions an isolated SQLite fixture lane, and runs:

- `backend/tests/migration-provider.test.ts`
- `backend/tests/postgres-migration-wiring.test.ts`
- `backend/tests/migrate-postgres.test.ts`
- `backend/src/worker/be-059-lease-missing-pg.test.ts`

`VMR_REQUIRE_POSTGRES=1` is always set for the test process. The wrapper also
reads Vitest's JSON report and rejects zero tests, missing files, skipped/pending
tests, and malformed or absent evidence even if Vitest itself exits zero. The
SQLite fixture name is a fresh `test-pg-<uuid>.db`; `dev.db` is never a test
input or fallback.

### Docker (automatic disposable server)

From the repository root, after the normal root install:

```bash
npm ci
npm run test:pg
```

With no `VMR_TEST_POSTGRES_URL`, the script asks Docker Compose v2 for a free
loopback port, then runs a one-off container from the **existing `postgres`
service** in `docker-compose.yml`. It uses a unique `vmr-pg-test-<uuid>` project,
a fresh `vmr_test` database/user, a generated password, and that project's own
`pgdata` volume. It waits for `pg_isready`; a timeout is a hard failure. A
`finally` path removes the named container and runs `compose down --volumes`
for that unique project after success, test failure, or partial startup. The
operator's normal Compose project, port 5432, credentials, and volume are not
adopted. Docker/Compose being absent or unhealthy fails with setup instructions.

### External PostgreSQL (including Windows PowerShell)

Use a **disposable PostgreSQL 16+ server**. The URL role needs `CREATEDB`
because the provider tests create and drop their own databases; the server and
the database named in the URL are not stopped or dropped by the wrapper.

```powershell
npm ci
$env:VMR_TEST_POSTGRES_URL = "postgresql://vmr_test:<test-password>@127.0.0.1:55432/vmr_test"
npm run test:pg
Remove-Item Env:VMR_TEST_POSTGRES_URL
```

An explicit URL takes precedence over Docker. Only `postgresql://` and
`postgres://` URLs with a host and database are accepted. `DATABASE_URL` and
`POSTGRES_PASSWORD` are deliberately ignored as server-selection fallbacks, so
a production credential cannot silently turn this test into a live migration.
Do not point this variable at production data.

### Exact CI-equivalent commands

CI's backend job provisions the isolated inputs, supplies its disposable
PostgreSQL service URL, and runs the full backend suite with PostgreSQL
mandatory. The exact local equivalent is:

```powershell
npm ci
npm --workspace backend run prisma:generate:sqlite
npm --workspace backend run test:provision -- --ci
$env:VMR_TEST_POSTGRES_URL = "postgresql://vmr_test:<test-password>@127.0.0.1:55432/vmr_test"
$env:VMR_REQUIRE_POSTGRES = "1"
npm --workspace backend run test:sqlite -- --fileParallelism false
Remove-Item Env:VMR_TEST_POSTGRES_URL, Env:VMR_REQUIRE_POSTGRES
```

`npm run test:pg` is the smaller focused gate for iteration; the commands above
match the full CI backend test invocation and its environment.

## Prisma models

### Core fleet

| Model | Purpose |
|---|---|
| `Tenant` | id, name (unique) |
| `User` | id, tenantId, email, passwordHash, role (SuperAdmin/TenantAdmin/Analyst/Operator/Auditor/Viewer), mfaEnabled/mfaSecret/mfaPendingSecret, sessionVersion + enabled |
| `Device` | id (CUID, primary key/URL), hostId (stable display `HOST-<slug>-<8>`, unique), tenantId, hostname, os/osVersion/osBuild/arch, criticality, lastSeen, certFingerprint (unique), group, lifecycleState/CheckedAt/daysSinceEol, pendingRebootJson, portsJson, servicesJson, postureScore/Grade/At, postureTool/Version, relations to Agent/Software/Findings/Scans/etc. |
| `Agent` | one per device: version, status (active/offline/quarantined), lastHeartbeat, certExpiry, ipAddress, managersJson, diskJson, provisionFailCount... |
| `Software` | deviceId + name/vendor/cpe/arch/installedAt, indexed by deviceId and cpe |
| `Vulnerability` | cveId (unique), cvss(Vector), kev + kevDueDate, publishedAt, description, advisoryUrl, fixedVersion, aliases, epss + epssUpdatedAt |
| `Finding` | tenantId, deviceId, vulnerabilityId, status (open/triaged/remediation_approved/in_progress/verified_fixed/failed/dismissed +), riskScore, firstSeen, lastSeen, slaDue, evidenceJson + evidenceKind/evidencePkg/evidenceKb, dismissedReason/Until |
| `Patch` | vulnerabilityId + os/pkg/fixedVersion/source + unique `msrcMappingKey` |

`User.mfaPendingSecret` holds a replacement TOTP seed while an already-enabled
account reenrolls; `NULL` means no pending confirmation. Migration
`20261126163200_user_mfa_pending_secret` added it on both providers; the active
`mfaSecret` stays authoritative until `/auth/mfa/enable` confirms the pending
seed.

### Policies

`Policy` (type: scan_freq/sla/auto_remediate/exclusion/maintenance_window/group,
configJson), `MaintenanceBlackout`, `PlatformSetting` (settings keys incl.
`scan_frequency_hours`, `default_scan_group`, `lifecycle_feed_*`, `trivy_update_available`),
`LifecycleRelease` (product_cycle unique).

### Ask AI

- `AiCredential` — one personal or team provider credential per non-null unique
  `scopeKey` (`tenant:<tenantId>` or `user:<tenantId>:<userId>`). Holds provider,
  model, optional team `baseUrl`/`networkMode`, nullable secret-box v2
  `secretEnc`, unique random non-secret `keyRef`, `labelLast4`, `enabled`, and
  timestamps. Tenant/user relations cascade. Personal rows cannot store an
  endpoint; custom/local personal rows inherit a matching enabled team endpoint.
- `AiTenantConfig` — one row per tenant with six feature flags
  (`assistantEnabled`, `contextEnabled`, `navigationHelpEnabled`,
  `remediationGuidanceEnabled`, `actionChipsEnabled`, `historyEnabled`), `contextPolicy`
  (`off|metadata_only|full`, default `metadata_only`), nullable `monthlyTokenCap`,
  and `updatedAt`. A missing row reads as defaults and is not created by GET.
  `historyEnabled` defaults **false**.
- `AiUsageDaily` — token totals keyed by
  `(tenantId,userId,day,provider,model)`, where `day` is a UTC `YYYY-MM-DD` string;
  `promptTokens`, `completionTokens`, `requests` (completions counted from the
  counter's release onward; older rows stay `0`), and `estimated` are scalar columns.
- `AiModelPrice` — tenant-scoped administrator-entered costs keyed by
  `(tenantId,provider,model)`; rates are integer micro-USD per 1M tokens, never a
  seeded vendor price. Deleting the tenant cascades.
- `AiThread` — one conversation per owner. `(tenantId,userId)` is the complete
  access scope; `updatedAt` is both the newest-first ordering key and the
  30-day retention clock. `titleEnc` is a secret-box v2 envelope whose AAD is
  `ai-thread:<tenantId>:<userId>:<threadId>`. Indexed by
  `[tenantId,userId,updatedAt]`; deleting the owner/tenant cascades.
- `AiThreadMessage` — one encrypted message or hidden reservation in a thread.
  `textEnc` uses AAD `ai-thread:<tenantId>:<userId>:<threadId>:<messageId>`;
  assistant rows may also carry non-secret provider/model/source/context/usage
  metadata and `contextPreviewJson`. That field is scalar text in both schemas
  (not native `Json`) and is parsed with one strict manifest schema on read and
  write. `reservedAt`/`expiresAt` identify an assistant placeholder: it is
  excluded from reads/counts until filled, and an hourly/startup reaper deletes
  an expired lease. `[threadId,createdAt]` and `[expiresAt]` are indexed.
  A turn reserves two rows; 500 physical messages is the hard write ceiling.
  Retry reuses the stored user row and reserves only an assistant placeholder;
  regenerate leases the existing assistant row in place and restores/keeps it on
  failure or Stop.

Both schemas contain the six AI models and inverse `Tenant`/`User` relations.
Both migration trees contain these additive migrations:

- `20261127182946_ask_ai` — credentials, tenant config, daily usage.
- `20261128190000_ai_threads` — threads and messages.
- `20261129020000_ai_thread_reservations` — nullable reservation lease columns
  and `[expiresAt]`.
- `20261129030000_ai_thread_context_preview` — nullable `contextPreviewJson`.
- `20261130000000_ai_usage_pricing` — `AiUsageDaily.requests` default 0 and
  `AiModelPrice` (composite tenant/provider/model key, tenant index, tenant
  cascade); no vendor price is seeded.

The thread migrations add no native JSON columns, so there is no
SQLite/Postgres JSON-text split in these queries. AI credential ciphertext stays
in `AiCredential.secretEnc`, not `SecretVault` or `PlatformSetting`; thread
ciphertext stays in the two thread tables. Key-ring rotation includes both
through `rewrapAiCredentials` and the thread rewrap pass.

### Scan lifecycle

`Scan` (deviceId, policyId, status: running/completed/failed, reportHash).

### Remediation

`RemediationTask` - the big one: id, tenantId, deviceId, findingId (SetNull on
finding delete), action, paramsJson, payloadHash, signature, approvalId, windowId,
retryClaimedAt (durable one-retry marker for a failed source),
status (pending_approval/scheduled/dispatched/executing/success/failed/rolled_back/
verified/verify_failed/rejected/cancelled), dryRun, resultJson
(`{exitCode, stdout, preHash, postHash, attestationSig, precheck, verification,
receivedAt, resultReceiptId, proofVerifiedAt, resultProof}`), rollbackJson
(`{preState, snapshotAt, observed, ...}`), + `targetCve`/`targetPkg` (set at every
writer via `lib/finding-index.ts`).

### Command store / receipts

- `CommandNonce` — one row per delivery attempt: taskId/deviceId/tenantId/action,
  nonceHash (SHA-256 of the transient wire nonce), envelopeHash +
  envelopeJson (redacted projection, never the nonce), dryRun, attempt,
  state (reserved/ready/expired/consumed), claimToken, issuedAt/expiresAt,
  envelopePersistedAt, consumedAt, dryRunEvidenceJson.
- `CommandResultReceipt` — unique nonceHash; taskId/deviceId/tenantId/action,
  resultKind, simulated, kernelState, exitCode/rawExitCode, rebootRequired,
  stdoutHash/stderrHash, preHash/postHash, attestation, signature (Ed25519),
  resultKeyId/resultPublicKeyB64 (the public half that authenticated the receipt),
  completedAt, receivedAt, verifiedAt, resultJson. Migration
  `20261126090000_result_receipt_key` added the two nullable key columns on both
  providers. It did not backfill old rows: receipts created before that migration
  lack the authenticating key, so replay after device result-key rotation falls
  back to the current key and may be unverifiable. This is an explicit upgrade
  limitation, not a repaired historical dataset.
- `DeviceResultKey` — per-device device-held identity: keyId, publicKeyB64
  (private key never crosses the server boundary), fingerprint (unique ACROSS
  devices), proofAlgorithm, proof.

### Posture

`PostureAudit`, `PostureFinding`, `PostureAuditRequest`, `PostureRemediation`.
`PostureAudit.auditedAt` is the auditor's own instant (the delivery time is
`createdAt`); latest-audit selection and the device snapshot use it. A partial
unique index (`PostureAuditRequest_one_live_per_device`, in the migration SQL
because Prisma cannot model partial indexes) allows one `requested|running`
request per device.

### EOL

`LifecycleRelease`, `EolException` (approvalsJson, quorum states).

### Audit + durability

- `AuditEvent` - tenantId, actorId (FK to User), action, targetType, targetId,
  beforeJson, afterJson, hashChain (unique; 'temp' pre-migration), prevHash,
  createdAt (strictly increasing). See [`flows/audit-chain.md`](flows/audit-chain.md).
- `AuditCheckpoint` - seq (unique), windowStart/windowEnd, prevHead/head,
  firstSeq/lastSeq/firstEventId/lastEventId, eventCount/totalEvents,
  chainVersion/hashAlgorithm, createdAt, keyId/keyFingerprint, statementJson
  (exact canonical signed bytes), signature, persistedAt. See
  [`decisions/2026-11-25-audit-checkpoints.md`](decisions/2026-11-25-audit-checkpoints.md).
- `AuditArchiveSegment` - one copy-on-write row per `checkpointSeq` (unique):
  window boundaries, prevHead/head, firstSeq/lastSeq/firstEventId/lastEventId,
  eventCount/totalEvents, chainVersion/hashAlgorithm, archiveSha256,
  manifestSha256, archiveSizeBytes, keyId/keyFingerprint, signature, storageRef
  (unique, resolver-owned relative name), manifestJson (exact signed bytes),
  createdAt, persistedAt. No foreign key into `AuditEvent` and no cascade:
  archiving never deletes or rewrites audit rows, and database retention is
  unchanged. Twin migrations:
  `backend/prisma/migrations/20261129020000_audit_archive_segments` and
  `backend/prisma/postgres-migrations/20261129020000_audit_archive_segments`. See
  [`decisions/2026-11-29-audit-archive.md`](decisions/2026-11-29-audit-archive.md).
- `TicketLink` - one row per (findingId, provider): tenantId, externalKey,
  externalUrl, externalId, state (open/in_progress/resolved/closed),
  lastSyncedAt, timestamps. Unique `(findingId, provider)`. See
  [`decisions/2026-11-27-ticketing-links.md`](decisions/2026-11-27-ticketing-links.md).
- `TicketLinkEvent` - linkId, direction (inbound/outbound), kind, deliveryId
  (unique, so a replayed provider delivery is a no-op), body, createdAt.
- `ReportSchedule` - one row per tenant: enabled, cadence (daily/weekly),
  hourUtc, weekday, period, recipients, lastRunAt/lastStatus/lastError. The
  anchor decides the next UTC occurrence. See
  [`decisions/2026-11-28-scheduled-report-delivery.md`](decisions/2026-11-28-scheduled-report-delivery.md).
- `OperationRun` — the resumable-operation record: id (caller-derived,
  `<kind>:<targetId>:<contentHash>`), kind, state (running/succeeded/failed/abandoned),
  attempt, step, errorCode/errorText, owner, leaseExpiresAt, contentHash.
- `OperationOutbox` — post-commit side effects queued in the same tx
  (`@@unique([runId, kind])`, state pending/delivered/failed).
- `IdempotencyKey` (`<headerKey>:<payloadHash>`, responseJson), `SecretVault`
  (key-value), `ComplianceReport`, `SchemaRepairAudit` (written by provider
  migrations), `MsrcClaim`, `EnrollmentClaim`.

## Resumable runs (lib/operation-run.ts)

The four production callers of `runInTransaction`: `scan-scheduler`
(`scan_dispatch` claims), `modules/inventory/routes.ts` (`inventory_ingest`,
`auto_remediate` — the latter is `runRecorded`, non-transactional). Claims the row
via the `id` insert (atomic), sets lease (default 300s, generous for the
non-transactional ingest run), `succeeded` commits inside the tx.

## Verification of operation runs

`abandoned-runs-sweep` flips expired leases → `abandoned`; `getRun`/`listRuns` are
the readers; `runRowIsComplete` is the one predicate (`state === 'succeeded'`).
