# Archived checkpoint windows verify sealed-prefix content without deleting audit rows

Date: 2026-11-29
Status: Accepted — copy-on-write archive/export off-ramp integrated
Finding: F-10 — `backend/src/lib/audit-checkpoint-verify.ts` reported
`sealedPrefixContentVerified: false` because checkpoint verification never read
sealed event bodies.
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/lib/audit-archive.ts`,
`backend/src/lib/audit-archive-verify.ts`, `backend/src/worker/audit-archive.ts`,
`backend/src/modules/audit/routes.ts`,
`backend/prisma/migrations/20261129020000_audit_archive_segments/migration.sql`,
`backend/prisma/postgres-migrations/20261129020000_audit_archive_segments/migration.sql`
Pinned by: `backend/src/lib/audit-archive.test.ts`,
`backend/src/lib/audit-archive-create.test.ts`,
`backend/src/lib/audit-archive-verify.test.ts`,
`backend/src/lib/audit-archive-incremental.test.ts`,
`backend/src/worker/audit-archive.test.ts`,
`backend/src/modules/audit/archives.test.ts`

```json
{
  "id": "audit-archive",
  "date": "2026-11-29",
  "scope": "global audit hash chain, never a tenant-filtered slice",
  "archive": {
    "model": "AuditArchiveSegment",
    "identity": "one row per checkpointSeq (unique); storageRef is unique and resolver-owned",
    "format": "UTF-8 JSONL, one canonical fixed-field event per line, suffix newline",
    "eventOrder": "ascending AuditEvent.seq over [checkpoint.firstSeq, checkpoint.lastSeq]",
    "eventFields": ["seq", "id", "tenantId", "actorId", "action", "targetType", "targetId", "beforeJson", "afterJson", "createdAt", "prevHash", "hashChain"],
    "emptyWindow": "zero-byte archive; manifest carries eventCount 0 and head equals prevHead",
    "manifest": {
      "encoding": "UTF-8 JSON, fixed field order, no whitespace",
      "signature": "Ed25519 over the exact manifest bytes",
      "key": "the existing audit-checkpoint active key; no new key type",
      "hash": "manifestSha256 over the exact signed bytes",
      "archiveHash": "archiveSha256 over the exact JSONL bytes"
    },
    "createdAt": "the checkpoint createdAt, so the manifest and checkpoint name the same instant"
  },
  "storage": {
    "resolver": "backend/src/lib/audit-archive.ts auditArchiveRoot()",
    "default": "<backend>/var/audit-archives",
    "configuredBy": "AUDIT_ARCHIVE_DIR",
    "testSeam": "VMR_TEST_ARCHIVE_DIR, honored only under NODE_ENV=test or VITEST",
    "write": "exclusive reservation, same-directory temp file, fsync, atomic rename",
    "overwrite": "refused; an identical retry is idempotent, conflicting bytes or metadata fail",
    "directoryCreation": "never; a missing directory is a named decline",
    "testWritesToAgentDist": "forbidden"
  },
  "verification": {
    "checks": ["storageRef", "canonical metadata", "manifestSha256", "canonical manifest bytes", "checkpoint match and continuity", "manifest signature", "archive size", "archiveSha256", "canonical JSONL", "row count", "sequence", "duplicate ids", "window", "prevHash links", "event hashes", "boundary ids", "final head"],
    "failClosed": ["missing archive", "tampered bytes", "forged signature", "reordered manifest", "sequence gap", "duplicate event", "broken link", "row-count mismatch", "head mismatch"],
    "sourcePreflight": "re-hash the actual database prefix with the canonical chain verifier before writing",
    "postgresJsonbDrift": "decline with AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT when stored hashes cannot be reproduced with intact links and boundaries",
    "sqliteRefusal": "AUDIT_ARCHIVE_SOURCE_CHAIN_INVALID"
  },
  "incrementalVerification": {
    "route": "GET /api/v1/audit/verify?mode=incremental",
    "defaultMode": "full",
    "explicitModes": ["full", "incremental"],
    "unknownMode": "400 VALIDATION",
    "databaseUnavailable": "503 DB_UNAVAILABLE",
    "anchor": "newest fully valid checkpoint whose archives exist for every checkpoint 1..seq",
    "tail": "database rows after the anchored checkpoint, re-hashed and link-checked",
    "sealedPrefixContentVerifiedTrueOnlyWhen": "the archive verifier verified every archived segment 1..anchor.seq and returned no fallback",
    "failureShape": "valid false, sealedPrefixContentVerified false, named failures, fallback FULL_CHAIN_VERIFICATION_REQUIRED",
    "limitations": ["EXTERNAL_WORM_RETENTION_NOT_VERIFIED", "SEALED_PREFIX_CONTENT_NOT_VERIFIED on failure"]
  },
  "worker": {
    "file": "backend/src/worker/audit-archive.ts",
    "registration": "worker-registry.ts, imported for side effects by backend/src/main.ts",
    "defaultIntervalMs": 300000,
    "firstDelayMs": 120000,
    "intervalVariable": "AUDIT_ARCHIVE_INTERVAL_MS",
    "disableValue": "off",
    "maxPerPassDefault": 4,
    "maxPerPassCeiling": 96,
    "maxPerPassVariable": "AUDIT_ARCHIVE_MAX_PER_PASS",
    "declines": ["database-unavailable", "keyring-unavailable", "keyring-mismatch", "archive-dir-unavailable", "already-running", "shutting-down", "no-checkpoints"],
    "failurePolicy": "record the named failure, stop that pass; already-written archives are immutable"
  },
  "routes": [
    "GET /api/v1/audit/archives",
    "POST /api/v1/audit/archives/run",
    "GET /api/v1/audit/archives/:checkpointSeq/download",
    "GET /api/v1/audit/archives/:checkpointSeq/anchor"
  ],
  "auth": {
    "listDownloadAnchor": "any authenticated role; the stream is global and not tenant-filtered",
    "manualRun": "SuperAdmin only, maxPerPass bounded 1..96",
    "downloadHeaders": ["Content-Type", "Content-Disposition attachment", "Content-Length", "X-Content-Type-Options nosniff", "Cache-Control no-store"],
    "anchorBodies": "the signed checkpoint, signed manifest and archive metadata; never event bodies"
  },
  "copyOnWrite": {
    "auditEventDeletion": "none",
    "auditEventRewrite": "none",
    "appendOnlyGuard": "unchanged",
    "databaseRetention": "unchanged",
    "backupRestoreChainCheck": "unchanged",
    "archiveRole": "verification and export off-ramp, not automatic storage deletion",
    "futureHotRowDeletion": "separate destructive product decision"
  },
  "externalRetention": {
    "wormObjectLockExport": "operator responsibility; the platform does not configure a WORM backend",
    "printedHashVerification": "operators compare the downloaded archiveSha256/manifestSha256 with an externally retained copy",
    "verifiedHere": false
  },
  "postgres": "twin migration 20261129020000_audit_archive_segments is present and provisioned by the same gate"
}
```

## What was decided

**An archive is a byte-exact copy of one checkpoint window, not a summary.**
Each eligible `AuditCheckpoint` window is sealed into deterministic JSONL
containing the actual audit events in `seq` order. The manifest has a fixed field
order, is signed with the existing audit-checkpoint active Ed25519 key, and names
the archive hash, byte size, event count, first/last sequence and id, previous
and new heads, and the checkpoint sequence. `archiveSha256` covers the exact
JSONL bytes; `manifestSha256` covers the exact signed manifest bytes. Verification
recomputes both hashes and rechecks every event hash and chain link against the
checkpoint head.

**The database is never changed by archiving.** This task is copy-on-write. No
`AuditEvent` row is deleted, rewritten, or hidden; the append-only guard,
database retention, backup/restore and `chain-check` are untouched. The archive
is a verification/export off-ramp. A future decision to delete hot audit rows is
a separate destructive product decision and is explicitly out of scope here.

**Storage is single-resolver and refuses to overwrite.** `auditArchiveRoot()`
resolves `AUDIT_ARCHIVE_DIR` (default `<backend>/var/audit-archives`) on every
call. `VMR_TEST_ARCHIVE_DIR` is honored only under `NODE_ENV=test`/`VITEST`, the
same pattern as the agent-mirror seam, so no test writes into the operator's real
archive tree. Writes reserve the final name exclusively, write a same-directory
temp file, `fsync`, then rename; an identical retry returns the existing row,
while conflicting bytes or metadata fail with `AUDIT_ARCHIVE_STORAGE_CONFLICT`.
The worker never creates the directory and never creates a key.

**PostgreSQL JSONB ordering is a first-class refusal.** The archive writer
re-hashes the real source prefix with the canonical chain verifier before writing.
On SQLite the same failure is `AUDIT_ARCHIVE_SOURCE_CHAIN_INVALID`. On PostgreSQL,
if stored hashes cannot be reproduced while links and boundaries are intact, the
most likely cause is JSONB key reordering or content change; the writer declines
with `AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT` instead of archiving content
that cannot be verified later. The named error is deliberately distinct so an
operator does not read it as an outage or a bug in the archive format.

**Incremental verification names exactly what it proved.** `GET
/api/v1/audit/verify` keeps its full-chain default. Only an explicit
`?mode=incremental` uses the newest fully valid checkpoint for which archives
exist for every checkpoint through it. The archive verifier must verify the full
archived prefix; the checkpoint verifier then supplies the sole database-body
read, the unsealed tail. `sealedPrefixContentVerified: true` is returned only
when that archive chain actually verified and the result names no fallback. A
missing, duplicate, conflicting, tampered or unanchored archive returns
`valid: false`, `sealedPrefixContentVerified: false`, named `failures`, and
`fallback: "FULL_CHAIN_VERIFICATION_REQUIRED"`; it never silently performs a full
scan and reports it as an incremental success. Unknown `mode` values answer 400,
and an unavailable database answers 503 `DB_UNAVAILABLE`.

**The archive stream is global.** The audit hash chain links across tenants, so
the archives are not tenant-filtered and the list/download/anchor routes do not
apply the caller's tenant predicate. A tenant-filtered archive would not be a
chain prefix. Only the manual run is role-restricted (SuperAdmin) and bounded
(`maxPerPass` 1..96).

**External WORM retention is not verified here.** The platform verifies the
archive bytes and signatures it holds locally. Object-lock/WORM storage, offsite
copies, and printed-hash comparison belong to the operator. Every successful
incremental result therefore still carries
`EXTERNAL_WORM_RETENTION_NOT_VERIFIED`; a local success is not a retention
certificate.

## What was rejected

- **Deleting `AuditEvent` rows after archiving.** Retention is unchanged. An
  archive makes an old prefix independently verifiable; it is not permission to
  drop the ledger, and doing so would break the database-backed chain and every
  restore/chain-check path.
- **Incremental verification by default.** The full-chain verdict remains the
  default so a caller cannot lose content verification by leaving a parameter
  out.
- **Claiming sealed-prefix content from a checkpoint signature alone.** The
  signature attests the summary; only the archive verifier reads and re-hashes
  the sealed content.
- **Archiving content the source cannot reproduce.** PostgreSQL JSONB ordering
  drift is a named decline, not a best-effort copy.
- **Tenant-scoped archive streams.** The chain is global; a filtered stream is
  not a prefix and cannot anchor a global verification.
- **Creating the archive directory or replacing a missing signing key.** Missing
  provisioning is a decline; a replacement key cannot verify old manifests.
- **Overwriting an existing archive.** Conflicts fail closed so a later write
  cannot silently supersede a signed artifact.
- **A WORM/object-lock client in this slice.** The off-ramp preserves exact bytes
  and hashes; retention is an external control.

## Check a change against this

- A change writes archive events in anything other than ascending `seq`, or
  emits a field order different from `AUDIT_ARCHIVE_EVENT_FIELDS`: **reject**.
- A change computes `archiveSha256` over a re-serialized or pretty-printed
  representation instead of the exact JSONL bytes: **reject**.
- A change signs a manifest that omits `archiveSha256`, `archiveSizeBytes`, the
  checkpoint boundary fields, or the key id/fingerprint: **reject**.
- A change signs the archive manifest with a new key type or a key other than
  the audit-checkpoint active key: **reject**.
- A change overwrites, truncates, or renames an existing archive in place:
  **reject**.
- A change writes test archives into `agent/dist` or into the production
  configured root: **reject**.
- A change creates the archive directory or a signing key automatically:
  **reject**.
- A change archives PostgreSQL source rows whose stored hashes cannot be
  reproduced instead of returning
  `AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT`: **reject**.
- A change deletes, rewrites, or stops appending `AuditEvent` rows because an
  archive exists: **reject**.
- A change modifies backup/restore/`chain-check` to depend on archives:
  **reject**.
- A change applies the caller's tenant filter to archive list/download/anchor:
  **reject**.
- A change lets a non-SuperAdmin run a manual archive pass, or accepts an
  unbounded/zero `maxPerPass`: **reject**.
- A change downloads archive or manifest bytes with an inline disposition, a
  generic content type, or without `nosniff`/`no-store`: **reject**.
- A change returns event bodies from the anchor endpoint: **reject**.
- A change makes incremental verification the default, or accepts an unknown
  `mode` instead of answering 400: **reject**.
- A change returns `sealedPrefixContentVerified: true` when the archive chain is
  missing, incomplete, invalid, or the result names a fallback: **reject**.
- A change reports `chainValid: true` from an archive that was never verified
  because the checkpoint anchor is absent: **reject**.
- A change claims external WORM/object-lock retention was verified: **reject**.
- A change lets the worker extend history while the newest checkpoint's key is
  absent from the ring (`keyring-mismatch`): **reject**.
- A change ships only one database dialect's `AuditArchiveSegment` migration:
  **reject**.

## Out of scope and exact integration work left

- No `AuditEvent` deletion, retention job, or automatic storage tiering.
- No WORM/object-lock backend or offsite replication.
- No Merkle tree; the archive is a full byte copy of the window.
- No tenant-scoped archive.
- No frontend surface; the API and CLI are sufficient.

The worker is registered through `backend/src/main.ts` so shutdown drains an
in-flight pass. `GET /api/v1/audit/checkpoints/verify` still reports
`sealedPrefixContentVerified: false`: checkpoints extend into archives, they do
not replace them. Only `GET /api/v1/audit/verify?mode=incremental` can claim
sealed-prefix content, and only for the archived prefix it actually verified.
