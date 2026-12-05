# Signed checkpoints attest prefix continuity; only the tail content is re-hashed

Date: 2026-11-25
Status: Accepted — supplemental service integrated; sealed-prefix content is limited to archived windows
Remaining for F-10: unarchived prefixes still have no sealed-content proof; see
`docs/decisions/2026-11-29-audit-archive.md` for the copy-on-write extension.
Finding: F-10 — `backend/src/modules/audit/routes.ts`,
`backend/src/lib/audit-chain.ts`
Decision shape: see `docs/decisions/README.md`
Implemented by: `backend/src/lib/audit-checkpoint.ts`,
`backend/src/lib/audit-checkpoint-verify.ts`,
`backend/src/lib/audit-checkpoint-store.ts`,
`backend/src/worker/audit-checkpoint.ts`,
`backend/src/modules/audit/routes.ts`,
`backend/prisma/migrations/20261127001000_audit_checkpoints/migration.sql`,
`backend/scripts/create-audit-checkpoint-keyring.ts`, and the dedicated keyring helpers in
`backend/src/lib/pki.ts`
Extended by: `docs/decisions/2026-11-29-audit-archive.md` (archives extend
checkpoint content verification; they do not replace checkpoints)
Pinned by: `backend/src/lib/audit-checkpoint.test.ts`,
`backend/src/lib/audit-checkpoint-verify.test.ts`,
`backend/src/lib/audit-checkpoint-store.test.ts`,
`backend/src/worker/audit-checkpoint.test.ts`,
`backend/src/modules/audit/checkpoints.test.ts`

```json
{
  "id": "audit-checkpoints",
  "date": "2026-11-25",
  "scope": "global audit hash chain, never a tenant-filtered slice",
  "statement": {
    "version": 1,
    "encoding": "UTF-8 JSON, fixed field order, no whitespace",
    "optionalBoundaryFields": ["firstSeq", "lastSeq", "firstEventId", "lastEventId"],
    "optionalsAreExplicitNull": true,
    "window": "[windowStart,windowEnd), canonical UTC, positive and <= 24h",
    "createdAt": "canonical UTC instant at or after windowEnd",
    "emptySegment": "boundary fields null, eventCount 0, head equals prevHead"
  },
  "planner": {
    "defaultGraceMs": 3600000,
    "cutoff": "now - graceMs, exclusive",
    "clockRollback": "no windows when now precedes the previous checkpoint createdAt",
    "downtime": "emit every contiguous missed window, bounded catch-up work per window",
    "emptyWindows": "retained and signed; they carry the previous head and total"
  },
  "keys": {
    "file": "audit-checkpoint.ed25519.json",
    "location": "VMR_CA_DIR trust directory",
    "algorithm": "Ed25519",
    "fingerprint": "lowercase sha256 hex over raw 32-byte public key",
    "records": ["active", "retired"],
    "privateMaterial": "required for active; retired records may be public-only",
    "signingKey": "active only",
    "verificationKeys": "active and retired by keyId",
    "automaticCreation": "Vitest only, with explicit matching VMR_CA_DIR",
    "partOfMandatoryBootTrio": false
  },
  "verification": {
    "sealedPrefix": "indexed segment summaries and count only; never re-hashed",
    "tail": "all rows after the newest fully valid checkpoint's covered sequence, re-hashed and link-checked",
    "verificationScope": "CHECKPOINT_CONTINUITY_AND_UNSEALED_TAIL_CONTENT",
    "sealedPrefixContentVerified": false,
    "limitations": [{
      "code": "SEALED_PREFIX_CONTENT_NOT_VERIFIED",
      "message": "Sealed event bodies are not read or re-hashed; checkpointValid does not verify sealed-prefix content."
    }],
    "authoritativeFullChainVerification": "GET /api/v1/audit/verify",
    "checks": ["signature", "exact canonical statement bytes", "columns equal recomputation", "seq continuity", "event seq continuity", "window continuity", "prevHead continuity", "total continuity", "sealed-prefix count"],
    "noCheckpoints": "whole chain is tail, attestedEvents is 0, newest is null"
  },
  "retention": "checkpoints are append-only and retained at least as long as the audit prefix they attest",
  "postgres": "twin migration 20261127001000_audit_checkpoints is present and provisioned by the same gate",
  "service": {
    "model": "AuditCheckpoint",
    "worker": "worker/audit-checkpoint.ts (15 min, first 60 s, bounded 24 windows/pass)",
    "routes": ["GET /api/v1/audit/checkpoints", "GET /api/v1/audit/checkpoints/verify", "POST /api/v1/audit/checkpoints/run"],
    "keyringProvisioning": "backend/scripts/create-audit-checkpoint-keyring.ts; refuses to overwrite an existing ring",
    "missingKeyring": "worker declines; service never creates a replacement key",
    "keyringMismatch": "if the newest checkpoint's keyId is absent from the ring, the worker declines instead of extending an unverifiable history",
    "manualRunGraceMs": "SuperAdmin may supply graceMs; scheduled runs use the default one-hour grace",
    "sealedPrefixLimitation": "unchanged; /audit/verify remains the authoritative full-chain content verdict"
  },
  "archiveExtension": {
    "decision": "docs/decisions/2026-11-29-audit-archive.md",
    "relationship": "archives extend checkpoint verification; they do not replace checkpoints",
    "checkpointVerifyStillClaimsSealedContent": false,
    "archivedPrefixContent": "verified by GET /api/v1/audit/verify?mode=incremental only when every checkpoint through the anchor has a verified archive",
    "unarchivedPrefixContent": "still not verified; full-chain GET /api/v1/audit/verify remains the fallback",
    "auditEventDeletion": "none; database retention is unchanged",
    "externalWormRetention": "operator responsibility"
  }
}
```

## What was decided

**A checkpoint is a signed statement about a contiguous prefix of the global
audit chain.** It names the checkpoint sequence, UTC window, previous and new
chain heads, first/last sealed event sequence and id, segment event count, and
cumulative event total. The audit chain crosses tenants, so a checkpoint over a
tenant-filtered slice would not be a chain prefix and is not allowed.

**The signed bytes are exact.** Statement v1 has a fixed field order and emits
`firstSeq`, `lastSeq`, `firstEventId`, and `lastEventId` as explicit `null` for an
empty segment. Unknown fields, non-canonical timestamps, and windows longer than
24 hours are refused. A persisted JSON blob that merely parses to the same
object is not enough: its bytes must equal the recomputed canonical bytes.

**Windows are contiguous UTC half-open intervals.** The planner seals only
through `now - grace`; the default grace is one hour. A clock rollback behind
the previous checkpoint's creation time produces no work. After downtime it
emits every missed window, each no longer than 24 hours. An empty day is still a
signed window and carries the previous head and total forward.

**Checkpoint signing has its own keyring.** It lives beside the CA and command
key as `audit-checkpoint.ed25519.json`, contains one active and zero or more
retired Ed25519 keys, and is not part of the mandatory production boot trio.
Only the active key signs; active and retired keys verify by `keyId`. The
fingerprint is SHA-256 over the raw public-key bytes. Rotation adds a new active
record and retires the old record; a retired record must remain while any
checkpoint names it. Retired records may retain only public verification
material; private material is required only for the active key.

**The keyring is never silently regenerated.** `ensureAuditCheckpointKeyring`
can create a first keyring only in Vitest with an explicit matching `VMR_CA_DIR`.
Production/service code uses `loadAuditCheckpointKeyring` and fails closed when
the file is absent or malformed. The integrated worker declines
(`keyring-unavailable`) instead of signing when the ring is absent, and declines
(`keyring-mismatch`) when the newest checkpoint's key is no longer in the ring —
so a lost or replaced ring cannot be used to extend rows it cannot verify.
Backup/restore must preserve the keyring with the database.

**Verification is prefix-plus-tail, not a disguised full-chain scan.** A
`CheckpointReader` returns indexed segment boundaries, the stored segment head,
and counts. The pure verifier checks each signature, recomputes the canonical
statement from those summaries, checks sequence/window/head/total continuity,
and compares the sealed-prefix count. It never asks for or re-hashes sealed event
bodies. It then reads and verifies every row after the newest **fully valid**
checkpoint's covered sequence. `attestedEvents` is that trusted checkpoint's
cumulative total; `tailEvents` are the still-unattested rows. A failed
checkpoint never becomes the attestation or tail anchor. With no checkpoint,
the whole chain is the tail and `attestedEvents` is zero — that is not checkpoint
attestation.

**`checkpointValid: true` means continuity-valid within this limited scope, not
full audit-chain content integrity.** An in-place edit to a sealed event body
that preserves row count, boundary sequence/id, and the stored head is
undetectable by this verifier. Every result therefore exposes
`verificationScope: "CHECKPOINT_CONTINUITY_AND_UNSEALED_TAIL_CONTENT"`,
`sealedPrefixContentVerified: false`, and the machine-readable limitation
`SEALED_PREFIX_CONTENT_NOT_VERIFIED`. Checkpoint verification is supplemental:
it cannot replace the authoritative full-chain `GET /api/v1/audit/verify`, which
re-hashes every event and checks every link.

**Archives extend this decision; they do not replace it.** A sealed checkpoint
window may be copied, byte for byte, into a signed JSONL archive (see
`docs/decisions/2026-11-29-audit-archive.md`). The archive verifier re-hashes the
actual event bodies, and `GET /api/v1/audit/verify?mode=incremental` may then
report `sealedPrefixContentVerified: true` for the archived prefix — only when
every checkpoint through the newest fully valid one has a verified archive.
Checkpoint verification itself still reports `false`: an unarchived prefix has no
content proof, and this decision does not pretend otherwise. Archiving is
copy-on-write: no `AuditEvent` row is deleted and database retention is unchanged.

**Retention does not change in this decision.** Checkpoints are append-only and
must be retained at least as long as the audit prefix they attest. Deleting a
checkpoint while retaining its prefix weakens verification; deleting the prefix
while retaining its checkpoint makes the count oracle fail. A future retention
change must update both together and preserve the external verification export.
The archive extension is copy-on-write for the same reason: it adds an
independently verifiable copy, not permission to delete `AuditEvent` rows.

## What was rejected

- **A Merkle tree in this slice.** It would add a second proof format and a
  large migration before the simpler signed prefix/tail contract is integrated.
  The checkpoint proves that the holder of the active key attested the recorded
  prefix summary, not the content of sealed event bodies; historical
  authenticity of those summaries still depends on retaining the referenced
  retired keys. Sealed-body integrity is supplied separately by the byte-exact
  signed archives in `docs/decisions/2026-11-29-audit-archive.md`, for archived
  windows only. A Merkle root/inclusion proof remains rejected as unnecessary
  while the archive holds the exact bytes.
- **Re-hashing the whole ledger on every verification.** That is the scale
  defect F-10 identifies. A checkpoint endpoint that secretly walks every sealed
  row has not fixed it.
- **Tenant-scoped checkpoints.** The existing hash chain links across tenants;
  a filtered sequence is not a verifiable prefix.
- **Reusing the command signing key.** Command verification and long-term audit
  attestation have different rotation and compromise boundaries.
- **Automatic production key generation.** A missing keyring after a restore
  must fail closed, not mint a new identity that cannot verify old checkpoints.
- **SQLite-only persistence.** This repository has both
  `backend/prisma/migrations` and `backend/prisma/postgres-migrations`, plus a
  parity gate. The later checkpoint model and event-sequence change require a
  twin PostgreSQL migration despite the original design note saying otherwise.

## Check a change against this

- A change signs pretty-printed, reordered, or offset-bearing statement JSON:
  **reject**.
- A change omits null boundary fields from an empty statement: **reject**.
- A change seals a window longer than 24 hours or overlapping its predecessor:
  **reject**.
- A change lets a non-empty segment start anywhere except
  `(previous covered event seq ?? 0) + 1`: **reject**.
- A change lets a one-event segment name different first and last event ids:
  **reject**.
- A change creates checkpoint windows after a wall-clock rollback: **reject**.
- A change drops an empty downtime window instead of carrying its head:
  **reject**.
- A change signs with a retired key or verifies only the active key: **reject**.
- A change requires retired private seeds or discards a retired public key while
  checkpoints still reference it: **reject**.
- A change puts the checkpoint keyring in the mandatory boot trio: **reject**.
- A change regenerates a missing production keyring: **reject**.
- A change re-hashes sealed event bodies during the current v1 checkpoint
  verification path: **reject**.
- A change presents `checkpointValid: true` as full audit-chain content integrity
  or replaces `/audit/verify` with checkpoint verification: **reject**.
- A change reports `chainValid: true` from a checkpoint signature without also
  checking canonical bytes, continuity, prefix count, and the tail: **reject**.
- A change uses a failed checkpoint as `attestedEvents` or the tail anchor:
  **reject**.
- A change ships the checkpoint model without both SQLite and PostgreSQL
  migrations: **reject**.
- A change makes checkpoint verification itself claim sealed-prefix content
  because an archive exists: **reject**; only
  `GET /api/v1/audit/verify?mode=incremental` may claim it, for a fully archived
  and verified prefix.
- A change deletes or rewrites `AuditEvent` rows once they are archived:
  **reject**; the archive is a copy, not a retention change.
- A change makes archives replace checkpoints or removes the checkpoint
  signature/continuity path: **reject**; archives depend on checkpoints as their
  anchor.

## Out of scope and exact integration work left

This slice does not add Prisma models, migrations, routes, workers, startup
registration, frontend state, or retention jobs. The orchestrator must:

1. Add a monotonic `AuditEvent.seq` and an `AuditCheckpoint` model to both Prisma
   schemas, with twin migrations in `backend/prisma/migrations` and
   `backend/prisma/postgres-migrations`; run the provider/parity gates.
2. Backfill contiguous event sequences in canonical chain order before enabling
   the worker. The first checkpoint must cover the chain from its beginning.
3. Implement a `CheckpointReader` adapter with indexed segment summaries and
   counts. It must not select or hash sealed row bodies. Bind every read in one
   verification to a consistent snapshot, and use batched range counts or
   maintained cumulative totals rather than repeatedly scanning each growing
   prefix.
4. Add the sealing service/worker: load the provisioned keyring, plan windows,
   compose statements, sign the exact canonical bytes, and persist columns plus
   `statementJson` and `signature` idempotently by checkpoint `seq`.
5. Enforce the database-aware missing-keyring refusal before first enablement;
   never call test-only `ensureAuditCheckpointKeyring` from a service.
6. Expose the verifier through the audit API/operator tooling, preserving the
   distinction between attested prefix and unsealed tail and returning the
   assurance metadata. It must not label `checkpointValid` as full-chain validity
   or replace `GET /api/v1/audit/verify`.
7. Add integration tests against both dialects, including restart/downtime
   catch-up, key rotation, restore with a missing keyring, and endpoint parity.
8. Sealed-prefix content integrity is supplied by the copy-on-write archives in
   `docs/decisions/2026-11-29-audit-archive.md`, for archived windows only. Until
   a window is archived and verified, an in-place sealed-body edit remains
   undetectable by checkpoint verification alone; the authoritative answer for
   such a prefix is still the full-chain `GET /api/v1/audit/verify`.
