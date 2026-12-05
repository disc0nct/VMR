# Audit — append-only hash chain, verification, audit list

**Router:** `backend/src/modules/audit/routes.ts`
**Mount:** `/api/v1/audit`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | /verify | Full-chain verification by default (`verifyChainReport`): `{chainValid, valid, legacyTolerated, verifiedEvents, durationMs, budgetMs, withinBudget, msPerEvent, chainVersion, chainScope, durability}`; bodies never leave the endpoint. `?mode=incremental` verifies the fully archived checkpoint prefix plus the unsealed tail; `sealedPrefixContentVerified:true` only when the archive chain actually verified, otherwise `fallback: FULL_CHAIN_VERIFICATION_REQUIRED`; unknown `mode` 400, unavailable DB 503 `DB_UNAVAILABLE` | any authenticated role |
| GET | /checkpoints | Signed checkpoint metadata (`AuditCheckpoint` rows), keyring status, `verificationScope`, `sealedPrefixContentVerified:false` | any authenticated role |
| GET | /checkpoints/verify | Checkpoint continuity and unsealed tail verification; returns failure codes plus a tail **count**, never tail bodies | any authenticated role |
| POST | /checkpoints/run | Run one bounded checkpoint pass; SuperAdmin may pass `?graceMs=0` for an immediate manual seal | SuperAdmin |
| GET | /archives | Global copy-on-write archive metadata (`AuditArchiveSegment`); `chainScope:"global"`, never tenant-filtered | any authenticated role |
| POST | /archives/run | Seal pending checkpoint windows; optional `maxPerPass` 1..96; non-success 409 (or 503 when the database is unavailable) | SuperAdmin |
| GET | /archives/:checkpointSeq/download | Exact archive or manifest bytes (`?artifact=archive\|manifest`) with attachment/nosniff/no-store headers; invalid/missing/tampered archives fail closed | any authenticated role |
| GET | /archives/:checkpointSeq/anchor | Verified signed checkpoint + manifest + archive metadata; no event bodies | any authenticated role |
| GET | / | Audit page: filters (`action`, `targetType`/`target`, `q` over action/targetType/targetId/actorId, `from`/`to`, `asOf` pin), tenant-scoped page, `chainValidOf`/`chainScope` verdict, `searchFields` | any authenticated role |
| POST | / | Direct append — SuperAdmin + `ALLOW_AUDIT_WRITE=true` gate | SuperAdmin |

Writers use `appendAudit` (standalone) or `appendAuditDurable(tx, …)` (same transaction as the mutation).

## Main flows

- **Append:** hash chain (`chainPayload`, `prevHash`, `hashChain`), strictly increasing `createdAt`, advisory lock on Postgres, SQLite retry on lock contention, bounded append queue (429 when full). Demo mode uses the memory chain.
- **Verify:** `verifyChainWindow`/`verifyChain` (lib/audit-chain.ts) — canonical payload + event matching, legacy tolerated shapes.
- **Checkpoints (F-10):** `worker/audit-checkpoint.ts` plans contiguous UTC windows, summarizes each through `lib/audit-checkpoint-store.ts`, signs the canonical statement with the dedicated checkpoint key, and persists `AuditCheckpoint`. `GET /checkpoints/verify` checks signature, continuity, sealed count, and the unsealed tail; `sealedPrefixContentVerified` stays false and `/audit/verify` remains the authoritative content verdict.
- **Archives (F-10 extension):** `worker/audit-archive.ts` seals unarchived checkpoint windows into deterministic UTF-8 JSONL under `AUDIT_ARCHIVE_DIR` (default `<backend>/var/audit-archives`), signs the fixed-field manifest with the same checkpoint key, and persists `AuditArchiveSegment`. Writes are atomic and refuse overwrite; source rows are re-hashed first, and PostgreSQL JSONB ordering drift declines with `AUDIT_ARCHIVE_POSTGRES_JSONB_ORDERING_DRIFT`. This is **copy-on-write**: no `AuditEvent` row is deleted, database retention is unchanged, and external WORM retention is the operator's responsibility. `GET /verify?mode=incremental` may claim sealed-prefix content only for a fully archived, verified prefix.

## Checkpoint keyring

Provision `audit-checkpoint.ed25519.json` once with `npm --prefix backend run checkpoint-keyring` (or `VMR_CA_DIR=...`). The script refuses to overwrite; the worker declines when the ring is missing and never mints one. Archive manifests are signed with the same active key; the archive worker also declines on a keyring mismatch rather than extending an unverifiable history.

## Related files

- `backend/src/lib/audit-archive.ts`, `backend/src/lib/audit-archive-verify.ts`, `backend/src/worker/audit-archive.ts`, `backend/src/lib/audit-chain.ts`, `backend/src/lib/audit-checkpoint*.ts`, `backend/src/modules/remediation/routes.ts`, `backend/src/modules/vuln/routes.ts`, `backend/src/modules/auth/routes.ts`, `backend/src/modules/inventory/routes.ts`, `backend/src/scripts/chain-check.ts` (operator gate, same code as the route).
- `docs/decisions/2026-11-25-audit-checkpoints.md`, `docs/decisions/2026-11-29-audit-archive.md`.
