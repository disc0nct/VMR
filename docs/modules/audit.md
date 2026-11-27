# Audit — append-only hash chain, verification, audit list

**Router:** `backend/src/modules/audit/routes.ts`
**Mount:** `/api/v1/audit`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | /verify | Full-chain verification (`verifyChainReport`): `{chainValid, valid, legacyTolerated, verifiedEvents, durationMs, budgetMs, withinBudget, msPerEvent, chainVersion, chainScope, durability}`; bodies never leave the endpoint | any authenticated role |
| GET | /checkpoints | Signed checkpoint metadata (`AuditCheckpoint` rows), keyring status, `verificationScope`, `sealedPrefixContentVerified:false` | any authenticated role |
| GET | /checkpoints/verify | Checkpoint continuity and unsealed tail verification; returns failure codes plus a tail **count**, never tail bodies | any authenticated role |
| POST | /checkpoints/run | Run one bounded checkpoint pass; SuperAdmin may pass `?graceMs=0` for an immediate manual seal | SuperAdmin |
| GET | / | Audit page: filters (`action`, `targetType`/`target`, `q` over action/targetType/targetId/actorId, `from`/`to`, `asOf` pin), tenant-scoped page, `chainValidOf`/`chainScope` verdict, `searchFields` | any authenticated role |
| POST | / | Direct append — SuperAdmin + `ALLOW_AUDIT_WRITE=true` gate | SuperAdmin |

Writers use `appendAudit` (standalone) or `appendAuditDurable(tx, …)` (same transaction as the mutation).

## Main flows

- **Append:** hash chain (`chainPayload`, `prevHash`, `hashChain`), strictly increasing `createdAt`, advisory lock on Postgres, SQLite retry on lock contention, bounded append queue (429 when full). Demo mode uses the memory chain.
- **Verify:** `verifyChainWindow`/`verifyChain` (lib/audit-chain.ts) — canonical payload + event matching, legacy tolerated shapes.
- **Checkpoints (F-10):** `worker/audit-checkpoint.ts` plans contiguous UTC windows, summarizes each through `lib/audit-checkpoint-store.ts`, signs the canonical statement with the dedicated checkpoint key, and persists `AuditCheckpoint`. `GET /checkpoints/verify` checks signature, continuity, sealed count, and the unsealed tail; `sealedPrefixContentVerified` stays false and `/audit/verify` remains the authoritative content verdict.

## Checkpoint keyring

Provision `audit-checkpoint.ed25519.json` once with `npm --prefix backend run checkpoint-keyring` (or `VMR_CA_DIR=...`). The script refuses to overwrite; the worker declines when the ring is missing and never mints one.

## Related files

- `backend/src/lib/audit-chain.ts`, `backend/src/modules/remediation/routes.ts`, `backend/src/modules/vuln/routes.ts`, `backend/src/modules/auth/routes.ts`, `backend/src/modules/inventory/routes.ts`, `backend/src/scripts/chain-check.ts` (operator gate, same code as the route).
