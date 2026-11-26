# Audit — append-only hash chain, verification, audit list

**Router:** `backend/src/modules/audit/routes.ts`
**Mount:** `/api/v1/audit`

## Key routes

| Method | Path | What it does | Auth |
| --- | --- | --- | --- |
| GET | /verify | Full-chain verification (`verifyChainReport`): `{chainValid, valid, legacyTolerated, verifiedEvents, durationMs, budgetMs, withinBudget, msPerEvent, chainVersion, chainScope, durability}`; bodies never leave the endpoint | any authenticated role |
| GET | / | Audit page: filters (`action`, `targetType`/`target`, `q` over action/targetType/targetId/actorId, `from`/`to`, `asOf` pin), tenant-scoped page, `chainValidOf`/`chainScope` verdict, `searchFields` | any authenticated role |
| POST | / | Direct append — SuperAdmin + `ALLOW_AUDIT_WRITE=true` gate | SuperAdmin |

Writers use `appendAudit` (standalone) or `appendAuditDurable(tx, …)` (same transaction as the mutation).

## Main flows

- **Append:** hash chain (`chainPayload`, `prevHash`, `hashChain`), strictly increasing `createdAt`, advisory lock on Postgres, SQLite retry on lock contention, bounded append queue (429 when full). Demo mode uses the memory chain.
- **Verify:** `verifyChainWindow`/`verifyChain` (lib/audit-chain.ts) — canonical payload + event matching, legacy tolerated shapes.

## Related files

- `backend/src/lib/audit-chain.ts`, `backend/src/modules/remediation/routes.ts`, `backend/src/modules/vuln/routes.ts`, `backend/src/modules/auth/routes.ts`, `backend/src/modules/inventory/routes.ts`, `backend/src/scripts/chain-check.ts` (operator gate, same code as the route).
