# Flow: audit chain

The append-only, hash-chained `AuditEvent` table. Appends go through
`lib/modules/audit/routes.ts`: `appendAudit(event)` and `appendAuditDurable(client, event)`.

## Append path

`appendDbOnce` — `prisma.$transaction` around `appendAuditDurable` (15s timeout).

`appendAuditDurable` (single chain writer):

1. Normalizes: `actorId` explicit `null` when missing (BE-013 — hash covers the
   stored row), `targetId: null` when absent.
2. Cross-process serialization: Postgres runs `SELECT pg_advisory_xact_lock(hashtext('vmr_audit_chain'))`
   per tx; SQLite skips this (its write lock serializes).
3. Reads the chain head (`auditEvent.findFirst orderBy [createdAt desc, id desc]`),
   computes `prev = prevRow?.hashChain || CHAIN_GENESIS` (`'genesis'`).
4. Ensures strictly-increasing `createdAt` (bumped by +1ms when needed).
5. Hashes `chainPayload(hashEvent, prev)` with SHA-256 over the EXACT row that gets
   stored (real id + real `createdAt`); stores `{id, tenantId, actorId, action,
   targetType, targetId, beforeJson, afterJson, createdAt, hashChain: hash, prevHash: prev}`.
6. Single `auditEvent.create` — no placeholder rows.

Payload canonicalization is `chainPayload` in `lib/audit-chain.ts` (shared
`JSON.stringify`-based serializer; v1 rows hashed on slightly different optional
field handling are tolerated by the verifier, counted as `legacyTolerated`).

In-process ordering: the chain is per-process FIFO via `appendQueue`
(`memQueue`); a DB queue of depth ≤ `APPEND_QUEUE_MAX = 1000` — overflow throws 429
`RATE_LIMITED` (`retryAfter: 1s`).

## One-time legacy migration

`migrateLegacyChain` (runs on `appendAudit` import path when the flag
`audit_legacy_migration_done` is absent): walks rows oldest-first; only rows whose
`hashChain`/`prevHash` are NULL/'temp' get filled — existing hashes are never
recomputed or updated, so history stays tamper-evident. Sets the
`audit_chain_version` = `'2'` PlatformSetting.

## Durability boundary

- `appendAudit` is best-effort by design for telemetry callers: it returns a receipt
  `{...event, hashChain, prevHash, durable, degraded, degradedReason}`; on an
  unavailable database it throws `VmrError('DB_UNAVAILABLE')` rather than appending
  to the memory chain (the memory chain is reachable only in explicit demo mode,
  where `hasConfiguredDatabase()` is false).
- For security-relevant mutations that must commit WITH their state change,
  `withDurableWrite(fn, audit, fallback)` in `lib/db.ts` puts the audit append inside
  the same transaction — a throw rolls back both.
- `appendDb` retries lock-shaped errors 3× (500ms/1500ms backoff); SQLite busy
  spikes no longer push events to the memory chain.
- `getAuditFallbackDropped()`, `getAuditQueueDepth()`, `auditDegradedState()` expose
  the degraded state; `GET /audit/verify` reports `durability`.

## Verification consumers

- `lib/audit-chain.ts`:
  - `verifyChainReport(events)` — full-chain verify. Walks in `orderedChain`
    order (createdAt, then id), checks (a) stored `prevHash` names the preceding row
    (`linkBreaks` — null or mismatch), (b) recomputed `sha256(chainPayload(e, prev))`
    reproduces stored `hashChain` (`mismatches`; `legacy` match counted in
    `legacyTolerated`). Always covers the COMPLETE array; verdict
    `valid = mismatches.length === 0 && linkBreaks.length === 0` plus
    `durationMs/withinBudget` (`CHAIN_VERIFY_BUDGET_MS`) and `msPerEvent` (a trend
    metric, not a budget).
  - `verifyChain(events)` — boolean; `verifyChainDetailed` — detailed verdict.
  - `verifyChainWindow(events)` — windowed verify for paginated pages: anchors at
    the page's oldest row's stored `prevHash` (trusted, not recomputed) and checks
    hashes + seals within the window.
- `modules/audit/routes.ts` `GET /audit/verify` — `verifyChainReport` over the DB
  rows (`chainScope: 'db'|'fallback'|'fallback-truncated'`), or the in-memory chain
  when `hasConfiguredDatabase()` is false.
- `scripts/chain-check.ts` — CLI verify consumer (prints per-event mismatches).
- Checkpoints and archives layer on top without replacing the full-chain
  verdict: `worker/audit-checkpoint.ts` signs contiguous UTC windows, and
  `worker/audit-archive.ts` seals them into copy-on-write signed JSONL
  (`lib/audit-archive.ts`). `GET /audit/verify?mode=incremental` verifies
  the fully archived prefix plus the unsealed tail and only claims
  `sealedPrefixContentVerified: true` when every archive through the anchor
  verified; otherwise it falls back to `FULL_CHAIN_VERIFICATION_REQUIRED`.
  No audit rows are deleted. See
  [`../decisions/2026-11-29-audit-archive.md`](../decisions/2026-11-29-audit-archive.md).
- The audit LIST route (`GET /api/v1/audit`) computes a **page verdict**:
  `verifyChainWindow(page)` when unfiltered, `chainValidOf: 'page'` with
  `chainAnchor {rowId, prevHash}` (the oldest row's stored link to the outside).
  Filtered/tenant-filtered/empty windows answer `chainValid: null,
  chainValidOf: 'none'` — never a false-true.

## Audit inventory

Semantic action vocabulary lives in `AuditEvent.action` (see `appendAudit` call
sites across modules — `sla.overdue`, `finding.discovered`, `finding.batch_discovered`,
`remediation.succeeded`, `remediation.dispatched`, `posture.tool_installed`,
`operation_run.abandoned`, `msrc.map_refresh`, ...). Event search/filter in
`GET /api/v1/audit`: `q` searches `action|targetType|targetId|actorId`
(dialect-aware), `from/to/asOf` (bare `YYYY-MM-DD` bounds), `offset/limit`
(pinned set via `asOf`), `total` exact count, `chainValid` as above.
