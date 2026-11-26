# Database boundary

The Prisma client and the mutation/read boundary libs that wrap it.

## `db.ts` — `lib/db.ts`

Purpose: the boundary every mutation goes through. Nothing else is supposed
to call Prisma for writes without going through here.

Key exports:

- `hasConfiguredDatabase()` — true iff `DATABASE_URL` is set (unset = demo
  mode with the in-memory arms).
- `withDb<T>(fn, fallback)` — the READ boundary. Contract: no `DATABASE_URL`
  runs the fallback (demo); a CONFIGURED primary that is unreachable
  (`isDbAvailable()` fails) or whose query throws answers
  `VmrError('DB_UNAVAILABLE')` — the fallback is NEVER consulted. A
  deliberate `VmrError` the arm throws passes through with its own status.
- `withDbWrite<T>(fn, fallback)` — the WRITE twin. Same contract minus the
  read: a configured primary that throws → `503 DB_UNAVAILABLE`, fallback
  never consulted. This is THE mutation boundary (P1 Task 8: a mutation
  handler reaching for `withDb` answers 200 from the in-memory store while
  the DB holds nothing of it).
- `withDurableWrite<T>(fn, audit, fallback, opts)` — mutation + audit in ONE
  interactive transaction via `prisma.$transaction` (timeout default
  15 s, overridable via `opts.timeout`): either the state and its audit
  commit or neither. `VmrError`s pass through with their own status.
  `opts.op` names the boundary in the 503 detail.
- `isSqliteUrl()` — true iff `DATABASE_URL` starts with `file:`.
- `parseJsonField` / `stringifyJsonField` — re-exported from
  `json-field.ts` so callers have one import site (sqlite String vs postgres
  native `Json`).
- Type `DurableAuditEntry` — the shape of a security-relevant audit event
  that must commit in the same transaction as the state it describes.

Invariants:

- A `DATABASE_URL` that is configured but broken is an OUTAGE (503), never
  an empty result set. Unconfigured is demo mode.
- Reads keep the lenient fallback; writes must never masquerade a busy
  database as missing data (a deleted DELETE used to 404 through this
  boundary — the failover-404 fix).

## `prisma.ts` — `lib/prisma.ts`

Purpose: the application Prisma client module.

Key exports:

- `prisma` (default client) and `dbAvailable` flag.
- `isDbAvailable()` — runs `SELECT 1` (uncached) and flips `dbAvailable`;
  returns false when `DATABASE_URL` is unset.
- `requireDb()` — throws `{status: 503}` when not available.
- `installAuditChainAppendOnlyGuard(prisma)` — BE-055: on the MODULE-LEVEL
  client, refuses `auditEvent.delete`/`deleteMany` in a TEST environment
  only (no-op outside tests, so production keeps the real append-only
  semantics).

Invariants:

- Module-level client: exactly one generated client per checkout.
- `dbAvailable` is module state updated by `$connect` and every
  `isDbAvailable()` call.

## `json-field.ts` — `lib/json-field.ts`

Purpose: dialect-safe JSON-column codec, dependency-free (no imports) so a
standalone script can normalize `beforeJson`/`afterJson` without booting a
Prisma engine.

Key exports:

- `parseJsonField(value)` — normalize a Json column to its parsed form
  (sqlite stores text; returns as-is if already parsed, tolerates parse
  failure by returning the raw value).
- `stringifyJsonField(value, isSqlite)` — serialize for storage:
  `JSON.stringify` when `isSqlite && typeof value === 'object'`, else the
  value unchanged.

## `denormalize.ts` — `lib/denormalize.ts`

Purpose: Round-6 library version of the denormalization sweep that populates
the dialect-safe index columns from JSON payload columns.

Key exports:

- `denormalizeJsonIndexes({batchSize=500, maxRows=25_000})` — walks
  `Finding` (keyset pagination on `id asc`) populating
  `Finding.evidenceKind/evidencePkg/evidenceKb` via `findingIndexFields`
  and `RemediationTask` populating `targetCve/targetPkg` via
  `taskIndexFields`. Idempotent: rows already matching are skipped; on
  `remediationTask` the OR semantics heal either column mismatching; rows
  with nothing to index are skipped without writing. Returns a
  `DenormalizeReport` ({findingsSeen, findingsUpdated, tasksSeen,
  tasksUpdated, failed}) and stops quietly when the DB is unavailable.

Related: `lib/finding-index.ts` (the column derivations used here),
`scripts/round6-denormalize.ts` (the operator mirror), `lib/pg-parity.test.ts`
(lock test that fails the build on JSON-text `WHERE`s that only work on
SQLite).
