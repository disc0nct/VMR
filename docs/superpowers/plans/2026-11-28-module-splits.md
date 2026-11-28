# F-18 module splits — staged extraction plan

Date: 2026-11-28
Status: Stages 1–10 shipped; F-18 exit criteria met
Finding: F-18 — oversized domain modules
Rule: **no behaviour change in a split commit.** URLs, status codes, payload
shapes and transaction boundaries stay identical; the existing suites are the
gate before and after each stage, and no new endpoint is introduced.

## Why staged

The largest modules are large because they carry several tightly coupled
concerns (routing, SQL, transactions, receipts). Extracting everything at once
would make a review diff that is impossible to attribute: a changed status
could be a refactor bug or a deliberate fix. One cohesive seam per commit keeps
each diff reviewable and lets the existing tests arbitrate.

## Measured starting point (2026-11-28)

| Module | Lines before |
| --- | --- |
| `backend/src/modules/remediation/routes.ts` | 5,983 |
| `backend/src/modules/inventory/routes.ts` | 4,016 |
| `backend/src/modules/report/routes.ts` | 1,745 |
| `backend/src/modules/agent/routes.ts` | 1,410 |
| `backend/src/modules/vuln/routes.ts` | 1,311 |
| `backend/src/modules/posture/routes.ts` | 1,273 |
| `backend/src/modules/integration/routes.ts` | 1,180 |

## Stage 1 — integration ticketing routes (shipped)

- Extracted `/ticketing/test` and the whole F-07 surface (link create/list,
  comment, close, signed webhook) into
  `backend/src/modules/integration/ticketing-routes.ts`, mounted with
  `integrationRouter.use('/ticketing', ticketingRouter)`.
- `integration/routes.ts`: **1,180 → ~920 lines**; the new module is ~282.
- URLs are unchanged (`/api/v1/integrations/ticketing/...`), and the pre-auth
  webhook exact path in `main.ts` is untouched.
- Gate: `npx tsc -p tsconfig.check.json --noEmit` and the whole
  `src/modules/integration` suite (149 tests) are green; the full backend suite
  follows before the commit.

## Stage 2 — report summary computation (shipped)

- Extracted `computeMttrHours`, `computeBurndown`, `computeDistribution`,
  `bucketOsForMatrix`, `computeOsSeverityMatrix`, the report cap constants and
  `computeSummaryData` into `backend/src/modules/report/summary.ts`.
- `report/routes.ts`: **1,745 → ~1,165 lines**; the new module is ~589. The
  route keeps request parsing/response shaping, and the report scheduler now
  imports `summary.js` directly instead of routing through the HTTP module.
- The tenant predicate, cap, period contract and every metric are unchanged;
  `matrix.test.ts` imports the helpers from their new home.
- Gate: `src/modules/report` + `be061` (148 tests) and the full backend suite.

## Stage 3 — remediation command cluster (shipped)

- Extracted `hashPayload`, `redactPersistedStream`, `diagnosticRedactionNotice`,
  `TaskCommandInput`, `issueTaskCommand`, `commandWireItem` and
  `stampTaskSignature` into `backend/src/modules/remediation/command.ts`.
  `routes.ts` re-exports the same public surface, so `worker/task-timeouts.ts`
  and the tests keep their imports unchanged.
- `remediation/routes.ts`: **5,983 → ~5,872 lines**; `command.ts` is ~120.
  Signature, payload-hash and redaction behaviour are unchanged.
- Gate: `src/modules/remediation` plus the dispatch/timeouts/retry-resign worker
  suites (434 tests) and the full backend suite.

## Stage 4 — candidate-availability dispatch gate (shipped)

- Extracted `CandidateDispatchGate` and `checkCandidateAvailable` into
  `backend/src/modules/remediation/candidate.ts`, re-exported from `routes.ts`
  so `candidate-gate.test.ts` and the dispatch paths keep their imports.
- `remediation/routes.ts`: **5,872 → ~5,780 lines**; `candidate.ts` is ~116.
  The six-hour TTL, authenticated-fact check, inventory-refresh retirement and
  verdict arithmetic are unchanged.
- Gate: `src/modules/remediation` + `worker/auto-dispatch` (427 tests) and the
  full backend suite.

## Stage 5 — dispatch orchestration and gate stack (shipped)

- Extracted the pre-dispatch gate stack (`checkKbInstallable`,
  `checkPkgManagerCapable`, the manager-capability vocabulary and
  `observedPreExecutionState`) into `remediation/package-gates.ts`; the task
  read/write boundary and its effects (`loadTask`, `updateTask`,
  `taskTenantAllowed`, the audit/dispatch hooks) into `remediation/task-store.ts`;
  leaf helpers (`serializeTask`, `validateBody`, `promoteLinkedFinding`,
  `getPlaybookForTask`, `isPermanentEnvelopeFailure`, ...) into
  `remediation/task-support.ts`; the offline-bundle URL contract into
  `remediation/offline-contract.ts`; and `dispatchTaskCore` itself into
  `remediation/dispatch.ts`.
- The in-memory task ledger moved to `remediation/task-memory.ts`, with the
  router property kept as an accessor over the same array, so existing readers
  and the tests that replace it keep seeing one store.
- `remediation/routes.ts`: **5,783 → 4,341 lines**; the new modules total
  ~1,700. The gate order, status codes, payloads, signatures, memory fallback
  and transaction boundaries are unchanged; `routes.ts` re-exports the same
  surface. Two source-text gates moved with the code they assert on
  (`hardening-campaign.test.ts` now reads `dispatch.ts`).
- Gate: `src/modules/remediation` + `worker/auto-dispatch` +
  `lib/write-durability` (465 tests), the two location-sensitive suites
  (45 tests), and the full backend suite.

## Stage 6 — inventory ingestion pipeline (shipped)

- Extracted `processInventoryJob`, `ingestPipeline`, the reopen/resolve helpers
  (`reopenFindingDurable`, `resolveFindingChunkDurable`,
  `reopenCorrelationFinding`), `inventoryIngestRunId`, the ecosystem-name and
  ports/services snapshot helpers, the hotfix-coverage heuristic,
  `appendAuditSafe` and `auditDevice` into `inventory/ingest.ts`.
- Moved `maybeAutoRemediate`, its claim accounting/test seam and the
  `isAgentOnline` helpers into `inventory/auto-remediate.ts`, and the demo
  fallback stores (`devices`, `softwareDb`, `ensureFallbackSeeded`) into
  `inventory/fallback-store.ts`, so the pipeline and the routes share one
  instance of each.
- `inventory/routes.ts`: **4,017 → 2,226 lines**; the new modules total
  ~1,830. The 25 MB body path, run lease, correlation order, auto-remediation
  hand-off, tenant predicates and transaction boundaries are unchanged;
  `routes.ts` re-exports the same surface.
- Gate: `src/modules/inventory` + `worker/auto-dispatch` + policy/write-durability
  (189 tests), the location-sensitive static suites (7), and the full backend
  suite.

## Stage 7 — inventory device lifecycle and command surface (shipped)

- Extracted device create/update/delete, the heartbeat, the self-update command
  builders, `collectCommands`, `lanServerUrls` and `deleteFallbackDevice` into
  `inventory/device-management.ts`, exported as a sub-router mounted after the
  read/posture routes (same registration order).
- `inventory/routes.ts`: **2,226 → 1,019 lines**; `device-management.ts` is
  1,266. The durability guard lists the extracted router explicitly, because it
  reads top-level routers only.
- Gate: `src/modules/inventory` + `worker/auto-dispatch` (176 tests) and the
  full backend suite.

## Stage 8 — remediation agent result/verify/offline tail (shipped)

- Extracted the result/rollback/retry/verify/fallback-resolve routes and the
  offline-bundle helpers into `remediation/agent-routes.ts`, with
  `nextVersionStamp`/`bulkRoleOrder` into `remediation/task-helpers.ts`.
- `remediation/routes.ts`: **4,341 → 1,939 lines**.
- Gate: `src/modules/remediation` + workers + the offline bundles (454 tests).

## Stage 9 — remediation task lifecycle (shipped)

- Extracted create/approve/reject/cancel/delete/bulk/schedule and the request
  contracts (`createSchema`, the KB/script/package grammar) into
  `remediation/task-routes.ts` and `task-helpers.ts`.
- `remediation/routes.ts`: **1,939 → 748 lines**; task-routes 997,
  task-helpers 259.
- Gate: the combined remediation/inventory/worker/policy/durability surface
  (652 tests) and the two source-location guards, which now read every
  extracted module.

## Stage 10 — split the agent router by subject (shipped)

- `agent-routes.ts` became a 16-line aggregator over
  `agent-result-routes.ts` (1,169), `agent-verify-routes.ts` (485) and
  `agent-offline-routes.ts` (763), mounted in the original order.
- The offline module owns `offlinePkgRouter`, `mirroredBundleOnDisk` and the
  reservation helpers; `routes.ts` re-exports them unchanged.
- Gate: the full backend suite.

## Exit criteria (met 2026-11-29)

- Every stage landed with the full backend gate green in the same commit. **Met.**
- No URL, status, payload, route order or transaction change is bundled with a
  split. **Met.**
- The original 1,500-line ceiling is now **met for every route module**:
  `remediation/routes.ts` 748, `task-routes.ts` 997, `agent-result-routes.ts`
  1,169, `agent-verify-routes.ts` 485, `agent-offline-routes.ts` 763,
  `inventory/routes.ts` 1,019, `inventory/device-management.ts` 1,266.
- Each new module owns one subject, and the router surfaces re-export the
  public names so callers and tests keep one import path.

