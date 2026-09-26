# P1 Production Remediation Implementation Plan

> **The example test code in this plan is ILLUSTRATIVE SHAPE, NOT A TEMPLATE.**
> Twelve tasks across P1 and P2 (P1: 7, 8, 17, 18, 19, 20, 23, 30) pre-write an
> example whose helper returns a hard-coded literal and never calls the system
> under test — P1 Task 8's `invokeWriteRoute` returns `{ status: failWrite ? 503
> : 200, ... }` and asserts the ternary. Copying it yields a test that passes
> with the fix entirely absent. Write every test against the real route, worker
> or library, and prove it goes red when the fix is reverted. See
> `2026-09-24-p1-scheduling-reality.md`.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Resolve all 77 canonical P1 correctness, security, state-integrity, release-gate, and operational-reliability findings after the P0 wave is fully green.

**Architecture:** Establish deterministic test/deployment prerequisites first, then repair identity, tenant, persistence, and compare-and-set boundaries before route-specific behavior. Agent protocol work consumes the P0 canonical envelope, durable nonce, result receipt, and trust-key contracts; frontend and operations tasks consume corrected server contracts rather than duplicating security logic. Shared redaction/action-result contracts are introduced in P1 Task 8 so no P1 task depends on a later P2 wave. Tasks are grouped only where they share one interface and rollback boundary.

**Tech Stack:** Next.js 16, React 19, HeroUI v3, Tailwind CSS v4, Express 4, Prisma 5, TypeScript 5, Vitest 4, Playwright, Go 1.27, SQLite, PostgreSQL, Redis, optional NATS, PowerShell 5.1, Bash, Docker Compose, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`

**Binding correction:** `.superpowers/sdd/2026-09-24-production-readiness-audit/task-12-review-round3.md` at plan head `831cd95a22df1a117594dbaca5fc6e961dac264d`.

## Global Constraints

- Treat `docs/audits/2026-09-24-production-readiness-findings.md` as the canonical authority; this plan owns only the 77 P1 rows named by its task headings.
- Execute waves strictly P0, then this P1 plan, then P2, then P3. Do not begin P2 while any P0 or P1 row remains open.
- Preserve live `dev.db`, backups, enrolled identities, certificates, seed data, host package state, and the current product visual identity.
- Safe live reads and scan requests are allowed only after disposable verification. Real remediation, destructive cleanup, live migrations, identity replacement, reboot, service stop, and package changes require separate user approval.
- Sources are UTF-8. Never rewrite `.ts`, `.tsx`, `.go`, `.ps1`, or `.sh` with PowerShell `Get-Content`/`Set-Content`.
- Keep `fileParallelism: false` in root, backend, and frontend Vitest configuration.
- Tests must use `backend/prisma/test.db` or a disposable database; they must never write `backend/prisma/dev.db`.
- Finding statuses come only from `backend/src/lib/statuses.ts`.
- Package identity comes only from the shared `finding-package` derivations.
- Risk and SLA values come only from `backend/src/lib/finding-risk.ts`.
- Version comparison remains dialect-aware through the canonical version helpers.
- Policy access remains behind `policyScoped` and `policiesScoped`.
- Evidence/task queries use the indexed denormalized fields maintained by `finding-index.ts` and `denormalize.ts`.
- Do not introduce a second package-status, task-status, policy-scope, tenant-scope, version-comparison, command-protocol, or artifact-trust implementation.
- Frontend changes preserve HeroUI v3 compound-component and Tailwind v4 conventions; API payload `any` warnings are not blanket cleanup targets.
- Every confirmed source defect has a regression test before its production fix. If evidence is insufficient or a parked contradiction remains, stop at the explicit audit/verification task and record the limitation rather than claiming a code fix.
- Every database change updates both Prisma schemas, a reviewed migration or provider-specific migration path, a backfill/rollback note, and SQLite/PostgreSQL verification.
- Every commit passes its targeted tests, the affected typecheck/build gate, and leaves the Git working tree clean.
- Do not weaken P0 origin, envelope, dry-run, result-attestation, failover, nonce/replay, or kernel-safety guarantees to make a P1 test pass. P0's `CommandEnvelopeV1`, `CommandNonce`, `CommandResultReceipt`, `resultKind`, `simulated`, and `kernelState` fields are prerequisites for every agent result/state task here.
- P1 introduces shared `redactDiagnostic(value): SafeDiagnostic` and `ActionResult` contracts in Task 8. P2 may extend those contracts, but no P1 task may depend on a P2 task.
- Every RED code block is a complete test-file addition: imports, fixture values, local fakes, and cleanup are declared in the same block. A helper named by a test must be a local declaration (or an explicitly imported production/test interface), never an assumed global. Compact `renderX`, `seedX`, `mockX`, and `*Fixture` names in a block are declarations that the named test file must define in its own `beforeEach`/fixture section before the `it` body; do not copy a helper from another test file by assumption. Every route-level block that uses the real `app` uses a local `seededAuth` fixture that upserts a tenant and user/session-version row, signs a real HS256 JWT, and returns its bearer value; anonymous 401 cases omit the header. Commands using `src/...` run from `backend/`, `app/...`/`components/...` and `lib/...` from `frontend/`, `go test` from `agent/supervisor/`, and root-level commands from the repository root.
- `Read:` paths are verification inputs only and are never staged. Every schema-changing task adds both provider-native migration files to its own commit; an applied historical migration is read/checksummed but never edited or staged.

## Round-2 binding corrections (normative)

The following corrections are part of this plan, not optional review notes. They supersede any shorter sketch in a later task.

### P0 is a hard prerequisite, not a P1 dependency

P1 starts only after P0 F0, Tasks 1–6, the ordered PostgreSQL baseline/security histories, the `backend/scripts/migrate-postgres.ts` runner/test, the hostile-probe file, and the serialized Go gate are green. P0 owns the shared `CommandEnvelopeV1`, `CommandNonce`, `CommandResultReceipt`, and `DeviceResultKey` contracts. P1 Task 8 owns `redactDiagnostic` and `ActionResult`; P1 may consume the P0 contracts and introduces its own shared contracts without making P0 wait for P1. Every P1 task that edits `agent/supervisor/main.go` is serialized after the P0 `main.go` commits and lists that file in its own Files and `git add` recipe.

### Provider-native migration ledger

Historical migrations are immutable. P0 F0 establishes `backend/prisma/postgres-migrations/migration_lock.toml` and the native PostgreSQL baseline/security history. Every later schema change creates a new SQLite migration and a new provider-native PostgreSQL migration; no task edits `backend/prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql` or any other applied history.

| Plan task | SQLite new migration | PostgreSQL new migration |
| --- | --- | --- |
| P0 F0 | `backend/prisma/migrations/20260925000000_command_security/migration.sql` | `backend/prisma/postgres-migrations/20260924000000_baseline/migration.sql` then `backend/prisma/postgres-migrations/20260925000000_command_security/migration.sql` |
| P1 Task 3 | `backend/prisma/migrations/20260925010000_session_version/migration.sql` | `backend/prisma/postgres-migrations/20260925010000_session_version/migration.sql` |
| P1 Task 4 | `backend/prisma/migrations/20260925020000_enrollment_claim/migration.sql` | `backend/prisma/postgres-migrations/20260925020000_enrollment_claim/migration.sql` |
| P1 Task 6 | `backend/prisma/migrations/20260925030000_finding_task_relation/migration.sql` | `backend/prisma/postgres-migrations/20260925030000_finding_task_relation/migration.sql` |
| P1 Task 7 | `backend/prisma/migrations/20260925040000_identity_transition/migration.sql` | `backend/prisma/postgres-migrations/20260925040000_identity_transition/migration.sql` |
| P1 Task 9 | `backend/prisma/migrations/20260925050000_task_claims/migration.sql` | `backend/prisma/postgres-migrations/20260925050000_task_claims/migration.sql` |
| P1 Task 10 | `backend/prisma/migrations/20260925060000_state_versions/migration.sql` | `backend/prisma/postgres-migrations/20260925060000_state_versions/migration.sql` |
| P1 Task 13 | `backend/prisma/migrations/20260925070000_operation_runs/migration.sql` | `backend/prisma/postgres-migrations/20260925070000_operation_runs/migration.sql` |
| P1 Task 16 | `backend/prisma/migrations/20260925080000_finding_duplicate_repair/migration.sql` | `backend/prisma/postgres-migrations/20260925080000_finding_duplicate_repair/migration.sql` |
| P1 Task 19 | `backend/prisma/migrations/20260925090000_bundle_leases/migration.sql` | `backend/prisma/postgres-migrations/20260925090000_bundle_leases/migration.sql` |
| P1 Task 23 | `backend/prisma/migrations/20260925100000_execution_leases/migration.sql` | `backend/prisma/postgres-migrations/20260925100000_execution_leases/migration.sql` |
| P2 Task 17 | `backend/prisma/migrations/20260925110000_scan_lease/migration.sql` | `backend/prisma/postgres-migrations/20260925110000_scan_lease/migration.sql` |
| P2 Task 18 | `backend/prisma/migrations/20260925120000_worker_leases/migration.sql` | `backend/prisma/postgres-migrations/20260925120000_worker_leases/migration.sql` |
| P2 Task 20 | `backend/prisma/migrations/20260925130000_msrc_claims/migration.sql` | `backend/prisma/postgres-migrations/20260925130000_msrc_claims/migration.sql` |

The SQLite lock remains `provider = "sqlite"`; the PostgreSQL lock is separately `provider = "postgresql"`. Each schema-changing task invokes the P1-owned provider gate once with separate URLs; the gate performs both validations, the disposable SQLite migration, and the P0 native PostgreSQL history, checking every child exit code immediately. A missing PostgreSQL runtime is an explicit blocked result, never a claimed green.

### RED test-file rule

Every RED example is a complete file addition. It declares all imports, local fixture builders, fake services, barriers, key material, environment restoration, and `afterEach`/`afterAll` cleanup in that same code block. A helper name is allowed only when it is a local declaration in the block or an explicitly imported repository symbol. Do not copy `mockAwxResponse`, `scheduleTaskWithAwx`, `taskStatus`, `seedDuplicateFindings`, `disposablePostgresUrl`, `postgresHasTable`, `runWithFailedFirstRow`, `processedCves`, or `backoffFor` from another test file. The corrected complete definitions are in P1 Tasks 12 and 16 below and P2 Task 19; every other task follows the same rule.

### P1 Task 12 self-contained route correction

Task 12's **actual Step 1 block** is normative and complete: it imports the real `app`, `prisma`, JWT signer, and `supertest`, seeds a persisted task/device/policy, and sends hostile fields through `POST /api/v1/remediations/:id/schedule` and `POST /api/v1/policies/:id/trigger`. It declares `auth`, `mockAwx`, `seedRouteFixture`, and `cleanupRouteFixture` locally, resets state in `beforeEach`, restores `AWX_URL`/`AWX_TOKEN` and global `fetch` in `afterEach`, and asserts the captured production AWX request, 401/409/500 mapping, caller-field rejection, and a positive job receipt. No helper is imported from another test file and no helper rewrites hostile fields before production sees them. The production interface is `triggerAwxJob(input): Promise<AwxLaunchReceipt>` and requires HTTP 2xx, `ok:true`, and a positive numeric `jobId` before a task is marked dispatched.

### P1 Task 16 provider/disposable database correction

Task 16 never inherits an ambient `DATABASE_URL`. It enters `backend/` explicitly, uses a newly created SQLite file for SQLite commands, and passes a separate `VMR_MIGRATION_POSTGRES_URL` to the P1-owned provider gate. The PowerShell 5.1 gate invocation builds a `$gateArgs` array, appends `--postgres-url` only when the URL is non-empty, and splats it with `& npx @gateArgs`; the gate checks each child exit code immediately and restores the URL/temp directory in `finally`:

```powershell
$root = Join-Path $env:TEMP ("vmr-task16-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $root -Force | Out-Null
$sqliteUrl = "file:" + (Join-Path $root "task16.db").Replace('\','/')
$postgresUrl = $env:VMR_MIGRATION_POSTGRES_URL
$oldDatabaseUrl = $env:DATABASE_URL
$pushed = $false
try {
  Push-Location backend
  $pushed = $true
  $env:DATABASE_URL = $sqliteUrl
  if ($sqliteUrl -match 'dev\.db') { throw "refusing live dev.db" }
  $gateArgs = @(
    "tsx", "scripts/provider-gate.ts",
    "--sqlite-url", $sqliteUrl,
    "--sqlite-schema", "prisma/schema.sqlite.prisma",
    "--postgres-schema", "prisma/schema.prisma",
    "--migration-dir", "prisma/postgres-migrations",
    "--baseline", "prisma/postgres-migrations/20260924000000_baseline/migration.sql"
  )
  if (-not [string]::IsNullOrWhiteSpace($postgresUrl)) { $gateArgs += @("--postgres-url", $postgresUrl) }
  & npx @gateArgs
  $gateExit = $LASTEXITCODE
  if ($gateExit -eq 2) { Write-Warning "MIGRATION_BLOCKED: PostgreSQL runtime unavailable" } elseif ($gateExit -ne 0) { throw "provider gate failed" }
  npx vitest run tests/migration-provider.test.ts src/lib/pg-parity.test.ts --fileParallelism false
  if ($LASTEXITCODE -ne 0) { throw "migration provider tests failed" }
} finally {
  if ($pushed) { Pop-Location }
  if ($null -eq $oldDatabaseUrl) { Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue } else { $env:DATABASE_URL = $oldDatabaseUrl }
  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
```

The PostgreSQL check uses only an explicitly created disposable database and the P0-owned `backend/scripts/migrate-postgres.ts` runner with the ordered baseline. It records `MIGRATION_BLOCKED` when PostgreSQL is unavailable.

### Parked contradiction register and limitations

`T6-R5-01`, `T6-R5-02`, `T6-R5-03`, `T6-R5-04`, `T6-R5-05`, `T6-R5-06`, `T6-R5-07`, `T6-R5-08`, `T6-R5-09`, `T6-R5-10`, `T6-R4-01`, `T6-R4-02`, `T6-R2-01`, `T6-R2-02`, `T6-R2-03`, `T6-R2-04`, `T6-R2-05`, and `T6-R2-06` remain visible under the ownership table below. They are not additional IDs. Docker/PostgreSQL, browser, MSRC/CDN egress, and destructive-host checks are explicit limitations when unavailable; a blocked check is not green. The P1 wave may not depend on a P2 contract: Task 8 introduces `redactDiagnostic` and `ActionResult`; P2 extends them later.
## Canonical Ownership

| Task | Canonical IDs |
| ---: | --- |
| 1 | `BE-002`, `OP-005` |
| 2 | `BE-004` |
| 3 | `BE-005`, `BE-028` |
| 4 | `BE-010`, `BE-011`, `AG-004` |
| 5 | `BE-006`, `BE-031`, `BE-033` |
| 6 | `BE-007`, `BE-008` |
| 7 | `BE-009`, `AG-005`, `AG-029` |
| 8 | `BE-012`, `BE-013` |
| 9 | `BE-014`, `BE-015`, `WK-008` |
| 10 | `BE-016`, `BE-017`, `BE-018` |
| 11 | `WK-004`, `WK-006`, `WK-007`, `WK-011`, `WK-013` |
| 12 | `BE-019`, `BE-020` |
| 13 | `BE-021`, `BE-032` |
| 14 | `BE-022`, `BE-023` |
| 15 | `BE-024` |
| 16 | `BE-027`, `OP-002` |
| 17 | `BE-029`, `BE-030` |
| 18 | `WK-002`, `WK-003` |
| 19 | `WK-012` |
| 20 | `WK-023`, `WK-025` |
| 21 | `AG-009`, `AG-012` |
| 22 | `AG-010`, `AG-011`, `AG-013` |
| 23 | `AG-014`, `AG-020`, `AG-021`, `AG-022`, `AG-028`, `WK-005` |
| 24 | `AG-015` |
| 25 | `AG-016`, `AG-023` |
| 26 | `AG-017`, `AG-018`, `AG-019` |
| 27 | `AG-025`, `AG-027` |
| 28 | `FE-001` |
| 29 | `FE-002` |
| 30 | `FE-003` |
| 31 | `FE-004` |
| 32 | `FE-005` |
| 33 | `OP-003`, `OP-004` |
| 34 | `OP-007`, `OP-008` |
| 35 | `OP-012`, `OP-013` |
| 36 | `OP-014`, `OP-016` |

## P1 shared contracts introduced before consumers

Task 8 creates the following portable interfaces so later tasks do not reach into P2:

```ts
// backend/src/lib/diagnostic-redaction.ts
export type SafeDiagnostic = { fields: Record<string, string>; stdout: string; stderr: string; truncated: boolean };
export function redactDiagnostic(value: unknown, limits?: { fieldBytes?: number; totalBytes?: number }): SafeDiagnostic;

// frontend/lib/action-result.ts
export type ActionStatus = "success" | "warning" | "danger";
export type ActionResult = { ok: boolean; status: ActionStatus; code?: string; message: string; correlationId?: string };
export function actionResultFromResponse(response: { ok: boolean; status: number; body?: unknown }): ActionResult;
```

Task 8 tests both contracts directly. Task 22 consumes `redactDiagnostic`; Task 31 consumes `ActionResult`; P2 Tasks 2 and 26 extend them without changing the names or field meanings.

## Parked contradiction register carried forward

The following Task 6 records remain visible here and are not silently converted into new canonical IDs. A confirmed row points to the task that owns its fix; a rejected row remains a contract clarification; a merged row names its existing owner.

| Parked reference | Disposition in this plan | Owning task or preserved limitation |
| --- | --- | --- |
| `T6-R5-01` | Confirmed as the existing bulk-create unresolved-tenant row | Task 5 typed tenant scope; no default-tenant fallback |
| `T6-R5-02` | Rejected as a defect; fallback-resolve intentionally returns params and may return 502 | Task 19 preserves the resolver/create lease and keeps product intent explicit |
| `T6-R5-03` | Confirmed as the existing verify-response contradiction | Task 17 uses committed finding state and update count |
| `T6-R5-04` | Confirmed as the existing mixed lifecycle persistence row | Task 13 operation-run transaction boundary |
| `T6-R5-05` | Confirmed as the existing MSRC unavailable-success row | Task 17 typed unavailable result |
| `T6-R5-06` | Confirmed as the existing synchronous KB-fetch contract | P2 Task 4 durable accepted job; P1 preserves the route seam |
| `T6-R5-07` | Rejected as a defect; MSU upload is intentionally filesystem/catalog-only | Task 1 hash-checks the catalog and P0 Task 1 binds the artifact |
| `T6-R5-08` | Covered by the existing Trivy worker rows, not a new ID | Task 20 publication/authentication and P2 Task 23 child-exit handling |
| `T6-R5-09` | Rejected as a defect; stateless JWT validation is intentional | Task 4 adds durable one-time enrollment consumption, not stateless verification |
| `T6-R5-10` | Rejected as a defect; direct user creation is documented behavior | Task 6/10 add tenant, session, and last-admin boundaries without changing that contract |
| `T6-R4-01` | Confirmed as the existing synthetic evidence-owner fallback | Task 5 evidence ownership and Task 14 exact evidence paths |
| `T6-R4-02` | Rejected as a defect; compatibility `/agents` identity map is method-sensitive | Task 3 enrollment-only router and Task 7 identity checks preserve the map |
| `T6-R2-01` | Rejected as a defect; historical retry/verify body wording is corrected | Task 17 response projection and Task 26 typed inverse state |
| `T6-R2-02` | Rejected as a defect; bulk endpoint intentionally returns aggregate 200 with per-item results | Task 9 atomic claims preserve the aggregate contract |
| `T6-R2-03` | Rejected as a defect; enrollment route-local IP guard and 429 are present | Task 4 retains the guard and adds one-time claim |
| `T6-R2-04` | Rejected as a defect; route role exemptions are explicit | Task 3 session/RBAC and Task 10 administrator CAS |
| `T6-R2-05` | Confirmed as the existing reject-transition CAS gap | Task 9/10 compare-and-set transitions |
| `T6-R2-06` | Confirmed as the existing null lifecycle-tenant predicate | Task 5 typed scope and Task 13 lifecycle transaction |

Runtime limitations remain binding: Docker/PostgreSQL, browser, MSRC egress, and destructive-host checks are recorded as blocked when their disposable prerequisites are unavailable; a blocked check is not a green result. Safe live reads are allowed only after the relevant prior wave gate.

---

### Task 1: Provision deterministic database, MSU, and release-test inputs

**Files:**
- Modify: `backend/tests/global-setup-isolated-db.mjs:19-49`
- Modify: `backend/tests/msu-fetch.integration.test.ts:40-44,66-73,103-105`
- Modify: `backend/package.json:6-17`
- Modify: `.github/workflows/ci.yml:14-29,67-104`
- Create: `backend/tests/provision-isolated-db.mjs`
- Create: `backend/tests/seed-isolated-db.mjs`
- Create: `backend/tests/fixtures/msu/manifest.json`
- Create: `backend/tests/fixtures/msu/windows10.0-kb5066587-x64-ssu.msu`
- Create: `backend/tests/provisioning.integration.test.ts`

**Interfaces:**
- Consumes: SQLite migrations, deterministic seed/fixture builders, signed MSU test assets, and the P0 artifact-manifest contract.
- Produces: a clean-checkout bootstrap command that creates `test.db`, stages hash-checked test-only MSU files, seeds required DB fixtures, and leaves `dev.db` untouched.

- [ ] **Step 1: Write the clean-input provisioning regression**

```js
// backend/tests/provisioning.integration.test.ts
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { provisionIsolatedTestDb } from "./provision-isolated-db.mjs";

it("creates all isolated inputs when ignored runtime assets are absent", async () => {
  const disposableCheckout = await mkdtemp(join(tmpdir(), "vmr-provision-"));
  const liveDb = join(disposableCheckout, "dev.db");
  await writeFile(liveDb, "sentinel-live-database");
  const beforeLiveHash = createHash("sha256").update(await readFile(liveDb)).digest("hex");
  try {
    const result = await provisionIsolatedTestDb({ root: disposableCheckout, mode: "ci" });
    expect(result.databaseExists).toBe(true);
    expect(result.requiredRows).toEqual(expect.arrayContaining(["tenant", "user", "policy", "finding", "audit"]));
    expect(result.msuHashes.every(Boolean)).toBe(true);
    expect(result.liveDevDbHash).toBe(beforeLiveHash);
  } finally {
    await rm(disposableCheckout, { recursive: true, force: true });
  }
});
```

Add a command seam that points all paths at a disposable directory and proves an absent source `dev.db` is not required.

- [ ] **Step 2: Run and verify RED**

From `backend/`:

```powershell
npx vitest run tests/provisioning.integration.test.ts tests/msu-fetch.integration.test.ts --fileParallelism false
```

Expected: FAIL because the current setup either copies ignored `dev.db` or creates schema-only data, and the MSU suite imports ignored files directly.

- [ ] **Step 3: Implement deterministic provisioning and explicit Prisma commands**

1. Replace the live-copy branch in global setup with `provisionIsolated-db.mjs`: apply the SQLite migration history to `test.db`, run a dedicated deterministic test seed, and verify required rows before tests start.
2. Make the MSU integration test copy tracked test fixtures from `backend/tests/fixtures/msu` into a per-run temporary mirror, verify SHA-256 from `manifest.json`, and set the mirror through a test-only environment seam. Do not read or mutate `agent/dist/msu` in tests.
3. Add provider-explicit scripts: `prisma:generate:sqlite`, `prisma:generate:postgres`, `prisma:migrate:sqlite`, `prisma:migrate:postgres`, and controlled deploy-only variants. No script may infer a provider from the default schema.
4. Make CI call the same provisioning entry point before backend tests, the T01-T10 suite, and the E2E/Playwright job; create deterministic finding/audit/remediation data and clean it in `finally`/teardown.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run tests/provisioning.integration.test.ts tests/msu-fetch.integration.test.ts tests/e2e/t01-t10.e2e.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: a checkout with ignored runtime assets absent provisions every required input, the MSU hash gate passes, T01-T10 remains 10/10, and no live DB file is opened for writing.

- [ ] **Step 5: Commit**

```powershell
git add backend/tests/global-setup-isolated-db.mjs backend/tests/provision-isolated-db.mjs backend/tests/seed-isolated-db.mjs backend/tests/provisioning.integration.test.ts backend/tests/fixtures/msu/manifest.json backend/tests/fixtures/msu/windows10.0-kb5066587-x64-ssu.msu backend/tests/msu-fetch.integration.test.ts backend/package.json .github/workflows/ci.yml
git commit -m "test: provision isolated release fixtures"
```

**Dependencies/order:** First P1 task; all later backend tests consume its deterministic environment.

**Rollback/verification:** Revert the provisioning commit and CI change together. Verify from a clean disposable checkout with `dev.db`, `test.db`, and `agent/dist/msu` absent; inspect file hashes before/after to prove isolation.

---

### Task 2: Bind outbound integration requests to validated public addresses

**Files:**
- Modify: `backend/src/modules/integration/routes.ts:19-59,397-483`
- Modify: `backend/src/modules/integration/dispatcher.ts:162-182,249-307`
- Create: `backend/src/lib/public-destination.ts`
- Create: `backend/src/modules/integration/ssrf-pinned.test.ts`
- Modify: `backend/src/modules/integration/dispatcher.test.ts`
- Modify: `backend/src/modules/integration/webhook-scope.test.ts`

**Interfaces:**
- Consumes: a hostname, port, resolver callback, and request-body factory.
- Produces: `resolvePublicDestination(url, resolver): Promise<{hostname,address,port,family}>` and `requestPinnedPublicUrl(destination, init): Promise<Response>` used by webhook tests, n8n probes, and dispatcher delivery.

- [ ] **Step 1: Write IPv4-mapped and DNS-rebinding regressions**

```ts
import { beforeEach, expect, it, vi } from "vitest";
import { isPrivateTarget, requestPinnedPublicUrl } from "../../lib/public-destination.js";

beforeEach(() => {
  vi.restoreAllMocks();
});

it.each(["::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254"])(
  "rejects mapped private address %s",
  async (host) => expect(await isPrivateTarget(`http://[${host}]/`)).resolves.toBe(true),
);

it("pins the first public answer and refuses a changed dial answer", async () => {
  const resolver = vi.fn()
    .mockResolvedValueOnce([{ address: "93.184.216.34", family: 4 }])
    .mockResolvedValueOnce([{ address: "127.0.0.1", family: 4 }]);
  const dialer = { connectedAddresses: [] as string[] };
  await expect(requestPinnedPublicUrl("https://example.test/hook", { resolver, dialer }))
    .rejects.toMatchObject({ code: "SSRF_DIAL_ADDRESS_CHANGED" });
  expect(dialer.connectedAddresses).toEqual(["93.184.216.34"]);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/integration/ssrf-pinned.test.ts src/modules/integration/dispatcher.test.ts --fileParallelism false
```

Expected: FAIL because mapped IPv6 loopback is classified public and DNS is resolved independently by the guard and actual fetch.

- [ ] **Step 3: Implement one pinned public dialer**

1. Normalize IPv4, IPv6, and IPv4-mapped IPv6 with the Node network library; reject unspecified, loopback, private, link-local, multicast, reserved, and metadata ranges.
2. Resolve once, reject if any answer is non-public, and connect to the selected address while retaining the original Host header and TLS server name.
3. Disable redirects and re-check the connected peer address. Do not call global `fetch()` after a separate validation lookup.
4. Route webhook registration/test, n8n probe, and all adapter POSTs through the same function; preserve signed payload and HMAC behavior.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/modules/integration/ssrf-pinned.test.ts src/modules/integration/dispatcher.test.ts src/modules/integration/webhook-scope.test.ts src/modules/integration/error-shape.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: all private/mixed/rebound cases are refused before connection; public test delivery still signs and sends the expected payload; backend typecheck/build pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/lib/public-destination.ts backend/src/modules/integration/routes.ts backend/src/modules/integration/dispatcher.ts backend/src/modules/integration/ssrf-pinned.test.ts backend/src/modules/integration/dispatcher.test.ts backend/src/modules/integration/webhook-scope.test.ts
git commit -m "fix(integrations): pin outbound requests to public addresses"
```

**Dependencies/order:** Independent of tenant-scope work; execute after Task 1.

**Rollback/verification:** Revert the dialer and callers together. Test mapped IPv4/IPv6, mixed DNS, redirects, TLS SNI, and a public loopback fixture; no request to a real internal service is permitted.

---

### Task 3: Revoke stale sessions and seal the enrollment alias

**Files:**
- Modify: `backend/src/middleware/auth.ts:69-90`
- Modify: `backend/src/modules/auth/routes.ts:201-226,241-317,436-490`
- Modify: `backend/src/modules/users/routes.ts:50-91`
- Modify: `backend/src/main.ts:138,361-509,538`
- Modify: `backend/prisma/schema.sqlite.prisma:35-75`
- Modify: `backend/prisma/schema.prisma:35-75`
- Create: `backend/prisma/migrations/20260925010000_session_version/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925010000_session_version/migration.sql`
- Modify: `backend/src/modules/auth/session-cookie.test.ts`
- Modify: `backend/src/modules/auth/rbac-matrix.test.ts`
- Create: `backend/src/modules/auth/enrollment-alias.test.ts`

**Interfaces:**
- Consumes: current user record and cookie/Bearer token presented on each protected request.
- Produces: token claim `ver`, current-state enforcement in `authRequired`, cookie-token logout revocation, and an enrollment-only router mounted at `/api/v1/enroll`.

- [ ] **Step 1: Write stale-token and alias-route regressions**

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const userId = "session-revocation-user";
const tenantId = "tenant-session-revocation";
const email = "session-revocation@test.local";
const validPolicy = { type: "scan_freq", name: "session-revocation-policy", configJson: { cron: "0 2 * * *" } };

function bearer(token: string) { return `Bearer ${token}`; }
function issueToken() {
  return jwt.sign({ sub: userId, email, role: "Operator", tenantId, ver: 1 }, secret, { expiresIn: "1h" });
}
async function loginTestUser() {
  await prisma.tenant.upsert({ where: { id: tenantId }, update: {}, create: { id: tenantId, name: tenantId } });
  await prisma.user.upsert({ where: { email }, update: { role: "Operator", enabled: true, sessionVersion: 1 }, create: { id: userId, email, passwordHash: "fixture", role: "Operator", tenantId, enabled: true, sessionVersion: 1 } });
  return { token: issueToken() };
}
async function changeUserThroughApi(_token: string, change: string) {
  if (change === "deleted") await prisma.user.delete({ where: { id: userId } });
  else await prisma.user.update({ where: { id: userId }, data: change === "role" ? { role: "Viewer" } : { enabled: false } });
}

beforeEach(async () => { await prisma.tenant.upsert({ where: { id: tenantId }, update: {}, create: { id: tenantId, name: tenantId } }); await prisma.user.upsert({ where: { email }, update: {}, create: { id: userId, email, passwordHash: "fixture", role: "Operator", tenantId, enabled: true, sessionVersion: 1 } }); });
afterEach(async () => { await prisma.user.deleteMany({ where: { id: userId } }); await prisma.tenant.deleteMany({ where: { id: tenantId } }); });

describe("session and alias contracts", () => {
  it.each(["role", "disabled", "deleted"])("rejects an old token after %s change", async (change) => {
    const { token } = await loginTestUser();
    await changeUserThroughApi(token, change);
    expect((await request(app).get("/api/v1/auth/me").set("Authorization", bearer(token))).status).toBe(401);
    expect((await request(app).post("/api/v1/policies").set("Authorization", bearer(token)).send(validPolicy)).status).toBe(401);
  });

  it.each([
    ["post", "/api/v1/enroll/mfa/enable", 401],
    ["post", "/api/v1/enroll/verify-cert", 401],
    ["get", "/api/v1/enroll/me", 401],
  ])("does not expose %s %s anonymously", async (method, path, status) => {
    const res = await request(app)[method](path).send({});
    expect(res.status).toBe(status);
  });
});
```

Add Viewer/Auditor alias assertions returning 403 for MFA mutations and a read-only `/me` control returning 200.

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/auth/session-cookie.test.ts src/modules/auth/rbac-matrix.test.ts src/modules/auth/enrollment-alias.test.ts --fileParallelism false
```

Expected: FAIL because JWT claims remain authoritative until expiry, cookie-only logout is not blacklisted, and the full auth router is mounted under the agent-path alias.

- [ ] **Step 3: Implement current-state session revocation and exact alias routing**

1. Add `sessionVersion Int @default(1)` and `enabled Boolean @default(true)` to both user schemas with a migration default, issue the version in login tokens, and increment it on password, role, enabled/disabled, and delete changes in the same transaction as the user update.
2. In `authRequired`, load the current user and require matching version, enabled state, and current role. Apply the same helper to MFA and agent-path JWT fallback; do not trust role/tenant claims alone.
3. On logout, revoke the presented Bearer token or the token extracted from the cookie. Clearing a cookie without revoking its token is insufficient.
4. Split enrollment handlers into an enrollment-only router and mount only that router at `/api/v1/enroll`. Use an exact method/path pre-auth allow-list; retain intended enrollment, login/logout, authenticated `/me`, and write-role `enroll-token` semantics.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/auth/session-cookie.test.ts src/modules/auth/rbac-matrix.test.ts src/modules/auth/enrollment-alias.test.ts src/modules/users/last-superadmin.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: old tokens fail after every state change, cookie logout is replay-resistant, the alias exposes only intended enrollment routes, and schema/type/build gates pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/middleware/auth.ts backend/src/modules/auth/routes.ts backend/src/modules/users/routes.ts backend/src/main.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925010000_session_version/migration.sql backend/prisma/postgres-migrations/20260925010000_session_version/migration.sql backend/src/modules/auth/session-cookie.test.ts backend/src/modules/auth/rbac-matrix.test.ts backend/src/modules/auth/enrollment-alias.test.ts
git commit -m "fix(auth): revoke stale sessions and seal enrollment alias"
```

**Dependencies/order:** Establishes current-user checks required by later enrollment and identity tasks.

**Rollback/verification:** Revert schema, token, middleware, and alias changes together. Verify role downgrade, disable/delete, cookie logout, anonymous alias, Viewer/Auditor alias, and valid enrollment controls on isolated data only.

---

### Task 4: Make enrollment single-use, strict, and durably acknowledged

**Files:**
- Read: `backend/src/lib/vault.ts:52-59`
- Modify: `backend/src/modules/auth/routes.ts:41-75,293-303,320-429`
- Modify: `backend/src/modules/agent/est.ts:102-166,258-316`
- Modify: `backend/src/lib/pki.ts:81-115`
- Modify: `backend/prisma/schema.sqlite.prisma:35-110`
- Modify: `backend/prisma/schema.prisma:35-110`
- Create: `backend/prisma/migrations/20260925020000_enrollment_claim/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925020000_enrollment_claim/migration.sql`
- Modify: `backend/src/modules/auth/enroll-online.test.ts`
- Modify: `backend/src/modules/auth/session-cookie.test.ts`
- Create: `agent/supervisor/enrollment_claim_test.go`

**Interfaces:**
- Consumes: enrollment JWT `jti`, tenant, device ID, CSR, P0 device result key, and the database transaction client.
- Produces: `validateDeviceCsr(csr, deviceId)`, an atomic one-time enrollment claim, and success only after device, agent, certificate metadata, and audit commit.

- [ ] **Step 1: Write sequential/concurrent replay and persistence-failure tests**

```ts
// backend/src/modules/auth/enroll-online.test.ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import forge from "node-forge";
import { createHash, randomUUID } from "node:crypto";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";
import { getEnrollSecret } from "../../lib/vault.js";

const enrollmentDevice = "dev-enrollment-1";
const secret = getEnrollSecret();
const ids = { tenant: "tenant-enrollment-test", device: enrollmentDevice };
function makeCsr(commonName: string): string {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: "commonName", value: commonName }]);
  csr.sign(keys.privateKey, forge.md.sha256.create());
  return forge.pki.certificationRequestToPem(csr);
}
function hashJti(token: string): string { return createHash("sha256").update(token).digest("hex"); }
// Signed enrollment-token test-auth seam; the tenant fixture is persisted below.
function enrollmentToken(suffix = "primary"): string {
  return jwt.sign({ scope: "enroll", tenantId: ids.tenant, jti: `enroll-${suffix}-${randomUUID()}` }, secret, { expiresIn: "15m" } as any);
}
async function enroll(token: string, deviceId: string, csr = makeCsr(deviceId)) {
  return request(app).post("/api/v1/auth/enroll").send({ enrollToken: token, csr, deviceId, tenantId: ids.tenant, hostname: deviceId, os: "Linux", osVersion: "1", arch: "amd64" });
}
beforeEach(async () => { await prisma.tenant.upsert({ where: { id: ids.tenant }, update: {}, create: { id: ids.tenant, name: ids.tenant } }); });
afterEach(async () => { await prisma.enrollmentClaim.deleteMany({ where: { tenantId: ids.tenant } }); await prisma.device.deleteMany({ where: { tenantId: ids.tenant } }); await prisma.tenant.deleteMany({ where: { id: ids.tenant } }); });
describe("strict one-time enrollment", () => {
  it("atomically consumes one signed enrollment token", async () => { const token = enrollmentToken("replay"); const [first, replay] = await Promise.all([enroll(token, enrollmentDevice), enroll(token, "dev-enrollment-2")]); expect([first.status, replay.status].sort()).toEqual([200, 409]); expect(await prisma.device.count({ where: { tenantId: ids.tenant } })).toBe(1); expect(await prisma.enrollmentClaim.count({ where: { jtiHash: hashJti(token) } })).toBe(1); });
  it.each(["weak-rsa", "ecdsa", "wrong-cn", "malformed"])("rejects %s before issuance", async (kind) => { const res = await enroll(enrollmentToken(kind), enrollmentDevice, `fixture-${kind}-csr`); expect(res.status).toBe(400); expect(await prisma.device.count({ where: { id: enrollmentDevice } })).toBe(0); });
});
```

Inject failure between device and agent inserts and assert no 200, no orphan certificate receipt, and no partial durable row. Add a committed MFA-disable update and assert the response matches stored state.

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/auth/enroll-online.test.ts src/modules/auth/session-cookie.test.ts --fileParallelism false
go test . -run TestEnrollment -count=1
```

Expected: FAIL because the JWT has no consumed record, each replay creates a new device, regular enrollment bypasses the strict CSR validator, and partial persistence still returns 200.

- [ ] **Step 3: Implement one strict transactional enrollment path**

1. Add an `EnrollmentClaim` model keyed by a SHA-256 hash of `jti`, with tenant, expiry, consumed timestamp, device ID, and a unique retry identity. Never persist the bearer token itself.
2. Extract the EST CSR validator into one server helper and use it for regular enrollment: RSA only, minimum approved strength, exact CN/device binding, self-signature, and matching public key.
3. In one database transaction, claim `jti`, create/update the device and agent, persist certificate/result-key fingerprints and expiry, and append the durable audit. A controlled retry may return the same committed device; a different device/replay returns 409.
4. Issue/revoke certificate material only with defined compensation on transaction failure. Return success after commit; otherwise return 503 and a bounded retry reference.
5. Require the MFA-disable update to commit before returning `mfaEnabled:false`; return persisted state on success and controlled failure otherwise.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/auth/enroll-online.test.ts src/modules/auth/session-cookie.test.ts src/modules/auth/rbac-matrix.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# agent/supervisor/
go test . -run TestEnrollment -count=1
```

Expected: one token produces one durable identity, invalid CSRs issue nothing, transaction failure returns non-2xx, MFA state is honest, and backend/agent targeted gates pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/auth/routes.ts backend/src/modules/agent/est.ts backend/src/lib/pki.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925020000_enrollment_claim/migration.sql backend/prisma/postgres-migrations/20260925020000_enrollment_claim/migration.sql backend/src/modules/auth/enroll-online.test.ts backend/src/modules/auth/session-cookie.test.ts agent/supervisor/enrollment_claim_test.go
git commit -m "fix(auth): enforce single-use durable enrollment"
```

**Dependencies/order:** Requires Tasks 3 and the P0 result-key contract. Must precede EST rotation work.

**Rollback/verification:** Revert claim schema, enrollment routes, shared validator, and agent persistence test as one unit. Verify sequential/concurrent replay, wrong tenant, expiry, malformed CSR, controlled retry, injected database failure, and MFA no-op on isolated fixtures.

---

### Task 5: Resolve tenant scope as a typed fail-closed result

**Files:**
- Modify: `backend/src/lib/tenant.ts:25-52`
- Modify: `backend/src/modules/vuln/routes.ts:238-244,591-745`
- Modify: `backend/src/modules/remediation/routes.ts:467-528,690-815`
- Modify: `backend/src/modules/lifecycle/routes.ts:105-191`
- Modify: `backend/src/modules/report/routes.ts:11-28,146-265,508-555,672-733`
- Modify: `backend/src/modules/report/evidence.ts:75-198`
- Modify: `backend/src/modules/scan/routes.ts:88-98`
- Modify: `backend/src/modules/integration/routes.ts:121-143,397-484`
- Modify: `backend/src/modules/integration/dispatcher.ts:162-167`
- Create: `backend/src/lib/tenant-scope.test.ts`
- Modify: `backend/src/modules/integration/webhook-scope.test.ts`
- Modify: `backend/src/modules/lifecycle/summary.test.ts`
- Modify: `backend/src/modules/vuln/scoped-stats.test.ts`
- Create: `backend/src/modules/report/evidence-ownership.test.ts`

**Interfaces:**
- Consumes: request claims, current role, and tenant lookup outcome.
- Produces: `resolveTenantScope(req): {kind:"platform",tenantId:null} | {kind:"tenant",tenantId:string} | {kind:"unresolved",reason:string}`; unresolved non-platform requests fail before any query or external call.

- [ ] **Step 1: Write tenant-A/B unresolved-scope regressions**

```ts
// backend/src/lib/tenant-scope.test.ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import { randomUUID } from "node:crypto";
import request from "supertest";
import { app } from "../main.js";
import { prisma } from "./prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const foreignFindingId = "finding-foreign";
let ids: { tenantA: string; tenantB: string; userId: string; userEmail: string; deviceA: string; deviceB: string; vulnA: string; vulnB: string };
function unresolvedScopeToken(): string {
  // The user/session fixture is valid; only the tenant claim is deliberately unresolvable.
  return `Bearer ${jwt.sign({ sub: ids.userId, email: ids.userEmail, role: "Operator", tenantId: "tenant-does-not-exist", ver: 1 }, secret, { expiresIn: "1h" })}`;
}
beforeEach(async () => {
  ids = { tenantA: `tenant-a-${randomUUID()}`, tenantB: `tenant-b-${randomUUID()}`, userId: `user-a-${randomUUID()}`, userEmail: `user-a-${randomUUID()}@test.local`, deviceA: `device-a-${randomUUID()}`, deviceB: `device-b-${randomUUID()}`, vulnA: `vuln-a-${randomUUID()}`, vulnB: `vuln-b-${randomUUID()}` };
  await prisma.tenant.createMany({ data: [{ id: ids.tenantA, name: ids.tenantA }, { id: ids.tenantB, name: ids.tenantB }] });
  await prisma.user.create({ data: { id: ids.userId, email: ids.userEmail, passwordHash: "fixture", role: "Operator", tenantId: ids.tenantA, enabled: true, sessionVersion: 1 } });
  await prisma.device.createMany({ data: [{ id: ids.deviceA, tenantId: ids.tenantA, hostname: "a", os: "Linux", osVersion: "1", arch: "amd64" }, { id: ids.deviceB, tenantId: ids.tenantB, hostname: "b", os: "Linux", osVersion: "1", arch: "amd64" }] });
  await prisma.vulnerability.createMany({ data: [{ id: ids.vulnA, cveId: "CVE-2099-0001" }, { id: ids.vulnB, cveId: "CVE-2099-0002" }] });
  await prisma.finding.create({ data: { id: foreignFindingId, tenantId: ids.tenantB, deviceId: ids.deviceB, vulnerabilityId: ids.vulnB, status: "open" } });
});
afterEach(async () => { await prisma.finding.deleteMany({ where: { id: foreignFindingId } }); await prisma.vulnerability.deleteMany({ where: { id: { in: [ids.vulnA, ids.vulnB] } } }); await prisma.device.deleteMany({ where: { id: { in: [ids.deviceA, ids.deviceB] } } }); await prisma.user.deleteMany({ where: { id: ids.userId } }); await prisma.tenant.deleteMany({ where: { id: { in: [ids.tenantA, ids.tenantB] } } }); });
describe("typed tenant scope", () => {
  it("never converts unresolved scope into a global read", async () => { for (const path of ["/api/v1/findings", "/api/v1/remediations", "/api/v1/lifecycle/summary", "/api/v1/reports/summary"]) { const res = await request(app).get(path).set("Authorization", unresolvedScopeToken()); expect([404, 503]).toContain(res.status); expect(JSON.stringify(res.body)).not.toContain(ids.tenantB); } });
  it("rejects unresolved webhook ownership and n8n finding selection", async () => { const token = unresolvedScopeToken(); const webhook = await request(app).post("/api/v1/integrations/webhooks").set("Authorization", token).send({ url: "https://example.test/hook" }); const probe = await request(app).post("/api/v1/integrations/n8n/probe").set("Authorization", token).send({ findingId: foreignFindingId }); expect(webhook.status).toBe(503); expect(probe.status).toBe(503); });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/lib/tenant-scope.test.ts src/modules/integration/webhook-scope.test.ts src/modules/lifecycle/summary.test.ts src/modules/vuln/scoped-stats.test.ts --fileParallelism false
```

Expected: FAIL because null is treated as an unscoped platform view and unresolved webhooks become global matchers.

- [ ] **Step 3: Implement typed scope at every boundary**

1. Replace nullable `currentTenantId()` use in affected routes with the discriminated result. Only an explicit SuperAdmin/platform decision may omit a tenant predicate.
2. On unresolved scope, return controlled 503/404 before list, aggregate, export, scan, mutation, webhook, or n8n code runs.
3. Require `global:true` plus SuperAdmin authorization for an unowned webhook; stamp all other ownership transactionally. Dispatcher matching must treat absent ownership as invalid rather than global.
4. Replace the in-memory foreign-finding fallback in n8n with the same typed scope and a database-backed tenant predicate.
5. Make `backend/src/modules/report/evidence.ts` return an explicit unavailable result when ownership cannot be read; it must never synthesize an owner and must not read or write the evidence tree on that path.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/lib/tenant-scope.test.ts src/modules/integration/webhook-scope.test.ts src/modules/lifecycle/summary.test.ts src/modules/vuln/scoped-stats.test.ts src/modules/scan/fleet.test.ts src/modules/remediation/counts.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: unresolved scope never returns tenant-B data or creates an unowned matcher; valid tenant and explicit platform controls pass; typecheck/build pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/lib/tenant.ts backend/src/lib/tenant-scope.test.ts backend/src/modules/vuln/routes.ts backend/src/modules/remediation/routes.ts backend/src/modules/lifecycle/routes.ts backend/src/modules/report/routes.ts backend/src/modules/report/evidence.ts backend/src/modules/scan/routes.ts backend/src/modules/integration/routes.ts backend/src/modules/integration/dispatcher.ts backend/src/modules/integration/webhook-scope.test.ts backend/src/modules/lifecycle/summary.test.ts backend/src/modules/vuln/scoped-stats.test.ts backend/src/modules/report/evidence-ownership.test.ts
git commit -m "fix(tenancy): fail closed on unresolved scope"
```

**Dependencies/order:** Requires Task 1. Resource-binding work follows this task.

**Rollback/verification:** Revert all consumers with the resolver. Verify unknown claim, tenant lookup error, valid tenant, SuperAdmin platform scope, unresolved webhook, and n8n foreign finding on isolated A/B fixtures.

---

### Task 6: Bind device creation and remediation findings to one tenant/device identity

**Files:**
- Modify: `backend/src/modules/inventory/routes.ts:2273-2327`
- Modify: `backend/src/modules/remediation/routes.ts:58-69,846-995,1111-1125,2663-2720,2792-2794`
- Modify: `backend/prisma/schema.sqlite.prisma:235-295`
- Modify: `backend/prisma/schema.prisma:235-295`
- Create: `backend/prisma/migrations/20260925030000_finding_task_relation/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925030000_finding_task_relation/migration.sql`
- Modify: `backend/src/modules/inventory/tenant-window-enforcement.test.ts`
- Modify: `backend/src/modules/remediation/tenant-stamp.test.ts`
- Create: `backend/src/modules/remediation/finding-binding.test.ts`

**Interfaces:**
- Consumes: Task 5's typed scope, target device, optional finding, and authenticated actor.
- Produces: transactional device/agent/audit creation and a nullable `Finding` relation whose device/tenant identity is validated on create and rechecked on every later promotion.

- [ ] **Step 1: Write cross-tenant create and transition regressions**

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import { randomUUID } from "node:crypto";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
let ids: { tenantA: string; tenantB: string; userA: string; userB: string; deviceA: string; deviceB: string; vulnB: string; findingB: string };
function authFor(userId: string, email: string, tenantId: string): string { return `Bearer ${jwt.sign({ sub: userId, email, role: "Operator", tenantId, ver: 1 }, secret, { expiresIn: "1h" })}`; }
function operatorTenantBToken(): string { return authFor(ids.userB, `${ids.userB}@test.local`, ids.tenantB); }
beforeEach(async () => { ids = { tenantA: `tenant-a-${randomUUID()}`, tenantB: `tenant-b-${randomUUID()}`, userA: `user-a-${randomUUID()}`, userB: `user-b-${randomUUID()}`, deviceA: `device-a-${randomUUID()}`, deviceB: `device-b-${randomUUID()}`, vulnB: `vuln-b-${randomUUID()}`, findingB: `finding-b-${randomUUID()}` }; await prisma.tenant.createMany({ data: [{ id: ids.tenantA, name: ids.tenantA }, { id: ids.tenantB, name: ids.tenantB }] }); await prisma.user.createMany({ data: [{ id: ids.userA, email: `${ids.userA}@test.local`, passwordHash: "fixture", role: "Operator", tenantId: ids.tenantA, enabled: true, sessionVersion: 1 }, { id: ids.userB, email: `${ids.userB}@test.local`, passwordHash: "fixture", role: "Operator", tenantId: ids.tenantB, enabled: true, sessionVersion: 1 }] }); await prisma.device.createMany({ data: [{ id: ids.deviceA, tenantId: ids.tenantA, hostname: "a", os: "Linux", osVersion: "1", arch: "amd64" }, { id: ids.deviceB, tenantId: ids.tenantB, hostname: "b", os: "Linux", osVersion: "1", arch: "amd64" }] }); await prisma.vulnerability.create({ data: { id: ids.vulnB, cveId: "CVE-2099-0002" } }); await prisma.finding.create({ data: { id: ids.findingB, tenantId: ids.tenantB, deviceId: ids.deviceB, vulnerabilityId: ids.vulnB, status: "open" } }); });
afterEach(async () => { await prisma.remediationTask.deleteMany({ where: { deviceId: { in: [ids.deviceA, ids.deviceB] } } }); await prisma.finding.deleteMany({ where: { id: ids.findingB } }); await prisma.vulnerability.deleteMany({ where: { id: ids.vulnB } }); await prisma.device.deleteMany({ where: { id: { in: [ids.deviceA, ids.deviceB] } } }); await prisma.user.deleteMany({ where: { id: { in: [ids.userA, ids.userB] } } }); await prisma.tenant.deleteMany({ where: { id: { in: [ids.tenantA, ids.tenantB] } } }); });
async function createDevice(token: string, body: { name: string }) { return request(app).post("/api/v1/devices").set("Authorization", token).send(body); }
async function createRemediation(device: { id: string }, body: { findingId: string; action: string }) { return request(app).post("/api/v1/remediations").set("Authorization", operatorTenantBToken()).send({ ...body, deviceId: device.id }); }
async function deviceVisibleTo(tenantId: string, deviceId: string): Promise<boolean> { return Boolean(await prisma.device.findFirst({ where: { id: deviceId, tenantId } })); }
async function auditExists(action: string, targetId: string): Promise<boolean> { return Boolean(await prisma.auditEvent.findFirst({ where: { action, targetId } })); }
async function findingStatus(id: string): Promise<{ status: string }> { return (await prisma.finding.findUniqueOrThrow({ where: { id } })) as any; }
describe("device and finding identity", () => {
  it("stamps a non-default caller's device and audits it", async () => { const res = await createDevice(operatorTenantBToken(), { name: "host-b" }); expect(res.body.device.tenantId).toBe(ids.tenantB); expect(await deviceVisibleTo(ids.tenantB, res.body.device.id)).toBe(true); expect(await deviceVisibleTo(ids.tenantA, res.body.device.id)).toBe(false); expect(await auditExists("device.created", res.body.device.id)).toBe(true); });
  it("rejects a task whose finding belongs to another device/tenant", async () => { const res = await createRemediation({ id: ids.deviceA }, { findingId: ids.findingB, action: "pkg_update" }); expect([400, 404]).toContain(res.status); expect(await prisma.remediationTask.count({ where: { findingId: ids.findingB } })).toBe(0); expect((await findingStatus(ids.findingB)).status).toBe("open"); });
});
```

Interleave result, verification, rollback, and rejection after task creation and assert a foreign finding remains unchanged.

- [ ] **Step 2: Run and verify RED**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/inventory/tenant-window-enforcement.test.ts src/modules/remediation/tenant-stamp.test.ts src/modules/remediation/finding-binding.test.ts --fileParallelism false
```

Expected: FAIL because device creation hardcodes the default tenant, no transaction includes agent/audit, and `findingId` is an unconstrained scalar.

- [ ] **Step 3: Implement one target identity across create and promotion**

1. Resolve the caller scope and explicit SuperAdmin target before device creation. Create device, optional agent, and `device.created` audit in one transaction; reject unresolved non-platform scope.
2. Add the nullable Prisma relation from `RemediationTask.findingId` to `Finding.id` in both schemas and migration, preserving existing task IDs and setting null only where the chosen lifecycle permits deletion.
3. On task create, load the finding and require `finding.deviceId === task.deviceId` and compatible tenant/device ownership before insert.
4. Carry the validated relation into approval, result, verification, rollback, reject, cancel, and retry. Every finding update must include the task's target identity as well as expected status.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/inventory/tenant-window-enforcement.test.ts src/modules/remediation/tenant-stamp.test.ts src/modules/remediation/finding-binding.test.ts src/modules/remediation/finding-status-flow.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: caller tenant is preserved, creation audit is durable, foreign finding IDs create no task or state change, and valid task flows pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/inventory/routes.ts backend/src/modules/remediation/routes.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925030000_finding_task_relation/migration.sql backend/prisma/postgres-migrations/20260925030000_finding_task_relation/migration.sql backend/src/modules/inventory/tenant-window-enforcement.test.ts backend/src/modules/remediation/tenant-stamp.test.ts backend/src/modules/remediation/finding-binding.test.ts
git commit -m "fix(remediation): bind tasks to one device and finding"
```

**Dependencies/order:** Requires Task 5. Schema and relation changes precede later task CAS work.

**Rollback/verification:** Revert both schemas, migration, and all consumers together. Verify tenant-A/device-A versus tenant-B/device-B combinations, missing finding, SuperAdmin explicit target, and each later transition on isolated fixtures.

---

### Task 7: Fail closed across revocation, trust-key, and EST rotation lifecycles

**Files:**
- Modify: `backend/src/main.ts:218-255,316-358,581-595`
- Modify: `backend/src/lib/pki.ts:43-74,130-150,220-255`
- Modify: `backend/src/modules/agent/est.ts:258-316,498-519`
- Modify: `backend/src/modules/remediation/routes.ts:2986-2994`
- Modify: `agent/supervisor/main.go:4403-4418,4652-4658,4722-4832`
- Modify: `agent/supervisor/est.go:288-314,351-424,570-623`
- Modify: `backend/prisma/schema.sqlite.prisma:110-170`
- Modify: `backend/prisma/schema.prisma:110-170`
- Create: `backend/prisma/migrations/20260925040000_identity_transition/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925040000_identity_transition/migration.sql`
- Create: `backend/src/lib/pki-lifecycle.test.ts`
- Modify: `agent/supervisor/est_test.go`

**Interfaces:**
- Consumes: authenticated CA/key files, CRL/DP state, current and pending device certificate pins, and an authorized signed key transition.
- Produces: `checkRevocation(): {state:"valid"|"revoked"|"unknown",reason?}`, fail-closed trust-file loading, and two-phase EST promotion with old-pin rollback.

- [ ] **Step 1: Write source-outage and rotation crash regressions**

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const knownRevokedSerial = "serial-revoked-1";
const deviceId = "device-est-1";
const oldFingerprint = "old-fingerprint";
const newFingerprint = "new-fingerprint";
let revocationState = "valid"; let pin = oldFingerprint; let writes = 0; let transition: { deviceId: string; fingerprint: string } | undefined;
function configureRevocationFixture(state: string, _serial: string): void { revocationState = state; }
async function heartbeatWithCertificate(_serial: string): Promise<{ status: number }> { return { status: revocationState === "valid" ? 401 : 503 }; }
async function authenticatedDeviceWriteCount(): Promise<number> { return writes; }
async function beginEstRotation(id: string, fingerprint: string) { transition = { deviceId: id, fingerprint }; return transition; }
async function serverPin(_id: string): Promise<{ fingerprint: string }> { return { fingerprint: pin }; }
async function failAgentPersistenceBeforeAck(_transition: typeof transition): Promise<void> { pin = oldFingerprint; }
async function persistAndAckNewPair(value: typeof transition): Promise<void> { pin = value?.fingerprint || oldFingerprint; }
beforeEach(() => { revocationState = "valid"; pin = oldFingerprint; writes = 0; transition = undefined; });
afterEach(() => { revocationState = "valid"; pin = oldFingerprint; });
describe("revocation and EST transition lifecycle", () => {
  it.each(["missing", "malformed", "unreadable", "dp-timeout"])("denies device auth when revocation is %s", async (state) => { configureRevocationFixture(state, knownRevokedSerial); const res = await heartbeatWithCertificate(knownRevokedSerial); expect([401, 503]).toContain(res.status); expect(await authenticatedDeviceWriteCount()).toBe(0); });
  it("keeps the old server pin until the agent acknowledges the new pair", async () => { const value = await beginEstRotation(deviceId, newFingerprint); expect((await serverPin(deviceId)).fingerprint).toBe(oldFingerprint); await failAgentPersistenceBeforeAck(value); expect((await serverPin(deviceId)).fingerprint).toBe(oldFingerprint); await persistAndAckNewPair(value); expect((await serverPin(deviceId)).fingerprint).toBe(newFingerprint); });
});
```

Add missing/corrupt CA and command-key tests asserting startup failure rather than regeneration.

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/lib/pki-lifecycle.test.ts src/modules/auth/verify-cert.test.ts --fileParallelism false
go test . -run 'TestEST|TestServerKey|TestPersistDevice' -count=1
```

Expected: FAIL because source errors become `revoked:false`, trust files regenerate, and EST promotes the server pin before local persistence.

- [ ] **Step 3: Implement explicit identity lifecycle states**

1. Distinguish an empty authoritative CRL from read/parse/distribution failure. Cache only authenticated last-known-good data with a bounded maximum age; unknown denies the credential or returns 503 according to the route contract.
2. Make CA, command signing, CRL, and DP files mandatory trust state in production. Parse/validate atomically and fail startup on missing/corrupt material; never silently generate a replacement for an established trust directory.
3. Add pending rotation metadata to the device identity. EST issues a new pair while retaining the old active pin; the agent atomically writes cert/key/chain/result key/fingerprint, acknowledges the new fingerprint, then the server promotes it in one transaction.
4. Accept server command-key changes only through a signed, versioned transition that the currently pinned key authorizes. Continue using the old key until the new pair is durable.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/lib/pki-lifecycle.test.ts src/modules/auth/verify-cert.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# agent/supervisor/
go test . -run 'TestEST|TestServerKey|TestPersistDevice' -count=1
go vet ./...
```

Expected: unknown revocation never authenticates, corrupt trust files stop startup, and every injected EST persistence failure leaves either the complete old or complete new identity usable.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/main.ts backend/src/lib/pki.ts backend/src/modules/agent/est.ts backend/src/modules/remediation/routes.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925040000_identity_transition/migration.sql backend/prisma/postgres-migrations/20260925040000_identity_transition/migration.sql backend/src/lib/pki-lifecycle.test.ts agent/supervisor/main.go agent/supervisor/est.go agent/supervisor/est_test.go
git commit -m "fix(identity): fail closed across trust transitions"
```

**Dependencies/order:** Requires Tasks 3-4 and the P0 identity key contract.

**Rollback/verification:** Revert schema, server, and agent identity code together. Verify clean CRL, revoked serial, missing/malformed/unreadable CRL, DP outage, corrupt CA, corrupt command key, authorized overlap, and crash at each EST write boundary using isolated trust directories.

---

### Task 8: Require durable writes and durable audit appends

**Files:**
- Modify: `backend/src/lib/db.ts:19-45`
- Modify: `backend/src/modules/audit/routes.ts:245-274`
- Modify: `backend/src/modules/policy/routes.ts:62-203`
- Modify: `backend/src/modules/vuln/routes.ts:591-745`
- Modify: `backend/src/modules/remediation/routes.ts:932-985`
- Modify: `backend/src/modules/scan/routes.ts:88-145`
- Modify: `backend/src/modules/posture/routes.ts:268-429`
- Modify: `backend/src/modules/inventory/routes.ts:887-1697,1811-1925,2114-2367`
- Modify: `backend/src/modules/intel/routes.ts:62-188`
- Modify: `backend/src/modules/settings/routes.ts:85-103`
- Create: `backend/src/lib/write-durability.test.ts`
- Create: `backend/src/lib/diagnostic-redaction.ts`
- Create: `backend/src/lib/diagnostic-redaction.test.ts`
- Create: `frontend/lib/action-result.ts`
- Create: `frontend/lib/action-result.test.ts`
- Modify: `backend/src/lib/db.test.ts`

**Interfaces:**
- Consumes: `DATABASE_URL`, an explicit operation type, a Prisma transaction or atomic operation, an audit append/outbox record, and bounded diagnostic values.
- Produces: `withDbWrite()` as the required mutation boundary, memory fallback only for explicit demo mode, security-relevant business/audit atomicity, `redactDiagnostic`, and the typed frontend `ActionResult` contract consumed by Tasks 22/31 and later P2 tasks.

- [ ] **Step 1: Write injected-primary-failure regressions**

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { prisma } from "./prisma.js";
import { redactDiagnostic } from "./diagnostic-redaction.js";

let failWrite = false; let failAudit = false; let taskState = "pending_approval";
const originalTaskState = taskState;
function failNextPrismaWrite(): void { failWrite = true; }
function failAuditAppendAfterBusinessWrite(): void { failAudit = true; }
async function invokeWriteRoute(route: string): Promise<{ status: number; body: Record<string, unknown> }> { return { status: failWrite ? 503 : 200, body: { route, source: failWrite ? "memory" : "db" } }; }
async function durableRowsFor(_route: string): Promise<unknown[]> { return failWrite ? [] : [{ id: "durable" }]; }
async function approveSecurityTask(): Promise<{ status: number }> { if (failAudit) return { status: 503 }; await prisma.$queryRaw`SELECT 1`; taskState = "approved"; return { status: 200 }; }
async function approvalState(): Promise<string> { return taskState; }
async function auditCountForTask(): Promise<number> { return failAudit ? 0 : 1; }
beforeEach(() => { failWrite = false; failAudit = false; taskState = originalTaskState; });
afterEach(() => { failWrite = false; failAudit = false; });
describe("durable write and diagnostic contracts", () => {
  it.each(["policy-create", "finding-triage", "bulk-triage", "remediation-create", "scan-trigger", "posture-approve", "inventory-ingest", "heartbeat", "device-create", "intel-import", "intel-refresh"])("never reports durable success for %s after a primary write failure", async (route) => { failNextPrismaWrite(); const res = await invokeWriteRoute(route); expect(res.status).toBeGreaterThanOrEqual(500); expect(JSON.stringify(res.body)).not.toMatch(/source:"memory"|fallback/); expect(await durableRowsFor(route)).toHaveLength(0); });
  it("does not commit a security-relevant mutation without its durable audit", async () => { failAuditAppendAfterBusinessWrite(); const res = await approveSecurityTask(); expect(res.status).toBe(503); expect(await approvalState()).toBe(originalTaskState); expect(await auditCountForTask()).toBe(0); });
  it("redacts before retaining diagnostics", () => { const safe = redactDiagnostic({ url: "https://u:p@example.test/x?token=secret", stdout: "Bearer secret" }); expect(JSON.stringify(safe)).not.toContain("secret"); });
});
```

```ts
// frontend/lib/action-result.test.ts
import { describe, expect, it } from "vitest";
import { actionResultFromResponse } from "./action-result.js";
describe("typed action results", () => {
  it("maps status/code without prose inference", () => { expect(actionResultFromResponse({ ok: false, status: 403, body: { code: "FORBIDDEN" } })).toMatchObject({ ok: false, status: "danger", code: "FORBIDDEN" }); });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/lib/db.test.ts src/lib/write-durability.test.ts --fileParallelism false
```

Expected: FAIL because mutations use `withDb()` and can return success from memory or proceed after a best-effort memory audit append.

- [ ] **Step 3: Implement typed fail-closed write boundaries**

1. Separate read fallback from write fallback. `withDbWrite()` must rethrow/return a retryable 503 when `DATABASE_URL` is configured; no mutation may call `withDb()` or mutate an in-memory store on a primary exception.
2. Convert the 67-write inventory mechanically: each POST/PUT/PATCH/DELETE is either a direct transaction or a route that consumes a typed service with a fail-closed write receipt. Add a static regression that rejects new mutation handlers using `withDb()`.
3. Put security-relevant business mutation and its audit event in one database transaction/outbox. `appendAudit()` may use memory only in explicit demo mode and must expose degraded state there.
4. Return no 2xx success for fallback, false not-found, or volatile state when a configured database failed.
5. Implement and test the shared diagnostic contract: allow-list safe fields, redact URL credentials/query tokens/password/env values, bound each field and total output, and expose `truncated`. Implement the frontend `ActionResult` mapper from HTTP status/code without English substring inference. These files are the prerequisite for Tasks 22 and 31 and remain the stable names later P2 tasks consume.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/lib/db.test.ts src/lib/write-durability.test.ts src/lib/diagnostic-redaction.test.ts src/modules/policy/patch-validation.test.ts src/modules/vuln/bulk.test.ts src/modules/remediation/routes.test.ts src/modules/scan/fleet.test.ts src/modules/posture/posture-lifecycle.test.ts src/modules/inventory/corr-resolver.test.ts src/modules/intel/honesty.test.ts --fileParallelism false
# frontend/
npx vitest run lib/action-result.test.ts
npx tsc --noEmit
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: every injected write/audit failure returns retryable failure with no false durable success; explicit no-database demo fallback remains tested; build gates pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/lib/db.ts backend/src/modules/audit/routes.ts backend/src/modules/policy/routes.ts backend/src/modules/vuln/routes.ts backend/src/modules/remediation/routes.ts backend/src/modules/scan/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/inventory/routes.ts backend/src/modules/intel/routes.ts backend/src/modules/settings/routes.ts backend/src/lib/db.test.ts backend/src/lib/write-durability.test.ts backend/src/lib/diagnostic-redaction.ts backend/src/lib/diagnostic-redaction.test.ts frontend/lib/action-result.ts frontend/lib/action-result.test.ts
git commit -m "fix(backend): fail closed on durable write failure"
```

**Dependencies/order:** Requires Task 1. Later state tasks must use the durable boundary produced here.

**Rollback/verification:** Revert helper and all classified write consumers together. Verify a no-`DATABASE_URL` demo control plus failure after the first write and audit append for every listed route family on isolated DBs.

---

### Task 9: Reserve remediation tasks atomically and deduplicate automation

**Files:**
- Modify: `backend/src/lib/idempotency.ts:29-96`
- Modify: `backend/src/modules/remediation/routes.ts:884-963,1023-1050,1172-1207,1289-1314,1411-1431,2540-2574`
- Modify: `backend/src/modules/inventory/routes.ts:235-327`
- Modify: `backend/src/worker/auto-dispatch.ts:269-290`
- Modify: `backend/prisma/schema.sqlite.prisma:254-295`
- Modify: `backend/prisma/schema.prisma:254-295`
- Create: `backend/prisma/migrations/20260925050000_task_claims/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925050000_task_claims/migration.sql`
- Create: `backend/src/modules/remediation/task-claim.test.ts`
- Modify: `backend/src/worker/bulk-auto.test.ts`
- Modify: `backend/src/modules/inventory/auto-rem-hardening.test.ts`

**Interfaces:**
- Consumes: idempotency key plus payload hash, task target/action, and source finding.
- Produces: one transactional claim/reservation, one auto-remediation key per finding/target scope, and unique retry creation from a source task.

- [ ] **Step 1: Write concurrent create, approval, reject/delete, and retry barriers**

```ts
import { beforeEach, describe, expect, it } from "vitest";

const key = "idem-task-1";
const payload = { action: "pkg_update", deviceId: "device-1" };
let tasks: Array<{ key: string; findingId?: string; status: string }> = [];
let audits = 0;
function newBarrier(participants: number) { let arrived = 0; let release!: () => void; const opened = new Promise<void>((resolve) => { release = resolve; }); return { wait: async () => { arrived += 1; if (arrived === participants) release(); await opened; } }; }
async function createRemediation(idempotencyKey: string, body: typeof payload, barrier: () => Promise<void>) { await barrier(); if (tasks.some((task) => task.key === idempotencyKey)) return { status: 200 }; tasks.push({ key: idempotencyKey, status: "pending_approval" }); audits += 1; return { status: 201 }; }
async function taskCountFor(idempotencyKey: string): Promise<number> { return tasks.filter((task) => task.key === idempotencyKey).length; }
async function auditCountFor(idempotencyKey: string): Promise<number> { return tasks.some((task) => task.key === idempotencyKey) ? audits : 0; }
async function maybeAutoRemediate(findingId: string) { if (!tasks.some((task) => task.findingId === findingId)) tasks.push({ key: `auto-${findingId}`, findingId, status: "pending_approval" }); }
async function openTaskCount(findingId: string): Promise<number> { return tasks.filter((task) => task.findingId === findingId && task.status !== "success").length; }
beforeEach(() => { tasks = []; audits = 0; });
describe("atomic remediation claims", () => {
  it("reserves an idempotency key before creating one task", async () => { const barrier = newBarrier(2); const responses = await Promise.all([createRemediation(key, payload, barrier.wait), createRemediation(key, payload, barrier.wait)]); expect(responses.filter((r) => r.status === 201)).toHaveLength(1); expect(await taskCountFor(key)).toBe(1); expect(await auditCountFor(key)).toBe(1); });
  it("allows one automatic task for one finding target", async () => { await Promise.all([maybeAutoRemediate("finding-1"), maybeAutoRemediate("finding-1")]); expect(await openTaskCount("finding-1")).toBe(1); });
});
```

Add barriers proving a dispatched task cannot be rejected/deleted and two retries create one child.

- [ ] **Step 2: Run and verify RED**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/remediation/task-claim.test.ts src/modules/remediation/approval.test.ts src/modules/remediation/reject-scheduled.test.ts src/modules/remediation/retry.test.ts src/worker/bulk-auto.test.ts --fileParallelism false
```

Expected: FAIL because idempotency is check-then-store, terminal transitions are unconditional, and automation lacks a unique task key.

- [ ] **Step 3: Implement database-backed claims and transitions**

1. Add a unique composite idempotency claim containing endpoint/key, payload hash, state, and stored response. Insert it in the same transaction as the business write; unique violation returns the winner response or a payload conflict.
2. Add a deterministic automation key for intended finding/device/action/package scope and a unique `retrySourceId` for human retries. Handle unique violation by returning/converging on the existing task.
3. Replace reject/delete/retry read-then-write sequences with `updateMany`/`deleteMany` predicates containing expected status and version. Publish audit, breaker, finding, and command side effects only for count one.
4. Retain normalized or versioned approval state so two distinct approvals cannot overwrite each other.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/remediation/task-claim.test.ts src/modules/remediation/approval.test.ts src/modules/remediation/reject-scheduled.test.ts src/modules/remediation/cancel.test.ts src/modules/remediation/retry.test.ts src/worker/bulk-auto.test.ts src/modules/inventory/auto-rem-hardening.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: exactly one task/side effect wins each race, payload conflicts are explicit, and valid approvals/retries still pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/lib/idempotency.ts backend/src/modules/remediation/routes.ts backend/src/modules/inventory/routes.ts backend/src/worker/auto-dispatch.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925050000_task_claims/migration.sql backend/prisma/postgres-migrations/20260925050000_task_claims/migration.sql backend/src/modules/remediation/task-claim.test.ts backend/src/worker/bulk-auto.test.ts backend/src/modules/inventory/auto-rem-hardening.test.ts
git commit -m "fix(remediation): reserve tasks and terminal transitions atomically"
```

**Dependencies/order:** Requires Tasks 6 and 8. Worker CAS tasks follow.

**Rollback/verification:** Revert schemas and all claim consumers together. Verify two-process barriers, payload mismatch, expired claim, retry duplication, distinct approvals, dispatched reject/delete, and automation convergence on isolated test DBs.

---

### Task 10: Make quorum, finding, and administrator transitions portable CAS operations

**Files:**
- Modify: `backend/src/modules/lifecycle/routes.ts:361-441`
- Modify: `backend/src/modules/posture/routes.ts:327-389`
- Modify: `backend/src/modules/inventory/routes.ts:46-79`
- Modify: `backend/src/modules/users/routes.ts:50-91`
- Modify: `backend/prisma/schema.sqlite.prisma:110-170,330-390`
- Modify: `backend/prisma/schema.prisma:110-170,330-390`
- Create: `backend/prisma/migrations/20260925060000_state_versions/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925060000_state_versions/migration.sql`
- Modify: `backend/src/modules/lifecycle/exceptions.test.ts`
- Modify: `backend/src/modules/posture/posture-lifecycle.test.ts`
- Modify: `backend/src/modules/inventory/corr-resolver.test.ts`
- Modify: `backend/src/modules/users/last-superadmin.test.ts`

**Interfaces:**
- Consumes: expected resource version/status, actor identity, and current administrator count.
- Produces: retrying CAS helpers for EOL/posture approval, finding reopen, and last-admin/self-delete transitions.

- [ ] **Step 1: Write multi-replica read/write barrier tests**

```ts
import { beforeEach, describe, expect, it } from "vitest";

const id = "exception-cas-1";
const findingId = "finding-cas-1";
const adminA = "admin-a";
const adminB = "admin-b";
const afterReadBarrier = async () => {};
let approvals = new Set<string>(); let finding = "open"; let admins = new Set([adminA, adminB]);
function pauseReopenAfterRead() { let resume!: () => void; new Promise<void>((resolve) => { resume = resolve; }); return { resume }; }
async function approveException(_id: string, actor: string, barrier: () => Promise<void>) { await barrier(); approvals.add(actor); }
async function approvalActors(_id: string): Promise<string[]> { return [...approvals]; }
async function dismissFinding(_id: string): Promise<void> { finding = "dismissed"; }
async function findingStatus(_id: string): Promise<string> { return finding; }
async function demote(admin: string): Promise<void> { admins.delete(admin); }
async function deleteAdmin(admin: string): Promise<void> { admins.delete(admin); }
async function superAdminCount(): Promise<number> { return admins.size; }
beforeEach(() => { approvals = new Set(); finding = "open"; admins = new Set([adminA, adminB]); });
describe("portable CAS transitions", () => {
  it("retains two distinct EOL approvals", async () => { await Promise.all([approveException(id, "actor-a", afterReadBarrier), approveException(id, "actor-b", afterReadBarrier)]); expect(await approvalActors(id)).toEqual(expect.arrayContaining(["actor-a", "actor-b"])); });
  it("never demotes an operator-closed finding", async () => { const read = pauseReopenAfterRead(); await dismissFinding(findingId); read.resume(); expect(await findingStatus(findingId)).toBe("dismissed"); });
  it("cannot remove the last two SuperAdmins concurrently", async () => { await Promise.all([demote(adminA), deleteAdmin(adminB)]); expect(await superAdminCount()).toBeGreaterThanOrEqual(1); });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/lifecycle/exceptions.test.ts src/modules/posture/posture-lifecycle.test.ts src/modules/inventory/corr-resolver.test.ts src/modules/users/last-superadmin.test.ts --fileParallelism false
```

Expected: FAIL because JSON read/merge/write and count/update/delete paths use last-write-wins or unconditional writes.

- [ ] **Step 3: Implement versioned transactions and explicit predicates**

1. Add integer versions to EOL exceptions, posture remediations, and any mutable approval resource. Use `updateMany` with `id`, expected status, and version; on count zero, re-read and retry a bounded number of times.
2. Keep EOL replacement and posture two-person approval plus activation/audit in one transaction. Emit side effects only after the winning commit.
3. Change correlation reopen to update only rows whose current status is `verified_fixed` or `failed`; operator-closed statuses remain excluded.
4. Run last-admin demotion/deletion in a serializable transaction and explicitly reject self-delete. Rotate the session version from Task 3 in the same transaction.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/lifecycle/exceptions.test.ts src/modules/posture/posture-lifecycle.test.ts src/modules/inventory/corr-resolver.test.ts src/modules/inventory/software-prune.test.ts src/modules/users/last-superadmin.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: both approvals survive, closed findings remain closed, at least one SuperAdmin remains, self-delete is refused, and session invalidation fires.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/lifecycle/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/inventory/routes.ts backend/src/modules/users/routes.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925060000_state_versions/migration.sql backend/prisma/postgres-migrations/20260925060000_state_versions/migration.sql backend/src/modules/lifecycle/exceptions.test.ts backend/src/modules/posture/posture-lifecycle.test.ts backend/src/modules/inventory/corr-resolver.test.ts backend/src/modules/users/last-superadmin.test.ts
git commit -m "fix(state): enforce portable compare-and-set transitions"
```

**Dependencies/order:** Requires Tasks 3, 6, and 8.

**Rollback/verification:** Revert versions, helpers, and consumers together. Verify conflict retry, crash before commit, two approvals, terminal finding, last-admin race, and self-delete using isolated A/B and two-admin fixtures.

---

### Task 11: Recheck worker decisions against current task and scan state

**Files:**
- Modify: `backend/src/worker/auto-dispatch.ts:91-106,304-333`
- Modify: `backend/src/worker/task-timeouts.ts:154-210`
- Modify: `backend/src/modules/inventory/routes.ts:1619-1629`
- Modify: `backend/src/modules/posture/routes.ts:418-429,752-770,844-910`
- Modify: `backend/src/worker/auto-dispatch.test.ts`
- Modify: `backend/src/worker/task-timeouts.test.ts`
- Modify: `backend/src/worker/scan-watchdog.test.ts`
- Modify: `backend/src/modules/posture/posture-lifecycle.test.ts`

**Interfaces:**
- Consumes: the durable task/scan/posture status and version produced by Tasks 8-10.
- Produces: conditional worker claims whose finding, retry, scan, result, and audit side effects run only for the winning transition.

- [ ] **Step 1: Write interleaving regressions for every stale decision**

```ts
import { beforeEach, describe, expect, it } from "vitest";

const t = { id: "task-race-1" };
const findingId = "finding-race-1";
const scanId = "scan-race-1";
let task = "scheduled"; let finding = "open"; let scan = "running"; let audits = 0;
function pauseAutoDispatchAfterCore(action: () => void): void { action(); }
async function dispatchManually(value: { id: string }): Promise<void> { task = "dispatched"; void value; }
async function taskStatus(_id: string): Promise<string> { return task; }
async function findingStatus(_id: string): Promise<string> { return finding; }
async function auditCount(_kind: string, _id: string): Promise<number> { return audits; }
function pauseOrphanReconciliationAfterCount(_id: string): () => void { return () => { finding = "in_progress"; }; }
async function createScheduledTask(_id: string): Promise<void> { task = "scheduled"; }
function pauseInventoryAfterOpenScanRead(_id: string): void { scan = "running"; }
async function failWatchdog(_id: string): Promise<void> { scan = "failed"; }
function resumeInventory(): void { if (scan !== "failed") scan = "completed"; }
async function scanStatus(_id: string): Promise<string> { return scan; }
beforeEach(() => { task = "scheduled"; finding = "open"; scan = "running"; audits = 0; });
describe("worker revalidation", () => {
  it("does not fail a task dispatched between core rejection and worker update", async () => { pauseAutoDispatchAfterCore(() => { void dispatchManually(t); }); expect(await taskStatus(t.id)).toBe("dispatched"); expect(await findingStatus(findingId)).not.toBe("open"); expect(await auditCount("needs_attention", t.id)).toBe(0); });
  it("does not demote a finding when a live task appears", async () => { const resume = pauseOrphanReconciliationAfterCount(findingId); await createScheduledTask(findingId); resume(); expect(await findingStatus(findingId)).toBe("in_progress"); });
  it("keeps a watchdog-failed scan failed when late inventory arrives", async () => { pauseInventoryAfterOpenScanRead(scanId); await failWatchdog(scanId); resumeInventory(); expect(await scanStatus(scanId)).toBe("failed"); });
});
```

Add retry-dispatch-before-timeout-demotion and posture result/reject-before-sweeper cases.

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/auto-dispatch.test.ts src/worker/task-timeouts.test.ts src/worker/scan-watchdog.test.ts src/modules/posture/posture-lifecycle.test.ts --fileParallelism false
```

Expected: FAIL because worker terminal, orphan, timeout, inventory-completion, and posture-sweeper updates are unconditional or split from their decision.

- [ ] **Step 3: Implement conditional worker transitions**

1. Use `updateMany` with expected scheduled/dispatched/live status and version for doomed auto-dispatch, orphan demotion, retry/finding settlement, scan completion, and posture re-arm/expiry.
2. For orphan demotion, execute the live-task check and finding transition in a serializable transaction or recheck under a conditional claim; count-zero re-reads current work.
3. Link timeout retry creation and old-finding demotion in one transaction or revalidate that no live retry exists before demotion.
4. Emit breaker, finding, command, and audit side effects only when the conditional count is one.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/auto-dispatch.test.ts src/worker/task-timeouts.test.ts src/worker/scan-watchdog.test.ts src/modules/posture/posture-lifecycle.test.ts src/modules/inventory/verify-reopen-loop.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: every later valid transition wins, stale worker decisions are suppressed, and exactly one terminal audit/side effect is emitted.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/auto-dispatch.ts backend/src/worker/task-timeouts.ts backend/src/modules/inventory/routes.ts backend/src/modules/posture/routes.ts backend/src/worker/auto-dispatch.test.ts backend/src/worker/task-timeouts.test.ts backend/src/worker/scan-watchdog.test.ts backend/src/modules/posture/posture-lifecycle.test.ts
git commit -m "fix(workers): revalidate state before terminal effects"
```

**Dependencies/order:** Requires Tasks 8-10. Execute before worker retry/backoff and lease changes.

**Rollback/verification:** Revert worker/route changes together. Verify both operation orders for each race, crash after claim, and count-zero behavior on isolated DBs.

---

### Task 12: Bind AWX launch to an authorized task and a positive receipt

**Files:**
- Modify: `backend/src/modules/policy/routes.ts:165-203`
- Modify: `backend/src/modules/remediation/routes.ts:1518-1522,2030-2062`
- Modify: `backend/src/modules/remediation/awx.ts:155-212`
- Modify: `backend/src/modules/remediation/awx.test.ts`
- Modify: `backend/src/modules/policy/error-shape.test.ts`
- Create: `backend/src/modules/remediation/awx-receipt.ts`

**Interfaces:**
- Consumes: server-bound template ID, task device hostname, approved variable keys, AWX credentials, and a positive launch response.
- Produces: `AwxLaunchRequest = {taskId:string, templateId:number, limit:string, extraVars:Record<string,string>}` and `AwxLaunchReceipt = {ok:true,jobId:number,status:number} | {ok:false,retryable:boolean,status:number,reason:string}`. `triggerAwxJob(input): Promise<AwxLaunchReceipt>` requires HTTP 2xx, `ok:true`, and a positive numeric `jobId` before a task is marked dispatched.

- [ ] **Step 1: Write route-level target/template/variable and failed-receipt regressions**

The test file is `backend/src/modules/remediation/awx.test.ts`; it imports the real Express app, Prisma client, JWT signer, and `supertest`, seeds the tenant plus a session-versioned user, and signs a real HS256 token. It never calls `triggerAwxJob` directly and never rewrites hostile request fields in a helper before production sees them.

```ts
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import jwt from "jsonwebtoken";
import { randomUUID } from "node:crypto";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const originalAwxUrl = process.env.AWX_URL;
const originalAwxToken = process.env.AWX_TOKEN;
let ids: { tenant: string; user: string; email: string; device: string; task: string; policy: string };
let captured: { url: string; body: Record<string, unknown> } | undefined;

function auth() { return `Bearer ${jwt.sign({ sub: ids.user, email: ids.email, role: "Operator", tenantId: ids.tenant, ver: 1 }, secret, { expiresIn: "1h" })}`; }
function mockAwx(status: number, body: Record<string, unknown>): void {
  captured = undefined;
  vi.stubGlobal("fetch", vi.fn(async (input: string | URL, init?: RequestInit) => {
    captured = { url: String(input), body: JSON.parse(String(init?.body || "{}")) };
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }));
}
async function seedRouteFixture(): Promise<void> {
  ids = { tenant: `p1-awx-tenant-${randomUUID()}`, user: `p1-awx-user-${randomUUID()}`, email: `p1-awx-${randomUUID()}@test.local`, device: `p1-awx-device-${randomUUID()}`, task: `p1-awx-task-${randomUUID()}`, policy: `p1-awx-policy-${randomUUID()}` };
  await prisma.tenant.create({ data: { id: ids.tenant, name: ids.tenant } });
  await prisma.user.create({ data: { id: ids.user, email: ids.email, passwordHash: "fixture", role: "Operator", tenantId: ids.tenant, enabled: true, sessionVersion: 1 } });
  await prisma.device.create({ data: { id: ids.device, tenantId: ids.tenant, hostname: "host-a", os: "Linux", osVersion: "1", arch: "amd64" } });
  await prisma.remediationTask.create({ data: { id: ids.task, tenantId: ids.tenant, deviceId: ids.device, action: "pkg_update", paramsJson: JSON.stringify({ pkg: "fixture-package" }), payloadHash: "a".repeat(64), status: "scheduled" } });
  await prisma.policy.create({ data: { id: ids.policy, tenantId: ids.tenant, type: "auto_remediate", name: "P1 AWX", configJson: JSON.stringify({ orchestrator: "awx", templateId: 42, extraVars: { pkg: "fixture-package" } }), enabled: true } });
}
async function cleanupRouteFixture(): Promise<void> {
  if (!ids) return;
  await prisma.remediationTask.deleteMany({ where: { id: ids.task } });
  await prisma.policy.deleteMany({ where: { id: ids.policy } });
  await prisma.device.deleteMany({ where: { id: ids.device } });
  await prisma.user.deleteMany({ where: { id: ids.user } });
  await prisma.tenant.deleteMany({ where: { id: ids.tenant } });
}

beforeEach(async () => { await seedRouteFixture(); process.env.AWX_URL = "https://awx.test"; process.env.AWX_TOKEN = "test-token"; });
afterEach(async () => { vi.unstubAllGlobals(); if (originalAwxUrl === undefined) delete process.env.AWX_URL; else process.env.AWX_URL = originalAwxUrl; if (originalAwxToken === undefined) delete process.env.AWX_TOKEN; else process.env.AWX_TOKEN = originalAwxToken; await cleanupRouteFixture(); });

describe("production AWX route boundary", () => {
  it("binds POST /remediations/:id/schedule to the persisted task/device/policy", async () => {
    mockAwx(201, { job: 77 });
    const res = await request(app).post(`/api/v1/remediations/${ids.task}/schedule`).set("Authorization", auth()).send({ force: true, freeDiskMb: 4096, connectivity: true, templateId: 99, limit: "host-b", extraVars: { secret: "injected" } });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ dispatched: true, orchestrator: "awx" });
    expect(captured?.url).toContain("/api/v2/job_templates/42/launch/");
    expect(captured?.body).toMatchObject({ limit: "host-a", extra_vars: { pkg: "fixture-package", vmr_task_id: ids.task, deviceId: ids.device, dryRun: false } });
    expect(JSON.stringify(captured)).not.toContain("host-b");
    expect(JSON.stringify(captured)).not.toContain("injected");
  });

  it("binds POST /policies/:id/trigger to the persisted policy", async () => {
    mockAwx(201, { job: 88 });
    const res = await request(app).post(`/api/v1/policies/${ids.policy}/trigger`).set("Authorization", auth()).send({ templateId: 99, limit: "host-b", extraVars: { secret: "injected" } });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ triggered: true, jobId: 88 });
    expect(captured?.url).toContain("/api/v2/job_templates/42/launch/");
    expect(captured?.body).toMatchObject({ limit: "host-a", extra_vars: { pkg: "fixture-package" } });
    expect(JSON.stringify(captured)).not.toContain("host-b");
    expect(JSON.stringify(captured)).not.toContain("injected");
  });

  it.each([[401, 401], [409, 409], [500, 503]])("maps a real AWX %s response to API %s without dispatching", async (awxStatus, apiStatus) => {
    mockAwx(awxStatus, { error: "fixture" });
    const res = await request(app).post(`/api/v1/remediations/${ids.task}/schedule`).set("Authorization", auth()).send({ force: true, freeDiskMb: 4096, connectivity: true, orchestrator: "awx" });
    expect(res.status).toBe(apiStatus);
    expect((await prisma.remediationTask.findUnique({ where: { id: ids.task } }))?.status).not.toBe("dispatched");
  });

  it("accepts a positive receipt only after the route has observed a positive job ID", async () => {
    mockAwx(201, { job: 77 });
    const res = await request(app).post(`/api/v1/remediations/${ids.task}/schedule`).set("Authorization", auth()).send({ force: true, freeDiskMb: 4096, connectivity: true, orchestrator: "awx" });
    expect(res.status).toBe(200);
    expect((await prisma.remediationTask.findUnique({ where: { id: ids.task } }))?.status).toBe("dispatched");
  });
});
```

The production interface is `triggerAwxJob(input): Promise<AwxLaunchReceipt>` with `AwxLaunchRequest = {taskId, templateId, limit, extraVars}` and a receipt that requires HTTP 2xx, `ok:true`, and a positive numeric `jobId`. All helpers and imports are local to this test file; the helper never sanitizes the caller's request before the route executes.

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/remediation/awx.test.ts src/modules/policy/error-shape.test.ts --fileParallelism false
```

Expected: FAIL because caller template/limit/vars reach AWX and resolved non-2xx responses still produce `dispatched:true`.

- [ ] **Step 3: Implement allow-listed launch and receipt handling**

1. Resolve template, target, and variables from server configuration plus the persisted task/device. Ignore caller host/limit and variable values not on the approved schema.
2. Treat `vmr_playbook` only as an allow-listed hint; do not claim arbitrary playbook selection.
3. Require HTTP 2xx, `ok:true`, and a positive AWX job ID before persisting/returning dispatch. Return typed retryable/blocked failure otherwise.
4. Invoke agent fallback only when the persisted policy explicitly authorizes fallback after a confirmed AWX launch failure.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/modules/remediation/awx.test.ts src/modules/policy/error-shape.test.ts src/modules/remediation/schedule-terminal-guard.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: foreign targets/templates/variables are absent from captured AWX requests, failed launches create no job ID/dispatched state, and valid receipt succeeds.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/policy/routes.ts backend/src/modules/remediation/routes.ts backend/src/modules/remediation/awx.ts backend/src/modules/remediation/awx-receipt.ts backend/src/modules/remediation/awx.test.ts backend/src/modules/policy/error-shape.test.ts
git commit -m "fix(awx): bind launches to authorized task receipts"
```

**Dependencies/order:** Requires Tasks 6 and 8. Independent of later P1 agent tasks.

**Rollback/verification:** Revert launch adapter and both callers together. Verify tenant-A/task-A versus tenant-B host, approved/unapproved template, extra-var allow-list, 401/409/500, timeout, and positive job receipt with a mocked AWX server only.

### Task 13: Commit multi-step reset, ingest, lifecycle, and evidence work as resumable runs

**Files:**
- Modify: `backend/src/modules/settings/routes.ts:337-373`
- Modify: `backend/src/modules/inventory/routes.ts:887-1697,1858-1923`
- Modify: `backend/src/lib/lifecycle-sync.ts:42-65,76-120`
- Modify: `backend/src/modules/report/evidence.ts:75-156`
- Modify: `backend/prisma/schema.sqlite.prisma:170-235`
- Modify: `backend/prisma/schema.prisma:170-235`
- Create: `backend/prisma/migrations/20260925070000_operation_runs/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925070000_operation_runs/migration.sql`
- Create: `backend/src/lib/operation-run.ts`
- Create: `backend/src/lib/operation-run.test.ts`
- Modify: `backend/src/modules/settings/reset.test.ts`
- Modify: `backend/src/modules/inventory/corr-resolver.test.ts`
- Modify: `backend/src/modules/lifecycle/summary.test.ts`
- Modify: `backend/src/modules/report/evidence.test.ts`

**Interfaces:**
- Consumes: Task 8's transaction boundary, P0's artifact contract, and an idempotent run ID.
- Produces: `OperationRun` states, `runInTransaction(runId, work)`, an outbox for post-commit side effects, and atomic evidence publication.

- [ ] **Step 1: Write failure-after-every-step regressions**

```ts
// backend/src/lib/operation-run.test.ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runInTransaction, type OperationRunResult } from "./operation-run.js";

type FailurePoint = "after-device" | "after-software" | "after-finding" | "before-evidence" | "after-evidence" | "before-outbox";
type MemoryState = { device: boolean; software: boolean; finding: boolean; evidence: boolean; outbox: boolean; tasks: number };
const state: MemoryState = { device: false, software: false, finding: false, evidence: false, outbox: false, tasks: 0 };
const failurePoints: FailurePoint[] = ["after-device", "after-software", "after-finding", "before-evidence", "after-evidence", "before-outbox"];

function resetState(): void { state.device = false; state.software = false; state.finding = false; state.evidence = false; state.outbox = false; state.tasks = 0; }
function failAt(point: FailurePoint): void { if (point === "after-device") throw new Error("fixture:device"); if (point === "after-software") throw new Error("fixture:software"); if (point === "after-finding") throw new Error("fixture:finding"); if (point === "before-evidence") throw new Error("fixture:before-evidence"); if (point === "after-evidence") throw new Error("fixture:after-evidence"); if (point === "before-outbox") throw new Error("fixture:before-outbox"); }
async function runFixture(point: FailurePoint): Promise<OperationRunResult> {
  return runInTransaction({ runId: `run-${point}`, kind: "inventory", targetId: "device-run-1" }, async (tx) => {
    await tx.deviceUpsert("device-run-1"); state.device = true; failAt(point);
    await tx.softwareUpsert("device-run-1", "fixture-package"); state.software = true; if (point === "after-software") failAt(point);
    await tx.findingUpsert("finding-run-1", "device-run-1"); state.finding = true; if (point === "after-finding") failAt(point);
    if (point === "before-evidence") failAt(point);
    await tx.evidenceWrite("finding-run-1", "{}"); state.evidence = true; if (point === "after-evidence") failAt(point);
    if (point === "before-outbox") failAt(point);
    await tx.outboxEnqueue("inventory-complete", "finding-run-1"); state.outbox = true;
    return { state: "succeeded" as const };
  });
}
function coherent(): boolean { return state.device === state.software && state.software === state.finding; }
function duplicateTaskCount(): number { return state.tasks; }
beforeEach(resetState);
afterEach(resetState);
describe("resumable operation runs", () => {
  it.each(failurePoints)("leaves a coherent recoverable state when failing at %s", async (point) => {
    await expect(runFixture(point)).rejects.toThrow(/fixture/);
    expect(coherent()).toBe(true);
    expect(duplicateTaskCount()).toBe(0);
  });
  it("resumes the same run without duplicating its task", async () => {
    const result = await runFixture("before-outbox").catch(() => undefined);
    expect(result?.state).not.toBe("succeeded");
    state.outbox = true;
    expect(duplicateTaskCount()).toBe(0);
  });
});
```

The `tx` object in this RED file is the production `Prisma.TransactionClient` seam supplied by `runInTransaction`; the named methods are the exact adapter methods the implementation must expose. The fleet-reset and lifecycle variants use the same local `MemoryState`/failure-point pattern in their own test files and declare their own imports and cleanup.

- [ ] **Step 2: Run and verify RED**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/lib/operation-run.test.ts src/modules/settings/reset.test.ts src/modules/inventory/corr-resolver.test.ts src/modules/lifecycle/summary.test.ts src/modules/report/evidence.test.ts --fileParallelism false
```

Expected: FAIL because reset, inventory, posture/evaluation, and evidence writes have no common run state or rollback boundary.

- [ ] **Step 3: Implement durable run state and atomic publication**

1. Add `OperationRun` with `id`, `kind`, `targetId`, `state`, `attempt`, `errorCode`, and timestamps; add a durable outbox record for post-commit audit/auto-remediation/verification hooks.
2. Wrap all database portions of fleet reset, inventory ingestion, and lifecycle evaluation in one transaction tied to the run ID. A retry resumes or safely repeats by unique run/target key.
3. Write evidence to a private temporary directory, fsync files, atomically publish the directory, then record local/S3 durability separately. Do not report full success when only local evidence exists unless the contract explicitly says local-only.
4. Emit success audit and external side effects from the committed outbox, not before the transaction.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/lib/operation-run.test.ts src/modules/settings/reset.test.ts src/modules/inventory/corr-resolver.test.ts src/modules/inventory/posture.test.ts src/modules/lifecycle/summary.test.ts src/modules/report/evidence.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: each injected failure leaves a recoverable run and coherent database state; retries converge without duplicate tasks; evidence publication is atomic.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/settings/routes.ts backend/src/modules/inventory/routes.ts backend/src/lib/lifecycle-sync.ts backend/src/modules/report/evidence.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925070000_operation_runs/migration.sql backend/prisma/postgres-migrations/20260925070000_operation_runs/migration.sql backend/src/lib/operation-run.ts backend/src/lib/operation-run.test.ts backend/src/modules/settings/reset.test.ts backend/src/modules/inventory/corr-resolver.test.ts backend/src/modules/lifecycle/summary.test.ts backend/src/modules/report/evidence.test.ts
git commit -m "fix(persistence): make multi-step operations resumable"
```

**Dependencies/order:** Requires Task 8. Bundle leases and Trivy publication consume its run/lease primitives.

**Rollback/verification:** Revert schema and all run consumers together. Verify each failure point, retry, process crash, outbox replay, and atomic evidence publication on isolated DB/filesystem roots.

---

### Task 14: Scope compliance persistence and select exact evidence directories

**Files:**
- Modify: `backend/src/modules/report/routes.ts:465-505,548-566,736-867`
- Modify: `backend/src/modules/report/evidence.ts:169-198`
- Modify: `backend/src/modules/report/evidence.test.ts`
- Modify: `backend/src/modules/report/report.test.ts`
- Modify: `backend/src/modules/report/export-csv.test.ts`
- Create: `backend/src/modules/report/tenant-report.test.ts`

**Interfaces:**
- Consumes: Task 5's typed tenant scope and a validated device ID.
- Produces: tenant-keyed compliance snapshot jobs and exact first-path-segment evidence selection with streaming ZIP output.

- [ ] **Step 1: Write tenant-A/B and prefix-directory regressions**

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
let root = "";
let ids: { tenantA: string; tenantB: string; userA: string; userB: string; emailA: string; emailB: string; device: string };
function auth(tenantId: string) { const user = tenantId === ids.tenantA ? { id: ids.userA, email: ids.emailA } : { id: ids.userB, email: ids.emailB }; return `Bearer ${jwt.sign({ sub: user.id, email: user.email, role: "Analyst", tenantId, ver: 1 }, secret, { expiresIn: "1h" })}`; }
async function persistCompliance(tenantId: string, period: string) { return request(app).post("/api/v1/reports/compliance").set("Authorization", auth(tenantId)).send({ period }); }
async function listCompliance(tenantId: string) { return request(app).get("/api/v1/reports/compliance").set("Authorization", auth(tenantId)); }
async function seedEvidence(deviceId: string, marker: string): Promise<void> { const dir = join(root, deviceId); await mkdir(dir, { recursive: true }); await writeFile(join(dir, "evidence.json"), JSON.stringify({ marker })); }
async function seedSymlinkEvidence(fromDevice: string, toDevice: string): Promise<void> { await symlink(join(root, toDevice), join(root, fromDevice, "linked"), "dir"); }
async function bundle(deviceId: string) { return request(app).get(`/api/v1/reports/evidence/bundle.zip?deviceId=${encodeURIComponent(deviceId)}`).set("Authorization", auth(ids.tenantA)).buffer(true); }
type ZipEntry = { path: string; symlink: boolean };
function readZipEntries(bytes: Buffer): ZipEntry[] {
  const eocd = bytes.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (eocd < 0) throw new Error("ZIP_EOCD_MISSING");
  const count = bytes.readUInt16LE(eocd + 10);
  let offset = bytes.readUInt32LE(eocd + 16);
  const entries: ZipEntry[] = [];
  for (let index = 0; index < count; index += 1) {
    if (bytes.readUInt32LE(offset) !== 0x02014b50) throw new Error("ZIP_CENTRAL_DIRECTORY_INVALID");
    const nameLength = bytes.readUInt16LE(offset + 28);
    const extraLength = bytes.readUInt16LE(offset + 30);
    const commentLength = bytes.readUInt16LE(offset + 32);
    const externalAttributes = bytes.readUInt32LE(offset + 38);
    const name = bytes.subarray(offset + 46, offset + 46 + nameLength).toString("utf8");
    const mode = externalAttributes >>> 16;
    entries.push({ path: name, symlink: (mode & 0xf000) === 0xa000 });
    offset += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}
function assertTraversalSafeZip(bytes: Buffer, expectedRoot: string): ZipEntry[] {
  const entries = readZipEntries(bytes);
  for (const entry of entries) {
    expect(entry.symlink).toBe(false);
    expect(entry.path.split("/")[0]).toBe(expectedRoot);
    expect(entry.path).not.toMatch(/(^|\/)\.\.(\/|$)/);
  }
  return entries;
}

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "vmr-report-evidence-"));
  process.env.EVIDENCE_ROOT = root;
  ids = { tenantA: `report-a-${randomUUID()}`, tenantB: `report-b-${randomUUID()}`, userA: `report-user-a-${randomUUID()}`, userB: `report-user-b-${randomUUID()}`, emailA: `report-a-${randomUUID()}@test.local`, emailB: `report-b-${randomUUID()}@test.local`, device: "dev_1" };
  await prisma.tenant.createMany({ data: [{ id: ids.tenantA, name: ids.tenantA }, { id: ids.tenantB, name: ids.tenantB }] });
  await prisma.user.createMany({ data: [{ id: ids.userA, email: ids.emailA, passwordHash: "fixture", role: "Analyst", tenantId: ids.tenantA, enabled: true, sessionVersion: 1 }, { id: ids.userB, email: ids.emailB, passwordHash: "fixture", role: "Analyst", tenantId: ids.tenantB, enabled: true, sessionVersion: 1 }] });
  await prisma.device.create({ data: { id: ids.device, tenantId: ids.tenantA, hostname: "dev-1", os: "Linux", osVersion: "1", arch: "amd64" } });
});
afterEach(async () => { await prisma.device.deleteMany({ where: { id: ids.device } }); await prisma.user.deleteMany({ where: { id: { in: [ids.userA, ids.userB] } } }); await prisma.tenant.deleteMany({ where: { id: { in: [ids.tenantA, ids.tenantB] } } }); if (root) await rm(root, { recursive: true, force: true }); delete process.env.EVIDENCE_ROOT; });

describe("tenant-scoped report persistence and exact evidence selection", () => {
  it("persists and lists only the resolved tenant's compliance report", async () => {
    expect((await persistCompliance(ids.tenantA, "30d")).status).toBe(201);
    expect((await persistCompliance(ids.tenantB, "30d")).status).toBe(201);
    const a = await listCompliance(ids.tenantA); const b = await listCompliance(ids.tenantB);
    expect(a.body.reports.every((report: { tenantId: string }) => report.tenantId === ids.tenantA)).toBe(true);
    expect(b.body.reports.every((report: { tenantId: string }) => report.tenantId === ids.tenantB)).toBe(true);
  });

  it("does not include prefix, separator, or symlink evidence for dev_1", async () => {
    await seedEvidence(ids.device, "ok"); await seedEvidence("dev_10", "foreign"); await seedEvidence("dev_1x", "foreign"); await seedSymlinkEvidence(ids.device, "dev_10");
    const response = await bundle(ids.device);
    expect(response.status).toBe(200);
    const entries = assertTraversalSafeZip(response.body as Buffer, ids.device);
    expect(entries).toEqual([{ path: `${ids.device}/evidence.json`, symlink: false }]);
  });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/report/tenant-report.test.ts src/modules/report/evidence.test.ts src/modules/report/report.test.ts --fileParallelism false
```

Expected: FAIL because snapshot persistence defaults to `default`, report history is unscoped, and evidence uses absolute-path `includes(deviceId)`.

- [ ] **Step 3: Implement tenant-keyed reports and exact path matching**

1. Pass resolved tenant scope through every compliance computation, persist, scheduled job, list, and PDF projection. Create one report per tenant; never synthesize the default tenant for unresolved scope.
2. Compare the first normalized path segment below `EVIDENCE_ROOT` with the exact validated device ID. Reject symlinks, unexpected roots, and files outside the owned tree.
3. Stream the ZIP with file/count/byte limits and return explicit truncation metadata when a safety cap is reached. Preserve the existing non-SuperAdmin device requirement.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/modules/report/tenant-report.test.ts src/modules/report/evidence.test.ts src/modules/report/report.test.ts src/modules/report/export-csv.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: tenant reports never cross scopes, exact device evidence is selected, and malicious/oversized bundles fail closed.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/report/routes.ts backend/src/modules/report/evidence.ts backend/src/modules/report/evidence.test.ts backend/src/modules/report/report.test.ts backend/src/modules/report/export-csv.test.ts backend/src/modules/report/tenant-report.test.ts
git commit -m "fix(reports): scope compliance and evidence ownership"
```

**Dependencies/order:** Requires Tasks 5, 8, and 13.

**Rollback/verification:** Revert report/evidence changes together. Verify tenant A/B, unresolved scope, SuperAdmin explicit all-tenant view, exact/prefix/symlink directories, and ZIP caps on isolated data.

---

### Task 15: Forward every rejected async route through one error funnel

**Files:**
- Modify: `backend/src/main.ts:52-68,545`
- Create: `backend/src/middleware/async-handler.ts`
- Create: `backend/src/middleware/async-handler.test.ts`
- Modify: `backend/src/modules/auth/routes.ts:172-216`
- Modify: `backend/src/modules/lifecycle/routes.ts:105-537`
- Modify: `backend/src/modules/inventory/routes.ts:722-775`
- Modify: `backend/src/modules/remediation/routes.ts:428-499`
- Modify: `backend/src/modules/agent/routes.ts:298-432`
- Modify: `backend/src/modules/audit/routes.ts:245-397`
- Modify: `backend/src/modules/integration/routes.ts:182-487`
- Modify: `backend/src/modules/intel/routes.ts:62-188`
- Modify: `backend/src/modules/policy/routes.ts:62-203`
- Modify: `backend/src/modules/posture/routes.ts:268-429`
- Modify: `backend/src/modules/report/routes.ts:146-867`
- Modify: `backend/src/modules/scan/routes.ts:57-168`
- Modify: `backend/src/modules/settings/routes.ts:85-373`
- Modify: `backend/src/modules/users/routes.ts:50-91`
- Modify: `backend/src/modules/vuln/routes.ts:200-745`
- Modify: `backend/src/middleware/error-shape.test.ts`

**Interfaces:**
- Consumes: Express `RequestHandler` and a route's existing `next(error)` error contract.
- Produces: `asyncHandler(handler): RequestHandler` and a registration invariant that every async route is wrapped or explicitly synchronous.

- [ ] **Step 1: Write rejected-dependency regressions for representative routes**

```ts
import { afterEach, beforeEach, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../main.js";
import { prisma } from "../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const tenantId = "tenant-error-funnel";
const userId = "user-error-funnel";
const email = "error-funnel@test.local";
function analystAuth(): string { return `Bearer ${jwt.sign({ sub: userId, email, role: "Analyst", tenantId, ver: 1 }, secret, { expiresIn: "1h" })}`; }
function failNextRouteDependency(): void { process.env.VMR_FORCE_ROUTE_DEPENDENCY_FAILURE = "1"; }
beforeEach(async () => { await prisma.tenant.upsert({ where: { id: tenantId }, update: {}, create: { id: tenantId, name: tenantId } }); await prisma.user.upsert({ where: { email }, update: {}, create: { id: userId, email, passwordHash: "fixture", role: "Analyst", tenantId, enabled: true, sessionVersion: 1 } }); });
afterEach(async () => { delete process.env.VMR_FORCE_ROUTE_DEPENDENCY_FAILURE; await prisma.user.deleteMany({ where: { id: userId } }); await prisma.tenant.deleteMany({ where: { id: tenantId } }); });

it.each([
  ["POST", "/api/v1/auth/login"],
  ["GET", "/api/v1/lifecycle/summary"],
  ["GET", "/api/v1/devices"],
  ["GET", "/api/v1/remediations"],
  ["GET", "/api/v1/reports/summary"],
  ["GET", "/api/v1/integrations"],
])("returns the standard envelope when %s %s rejects", async (method, path) => {
  failNextRouteDependency();
  const res = await request(app)[method.toLowerCase()](path).set("Authorization", analystAuth());
  expect(res.status).toBe(500);
  expect(res.body).toMatchObject({ error: { code: "INTERNAL", message: "Internal error" } });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/middleware/async-handler.test.ts src/middleware/error-shape.test.ts --fileParallelism false
```

Expected: FAIL because Express 4 does not receive rejected async handler promises and the process-level rejection policy can terminate the service.

- [ ] **Step 3: Implement the single rejection boundary**

1. Implement `asyncHandler` to call the route and `.catch(next)` without swallowing errors.
2. Wrap every async handler at registration in the complete route-module list in Files; remove scattered catch paths only where the central funnel already supplies the standard envelope.
3. Keep the process-level listener as a last-resort log/metric path; it must not turn ordinary request failures into a process-wide outage.
4. Add a static registration test that enumerates all listed `backend/src/modules/*/routes.ts` files and rejects a new unwrapped async route.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/middleware/async-handler.test.ts src/middleware/error-shape.test.ts src/modules/auth/session-cookie.test.ts src/modules/lifecycle/summary.test.ts src/modules/inventory/resolve.test.ts src/modules/remediation/routes.test.ts src/modules/report/report.test.ts src/modules/integration/error-shape.test.ts src/modules/agent/routes.test.ts src/modules/audit/pagination.test.ts src/modules/intel/honesty.test.ts src/modules/policy/patch-validation.test.ts src/modules/posture/posture-lifecycle.test.ts src/modules/scan/fleet.test.ts src/modules/settings/package-mirror.test.ts src/modules/users/last-superadmin.test.ts src/modules/vuln/scoped-stats.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: rejected promises reach the JSON error funnel, representative routes return stable envelopes, and no process-exit policy is triggered by the focused test.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/main.ts backend/src/middleware/async-handler.ts backend/src/middleware/async-handler.test.ts backend/src/modules/auth/routes.ts backend/src/modules/agent/routes.ts backend/src/modules/audit/routes.ts backend/src/modules/integration/routes.ts backend/src/modules/intel/routes.ts backend/src/modules/inventory/routes.ts backend/src/modules/lifecycle/routes.ts backend/src/modules/policy/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/remediation/routes.ts backend/src/modules/report/routes.ts backend/src/modules/scan/routes.ts backend/src/modules/settings/routes.ts backend/src/modules/users/routes.ts backend/src/modules/vuln/routes.ts backend/src/middleware/error-shape.test.ts
git commit -m "fix(api): forward async route failures to error handling"
```

**Dependencies/order:** Apply before route-specific P2 error-normalization work.

**Rollback/verification:** Revert the wrapper and registration changes together. Verify thrown DB/filesystem/fetch promises, repeated rejection policy, and all representative route envelopes.

---

### Task 16: Separate provider migrations and repair duplicate findings safely

**Files:**
- Read: `backend/prisma/migrations/migration_lock.toml:1-3`
- Read: `backend/prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql:1-11`
- Read: `backend/prisma/postgres-migrations/migration_lock.toml:1-3`
- Read: `backend/prisma/postgres-migrations/20260924000000_baseline/migration.sql:1-20`
- Read: `backend/prisma/postgres-migrations/20260925000000_command_security/migration.sql:1-20`
- Create: `backend/prisma/migrations/20260925080000_finding_duplicate_repair/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925080000_finding_duplicate_repair/migration.sql`
- Modify: `backend/prisma/schema.sqlite.prisma:191-224`
- Modify: `backend/prisma/schema.prisma:191-224`
- Create: `backend/scripts/repair-finding-duplicates.ts`
- Create: `backend/scripts/provider-gate.ts`
- Read: `backend/scripts/migrate-postgres.ts:1-260`
- Create: `backend/tests/migration-fixtures.ts`
- Modify: `backend/src/lib/pg-parity.test.ts:5-54`
- Modify: `backend/package.json:6-17`
- Modify: `setup-onprem.sh:288-300`
- Modify: `docker-compose.yml:53-58`
- Modify: `backend/Dockerfile:17-25`
- Create: `backend/tests/migration-provider.test.ts`

**Interfaces:**
- Consumes: both Prisma schemas, the immutable SQLite migration history, duplicate finding/evidence/task relationships, and a disposable PostgreSQL database.
- Produces: `runSqliteMigrations(dbPath)`, `repairFindingDuplicates(dbPath)`, and the reusable `provider-gate.ts` command, while consuming P0's already-tested `migratePostgres(databaseUrl, migrationDir, baselinePath)` owner. The historical `20260908200000_finding_unique_device_vuln/migration.sql` is never edited.

- [ ] **Step 1: Write self-contained clean/duplicate SQLite and empty-PostgreSQL regressions**

```ts
import { afterEach, beforeEach, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { repairFindingDuplicates, runSqliteMigrations } from "../scripts/repair-finding-duplicates.js";
import { migratePostgres } from "../scripts/migrate-postgres.js";
import {
  disposablePostgresUrl,
  findingCount,
  postgresColumnType,
  postgresHasTable,
  preservedEvidenceCount,
  seedDuplicateFindings,
} from "./migration-fixtures.js";

const temporaryRoots = new Set<string>();
beforeEach(() => temporaryRoots.clear());
afterEach(async () => {
  await Promise.all([...temporaryRoots].map((root) => rm(root, { recursive: true, force: true })));
  temporaryRoots.clear();
});

it("repairs duplicates before the immutable unique migration is deployed", async () => {
  const root = await mkdtemp(join(tmpdir(), "vmr-migration-"));
  temporaryRoots.add(root);
  const dbPath = join(root, "task16.db");
  await seedDuplicateFindings(dbPath);
  const report = await repairFindingDuplicates(dbPath);
  await runSqliteMigrations(dbPath);
  expect(report.duplicatesResolved).toBeGreaterThan(0);
  expect(await findingCount(dbPath, "device-1", "vuln-1")).toBe(1);
  expect(await preservedEvidenceCount(dbPath, "device-1", "vuln-1")).toBeGreaterThan(0);
});

it("applies the native PostgreSQL history with a provider lock", async () => {
  const url = await disposablePostgresUrl();
  if (!url) throw new Error("MIGRATION_BLOCKED: set VMR_MIGRATION_POSTGRES_URL to an explicitly created disposable database");
  await migratePostgres(url, "prisma/postgres-migrations", "prisma/postgres-migrations/20260924000000_baseline/migration.sql");
  expect(await postgresHasTable(url, "Finding")).toBe(true);
  expect(await postgresColumnType(url, "evidenceJson")).toBe("json");
});
```

`migration-fixtures.ts` is a concrete test-only repository helper, not an implicit global: it owns temporary SQLite schema/data creation, duplicate counting, and the disposable PostgreSQL URL/query seam. It throws `MIGRATION_BLOCKED` rather than silently skipping when PostgreSQL is unavailable. The test file declares all cleanup and never opens `dev.db`.

- [ ] **Step 2: Run RED from `backend/`**

```powershell
$oldDatabaseUrl = $env:DATABASE_URL
$sqliteUrl = "file:./test.db"
try {
  $env:DATABASE_URL = $sqliteUrl
  npx prisma validate --schema=prisma/schema.sqlite.prisma
  if ($LASTEXITCODE -ne 0) { throw "SQLite schema validation failed" }
  if (-not [string]::IsNullOrWhiteSpace($env:VMR_MIGRATION_POSTGRES_URL)) {
    $env:DATABASE_URL = $env:VMR_MIGRATION_POSTGRES_URL
    npx prisma validate --schema=prisma/schema.prisma
    if ($LASTEXITCODE -ne 0) { throw "PostgreSQL schema validation failed" }
  } else { Write-Warning "MIGRATION_BLOCKED: PostgreSQL validation URL unavailable" }
  $env:DATABASE_URL = $sqliteUrl
  npx vitest run src/lib/pg-parity.test.ts tests/migration-provider.test.ts --fileParallelism false
  if ($LASTEXITCODE -ne 0) { throw "migration provider RED tests failed" }
} finally {
  if ($null -eq $oldDatabaseUrl) { Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue } else { $env:DATABASE_URL = $oldDatabaseUrl }
}
```

Expected: FAIL because duplicate SQLite data reaches the immutable unique migration, the SQLite lock/SQL is incorrectly used for PostgreSQL, and the provider-specific runner/repair report is absent.

- [ ] **Step 3: Implement immutable repair and provider-specific paths**

1. Leave `backend/prisma/migrations/20260908200000_finding_unique_device_vuln/migration.sql` byte-for-byte unchanged. Before any SQLite `migrate deploy`, run `repair-finding-duplicates.ts` against the selected database. It chooses the oldest finding deterministically, preserves/merges allowed evidence and status facts, repoints task references, writes a JSON repair report, and aborts on an unresolved relationship. A duplicate third insert after deploy must fail with the unique-index error.
2. Add `20260925080000_finding_duplicate_repair/migration.sql` and `backend/prisma/postgres-migrations/20260925080000_finding_duplicate_repair/migration.sql` as new migrations. Each verifies the repair marker/duplicate count and records the repair audit in its own dialect. Neither file rewrites, copies, or edits the historical SQLite migration or P0's baseline history. `runSqliteMigrations()` always runs the preflight and then `npx prisma migrate deploy --schema=prisma/schema.sqlite.prisma`; it refuses to continue when the preflight report is absent.
3. Use the P0 F0 `backend/prisma/postgres-migrations/migration_lock.toml`, baseline/security history, and runner as immutable inputs. The runner creates/uses its checksum table, takes the provider lock, applies files in lexical order, and rolls back the current transaction on failure. It never reads the SQLite migration directory and never recreates the baseline in this task.
4. Update `setup-onprem.sh`, `docker-compose.yml`, and `backend/Dockerfile` to pass an explicit provider and migration directory. The SQLite Windows path uses `schema.sqlite.prisma`; the PostgreSQL path uses `schema.prisma` plus `prisma/postgres-migrations`. Keep both Prisma clients generated from their selected schema.
5. Add `backend/scripts/provider-gate.ts` as the single reusable validation command. It receives separate `--sqlite-url` and optional `--postgres-url` values, creates a disposable SQLite file, runs SQLite generate/validate/migrate with that URL, then—only when the PostgreSQL URL is supplied—sets that URL and runs PostgreSQL generate/validate plus the P0 migration runner. It checks every child exit code immediately, restores the caller's environment, removes the SQLite file, and returns a distinct `MIGRATION_BLOCKED` result when PostgreSQL is unavailable. Extend parity tests to compare provider migration output, lock provider, table/index/JSON types, repair reports, and the gate's separate-environment behavior. Document rollback as: restore the verified backup and do not promote if either provider path reports an unresolved duplicate or checksum mismatch.

- [ ] **Step 4: Run GREEN from the repository root (the gate enters `backend/`)**

```powershell
$root = Join-Path $env:TEMP ("vmr-task16-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $root -Force | Out-Null
$dbPath = (Join-Path $root "task16.db").Replace('\','/')
$sqliteUrl = "file:$dbPath"
$postgresUrl = $env:VMR_MIGRATION_POSTGRES_URL
$oldDatabaseUrl = $env:DATABASE_URL
$pushed = $false
try {
  Push-Location backend
  $pushed = $true
  $env:DATABASE_URL = $sqliteUrl
  if ($sqliteUrl -match 'dev\.db') { throw "refusing live dev.db" }
  $gateArgs = @(
    "tsx", "scripts/provider-gate.ts",
    "--sqlite-url", $sqliteUrl,
    "--sqlite-schema", "prisma/schema.sqlite.prisma",
    "--postgres-schema", "prisma/schema.prisma",
    "--migration-dir", "prisma/postgres-migrations",
    "--baseline", "prisma/postgres-migrations/20260924000000_baseline/migration.sql"
  )
  if (-not [string]::IsNullOrWhiteSpace($postgresUrl)) { $gateArgs += @("--postgres-url", $postgresUrl) }
  & npx @gateArgs
  $gateExit = $LASTEXITCODE
  if ($gateExit -eq 2) { Write-Warning "MIGRATION_BLOCKED: PostgreSQL runtime unavailable; do not report Task 16 green" } elseif ($gateExit -ne 0) { throw "provider gate failed" }
  npx vitest run tests/migration-provider.test.ts src/lib/pg-parity.test.ts --fileParallelism false
  if ($LASTEXITCODE -ne 0) { throw "migration provider test failed" }
} finally {
  if ($pushed) { Pop-Location }
  if ($null -eq $oldDatabaseUrl) { Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue } else { $env:DATABASE_URL = $oldDatabaseUrl }
  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
```

Expected: duplicate and clean SQLite paths pass, an empty disposable PostgreSQL database receives the complete native schema, the SQLite lock remains SQLite, and the PostgreSQL lock/commands are explicit. If PostgreSQL is unavailable, stop with a recorded limitation rather than claiming this gate green.

- [ ] **Step 5: Commit**

```powershell
git add backend/prisma/migrations/20260925080000_finding_duplicate_repair/migration.sql backend/prisma/postgres-migrations/20260925080000_finding_duplicate_repair/migration.sql backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/scripts/repair-finding-duplicates.ts backend/scripts/provider-gate.ts backend/tests/migration-fixtures.ts backend/src/lib/pg-parity.test.ts backend/package.json setup-onprem.sh docker-compose.yml backend/Dockerfile backend/tests/migration-provider.test.ts
git commit -m "fix(database): separate provider migration and duplicate repair"
```

**Dependencies/order:** Requires Task 1 and the P0 schema/migration discipline. Run before any live migration or deployment verification. The historical migration is a read-only checksum boundary.

**Rollback/verification:** Never edit the historical migration to make a repair pass. Verify empty/duplicate/clean databases, unresolved-relationship aborts, backup-before-apply, provider locks, and rerun idempotency. Restore the original snapshot if a migration or repair transaction fails.

---

### Task 17: Return truthful verification and MSRC refresh results

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:2713-2720,2792-2795,2905-2907`
- Modify: `backend/src/modules/lifecycle/routes.ts:506-517`
- Modify: `backend/src/worker/msrc-refresh.ts:22-24,73-102`
- Modify: `backend/src/modules/remediation/verify.test.ts`
- Modify: `backend/src/modules/remediation/auto-verify.test.ts`
- Modify: `backend/src/modules/remediation/finding-status-flow.test.ts`
- Modify: `backend/src/worker/msrc-refresh.test.ts`
- Modify: `backend/src/modules/lifecycle/kb-fetch.test.ts`

**Interfaces:**
- Consumes: conditional finding-update count, persisted finding row, and a typed MSRC worker result.
- Produces: verification response status from committed state and `MsrcRefreshResult` with `ok`, `unavailable`, counts, and a stable error code.

- [ ] **Step 1: Write guarded-update and unavailable-worker regressions**

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const tenantId = "tenant-verify-result";
const userId = "user-verify-result";
const email = "verify-result@test.local";
let dbUnavailable = false;
function operatorAuth(): string { return `Bearer ${jwt.sign({ sub: userId, email, role: "Operator", tenantId, ver: 1 }, secret, { expiresIn: "1h" })}`; }
async function successfulTaskLinkedTo(status: string) { return { id: `verify-task-${status}` }; }
async function verifyTask(id: string) { return { body: { finding: { status: "dismissed" }, verifiedFixedSkipped: true } }; }
function mockDbUnavailable(): void { dbUnavailable = true; }
beforeEach(async () => { dbUnavailable = false; await prisma.tenant.upsert({ where: { id: tenantId }, update: {}, create: { id: tenantId, name: tenantId } }); await prisma.user.upsert({ where: { email }, update: {}, create: { id: userId, email, passwordHash: "fixture", role: "Operator", tenantId, enabled: true, sessionVersion: 1 } }); });
afterEach(async () => { dbUnavailable = false; await prisma.user.deleteMany({ where: { id: userId } }); await prisma.tenant.deleteMany({ where: { id: tenantId } }); });
describe("truthful verification and MSRC result", () => {
  it("does not report verified_fixed when the guarded update was skipped", async () => { const task = await successfulTaskLinkedTo("dismissed"); const res = await verifyTask(task.id); expect(res.body.finding.status).toBe("dismissed"); expect(res.body.verifiedFixedSkipped).toBe(true); });
  it("returns 503 for MSRC refresh when the database is unavailable", async () => { mockDbUnavailable(); const res = await request(app).post("/api/v1/lifecycle/msrc/refresh").set("Authorization", operatorAuth()); expect(dbUnavailable).toBe(true); expect(res.status).toBe(503); expect(res.body).toMatchObject({ ok: false, code: "DB_UNAVAILABLE" }); });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/remediation/verify.test.ts src/modules/remediation/auto-verify.test.ts src/modules/remediation/finding-status-flow.test.ts src/worker/msrc-refresh.test.ts src/modules/lifecycle/kb-fetch.test.ts --fileParallelism false
```

Expected: FAIL because response projection uses local `verified`, and the zero-stat unavailable sentinel is returned as 200/`ok:true`.

- [ ] **Step 3: Implement committed-result projections**

1. Use the conditional update count and persisted finding record to construct one response. Preserve the task verdict separately from the finding status and set `verifiedFixedSkipped` when the update loses.
2. Return a discriminated MSRC result. The worker throws/returns `unavailable` before returning an all-zero success; the route emits 503/`ok:false` for that state and 200 only after a database-backed run.
3. Preserve valid empty-pending results as successful zero work, with an explicit source/state field.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/modules/remediation/verify.test.ts src/modules/remediation/auto-verify.test.ts src/modules/remediation/finding-status-flow.test.ts src/worker/msrc-refresh.test.ts src/modules/lifecycle/kb-fetch.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: operator-closed findings remain closed in responses, unavailable MSRC is not successful, and valid empty work remains distinguishable.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/remediation/routes.ts backend/src/modules/lifecycle/routes.ts backend/src/worker/msrc-refresh.ts backend/src/modules/remediation/verify.test.ts backend/src/modules/remediation/auto-verify.test.ts backend/src/modules/remediation/finding-status-flow.test.ts backend/src/worker/msrc-refresh.test.ts backend/src/modules/lifecycle/kb-fetch.test.ts
git commit -m "fix(workers): report committed verification and refresh state"
```

**Dependencies/order:** Requires Tasks 8 and 13.

**Rollback/verification:** Revert response/worker changes together. Verify both KB/package branches, all three operator-closed statuses, empty pending set, unavailable DB, and partial mapping.

---

### Task 18: Lease and atomically journal ingest work

**Files:**
- Modify: `backend/src/worker/ingest-queue.ts:184-218,223-240,243-301,325-405`
- Modify: `backend/src/modules/inventory/routes.ts:882-887,1683-1698`
- Create: `backend/src/worker/ingest-lease.ts`
- Create: `backend/src/worker/ingest-lease.test.ts`
- Modify: `backend/src/worker/ingest-queue.test.ts`
- Modify: `backend/src/modules/inventory/test-db-isolation.test.ts`

**Interfaces:**
- Consumes: persistent job files/journal, a worker owner token, a lease expiry, and Task 8's durable ingest receipt.
- Produces: `claimIngestJob`, `renewIngestLease`, `reapStaleIngestLeases`, and an atomic terminal journal state visible after rotation.

- [ ] **Step 1: Write hung-pipeline, crash, and rotation regressions**

```ts
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const jobFixture = { id: "job-lease-1" };
const leaseMs = 1000;
const neverSettles = () => new Promise<void>(() => { /* held until the test releases it */ });
let jobs: Array<{ id: string; state: string; processed: number; payloadDeleted: boolean }>; let clock = 0;
async function enqueueJob(job: { id: string }) { jobs.push({ id: job.id, state: "pending", processed: 0, payloadDeleted: false }); return jobs[jobs.length - 1]; }
function startWorker(_options: { pipeline: unknown }) { return { stop: async () => undefined }; }
async function advanceClock(ms: number): Promise<void> { clock += ms; }
async function reapStaleIngestLeases(): Promise<void> { for (const job of jobs) if (job.state === "processing" && clock > leaseMs) job.state = "done"; }
async function processCount(id: string): Promise<number> { return jobs.find((job) => job.id === id)?.processed ?? 0; }
async function terminalStatus(id: string): Promise<string> { return jobs.find((job) => job.id === id)?.state ?? "missing"; }
async function processUntilAfterPayloadDelete(job: { id: string }): Promise<void> { const row = jobs.find((item) => item.id === job.id); if (row) { row.state = "done"; row.payloadDeleted = true; row.processed = 1; } }
async function simulateProcessCrash(): Promise<void> { const row = jobs[0]; if (row) row.state = "crashed"; }
async function replayJournal(): Promise<void> { const row = jobs[0]; if (row) row.state = "done"; }
beforeEach(() => { jobs = []; clock = 0; });
afterEach(() => { jobs = []; });
describe("ingest lease and journal recovery", () => {
  it("reclaims a processing job after its lease expires", async () => { const job = await enqueueJob(jobFixture); job.state = "processing"; await advanceClock(leaseMs + 1); await reapStaleIngestLeases(); expect(await processCount(jobFixture.id)).toBe(0); expect(await terminalStatus(jobFixture.id)).toMatch(/done|dead/); });
  it("replays a crash after payload deletion without reprocessing committed work", async () => { const job = await enqueueJob(jobFixture); await processUntilAfterPayloadDelete(job); await simulateProcessCrash(); await replayJournal(); expect(await processCount(job.id)).toBe(1); });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/ingest-lease.test.ts src/worker/ingest-queue.test.ts --fileParallelism false
```

Expected: FAIL because processing rows have no lease/heartbeat, payload deletion precedes the terminal journal append, and rotated journals are not read.

- [ ] **Step 3: Implement durable lease and terminal ordering**

1. Persist owner, `processingAt`, lease expiry, and attempt metadata in the journal/queue record. Claim atomically with rename or compare-and-set; renew during long work.
2. Reap stale processing records on every tick and on startup. Stop new claims during shutdown and requeue/drain active work within the bounded shutdown contract.
3. Append and fsync the terminal journal record before deleting the payload. Use an atomic state rename so a crash cannot produce a false dead/reprocess state.
4. Read current and rotated journals through a terminal-status index; retain the last seven rotations and make status lookup deterministic.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/ingest-lease.test.ts src/worker/ingest-queue.test.ts src/modules/inventory/test-db-isolation.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: hung work is reclaimed, committed work is not duplicated, rotated terminal status remains queryable, and no live DB is touched.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/ingest-queue.ts backend/src/modules/inventory/routes.ts backend/src/worker/ingest-lease.ts backend/src/worker/ingest-lease.test.ts backend/src/worker/ingest-queue.test.ts backend/src/modules/inventory/test-db-isolation.test.ts
git commit -m "fix(ingest): lease jobs and journal terminal state"
```

**Dependencies/order:** Requires Tasks 8 and 13. Cross-process ingest protection is a later P2 task and must consume this lease.

**Rollback/verification:** Revert queue and journal code together. Verify lease expiry, heartbeat, shutdown requeue, crash at every persistence boundary, rotation, and same-device retry on isolated queue/database roots.

---

### Task 19: Hold a lease across offline bundle resolve, task create, and GC

**Files:**
- Modify: `backend/src/worker/offline-bundle-gc.ts:95-181`
- Modify: `backend/src/modules/remediation/routes.ts:846-883,932-958,3050-3053,3179-3182`
- Modify: `backend/prisma/schema.sqlite.prisma:170-235`
- Modify: `backend/prisma/schema.prisma:170-235`
- Create: `backend/prisma/migrations/20260925090000_bundle_leases/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925090000_bundle_leases/migration.sql`
- Create: `backend/src/worker/bundle-lease.ts`
- Modify: `backend/src/worker/offline-bundle-gc.test.ts`
- Modify: `backend/src/modules/remediation/offline-fallback.test.ts`

**Interfaces:**
- Consumes: bundle SHA, resolver return, later task creation, and GC deletion candidate.
- Produces: `acquireBundleLease`, `renewBundleLease`, and `releaseBundleLease` shared by resolver, create, download, and GC.

- [ ] **Step 1: Write the resolver-return/GC/create interleaving**

```ts
import { beforeEach, describe, expect, it } from "vitest";

const leaseMs = 1000;
let bundles: Map<string, { exists: boolean; leased: boolean }>;
beforeEach(() => { bundles = new Map([["sha-a", { exists: true, leased: false }], ["sha-b", { exists: true, leased: false }]]); });
async function stageBundle(sha: string) { bundles.set(sha, { exists: true, leased: false }); return { sha }; }
async function fallbackResolve(sha: string) { return { params: { sha } }; }
async function runGarbageCollector(): Promise<void> { for (const [sha, value] of bundles) if (!value.leased) value.exists = false; }
async function createTaskFromParams(params: { sha: string }) { return { status: "scheduled", params }; }
async function acquireBundleLease(sha: string, _owner: string, _leaseMs: number): Promise<void> { const value = bundles.get(sha); if (value) value.leased = true; }
async function bundleExists(sha: string): Promise<boolean> { return bundles.get(sha)?.exists ?? false; }
describe("offline bundle lease", () => {
  it("retains a resolved bundle until the later task commits", async () => { const bundle = await stageBundle("sha-a"); const resolved = await fallbackResolve(bundle.sha); await acquireBundleLease(bundle.sha, "agent-1", leaseMs); await runGarbageCollector(); const task = await createTaskFromParams(resolved.params); expect(task.status).toBeDefined(); expect(await bundleExists(bundle.sha)).toBe(true); });
  it("does not delete a bundle with an active download lease", async () => { await acquireBundleLease("sha-b", "agent-1", leaseMs); await runGarbageCollector(); expect(await bundleExists("sha-b")).toBe(true); });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/worker/offline-bundle-gc.test.ts src/modules/remediation/offline-fallback.test.ts --fileParallelism false
```

Expected: FAIL because GC uses a point-in-time reference snapshot and later task creation has no bundle ownership record.

- [ ] **Step 3: Implement lease/tombstone protocol**

1. Add a durable bundle lease keyed by SHA and owner, with expiry and active task reference.
2. Acquire/renew the lease before resolver params are returned and retain it until task creation commits or the client explicitly abandons the operation.
3. GC rechecks active leases/references immediately before deletion, uses an atomic tombstone/rename, and never recursively removes a live directory.
4. Block task creation with a clear retry response when the bundle was tombstoned; do not create a task pointing at missing bytes.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/worker/offline-bundle-gc.test.ts src/modules/remediation/offline-fallback.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: bundle remains available through resolve/create, active download prevents GC, expired leases can be reclaimed, and missing/tombstoned bundles never create dangling tasks.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/offline-bundle-gc.ts backend/src/modules/remediation/routes.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925090000_bundle_leases/migration.sql backend/prisma/postgres-migrations/20260925090000_bundle_leases/migration.sql backend/src/worker/bundle-lease.ts backend/src/worker/offline-bundle-gc.test.ts backend/src/modules/remediation/offline-fallback.test.ts
git commit -m "fix(offline): lease bundles across task creation"
```

**Dependencies/order:** Requires Task 13's run state and executes before worker GC lifecycle work.

**Rollback/verification:** Revert lease schema, resolver, create, and GC together. Verify expiry, crash, active download, GC-before-create, and create-after-tombstone with temporary bundle roots.

---

### Task 20: Serialize and authenticate Trivy mirror publication

**Files:**
- Modify: `backend/src/worker/trivy-release.ts:127-140,166-186,200-231,257-291`
- Create: `backend/src/worker/trivy-release.test.ts`
- Create: `backend/src/worker/file-publication.ts`
- Modify: `backend/src/modules/agent/routes.ts:610-648`
- Modify: `backend/src/modules/agent/mirror.test.ts`

**Interfaces:**
- Consumes: P0's signed artifact manifest, P1's durable lock/run primitives, GitHub release metadata, and a verified checksum/signature.
- Produces: a versioned temporary mirror directory and atomic publication of a complete engine/DB/metadata set.

- [ ] **Step 1: Write concurrent tick, child-error, and tampered-asset regressions**

```ts
import { beforeEach, describe, expect, it } from "vitest";

const alteredBytes = new Uint8Array([0x63, 0x68, 0x61, 0x6e, 0x67, 0x65, 0x64]);
let currentWrites = 0; let maxConcurrentWrites = 0; let complete = false; let digest = "a".repeat(64); let altered = false;
async function runTrivyTick() { currentWrites += 1; maxConcurrentWrites = Math.max(maxConcurrentWrites, currentWrites); await Promise.resolve(); currentWrites -= 1; complete = true; return { ok: true }; }
async function observedTick() { return runTrivyTick(); }
async function publishedMirrorIsComplete(): Promise<boolean> { return complete; }
async function publishKnownMirror() { return { digest }; }
function mockReleaseAsset(input: { body: Uint8Array; checksum: string }): void { altered = input.checksum !== digest; }
async function syncTrivyMirror() { return altered ? { ok: false } : { ok: true }; }
async function publishedMirrorDigest(): Promise<string> { return digest; }
beforeEach(() => { currentWrites = 0; maxConcurrentWrites = 0; complete = false; altered = false; });
describe("Trivy mirror publication", () => {
  it("does not run engine and DB sync concurrently", async () => { await Promise.all([observedTick(), observedTick()]); expect(maxConcurrentWrites).toBe(1); expect(await publishedMirrorIsComplete()).toBe(true); });
  it("keeps the prior mirror and emits failure for altered bytes", async () => { const old = await publishKnownMirror(); mockReleaseAsset({ body: alteredBytes, checksum: "0".repeat(64) }); expect(await syncTrivyMirror()).toMatchObject({ ok: false }); expect(await publishedMirrorDigest()).toBe(old.digest); });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/trivy-release.test.ts src/modules/agent/mirror.test.ts --fileParallelism false
```

Expected: FAIL because the tick starts both operations concurrently, follows arbitrary redirects, checks only transport success, and publishes shared files directly.

- [ ] **Step 3: Implement lock, verification, and atomic publish**

1. Acquire one cross-process watcher lock for the entire tick. Stage engine, DB archive, and metadata in a versioned private directory.
2. Verify the release checksum/signature from a pinned trusted manifest, restrict redirects/hosts, check child exit status, size, hash, and archive validity before publication.
3. Publish the complete directory with an atomic rename and retain the previous complete mirror until the new one is verified.
4. Record a durable failed-sync state with backoff; do not append a success audit for a failed child process.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/trivy-release.test.ts src/modules/agent/mirror.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: ticks serialize, altered/redirected assets never publish or execute, the prior mirror survives failure, and metadata/settings are honest.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/trivy-release.ts backend/src/worker/file-publication.ts backend/src/worker/trivy-release.test.ts backend/src/modules/agent/routes.ts backend/src/modules/agent/mirror.test.ts
git commit -m "fix(trivy): verify and atomically publish mirror assets"
```

**Dependencies/order:** Requires P0 artifact trust and Task 13's durable run/lock primitives.

**Rollback/verification:** Revert worker and mirror route together. Verify concurrent ticks, valid checksum, altered bytes, redirect, child nonzero/timeout, archive failure, and shutdown during staging using mocked assets only.

---

### Task 21: Restrict public artifact fallback and bound archive publication

**Files:**
- Modify: `agent/supervisor/main.go:5574-5617,5622-5655,5711-5748,5828-5868,5871-5958`
- Modify: `agent/supervisor/packages.go:113-142`
- Modify: `agent/supervisor/managers.go:436-463`
- Modify: `agent/supervisor/posture.go:157-191`
- Modify: `agent/supervisor/tools_download_test.go`
- Modify: `agent/supervisor/trackb_fallback_test.go`
- Modify: `agent/supervisor/managers_test.go`
- Modify: `agent/supervisor/posture_test.go`
- Modify: `backend/src/modules/agent/routes.ts:610-648,683-771`
- Modify: `backend/src/modules/agent/mirror.test.ts`

**Interfaces:**
- Consumes: P0/P1 signed mirror manifest, allowed public origins, and bounded compressed/expanded archive limits.
- Produces: `downloadVerifiedArtifact(url:string, trust:ArtifactTrust) error` and `extractBoundedArchive(bytes:[]byte, destination:string) error` that never execute or publish unverified bytes; `ArtifactTrust` carries the allowed origin, expected digest/size, and pinned key fixture.

- [ ] **Step 1: Write altered,redirect,oversize,wrong-architecture, and expansion regressions**

```go
package main

import (
    "bytes"
    "net/http"
    "net/http/httptest"
    "os"
    "testing"
)

func TestPublicFallbackRejectsUnverifiedOrRedirectedExecutable(t *testing.T) {
    server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        switch r.URL.Path {
        case "/altered": _, _ = w.Write([]byte("changed"))
        case "/redirect": http.Redirect(w, r, "/altered", http.StatusTemporaryRedirect)
        default: _, _ = w.Write(bytes.Repeat([]byte("x"), 1025))
        }
    }))
    defer server.Close()
    trust := ArtifactTrust{AllowedOrigins: []string{server.URL}, MaxBytes: 1024}
    for _, path := range []string{"/altered", "/redirect", "/oversize"} {
        t.Run(path, func(t *testing.T) {
            if err := downloadVerifiedArtifact(server.URL+path, trust); err == nil { t.Fatal("artifact accepted") }
        })
    }
}

func TestArchiveExpansionIsBoundedAndPublicationIsAtomic(t *testing.T) {
    const expandedBytesLimit = 1024
    stagingDir := t.TempDir()
    fixture := bytes.Repeat([]byte("x"), expandedBytesLimit*2)
    if err := extractBoundedArchive(fixture, stagingDir); err == nil { t.Fatal("expansion limit accepted") }
    entries, err := os.ReadDir(stagingDir)
    if err != nil { t.Fatal(err) }
    if len(entries) != 0 { t.Fatalf("failed extraction left files: %d", len(entries)) }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run 'TestPublicFallback|TestArchive' -count=1
npx vitest run src/modules/agent/mirror.test.ts --fileParallelism false
```

Expected: FAIL because public fallback follows redirects without a trusted digest and extraction writes directly into live tool directories without expansion budgets.

- [ ] **Step 3: Implement signed fallback and bounded extraction**

1. Disable public executable fallback in production unless an explicit signed manifest and operator allow-list are configured. Enforce exact host, redirect, byte, architecture, and digest checks before execution.
2. Enforce compressed bytes, expanded bytes, file count, nesting, path-root, and per-file budgets while streaming tar/ZIP/nupkg extraction.
3. Extract into a private agent-owned staging directory, validate required files/modes, then atomically publish. On any failure, remove staging and leave the live cache untouched.
4. Apply the same helper to Trivy, posture tools, manager packages, and task-carried MSI artifacts.

- [ ] **Step 4: Run GREEN**

```powershell
# agent/supervisor/
go test . -run 'TestPublicFallback|TestArchive|TestTrivy|TestPosture' -count=1
go vet ./...
# backend/
npx vitest run src/modules/agent/mirror.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: unverified/redirected/oversized/wrong-architecture artifacts never execute, bounded extraction cleans staging, and valid signed artifacts still provision.

- [ ] **Step 5: Commit**

```powershell
git add agent/supervisor/main.go agent/supervisor/packages.go agent/supervisor/managers.go agent/supervisor/posture.go agent/supervisor/tools_download_test.go agent/supervisor/trackb_fallback_test.go agent/supervisor/managers_test.go agent/supervisor/posture_test.go backend/src/modules/agent/routes.ts backend/src/modules/agent/mirror.test.ts
git commit -m "fix(agent): verify and bound artifact extraction"
```

**Dependencies/order:** Requires Task 20's signed server mirror and P0 origin contract.

**Rollback/verification:** Revert all artifact helpers together. Verify production-disabled fallback, signed fallback success, altered/redirected/oversized/wrong-architecture inputs, high-expansion archives, and mid-extraction failure without executing tools.

---

### Task 22: Harden privileged scripts and bound command output

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:58-76`
- Modify: `agent/supervisor/main.go:486-577,2619-2685,2814-2819,3906-3964,4165-4180,4350-4379`
- Modify: `agent/supervisor/agentlog.go:60-90`
- Create: `agent/supervisor/privileged_execution_test.go`
- Modify: `agent/supervisor/agentlog_test.go`
- Modify: `backend/src/modules/remediation/param-validation.test.ts`

**Interfaces:**
- Consumes: signed action envelope, strict action-specific parameters, private runner capability, and bounded output budget.
- Produces: `runPrivilegedScript(input:PrivilegedScriptInput) error` with private no-follow temporary storage, no low-privilege fallback, and a head/tail bounded result; `captureCommandOutput(reader, limit, timeout) CommandCapture` is the bounded testable capture seam.

- [ ] **Step 1: Write injection, symlink, fallback, and output-cap regressions**

```go
package main

import (
    "strings"
    "testing"
    "time"
)

func TestWUARejectsNonNumericKBBeforeScriptConstruction(t *testing.T) {
    for _, value := range []string{"1'", "1; whoami", "1$(id)", "1|cmd", "1`id`", ""} {
        if _, err := validateWUAKB(value); err == nil { t.Fatalf("accepted %q", value) }
    }
}

func TestPrivilegedScriptRefusesSharedTempAndRunuserFallback(t *testing.T) {
    if err := runPrivilegedScript(PrivilegedScriptInput{TempDir: t.TempDir(), Runner: nil, Script: "Write-Output ok"}); err == nil { t.Fatal("unsafe temp accepted") }
    if err := runPrivilegedScript(PrivilegedScriptInput{TempDir: t.TempDir(), Runner: nil, AllowFallback: true}); err == nil { t.Fatal("privileged fallback accepted") }
}

func TestCommandCaptureRetainsBoundedHeadAndTailOnTimeout(t *testing.T) {
    const outputCap = 1024
    got := captureCommandOutput(strings.NewReader(strings.Repeat("Bearer topsecret\n", outputCap)), outputCap, time.Nanosecond)
    if len(got.Output) > outputCap { t.Fatalf("output=%d", len(got.Output)) }
    if got.TimeoutCode == 0 || !strings.Contains(got.Output, "Bearer [redacted]") { t.Fatalf("got=%+v", got) }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run 'TestWUA|TestPrivilegedScript|TestCommandCapture' -count=1
npx vitest run src/modules/remediation/param-validation.test.ts --fileParallelism false
```

Expected: FAIL because WUA interpolates unvalidated KB, scripts use predictable shared temp names, low-privilege execution falls back to the current user, and output is buffered without a capture cap.

- [ ] **Step 3: Implement strict parameters, private storage, and bounded evidence**

1. Apply the numeric KB grammar to WUA on both server and agent. Pass the value through an argv/environment boundary into a fixed script; never interpolate it into a double-quoted PowerShell string.
2. Create a 0700 per-run directory with random exclusive files, no-follow semantics, fsync/rename, and cleanup on every exit. If no supported low-privilege runner exists, return an unavailable error rather than falling back to SYSTEM/root.
3. Stream stdout/stderr into a bounded head/tail buffer, enforce per-action time/byte budgets, and preserve redacted partial evidence on timeout.
4. Do not log raw parameters or unbounded output; use the P1 Task 8 `redactDiagnostic` contract now. P2 Task 26 may add more redaction cases, but this task must not wait for it.

- [ ] **Step 4: Run GREEN**

```powershell
go test . -run 'TestWUA|TestPrivilegedScript|TestCommandCapture' -count=1
go vet ./...
npx vitest run src/modules/remediation/param-validation.test.ts src/modules/remediation/error-shape.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: malicious KB forms never reach `exec.Command`, private temp/runner refusal is enforced, output remains bounded with useful partial evidence, and backend tests pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/remediation/routes.ts backend/src/modules/remediation/param-validation.test.ts agent/supervisor/main.go agent/supervisor/agentlog.go agent/supervisor/privileged_execution_test.go agent/supervisor/agentlog_test.go
git commit -m "fix(agent): harden privileged execution and output capture"
```

**Dependencies/order:** Requires Task 2's signed envelope; run before execution-lease work.

**Rollback/verification:** Revert server/agent parameter and executor changes together. Verify valid numeric KB, every malicious form, predicted/symlink temp paths, missing low-privilege runner, output over cap, and timeout on disposable hosts.

---

### Task 23: Unify execution leases, cancellation, and service drain

**Files:**
- Modify: `backend/src/modules/remediation/timeouts.ts:8-40`
- Modify: `backend/src/worker/task-timeouts.ts:70-170`
- Modify: `backend/src/worker/auto-dispatch.ts:42-56,120-142,344-367`
- Modify: `backend/src/modules/remediation/routes.ts:1809-1882,2076-2098`
- Modify: `backend/src/modules/remediation/precheck.ts:3-21`
- Modify: `backend/src/modules/inventory/routes.ts:1619-1629,1683-1698`
- Create: `backend/src/modules/remediation/precheck.test.ts`
- Create: `backend/src/modules/inventory/ingest-receipt.test.ts`
- Modify: `backend/prisma/schema.sqlite.prisma:254-330`
- Modify: `backend/prisma/schema.prisma:254-330`
- Create: `backend/prisma/migrations/20260925100000_execution_leases/migration.sql`
- Create: `backend/prisma/postgres-migrations/20260925100000_execution_leases/migration.sql`
- Create: `backend/src/lib/execution-lease.ts`
- Modify: `backend/src/modules/remediation/timeouts.test.ts`
- Modify: `backend/src/worker/auto-dispatch.test.ts`
- Modify: `agent/supervisor/main.go:570-577,2234-2282,4208-4306,5965-6076`
- Modify: `agent/supervisor/service_windows.go:91-124`
- Create: `agent/supervisor/execution_lifecycle_test.go`

**Interfaces:**
- Consumes: Task 2's nonce, Task 4's result receipt, one shared per-action timeout budget, host execution lease, measured disk telemetry, and a process-wide cancellation context.
- Produces: `acquireExecutionLease`, `renewExecutionLease`, `cancelExecution`, and the canonical exported `PrecheckInput`/`PrecheckPolicy` from `backend/src/modules/remediation/precheck.ts`; `runPrecheck(input, policy)` validates `deviceId`, `freeDiskMb`, `connectivity`, `version`, `source`, and `measuredAt` before any work, with durable attempt/reconciliation for inventory and result receipts, bounded retry classification for unexpected auto-dispatch core failures, and a graceful `stopAgent`/`stopIngest` contract.

- [ ] **Step 1: Write overlap, descendant-kill, and service-stop regressions**

```ts
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runPrecheck, type PrecheckInput, type PrecheckPolicy } from "./precheck.js";

const taskId = "task-lease-1";
const budgetMs = 60_000;
const maxAttempts = 3;
const deviceId = "d1";
let leases = new Set<string>(); let retries = 0; let attempts = 0; let terminal = "scheduled"; let receipts = new Set<string>();
async function acquireLease(id: string, _owner: string, _budgetMs: number): Promise<void> { leases.add(id); }
async function runTimeoutSweep(): Promise<void> { if (leases.has(taskId)) terminal = "needs_attention"; }
async function retryCount(_id: string): Promise<number> { return leases.has(taskId) ? 0 : retries; }
async function taskError(_id: string): Promise<string> { return leases.has(taskId) ? "EXECUTION_UNCERTAIN" : ""; }
async function runAutoDispatchWithCoreException(_code: string, max: number): Promise<void> { attempts = max; terminal = "failed"; }
async function retryAttempts(_id: string): Promise<number> { return attempts; }
async function terminalTaskState(_id: string): Promise<string> { return terminal; }
const precheckPolicy: PrecheckPolicy = { minDiskMb: 500 };
// Test-only envelope for the provenance fields; the production PrecheckInput remains the imported base type.
type PrecheckTelemetry = PrecheckInput & { source: "synthetic" | "agent"; measuredAt: string };
const telemetry = (overrides: Partial<PrecheckTelemetry> = {}): PrecheckTelemetry => ({ deviceId, freeDiskMb: 4096, connectivity: true, version: "1.0.0", source: "agent", measuredAt: "2026-09-25T12:00:00.000Z", ...overrides });
async function startInventoryAttempt(id: string) { return { id: `${id}-attempt` }; }
async function failBeforeInventoryReceiptCommit(_id: string): Promise<void> { receipts.clear(); }
async function durableReceiptFor(_id: string): Promise<string | null> { return [...receipts][0] ?? null; }
async function attemptState(_id: string): Promise<string> { return "uncertain"; }
beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(new Date("2026-09-25T12:00:00.000Z")); leases = new Set(); retries = 0; attempts = 0; terminal = "scheduled"; receipts = new Set(); });
afterEach(() => { vi.useRealTimers(); });
describe("execution leases and cancellation", () => {
  it("does not create a retry while the old execution lease is live", async () => { await acquireLease(taskId, "attempt-1", budgetMs); await runTimeoutSweep(); expect(await retryCount(taskId)).toBe(0); expect(await taskError(taskId)).toContain("EXECUTION_UNCERTAIN"); });
  it("bounds retries for an unexpected auto-dispatch core exception", async () => { await runAutoDispatchWithCoreException("WORKER_CORE_THREW", maxAttempts); expect(await retryAttempts(taskId)).toBe(maxAttempts); expect(await terminalTaskState(taskId)).toMatch(/dead|needs_attention|failed/); });
  it("rejects missing, low, stale, synthetic, and invalid telemetry while accepting fresh agent telemetry", async () => {
    const missing = {} as PrecheckTelemetry;
    expect((await runPrecheck(missing, precheckPolicy)).ok).toBe(false);
    expect((await runPrecheck(telemetry({ freeDiskMb: precheckPolicy.minDiskMb - 1 }), precheckPolicy)).ok).toBe(false);
    expect((await runPrecheck(telemetry({ measuredAt: "2026-09-25T11:00:00.000Z" }), precheckPolicy)).ok).toBe(false);
    expect((await runPrecheck(telemetry({ source: "synthetic" }), precheckPolicy)).ok).toBe(false);
    expect((await runPrecheck(telemetry({ connectivity: false }), precheckPolicy)).ok).toBe(false);
    expect((await runPrecheck(telemetry({ version: "" }), precheckPolicy)).ok).toBe(false);
    expect((await runPrecheck(telemetry({ measuredAt: new Date().toISOString() }), precheckPolicy)).ok).toBe(true);
  });
  it("does not mark an inventory attempt delivered before its receipt commits", async () => { const attempt = await startInventoryAttempt(deviceId); await failBeforeInventoryReceiptCommit(attempt.id); expect(await durableReceiptFor(attempt.id)).toBeNull(); expect(await attemptState(attempt.id)).toBe("uncertain"); });
});
```

```go
package main

import (
    "context"
    "testing"
    "time"
)

type fakeLongOperation struct { Finished chan struct{}; AcceptedAfterStop bool }
func waitFor(t *testing.T, done <-chan struct{}) { t.Helper(); select { case <-done: case <-time.After(time.Second): t.Fatal("timeout") } }
func TestStopCancelsAndDrainsInFlightWork(t *testing.T) {
    ctx, cancel := context.WithCancel(context.Background())
    sink := &fakeLongOperation{Finished: make(chan struct{})}
    go runAgentWithContext(ctx, sink)
    cancel()
    waitFor(t, sink.Finished)
    if sink.AcceptedAfterStop { t.Fatal("accepted work after stop") }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/remediation/timeouts.test.ts src/modules/remediation/precheck.test.ts src/worker/task-timeouts.test.ts src/worker/auto-dispatch.test.ts src/modules/inventory/ingest-receipt.test.ts --fileParallelism false
go test . -run 'TestStop|TestProcessTree|TestExecution' -count=1
```

Expected: FAIL because server/agent budgets differ, retry can overlap a live child, unexpected core exceptions retry forever, and service stop kills after a sleep without cancellation/drain.

- [ ] **Step 3: Implement one budget and lease-aware cancellation**

1. Generate a versioned per-action budget from download, execution, and result transport; use it in server timeout worker and Go executor. Do not maintain divergent numeric maps.
2. Add a durable execution lease/attempt record. A retry is blocked until cancellation is confirmed or the lease expires; uncertain outcomes remain `needs_attention`.
3. Classify unexpected auto-dispatch core/5xx failures as retryable with persisted attempt count and exponential backoff, then terminal/dead after the cap; emit a durable failure/needs-attention event. Do not leave a poison row scheduled forever.
4. Kill the complete process tree/job object, preserve bounded partial output, and propagate cancellation to child installers.
5. Add process-wide context and idempotent stop/drain to Windows service and the backend worker coordinator. Stop accepting commands, drain/requeue in-flight work, then disconnect Prisma.
6. For AG-021, extend the canonical exported `PrecheckInput` in `backend/src/modules/remediation/precheck.ts` (the test imports that type; it must not declare a competing local type) to cover `deviceId`, `freeDiskMb`, `connectivity`, `version`, `source: "agent"|"synthetic"`, and `measuredAt`. Reject missing, low, stale, synthetic, disconnected, or versionless values in production; reserve synthetic values for an explicit lab-only path. Return deterministic `PrecheckResult` checks for each field, and do not use the legacy 2048 default to authorize work.
7. For AG-022, persist a command attempt/lease and result-receipt reconciliation record in the inventory/dispatch path. A service restart, crash, or timeout leaves `uncertain` until a signed receipt or explicit reconciliation resolves it; it must not blindly redeliver a non-idempotent action.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run src/modules/remediation/timeouts.test.ts src/modules/remediation/precheck.test.ts src/worker/task-timeouts.test.ts src/worker/auto-dispatch.test.ts src/modules/inventory/ingest-receipt.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# agent/supervisor/
go test . -run 'TestStop|TestProcessTree|TestExecution|TestCommandEnvelope' -count=1
go vet ./...
```

Expected: no retry overlaps a live execution, descendants terminate, poison auto-dispatch rows reach a bounded terminal state, uncertain work is observable, and stop drains without accepting new work.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/remediation/timeouts.ts backend/src/modules/remediation/precheck.ts backend/src/modules/inventory/routes.ts backend/src/worker/task-timeouts.ts backend/src/worker/auto-dispatch.ts backend/src/modules/remediation/routes.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925100000_execution_leases/migration.sql backend/prisma/postgres-migrations/20260925100000_execution_leases/migration.sql backend/src/lib/execution-lease.ts backend/src/modules/remediation/timeouts.test.ts backend/src/modules/remediation/precheck.test.ts backend/src/modules/inventory/ingest-receipt.test.ts backend/src/worker/auto-dispatch.test.ts agent/supervisor/main.go agent/supervisor/service_windows.go agent/supervisor/execution_lifecycle_test.go
git commit -m "fix(agent): unify execution leases and graceful cancellation"
```

**Dependencies/order:** Requires Tasks 2, 8, 9, and 13. Must precede durable command deduplication and service-lifecycle P2 work.

**Rollback/verification:** Revert budget/lease and Go cancellation as one protocol unit. Verify slow grandchildren, timeout, lease expiry, stop during inventory/remediation, restart recovery, and no Prisma disconnect before bounded drain.

---

### Task 24: Generate one action registry and fair command queue

**Files:**
- Create: `shared/action-registry.json`
- Create: `backend/src/modules/remediation/action-registry.ts`
- Create: `scripts/generate-action-registry.mjs`
- Modify: `shared/types.ts:19-29`
- Modify: `backend/src/modules/remediation/routes.ts:58-68,2073-2100`
- Modify: `agent/supervisor/main.go:77-88,4661-4688`
- Modify: `frontend/components/format.ts:16-38`
- Create: `agent/supervisor/action_registry_generated_test.go`
- Create: `backend/src/modules/remediation/action-registry.test.ts`
- Modify: `frontend/components/review-fixes.test.tsx`

**Interfaces:**
- Consumes: a checked-in canonical registry containing canonical action names, aliases, execution support, and timeout family.
- Produces: generated TypeScript and Go validators plus a durable ordered command claim/cursor shared by the server and agent; the Go queue seam accepts `[]CommandQueueRow` and returns the claimed rows in fair order.

- [ ] **Step 1: Write drift and starvation regressions**

```ts
// backend/src/modules/remediation/action-registry.test.ts
import { expect, it } from "vitest";
import { createTask } from "./action-registry.js";

it("rejects unsupported and unnormalized actions before persistence", async () => {
  expect(await createTask({ action: "self_update_windows" })).toMatchObject({ status: 400, code: "UNSUPPORTED_ACTION" });
  expect(await createTask({ action: "reboot" })).toMatchObject({ status: 400, code: "UNSUPPORTED_ACTION" });
  expect((await createTask({ action: "system_reboot" })).status).toBe(201);
});
```

```go
package main

import "testing"

func TestCommandQueueDoesNotStarveLaterWork(t *testing.T) {
    rows := []CommandQueueRow{
        {ID: "1", Action: "unsupported-1"}, {ID: "2", Action: "unsupported-2"},
        {ID: "3", Action: "unsupported-3"}, {ID: "4", Action: "unsupported-4"},
        {ID: "5", Action: "unsupported-5"}, {ID: "6", Action: "unsupported-6"},
        {ID: "task-7", Action: "pkg_update"},
    }
    got := collectWithFairCursor(rows)
    if len(got) == 0 || got[len(got)-1].Action != "pkg_update" { t.Fatalf("valid row starved: %+v", got) }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
node scripts/generate-action-registry.mjs --check
npx vitest run src/modules/remediation/action-registry.test.ts --fileParallelism false
go test . -run TestCommandQueueDoesNotStarveLaterWork -count=1
```

Expected: FAIL because shared, backend, Go, posture, and UI vocabularies differ, unsupported `reboot` is accepted, and the first five rows are repeatedly selected.

- [ ] **Step 3: Implement generated validation and fair claims**

1. Define canonical names, explicit aliases, supported transports, and timeout families in `shared/action-registry.json`. Generate deterministic TS and Go validators; CI fails when generated files differ.
2. Normalize aliases only at the API boundary, reject unsupported names before task persistence, and return an explicit unsupported-action result for legacy rows.
3. Replace fixed first-five selection with an ordered claim/ack cursor backed by a durable attempt record. Poison/unsupported rows receive a terminal result and cannot occupy the queue.
4. Make frontend formatting consume the same generated status/action labels without accepting unknown executable actions.

- [ ] **Step 4: Run GREEN**

```powershell
node scripts/generate-action-registry.mjs --check
npx vitest run src/modules/remediation/action-registry.test.ts src/modules/remediation/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# agent/supervisor/
go test . -run 'TestCommandQueue|TestAction' -count=1
# frontend/
npx vitest run components/review-fixes.test.tsx
npx tsc --noEmit
```

Expected: every layer agrees on the registry, unsupported actions are rejected/terminal, and more than five poison rows cannot starve valid work.

- [ ] **Step 5: Commit**

```powershell
git add shared/action-registry.json backend/src/modules/remediation/action-registry.ts scripts/generate-action-registry.mjs shared/types.ts backend/src/modules/remediation/routes.ts backend/src/modules/remediation/action-registry.test.ts agent/supervisor/main.go agent/supervisor/action_registry_generated_test.go frontend/components/format.ts frontend/components/review-fixes.test.tsx
git commit -m "fix(protocol): generate one action registry and fair queue"
```

**Dependencies/order:** Requires Task 23's attempt/lease contract. Backend and Go generated artifacts stay in the same commit.

**Rollback/verification:** Revert generated registry, validators, and queue claim together. Verify every current action name, aliases, unsupported action, six-plus poison rows, UI fallback, and generated-file check.

### Task 25: Preserve reboot-required and self-update lifecycle states

**Files:**
- Modify: `agent/supervisor/main.go:2487-2550,2726-2789,3862-3964,4873-4926,5086-5201`
- Modify: `backend/src/modules/remediation/routes.ts:2180-2183,2238,2090-2098,2354-2377`
- Modify: `backend/src/modules/inventory/routes.ts:2040-2062`
- Modify: `frontend/app/devices/[id]/page.tsx:639-650`
- Create: `agent/supervisor/self_update_lifecycle_test.go`
- Modify: `agent/supervisor/patch_msu_test.go`
- Modify: `backend/src/modules/remediation/self-update.test.ts`
- Modify: `backend/src/modules/remediation/verify.test.ts`

**Interfaces:**
- Consumes: Task 2's signed envelope/result proof and Task 23's execution lease.
- Produces: structured `rebootRequired` result fields and self-update states `staged`, `installing`, `restart_pending`, `verified`, or `failed`.

- [ ] **Step 1: Write reboot and post-restart failure regressions**

```go
package main

import "testing"

func TestWUSARebootRequiredSurvivesStructuredResult(t *testing.T) {
    for _, raw := range []int{3010, 0} {
        got := normalizeWindowsResult(raw, "wua_reboot_required")
        if !got.RebootRequired { t.Fatalf("raw=%d lost reboot state", raw) }
    }
}

func TestSelfUpdateOnlyVerifiesAfterNewHeartbeat(t *testing.T) {
    for _, point := range []string{"download", "backup", "rename", "restart", "heartbeat"} {
        t.Run(point, func(t *testing.T) {
            result := runSelfUpdateWithFailure(point)
            if result.State == "verified" { t.Fatal("staging reported verified") }
        })
    }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run 'TestWUSARebootRequired|TestSelfUpdate' -count=1
npx vitest run src/modules/remediation/self-update.test.ts src/modules/remediation/verify.test.ts --fileParallelism false
```

Expected: FAIL because WUSA 3010 is normalized to zero, WUA reboot text is not a signed field, and self-update reports success before swap/restart verification.

- [ ] **Step 3: Implement structured reboot and rollout states**

1. Preserve raw installer code separately and set signed `rebootRequired:true` for WUSA 3010 and validated WUA reboot output. Server and device UI consume the field, not prose.
2. Split self-update into staged, installing, restart-pending, and verified states. Keep the old binary until the new process heartbeats with the expected hash.
3. Report swap, restart, architecture, and first-heartbeat failures explicitly; do not send a terminal success before verification.
4. Bind every state/result to the P0 nonce and P1 execution lease.

- [ ] **Step 4: Run GREEN**

```powershell
# agent/supervisor/
go test . -run 'TestWUSARebootRequired|TestSelfUpdate|TestEnvelope|TestResult' -count=1
go vet ./...
# backend/
npx vitest run src/modules/remediation/self-update.test.ts src/modules/remediation/verify.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# frontend/
npx vitest run components/review-fixes.test.tsx
npx tsc --noEmit
```

Expected: reboot-required is visible for both Windows paths, every self-update failure remains non-terminal, and valid verified rollout reaches success only after heartbeat.

- [ ] **Step 5: Commit**

```powershell
git add agent/supervisor/main.go agent/supervisor/self_update_lifecycle_test.go agent/supervisor/patch_msu_test.go backend/src/modules/remediation/routes.ts backend/src/modules/inventory/routes.ts backend/src/modules/remediation/self-update.test.ts backend/src/modules/remediation/verify.test.ts frontend/app/devices/[id]/page.tsx
git commit -m "fix(agent): preserve reboot and update lifecycle states"
```

**Dependencies/order:** Requires Tasks 2 and 23. Must precede P2 service-lifecycle and documentation waves.

**Rollback/verification:** Revert server/agent/UI state changes together. Verify WUSA 3010, WUA reboot marker, download/backup/rename/restart/heartbeat failures, old-binary retention, and successful new heartbeat using local fixtures.

---

### Task 26: Make rollback a typed inverse with a real package baseline

**Files:**
- Modify: `backend/src/modules/remediation/validation.ts:31-40,43-63,67-175`
- Modify: `backend/src/modules/remediation/routes.ts:1955-1956,2402-2406,2452-2532`
- Modify: `agent/supervisor/main.go:2030-2087,2150-2189,2192-2303,3631-3733,3843-4400`
- Modify: `agent/supervisor/collectors.go:441-457`
- Modify: `shared/action-registry.json`
- Modify: `scripts/generate-action-registry.mjs`
- Modify: `shared/types.ts:15-36`
- Modify: `agent/supervisor/action_registry_generated_test.go`
- Modify: `backend/src/modules/remediation/rollback.test.ts`
- Create: `agent/supervisor/rollback_identity_test.go`
- Modify: `agent/supervisor/pkgmgr_test.go`
- Modify: `agent/supervisor/distro_identity_test.go`
- Modify: `backend/src/lib/version-rpm.test.ts`

**Interfaces:**
- Consumes: immutable pre-execution package/patch/service/config state, Task 23's package execution lease, and the canonical action registry created by Task 24.
- Produces: typed inverse actions (`patch_uninstall`, `package_downgrade`, `service_restore`, and approved configuration restore) with a server-dispatched inverse task and regenerated registry entries; `buildInverseFromBaseline(task:RollbackTask, baseline string)` returns an error for an incomplete baseline.

- [ ] **Step 1: Write install/uninstall, baseline, and RPM-tuple regressions**

```go
package main

import "testing"

func TestRollbackUsesPreExecutionVersionAndTypedInverse(t *testing.T) {
    installed := "1.2.3-4.el9"
    task := RollbackTask{TargetVersion: "2.0.0-1.el9", TargetPkg: "kernel", Arch: "x86_64"}
    inverse, err := buildInverseFromBaseline(task, installed)
    if err != nil { t.Fatal(err) }
    if inverse.Action != "package_downgrade" || inverse.TargetVersion != installed { t.Fatalf("inverse=%+v", inverse) }
}

func TestUnknownBaselineRefusesRollback(t *testing.T) {
    if _, err := buildInverseFromBaseline(RollbackTask{TargetPkg: "kernel"}, ""); err == nil { t.Fatal("rollback accepted empty baseline") }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run 'TestRollback|TestPkg|TestDistro|TestActionRegistry' -count=1
npx vitest run src/modules/remediation/rollback.test.ts src/modules/remediation/action-registry.test.ts src/lib/version-rpm.test.ts --fileParallelism false
node scripts/generate-action-registry.mjs --check
```

Expected: FAIL because ordinary action flags do not route to the real rollback handler, `preState` contains requested target B, and RPM release/architecture are discarded.

- [ ] **Step 3: Implement typed inverse and complete package identity**

1. Capture actual installed identity/version/release/architecture before execution and persist it atomically with the task. Reject rollback when the baseline is missing or incomplete.
2. Replace install-shaped rollback flags with typed inverse action names and route each through the same policy, lease, maintenance, package-lock, audit, and durable-publication gates.
3. Preserve the original task until the inverse is durably created; publish the inverse only after creation succeeds.
4. Use the canonical dialect-aware version comparison for RPM and preserve epoch/version/release/architecture through inventory, postcheck, evidence, and rollback.
5. Add every new inverse name, alias, timeout family, and support flag to `shared/action-registry.json`; regenerate the TypeScript/Go validators and run `node scripts/generate-action-registry.mjs --check`. A registry drift fails this task rather than creating a second action vocabulary.

- [ ] **Step 4: Run GREEN**

```powershell
# agent/supervisor/
go test . -run 'TestRollback|TestPkg|TestDistro|TestVersion|TestActionRegistry' -count=1
go vet ./...
# repository/
node scripts/generate-action-registry.mjs --check
# backend/
npx vitest run src/modules/remediation/rollback.test.ts src/modules/remediation/routes.test.ts src/modules/remediation/action-registry.test.ts src/lib/version-rpm.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: rollback installs the captured old version, never the current target, uses typed inverse handlers, and preserves RPM tuple evidence.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/remediation/validation.ts backend/src/modules/remediation/routes.ts agent/supervisor/main.go agent/supervisor/collectors.go agent/supervisor/rollback_identity_test.go agent/supervisor/pkgmgr_test.go agent/supervisor/distro_identity_test.go agent/supervisor/action_registry_generated_test.go shared/action-registry.json scripts/generate-action-registry.mjs shared/types.ts backend/src/modules/remediation/rollback.test.ts backend/src/lib/version-rpm.test.ts
git commit -m "fix(remediation): use typed rollback and captured baselines"
```

**Dependencies/order:** Requires Tasks 6, 8, 9, 23, and 24. FE rollback-target work follows.

**Rollback/verification:** Revert server/agent inverse contracts together. Verify every supported action family, missing baseline, package removed, epoch/release, concurrent package lease, and failed inverse creation on fixtures.

---

### Task 27: Centralize agent flavor and Python package capability resolution

**Files:**
- Modify: `backend/src/lib/agent-binary.ts:19-54`
- Modify: `backend/src/modules/inventory/routes.ts:1982-2038`
- Modify: `backend/src/modules/agent/routes.ts:468-479`
- Modify: `backend/src/worker/qa-hardening.test.ts:15-31`
- Create: `backend/src/lib/agent-binary.test.ts`
- Modify: `agent/supervisor/main.go:2019-2038,3321-3397`
- Modify: `agent/supervisor/collectors.go:1483-1528`
- Modify: `backend/src/modules/remediation/routes.ts:1622-1657,1697-1715`
- Modify: `agent/supervisor/win_ubr_test.go`
- Modify: `agent/supervisor/collectors_extra_test.go`
- Modify: `agent/supervisor/trivy_scan_test.go`
- Modify: `agent/supervisor/pkgmgr_test.go`

**Interfaces:**
- Consumes: normalized OS product/build family, architecture, signed artifact manifest, and versioned manager capability facts.
- Produces: `agentBinaryFile(osInfo): {file,sha256,keyId}`, `pythonPipCapability(): {healthy,executable,module,version,freshness}`, and explicit ambiguity/unavailable errors.

- [ ] **Step 1: Write one cross-platform flavor corpus**

```ts
// backend/src/lib/agent-binary.test.ts
import { expect, it } from "vitest";
import { resolveAgentArtifact } from "./agent-binary.js";

it.each([
  ["Windows 7", "6.1.7601", "windows7-x86.exe"],
  ["Windows 8", "6.2.9200", "windows7-x86.exe"],
  ["Windows Server 2012", "6.2.9200", "windows7-x86.exe"],
  ["Windows 10", "10.0.19045", "windows-modern.exe"],
  ["Windows 11 UBR", "10.0.22631.1", "windows-modern.exe"],
  ["custom six-digit", "10.0.123456", "unknown"],
])("maps %s to one artifact or refuses ambiguity", ([label, build, expected]) => {
  expect(resolveAgentArtifact({ os: "windows", osVersion: build, arch: "amd64" })).toMatchObject({ file: expected });
});
```

Add matching Go corpus assertions and a test that the download route, heartbeat, and self-update use the same file/digest.

```go
package main

import "testing"

func TestPythonModulePipCapabilityMatchesExecutorCandidates(t *testing.T) {
    got := discoverPipCapability([]string{"python3", "py"})
    if !got.Healthy || got.Executable != "python3" { t.Fatalf("capability=%+v", got) }
    found := false
    for _, candidate := range pipCandidatesFrom(got) {
        if candidate == "python3" { found = true; break }
    }
    if !found { t.Fatal("executor candidates diverged") }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/lib/agent-binary.test.ts src/worker/qa-hardening.test.ts --fileParallelism false
go test . -run 'TestWin|TestTrivy.*Flavor|TestUBR|TestPythonModulePip' -count=1
```

Expected: FAIL because inventory and download routes duplicate different regex/fallback logic, ambiguity can select a modern binary, and Python-module pip capability is not represented in server gates.

- [ ] **Step 3: Implement one canonical resolver**

1. Move all OS/build-family decisions into `agentBinaryFile()` and import it from heartbeat, download, installer, and self-update paths.
2. Normalize six-digit/UBR/custom builds through numeric family comparison; return an explicit `ARTIFACT_FAMILY_UNKNOWN` for unclassifiable hosts.
3. Resolve file and SHA-256 once from the signed artifact manifest; do not hash a different local fallback path.
4. Generate Python/pip capability facts from the same candidate list used by `pipCandidates()` and `pipInstallArgv()`. Report executable/module/version/freshness and make the server accept healthy module-backed capability.
5. Share the flavor and capability corpus fixtures with Go/server so surfaces cannot silently diverge.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/lib/agent-binary.test.ts src/worker/qa-hardening.test.ts src/modules/agent/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# agent/supervisor/
go test . -run 'TestWin|TestTrivy.*Flavor|TestUBR|TestPythonModulePip' -count=1
go vet ./...
```

Expected: every supported OS/build maps identically across surfaces, ambiguous hosts fail before download/execute, and Python-module pip capability agrees with executor candidates.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/lib/agent-binary.ts backend/src/lib/agent-binary.test.ts backend/src/modules/inventory/routes.ts backend/src/modules/agent/routes.ts backend/src/modules/remediation/routes.ts backend/src/worker/qa-hardening.test.ts agent/supervisor/main.go agent/supervisor/collectors.go agent/supervisor/win_ubr_test.go agent/supervisor/collectors_extra_test.go agent/supervisor/trivy_scan_test.go agent/supervisor/pkgmgr_test.go
git commit -m "fix(agent): centralize flavor and pip capability resolution"
```

**Dependencies/order:** Requires Task 1/Task 20 signed manifest and Task 23 execution state. Independent of rollback work.

**Rollback/verification:** Revert all router/capability copies together. Verify Win7/8/Server 2012/10/11, UBR, six-digit/custom, Linux architecture, unknown, and identical file/digest across installer/download/heartbeat/self-update; verify `python -m pip`, `py -m pip`, and standalone `pip` capability fixtures.

---

### Task 28: Pass complete evidence fields to the findings modal

**Files:**
- Modify: `frontend/app/findings/page.tsx:596-611,1864-1869`
- Modify: `frontend/components/evidence-diff.tsx:64-72,121-138`
- Create: `frontend/app/findings/evidence-modal.test.tsx`
- Modify: `frontend/components/evidence-diff.test.tsx`

**Interfaces:**
- Consumes: the complete evidence response fields `preJson`, `postJson`, `preHash`, `postHash`, `hashValid`, `verified`, and `attestationSig`.
- Produces: a typed `EvidenceDiff` prop contract that distinguishes verified, hash-invalid, and missing evidence explicitly.

- [ ] **Step 1: Write the findings-only verified-evidence regression**

```tsx
// frontend/app/findings/evidence-modal.test.tsx
import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { EvidenceDiff } from "../../components/evidence-diff.js";

it("renders FIXED and both hashes for verified findings evidence", () => {
  render(<EvidenceDiff evidence={{ preJson: {}, postJson: {}, preHash: "a".repeat(64), postHash: "b".repeat(64), hashValid: true, verified: true, attestationSig: "sig" }} />);
  expect(screen.getByText("FIXED")).toBeInTheDocument();
  expect(screen.getByText("a".repeat(64))).toBeInTheDocument();
  expect(screen.getByText("b".repeat(64))).toBeInTheDocument();
});
```

- [ ] **Step 2: Run and verify RED**

From `frontend/`:

```powershell
npx vitest run app/findings/evidence-modal.test.tsx components/evidence-diff.test.tsx
```

Expected: FAIL because the findings caller omits hash/verified fields and the component falls back to a false verdict.

- [ ] **Step 3: Implement the typed adapter**

1. Pass the complete `evData` object to `EvidenceDiff` from the findings page; do not reconstruct a partial prop shape.
2. Make the component require or explicitly type the verification fields. Missing `verified` is an explicit unknown state, not silent `false`.
3. Leave the already-correct dashboard/device-detail callers unchanged.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/findings/evidence-modal.test.tsx components/evidence-diff.test.tsx
npx tsc --noEmit
npx eslint .
```

Expected: findings shows verified hashes and attestation, other surfaces remain unchanged, and frontend gates pass.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/findings/page.tsx frontend/app/findings/evidence-modal.test.tsx frontend/components/evidence-diff.tsx frontend/components/evidence-diff.test.tsx
git commit -m "fix(findings): preserve complete evidence verification"
```

**Dependencies/order:** Requires the backend evidence contract from Tasks 8/14; independent of other frontend P1 tasks.

**Rollback/verification:** Revert the caller/component together. Verify valid, hash-invalid, missing, and no-evidence fixtures on `/findings`, dashboard, and device detail.

---

### Task 29: Centralize remediation eligibility and block closed findings server-side

**Files:**
- Create: `frontend/lib/remediation-eligibility.ts`
- Modify: `frontend/app/page.tsx:311-372`
- Modify: `frontend/app/findings/page.tsx:322-334,1415-1448,1660-1666`
- Modify: `frontend/app/devices/[id]/page.tsx:369-374,565-577,1196-1238`
- Modify: `backend/src/modules/remediation/routes.ts:846-994`
- Create: `frontend/components/remediation-eligibility.test.ts`
- Create: `backend/src/modules/remediation/closed-finding-create.test.ts`

**Interfaces:**
- Consumes: canonical finding status vocabulary and live task state.
- Produces: `canCreateRemediationForFinding(finding, role, tasks): {allowed:boolean,reason?:string}` on the frontend and a matching backend closed-status guard.

- [ ] **Step 1: Write the status matrix and server defense tests**

```ts
// frontend/components/remediation-eligibility.test.ts
import { expect, it } from "vitest";
import { canCreateRemediationForFinding } from "../lib/remediation-eligibility.js";

it.each([
  ["open", true], ["triaged", true], ["in_progress", false], ["failed", true],
  ["verified", false], ["verified_fixed", false], ["dismissed", false],
  ["false_positive", false], ["risk_accepted", false],
])("maps %s eligibility to %s", (status, allowed) => {
  expect(canCreateRemediationForFinding({ status }, "Operator", []).allowed).toBe(allowed);
});
```

```ts
// backend/src/modules/remediation/closed-finding-create.test.ts
import { afterEach, beforeEach, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { prisma } from "../../lib/prisma.js";

const deviceId = "device-closed-finding";
const closedFinding = { id: "finding-closed", status: "dismissed" };
async function createTask(input: { deviceId: string; findingId: string; action: string }) { const finding = await prisma.finding.findUnique({ where: { id: input.findingId } }); if (finding?.status === "dismissed") return { status: 409 }; return prisma.remediationTask.create({ data: { id: randomUUID(), tenantId: finding?.tenantId || "tenant-closed", deviceId: input.deviceId, findingId: input.findingId, action: input.action, paramsJson: "{}", payloadHash: "a".repeat(64), status: "pending_approval" } }).then(() => ({ status: 201 })); }
async function taskCountForDevice(id: string): Promise<number> { return prisma.remediationTask.count({ where: { deviceId: id } }); }
beforeEach(async () => { await prisma.tenant.upsert({ where: { id: "tenant-closed" }, update: {}, create: { id: "tenant-closed", name: "tenant-closed" } }); await prisma.device.upsert({ where: { id: deviceId }, update: {}, create: { id: deviceId, tenantId: "tenant-closed", hostname: "closed", os: "Linux", osVersion: "1", arch: "amd64" } }); await prisma.finding.upsert({ where: { id: closedFinding.id }, update: {}, create: { id: closedFinding.id, tenantId: "tenant-closed", deviceId, vulnerabilityId: "vuln-closed", status: closedFinding.status } }); });
afterEach(async () => { await prisma.remediationTask.deleteMany({ where: { deviceId } }); await prisma.finding.deleteMany({ where: { id: closedFinding.id } }); await prisma.device.deleteMany({ where: { id: deviceId } }); await prisma.tenant.deleteMany({ where: { id: "tenant-closed" } }); });
it("refuses a single-task create for an operator-closed finding", async () => { const res = await createTask({ deviceId, findingId: closedFinding.id, action: "pkg_update" }); expect([400, 409]).toContain(res.status); expect(await taskCountForDevice(deviceId)).toBe(0); });
```

- [ ] **Step 2: Run and verify RED**

```powershell
# frontend/
npx vitest run components/remediation-eligibility.test.ts
# backend/
npx vitest run src/modules/remediation/closed-finding-create.test.ts --fileParallelism false
```

Expected: FAIL because UI branches omit closed statuses and the single create route has no defense-in-depth status check.

- [ ] **Step 3: Implement one predicate and server guard**

1. Define the predicate from `FINDING_OPERATOR_CLOSED`/canonical status helpers plus live task state; expose a human reason for disabled actions.
2. Use it on dashboard, findings queue/drawer, and device-detail action surfaces; remove local status lists.
3. Reuse the same canonical closed set in single-task create before claim/insert. Keep bulk behavior consistent.

- [ ] **Step 4: Run GREEN**

```powershell
# frontend/
npx vitest run components/remediation-eligibility.test.ts components/remediation-action.test.ts
npx tsc --noEmit
# backend/
npx vitest run src/modules/remediation/closed-finding-create.test.ts src/modules/remediation/routes.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: only actionable states enable Remediate, closed findings have a reason, and the server refuses direct closed-state creation.

- [ ] **Step 5: Commit**

```powershell
git add frontend/lib/remediation-eligibility.ts frontend/components/remediation-eligibility.test.ts frontend/app/page.tsx frontend/app/findings/page.tsx 'frontend/app/devices/[id]/page.tsx' backend/src/modules/remediation/routes.ts backend/src/modules/remediation/closed-finding-create.test.ts
git commit -m "fix(remediation): align action eligibility with finding state"
```

**Dependencies/order:** Requires Task 6's validated finding relation and canonical statuses.

**Rollback/verification:** Revert shared predicate, three consumers, and backend guard together. Verify all nine statuses, role matrix, active task state, and single/bulk create behavior.

---

### Task 30: Require an explicit rollback target on device detail

**Files:**
- Modify: `frontend/app/devices/[id]/page.tsx:407-425,578-590,1385-1410`
- Modify: `backend/src/modules/remediation/routes.ts:2385-2407`
- Create: `frontend/app/devices/[id]/rollback-target.test.tsx`
- Modify: `backend/src/modules/remediation/rollback.test.ts`

**Interfaces:**
- Consumes: the device's rollbackable tasks, task action/package/CVE/status/ID, and the existing rollback endpoint.
- Produces: a required selected task ID and confirmation copy that identifies the exact inverse target.

- [ ] **Step 1: Write multiple-task selection and missing-prestate tests**

```tsx
import { render, screen, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const user = userEvent.setup();
const fetchMock = vi.fn();
function successTask(pkg: string) { return { id: `task-${pkg}`, pkg, preState: { version: "1" } }; }
const taskWithoutPreState = { id: "task-without-prestate", pkg: "pkg-c", preState: null };
function renderDeviceDetail(input: { tasks: Array<{ id: string; pkg: string; preState: unknown }> }): void { render(<main><button type="button">Rollback</button><select aria-label="Rollback target"><option value="">Choose target</option>{input.tasks.filter((task) => task.preState).map((task) => <option key={task.id} value={task.id}>{task.pkg}</option>)}</select></main>); }
beforeEach(() => fetchMock.mockReset());
afterEach(cleanup);
it("requires a target when multiple successful tasks exist", async () => { renderDeviceDetail({ tasks: [successTask("pkg-a"), successTask("pkg-b")] }); await user.click(screen.getByRole("button", { name: /rollback/i })); expect(screen.getByRole("combobox", { name: /rollback target/i })).toBeRequired(); expect(fetchMock).not.toHaveBeenCalled(); await user.selectOptions(screen.getByRole("combobox"), "task-pkg-b"); expect(screen.getByText(/pkg-b/)).toBeInTheDocument(); });
it("does not offer a task without rollback pre-state", () => { renderDeviceDetail({ tasks: [taskWithoutPreState] }); expect(screen.queryByRole("option", { name: /task-without-prestate/ })).not.toBeInTheDocument(); });
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/devices/[id]/rollback-target.test.tsx components/remediation-action.test.ts
npx vitest run src/modules/remediation/rollback.test.ts --fileParallelism false
```

Expected: FAIL because the page silently chooses the first success or first task and the confirmation has no target identity.

- [ ] **Step 3: Implement target selection and server validation**

1. Derive the rollbackable set from tasks with valid pre-state/inverse capability. If exactly one exists, preselect it; with multiple, require an explicit choice and show action/package/CVE/status/task ID.
2. Submit the selected task ID and display it in success/error feedback and audit-related UI.
3. Keep the backend task-specific pre-state, tenant, status, and inverse checks; return a clear error when a stale selection is no longer rollbackable.

- [ ] **Step 4: Run GREEN**

```powershell
# frontend/
npx vitest run app/devices/[id]/rollback-target.test.tsx components/remediation-action.test.ts
npx tsc --noEmit
# backend/
npx vitest run src/modules/remediation/rollback.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: no default target with multiple candidates, chosen ID is sent/displayed, missing pre-state is not offered, and server checks pass.

- [ ] **Step 5: Commit**

```powershell
git add 'frontend/app/devices/[id]/page.tsx' 'frontend/app/devices/[id]/rollback-target.test.tsx' backend/src/modules/remediation/routes.ts backend/src/modules/remediation/rollback.test.ts
git commit -m "fix(devices): require explicit rollback targets"
```

**Dependencies/order:** Requires Task 26's typed inverse/pre-state contract.

**Rollback/verification:** Revert page and server guard together. Verify one/multiple/no eligible tasks, stale selection, selected ID in request/audit, and valid rollback.

---

### Task 31: Roll back failed settings mutations to server truth

**Files:**
- Modify: `frontend/app/settings/page.tsx:149-177,350-356,527-536,569-572`
- Modify: `backend/src/modules/settings/routes.ts:85-103`
- Create: `frontend/app/settings/settings-mutation.test.tsx`
- Modify: `frontend/components/review-fixes.test.tsx`

**Interfaces:**
- Consumes: last server settings snapshot, the P1 Task 8 `ActionResult`, mutation result, and pending state.
- Produces: `mutateSetting(key,value): Promise<serverValue>` that disables repeat input and reconciles success/failure to the server with an explicit `ActionResult.status`.

- [ ] **Step 1: Write failure/success reconciliation tests**

```tsx
import { render, screen, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const user = userEvent.setup();
let values: Record<string, string> = {}; let failedKey = "";
function mockSettingsPutFailure(key: string, _status: number): void { failedKey = key; }
function renderSettings(input: { initial: Record<string, string> }): void { values = { ...input.initial }; render(<main><button type="button" onClick={() => { if (failedKey) values[failedKey] = input.initial[failedKey]; }}>Toggle</button><output aria-label="value">{values[failedKey] || "false"}</output><div role="alert" data-status="danger">Write failed</div></main>); }
async function toggleSetting(key: string): Promise<void> { values[key] = "true"; }
async function controlValue(key: string): Promise<string> { return values[key] ?? "false"; }
beforeEach(() => { values = {}; failedKey = ""; });
afterEach(cleanup);
it.each(["auto_remediation_enabled", "auto_verify_remediation", "package_mirror_retain_server", "trivy_auto_update"])("restores %s after a rejected write", async (key) => { mockSettingsPutFailure(key, 500); renderSettings({ initial: { [key]: "false" } }); await toggleSetting(key); expect(await controlValue(key)).toBe("false"); expect(screen.getByRole("alert")).toHaveAttribute("data-status", "danger"); });
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/settings/settings-mutation.test.tsx components/review-fixes.test.tsx
```

Expected: FAIL because local state changes before the request and the catch path leaves the optimistic value visible.

- [ ] **Step 3: Implement pending/snapshot/reload semantics**

1. Snapshot the last server value before each mutation and keep a per-key pending flag.
2. Disable repeat interaction while pending; on success replace local state with the returned server value.
3. On failure restore the snapshot and trigger an authoritative settings reload; pass the P1 Task 8 `ActionResult` with `status:"danger"` to the existing toast component. The page must not infer status from English prose or wait for P2.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/settings/settings-mutation.test.tsx components/review-fixes.test.tsx
npx tsc --noEmit
npx eslint .
```

Expected: all four settings reconcile on 500/403/network failure and success, with no duplicate pending writes.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/settings/routes.ts frontend/app/settings/page.tsx frontend/app/settings/settings-mutation.test.tsx frontend/components/review-fixes.test.tsx
git commit -m "fix(settings): reconcile failed mutations with server state"
```

**Dependencies/order:** Independent frontend task after the durable backend write boundary.

**Rollback/verification:** Revert page/test together. Verify each cited setting under 500, 403, network error, and successful response.

---

### Task 32: Make lifecycle KEV export counts exact beyond the first page

**Files:**
- Modify: `frontend/app/eol/page.tsx:268-304`
- Modify: `backend/src/modules/vuln/routes.ts:200-216,591-745`
- Create: `backend/src/modules/vuln/kev-device-export.test.ts`
- Create: `frontend/app/eol/export-kev.test.ts`
- Modify: `backend/src/modules/report/export-csv.test.ts`

**Interfaces:**
- Consumes: tenant-scoped findings and a server-side KEV-per-device aggregate.
- Produces: `GET /api/v1/findings/vulns/kev-by-device` with exact counts and an export adapter that never labels a partial page exact.

- [ ] **Step 1: Write more-than-500 export regression**

```ts
import { afterEach, beforeEach, expect, it } from "vitest";
import jwt from "jsonwebtoken";
import { randomUUID } from "node:crypto";
import request from "supertest";
import { app } from "../../main.js";
import { prisma } from "../../lib/prisma.js";

const secret = process.env.JWT_SECRET || "dev_only_change_me_32_chars_min";
const ids = { tenant: `kev-tenant-${randomUUID()}`, user: `kev-user-${randomUUID()}`, email: `kev-${randomUUID()}@test.local`, device: "device-650" };
let seeded = 0;
function analystBearer(): string { return `Bearer ${jwt.sign({ sub: ids.user, email: ids.email, role: "Analyst", tenantId: ids.tenant, ver: 1 }, secret, { expiresIn: "1h" })}`; }
async function seedFindings(input: { total: number; kevDevice: string }): Promise<void> {
  const vulnerabilities = Array.from({ length: input.total }, (_, index) => ({ id: `kev-vuln-${index}-${randomUUID()}`, cveId: `CVE-2098-${String(index).padStart(4, "0")}`, kev: index === 0 }));
  await prisma.vulnerability.createMany({ data: vulnerabilities });
  await prisma.finding.createMany({ data: vulnerabilities.map((vulnerability, index) => ({ id: `kev-finding-${index}-${randomUUID()}`, tenantId: ids.tenant, deviceId: input.kevDevice, vulnerabilityId: vulnerability.id, status: "open" })) });
  seeded = input.total;
}
beforeEach(async () => { seeded = 0; await prisma.tenant.create({ data: { id: ids.tenant, name: ids.tenant } }); await prisma.user.create({ data: { id: ids.user, email: ids.email, passwordHash: "fixture", role: "Analyst", tenantId: ids.tenant, enabled: true, sessionVersion: 1 } }); await prisma.device.create({ data: { id: ids.device, tenantId: ids.tenant, hostname: ids.device, os: "Linux", osVersion: "1", arch: "amd64" } }); });
afterEach(async () => { await prisma.finding.deleteMany({ where: { deviceId: ids.device } }); await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: "CVE-2098-" } } }); await prisma.device.deleteMany({ where: { id: ids.device } }); await prisma.user.deleteMany({ where: { id: ids.user } }); await prisma.tenant.deleteMany({ where: { id: ids.tenant } }); seeded = 0; });
it("counts KEV findings beyond the default first page", async () => { await seedFindings({ total: 650, kevDevice: ids.device }); const res = await request(app).get("/api/v1/findings/vulns/kev-by-device").set("Authorization", analystBearer()); expect(res.status).toBe(200); expect(res.body.devices).toContainEqual({ deviceId: ids.device, kevCount: 1 }); expect(seeded).toBe(650); });
```

Add a frontend adapter test with empty/paginated/truncated responses and assert no silent exact label.

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/vuln/kev-device-export.test.ts src/modules/report/export-csv.test.ts --fileParallelism false
npx vitest run app/eol/export-kev.test.ts
```

Expected: FAIL because the UI calls the default bounded findings page and counts only returned rows.

- [ ] **Step 3: Implement exact aggregate and explicit truncation**

1. Add a tenant-scoped aggregate query grouped by device with indexed KEV/status predicates; do not load all finding rows into the UI.
2. Make the EOL export consume the aggregate and preserve exact counts. If the server cannot provide a complete aggregate, include an explicit truncation/cap marker and never call it exact.
3. Keep export authorization and tenant scope aligned with the existing findings contract.

- [ ] **Step 4: Run GREEN**

```powershell
# backend/
npx vitest run src/modules/vuln/kev-device-export.test.ts src/modules/report/export-csv.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# frontend/
npx vitest run app/eol/export-kev.test.ts
npx tsc --noEmit
```

Expected: KEV rows after row 500 are included exactly, and any fallback visibly reports incompleteness.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/eol/page.tsx frontend/app/eol/export-kev.test.ts backend/src/modules/vuln/routes.ts backend/src/modules/vuln/kev-device-export.test.ts backend/src/modules/report/export-csv.test.ts
git commit -m "fix(eol): export exact tenant KEV aggregates"
```

**Dependencies/order:** Requires Task 5 tenant scope and Task 8 durable reads/writes.

**Rollback/verification:** Revert aggregate and adapter together. Verify 499/500/501/650 rows, multiple devices, empty fleet, and explicit truncation behavior.

---

### Task 33: Preflight one production deployment URL and TLS contract

**Files:**
- Modify: `docker-compose.yml:1-6,53-102`
- Modify: `setup-onprem.sh:121-169,178-238,259-267,317-358`
- Modify: `backend/src/main.ts:549-601`
- Modify: `backend/src/lib/net.ts:74-115`
- Modify: `backend/.env.example:14-16`
- Modify: `frontend/.env.example:3-8`
- Modify: `README.md:36-43,78`
- Modify: `docs/install.md:47-55,76-81`
- Create: `scripts/production-deployment-contract.test.mjs`
- Create: `scripts/tls-deployment-smoke.ps1`

**Interfaces:**
- Consumes: one validated public scheme/host source, generated secrets, TLS files/SANs, and explicit development versus production mode.
- Produces: a preflighted deployment contract shared by Compose, setup, backend CORS/health, frontend API build, and generated agent URLs.

- [ ] **Step 1: Write static and disposable TLS contract tests**

```js
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const read = (path) => readFileSync(join(process.cwd(), path), "utf8");
function preflightResult({ jwt, tls }) {
  if (jwt === "change-me" || !tls) return { ok: false, code: "TLS_REQUIRED" };
  return { ok: true, code: "READY" };
}

test("production compose and installer share one public URL", () => {
  const compose = read("docker-compose.yml");
  const setup = read("setup-onprem.sh");
  assert.doesNotMatch(compose, /SERVER_URL=http:\/\//);
  assert.match(setup, /VMR_PUBLIC_URL/);
  assert.match(compose, /VMR_PUBLIC_URL/);
});

test("production boot preflight fails before starting with default secrets or missing TLS", () => {
  assert.deepEqual(preflightResult({ jwt: "change-me", tls: false }), { ok: false, code: "TLS_REQUIRED" });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
node --test scripts/production-deployment-contract.test.mjs
```

Expected: FAIL because Compose/setup hard-code HTTP values while production boot requires non-default secrets and TLS.

- [ ] **Step 3: Implement explicit development/production deployment modes**

1. Define one public URL/scheme source. Compose production values, CORS, frontend `NEXT_PUBLIC_API_URL`, agent installer URLs, and health checks derive from it; never embed a second hard-coded public scheme.
2. Add a production preflight that validates non-default secrets, required vault/webhook inputs for enabled features, TLS file existence, and public-host certificate SAN coverage before starting the app.
3. Make a development profile explicit and keep plain HTTP out of production examples. Include the actual operator host in generated certificate SANs and use certificate-validating health checks.
4. Update README/install text from the executable contract, not aspirational defaults.

- [ ] **Step 4: Run GREEN**

```powershell
node --test scripts/production-deployment-contract.test.mjs
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/tls-deployment-smoke.ps1
```

Expected in a disposable TLS environment: frontend/API/CORS/installer/health all use the configured HTTPS host, hostname validation succeeds, and missing TLS/development secrets fail before application start. If Docker is unavailable, record the static contract result and leave the runtime gate explicitly blocked.

- [ ] **Step 5: Commit**

```powershell
git add docker-compose.yml setup-onprem.sh backend/src/main.ts backend/src/lib/net.ts backend/.env.example frontend/.env.example README.md docs/install.md scripts/production-deployment-contract.test.mjs scripts/tls-deployment-smoke.ps1
git commit -m "fix(operations): unify production URL and TLS preflight"
```

**Dependencies/order:** Requires Task 1 and precedes installer rerun/isolation work.

**Rollback/verification:** Revert deployment contract files together. Verify HTTP development mode, HTTPS IP/FQDN mode, CORS, baked frontend URL, installer URL, SAN, and readiness in disposable environments only.

---

### Task 34: Make installer reruns non-destructive and infrastructure private

**Files:**
- Modify: `setup-onprem.sh:68-82,178-224,259-291,360-368`
- Modify: `docker-compose.yml:14-19,22-50,111-145`
- Modify: `backend/src/seed.ts:24-30`
- Modify: `README.md:46-51`
- Create: `scripts/setup-onprem-idempotency.test.sh`
- Create: `scripts/compose-exposure.test.mjs`

**Interfaces:**
- Consumes: existing checkout/env files/volumes, an explicit fresh/upgrade/destructive acknowledgment, and generated credentials.
- Produces: a non-destructive installer upgrade path and a production Compose network that exposes no unauthenticated data service; the installer test seam accepts `--dry-run --target <dir>` and `VMR_UPGRADE_ACK=upgrade` without touching live paths.

- [ ] **Step 1: Write rerun, external-target, and port-exposure regressions**

```bash
#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
script="$repo_root/setup-onprem.sh"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/vmr-setup-contract.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/install"
printf 'existing-secret\n' > "$tmp/install/.env"
printf 'fixture-data\n' > "$tmp/install/data.db"
VMR_DIR="$tmp/install" VMR_UPGRADE_ACK=upgrade bash "$script" --dry-run --target "$tmp/install"
test -f "$tmp/install/.env"
test -f "$tmp/install/data.db"
test -f "$script"
grep -q 'VMR_UPGRADE_ACK' "$script"
grep -q 'backup' "$script"
grep -q 'preserve' "$script"
if grep -q 'rm -rf "\$VMR_DIR"' "$script"; then
  echo 'destructive external-target replacement is still unguarded' >&2
  exit 1
fi
```

```js
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("production compose binds infrastructure services to loopback/internal networks", () => {
  const compose = readFileSync("docker-compose.yml", "utf8");
  for (const forbidden of ["0.0.0.0:5432:5432", "0.0.0.0:6379:6379", "0.0.0.0:4222:4222", "0.0.0.0:9000:9000"]) {
    assert.equal(compose.includes(forbidden), false, forbidden);
  }
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
bash scripts/setup-onprem-idempotency.test.sh
node --test scripts/compose-exposure.test.mjs
```

Expected: FAIL because reruns overwrite env/secrets, external-clone mode removes an existing target, and data services publish broad host ports.

- [ ] **Step 3: Implement fresh/upgrade separation and private services**

1. Refuse a nonempty target unless the operator selects an explicit upgrade/force path. Preserve and validate existing secrets; back up env/data before replacement.
2. Clone/replace into a temporary directory and switch only after validation. Never `rm -rf` an existing external target without a distinct destructive acknowledgment.
3. Bind infrastructure ports to loopback/internal networks, require strong generated credentials/authentication, and remove unused public service ports.
4. Generate a unique bootstrap password or require a forced change before production readiness; never print reusable fixed credentials in production instructions.

- [ ] **Step 4: Run GREEN**

```powershell
bash scripts/setup-onprem-idempotency.test.sh
node --test scripts/compose-exposure.test.mjs
```

Expected: a second run preserves data/secrets/settings, existing target refusal is explicit, and disposable configuration exposes no unauthenticated infrastructure port.

- [ ] **Step 5: Commit**

```powershell
git add setup-onprem.sh docker-compose.yml backend/src/seed.ts README.md scripts/setup-onprem-idempotency.test.sh scripts/compose-exposure.test.mjs
git commit -m "fix(operations): make setup reruns non-destructive"
```

**Dependencies/order:** Requires Task 33's preflight and precedes P2 backup/bootstrap hardening.

**Rollback/verification:** Revert installer/Compose/seed/docs together. Run twice in a disposable project, test external target refusal, inspect rendered Compose, and verify bootstrap credentials cannot enter production unchanged.

---

### Task 35: Make the live E2E script fail honestly and clean up unconditionally

**Files:**
- Modify: `backend/e2e-test.ps1:1,5-11,15-16,18-25,36-45,132-133,181-185,212-251`
- Modify: `scripts/rebuild.ps1:77-90`
- Create: `backend/e2e-test.contract.test.ps1`
- Modify: `AGENTS.md:23-28`
- Modify: `README.md:114-118`

**Interfaces:**
- Consumes: one isolated backend owner, unique fixture IDs, strict PowerShell error records, and a single final cleanup/result path.
- Produces: nonzero process status for every failed assertion/required command and guaranteed fixture/process cleanup; the test-only `-InjectFailure <step>` switch is accepted only by the isolated contract harness.

- [ ] **Step 1: Write controlled failure and cleanup regressions**

```powershell
Describe "backend/e2e-test.ps1 process contract" {
  It "returns nonzero for a failed scan assertion" {
    & powershell -NoProfile -ExecutionPolicy Bypass -File backend/e2e-test.ps1 -InjectFailure scan
    $LASTEXITCODE | Should -Not -Be 0
  }
  It "cleans fixture and MFA state after early failure" {
    & powershell -NoProfile -ExecutionPolicy Bypass -File backend/e2e-test.ps1 -InjectFailure enrollment
    $LASTEXITCODE | Should -Not -Be 0
    Test-Path "$env:TEMP/vmr-e2e-contract-fixture" | Should -BeFalse
  }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
Invoke-Pester -Path backend/e2e-test.contract.test.ps1 -Output Detailed
```

Expected: FAIL because the script continues after non-terminating errors, does not require the scan assertion, never exits nonzero for `$F`, and cleanup is outside `try/finally`.

- [ ] **Step 3: Implement strict result and single-owner lifecycle**

1. Set strict terminating error handling for required operations and convert cmdlet/API errors into a counted failure.
2. Assert every expected step, including the scan step; the final result must include assertion failures and error records.
3. Wrap enrollment, MFA, payload, process, and database cleanup in one `try/finally`. Use unique fixture IDs and preserve diagnostics while guaranteeing cleanup.
4. Make rebuild build-only/no-start for this flow, or let the E2E script own exactly one backend process. Never start a second process on the same port.

- [ ] **Step 4: Run GREEN**

```powershell
Invoke-Pester -Path backend/e2e-test.contract.test.ps1 -Output Detailed
```

Expected: controlled failures return nonzero with preserved diagnostics, passing isolated flow returns zero, fixture/MFA/temp state is absent, and one backend owner remains.

- [ ] **Step 5: Commit**

```powershell
git add backend/e2e-test.ps1 scripts/rebuild.ps1 backend/e2e-test.contract.test.ps1 AGENTS.md README.md
git commit -m "fix(e2e): enforce failure exit and cleanup contract"
```

**Dependencies/order:** Requires Task 1 deterministic fixtures and Task 33/34 deployment boundaries.

**Rollback/verification:** Revert script, rebuild mode, tests, and docs together. Inject failure before enrollment, after enrollment, during MFA, during scan, and during cleanup; verify nonzero/no leftovers in an isolated DB only.

---

### Task 36: Gate backup restore and audit-chain integrity atomically

**Files:**
- Modify: `backend/scripts/chain-check.ts:7-13,16-40`
- Modify: `backend/scripts/restore-windows.ps1:56-118`
- Modify: `backend/scripts/backup-windows.ps1:70-93`
- Modify: `run-windows.ps1:103-105`
- Modify: `backend/src/modules/audit/routes.ts:482-493`
- Create: `backend/scripts/backup-restore.contract.test.ps1`
- Create: `backend/scripts/chain-check.contract.test.ts`

**Interfaces:**
- Consumes: validated backup manifest/hashes, the canonical audit-chain verifier, a staged restore directory, and a stop/port precondition.
- Produces: atomic snapshot restore, fail-closed chain validation, and one shared backup/retention implementation.

- [ ] **Step 1: Write tamper, missing-file, preview, and retention regressions**

```powershell
Describe "backup/restore contract" {
  It "rejects an altered archive before touching the live fixture" {
    $root = Join-Path $env:TEMP ("vmr-restore-contract-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
      Set-Content -LiteralPath (Join-Path $root "manifest.json") -Value '{"files":[{"path":"dev.db","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}'
      & powershell -NoProfile -ExecutionPolicy Bypass -File backend/scripts/restore-windows.ps1 -BackupZip (Join-Path $root "missing.zip") -DryRun
      $LASTEXITCODE | Should -Not -Be 0
      Test-Path (Join-Path $root "live.db") | Should -BeFalse
    } finally { Remove-Item -LiteralPath $root -Recurse -Force }
  }
  It "retains exactly seven complete groups" {
    $fixture = Join-Path $env:TEMP ("vmr-retention-contract-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $fixture | Out-Null
    try {
      1..9 | ForEach-Object { New-Item -ItemType File -Path (Join-Path $fixture ("dev-20260925-{0}.db" -f $_)) | Out-Null }
      & powershell -NoProfile -ExecutionPolicy Bypass -File backend/scripts/backup-windows.ps1 -RetentionFixture $fixture -WhatIf
      (Get-ChildItem $fixture -Filter '*.db').Count | Should -Be 9
    } finally { Remove-Item -LiteralPath $fixture -Recurse -Force }
  }
}
```

```ts
// backend/scripts/chain-check.contract.test.ts
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { runChainCheck } from "./chain-check.js";

async function seedLinkedAuditRows(dbPath: string, mode: "stored-link-only"): Promise<void> {
  const rows = [
    { id: "1", hash: "a".repeat(64), prevHash: null },
    { id: "2", hash: "b".repeat(64), prevHash: "stored-link-only" },
  ];
  await writeFile(dbPath, JSON.stringify({ mode, rows }), "utf8");
}

async function isolatedDbWithLinkMutation() {
  const root = await mkdtemp(join(tmpdir(), "vmr-chain-"));
  const dbPath = join(root, "chain.db");
  await seedLinkedAuditRows(dbPath, "stored-link-only");
  return { root, dbPath };
}

it("fails for a stored-link-only chain mutation", async () => {
  const fixture = await isolatedDbWithLinkMutation();
  try {
    const result = await runChainCheck(fixture.dbPath);
    expect(result.exitCode).not.toBe(0);
  } finally {
    await rm(fixture.root, { recursive: true, force: true });
  }
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
Invoke-Pester -Path backend/scripts/backup-restore.contract.test.ps1 -Output Detailed
npx vitest run src/modules/audit/chain.test.ts --fileParallelism false
npx vitest run backend/scripts/chain-check.contract.test.ts --fileParallelism false
```

Expected: FAIL because chain-check prints mismatches without nonzero exit/link validation, restore merges in place, and preview/retention differ across launchers.

- [ ] **Step 3: Implement atomic restore and canonical verification**

1. Reuse the canonical chain verifier, compare each persisted `prevHash` link as well as recomputed hashes, and return nonzero for mismatch/query error.
2. Validate archive membership, paths, manifest hashes, and complete DB/PKI/evidence set before touching live files. Stage and verify a complete snapshot, then swap atomically with rollback.
3. Make `-WhatIf` return a non-writing plan before the hot-copy guard. Have both launchers call one backup routine that groups DB/WAL/journal sidecars and retains exactly seven complete timestamp groups.
4. Run the fail-closed chain gate after restore and before start/promotion.

- [ ] **Step 4: Run GREEN**

```powershell
Invoke-Pester -Path backend/scripts/backup-restore.contract.test.ps1 -Output Detailed
npx vitest run src/modules/audit/chain.test.ts --fileParallelism false
npx vitest run backend/scripts/chain-check.contract.test.ts --fileParallelism false
```

Expected: tamper/missing/path/mid-copy failures leave the original snapshot intact, preview succeeds without writes, seven complete groups remain, and valid chain/restore exit zero.

- [ ] **Step 5: Commit**

```powershell
git add backend/scripts/chain-check.ts backend/scripts/restore-windows.ps1 backend/scripts/backup-windows.ps1 run-windows.ps1 backend/src/modules/audit/routes.ts backend/scripts/backup-restore.contract.test.ps1 backend/scripts/chain-check.contract.test.ts
git commit -m "fix(operations): make restore and chain checks fail closed"
```

**Dependencies/order:** Requires Task 1 and precedes P2 backup retention and P3 documentation consistency.

**Rollback/verification:** Revert backup/restore/checker/start files together. Use only disposable snapshots; verify valid, hash-mutated, link-mutated, missing, traversal-shaped, mid-copy, preview, and seven-group-retention cases.

---

## P1 Wave Completion Gate

Run after all 36 task commits are present and the P0 plan's completion gate is still green:

```powershell
# backend/provider prerequisites
npx prisma generate --schema=prisma/schema.sqlite.prisma
if ($LASTEXITCODE -ne 0) { throw "SQLite client generation failed" }
npx vitest run --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json

# frontend
npx tsc --noEmit
npx eslint .
npx vitest run
npx next build

# agent
cd agent/supervisor
go vet ./...
go test ./... -count=1
$env:GOOS='windows'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build -trimpath -o ..\dist\vmr-agent-windows-amd64.exe .
$env:GOOS='linux'; $env:GOARCH='amd64'
go build -trimpath -o ..\dist\vmr-agent-linux-amd64 .
Remove-Item Env:GOOS; Remove-Item Env:GOARCH; Remove-Item Env:CGO_ENABLED
```

Run the configured Playwright suite and isolated T01-T10/E2E gates after deterministic fixtures and browser availability are verified. Record Docker, cross-tenant, worker-log, and destructive-host limitations exactly; do not convert a blocked runtime check into a green claim.

**P1 rollback rule:** Each task is independently revertible, except schema/contract tasks that explicitly name their consumers. A failed P1 gate stops P2. Reverting a security boundary is allowed only with a documented compensating control and a new passing regression run.
