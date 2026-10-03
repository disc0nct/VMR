# Production-Readiness Audit Campaign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce a complete, evidence-backed defect ledger and ranked remediation queues for every VMR frontend route, backend route/persistence boundary, background worker, agent protocol path, and operational configuration.

**Architecture:** This plan covers Wave 0 and the read-only discovery work that determines the exact fix plans. Five isolated audit lanes run in parallel without editing source; the parent session owns deduplication, severity assignment, runtime correlation, and ledger commits. Confirmed P0, P1, P2, and P3 findings are then split into separate test-first remediation plans before implementation begins.

**Tech Stack:** Next.js 16, React 19, HeroUI v3, Tailwind CSS v4, Express 4, Prisma 5, TypeScript, Vitest 4, Playwright, Go 1.25, SQLite, PostgreSQL, Redis, PowerShell 5.1, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`

## Global Constraints

- All child sessions use model `opencode/space-bunny-free` with its default thinking variant. The parent session exposes no explicit variant, so child agents must not append `low`, `medium`, `high`, `xhigh`, or `max`.
- Discovery agents are read-only. They may inspect files, run tests, query safe APIs, and capture browser evidence, but they may not edit source or configuration.
- Preserve live `dev.db`, backups, enrolled identities, certificates, seed data, and host package state.
- Safe live reads and scan requests are allowed. Real remediation, destructive cleanup, live migrations, and identity replacement require separate user approval.
- Sources are UTF-8. Never rewrite `.ts`, `.tsx`, `.go`, or `.ps1` with PowerShell `Get-Content`/`Set-Content`.
- Keep `fileParallelism: false` in root, backend, and frontend Vitest configuration.
- Tests must use `backend/prisma/test.db`; they must never write `backend/prisma/dev.db`.
- Finding statuses come only from `backend/src/lib/statuses.ts`.
- Package identity comes only from the shared `finding-package` derivations.
- Risk and SLA values come only from `backend/src/lib/finding-risk.ts`.
- Version comparison remains dialect-aware through the canonical version helpers.
- Policy access remains behind `policyScoped` and `policiesScoped`.
- Evidence/task queries use the indexed denormalized fields maintained by `finding-index.ts` and `denormalize.ts`.
- Do not introduce a second package-status, task-status, policy-scope, tenant-scope, or version-comparison implementation.
- Frontend changes must preserve HeroUI v3 compound-component and Tailwind v4 conventions.
- `any` warnings in API payload types are not blanket cleanup targets; correctness and consistency take priority.
- Every confirmed source defect must have a regression test before its production fix, except where a test is demonstrably impossible; those exceptions require explicit evidence in the ledger.
- Every commit must pass the relevant targeted tests and leave the Git working tree clean.

## Plan Boundary

This plan implements the campaign's operating boundaries, Wave 0 baseline, five read-only audit lanes, cross-stack runtime verification, canonical triage, and creation of exact remediation plans. The spec's fix workflow, delivery waves, rollback, final verification gates, and final reporting are not skipped: Tasks 5-11 produce the confirmed inputs, and Task 12 creates the separate P0/P1/P2/P3 plans that execute those sections in severity order.

---

### Task 1: Create the campaign evidence ledger

**Files:**
- Create: `docs/audits/2026-09-24-production-readiness-findings.md`
- Create: `docs/audits/2026-09-24-baseline.md`

**Interfaces:**
- Consumes: The severity and evidence definitions in the approved campaign spec.
- Produces: Stable finding IDs and a baseline record consumed by every audit lane and remediation plan.

- [ ] **Step 1: Create the findings ledger**

Write `docs/audits/2026-09-24-production-readiness-findings.md` with these exact sections:

```markdown
# VMR Production-Readiness Findings

## Campaign Metadata
## Severity Summary
## Confirmed Findings
## Rejected Candidates
## Cross-Lane Duplicates
## Remediation Queues
## Verification Log
```

Use one row per confirmed finding with these columns:

```markdown
| ID | Severity | Subsystem | Status | File | Flow | Root Cause | Fix Commit | Verification |
```

Use prefixes `FE` for frontend, `BE` for backend/API/ORM, `WK` for workers, `AG` for agent, and `OP` for operations. Assign IDs sequentially within each prefix.

- [ ] **Step 2: Create the baseline record**

Write `docs/audits/2026-09-24-baseline.md` with:

```markdown
# VMR Production-Readiness Baseline

## Repository Snapshot
## Toolchain Versions
## Backend Gates
## Frontend Gates
## Agent Gates
## Schema Parity
## Runtime Health
## Initial Failures
```

Each gate records the exact command, exit code, test/file count, duration, and timestamp. Do not paraphrase a failing command as passing.

- [ ] **Step 3: Verify documentation formatting**

Run:

```powershell
git diff --check
Select-String -Path docs/audits/2026-09-24-production-readiness-findings.md -Pattern 'TBD|TODO|FIXME'
```

Expected: `git diff --check` emits no errors and `Select-String` emits no matches.

- [ ] **Step 4: Commit the evidence structure**

```powershell
git add docs/audits/2026-09-24-production-readiness-findings.md docs/audits/2026-09-24-baseline.md
git commit -m "docs(audit): initialize production-readiness evidence ledger"
```

---

### Task 2: Establish the backend baseline

**Files:**
- Modify: `docs/audits/2026-09-24-baseline.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `backend/package.json`
- Read: `backend/tsconfig.check.json`
- Read: `backend/prisma/schema.sqlite.prisma`
- Read: `backend/prisma/schema.prisma`

**Interfaces:**
- Consumes: The ledger and baseline documents from Task 1.
- Produces: Verified backend build/test/schema baseline and backend finding candidates with reproducible commands.

- [ ] **Step 1: Record repository and toolchain state**

Run from the repository root:

```powershell
git rev-parse HEAD
git status --short
node --version
npm --version
go version
```

Expected: a clean working tree before ledger-only changes are committed, Node 20 or newer, and a recorded Go version.

- [ ] **Step 2: Generate Prisma clients and run schema parity**

Run from `backend/`:

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx vitest run src/lib/pg-parity.test.ts --fileParallelism false
```

Expected: the SQLite Prisma client generates and the parity suite passes. The default `npx prisma generate` resolves `schema.prisma` and creates a PostgreSQL client, which is invalid for the Windows test database. If the command fails, record the exact assertion and open a `BE` finding.

- [ ] **Step 3: Run backend typecheck**

```powershell
npx tsc -p tsconfig.check.json --noEmit
```

Expected: exit code 0. Record duration and any diagnostics.

- [ ] **Step 4: Run the complete backend suite**

The test setup copies the ignored `backend/prisma/dev.db` baseline into `test.db`, and the MSU integration suite also expects the ignored signed fixture under `agent/dist/msu/`. On a fresh worktree, hydrate those ignored assets from the primary checkout before the suite; do not track or modify the primary checkout's copies.

```powershell
npx vitest run --fileParallelism false
```

Expected: all backend test files pass. Record exact file/test totals and duration. A failure caused by a missing ignored fixture is itself a baseline hermeticity finding.

- [ ] **Step 5: Build backend production output**

```powershell
npx tsc -p tsconfig.json
```

Expected: exit code 0. Do not delete or inspect generated `dist/` as a source of truth.

- [ ] **Step 6: Record results and commit**

Append exact outputs to `docs/audits/2026-09-24-baseline.md`. Add every reproducible failure to the ledger with a `BE` ID. Commit only if documentation changed:

```powershell
git add docs/audits/2026-09-24-baseline.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record backend production baseline"
```

---

### Task 3: Establish the frontend baseline

**Files:**
- Modify: `docs/audits/2026-09-24-baseline.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `frontend/package.json`
- Read: `frontend/tsconfig.json`
- Read: `frontend/eslint.config.mjs`
- Read: `frontend/app/globals.css`
- Read: `frontend/components/theme-provider.tsx`
- Read: `frontend/components/theme-toggle.tsx`

**Interfaces:**
- Consumes: The baseline and ledger documents.
- Produces: Verified frontend type, lint, test, and production-build baseline.

- [ ] **Step 1: Run frontend typecheck**

From `frontend/`:

```powershell
npx tsc --noEmit
```

Expected: exit code 0.

- [ ] **Step 2: Run ESLint without auto-fix**

```powershell
npx eslint .
```

Expected: zero errors. Record warning totals and confirm that no warning represents a correctness defect.

- [ ] **Step 3: Run the complete frontend unit suite**

```powershell
npx vitest run
```

Expected: all frontend test files pass. Record exact totals and duration.

- [ ] **Step 4: Run the production build**

```powershell
npx next build
```

Expected: all routes compile and prerender/dynamic classification succeeds. Record warnings exactly.

- [ ] **Step 5: Record results and commit**

Append the exact outcomes to the baseline and assign `FE` findings for reproducible failures.

```powershell
git add docs/audits/2026-09-24-baseline.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record frontend production baseline"
```

---

### Task 4: Establish agent and live-runtime baselines

**Files:**
- Modify: `docs/audits/2026-09-24-baseline.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `agent/supervisor/go.mod`
- Read: `scripts/rebuild.ps1`
- Read: `run-windows.ps1`
- Read: `stop-windows.ps1`

**Interfaces:**
- Consumes: The baseline and ledger documents.
- Produces: Agent verification results plus safe live health and frontend availability evidence.

- [ ] **Step 1: Run Go vet and tests**

From `agent/supervisor/`:

```powershell
go vet ./...
go test ./... -count=1
```

Expected: both commands exit 0.

- [ ] **Step 2: Build Windows and Linux agent binaries**

```powershell
go build -trimpath -o ..\dist\vmr-agent-windows-amd64.exe .
$env:GOOS='linux'
$env:GOARCH='amd64'
$env:CGO_ENABLED='0'
go build -trimpath -o ..\dist\vmr-agent-linux-amd64 .
Remove-Item Env:GOOS
Remove-Item Env:GOARCH
Remove-Item Env:CGO_ENABLED
```

Expected: both binaries build. Generated binaries remain untracked.

- [ ] **Step 3: Verify live service health**

```powershell
Invoke-RestMethod -Uri http://localhost:3001/health -TimeoutSec 5 | ConvertTo-Json -Depth 8
$frontend = Invoke-WebRequest -UseBasicParsing -Uri http://localhost:3000 -TimeoutSec 5
$frontend.StatusCode
```

Expected: backend health is `ok`; frontend status is 200. If either service is stale, use `scripts/rebuild.ps1` rather than starting a duplicate process.

- [ ] **Step 4: Record the live Lubuntu heartbeat safely**

Use the admin token and read-only device endpoint for `cmu46j3fm03akvfd4ojs8ny64`. Record hostname, last heartbeat age, and online state. Do not create or dispatch a remediation.

- [ ] **Step 5: Record results and commit**

Assign `AG` or `OP` findings to reproducible failures.

```powershell
git add docs/audits/2026-09-24-baseline.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record agent and runtime baseline"
```

---

### Task 5: Audit the frontend and UI/UX system

**Files:**
- Create: `docs/audits/2026-09-24-frontend.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `frontend/app/page.tsx`
- Read: `frontend/app/login/page.tsx`
- Read: `frontend/app/settings/page.tsx`
- Read: `frontend/app/remediations/page.tsx`
- Read: `frontend/app/scans/page.tsx`
- Read: `frontend/app/users/page.tsx`
- Read: `frontend/app/policies/page.tsx`
- Read: `frontend/app/audit/page.tsx`
- Read: `frontend/app/reports/page.tsx`
- Read: `frontend/app/findings/page.tsx`
- Read: `frontend/app/eol/page.tsx`
- Read: `frontend/app/posture/page.tsx`
- Read: `frontend/app/devices/page.tsx`
- Read: `frontend/app/integrations/page.tsx`
- Read: `frontend/app/devices/[id]/page.tsx`
- Read: `frontend/components/*.tsx`
- Read: `frontend/lib/*.ts`
- Read: `frontend/app/globals.css`

**Interfaces:**
- Consumes: Frontend baseline and the campaign evidence contract.
- Produces: Route-by-route UI findings, shared-component contract gaps, browser evidence, and `FE` ledger entries.

- [ ] **Step 1: Dispatch the frontend auditor**

Use one read-only child agent with model `opencode/space-bunny-free` and the default variant. Give it the exact route/component/lib lists from this task and require evidence for every reported issue.

- [ ] **Step 2: Audit shared interaction contracts**

Inspect remediation submission, KB modal, evidence panel/diff, delete confirmation, enrollment wizard, EOL exception modal, maintenance calendar, pagination, toast, RBAC controls, and status icon maps. Record one matrix row per interaction contract with columns for trigger, loading state, disabled state, success state, error state, cancel/close behavior, keyboard behavior, and route coverage.

- [ ] **Step 3: Audit every route statically**

For each route, verify:

```markdown
| Route | Data sources | Loading | Empty | Error | Permissions | Tables | Actions | Modals/drawers | Responsive | Accessibility | Finding IDs |
```

Check hierarchy, action placement, table overflow, sticky columns, text clipping, status semantics, destructive confirmations, duplicate actions, stale polling, and shared-helper bypasses.

- [ ] **Step 4: Fetch current HeroUI v3 and Next.js 16 documentation where component or framework behavior is uncertain**

Use the HeroUI v3 documentation server in this order: installation guide, component list, component docs, then source/styles only when needed. Use Context7 for current Next.js 16 and React 19 behavior. Do not rely on remembered APIs when the installed version differs.

- [ ] **Step 5: Run browser checks at three viewports**

Use the running production frontend and the admin session. Check desktop, tablet, and mobile widths for every route. Capture browser console errors, failed network requests, horizontal overflow, inaccessible focus, and inconsistent loading/error/empty states. Do not submit destructive or remediation actions.

- [ ] **Step 6: Write and commit the frontend audit**

`docs/audits/2026-09-24-frontend.md` must include route coverage, shared-contract matrices, screenshot references when needed, and a finding list using the approved evidence fields.

```powershell
git add docs/audits/2026-09-24-frontend.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record frontend and UI evidence"
```

---

### Task 6: Audit backend routes, security, and ORM state

**Files:**
- Create: `docs/audits/2026-09-24-backend.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `backend/src/main.ts`
- Read: `backend/src/middleware/*.ts`
- Read: `backend/src/modules/*/routes.ts`
- Read: `backend/src/lib/*.ts`
- Read: `backend/prisma/schema.sqlite.prisma`
- Read: `backend/prisma/schema.prisma`
- Read: `backend/prisma/migrations/**/migration.sql`

**Interfaces:**
- Consumes: Backend baseline and approved evidence contract.
- Produces: API/ORM audit matrix, security/state findings, and `BE` ledger entries.

- [ ] **Step 1: Dispatch the backend auditor**

Use one read-only child agent with model `opencode/space-bunny-free` and default variant. Require complete route inventory and proof for every security/state claim.

- [ ] **Step 2: Inventory every HTTP route**

For each Express router record method, path, auth mode, role gate, tenant gate, validation schema, database operation, transaction/CAS behavior, response status, failure semantics, and owning test file. Missing route tests become findings or explicit test gaps.

- [ ] **Step 3: Audit write failover semantics**

Search every POST, PUT, PATCH, and DELETE handler for `withDb(`. A configured `DATABASE_URL` plus a primary-write failure must not fall through to an empty memory store and appear as success, missing data, or false not-found. Verify use of `withDbWrite` or an equivalent fail-closed helper.

- [ ] **Step 4: Audit ORM and state invariants**

Check both Prisma schemas for model parity, indexes, unique constraints, cascade behavior, JSON representation, nullable fields, denormalized evidence/task fields, status fields, and migration/schema agreement. Trace every finding/task status write against the canonical status modules.

- [ ] **Step 5: Audit security and resource behavior**

Check tenant isolation, role enforcement, device identity, SSRF, request limits, secret leakage, audit writes, pagination caps, export scope, N+1 paths, unbounded reads, blocking CPU work, report generation, and error-body leakage.

- [ ] **Step 6: Run targeted static and dynamic probes**

Use existing test suites first. Add no new tests during discovery. For suspected defects, use safe read-only API calls or existing isolated fixtures and record the exact request and response.

- [ ] **Step 7: Write and commit the backend audit**

`docs/audits/2026-09-24-backend.md` must include the route matrix, ORM comparison, security checks, performance observations, and evidence-backed findings.

```powershell
git add docs/audits/2026-09-24-backend.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record backend API and ORM evidence"
```

---

### Task 7: Audit background workers and asynchronous processing

**Files:**
- Create: `docs/audits/2026-09-24-workers.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `backend/src/main.ts`
- Read: `backend/src/worker/slaChecker.ts`
- Read: `backend/src/worker/ingest-queue.ts`
- Read: `backend/src/worker/task-timeouts.ts`
- Read: `backend/src/worker/auto-dispatch.ts`
- Read: `backend/src/worker/scan-scheduler.ts`
- Read: `backend/src/worker/scan-watchdog.ts`
- Read: `backend/src/worker/epss-refresh.ts`
- Read: `backend/src/worker/msrc-refresh.ts`
- Read: `backend/src/worker/posture-sweep.ts`
- Read: `backend/src/worker/offline-bundle-gc.ts`
- Read: `backend/src/worker/command-bus.ts`
- Read: `backend/src/worker/trivy-release.ts`
- Read: `backend/src/worker/lifecycle-feed.ts`

**Interfaces:**
- Consumes: Backend baseline and evidence contract.
- Produces: Worker inventory, concurrency/recovery matrix, and `WK` ledger entries.

- [ ] **Step 1: Dispatch the worker auditor**

Use one read-only child agent with model `opencode/space-bunny-free` and default variant.

- [ ] **Step 2: Build the worker lifecycle matrix**

For every worker record import side effect, timer/loop mechanism, first-run behavior, overlap guard, lease/CAS condition, query bounds, retry/backoff, terminal states, external calls, shutdown behavior, and associated tests.

- [ ] **Step 3: Audit cross-worker races**

Trace overlapping ownership of remediation tasks, scans, ingest jobs, SLA state, timeouts, auto-dispatch, offline bundles, posture sweeps, lifecycle refreshes, and command delivery. Identify check-then-act sequences without CAS or transactions.

- [ ] **Step 4: Audit crash and poison-item behavior**

Verify jobs survive process restart, malformed records do not stop later records, external failures back off, dead jobs remain observable, paging cannot skip or duplicate records, and shutdown does not strand in-progress state.

- [ ] **Step 5: Run existing worker tests and safe runtime observation**

Run all `backend/src/worker/*.test.ts` files through the normal non-parallel suite. Observe current logs without changing live state and correlate any repeated warning with its source.

- [ ] **Step 6: Write and commit the worker audit**

```powershell
git add docs/audits/2026-09-24-workers.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record worker reliability evidence"
```

---

### Task 8: Audit the Go agent and server command protocol

**Files:**
- Create: `docs/audits/2026-09-24-agent.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `agent/supervisor/main.go`
- Read: `agent/supervisor/collectors.go`
- Read: `agent/supervisor/managers.go`
- Read: `agent/supervisor/packages.go`
- Read: `agent/supervisor/posture.go`
- Read: `agent/supervisor/failover.go`
- Read: `agent/supervisor/est.go`
- Read: `agent/supervisor/decode.go`
- Read: `agent/supervisor/decode_windows.go`
- Read: `agent/supervisor/disk_windows.go`
- Read: `agent/supervisor/disk_unix.go`
- Read: `agent/supervisor/service_windows.go`
- Read: `agent/supervisor/agentlog.go`
- Read: `backend/src/modules/agent/routes.ts`
- Read: `backend/src/modules/inventory/routes.ts`
- Read: `backend/src/modules/remediation/routes.ts`
- Read: `backend/src/lib/agent-binary.ts`
- Read: `backend/src/lib/mtls.ts`
- Read: `backend/src/lib/net.ts`

**Interfaces:**
- Consumes: Agent baseline and evidence contract.
- Produces: Bidirectional protocol matrix and `AG` findings.

- [ ] **Step 1: Dispatch the agent auditor**

Use one read-only child agent with model `opencode/space-bunny-free` and default variant.

- [ ] **Step 2: Build the command lifecycle matrix**

For each action record server dispatch fields, agent signature validation, execution guard, acknowledgement/result format, result idempotency, terminal status, timeout, retry behavior, and UI diagnosis mapping.

- [ ] **Step 3: Audit OS and package-manager routing**

Verify distro detection, manager discovery, Windows build-family routing, kernel-pinned package rules, command argument construction, shell escaping, exit-code/stdout/stderr capture, timeout cancellation, and partial-output preservation.

- [ ] **Step 4: Audit security and origin checks**

Check enrollment secret handling, mTLS/certificate pinning, token fallback, server-origin validation for bundles, download redirects, archive extraction, command signature canonicalization, log redaction, and update/bundle trust boundaries.

- [ ] **Step 5: Audit local state and restart behavior**

Check persisted task IDs, deduplication, in-flight state, retry backoff, inventory size limits, partial inventory fallback, posture collection, disk cleanup, service installation, and upgrade/rollback behavior.

- [ ] **Step 6: Run Go tests and protocol compatibility checks**

Use the existing Go suite. Where server and agent field names differ, add the mismatch to the protocol matrix with both exact names and file/line evidence.

- [ ] **Step 7: Write and commit the agent audit**

```powershell
git add docs/audits/2026-09-24-agent.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record agent and protocol evidence"
```

---

### Task 9: Audit operations, configuration, CI, and documentation

**Files:**
- Create: `docs/audits/2026-09-24-operations.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `.github/workflows/ci.yml`
- Read: `package.json`
- Read: `package-lock.json`
- Read: `backend/package.json`
- Read: `frontend/package.json`
- Read: `agent/supervisor/go.mod`
- Read: `docker-compose.yml`
- Read: `playwright.config.ts`
- Read: `run-windows.ps1`
- Read: `run-windows.bat`
- Read: `stop-windows.ps1`
- Read: `scripts/rebuild.ps1`
- Read: `scripts/build-agents.ps1`
- Read: `backend/e2e-test.ps1`
- Read: `backend/.env.example`
- Read: `AGENTS.md`
- Read: `README.md`

**Interfaces:**
- Consumes: All baseline results and evidence contracts.
- Produces: Configuration-drift matrix and `OP` findings.

- [ ] **Step 1: Dispatch the operations auditor**

Use one read-only child agent with model `opencode/space-bunny-free` and default variant.

- [ ] **Step 2: Compare executable contracts with documentation**

For every run/build/test/migrate/seed/rebuild/stop command, compare the actual script with README, AGENTS, package scripts, and CI. Record contradictions with both paths and lines.

- [ ] **Step 3: Audit secrets, production boot, and provider duality**

Check default-secret refusal, TLS file requirements, CORS behavior, environment precedence, SQLite/Postgres handling, migration locking, backup retention, and test isolation.

- [ ] **Step 4: Audit Windows process and encoding behavior**

Check port ownership, stale process termination, service restart after successful build only, PowerShell 5.1 compatibility, UTF-8 handling, path quoting, exit-code propagation, and log locations.

- [ ] **Step 5: Audit CI and dependency hygiene**

Check root-only install, Prisma generation, test parallelism, Playwright exclusion/inclusion, E2E cleanup, Go cross-builds, action versions, dependency warnings, and generated artifact exclusion.

- [ ] **Step 6: Write and commit the operations audit**

```powershell
git add docs/audits/2026-09-24-operations.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record operations and configuration evidence"
```

---

### Task 10: Run cross-stack dynamic verification

**Files:**
- Create: `docs/audits/2026-09-24-runtime.md`
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: `frontend/tests/e2e.spec.ts`
- Read: `playwright.config.ts`
- Read: `backend/e2e-test.ps1`

**Interfaces:**
- Consumes: Running production stack and all static audit matrices.
- Produces: Runtime/browser evidence and correlated `FE`, `BE`, `WK`, `AG`, or `OP` findings.

- [ ] **Step 1: Run isolated backend E2E**

Stop live services cleanly, run `backend/e2e-test.ps1`, and confirm its self-cleanup removes its fixture device. Then restart production services through the repository scripts.

Expected: every E2E assertion passes and no fixture device remains.

- [ ] **Step 2: Run Playwright flows**

Run the configured Playwright suite against the production frontend/backend. Record failures, console errors, failed requests, and screenshot paths.

- [ ] **Step 3: Exercise safe live read paths**

Log in as admin and inspect dashboard, findings, remediations, devices, device detail, scans, audit, reports, posture, EOL, policies, integrations, settings, and users. Verify tenant-scoped totals, status transitions, evidence panels, and API error rendering.

- [ ] **Step 4: Request one safe live scan**

Request a scan for `cmu46j3fm03akvfd4ojs8ny64`, wait for agent heartbeat and scan completion, and inspect job/ingest logs. Do not dispatch remediation.

- [ ] **Step 5: Observe runtime logs**

Record unhandled rejections, worker exceptions, database failover warnings, repeated retries, orphaned commands, and abnormal status transitions. Do not infer a defect from a single expected warning without source proof.

- [ ] **Step 6: Write and commit runtime evidence**

```powershell
git add docs/audits/2026-09-24-runtime.md docs/audits/2026-09-24-production-readiness-findings.md
git commit -m "docs(audit): record cross-stack runtime evidence"
```

---

### Task 11: Deduplicate, reproduce, and rank all findings

**Files:**
- Modify: `docs/audits/2026-09-24-production-readiness-findings.md`
- Modify: `docs/audits/2026-09-24-frontend.md`
- Modify: `docs/audits/2026-09-24-backend.md`
- Modify: `docs/audits/2026-09-24-workers.md`
- Modify: `docs/audits/2026-09-24-agent.md`
- Modify: `docs/audits/2026-09-24-operations.md`
- Modify: `docs/audits/2026-09-24-runtime.md`

**Interfaces:**
- Consumes: All audit documents.
- Produces: A canonical ledger with no duplicate IDs, rejected candidates, stable severities, and remediation queues.

- [ ] **Step 1: Normalize every candidate**

Assign one subsystem prefix and one stable ID. Merge reports that share a root cause, but preserve all affected flows in the blast-radius field.

- [ ] **Step 2: Verify each P0/P1 candidate**

Require a failing test, reproducible request/timer/browser sequence, or direct static proof tied to a reachable production path. Downgrade or reject candidates that depend on an impossible state.

- [ ] **Step 3: Apply severity definitions consistently**

A cosmetic difference is not P1. A visible inconsistency is not automatically P2. Security, data integrity, wrong remediation, and silent state transitions take precedence over visual severity.

- [ ] **Step 4: Populate remediation queues**

List every confirmed P0, P1, P2, and P3 ID in the ledger. Record rejected candidates and the reason they were rejected. No candidate may remain in an unclassified section.

- [ ] **Step 5: Check ledger completeness**

```powershell
Select-String -Path docs/audits/2026-09-24-production-readiness-findings.md -Pattern 'TBD|TODO|FIXME|unclassified'
git diff --check
```

Expected: no placeholder or unsupported-candidate markers.

- [ ] **Step 6: Commit the canonical ledger**

```powershell
git add docs/audits
git commit -m "docs(audit): rank and deduplicate production findings"
```

---

### Task 12: Create exact remediation plans and hand off implementation

**Files:**
- Create: `docs/superpowers/plans/2026-09-24-p0-remediation.md` when P0 findings exist
- Create: `docs/superpowers/plans/2026-09-24-p1-remediation.md` when P1 findings exist
- Create: `docs/superpowers/plans/2026-09-24-p2-remediation.md` when P2 findings exist
- Create: `docs/superpowers/plans/2026-09-24-p3-remediation.md` when P3 findings exist
- Read: `docs/audits/2026-09-24-production-readiness-findings.md`
- Read: all subsystem audit documents

**Interfaces:**
- Consumes: The canonical ranked ledger.
- Produces: Exact file-level, test-first remediation plans for subsequent implementation waves.

- [ ] **Step 1: Create one plan per non-empty severity queue**

Each task in a remediation plan must name exact files, interfaces, failing test code, command, expected failure, minimal implementation, passing command, and focused commit message. No remediation plan may contain speculative work or duplicate findings.

- [ ] **Step 2: Split plans by independent ownership**

If frontend, backend, worker, agent, and operations fixes can proceed without shared-file conflicts, keep them as separate tasks that can be reviewed independently. Sequence shared schema/contract changes before their consumers.

- [ ] **Step 3: Self-review every remediation plan**

Verify complete spec coverage, no placeholders, and consistent function/type names. Confirm that each production change has a regression test or a documented reason a test is impossible.

- [ ] **Step 4: Commit the remediation plans**

```powershell
$plans = Get-ChildItem docs/superpowers/plans/2026-09-24-p*-remediation.md
if ($plans) {
  git add -- $plans.FullName
  git commit -m "docs(audit): plan ranked production remediations"
}
```

- [ ] **Step 5: Begin P0 execution before P1**

Use subagent-driven development with the same model/default variant. Require two-stage review for every implementation task. Do not begin a lower severity wave while a higher severity finding is open.

---

## Campaign Completion Checklist

- [ ] Every frontend route and shared interaction contract has an audit row.
- [ ] Every backend route and ORM invariant has an audit row.
- [ ] Every imported worker has overlap, recovery, paging, and observability evidence.
- [ ] Every agent command family has a bidirectional protocol row.
- [ ] Operations, CI, Windows scripts, docs, secrets, and provider duality are reconciled.
- [ ] Safe browser, E2E, and live runtime checks are recorded.
- [ ] Every candidate is confirmed, rejected, or merged with evidence.
- [ ] P0/P1 counts are zero; any blocked item is escalated and prevents a zero-known-critical-defect completion claim.
- [ ] Final backend, frontend, Go, schema, build, browser, E2E, and runtime gates pass.
- [ ] An independent same-model quality pass and code review are complete.
- [ ] The working tree is clean and final evidence is committed.
