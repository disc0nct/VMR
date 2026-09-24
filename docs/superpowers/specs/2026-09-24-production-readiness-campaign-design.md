# VMR Production-Readiness Campaign Design

**Date:** 2026-09-24  
**Status:** Approved design  
**Scope:** Full-stack UI/UX, backend/API/ORM, workers, agent communication, operations, and production verification

## 1. Objective

Raise VMR to a demonstrably reliable production standard by finding, reproducing, ranking, and resolving defects across the entire platform. The campaign will produce verifiable evidence rather than an unsupported claim of literal perfection.

A successful campaign has:

- Zero known P0 or P1 findings.
- Passing backend, frontend, agent, schema-parity, browser, and live E2E gates.
- No known unhandled runtime errors, silent write failures, tenant leakage, or cross-module state divergence.
- Consistent interaction, status, table, modal, evidence-panel, error-state, and theme contracts across all frontend routes.
- Documented residual operational limitations where external dependencies or host limitations prevent stronger guarantees.

## 2. Operating Boundaries

The campaign uses staged, verified fixes with focused commits.

Preserved during the campaign:

- Live `dev.db` and its backups.
- Enrolled device identities and certificates.
- Seed users, tenants, policies, and platform data.
- Current product visual identity.
- Safe live reads and scans.

Not authorized without separate explicit approval:

- Destructive live remediation actions.
- Enrollment reset or identity replacement.
- Data cleanup or migrations against the live database.
- Changes that intentionally alter host package state.

## 3. Campaign Architecture

The approved approach is a risk-based staged campaign:

1. Establish a verified baseline.
2. Run parallel, read-only domain audits.
3. Reproduce, deduplicate, and rank findings.
4. Fix confirmed issues in P0, P1, P2, and P3 waves.
5. Verify every wave before advancing.
6. Run a final independent quality and code-review pass.

The alternatives were rejected:

- Domain-by-domain vertical slices are easier to review per feature but slower and weaker at finding cross-module races.
- A single broad sweep starts faster but has poor causal isolation and higher regression risk.

## 4. Audit Workstreams

All child audit sessions use the same model and model thinking variant as the parent session.

### 4.1 Frontend and UI/UX

Audit every route and shared component for:

- Information hierarchy and action placement.
- Table density, overflow, clipping, line clamping, sticky columns, and responsive behavior.
- Modal, drawer, confirmation, and evidence-panel behavior.
- Status icon, label, color, and semantic consistency.
- Loading, empty, error, stale, retry, and permission-denied states.
- Theme tokens, light/dark behavior, contrast, focus visibility, and keyboard access.
- Duplicate or divergent remediation, scan, delete, approval, and evidence contracts.
- Client polling, stale closures, generation guards, duplicate requests, and race conditions.
- API error mapping and leakage of internal details.

### 4.2 Backend, API, and ORM

Audit every route module, middleware, and persistence boundary for:

- Authentication, authorization, role, tenant, and device-identity boundaries.
- Zod validation and HTTP semantics.
- Transactions, compare-and-swap guards, idempotency, and duplicate requests.
- Prisma relations, indexes, cascades, and SQLite/Postgres parity.
- Pagination, exports, reports, and large payload behavior.
- N+1 queries, unbounded reads, blocking work, and operational bottlenecks.
- Silent catches, memory-store failover, inaccurate success/failure responses, and unhandled promise rejections.
- Status transitions and cross-module state synchronization.

### 4.3 Workers and Asynchronous Processing

Audit every self-scheduled worker for:

- Timer overlap, duplicate scheduling, and lifecycle import behavior.
- Singleton ownership, leases, CAS, and stale-worker recovery.
- Retry, backoff, timeout, and terminal-state handling.
- Keyset/cursor paging and shutdown-safe iteration.
- Idempotency across restarts and repeated inputs.
- Rate limiting and external API pressure.
- Observability for skipped, failed, dead, and exhausted work.
- Cross-worker state races.

### 4.4 Agent and Command Channel

Audit both sides of the protocol for:

- Enrollment and device authentication.
- Command signing, verification, dispatch, acknowledgement, and result handling.
- Duplicate or stale command execution.
- OS/build-family binary routing.
- Manager discovery, command execution, timeouts, and output capture.
- Version parsing and package identity derivation.
- Origin and offline-bundle validation.
- Local persistence and restart behavior.
- Protocol mismatch and backward-compatibility risks.

### 4.5 Operations and Configuration

Audit:

- Environment loading and secret handling.
- SQLite and PostgreSQL parity.
- Migration, backup, restore, and seed procedures.
- CI workflow and root workspace install contract.
- Windows run, stop, and rebuild scripts.
- Docker configuration and production boot requirements.
- Health/readiness semantics and stale-process prevention.
- Logging, health output, and operational diagnostics.
- Dependency and build warnings.
- Documentation accuracy against executable behavior.

## 5. Finding Evidence Contract

Every candidate issue must include:

- Severity.
- Exact file and line.
- Affected user or operational flow.
- Reproduction steps or static proof.
- Root cause.
- Blast radius.
- Recommended fix.
- Regression test strategy.

Duplicate reports are merged. Unsupported speculation is discarded. Read-only auditors may not edit files.

### 5.1 Severity

- **P0:** security breach, data loss/corruption, unsafe external action, or platform-wide outage.
- **P1:** incorrect state or remediation, silent failure, race, persistent inconsistency, or user-blocking runtime fault.
- **P2:** significant UI/UX inconsistency, performance bottleneck, observability gap, or operational fragility.
- **P3:** maintainability, documentation, or cosmetic polish.

## 6. Remediation Workflow

Each confirmed issue follows this workflow:

1. Add or extend a failing regression test where practical.
2. Apply the smallest root-cause fix that preserves existing contracts.
3. Run targeted tests and the full affected workspace suite.
4. Typecheck and production-build.
5. Rebuild the affected running service.
6. Run safe live smoke checks and isolated E2E fixtures.
7. Record verification evidence.
8. Create one focused commit.
9. Re-run cross-wave regression gates before advancing.

Database changes require:

- Matching SQLite and PostgreSQL Prisma schemas.
- A reviewed migration.
- Backfill and rollback reasoning.
- SQLite/Postgres verification.
- Live database backup before any separately approved application.

UI changes require:

- Automated behavior verification.
- Desktop, tablet, and mobile visual checks.
- Keyboard and focus verification.
- Regression checks for shared components and consuming routes.

Worker changes require:

- Overlap tests.
- Retry/idempotency tests.
- Restart or crash-recovery coverage where relevant.

Agent protocol changes require matching Go and server tests.

## 7. Delivery Waves

- **Wave 0 — Baseline:** clean tree, build/test status, live health, route inventory, worker inventory, schema parity, and dependency inventory.
- **Wave 1 — P0:** all confirmed P0 findings.
- **Wave 2 — P1:** all confirmed P1 findings.
- **Wave 3 — P2:** UI/UX consistency, performance, and operational reliability.
- **Wave 4 — P3:** maintainability, documentation, and polish.
- **Final gate:** full verification and independent review.

A wave cannot be declared complete while any confirmed issue in that severity class remains open or lacks regression coverage where practical.

## 8. Final Verification Gates

Backend:

- `npx prisma generate`
- Typecheck with `tsconfig.check.json`
- Full Vitest suite with file parallelism disabled
- Production TypeScript build

Frontend:

- TypeScript typecheck
- ESLint
- Full Vitest suite
- Production Next.js build
- Playwright browser flows and responsive visual checks

Agent:

- `go vet ./...`
- `go test ./... -count=1`
- Windows and Linux builds

Repository:

- SQLite/Postgres schema parity
- CI configuration consistency
- No generated or temporary artifacts tracked
- Clean Git status after committed waves

Runtime:

- Backend and frontend production builds healthy
- Live E2E suite passes
- Safe live reads and scans succeed
- No unhandled rejection or fatal worker error during the observation window
- Independent same-model quality review completed
- Code-review findings resolved or explicitly documented

## 9. Rollback and Change Control

Each wave is commit-sized and independently revertible. A failed gate stops promotion to the next wave. If a live migration or destructive test becomes necessary, work pauses for explicit user approval.

## 10. Reporting

The campaign maintains a concise findings ledger containing severity, evidence, status, fix commit, and verification. Final reporting lists:

- Fixed findings by severity and subsystem.
- Verification evidence.
- Remaining P2/P3 work, if any.
- External or operational limitations.
- Recommended next production-hardening investments.
