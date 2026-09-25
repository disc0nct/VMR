# P2 Production Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Resolve the 47 canonical P2 performance, UI/UX, accessibility, observability, and operational-fragility findings after P0 and P1 are green.

**Architecture:** Apply bounded resource policies and stable worker cursors before polishing route behavior. Shared error, permission, query-state, and scope contracts are implemented once and consumed by their pages. The report-period task includes an explicit product decision gate; it does not assume an unrecorded period semantics.

**Tech Stack:** Next.js 16, React 19, HeroUI v3, Tailwind CSS v4, Express 4, Prisma 5, TypeScript 5, Vitest 4, Playwright, Go 1.27, SQLite, PostgreSQL, Redis, optional NATS, PowerShell 5.1, Bash, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`

## Global Constraints

- Treat `docs/audits/2026-09-24-production-readiness-findings.md` as the canonical authority; this plan owns only the 47 P2 rows named by its task headings.
- Execute P0, then P1, then this P2 plan, then P3. Do not begin P3 while any P0-P2 finding remains open.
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
- Resource limits must be enforced before unbounded reads, allocations, extraction, exports, or fleet loops; truncation and failure must be explicit.
- Every commit passes its targeted tests, the affected typecheck/build gate, and leaves the Git working tree clean.
- Do not weaken P0 origin, envelope, dry-run, result-attestation, failover, or kernel-safety guarantees to make a P2 test pass.

## Canonical Ownership

| Task | Canonical IDs |
| ---: | --- |
| 1 | `BE-001` |
| 2 | `BE-025`, `FE-018` |
| 3 | `BE-026` |
| 4 | `BE-034` |
| 5 | `FE-006` |
| 6 | `FE-007`, `FE-010` |
| 7 | `FE-008`, `FE-009`, `FE-024` |
| 8 | `FE-011`, `FE-012`, `FE-013` |
| 9 | `FE-014` |
| 10 | `FE-015` |
| 11 | `FE-016`, `FE-017` |
| 12 | `FE-019` |
| 13 | `FE-020`, `FE-021` |
| 14 | `FE-022` |
| 15 | `FE-023` |
| 16 | `WK-009`, `WK-015` |
| 17 | `WK-010` |
| 18 | `WK-014`, `WK-016`, `WK-021` |
| 19 | `WK-017` |
| 20 | `WK-018`, `WK-019` |
| 21 | `WK-020` |
| 22 | `WK-022` |
| 23 | `WK-024` |
| 24 | `WK-026` |
| 25 | `WK-027` |
| 26 | `AG-024` |
| 27 | `AG-026` |
| 28 | `OP-009`, `OP-010`, `OP-011` |
| 29 | `OP-015` |
| 30 | `OP-017`, `OP-018` |
| 31 | `OP-019`, `OP-020` |

---

### Task 1: Bound full audit-chain verification without weakening tamper detection

**Files:**
- Modify: `backend/src/modules/audit/chain.test.ts:25-41,57-59`
- Modify: `backend/src/modules/audit/routes.ts:305-325`
- Modify: `backend/src/modules/audit/routes.ts:333-397`
- Create: `backend/src/modules/audit/chain-budget.test.ts`
- Modify: `backend/src/modules/audit/pagination.test.ts`

**Interfaces:**
- Consumes: deterministic copied audit chain, event count, and the existing `verifyChainDetailed()` contract.
- Produces: a bounded verification execution path with `CHAIN_VERIFY_BUDGET_MS = 15000`, explicit measurement metadata, and unchanged tamper verdict.

- [ ] **Step 1: Write a deterministic large-chain timing/tamper test**

```ts
it("keeps large-chain verification within its explicit budget and still detects tampering", async () => {
  const db = await copiedLargeChain(100_000);
  const first = await measureVerify(db);
  expect(first.events).toBe(100_000);
  expect(first.elapsedMs).toBeLessThanOrEqual(15000);
  await tamperOneHash(db);
  expect((await verify(db)).chainValid).toBe(false);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/audit/chain-budget.test.ts src/modules/audit/chain.test.ts --fileParallelism false
```

Expected: FAIL or time out intermittently because the endpoint recomputes the full chain without a stable performance budget and the existing tests inherit the same cost.

- [ ] **Step 3: Implement bounded measurement and safe reduction**

1. Define `CHAIN_VERIFY_BUDGET_MS = 15000` in the test/config contract and measure verification phases on the deterministic large chain.
2. Where possible, reduce repeated parsing/hash work with a streaming/verified checkpoint that still recomputes the complete chain for the authoritative verdict. Do not return `chainValid:true` from a partial scan.
3. Return measurement metadata (`events`, `checkedAt`, `durationMs`, `budgetMs`) without changing the existing verdict shape. Make the budget explicit and fail the performance regression rather than weakening tamper detection.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/modules/audit/chain-budget.test.ts src/modules/audit/chain.test.ts src/modules/audit/pagination.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: repeated large-chain runs stay within the recorded budget, valid/tampered controls remain correct, and pagination behavior is unchanged.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/audit/chain.test.ts backend/src/modules/audit/chain-budget.test.ts backend/src/modules/audit/routes.ts backend/src/modules/audit/pagination.test.ts
git commit -m "fix(audit): bound full-chain verification cost"
```

**Dependencies/order:** Requires deterministic test data from P1 Task 1. Keep separate from the later operations integrity checker.

**Rollback/verification:** Revert the measurement/reduction commit and rerun the tamper controls. Record timings from the isolated copied chain, never from the live audit database.

---

### Task 2: Normalize backend errors and require typed frontend action status

**Files:**
- Modify: `backend/src/modules/integration/routes.ts:182-185,200-203,314-316,371-373,486-487`
- Modify: `backend/src/modules/lifecycle/routes.ts:506-517`
- Modify: `backend/src/modules/settings/routes.ts:277-283`
- Modify: `frontend/components/toast.tsx:24-45`
- Modify: `frontend/app/users/page.tsx:120-124,289`
- Modify: `frontend/app/findings/page.tsx:322-334,727-743`
- Modify: `frontend/app/remediations/page.tsx:403-449`
- Modify: `backend/src/modules/integration/error-shape.test.ts`
- Modify: `frontend/components/api.test.ts`
- Create: `frontend/components/toast-status.test.tsx`

**Interfaces:**
- Consumes: `VmrError`/`toErrorBody()` and a typed action result `{ok, status, message, correlationId}`.
- Produces: stable server error envelopes and `PopupToast` danger/success semantics that never depend on English substring inference.

- [ ] **Step 1: Write raw-error and phrase-vocabulary regressions**

```ts
it.each([
  "SELECT * FROM secret_table",
  "C:\\\\private\\\\path",
  "https://user:pass@example.invalid",
])("does not expose raw exception text %s", async (secret) => {
  const res = await failingIntegrationRequest(secret);
  expect(JSON.stringify(res.body)).not.toContain(secret);
  expect(res.body.error.code).toBe("INTERNAL");
});
```

```tsx
it.each(["Couldn't", "Cannot", "Permission denied", "HTTP 403"])("renders %s as danger", (message) => {
  render(<PopupToast message={message} />);
  expect(screen.getByRole("alert")).toHaveAttribute("data-status", "danger");
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/integration/error-shape.test.ts src/modules/lifecycle/kb-fetch.test.ts src/modules/settings/package-mirror.test.ts --fileParallelism false
npx vitest run components/toast-status.test.tsx components/api.test.ts
```

Expected: FAIL because route catches interpolate exception text and the toast infers only a narrow phrase list.

- [ ] **Step 3: Implement one error contract**

1. Replace raw route catch responses with `toErrorBody()`/`VmrError`; log full details server-side with a correlation ID and return only stable code/message.
2. Require callers to pass an explicit toast status, or centralize `toastFromError(error)` that maps status/code without prose matching. Keep success/danger TTL and live-region behavior deterministic.
3. Update the cited callers and preserve existing API error status codes.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/modules/integration/error-shape.test.ts src/modules/lifecycle/kb-fetch.test.ts src/modules/settings/package-mirror.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
# frontend/
npx vitest run components/toast-status.test.tsx components/api.test.ts
npx tsc --noEmit
```

Expected: sentinel secrets never reach clients, all failure phrases are danger, success remains success, and both workspace gates pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/integration/routes.ts backend/src/modules/lifecycle/routes.ts backend/src/modules/settings/routes.ts backend/src/modules/integration/error-shape.test.ts frontend/components/toast.tsx frontend/app/users/page.tsx frontend/app/findings/page.tsx frontend/app/remediations/page.tsx frontend/components/toast-status.test.tsx frontend/components/api.test.ts
git commit -m "fix(errors): normalize API and action failure contracts"
```

**Dependencies/order:** Requires P1 Task 15's error funnel. Apply before remaining route-specific P2 consumers.

**Rollback/verification:** Revert backend and frontend error contracts together. Verify each cited route and all failure phrases, correlation IDs, success TTL, and danger live-region behavior.

---

### Task 3: Enforce shared query, streaming, and fleet resource budgets

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:441-482`
- Modify: `backend/src/modules/report/routes.ts:613-644`
- Modify: `backend/src/modules/posture/routes.ts:463-505,622-648`
- Modify: `backend/src/modules/report/evidence.ts:169-198`
- Modify: `backend/src/modules/agent/routes.ts:610-648`
- Modify: `backend/src/modules/settings/routes.ts:250-298`
- Modify: `backend/src/modules/scan/routes.ts:57-145`
- Create: `backend/src/lib/resource-budget.ts`
- Create: `backend/src/lib/resource-budget.test.ts`
- Modify: `backend/src/modules/remediation/pagination.test.ts`
- Modify: `backend/src/modules/scan/fleet.test.ts`
- Modify: `backend/src/modules/report/evidence.test.ts`

**Interfaces:**
- Consumes: page/cursor limits, stream byte/file budgets, concurrency limiter, and a fleet-job/run interface.
- Produces: `boundedQuery`, `streamArtifact`, `withConcurrencyLimit`, and an explicit batched `confirmAll` job contract with `FLEET_SCAN_BUDGET = 500`.

- [ ] **Step 1: Write over-limit database/file/fleet regressions**

```ts
it("pushes remediation pagination into the database query", async () => {
  const metrics = await invokeWithQueryMetrics("GET", "/api/v1/remediations?limit=15&offset=30");
  expect(metrics.maxTake).toBeLessThanOrEqual(15);
});

it("caps confirmAll before creating or publishing more than the documented fleet budget", async () => {
  seedActiveDevices(501);
  const res = await triggerFleetScan({ confirmAll: true });
  expect(res.status).toBe(202);
  expect(await createdScanCount()).toBeLessThanOrEqual(500);
  expect(res.body.runId).toBeDefined();
});
```

Add archive/upload/hash concurrent-buffer tests and explicit truncation metadata assertions.

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/lib/resource-budget.test.ts src/modules/remediation/pagination.test.ts src/modules/scan/fleet.test.ts src/modules/report/evidence.test.ts src/modules/agent/mirror.test.ts --fileParallelism false
```

Expected: FAIL because pagination is applied after unbounded reads, ZIP/export work buffers whole results, and `confirmAll` has no fleet cap/job run.

- [ ] **Step 3: Implement budgets before expensive work**

1. Push `take`/`skip` or stable keyset bounds into every affected database query; use keyset cursors for mutable exports.
2. Stream ZIPs/uploads and hash files incrementally with hard byte/file/time limits. Do not concatenate an entire archive or manifest into one request buffer.
3. Serialize/limit concurrent artifact operations and return explicit truncation/pagination metadata.
4. Convert `confirmAll:true` to a durable bounded run with `FLEET_SCAN_BUDGET = 500`, an explicit batch size, and a status endpoint; reject or queue work above the cap rather than silently dropping targets.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/lib/resource-budget.test.ts src/modules/remediation/pagination.test.ts src/modules/scan/fleet.test.ts src/modules/report/evidence.test.ts src/modules/agent/mirror.test.ts src/modules/settings/package-mirror.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json
```

Expected: query/heap/response/fleet budgets hold at over-limit fixtures, all pages/targets remain retrievable through explicit paging/run status, and build gates pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/remediation/routes.ts backend/src/modules/report/routes.ts backend/src/modules/posture/routes.ts backend/src/modules/report/evidence.ts backend/src/modules/agent/routes.ts backend/src/modules/settings/routes.ts backend/src/modules/scan/routes.ts backend/src/lib/resource-budget.ts backend/src/lib/resource-budget.test.ts backend/src/modules/remediation/pagination.test.ts backend/src/modules/scan/fleet.test.ts backend/src/modules/report/evidence.test.ts
git commit -m "fix(resources): bound reads exports and fleet work"
```

**Dependencies/order:** Requires P1 durable run/lease infrastructure. Apply before worker cursor work.

**Rollback/verification:** Revert shared budget and all consumers together. Measure before/after on isolated oversized fixtures, including concurrent archive/hash operations and a 501-device fleet; do not claim live fleet performance.

---

### Task 4: Return an accepted durable snapshot for asynchronous KB fetch

**Files:**
- Modify: `backend/src/modules/lifecycle/routes.ts:503-537`
- Modify: `backend/src/lib/msu-fetch.ts:215-239`
- Modify: `backend/src/modules/lifecycle/kb-fetch.test.ts`
- Create: `backend/src/lib/msu-job.ts`
- Create: `backend/src/lib/msu-job.test.ts`

**Interfaces:**
- Consumes: KB, optional validated Microsoft URL, durable job store, and the existing two-fetch concurrency limit.
- Produces: `POST /kb-fetch/:kb` returning `{accepted:true,jobId,status:"queued"}` immediately and a pollable durable job snapshot.

- [ ] **Step 1: Write delayed-download and client-disconnect regressions**

```ts
it("returns 202 before a delayed downloader completes", async () => {
  const delayed = startFetchJob("8999999", { downloadUrl: fixtureUrl });
  const res = await postKbFetch("8999999");
  expect(res.status).toBe(202);
  expect(res.body).toMatchObject({ accepted: true, status: "queued" });
  expect(res.body.jobId).toEqual(expect.any(String));
  expect((await getKbFetchStatus(res.body.jobId)).status).toBe("downloading");
  await delayed;
  expect((await getKbFetchStatus(res.body.jobId)).status).toBe("ready");
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/lib/msu-job.test.ts src/modules/lifecycle/kb-fetch.test.ts --fileParallelism false
```

Expected: FAIL because the route awaits `startFetchJob()` through completion before sending 202 and status is process-local.

- [ ] **Step 3: Implement durable submission and polling**

1. Create a durable job record with queued/downloading/ready/error state, timestamps, KB, and sanitized error code.
2. Return the accepted snapshot immediately after enqueue; keep the initiating request independent from download completion and client disconnect.
3. Poll/retry from the job record, enforce the existing concurrency limit across jobs, and clean temporary files on every terminal path.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/lib/msu-job.test.ts src/modules/lifecycle/kb-fetch.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: delayed work returns 202 immediately, status progresses truthfully, disconnect does not lose the job, and existing MSU verification controls pass.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/modules/lifecycle/routes.ts backend/src/lib/msu-fetch.ts backend/src/lib/msu-job.ts backend/src/lib/msu-job.test.ts backend/src/modules/lifecycle/kb-fetch.test.ts
git commit -m "fix(lifecycle): make KB fetch submission asynchronous"
```

**Dependencies/order:** Requires P1 Task 13's run state and Task 3's resource budget.

**Rollback/verification:** Revert job/route code together. Verify delayed, timeout, client disconnect, duplicate job, cleanup, and ready/error polling in a temporary job root.

---

### Task 5: Make status tab strips reachable at tablet and mobile widths

**Files:**
- Modify: `frontend/app/findings/page.tsx:987-1061`
- Modify: `frontend/app/remediations/page.tsx:637-663`
- Modify: `frontend/app/devices/[id]/page.tsx:1041-1057`
- Create: `frontend/app/status-tabs.test.tsx`
- Create: `frontend/tests/responsive-tabs.spec.ts`

**Interfaces:**
- Consumes: existing HeroUI Tabs and selected status URL state.
- Produces: a keyboard/pointer-reachable horizontal-scroll region with visible overflow affordance and no body-level horizontal overflow.

- [ ] **Step 1: Write viewport and keyboard reachability tests**

```ts
it.each(["/findings", "/remediations", "/devices/dev-a"])("keeps every status reachable at 390px", async (route) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(route);
  for (const status of ["All", "Open", "Verified fixed", "Cancelled"]) {
    await expect(page.getByRole("tab", { name: status })).toBeVisible();
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx playwright test frontend/tests/responsive-tabs.spec.ts
npx vitest run app/status-tabs.test.tsx
```

Expected: FAIL because later tabs extend beyond the viewport and are not keyboard reachable through a scroll region.

- [ ] **Step 3: Implement shared responsive tab behavior**

1. Wrap each tab list in a labeled, focusable horizontal-scroll region with an overflow affordance; preserve selected state in the URL.
2. Keep every tab keyboard reachable and avoid body-level overflow at 390/768/1440 widths. Use existing HeroUI v3 compound components.

- [ ] **Step 4: Run GREEN**

```powershell
npx playwright test frontend/tests/responsive-tabs.spec.ts
npx vitest run app/status-tabs.test.tsx
npx tsc --noEmit
npx next build
```

Expected: all statuses are reachable by pointer/keyboard at each viewport, no body overflow occurs, and the production build passes.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/findings/page.tsx frontend/app/remediations/page.tsx 'frontend/app/devices/[id]/page.tsx' frontend/app/status-tabs.test.tsx frontend/tests/responsive-tabs.spec.ts
git commit -m "fix(frontend): make status tabs reachable on small screens"
```

**Dependencies/order:** Requires deterministic frontend build/browser availability from P1. Independent of other P2 UI tasks.

**Rollback/verification:** Revert the three strips and shared utility together. Verify every status at all three widths, keyboard order, selected URL, and body overflow.

---

### Task 6: Align table headers and tooltip triggers with one accessibility contract

**Files:**
- Modify: `frontend/app/eol/page.tsx:446-532`
- Modify: `frontend/app/findings/page.tsx:1403-1412,1444-1452`
- Modify: `frontend/app/settings/page.tsx:26-39,683-705`
- Modify: `frontend/app/posture/page.tsx:356-366`
- Modify: `frontend/app/devices/[id]/page.tsx:527-539,695-700`
- Create: `frontend/app/accessible-actions.test.tsx`
- Create: `frontend/tests/accessibility-actions.spec.ts`
- Modify: `frontend/components/disabled-focus.test.ts`

**Interfaces:**
- Consumes: HeroUI v3 Tooltip/Button/Link contracts and table header/body cell structure.
- Produces: one named focusable trigger per action and exact header/cell semantics for EOL actions/findings.

- [ ] **Step 1: Write DOM and accessibility-tree regressions**

```tsx
it.each(["/eol", "/findings", "/settings", "/posture", "/devices/dev-a"])("has one named control per action", async (route) => {
  renderRoute(route);
  expect(await countDuplicateRoleButtons()).toBe(0);
  expect(await everyFocusableHasAccessibleName()).toBe(true);
});

it("matches EOL header count and labels to body cells", () => {
  renderEolTable();
  expect(headerLabels()).toEqual(["Host", "State", "Exception", "Findings"]);
  expect(bodyCellCountPerRow()).toEqual(headerLabels().length);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/accessible-actions.test.tsx components/disabled-focus.test.ts
npx playwright test frontend/tests/accessibility-actions.spec.ts
```

Expected: FAIL because tooltip wrappers add duplicate role=button nodes and the EOL table has an unheaded second action/link.

- [ ] **Step 3: Implement the installed HeroUI v3 trigger/table contract**

1. Put the tooltip trigger on the actual button/link; do not wrap a real control in an extra focusable `span`. Give every trigger a stable accessible name.
2. Add a distinct Findings header/cell or combine the two actions under one explicitly named Actions cell. Keep host-specific names in accessible labels.
3. Preserve the existing disabled explanation focus target without duplicate controls.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/accessible-actions.test.tsx components/disabled-focus.test.ts
npx playwright test frontend/tests/accessibility-actions.spec.ts
npx tsc --noEmit
npx eslint .
```

Expected: each action has one focusable named control, EOL header/body counts match, and keyboard tooltip explanations work.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/eol/page.tsx frontend/app/findings/page.tsx frontend/app/settings/page.tsx frontend/app/posture/page.tsx 'frontend/app/devices/[id]/page.tsx' frontend/app/accessible-actions.test.tsx frontend/tests/accessibility-actions.spec.ts frontend/components/disabled-focus.test.ts
git commit -m "fix(a11y): align table and tooltip trigger semantics"
```

**Dependencies/order:** Requires HeroUI v3 component behavior; can run after P1 UI contracts are green.

**Rollback/verification:** Revert all table/tooltip consumers together. Run desktop/mobile accessibility snapshots, keyboard focus, disabled explanation, and table-header assertions.

---

### Task 7: Make Posture request state and device action capability explicit

**Files:**
- Modify: `frontend/app/posture/page.tsx:68-170,318-387,465-504`
- Modify: `frontend/app/devices/[id]/page.tsx:786-799`
- Create: `frontend/app/posture/posture-state.test.tsx`
- Create: `frontend/tests/posture-actions.spec.ts`
- Modify: `frontend/components/posture-paging.test.ts`

**Interfaces:**
- Consumes: posture request lifecycle, last-known rows, typed action result, and shared write-role capability.
- Produces: discriminated loading/success/error/empty state, non-nested card controls, and one `canAct` posture capability on both surfaces.

- [ ] **Step 1: Write delayed/error/role/nesting regressions**

```tsx
it("shows loading before the first posture response settles", async () => {
  renderPosture({ requests: [pendingPromise] });
  expect(screen.getByTestId("posture-loading")).toBeInTheDocument();
  expect(screen.queryByText("No posture audits yet")).not.toBeInTheDocument();
});

it("keeps card link and action as sibling focusable controls", () => {
  renderPostureCard();
  expect(screen.getByRole("link", { name: /open device/i })).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /run audit/i })).toBeInTheDocument();
  expect(screen.getByRole("link").contains(screen.getByRole("button"))).toBe(false);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/posture/posture-state.test.tsx components/posture-paging.test.ts
npx playwright test frontend/tests/posture-actions.spec.ts
```

Expected: FAIL because empty text appears while loading, failures render accent, card link nests a button, and device detail bypasses the shared capability.

- [ ] **Step 3: Implement explicit state and capability contracts**

1. Add a discriminated request state and retain last-known rows during refresh. Render loading/error/empty branches separately.
2. Carry success/warning/danger status in action results; do not infer status from prose.
3. Make the host card a non-interactive container with a named Open device link and sibling action button. Apply the same `canAct` predicate to device detail, with a disabled reason for read-only roles.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/posture/posture-state.test.tsx components/posture-paging.test.ts
npx playwright test frontend/tests/posture-actions.spec.ts
npx tsc --noEmit
```

Expected: loading is not empty, action errors are danger, controls are not nested, and Viewer/Auditor/Analyst/Operator behavior is consistent.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/posture/page.tsx 'frontend/app/devices/[id]/page.tsx' frontend/app/posture/posture-state.test.tsx frontend/tests/posture-actions.spec.ts frontend/components/posture-paging.test.ts
git commit -m "fix(posture): expose request state and action capability"
```

**Dependencies/order:** Requires P1 auth/role and durable error contracts.

**Rollback/verification:** Revert page and device action together. Verify delayed responses, refresh retention, each action failure, all four roles, pointer/keyboard behavior, and no nested interactive DOM.

---

### Task 8: Debounce and fully synchronize findings filter state

**Files:**
- Modify: `frontend/app/findings/page.tsx:344-364,397-486,811-824,891-912,1063-1080`
- Create: `frontend/app/findings/filter-state.test.ts`
- Modify: `frontend/components/findings-pager.test.ts`
- Modify: `frontend/app/eol/page.tsx:128-133,336-338`
- Modify: `frontend/app/remediations/page.tsx:89-97`
- Create: `frontend/app/eol/query-state.test.ts`
- Create: `frontend/app/remediations/query-state.test.ts`

**Interfaces:**
- Consumes: draft search text, debounced submitted query, complete URL query set, and a generation guard.
- Produces: one request per debounce interval, an effective risk/severity intersection, and URL state that fully replaces route filters on every transition.

- [ ] **Step 1: Write fake-timer, slow-response, and router-transition tests**

```ts
it("debounces a search burst and paints only the final query", async () => {
  vi.useFakeTimers();
  renderFindings();
  await user.type(screen.getByRole("searchbox"), "CVE-2026-1234");
  await vi.advanceTimersByTime(349);
  expect(fetchApi).not.toHaveBeenCalledWith(expect.stringContaining("q=CVE"));
  await vi.advanceTimersByTime(1);
  expect(fetchApi).toHaveBeenCalledWith(expect.stringContaining("q=CVE-2026-1234"));
});

it("clears omitted filters when the URL changes", async () => {
  navigate("/findings?status=open");
  navigate("/findings");
  expect(readSelectedFilters()).toEqual(defaultFilters);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/findings/filter-state.test.ts app/eol/query-state.test.ts app/remediations/query-state.test.ts components/findings-pager.test.ts
```

Expected: FAIL because every keystroke requests, severity overwrites risk minimum, and URL readers leave omitted values active.

- [ ] **Step 3: Implement draft/submitted query and complete parsers**

1. Separate `draftQuery` from `submittedQuery`; debounce at 350 ms and ignore superseded generations before filling state.
2. Build one effective risk/severity predicate using the stricter lower bound and expose the effective range.
3. Parse the complete supported query set on every `useSearchParams` transition for findings, EOL, and remediations; reset omitted values and keep URL/user changes synchronized.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/findings/filter-state.test.ts app/eol/query-state.test.ts app/remediations/query-state.test.ts components/findings-pager.test.ts
npx tsc --noEmit
npx next build
```

Expected: one final request per burst, no stale filter remains after URL removal, effective risk/severity is visible, and the frontend build passes.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/findings/page.tsx frontend/app/eol/page.tsx frontend/app/remediations/page.tsx frontend/app/findings/filter-state.test.ts frontend/app/eol/query-state.test.ts frontend/app/remediations/query-state.test.ts frontend/components/findings-pager.test.ts
git commit -m "fix(findings): synchronize debounced filter state"
```

**Dependencies/order:** Independent of other P2 UI work; use the existing pager seam.

**Rollback/verification:** Revert all three parsers and findings search code together. Verify burst/slow response, risk plus each severity, filtered-to-bare URL, and same-route status transitions.

---

### Task 9: Carry server totals and paging through the audit page

**Files:**
- Modify: `frontend/app/audit/page.tsx:187-209,223-262,508-513`
- Modify: `backend/src/modules/audit/routes.ts:333-397`
- Modify: `backend/src/modules/audit/pagination.test.ts`
- Create: `frontend/app/audit/audit-paging.test.tsx`
- Create: `frontend/tests/audit-paging.spec.ts`

**Interfaces:**
- Consumes: server `events`, `total`, `limit`, `offset`, action/target/date/search filters, and chain-window metadata.
- Produces: server-side page state with a visible “showing N of total” indicator and search/date scope beyond the first 500.

- [ ] **Step 1: Write 501+ event and search-beyond-window tests**

```ts
it("renders the exact server total and never labels a partial window complete", async () => {
  renderAuditWithServerPage({ total: 1001, events: Array.from({ length: 500 }) });
  expect(screen.getByText("Showing 500 of 1001")).toBeInTheDocument();
  expect(screen.getByText(/partial window/i)).toBeInTheDocument();
});

it("sends offset and search/date filters to the server", async () => {
  await user.type(screen.getByRole("searchbox"), "device-501");
  expect(lastAuditRequest()).toMatchObject({ offset: 500, q: "device-501" });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/audit/audit-paging.test.tsx components/audit-pagination.test.ts
npx playwright test frontend/tests/audit-paging.spec.ts
```

Expected: FAIL because the page fixes limit 500, ignores total, and filters only the returned window.

- [ ] **Step 3: Implement server-backed audit paging**

1. Add server-side action/target/date/search/offset parameters with the existing 500 maximum and exact total.
2. Keep selected page/filter state in the URL/request contract; display a clear partial/truncation indicator whenever the server cap is active.
3. Preserve the existing chain-validity wording for the returned page and the separate full-chain verifier.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/audit/audit-paging.test.tsx components/audit-pagination.test.ts
npx playwright test frontend/tests/audit-paging.spec.ts
npx tsc --noEmit
npx next build
```

Expected: 501+ events show exact totals, searches reach later pages, and no partial window is presented as complete.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/audit/page.tsx backend/src/modules/audit/routes.ts backend/src/modules/audit/pagination.test.ts frontend/app/audit/audit-paging.test.tsx frontend/tests/audit-paging.spec.ts
git commit -m "fix(audit-ui): page beyond the first event window"
```

**Dependencies/order:** Requires P1 deterministic backend and leaves the P2 chain budget independent.

**Rollback/verification:** Revert route/page together. Verify empty, 500, 501, multiple pages, date/action/search filters, and chain-window wording.

---

### Task 10: Normalize Sunday cron values in one maintenance parser

**Files:**
- Modify: `frontend/components/maintenance-calendar.tsx:22-39,42-74,100-116,164-205`
- Create: `frontend/components/maintenance-calendar.test.ts`
- Modify: `frontend/components/review-fixes.test.tsx`

**Interfaces:**
- Consumes: simple weekly cron expression and timezone/blackout context.
- Produces: `parseWeeklyCron(expression): {dow:0-6,hour,minute}` and shared grid/occurrence output.

- [ ] **Step 1: Write Sunday, timezone, malformed, and blackout tests**

```ts
it.each(["0 2 * * 7", "0 2 * * 0"])("normalizes Sunday %s to the same grid cell", (cron) => {
  expect(parseWeeklyCron(cron).dow).toBe(0);
  expect(cronNextOccurrences(cron, "2026-09-25T00:00:00Z", "America/New_York")).toHaveLength(4);
});

it("rejects unsupported list/range/step syntax", () => {
  expect(() => parseWeeklyCron("0 2 * * 1-5/2")).toThrow(/unsupported/i);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run components/maintenance-calendar.test.ts components/review-fixes.test.tsx
```

Expected: FAIL because the humanizer normalizes 7 but the grid/occurrence walker use raw index 7.

- [ ] **Step 3: Implement one normalized parser**

1. Parse and validate the supported five-field weekly form once; normalize `7` to `0` before any consumer.
2. Use the normalized value for the grid, human text, next occurrences, and blackout skipping; reject unsupported list/range/step forms explicitly.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run components/maintenance-calendar.test.ts components/review-fixes.test.tsx
npx tsc --noEmit
```

Expected: Sunday appears in the correct cell and yields four occurrences in a non-UTC timezone; malformed forms fail explicitly.

- [ ] **Step 5: Commit**

```powershell
git add frontend/components/maintenance-calendar.tsx frontend/components/maintenance-calendar.test.ts frontend/components/review-fixes.test.tsx
git commit -m "fix(policies): normalize Sunday maintenance schedules"
```

**Dependencies/order:** Requires no server change; run after policy scope is stable.

**Rollback/verification:** Revert parser/component together. Verify 0/7, every supported DOW, timezone transition, blackout, and malformed syntax.

---

### Task 11: Use one capability map for settings and policy actions

**Files:**
- Modify: `frontend/app/settings/page.tsx:16-42,399-455`
- Modify: `frontend/app/policies/page.tsx:93-96,173-187,336-343`
- Modify: `frontend/components/rbac.tsx:26-36`
- Modify: `backend/src/modules/policy/routes.ts:130-145`
- Create: `frontend/app/settings/settings-permissions.test.tsx`
- Create: `frontend/app/policies/policy-permissions.test.tsx`
- Modify: `frontend/components/review-fixes.test.tsx`

**Interfaces:**
- Consumes: the shared `can(permission, role)` map and backend settings/policy role contracts.
- Produces: per-control capability plus reason, with no route-local role branch.

- [ ] **Step 1: Write Operator/TenantAdmin/SuperAdmin matrices**

```tsx
it.each(["Operator", "TenantAdmin"])("disables every settings write for %s", async (role) => {
  renderSettingsAs(role);
  for (const control of settingsWriteControls()) expect(control).toBeDisabledWithReason();
});

it("allows policy delete for Operator and TenantAdmin", async () => {
  renderPoliciesAs("Operator");
  await user.click(screen.getByRole("button", { name: /delete/i }));
  expect(screen.getByText(/Operator|TenantAdmin/)).toBeInTheDocument();
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/settings/settings-permissions.test.tsx app/policies/policy-permissions.test.tsx components/review-fixes.test.tsx
```

Expected: FAIL because some settings controls are enabled for non-SuperAdmins and policy delete contains a stale SuperAdmin-only branch.

- [ ] **Step 3: Implement shared capability consumption**

1. Derive a per-setting capability from the shared permission map and current role; apply it to the control, explanatory text, and disabled reason.
2. Remove the stale policy branch and rely on `can("delete_policy")`, keeping backend authorization as defense in depth.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/settings/settings-permissions.test.tsx app/policies/policy-permissions.test.tsx components/review-fixes.test.tsx
npx tsc --noEmit
npx eslint .
```

Expected: non-authorized settings cannot issue requests, authorized policy delete is available, and Viewer/Auditor remain read-only.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/settings/page.tsx frontend/app/policies/page.tsx frontend/components/rbac.tsx frontend/app/settings/settings-permissions.test.tsx frontend/app/policies/policy-permissions.test.tsx frontend/components/review-fixes.test.tsx
git commit -m "fix(rbac): align settings and policy capabilities"
```

**Dependencies/order:** Requires P1 authentication/session contract.

**Rollback/verification:** Revert both pages and map/test together. Verify all roles, all cited settings, policy delete, confirmation copy, and no unauthorized request.

---

### Task 12: Reject malformed successful API bodies with an explicit contract

**Files:**
- Modify: `frontend/components/api.ts:92-112`
- Modify: `frontend/app/users/page.tsx:98-108`
- Modify: `frontend/app/integrations/page.tsx:119-129`
- Modify: `frontend/app/eol/page.tsx:142-151`
- Modify: `frontend/components/api.test.ts`
- Create: `frontend/app/api-contract.test.tsx`

**Interfaces:**
- Consumes: HTTP status, content type, response body, and an explicit no-content path.
- Produces: `fetchApi<T>(): Promise<T>` that rejects invalid JSON with a typed API error and `fetchNoContent()` for 204-only routes.

- [ ] **Step 1: Write empty/invalid/valid/204 response tests**

```ts
it.each([
  [200, ""],
  [200, "not-json"],
  [200, "null"],
])("rejects malformed %s body instead of returning undefined", async (status, body) => {
  mockResponse(status, body);
  await expect(fetchApi("/users")).rejects.toMatchObject({ code: "INVALID_API_RESPONSE" });
});

it("allows an explicit 204 no-content call", async () => {
  mockResponse(204, "");
  await expect(fetchNoContent("/settings/reset-preview")).resolves.toEqual({ ok: true });
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run components/api.test.ts app/api-contract.test.tsx
```

Expected: FAIL because `res.json().catch(() => undefined)` resolves malformed 2xx bodies and callers dereference them.

- [ ] **Step 3: Implement typed JSON/no-content boundaries**

1. Make JSON parse failure reject with a stable API-contract error including status/content type, without including raw body secrets.
2. Add an explicit no-content helper and update only endpoints whose contract is 204.
3. Add minimum response-shape checks at representative user/integration/EOL route boundaries so malformed data becomes an error state, not an empty state.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run components/api.test.ts app/api-contract.test.tsx
npx tsc --noEmit
```

Expected: malformed 2xx responses are explicit errors, valid JSON and 204 controls pass, and no caller silently treats undefined as empty.

- [ ] **Step 5: Commit**

```powershell
git add frontend/components/api.ts frontend/app/users/page.tsx frontend/app/integrations/page.tsx frontend/app/eol/page.tsx frontend/components/api.test.ts frontend/app/api-contract.test.tsx
git commit -m "fix(api): reject malformed successful responses"
```

**Dependencies/order:** Apply after P1 error contract; before P2 integrations/reports UI tasks.

**Rollback/verification:** Revert client and route boundaries together. Verify 200 JSON, 200 empty, invalid JSON, 204, users/integration/EOL malformed responses, and error UI.

---

### Task 13: Keep CEF and report actions available for their supported scope

**Files:**
- Modify: `frontend/app/integrations/page.tsx:119-129,190-210,225-261`
- Modify: `frontend/app/reports/page.tsx:107-185,489-510`
- Modify: `frontend/components/rbac.tsx:26-36`
- Modify: `backend/src/modules/report/routes.ts:613-645,736-763`
- Create: `frontend/app/integrations/cef-empty-state.test.tsx`
- Create: `frontend/app/reports/export-scope.test.tsx`
- Modify: `backend/src/modules/report/evidence.test.ts`

**Interfaces:**
- Consumes: role capability, tenant-owned device list, optional open findings, and CEF synthetic-probe contract.
- Produces: always-available CEF test control and role/device-scoped report export controls.

- [ ] **Step 1: Write empty/fetch-failure/role/device matrix tests**

```tsx
it("keeps synthetic CEF dispatch available with no findings", async () => {
  renderIntegrations({ openFindings: [] });
  expect(screen.getByRole("button", { name: /test cef/i })).toBeEnabled();
  await user.click(screen.getByRole("button", { name: /test cef/i }));
  expect(lastRequest().body).toMatchObject({ synthetic: true });
});

it.each(["Viewer", "Auditor", "Analyst", "Operator", "TenantAdmin"])("scopes report exports for %s", async (role) => {
  renderReportsAs(role);
  assertExportCapability(role, deviceOptionsFor("tenant-a"));
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/integrations/cef-empty-state.test.tsx app/reports/export-scope.test.tsx
npx vitest run src/modules/report/evidence.test.ts --fileParallelism false
```

Expected: FAIL because CEF controls disappear with empty findings, and non-SuperAdmin bundle verification has no required device selection.

- [ ] **Step 3: Implement independent loading/error/scope controls**

1. Always render CEF test; show the picker only when findings exist and otherwise send the explicit synthetic payload. Keep a distinct findings-fetch error state.
2. Gate report CSV/bundle controls by canonical role capability. For non-SuperAdmin bundle verification, require a tenant-owned device ID and reject foreign/unknown options; allow SuperAdmin explicit platform scope.
3. Validate response content type before showing download success.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/integrations/cef-empty-state.test.tsx app/reports/export-scope.test.tsx
npx tsc --noEmit
# backend/
npx vitest run src/modules/report/evidence.test.ts --fileParallelism false
```

Expected: clean fleets can run CEF, fetch failure does not remove the action, report controls match backend scope, and foreign devices are not offered.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/integrations/page.tsx frontend/app/reports/page.tsx frontend/components/rbac.tsx frontend/app/integrations/cef-empty-state.test.tsx frontend/app/reports/export-scope.test.tsx backend/src/modules/report/routes.ts backend/src/modules/report/evidence.test.ts
git commit -m "fix(ui): expose supported integration and report scopes"
```

**Dependencies/order:** Requires P1 role/tenant contracts and P2 API error boundary.

**Rollback/verification:** Revert integrations/reports/routes together. Verify empty, populated, failed fetch, all roles, tenant device selection, foreign device, and content-type failure.

---

### Task 14: Resolve the report-period contract before coding period-specific claims

**Files:**
- Modify: `frontend/app/reports/page.tsx:61-105,263-302,409-475`
- Modify: `backend/src/modules/report/routes.ts:146-150,508-530,548-597`
- Create: `docs/decisions/2026-09-25-report-period-contract.md`
- Create: `backend/src/modules/report/period-contract.test.ts`
- Create: `frontend/app/reports/period-contract.test.tsx`

**Interfaces:**
- Consumes: product decision between period-specific aggregation and an explicitly all-time summary, plus seeded records on both sides of each cutoff.
- Produces: one documented report-period contract consumed by summary, compliance, trends, and UI labels.

- [ ] **Step 1: Write the decision-gate regression**

```ts
it("fails until the report-period decision is recorded", async () => {
  const decision = readDecisionFixture();
  expect(decision).toEqual(expect.objectContaining({ contract: expect.stringMatching(/period-specific|all-time/) }));
  const before = await callSummary("7d");
  const after = await callSummary("90d");
  expect(contractSpecificResult(before, after, decision)).toBe(true);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/modules/report/period-contract.test.ts
npx vitest run app/reports/period-contract.test.tsx
```

Expected: FAIL because the backend computes a cutoff but does not use it for summary, while the UI labels the result 7d/30d/90d. The task must stop at the decision gate until the owner records the contract; it must not choose silently.

- [ ] **Step 3: Record and implement the selected contract**

1. Obtain an explicit product decision and write the selected contract, metric list, timezone, and all-time/period labels to `docs/decisions/2026-09-25-report-period-contract.md`.
2. If the decision is period-specific, apply the cutoff consistently to summary, compliance, and trends with tests on both sides of 7/30/90-day cutoffs.
3. If the decision is all-time, remove period labels from all-time cards, expose period-specific compliance separately, and test that the UI never labels an all-time response as period-specific.
4. Do not claim this queue item green until the decision file, backend contract test, and frontend label test agree.

- [ ] **Step 4: Run GREEN after the decision**

```powershell
npx vitest run src/modules/report/period-contract.test.ts src/modules/report/report.test.ts --fileParallelism false
npx vitest run app/reports/period-contract.test.tsx
npx tsc -p tsconfig.check.json --noEmit
npx tsc --noEmit
```

Expected: the recorded decision is the only accepted contract, seeded data demonstrates the documented behavior, and no route/UI label disagrees.

- [ ] **Step 5: Commit**

```powershell
git add docs/decisions/2026-09-25-report-period-contract.md frontend/app/reports/page.tsx backend/src/modules/report/routes.ts backend/src/modules/report/period-contract.test.ts frontend/app/reports/period-contract.test.tsx
git commit -m "fix(reports): align period labels with selected contract"
```

**Dependencies/order:** Requires P1 tenant scope and Task 3 resource budgets. This is an explicit audit/decision gate, not permission to assume a product answer.

**Rollback/verification:** Revert the decision, route, and UI changes together. If no decision is recorded, leave the finding open with the exact blocked evidence; do not mark it fixed.

---

### Task 15: Use the exact server total for the remediation All badge

**Files:**
- Modify: `frontend/app/remediations/page.tsx:206-254,319-345,638-660`
- Create: `frontend/app/remediations/count-contract.test.tsx`
- Modify: `frontend/components/remediations-paging.test.ts`
- Modify: `backend/src/modules/remediation/routes.ts:507-528`

**Interfaces:**
- Consumes: exact `serverTotal` and status counts from the remediation count endpoint.
- Produces: All badge count independent of the active page window.

- [ ] **Step 1: Write a multi-page total regression**

```tsx
it("shows the exact All total while the row pager shows one page", async () => {
  renderRemediations({ serverTotal: 100, pageTasks: 15, counts: { success: 40 } });
  expect(screen.getByTestId("status-count-All")).toHaveTextContent("100");
  expect(screen.getByTestId("row-count")).toHaveTextContent("15");
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run app/remediations/count-contract.test.tsx components/remediations-paging.test.ts
```

Expected: FAIL because All uses `tasks.length` and changes with the active page.

- [ ] **Step 3: Implement total/count separation**

1. Use `serverTotal` for All; keep exact status counts from `/remediations/counts` for other tabs.
2. Keep row pager state independent from badge state and add a server-total contract test.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run app/remediations/count-contract.test.tsx components/remediations-paging.test.ts
npx tsc --noEmit
```

Expected: All remains 100 across page changes and other status counts remain exact.

- [ ] **Step 5: Commit**

```powershell
git add frontend/app/remediations/page.tsx frontend/app/remediations/count-contract.test.tsx frontend/components/remediations-paging.test.ts backend/src/modules/remediation/routes.ts
git commit -m "fix(remediations): show exact queue total"
```

**Dependencies/order:** Requires P1 durable count/read contract.

**Rollback/verification:** Revert page/count consumer together. Verify 0, 15, 100, page changes, status filters, and count endpoint errors.

### Task 16: Replace mutable worker offsets with stable keyset cursors

**Files:**
- Modify: `backend/src/worker/auto-dispatch.ts:156-215`
- Modify: `backend/src/modules/posture/routes.ts:850-867,890-903`
- Modify: `backend/src/worker/auto-dispatch.test.ts`
- Modify: `backend/src/modules/posture/posture-lifecycle.test.ts`
- Create: `backend/src/worker/keyset-cursor.ts`
- Create: `backend/src/worker/keyset-cursor.test.ts`

**Interfaces:**
- Consumes: immutable `(riskScore,id)` and `(updatedAt,id)` sort keys plus the Task 13 run/visited contract.
- Produces: `nextKeysetPage(cursor, limit)` and explicit deferred/processed counters for churn during traversal.

- [ ] **Step 1: Write blocker insert/update/delete interleavings**

```ts
it("eventually evaluates every eligible backlog row under churn", async () => {
  const first = await runSweepPage();
  insertHighRiskBlocker();
  updateExistingBlockerRisk();
  const later = await runRemainingSweeps();
  expect(later.evaluatedIds).toEqual(expect.arrayContaining(allEligibleFixtureIds));
  expect(later.duplicates).toEqual([]);
});

it("uses updatedAt plus id for posture pages with equal timestamps", async () => {
  await seedPostureRowsWithEqualUpdatedAt(401);
  updateOneRowBetweenPages();
  const result = await sweepPostureCandidates();
  expect(result.processedIds).toHaveLength(401);
  expect(result.deferredIds).toEqual([]);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/keyset-cursor.test.ts src/worker/auto-dispatch.test.ts src/modules/posture/posture-lifecycle.test.ts --fileParallelism false
```

Expected: FAIL because mutable offset pages can skip or revisit rows and no stable ID tie-breaker exists.

- [ ] **Step 3: Implement keyset traversal and observability**

1. Replace offset pagination with lexicographic keyset predicates and stable ID tie-breakers.
2. Persist or carry the cursor per run; record processed, blocked, skipped, and deferred IDs/counts.
3. Bound retries for rows moved during traversal without silently dropping them.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/keyset-cursor.test.ts src/worker/auto-dispatch.test.ts src/modules/posture/posture-lifecycle.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: churn fixtures are eventually processed exactly once, equal timestamps are stable, and blocked/deferred counts are explicit.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/auto-dispatch.ts backend/src/modules/posture/routes.ts backend/src/worker/keyset-cursor.ts backend/src/worker/keyset-cursor.test.ts backend/src/worker/auto-dispatch.test.ts backend/src/modules/posture/posture-lifecycle.test.ts
git commit -m "fix(workers): page mutable queues by stable cursors"
```

**Dependencies/order:** Requires Task 13 run state and executes before worker overlap guards.

**Rollback/verification:** Revert both cursor consumers and helper together. Verify insert/update/delete between pages, equal timestamps, more than one window, and deferred reporting.

---

### Task 17: Claim one active scan slot per device

**Files:**
- Modify: `backend/src/worker/scan-scheduler.ts:148-164,213-225`
- Modify: `backend/src/modules/inventory/routes.ts:2082-2098`
- Modify: `backend/prisma/schema.sqlite.prisma:241-252`
- Modify: `backend/prisma/schema.prisma:241-252`
- Create: `backend/prisma/migrations/20260925_scan_lease/migration.sql`
- Create: `backend/src/worker/scan-lease.ts`
- Modify: `backend/src/worker/scan-scheduler.test.ts`
- Modify: `backend/src/modules/inventory/provision-alert.test.ts`

**Interfaces:**
- Consumes: device ID, active-scan lease, scheduler run ID, and heartbeat command collection.
- Produces: transactional one-inflight scan claim with an idempotent winner and safe loser cleanup.

- [ ] **Step 1: Write two-scheduler and heartbeat-before-cleanup regressions**

```ts
it("allows one scheduler winner when two processes observe no inflight scan", async () => {
  const barrier = pauseAfterScanCount();
  const [a, b] = await Promise.all([scheduleWithBarrier(barrier), scheduleWithBarrier(barrier)]);
  expect([a.winner, b.winner].filter(Boolean)).toHaveLength(1);
  expect(await activeScanRows(deviceId)).toHaveLength(1);
});

it("does not delete a scan already collected by an agent", async () => {
  await collectHeartbeatScanBeforeCleanup();
  await finishSecondScheduler();
  expect(await deliveredScanExists()).toBe(true);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx vitest run src/worker/scan-scheduler.test.ts src/modules/inventory/provision-alert.test.ts --fileParallelism false
```

Expected: FAIL because count→create→oldest cleanup is not atomic and a heartbeat can collect a temporary duplicate.

- [ ] **Step 3: Implement transactional scan slot claim**

1. Add a device scan lease/active marker with a unique constraint in both schemas. Claim the slot and create the requested scan in one transaction.
2. Make loser cleanup idempotent and never delete a row after a durable heartbeat delivery acknowledgement.
3. Record winner/loser and lease expiry in the scheduler run status.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx vitest run src/worker/scan-scheduler.test.ts src/modules/inventory/provision-alert.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: two schedulers yield one active row, delivered rows survive cleanup, and expired claims can be recovered.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/scan-scheduler.ts backend/src/modules/inventory/routes.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925_scan_lease/migration.sql backend/src/worker/scan-lease.ts backend/src/worker/scan-scheduler.test.ts backend/src/modules/inventory/provision-alert.test.ts
git commit -m "fix(scans): claim one active slot per device"
```

**Dependencies/order:** Requires P1 durable writes and Task 13 run state. Apply before worker shutdown changes.

**Rollback/verification:** Revert schema/scheduler/heartbeat consumers together. Verify two schedulers, expiry, heartbeat collection, cleanup retry, and crash after claim.

---

### Task 18: Add one in-flight/lease guard to overlapping periodic workers

**Files:**
- Modify: `backend/src/worker/posture-sweep.ts:18-118`
- Modify: `backend/src/worker/slaChecker.ts:25-167`
- Modify: `backend/src/worker/lifecycle-feed.ts:249-375`
- Create: `backend/src/worker/worker-lease.ts`
- Modify: `backend/src/worker/posture-sweep.test.ts`
- Modify: `backend/src/worker/slaChecker.test.ts`
- Modify: `backend/src/worker/lifecycle-feed.test.ts`

**Interfaces:**
- Consumes: worker name, run ID, lease expiry, and per-stage counts.
- Produces: `withWorkerLease(name, run): Promise<LeaseResult>` and truthful partial/degraded stage outcomes.

- [ ] **Step 1: Write overlap and stage-failure regressions**

```ts
it("allows only one daily posture pass", async () => {
  const first = holdPostureSweep();
  const second = await sweepPostureDaily();
  expect(second).toMatchObject({ state: "skipped", reason: "LEASE_HELD" });
  releasePostureSweep(first);
});

it("does not report a failed retention stage as zero successful work", async () => {
  failRetentionStage();
  expect(await sweepPostureDaily()).toMatchObject({ state: "degraded", failedStages: ["retention"] });
});
```

Add SLA slow-dispatcher overlap and lifecycle two-process lease tests.

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/posture-sweep.test.ts src/worker/slaChecker.test.ts src/worker/lifecycle-feed.test.ts --fileParallelism false
```

Expected: FAIL because timers have no shared in-flight/lease state and stage catches return zero counters.

- [ ] **Step 3: Implement lease ownership and explicit stage outcomes**

1. Use a database/lease-table claim with owner, run ID, started/heartbeat/expiry fields. A second process skips with an observable reason.
2. Persist start/end/status and per-stage counts/errors; never convert an exception into successful zero work.
3. Stream/partition SLA notifications and chunk EOL reference IDs within the same bounded run.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/posture-sweep.test.ts src/worker/slaChecker.test.ts src/worker/lifecycle-feed.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: overlapping invocations skip safely, stage failures are visible, and complete coverage remains bounded.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/posture-sweep.ts backend/src/worker/slaChecker.ts backend/src/worker/lifecycle-feed.ts backend/src/worker/worker-lease.ts backend/src/worker/posture-sweep.test.ts backend/src/worker/slaChecker.test.ts backend/src/worker/lifecycle-feed.test.ts
git commit -m "fix(workers): serialize periodic passes and failures"
```

**Dependencies/order:** Requires Task 13 run state and Task 16 cursor semantics. Independent of Trivy publication.

**Rollback/verification:** Revert all three workers and lease helper together. Verify two-process overlap, stage failure, lease expiry, large SLA volume, and complete keyset coverage.

---

### Task 19: Bound EPSS configuration and retry failed rows fairly

**Files:**
- Modify: `backend/src/worker/epss-refresh.ts:10,28-61,101-109`
- Modify: `backend/src/modules/intel/epss.ts:53-69,112-133`
- Modify: `backend/src/worker/epss-refresh.test.ts`
- Modify: `backend/src/modules/intel/epss.test.ts`
- Create: `backend/src/worker/epss-config.ts`

**Interfaces:**
- Consumes: `EPSS_REFRESH`, interval, batch, per-CVE next-attempt/backoff, and cache file.
- Produces: validated config and batch/cache refresh that honors off, finite batch size, and failure scheduling.

- [ ] **Step 1: Write off-switch, invalid batch, poison-row, and cache tests**

```ts
it.each(["0", "-1", "100000"])("rejects or clamps invalid EPSS batch %s", (value) => {
  expect(() => parseEpssConfig({ batch: value })).toThrow(/batch/i);
});

it("does not starve a later CVE behind a persistently failing row", async () => {
  await runWithFailedFirstRow();
  expect(await processedCves()).toContain("CVE-LATER");
  expect(await backoffFor("CVE-FAIL")).toBeGreaterThan(0);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/epss-refresh.test.ts src/modules/intel/epss.test.ts --fileParallelism false
```

Expected: FAIL because interval overrides off, batch is unclamped, failed rows keep the same timestamp, and cache is rewritten per item.

- [ ] **Step 3: Implement validated configuration and fair retry**

1. Make `off` take precedence; validate finite positive interval and bounded batch.
2. Persist next-attempt/backoff or a failure cursor per CVE so later work proceeds.
3. Read/write the cache once per batch under a bounded I/O plan and record aggregate success/failure.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/epss-refresh.test.ts src/modules/intel/epss.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: off disables scheduling, invalid values fail clearly, poison rows back off, later CVEs process, and cache writes are bounded.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/epss-refresh.ts backend/src/modules/intel/epss.ts backend/src/worker/epss-config.ts backend/src/worker/epss-refresh.test.ts backend/src/modules/intel/epss.test.ts
git commit -m "fix(intel): bound EPSS refresh and retry scheduling"
```

**Dependencies/order:** Requires Task 18 worker lease/observability and can run before MSRC work.

**Rollback/verification:** Revert worker/config/cache/tests together. Verify off, interval-only, zero/negative/oversized batch, poison retry, and cache file integrity.

---

### Task 20: Make MSRC mapping claims and poison rows durable

**Files:**
- Modify: `backend/src/worker/msrc-refresh.ts:22-128`
- Modify: `backend/prisma/schema.sqlite.prisma:285-295`
- Modify: `backend/prisma/schema.prisma:285-295`
- Create: `backend/prisma/migrations/20260925_msrc_claims/migration.sql`
- Modify: `backend/src/worker/msrc-refresh.test.ts`
- Create: `backend/src/worker/msrc-claim.test.ts`

**Interfaces:**
- Consumes: pending CVE, claim lease, strict MSRC ID parser, and unique mapping key.
- Produces: one external lookup/mapping per claim and observable terminal quarantine for malformed rows.

- [ ] **Step 1: Write concurrent mapping and invalid-row regressions**

```ts
it("claims one pending CVE across two refresh workers", async () => {
  await Promise.all([refreshWithBarrier(), refreshWithBarrier()]);
  expect(externalLookupCount()).toBe(1);
  expect(await mappingRows(cveId)).toHaveLength(1);
});

it("quarantines invalid CVE IDs and still processes the valid row at limit one", async () => {
  seedInvalidThenValid();
  await refresh({ limit: 1 });
  expect(await statusFor(invalidId)).toMatchObject({ state: "quarantined", reason: expect.any(String) });
  expect(externalLookupCount()).toBe(1);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx vitest run src/worker/msrc-claim.test.ts src/worker/msrc-refresh.test.ts --fileParallelism false
```

Expected: FAIL because `running` is process-local, mappings are check-then-create, and invalid rows remain pending without consuming a durable terminal marker.

- [ ] **Step 3: Implement claim, uniqueness, and quarantine**

1. Add a durable pending-CVE claim with owner/expiry/backoff and a unique mapping identity in both schemas.
2. Use upsert/claim semantics so duplicate external work is avoided and duplicate rows are benign.
3. Validate/quarantine malformed IDs before slicing, persist reason, and continue to valid rows in the same bounded run.

- [ ] **Step 4: Run GREEN**

```powershell
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx vitest run src/worker/msrc-claim.test.ts src/worker/msrc-refresh.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: one lookup/mapping, negative-cache races are safe, invalid rows are terminal/observable, and valid rows continue.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/msrc-refresh.ts backend/prisma/schema.sqlite.prisma backend/prisma/schema.prisma backend/prisma/migrations/20260925_msrc_claims/migration.sql backend/src/worker/msrc-claim.test.ts backend/src/worker/msrc-refresh.test.ts
git commit -m "fix(msrc): claim mappings and quarantine invalid rows"
```

**Dependencies/order:** Requires Task 18 lease and P1 durable writes. Apply before lifecycle feed health.

**Rollback/verification:** Revert schema/worker/tests together. Verify two workers, negative cache, claim expiry, invalid/valid order, and no duplicate mappings.

---

### Task 21: Report lifecycle-feed partial failures as degraded

**Files:**
- Modify: `backend/src/worker/lifecycle-feed.ts:249-329,367-375`
- Modify: `backend/src/worker/lifecycle-feed.test.ts`
- Create: `backend/src/worker/lifecycle-feed-status.ts`
- Create: `backend/src/worker/lifecycle-feed-status.test.ts`

**Interfaces:**
- Consumes: per-product fetch/write outcomes, run ID, and status-setting transaction.
- Produces: per-product status plus aggregate `ok`, `degraded`, or `error` with failed count/detail.

- [ ] **Step 1: Write one-success/one-failure and cycle-write failure tests**

```ts
it("marks a partially failed feed degraded with product detail", async () => {
  mockProductResult("windows", { ok: true });
  mockProductResult("linux", { ok: false, error: "upstream" });
  const status = await refreshLifecycleFeed();
  expect(status.aggregate).toBe("degraded");
  expect(status.detail).toContain("linux");
  expect(status.failed).toBe(1);
});

it("does not report a cycle-write exception as successful zero work", async () => {
  failCycleWrite();
  expect((await refreshLifecycleFeed()).aggregate).not.toBe("ok");
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/lifecycle-feed-status.test.ts src/worker/lifecycle-feed.test.ts --fileParallelism false
```

Expected: FAIL because status checks only aggregate added/updated counts and cycle errors are logged without failed accounting.

- [ ] **Step 3: Implement per-product durable status**

1. Persist each product's success/failure, last error, counts, and run ID.
2. Set aggregate status to degraded/error when any required product fails; include failed product/count in detail.
3. Commit the three status keys atomically or with the worker lease/version contract from Task 18.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/lifecycle-feed-status.test.ts src/worker/lifecycle-feed.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: partial failure is visible and old rows remain; complete success still reports `ok`.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/lifecycle-feed.ts backend/src/worker/lifecycle-feed-status.ts backend/src/worker/lifecycle-feed-status.test.ts backend/src/worker/lifecycle-feed.test.ts
git commit -m "fix(lifecycle): report partial feed failures"
```

**Dependencies/order:** Requires Task 18 lease and follows MSRC claim work.

**Rollback/verification:** Revert status/helper/worker together. Verify one failed/one successful product, cycle-write failure, full success, and prior successful data retention.

---

### Task 22: Keep command-bus delivery local until NATS is ready

**Files:**
- Modify: `backend/src/worker/command-bus.ts:39-77`
- Modify: `backend/src/lib/nats.ts:71-139`
- Create: `backend/src/worker/command-bus.test.ts`
- Modify: `backend/src/modules/remediation/routes.ts:2058-2069`
- Modify: `backend/src/modules/scan/routes.ts:111-117`

**Interfaces:**
- Consumes: local waiter registry, NATS readiness/ack state, command payload, and subscription lifecycle.
- Produces: `publishCommand(): {delivered, transport}` that always wakes local waiters and reconnects/resubscribes with backoff.

- [ ] **Step 1: Write bootstrap/drop/reconnect regressions**

```ts
it("delivers locally while NATS publish has no subscriber", async () => {
  mockNatsPublishBeforeConnect();
  const delivered = await publishCommand(commandFixture);
  expect(delivered).toMatchObject({ delivered: true, transport: "local" });
  expect(await localWaiterResult()).toEqual(commandFixture);
});

it("resubscribes after a subscription drop", async () => {
  await terminateSubscription();
  await advanceBackoff();
  expect(await subscriptionCount()).toBe(1);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/command-bus.test.ts src/modules/remediation/schedule-terminal-guard.test.ts src/modules/scan/fleet.test.ts --fileParallelism false
```

Expected: FAIL because fire-and-forget publish skips local push when NATS is enabled and subscription failure never reconnects.

- [ ] **Step 3: Implement readiness, local fallback, and recovery**

1. Keep local push as a mandatory safety path even when NATS is configured; await broker readiness before advertising NATS delivery.
2. Use acknowledged/durable publication where the broker contract supports it and expose readiness in worker/health status.
3. Reconnect/resubscribe with bounded backoff and retain DB-backed heartbeat recovery.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/command-bus.test.ts src/modules/remediation/schedule-terminal-guard.test.ts src/modules/scan/fleet.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: local waiters receive commands during bootstrap/drop, reconnect occurs, and delivery result is honest.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/command-bus.ts backend/src/lib/nats.ts backend/src/worker/command-bus.test.ts backend/src/modules/remediation/routes.ts backend/src/modules/scan/routes.ts
git commit -m "fix(commands): preserve local delivery during NATS recovery"
```

**Dependencies/order:** Requires P1 Task 24 action/claim contract and Task 18 lease. Do not enable NATS in the default deployment.

**Rollback/verification:** Revert command bus/NATS consumers together. Verify unset URL, configured bootstrap, no subscriber, subscription drop, reconnect, and DB fallback with mock NATS only.

---

### Task 23: Fail Trivy sync when child processes fail

**Files:**
- Modify: `backend/src/worker/trivy-release.ts:173-186,257-270`
- Create: `backend/src/worker/trivy-child-exit.test.ts`
- Modify: `backend/src/worker/trivy-release.test.ts`
- Modify: `backend/src/modules/agent/mirror.test.ts`

**Interfaces:**
- Consumes: `execFile` exit/error/timeout, old cache presence, archive path, and Task 20's staged publication.
- Produces: `{ok:false,reason,childCode}` on any child failure and no success audit/replacement.

- [ ] **Step 1: Write nonzero/timeout/old-cache regressions**

```ts
it.each(["download", "tar", "timeout"])("does not report success for child %s failure with an old DB", async (failure) => {
  seedOldCache();
  mockExecFailure(failure);
  expect(await syncTrivyDbIfStale()).toMatchObject({ ok: false });
  expect(await successAuditCount("trivy.db_synced")).toBe(0);
  expect(await publishedArchiveDigest()).toBe(oldDigest);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/trivy-child-exit.test.ts src/worker/trivy-release.test.ts src/modules/agent/mirror.test.ts --fileParallelism false
```

Expected: FAIL because callbacks ignore `err` and existence of the old file is treated as success.

- [ ] **Step 3: Implement exit/timeout validation**

1. Reject every nonzero, signal, or timeout result from download/archive/tool commands.
2. Verify staged archive size/hash/mtime and atomically publish only a complete artifact.
3. Emit a durable failure/backoff state and retain the previous complete cache.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/trivy-child-exit.test.ts src/worker/trivy-release.test.ts src/modules/agent/mirror.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: child failures never produce success/audit/replacement, while a verified child path still succeeds.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/trivy-release.ts backend/src/worker/trivy-child-exit.test.ts backend/src/worker/trivy-release.test.ts backend/src/modules/agent/mirror.test.ts
git commit -m "fix(trivy): reject failed child sync results"
```

**Dependencies/order:** Requires Task 20's atomic publication; execute before worker shutdown.

**Rollback/verification:** Revert worker/test files together. Verify nonzero, signal, timeout, old-cache, partial archive, and valid-child controls using mocked child processes.

---

### Task 24: Stop and drain every worker before Prisma disconnect

**Files:**
- Modify: `backend/src/main.ts:634-652`
- Modify: `backend/src/worker/task-timeouts.ts:229-232`
- Modify: `backend/src/worker/auto-dispatch.ts:344-367`
- Modify: `backend/src/worker/scan-scheduler.ts:239-243`
- Modify: `backend/src/worker/scan-watchdog.ts:101-104`
- Modify: `backend/src/worker/epss-refresh.ts:101-109`
- Modify: `backend/src/worker/posture-sweep.ts:115-118`
- Modify: `backend/src/worker/offline-bundle-gc.ts:186-189`
- Modify: `backend/src/worker/lifecycle-feed.ts:367-375`
- Modify: `backend/src/worker/ingest-queue.ts:383-405`
- Create: `backend/src/worker/worker-registry.ts`
- Create: `backend/src/worker/worker-registry.test.ts`

**Interfaces:**
- Consumes: registered worker stop/drain handles, in-flight promises, timer handles, and Prisma disconnect.
- Produces: idempotent bounded `shutdownWorkers()` called before HTTP/DB teardown.

- [ ] **Step 1: Write in-flight/timer/Prisma ordering regressions**

```ts
it("stops claims, drains work, clears timers, then disconnects Prisma", async () => {
  const events: string[] = [];
  registerWorker({ stop: () => events.push("stop"), drain: async () => events.push("drain") });
  await shutdownWorkers();
  await disconnectPrisma(() => events.push("disconnect"));
  expect(events).toEqual(["stop", "drain", "disconnect"]);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/worker-registry.test.ts src/worker/ingest-queue.test.ts --fileParallelism false
```

Expected: FAIL because main disconnects Prisma without invoking worker stop/drain and timers remain active.

- [ ] **Step 3: Implement coordinated shutdown**

1. Register each worker's stop, drain, lease-release, and timer/subscription cleanup function at startup.
2. On SIGTERM/SIGINT stop new claims, await bounded in-flight work or requeue leases, clear timers/subscriptions, then disconnect Prisma.
3. Make shutdown idempotent and keep force-exit separate from normal drain.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/worker-registry.test.ts src/worker/ingest-queue.test.ts src/worker/task-timeouts.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: no new claims after stop, in-flight work drains/requeues, timers clear, and disconnect occurs last.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/main.ts backend/src/worker/worker-registry.ts backend/src/worker/worker-registry.test.ts backend/src/worker/task-timeouts.ts backend/src/worker/auto-dispatch.ts backend/src/worker/scan-scheduler.ts backend/src/worker/scan-watchdog.ts backend/src/worker/epss-refresh.ts backend/src/worker/posture-sweep.ts backend/src/worker/offline-bundle-gc.ts backend/src/worker/lifecycle-feed.ts backend/src/worker/ingest-queue.ts backend/src/worker/ingest-queue.test.ts backend/src/worker/task-timeouts.test.ts
git commit -m "fix(workers): drain registered jobs before shutdown"
```

**Dependencies/order:** Requires P1 Task 23 and all worker lease/cursor tasks. Apply before cross-process ingest ownership.

**Rollback/verification:** Revert registry/main/all registrations together. Verify delayed work, force-timeout, requeue, timer count, subscription close, and disconnect order in an isolated process.

---

### Task 25: Protect a shared ingest queue across backend replicas

**Files:**
- Modify: `backend/src/worker/ingest-queue.ts:325-374,383-405`
- Modify: `backend/src/worker/ingest-lease.ts`
- Create: `backend/src/worker/ingest-multi-process.test.ts`
- Modify: `backend/src/worker/ingest-queue.test.ts`

**Interfaces:**
- Consumes: shared queue directory, Task 18's atomic lease, and per-device target.
- Produces: cross-process exclusive claim and documented supported-topology enforcement.

- [ ] **Step 1: Write two-module/one-directory claim regression**

```ts
it("allows only one replica to process a shared pending job", async () => {
  const first = startWorkerModule(root, { pauseAfterList: true });
  const second = startWorkerModule(root, { pauseAfterList: true });
  await Promise.all([first.ready, second.ready]);
  expect(await processCount(jobId)).toBe(1);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
npx vitest run src/worker/ingest-multi-process.test.ts src/worker/ingest-queue.test.ts --fileParallelism false
```

Expected: FAIL because the current claim is process-local and both modules accept the same pending job.

- [ ] **Step 3: Implement cross-process ownership**

1. Use the durable lease/atomic rename from Task 18 for the shared filesystem or database queue; retain the local Set only as a fast filter.
2. Recheck owner/lease before every state-changing step and release/requeue on crash/expiry.
3. If single-process operation is intentionally retained, make the topology explicit and fail startup when shared queue mode is requested without the lease.

- [ ] **Step 4: Run GREEN**

```powershell
npx vitest run src/worker/ingest-multi-process.test.ts src/worker/ingest-queue.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
```

Expected: two workers process one job once, crash/expiry recovers it, and same-process controls remain green.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/worker/ingest-queue.ts backend/src/worker/ingest-lease.ts backend/src/worker/ingest-multi-process.test.ts backend/src/worker/ingest-queue.test.ts
git commit -m "fix(ingest): protect shared queue across replicas"
```

**Dependencies/order:** Requires Tasks 18 and 24. The multi-process test uses only a temporary queue and temporary catalog root.

**Rollback/verification:** Revert queue/lease/tests together. Verify two module instances, shared directory, crash, lease expiry, same-device serialization, and explicit topology refusal.

---

### Task 26: Redact sensitive parameters and output across agent, server, and UI

**Files:**
- Modify: `agent/supervisor/main.go:2523-2539,4686-4688`
- Modify: `agent/supervisor/agentlog.go:60-90,102-145`
- Modify: `backend/src/modules/remediation/routes.ts:2145-2179,2280-2288,2335-2337,2871-2877`
- Modify: `backend/src/modules/report/evidence.ts:75-113`
- Modify: `frontend/app/remediations/page.tsx:1141-1155`
- Create: `agent/supervisor/redaction_test.go`
- Modify: `agent/supervisor/agentlog_test.go`
- Create: `backend/src/modules/remediation/redaction.test.ts`

**Interfaces:**
- Consumes: structured params/output fields, URL/query/token/password/environment values, and field/total byte budgets.
- Produces: `redactDiagnostic(value): SafeDiagnostic` shared by local logs, server persistence, evidence, and UI.

- [ ] **Step 1: Write sentinel-secret log/API/UI regressions**

```go
func TestDiagnosticRedactionRemovesSecretsAndBoundsOutput(t *testing.T) {
    got := redactDiagnostic(map[string]string{"url":"https://u:p@example.test/x?token=abc", "stdout":"Bearer topsecret"})
    if strings.Contains(fmt.Sprint(got), "topsecret") || strings.Contains(fmt.Sprint(got), "u:p") { t.Fatal(got) }
    if len(got.Output) > maxDiagnosticBytes { t.Fatal("unbounded output") }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run 'TestDiagnosticRedaction' -count=1
npx vitest run src/modules/remediation/redaction.test.ts src/modules/report/evidence.test.ts --fileParallelism false
```

Expected: FAIL because params and raw output are logged/persisted/rendered without field-aware redaction or retention bounds.

- [ ] **Step 3: Implement one structured redaction boundary**

1. Allow-list diagnostic fields and redact URL credentials/query tokens, password/env values, and secret-like keys before logging, result persistence, evidence, or UI.
2. Bound each field and total output; preserve safe head/tail and a stable diagnosis without retaining raw sensitive copies.
3. Apply the same redacted structure on Go and server; UI renders only safe fields.

- [ ] **Step 4: Run GREEN**

```powershell
# agent/supervisor/
go test . -run 'TestDiagnosticRedaction|TestAgentLog' -count=1
go vet ./...
# backend/
npx vitest run src/modules/remediation/redaction.test.ts src/modules/report/evidence.test.ts --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
# frontend/
npx vitest run components/review-fixes.test.tsx
npx tsc --noEmit
```

Expected: sentinel secrets never appear in logs/API/evidence/UI, safe diagnostics remain useful, and gates pass.

- [ ] **Step 5: Commit**

```powershell
git add agent/supervisor/main.go agent/supervisor/agentlog.go agent/supervisor/redaction_test.go agent/supervisor/agentlog_test.go backend/src/modules/remediation/routes.ts backend/src/modules/report/evidence.ts backend/src/modules/remediation/redaction.test.ts frontend/app/remediations/page.tsx
git commit -m "fix(observability): redact sensitive remediation diagnostics"
```

**Dependencies/order:** Requires P0 bounded output and P1 signed results. Apply before final documentation gates.

**Rollback/verification:** Revert Go/server/UI redaction boundaries together. Verify URL, query, password, env, multiline output, field cap, total cap, and safe diagnosis controls.

---

### Task 27: Provision Red Hat Trivy fallback with direct argv commands

**Files:**
- Modify: `agent/supervisor/main.go:5574-5617,5683-5705`
- Modify: `agent/supervisor/trackb_fallback_test.go`
- Modify: `agent/supervisor/tools_download_test.go`
- Modify: `backend/src/modules/agent/routes.ts:581-620`
- Modify: `backend/src/modules/agent/mirror.test.ts`

**Interfaces:**
- Consumes: detected dnf/yum executable, repository configuration step, package install step, and capability health.
- Produces: `provisionTrivyRedHat(): Promise<CapabilityResult>` with separate validated argv calls and typed failure.

- [ ] **Step 1: Write no-`&&` and step-failure regression**

```go
func TestRedHatProvisioningDoesNotPassShellOperatorsAsArgv(t *testing.T) {
    calls := runWithFakeExec("dnf", "yum")
    if slices.Contains(calls[0].Args, "&&") { t.Fatalf("literal shell operator: %#v", calls[0].Args) }
    if len(calls) != 2 { t.Fatalf("calls=%d", len(calls)) }
}

func TestRepositoryFailureDoesNotInstallPackage(t *testing.T) {
    calls := runWithRepoFailure()
    if len(calls) != 1 || calls[0].Name != "dnf" { t.Fatalf("calls=%#v", calls) }
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
go test . -run 'TestRedHatProvisioning' -count=1
npx vitest run src/modules/agent/mirror.test.ts --fileParallelism false
```

Expected: FAIL because the direct-argv helper receives a string containing `&&`, and capability health is not tied to provisioning completion.

- [ ] **Step 3: Implement separate repository/install argv steps**

1. Express repository setup and package installation as separate `exec.Command` argv arrays; never pass `&&`, pipes, or shell interpolation.
2. Stop after repository-step failure and return a typed capability/provisioning error.
3. Report scanner capability healthy only after both steps and artifact verification succeed.

- [ ] **Step 4: Run GREEN**

```powershell
go test . -run 'TestRedHatProvisioning|TestTrivy' -count=1
go vet ./...
npx vitest run src/modules/agent/mirror.test.ts --fileParallelism false
```

Expected: no shell operator reaches argv, repository failure prevents install, and valid dnf/yum provisioning succeeds.

- [ ] **Step 5: Commit**

```powershell
git add agent/supervisor/main.go agent/supervisor/trackb_fallback_test.go agent/supervisor/tools_download_test.go backend/src/modules/agent/routes.ts backend/src/modules/agent/mirror.test.ts
git commit -m "fix(agent): provision Red Hat scanners with argv steps"
```

**Dependencies/order:** Requires Task 21 signed/verified artifact contract and P1 capability state.

**Rollback/verification:** Revert agent/server capability code together. Verify dnf/yum, repository failure, install failure, valid install, and no literal `&&` token.

---

### Task 28: Provision secrets, lock Docker graphs, and align Node runtime

**Files:**
- Modify: `backend/src/lib/vault.ts:24-35,61-68`
- Modify: `backend/.env.example:98-109`
- Modify: `docker-compose.yml:57-76`
- Modify: `setup-onprem.sh:178-216`
- Modify: `backend/Dockerfile:17-25`
- Modify: `frontend/Dockerfile:7-11`
- Modify: `docker-compose.yml:53-55,92-98`
- Modify: `package.json:21-23`
- Modify: `backend/package.json:39`
- Modify: `package-lock.json:12900-12907`
- Create: `scripts/runtime-contract.test.mjs`
- Modify: `backend/src/lib/vault.test.ts`

**Interfaces:**
- Consumes: generated vault/webhook secrets, root lockfile, declared Node engine, and Docker build contexts.
- Produces: reproducible images, explicit production secret provisioning, and a runtime floor compatible with `undici`.

- [ ] **Step 1: Write secret/image/engine contract regressions**

```js
test("production secret examples match installer requirements", () => {
  expect(read("setup-onprem.sh")).toMatch(/VAULT_MASTER_KEY/);
  expect(read("docker-compose.yml")).toMatch(/VAULT_MASTER_KEY/);
  expect(read("backend/.env.example")).not.toMatch(/optional.*JWT.*fallback/i);
});

test("Docker builds consume the root lockfile", () => {
  expect(read("backend/Dockerfile")).toMatch(/package-lock\.json/);
  expect(read("frontend/Dockerfile")).toMatch(/package-lock\.json/);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
node --test scripts/runtime-contract.test.mjs
npx vitest run src/lib/vault.test.ts --fileParallelism false
```

Expected: FAIL because installer/Compose omit production secrets, Docker contexts use floating `npm install`, and Node 20 conflicts with locked `undici` 8.10.2 requiring Node 22.19+.

- [ ] **Step 3: Implement explicit runtime/secret contract**

1. Generate independent high-entropy vault/webhook secrets during production setup, pass them through the top-level secret store, and require them for enabled features. Remove the stale optional-fallback wording.
2. Build both images from the root workspace or copy the exact root lock/manifests and use `npm ci`; pin the base image. Add image build to CI using the same lock contract.
3. Choose one supported Node floor: either pin a Node-20-compatible `undici` line or raise root engines, Docker images, docs, and CI to Node 22.19+. Add the selected runtime to the matrix.

- [ ] **Step 4: Run GREEN**

```powershell
node --test scripts/runtime-contract.test.mjs
npx vitest run src/lib/vault.test.ts --fileParallelism false
npm ci
npm run build
```

Expected: secrets are provisioned/required, image dependency graphs match the root lock, and the declared minimum runtime installs/imports successfully.

- [ ] **Step 5: Commit**

```powershell
git add backend/src/lib/vault.ts backend/.env.example docker-compose.yml setup-onprem.sh backend/Dockerfile frontend/Dockerfile package.json backend/package.json package-lock.json scripts/runtime-contract.test.mjs backend/src/lib/vault.test.ts
git commit -m "fix(runtime): align secrets images and Node floor"
```

**Dependencies/order:** Requires P1 deployment preflight. Apply before backup/bootstrap script work.

**Rollback/verification:** Revert manifests, lockfile, Dockerfiles, Compose, installer, docs, and tests as one unit. Run image build with network restricted after cache population and test the selected Node floor; do not claim a Docker result if Docker is unavailable.

---

### Task 29: Share Windows backup preview and retention behavior

**Files:**
- Modify: `backend/scripts/backup-windows.ps1:19-35,56-95`
- Modify: `run-windows.ps1:64-80`
- Modify: `run-windows.bat:36-47`
- Modify: `docs/install.md:158-164`
- Modify: `docs/runbook.md:147-152`
- Create: `backend/scripts/backup-windows.contract.test.ps1`

**Interfaces:**
- Consumes: preview mode, running-port state, SQLite DB/WAL/journal sidecars, and retention count.
- Produces: one non-writing preview branch and exactly seven complete backup groups.

- [ ] **Step 1: Write running-stack preview and sidecar retention tests**

```powershell
it "previews without writing while ports are listening" {
  $result = Invoke-BackupPreviewWithListener
  $result.ExitCode | Should -Be 0
  $result.Writes | Should -Be 0
}
it "retains seven complete groups including sidecars" {
  1..9 | ForEach-Object { New-FakeBackupGroup $_ }
  Invoke-BackupRetention
  (Get-ChildItem $fixture -Filter 'dev-*.db*').Count | Should -Be 21
}
```

- [ ] **Step 2: Run and verify RED**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File backend/scripts/backup-windows.contract.test.ps1
```

Expected: FAIL because preview reaches the hot-copy guard and BAT/PowerShell retention prune sidecars differently.

- [ ] **Step 3: Implement one backup routine**

1. Branch on preview before stop/hot-copy guards and return a plan with no writes.
2. Group `dev-*.db`, `dev-*.db-wal`, and `dev-*.db-shm` files by timestamp; verify complete copies and prune seven groups from both launchers.
3. Keep backup creation and retention in the shared script; update install/runbook wording from the executable behavior.

- [ ] **Step 4: Run GREEN**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File backend/scripts/backup-windows.contract.test.ps1
```

Expected: preview succeeds with listeners, no files change, repeated backups retain exactly seven complete groups.

- [ ] **Step 5: Commit**

```powershell
git add backend/scripts/backup-windows.ps1 run-windows.ps1 run-windows.bat docs/install.md docs/runbook.md backend/scripts/backup-windows.contract.test.ps1
git commit -m "fix(operations): unify backup preview and retention"
```

**Dependencies/order:** Requires P1 restore/chain gate and deployment scripts. Independent of P2 compose exposure.

**Rollback/verification:** Revert both launchers/shared script/docs together. Verify WhatIf, running ports, sidecars, partial group, nine-to-seven pruning, and no live backup mutation.

---

### Task 30: Make Windows lifecycle scripts and Compose bootstrap health-gated

**Files:**
- Modify: `run-windows.ps1:178-207`
- Modify: `run-windows.bat:83-101`
- Modify: `stop-windows.ps1:1-14`
- Modify: `scripts/rebuild.ps1:29-41,88-108`
- Modify: `setup-onprem.sh:259-291,317-338`
- Modify: `docker-compose.yml:83-103`
- Create: `scripts/windows-lifecycle.contract.test.ps1`
- Create: `scripts/compose-bootstrap.contract.test.mjs`

**Interfaces:**
- Consumes: process/PID ownership, port release, backend/frontend readiness, Postgres readiness, and one-shot migration completion.
- Produces: shared start/stop/rebuild postconditions and a migration service that gates application startup.

- [ ] **Step 1: Write delayed-exit, port-race, frontend-failure, and migration-order tests**

```powershell
it "fails when frontend readiness fails" {
  Invoke-LifecycleWithFixture -FailFrontend
  $result.ExitCode | Should -Not -Be 0
}
it "waits for port release before starting replacement" {
  Invoke-LifecycleWithDelayedStop
  (Get-NetTCPConnection -LocalPort 3001).OwningProcess | Should -Not -Be $oldPid
}
```

```js
test("migration job gates application startup", () => {
  const compose = read("docker-compose.yml");
  expect(compose).toMatch(/migrate[\s\S]*depends_on[\s\S]*postgres/);
  expect(compose).toMatch(/backend[\s\S]*migrate/);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/windows-lifecycle.contract.test.ps1
node --test scripts/compose-bootstrap.contract.test.mjs
```

Expected: FAIL because scripts swallow readiness/stop errors, use fixed sleeps, and start the app before a dedicated migration phase.

- [ ] **Step 3: Implement verified lifecycle and bootstrap ordering**

1. Share scoped stop logic, wait for process/port release, retain process handles, and poll backend/frontend readiness; propagate failures nonzero.
2. Add a one-shot Compose migration service dependent on Postgres readiness. Gate backend/frontend startup on successful migration, then health-gate the application without a circular readiness dependency.
3. Test delayed exit, port race, frontend-only failure, delayed Postgres, migration failure, and successful ordering.

- [ ] **Step 4: Run GREEN**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/windows-lifecycle.contract.test.ps1
node --test scripts/compose-bootstrap.contract.test.mjs
```

Expected: no false success banner/exit, no duplicate owner, migration precedes app, and failed migration prevents app start.

- [ ] **Step 5: Commit**

```powershell
git add run-windows.ps1 run-windows.bat stop-windows.ps1 scripts/rebuild.ps1 setup-onprem.sh docker-compose.yml scripts/windows-lifecycle.contract.test.ps1 scripts/compose-bootstrap.contract.test.mjs
git commit -m "fix(operations): gate service and migration startup"
```

**Dependencies/order:** Requires P1 deployment/installer contracts and P2 backup/restore boundaries.

**Rollback/verification:** Revert all lifecycle/Compose files together. Verify delayed stop, port release, backend/frontend readiness, Postgres delay, migration failure, and success only on complete readiness.

---

### Task 31: Repair ignore-file encoding and align unauthenticated verification docs

**Files:**
- Modify: `.gitignore:46-52`
- Modify: `README.md:23-27`
- Modify: `docs/install.md:28-32`
- Modify: `backend/src/main.ts:141,504-507`
- Create: `scripts/documentation-contract.test.mjs`

**Interfaces:**
- Consumes: intended visual-artifact patterns, default auth/read behavior, and executable command contract.
- Produces: UTF-8 ignore rules and authenticated first-verification instructions.

- [ ] **Step 1: Write ignore-path and documented-command regressions**

```js
test("representative visual artifacts are ignored as UTF-8 patterns", () => {
  for (const name of ["enroll-visual.spec.ts", "evidence.png", "test-results/visual-output"]) {
    expect(runGitCheckIgnore(name)).toBe(true);
  }
  expect(read(".gitignore")).not.toContain("\u0000");
});

test("documented findings check uses authentication when public reads are off", () => {
  expect(read("README.md")).toMatch(/Authorization|Bearer|login/i);
  expect(read("docs/install.md")).toMatch(/Authorization|Bearer|login/i);
});
```

- [ ] **Step 2: Run and verify RED**

```powershell
node --test scripts/documentation-contract.test.mjs
git check-ignore -v --no-index enroll-visual.spec.ts evidence.png test-results/visual-output
```

Expected: FAIL because the ignore tail contains NUL-interleaved UTF-16 and the docs call unauthenticated `/findings` a successful check.

- [ ] **Step 3: Implement byte-safe ignore rules and honest auth instructions**

1. Rewrite only the intended `.gitignore` patterns as UTF-8 without BOM, preserving all existing rules; add a byte/NUL check to the contract test.
2. Update README/install to show login/token/header authentication or an explicitly development-only public-read override. Keep the default production read gate described accurately.
3. Do not change backend auth semantics as part of this documentation task.

- [ ] **Step 4: Run GREEN**

```powershell
node --test scripts/documentation-contract.test.mjs
git check-ignore -v --no-index enroll-visual.spec.ts evidence.png test-results/visual-output
```

Expected: all representative artifacts are ignored, `.gitignore` has no NUL bytes, and documented verification succeeds with auth or states the required step.

- [ ] **Step 5: Commit**

```powershell
git add .gitignore README.md docs/install.md scripts/documentation-contract.test.mjs
git commit -m "fix(docs): repair artifact ignores and auth verification"
```

**Dependencies/order:** Requires P1 auth/deployment contracts; execute before P3 consolidated documentation.

**Rollback/verification:** Revert ignore/docs/test together. Verify all intended patterns, NUL absence, default unauthenticated 401, and authenticated command success.

---

## P2 Wave Completion Gate

Run after all 31 task commits are present and P0/P1 gates remain green:

```powershell
# backend
npx prisma generate --schema=prisma/schema.sqlite.prisma
npx vitest run --fileParallelism false
npx tsc -p tsconfig.check.json --noEmit
npx tsc -p tsconfig.json

# frontend
npx tsc --noEmit
npx eslint .
npx vitest run
npx next build
npx playwright test frontend/tests/e2e.spec.ts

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

Run the deterministic isolated T01-T10 and E2E gates, then record any unavailable Docker, browser, worker-log, or hostile-host verification as an explicit limitation. Do not begin P3 while a P2 row lacks a fix commit or required decision/evidence.

**P2 rollback rule:** Revert tasks by shared contract boundary. A failed resource, worker, deployment, or security regression stops P3. Do not roll back a resource cap by restoring an unbounded read or a worker guard by restoring duplicate side effects.
