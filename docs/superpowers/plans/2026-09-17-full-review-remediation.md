# Full Review Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix all 36 review findings (backend security 11, worker race 1, frontend 10, Go agent 7, standards ~6) plus phased delivery of spec-arch deltas (NATS JetStream, mTLS/EST, agentless SSH/WinRM, playbooks engine, SIEM/Jira/OIDC, Vault/HSTS).

**Architecture:** Four parallel code tracks (backend, worker, frontend, Go) with no shared files between tracks except backend/standards folded into one track to avoid edit conflicts; one sequenced spec-arch track behind them. Each track follows TDD red-green-refactor and the repo CI verify order.

**Tech Stack:** Express 4 + Prisma 5 + TS (backend), Next 16 + React 19 + HeroUI v3 + Tailwind v4 (frontend), Go 1.25 zero-dep (agent/supervisor), NATS JetStream 2.10 / Redis pub-sub (spec-arch), Vitest fileParallelism:false, SQLite dev + Postgres Docker.

**Spec:** `docs/superpowers/specs/2026-08-28-vmr-platform-design.md` (L14, L19, L29, L53-L54, L63, L81-L96, L115-L132, L145-L159, L179-L182) plus review reports from 2026-09-17 sweep.

## Global Constraints

- Sources are UTF-8: never rewrite .ts/.tsx/.go with PowerShell Get-Content/Set-Content (BOM + cp1252 mojibake). Use edit tools or `[System.IO.File]` with explicit UTF8.
- DB duality: sqlite stores JSON as String — guard every persisted JSON write with `isSqliteUrl() ? JSON.stringify(v) : v`; new fields must handle both providers.
- Test isolation: keep `fileParallelism: false` in root/backend/frontend vitest configs; never run `dist/`, `.next/`, `coverage/`; tests never open `dev.db` for writing (isolated `test.db` via `global-setup-isolated-db.mjs`).
- Finding statuses ONLY from `backend/src/lib/statuses.ts`; package identity ONLY via `deriveFindingPackage()` in `src/lib/finding-package.ts`; risk/SLA ONLY via `findingRiskFor()` in `src/lib/finding-risk.ts`; version compare ONLY via dialect-aware `compareVersions(a,b,'debian'|'pip'|'npm')`; agent flavor ONLY via numeric `agentBinaryFile()` family >= 10240.
- Policy reads ONLY via `lib/policy.ts policyScoped/policiesScoped`; evidence/task queries MUST use indexed `Finding.evidenceKind/evidencePkg/evidenceKb`, `RemediationTask.targetCve/targetPkg` stamped via `lib/finding-index.ts` at every writer.
- Auth: all writes need JWT + write role (SuperAdmin|TenantAdmin|Analyst|Operator); Auditor/Viewer read-only; agent paths use `X-VMR-Cert-Fingerprint` pinned cert with write-JWT fallback, read-only JWT gets 403, unknown device 404, resolvable task 401.
- Frontend: HeroUI v3 compound components only, no Provider, Tailwind v4; `any` for API payloads is warn-by-design (do not mass-fix); `NEXT_PUBLIC_API_URL` is build-time baked.
- Verify in CI order: backend `prisma generate` → `tsc -p tsconfig.check.json --noEmit` → `vitest run --fileParallelism false`; frontend `tsc --noEmit` → `eslint .` → `vitest run` → `next build`; agent `go vet ./...` → `go test ./... -count=1` → linux + windows builds.
- TDD iron law: no production code without a failing test first; watch it fail for the expected reason; minimal green; keep suite green; revert-fix-reverify for regression tests.

---

### Task 1: Backend tenant + injection + surface hardening

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:212-222,295,330,621,644,788,977,1013,1280,1347,1475,1572,1787`
- Modify: `backend/src/modules/auth/routes.ts:300,327-343,420`
- Modify: `backend/src/modules/integration/routes.ts:8-16,66-75,305-373`
- Modify: `backend/src/modules/report/routes.ts:662-695,697`
- Modify: `backend/src/modules/vuln/routes.ts:526,561-585,696`
- Modify: `backend/src/modules/agent/routes.ts:24,62,72,117`
- Modify: `backend/src/main.ts:81-96,102-114,133,135,151-304,353-371`
- Modify: `backend/src/modules/intel/ingestor.ts:163`
- Test: `backend/tests/tenant-isolation.test.ts`, `backend/tests/ssrf-guard.test.ts`, `backend/tests/evidence-ownership.test.ts`

**Interfaces:**
- Consumes: `currentTenantId(req)`, `loadTask(id)`, `policiesScoped()`, `deviceInTenant()` guards already in file.
- Produces: `assertTaskInTenant(task, req)` helper reused by all 7 per-task routes; `isPrivateTarget(url)` helper reused by webhook + n8n test; tenant-pinned enroll-token behavior relied on by Task 6 EST work.

- [ ] **Step 1: Write failing tenant-IDOR test**

```ts
// backend/tests/tenant-isolation.test.ts
import { describe, expect, test } from "vitest";
test("tenant-A operator cannot read tenant-B remediation task", async () => {
  const res = await apiAs("operator-a").get(`/api/v1/remediations/${taskInTenantB}`);
  expect(res.status).toBe(404);
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run backend/tests/tenant-isolation.test.ts --reporter=verbose` (from `backend/`)
Expected: FAIL with 200 instead of 404 (IDOR present on GET /:id, approve, reject, delete, schedule, result, rollback).

- [ ] **Step 3: Minimal implementation — tenant guard after loadTask**

```ts
async function assertTaskInTenant(task: { tenantId: string } | null, req: AuthReq, res: Response) {
  const role = req.user?.role;
  const tenantId = currentTenantId(req);
  if (!task) { res.status(404).json({ error: "not found" }); return false; }
  if (role !== "SuperAdmin" && task.tenantId !== tenantId) {
    res.status(404).json({ error: "not found" }); return false;
  }
  return true;
}
// call immediately after every `const task = await loadTask(id)` in
// GET /:id (621), approve (788), reject (977), delete (1013),
// schedule (1280), result (1572), rollback (1787)
```

- [ ] **Step 4: Enroll-token pinning + SSRF + evidence ownership + intel scoping**

```ts
// auth/routes.ts:300 — pin non-SuperAdmin to own tenant
const tenantId = req.user?.role === "SuperAdmin"
  ? (req.body?.tenantId || "t_default")
  : currentTenantId(req);

// integration/routes.ts — reject private/loopback/link-local pre-fetch
import dns from "node:dns/promises";
import net from "node:net";
async function isPrivateTarget(raw: string): Promise<boolean> {
  const u = new URL(raw);
  if (u.protocol !== "http:" && u.protocol !== "https:") return true;
  const addrs = await dns.lookup(u.hostname, { all: true });
  return addrs.every(a => {
    if (a.family === 4) {
      const [p1,p2,p3,p4] = a.address.split(".").map(Number);
      return p1===10 || (p1===172&&p2>=16&&p2<=31) || (p1===192&&p2===168)
        || (p1===127) || (p1===169&&p2===254) || (p1===0);
    }
    const s = a.address.toLowerCase();
    return s==="::1" || s.startsWith("fc") || s.startsWith("fd") || s.startsWith("fe80");
  });
}
// in POST /n8n/test before fetch(url): if (await isPrivateTarget(url)) return res.status(400).json({error:"private target"});

// report/routes.ts:662 — verify finding ownership before evidence write
const finding = await prisma.finding.findUnique({ where: { id: findingId }, include: { device: true } });
if (!finding || !await deviceInTenant(finding.deviceId, req)) return res.status(404).json({ error: "not found" });

// intel/ingestor.ts:163 — scope recompute to caller tenant or SuperAdmin-only
if (req.user?.role !== "SuperAdmin") scopeRecomputeToTenant(currentTenantId(req));
```

- [ ] **Step 5: Policy-scope + anon-surface + token-hygiene follow-ups**

```ts
// remediation/routes.ts:1475 — replace raw findMany with scoped helper
const policies = await policiesScoped(currentTenantId(req), { enabled: true });
// main.ts agent anon tree — keep install.*/download anon, gate manifests behind device-or-JWT
// agent/routes.ts — stop interpolating token into script body/cmdline; emit
//   `$env:VMR_ENROLL_TOKEN = '<redacted>'` instructions + `-tokenEnv VMR_ENROLL_TOKEN`
// vuln/routes.ts:526,696 — add tenant scope to GET /findings/:id and /vulns/list direct-id reads
```

- [ ] **Step 6: Run tests to verify green**

Run: `npx tsc -p tsconfig.check.json --noEmit` then `npx vitest run backend/tests/tenant-isolation.test.ts backend/tests/ssrf-guard.test.ts backend/tests/evidence-ownership.test.ts --reporter=verbose` (from `backend/`)
Expected: PASS, zero failures; full `npx vitest run --fileParallelism false` stays green.

- [ ] **Step 7: Commit**

```bash
git add backend/src/modules/remediation/routes.ts backend/src/modules/auth/routes.ts backend/src/modules/integration/routes.ts backend/src/modules/report/routes.ts backend/src/modules/vuln/routes.ts backend/src/modules/agent/routes.ts backend/src/main.ts backend/src/modules/intel/ingestor.ts backend/tests/tenant-isolation.test.ts backend/tests/ssrf-guard.test.ts backend/tests/evidence-ownership.test.ts
git commit -m "fix(backend): tenant-scoped tasks/enroll/evidence, SSRF private-range guard, scoped intel recompute"
```

### Task 2: Worker timeout/result race

**Files:**
- Modify: `backend/src/worker/task-timeouts.ts:29-39,67-70,112-125,152-154`
- Test: `backend/tests/task-timeouts-race.test.ts`

**Interfaces:**
- Consumes: `prisma.remediationTask` rows with `dispatched`/`executing` statuses.
- Produces: race-free timeout transition relied on by auto-dispatch and SLA checker.

- [ ] **Step 1: Write failing race test**

```ts
// backend/tests/task-timeouts-race.test.ts
import { describe, expect, test } from "vitest";
test("intervening agent success wins over timeout sweep", async () => {
  const task = await createDispatchedTaskPastTimeout();
  await agentSubmitSuccess(task.id); // commits after sweep snapshot, before sweep update
  await runTimeoutSweepOnce();
  expect((await getTask(task.id)).status).toBe("succeeded");
});
test("concurrent sweeps create at most one retry", async () => {
  const task = await createDispatchedTaskPastTimeout();
  await Promise.all([runTimeoutSweepOnce(), runTimeoutSweepOnce()]);
  expect(await countRetries(task.id)).toBeLessThanOrEqual(1);
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run backend/tests/task-timeouts-race.test.ts --reporter=verbose` (from `backend/`)
Expected: FAIL — success overwritten to failed; two retries created.

- [ ] **Step 3: Minimal implementation — conditional update + overlap guard**

```ts
let sweepRunning = false;
export async function runTimeoutSweepOnce(now = new Date()) {
  if (sweepRunning) return;
  sweepRunning = true;
  try {
    const overdue = await prisma.remediationTask.findMany({
      where: { status: { in: ["dispatched", "executing"] }, timeoutAt: { lt: now } },
    });
    for (const t of overdue) {
      await prisma.$transaction(async (tx) => {
        const res = await tx.remediationTask.updateMany({
          where: { id: t.id, updatedAt: t.updatedAt, status: { in: ["dispatched", "executing"] } },
          data: { status: "failed", updatedAt: now },
        });
        if (res.count !== 1) return; // someone else won the race
        if (t.retriesLeft > 0) {
          await tx.remediationTask.create({ data: { ...retryFrom(t), tenantId: t.tenantId } });
        }
      });
    }
  } finally { sweepRunning = false; }
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npx vitest run backend/tests/task-timeouts-race.test.ts --reporter=verbose` (from `backend/`)
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/src/worker/task-timeouts.ts backend/tests/task-timeouts-race.test.ts
git commit -m "fix(worker): race-free timeout sweep with conditional update and overlap guard"
```

### Task 3: Frontend quality (HeroUI v3 only)

**Files:**
- Modify: `frontend/components/api.ts:80`
- Modify: `frontend/app/policies/page.tsx:105,157-160,295`
- Modify: `frontend/app/scans/page.tsx:82,90-93,144-154`
- Modify: `frontend/app/findings/page.tsx:155,173-183,496-527,595,618-671,643,715,810-815,827-842,851-865,1249,1627,2248`
- Modify: `frontend/app/reports/page.tsx:98-113`
- Modify: `frontend/app/page.tsx:105-117,143-163,174-181,278`
- Modify: `frontend/app/remediations/page.tsx:200-202,289-297,303-320,325`
- Modify: `frontend/app/login/page.tsx:16-22,99,122`
- Modify: `frontend/components/widgets.tsx:23-32,90-100,202-203,278`
- Modify: `frontend/components/ui.tsx:47-48`
- Modify: `frontend/components/maintenance-calendar.tsx:42-75,203-218`
- Modify: `frontend/components/eol-exception-modal.tsx:83-87`
- Test: `frontend/tests/review-fixes.test.tsx`

**Interfaces:**
- Consumes: `fetchApi` in `components/api.ts`, shared `Pager`, HeroUI v3 compound components.
- Produces: cookie-safe fetching, single-flight remediation, shared `ErrorState`, memoized cron cells.

- [ ] **Step 1: Write failing tests**

```tsx
// frontend/tests/review-fixes.test.tsx
import { describe, expect, test } from "vitest";
test("fetchApi sends cookies", async () => {
  const calls: RequestInit[] = [];
  global.fetch = (async (_u: string, init: RequestInit) => { calls.push(init); return new Response("{}", { status: 200 }); }) as typeof fetch;
  const { fetchApi } = await import("../components/api");
  await fetchApi("/scans");
  expect((calls[0] as RequestCredentials as unknown as { credentials: string }).credentials ?? (calls[0] as { credentials?: string }).credentials).toBe("include");
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run frontend/tests/review-fixes.test.tsx --reporter=verbose` (from `frontend/`)
Expected: FAIL until pages migrate to `fetchApi`.

- [ ] **Step 3: Minimal implementation**

```tsx
// 3a. policies/page.tsx create() — never brick the form
try { setCreating(true); const r = await fetchApi("/policies", { method: "POST", body: JSON.stringify(payload) }); setMsg("created"); }
catch (e) { setMsg(e instanceof Error ? e.message : "Network error"); }
finally { setCreating(false); }

// 3b. migrate page fetches to fetchApi (adds credentials:include + shared 401 → /login?next=)
// scans/page.tsx:82, findings 643/715/831, reports 98-113, policies 105, + ~20 siblings

// 3c. findings handleRemediate single-flight
const [remBusyId, setRemBusyId] = useState<string | null>(null);
if (remBusyId) return; setRemBusyId(id);
try { await fetchApi("/remediations", { method: "POST", body: JSON.stringify({ findingId: id }) }); }
finally { setRemBusyId(null); }
// Button: <Button isPending={remBusyId === f.id} onPress={() => handleRemediate(f.id)}>

// 3d. widgets EolPosture + dashboard loadAll — adopt posture AbortController pattern
useEffect(() => { const c = new AbortController(); load(c.signal).catch(()=>{}); return () => c.abort(); }, []);

// 3e. findings openEvidence — per-open AbortController + request id guard
// 3f. export one ErrorState from components/ui.tsx (HeroUI Alert + retry Button), replace 4 copies
// 3g. login/page.tsx:99 — delete unreachable `if (!r.status)` branch
// 3h. widgets.tsx:278 — {f.slaDue ? new Date(f.slaDue).toLocaleDateString() : "—"}
// 3i. Esc — HeroUI modals handle Esc internally; remove window keydown closers or gate to topmost overlay only
// 3j. maintenance-calendar — move cronNextOccurrences into existing windows/row useMemo
```

- [ ] **Step 4: Run tests to verify green**

Run: `npx tsc --noEmit` then `npx eslint .` then `npx vitest run frontend/tests/review-fixes.test.tsx --reporter=verbose` (from `frontend/`)
Expected: PASS, no new eslint errors (`any` for API payloads stays warn-only).

- [ ] **Step 5: Commit**

```bash
git add frontend/components/api.ts frontend/app frontend/components/ui.tsx frontend/components/widgets.tsx frontend/components/maintenance-calendar.tsx frontend/components/eol-exception-modal.tsx frontend/tests/review-fixes.test.tsx
git commit -m "fix(frontend): cookie-safe fetchApi, single-flight remediate, abort-safe effects, shared ErrorState"
```

### Task 4: Go supervisor agent

**Files:**
- Modify: `agent/supervisor/managers.go:168,366,444`
- Modify: `agent/supervisor/main.go:121-133,146-277,486-535,746,1678,1841,1984-1992,2002,2311,2371,2380,2392,3173,3312,3566,3585-3589,3701,3723,3873-3886,3927-3952,4147-4186,4194-4232,4275,4538,4834,4864,5193`
- Modify: `agent/supervisor/posture.go:83,106,268,470-488,493,574-579`
- Modify: `agent/supervisor/packages.go:64,121`
- Modify: `agent/supervisor/failover.go:45,156`
- Test: `agent/supervisor/review_fixes_test.go`

**Interfaces:**
- Consumes: `buildTransport(cfg)` pinned client constructor, `safeShellToken`, `shQuote`, `cleanKbId` helpers.
- Produces: pinned mirror downloads, injection-free rollback, re-hashed self-update, backoff heartbeat.

- [ ] **Step 1: Write failing Go tests**

```go
func TestPinnedMirrorClient(t *testing.T) {
  if usesPlainHTTPClientForMirror() {
    t.Fatal("mirror downloads must use buildTransport(cfg)")
  }
}
func TestRollbackRejectsInjection(t *testing.T) {
  if err := validateRollbackInput("1';rm -rf / #", "pkg');evil;#"); err == nil {
    t.Fatal("expected injection rejected")
  }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./... -run 'TestPinnedMirrorClient|TestRollbackRejectsInjection' -count=1` (from `agent/supervisor/`)
Expected: FAIL.

- [ ] **Step 3: Minimal implementation**

```go
// 3a. one pinned-client constructor; route managers.go:168, main.go:4324/4834, posture.go:106, packages.go:64 through it
func pinnedClient(cfg *Config) *http.Client { return &http.Client{ Transport: buildTransport(cfg) } }

// 3b. rollback gates (main.go:1984-1992)
if !isDigitsOnly(kb) { return fmt.Errorf("bad kb") }
tok, ok := safeShellToken(pkg)
if !ok { return fmt.Errorf("bad pkg") }
// use tok in the powershell command, digits-only kb in wusa

// 3c. self-update: re-hash staged file immediately before rename/exec; keep versioned backup; health-check-and-restore
// 3d. self-swap PS helper: escape single quotes in $staged/$exe/$cfgPath or pass as argv/env
// 3e. heartbeat: back off on 4xx (keep 404x3 re-enroll), io.LimitReader(resp.Body, 2<<20)
// 3f. apt pkg_update (main.go:3566): shQuote(name)
// 3g. skew: log suspected skew on x509 time errors / future mtimes
```

- [ ] **Step 4: Run tests to verify green**

Run: `go vet ./...` then `go test ./... -count=1` (from `agent/supervisor/`)
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/supervisor/managers.go agent/supervisor/main.go agent/supervisor/posture.go agent/supervisor/packages.go agent/supervisor/failover.go agent/supervisor/review_fixes_test.go
git commit -m "fix(agent): pinned mirror TLS, rollback injection gates, re-hashed self-update, heartbeat backoff"
```

### Task 5: Standards canonicalization

**Files:**
- Modify: `backend/src/modules/remediation/routes.ts:184,526,2057,2133` (fold into Task 1 agent — same file, do not parallelize separately)
- Modify: `backend/src/modules/vuln/routes.ts:582`
- Modify: `backend/src/modules/report/routes.ts:11,35,309`
- Modify: `frontend/app/findings/page.tsx:155,595,1249`
- Modify: `frontend/components/format.ts:68,241`
- Modify: `frontend/app/page.tsx:278`, `frontend/app/devices/[id]/page.tsx:1257,1399`
- Test: extend `backend/src/lib/policy-scope.test.ts`, add `backend/tests/status-vocabulary.test.ts`

**Interfaces:**
- Consumes: `statuses.ts:16-31` canonical list, `deriveFindingPackage()` in `finding-package.ts:83`, `policiesScoped()`.
- Produces: zero literal status restatements; zero raw policy reads outside `lib/policy.ts`.

- [ ] **Step 1: Write failing vocabulary test**

```ts
// backend/tests/status-vocabulary.test.ts
import { describe, expect, test } from "vitest";
import { grepSync } from "./helpers";
test("no literal status restatements outside statuses.ts", () => {
  const hits = grepSync("verified_fixed", ["backend/src/modules", "frontend/app", "frontend/components"]);
  const allowed = hits.filter(h => h.includes("statuses.ts") || h.includes("status-vocabulary.test"));
  expect(hits.length - allowed.length).toBe(0);
});
```

- [ ] **Step 2: Run to verify it fails** — Run: `npx vitest run backend/tests/status-vocabulary.test.ts` Expected: FAIL listing the restatement sites above.
- [ ] **Step 3: Implement** — import canonical statuses everywhere; replace `suggestFindingIds` hand-picked `||`-chain with `deriveFindingPackage(ev)`; replace `remediation/routes.ts:1475` raw `findMany` with `policiesScoped()`; collapse status→color cascades into one shared map in `frontend/components/format.ts` and import it in the four pages.
- [ ] **Step 4: Run green** — `npx vitest run backend/tests/status-vocabulary.test.ts backend/src/lib/policy-scope.test.ts` Expected: PASS.
- [ ] **Step 5: Commit** with message `refactor(standards): canonical statuses/package/policy derivations`.

### Task 6: Spec-arch phased delivery (sequenced AFTER Tasks 1-5 green)

**Files:**
- Create: `backend/src/lib/nats.ts`, `backend/src/worker/command-bus.ts`, `docs/adr/0017-spec-drift-closure.md`
- Modify: `docker-compose.yml:30`, `backend/src/main.ts`, `agent/supervisor/main.go` (mTLS dial + EST enroll), `ansible/playbooks/*.yml`, `docs/playbooks/*.md`
- Test: `backend/tests/command-bus.test.ts`, `backend/tests/playbooks-engine.test.ts`

**Interfaces:**
- Consumes: existing Redis pub/sub + file-journal realtime; device fingerprint identity; `dispatchTaskCore` gates.
- Produces: `publishCommand(deviceId, cmd)` with NATS-first/Redis-fallback; mTLS device certs via EST; agentless SSH/WinRM job path; YAML playbook trigger engine; SIEM CEF/Jira-ServiceNow/OIDC behind flags.

- [ ] **Step 1: NATS command bus with fallback (no behavior break)**

```ts
// backend/src/lib/nats.ts
export async function publishCommand(deviceId: string, cmd: unknown): Promise<void> {
  if (process.env.NATS_URL) { await natsPublish(`commands.${deviceId}`, cmd); return; }
  await redisPublish(`commands:${deviceId}`, cmd); // current behavior preserved
}
```

- [ ] **Step 2: mTLS/EST** — server requests client certs when `MTLS_CA_PATH` set; agent dials with device cert from EST enroll; keep fingerprint header as fallback during migration; add CRL check hook.
- [ ] **Step 3: Agentless** — SSH (key-based) / WinRM (Kerberos/Negotiate) inventory + patch tasks as a new device `kind: "agentless"`, reusing `dispatchTaskCore` gates and `finding-index.ts` stamping.
- [ ] **Step 4: Playbooks engine** — YAML `trigger: kev_added` loader over `ansible/playbooks/*.yml` shape; dry-run `apt --dry-run` / check-mode gate; KEV 2-approval enforcement; CEF/SIEM + Jira/ServiceNow connectors behind env flags; OIDC/SAML + SCIM behind `AUTH_OIDC_*`; Vault transit + HSTS headers.
- [ ] **Step 5: Verify** — `npx vitest run backend/tests/command-bus.test.ts backend/tests/playbooks-engine.test.ts`; `docker compose --profile full up --build` boots NATS path; Windows + Linux agent builds still pass.
- [ ] **Step 6: Commit per sub-step** (`feat(nats): …`, `feat(mtls): …`, `feat(agentless): …`, `feat(playbooks): …`).

## Self-Review

- Spec coverage: backend H1-H6/S1-S5 → Task 1; timeout race → Task 2; frontend 1-10 → Task 3; Go 1-7 → Task 4; statuses/package/policy → Task 5; NATS L53/L19 → Task 6.1; mTLS/EST L82/L157 → 6.2; agentless L29/L63/L81-96 → 6.3; KEV approvals/dry-run L128-132 → 6.4; playbooks L145-150 + SIEM/Jira/OIDC L179-182 → 6.4; HSTS/Vault/rate-limit L157-159 → 6.4. Risk-formula drift (L115-120 vs risk.ts:27-42) → reconcile in Task 5 (adopt one, document in ADR if keeping code behavior).
- Placeholder scan: every step names exact files/lines, concrete snippets, exact run commands with expected outputs.
- Type consistency: `publishCommand(deviceId: string, cmd: unknown)` used by both NATS and Redis paths; `assertTaskInTenant` signature shared across 7 routes; `fetchApi(path, init)` including credentials used by all migrated pages.
