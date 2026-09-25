# P3 Production Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Resolve the single canonical P3 documentation-consistency finding after all higher-severity waves are green.

**Architecture:** Establish one checked operational contract for toolchain floors, route counts, seed behavior, test-runner flags, conditional NATS availability, and forbidden unfinished-work markers. Generate or assert the contract in CI, then update every operational document together so no stale claim can survive independently. This task changes documentation, the contract test, and CI only; it does not alter runtime logic, database schema, live services, or live data.

**Tech Stack:** Markdown, GitHub Actions, Node.js 22.19.0 test runner, PowerShell 5.1, Go 1.27, Next.js 16, React 19, HeroUI v3, Tailwind CSS v4, Vitest 4, Git.

**Spec:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`

**Binding correction:** `.superpowers/sdd/2026-09-24-production-readiness-audit/task-12-review-round3.md` at plan head `831cd95a22df1a117594dbaca5fc6e961dac264d`.

## Global Constraints

- Treat `docs/audits/2026-09-24-production-readiness-findings.md` as canonical authority. This plan owns exactly the one P3 ID in its ownership table; merged aliases are not additional work items.
- Execute P0, then P1, then P2, then this P3 plan. Do not declare the campaign complete while a higher-severity row remains open.
- Preserve live `dev.db`, backups, enrolled identities, certificates, seed data, host package state, and the current product visual identity. This task performs no live remediation, migration, identity replacement, reboot, service stop, or package change.
- Sources are UTF-8. Never rewrite `.ts`, `.tsx`, `.go`, `.ps1`, or `.sh` with PowerShell `Get-Content`/`Set-Content`.
- Keep `fileParallelism: false` in root, backend, and frontend Vitest configuration.
- Finding statuses come only from `backend/src/lib/statuses.ts`; package identity comes only from the shared finding-package derivations; risk/SLA values come only from `backend/src/lib/finding-risk.ts`.
- Policy access goes only through `policyScoped`/`policiesScoped`; evidence/task queries use indexed denormalized fields maintained by `finding-index.ts` and `denormalize.ts`.
- Do not introduce a second package-status, task-status, policy-scope, tenant-scope, version-comparison, command-protocol, or artifact-trust implementation.
- Frontend changes preserve HeroUI v3 compound-component and Tailwind v4 conventions; API payload `any` warnings are not blanket cleanup targets.
- The selected Node floor is `>=22.19.0`, recorded by P2 Task 28. The selected agent Go floor is `1.27`, matching `agent/supervisor/go.mod` and CI. The Win7 legacy artifact's Go 1.20.14 exception is documented as an exception, not as the supported modern floor.
- The contract test must assert the parsed `nodeFloor` value, the AGENTS Go line, route count, seed wording, test-runner flags, NATS condition, and all intended operational files. The forbidden-marker check covers those operational files; synchronized planning documents are existence-checked separately because their command examples intentionally quote marker tokens.
- Every commit passes the documentation contract, `git diff --check`, the affected repository checks, and leaves the Git working tree clean.

## Canonical Ownership

| Task | Canonical IDs |
| ---: | --- |
| 1 | `OP-021` |

## P3 contract inputs and parked limitations

The contract reads these executable sources without changing them: `agent/supervisor/go.mod`, `.github/workflows/ci.yml`, `package.json`, `backend/src/seed.ts`, `backend/tests/e2e/t01-t10.e2e.test.ts`, `backend/src/lib/nats.ts`, `backend/scripts/migrate-postgres.ts`, `backend/src/worker/command-bus.ts`, `backend/src/modules/remediation/routes.ts`, `backend/src/modules/scan/routes.ts`, and the frontend `app/**/page.tsx` route files. It also checks the intended operational documents listed in Files.

The Task 6 parked records remain explicit and are not promoted into extra canonical IDs: `T6-R5-01` is owned by P1 Task 5; `T6-R5-02` retains the intentional fallback-resolve params/502 contract; `T6-R5-03` is owned by P1 Task 17; `T6-R5-04` is owned by P1 Task 13; `T6-R5-05` is owned by P1 Task 17; `T6-R5-06` is owned by P2 Task 4; `T6-R5-07` retains catalog/filesystem-only MSU upload; `T6-R5-08` is owned by P1 Tasks 20–23 and P2 Task 23; `T6-R5-09` retains stateless JWT validation with P1 durable enrollment claims; `T6-R5-10` retains direct user creation; `T6-R4-01` is owned by P1 Tasks 5/14; `T6-R4-02` preserves the method-sensitive compatibility `/agents` map; `T6-R2-01` preserves truthful retry/verify response wording; `T6-R2-02` preserves aggregate bulk HTTP 200; `T6-R2-03` preserves the enrollment IP guard; `T6-R2-04` preserves explicit role exemptions; `T6-R2-05` is owned by P1 compare-and-set tasks; and `T6-R2-06` is owned by P1 typed tenant scope/lifecycle tasks.

Runtime limitations from earlier waves—Docker/PostgreSQL, browser, MSRC/CDN egress, and destructive-host verification—remain limitations when prerequisites are unavailable and cannot be converted into passing documentation claims.

---

### Task 1: Establish and enforce one operational documentation contract

**Files:**
- Modify: `AGENTS.md:4,6,24-33`
- Modify: `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md:197-225`
- Modify: `docs/superpowers/plans/2026-09-24-production-readiness-audit.md:141-150`
- Modify: `.github/workflows/ci.yml:14-21,67-104`
- Modify: `run-windows.ps1:1-3`
- Modify: `run-windows.bat:3-5`
- Modify: `docs/install.md:3,7,24-25,70-81`
- Modify: `setup-onprem.sh:12,294-300`
- Modify: `backend/tests/e2e/t01-t10.e2e.test.ts:12`
- Modify: `README.md:6-21,36-43,100-123`
- Modify: `docs/runbook.md:151-157`
- Create: `scripts/operational-docs-contract.test.mjs`

**Interfaces:**
- Consumes: `agent/supervisor/go.mod`, `.github/workflows/ci.yml`, `package.json`, the seed source, the E2E test comment, the frontend `app/**/page.tsx` route files, and the conditional NATS implementation.
- Produces: `scripts/operational-docs-contract.test.mjs` with machine-checked assertions for Go `1.27`, Node `>=22.19.0`, the tracked `page.tsx` count and the separate Next build route classification, zero seeded CVEs, Vitest `--fileParallelism false`, conditional NATS, authenticated verification, and a nonzero forbidden-marker result.

- [ ] **Step 1: Write a self-contained RED contract test**

```js
import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = process.cwd();
const read = (path) => readFileSync(join(root, path), "utf8");
const walk = (dir) => readdirSync(dir).flatMap((name) => {
  const path = join(dir, name);
  return statSync(path).isDirectory() ? walk(path) : [path];
});

const appRoot = join(root, "frontend", "app");
const appRoutes = walk(appRoot)
  .filter((path) => path.endsWith("page.tsx"))
  .map((path) => `/${relative(appRoot, path).replaceAll("\\", "/").replace(/\/page\.tsx$/, "") || "/"}`);
const intendedOperationalFiles = [
  "AGENTS.md",
  "README.md",
  "docs/install.md",
  "docs/runbook.md",
  "run-windows.ps1",
  "run-windows.bat",
  "setup-onprem.sh",
  ".github/workflows/ci.yml",
  "backend/tests/e2e/t01-t10.e2e.test.ts",
];
const synchronizedPlanningDocuments = [
  "docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md",
  "docs/superpowers/plans/2026-09-24-production-readiness-audit.md",
];
const forbiddenMarker = new RegExp("\\b(?:" + ["TO" + "DO", "TB" + "D", "FIX" + "ME"].join("|") + ")\\b");

function assertNoForbiddenMarkers(paths) {
  for (const path of paths) assert.doesNotMatch(read(path), forbiddenMarker, path);
}

test("all operational documents agree with executable contracts", () => {
  for (const path of synchronizedPlanningDocuments) assert.ok(read(path).length > 0, path);
  const goVersion = read("agent/supervisor/go.mod").match(/^go\s+(\S+)/m)?.[1];
  const ciGo = read(".github/workflows/ci.yml").match(/go-version:\s*["']?([0-9.]+)/)?.[1];
  const nodeFloor = JSON.parse(read("package.json")).engines.node;
  assert.equal(goVersion, "1.27");
  assert.equal(ciGo, goVersion);
  assert.match(read("AGENTS.md"), /Go(?: language)?\s*1\.27/);
  assert.match(read("run-windows.ps1"), /Go 1\.27/);
  assert.match(read("run-windows.bat"), /Go 1\.27/);
  assert.match(read("docs/install.md"), /Go 1\.27/);
  assert.equal(nodeFloor, ">=22.19.0");
  assert.equal(JSON.parse(read("backend/package.json")).engines.node, ">=22.19.0");
  for (const path of ["README.md", "docs/install.md", "AGENTS.md", "run-windows.ps1", "run-windows.bat", ".github/workflows/ci.yml"]) {
    assert.match(read(path), /22\.19\.0|22\.19\+/, path);
  }
});

test("seed, route, runner, authentication, and NATS claims are exact", () => {
  assert.match(read("backend/src/seed.ts"), /0 vulnerabilities seeded|zero CVEs/i);
  assert.match(read("README.md"), /zero CVEs|no seeded vulns/i);
  assert.match(read("docs/install.md"), /zero CVEs|no seeded vulns/i);
  assert.match(read("backend/tests/e2e/t01-t10.e2e.test.ts"), /--fileParallelism false/);
  assert.doesNotMatch(read("backend/tests/e2e/t01-t10.e2e.test.ts"), /--runInBand/);
  assert.equal(appRoutes.length, 15);
  assert.match(read("README.md"), /15 page routes/i);
  assert.match(read("README.md"), /17 Next-classified routes/i);
  assert.match(read("docs/runbook.md"), /15 page routes/i);
  assert.match(read("docs/runbook.md"), /17 Next-classified routes/i);
  assert.match(read("backend/src/lib/nats.ts"), /NATS_URL/);
  assert.match(read("AGENTS.md"), /conditional.*NATS|NATS.*conditional/i);
  assert.match(read("README.md"), /Authorization|Bearer|login/i);
  assert.match(read("docs/install.md"), /Authorization|Bearer|login/i);
});

test("unfinished-work markers fail across every intended operational file", () => {
  assertNoForbiddenMarkers(intendedOperationalFiles);
});
```

The test is runnable from the repository root with Node's built-in test runner. It has no undeclared test globals and does not contact a live service.

- [ ] **Step 2: Run RED and verify the nonzero contract**

```powershell
node --test scripts/operational-docs-contract.test.mjs
if ($LASTEXITCODE -eq 0) { throw "documentation contract unexpectedly passed before synchronization" }
```

Expected: FAIL/nonzero because the current AGENTS/install/launcher documents still claim older floors, route/seed/test-runner wording disagrees, and the contract file does not yet exist in the synchronized state.

- [ ] **Step 3: Synchronize the executable documentation contract**

1. Set the modern Go floor to `1.27` in AGENTS, PowerShell/BAT launchers, install docs, and the audit plan; retain the explicit Win7 legacy Go 1.20.14 exception.
2. Set the Node floor to `>=22.19.0` in root/backend metadata, AGENTS, README, install/runbook, Docker/CI references, and both Windows launcher messages. Do not claim Node 20 compatibility while `undici@8.10.2` requires Node 22.19.0.
3. State that the seed creates zero CVEs and scanners/imports create catalog data. Distinguish the 15 tracked `frontend/app/**/page.tsx` page routes from the 17 routes reported by the recorded Next production build (including framework-generated classifications); if a fresh build reports a different classification, stop at this product decision gate and update the contract rather than silently changing documentation.
4. Replace the stale Jest-only runner example with Vitest `--fileParallelism false`. Keep the T01–T10 command itself unchanged and correct.
5. Describe NATS as conditional: inactive when `NATS_URL` is empty, selected when configured, with DB-backed recovery available. Do not call it unconditionally active or wholly absent.
6. Add `node --test scripts/operational-docs-contract.test.mjs` to CI before documentation/build gates. The test must read only tracked executable sources and throw on stale matches.

- [ ] **Step 4: Run GREEN and executable documentation checks**

```powershell
node --test scripts/operational-docs-contract.test.mjs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
git diff --check
$intended = @(
  'AGENTS.md',
  'README.md',
  'docs/install.md',
  'docs/runbook.md',
  'run-windows.ps1',
  'run-windows.bat',
  'setup-onprem.sh',
  '.github/workflows/ci.yml',
  'backend/tests/e2e/t01-t10.e2e.test.ts'
)
$marker = '\b(' + ('TO' + 'DO') + '|' + ('TB' + 'D') + '|' + ('FIX' + 'ME') + ')\b'
$matches = Select-String -Path $intended -Pattern $marker
if ($matches) { $matches; exit 1 }
```

Expected: the contract test passes, `git diff --check` emits no errors, and the explicit marker command exits zero only when all intended files are clean. A stale marker produces a nonzero process result.

- [ ] **Step 5: Commit**

```powershell
git add AGENTS.md docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md docs/superpowers/plans/2026-09-24-production-readiness-audit.md .github/workflows/ci.yml run-windows.ps1 run-windows.bat docs/install.md setup-onprem.sh backend/tests/e2e/t01-t10.e2e.test.ts README.md docs/runbook.md scripts/operational-docs-contract.test.mjs
git commit -m "docs(audit): align operational documentation contract"
```

**Dependencies/order:** Execute only after the P2 completion gate. This is the final implementation task in the ranked campaign.

**Rollback/verification:** Revert all synchronized files and the CI contract check together. Run the contract test from a clean checkout, inspect each changed document against its executable source, and confirm no runtime source/schema/live-data file was altered by this task.

## Cross-Plan Coverage Matrix

| Plan | Canonical rows | Task range | Required entry gate | Completion evidence |
| --- | ---: | --- | --- | --- |
| `docs/superpowers/plans/2026-09-24-p0-remediation.md` | 6 | F0 + Tasks 1-6 | P0 is first; disposable hostile probes are permitted | F0 provider runner/baseline/security history, six focused commits, PKI/nonce/receipt schema evidence, backend/Go GREEN gates, signed envelope/result/redirect/kernel tests, real manifest/install/redirect hostile-probe cleanup |
| `docs/superpowers/plans/2026-09-24-p1-remediation.md` | 77 | Tasks 1-36 | P0 completion gate is green | 36 focused commits, immutable/provider-specific migration evidence, backend/frontend/Go/deployment/E2E gates, no unresolved lower-wave row |
| `docs/superpowers/plans/2026-09-24-p2-remediation.md` | 47 | Tasks 1-31 | P0 and P1 completion gates are green | 31 focused commits, concrete WorkerLease transaction, Node-floor decision, resource/UI/worker/operations gates, explicit limitations |
| `docs/superpowers/plans/2026-09-24-p3-remediation.md` | 1 | Task 1 | P0, P1, and P2 completion gates are green | Documentation contract test, CI check, synchronized docs, nonzero marker gate, clean scope |

**Execution order:** P0 → P1 → P2 → P3. A failed gate stops promotion to the next plan. Cross-lane merged aliases remain recorded only in the canonical ledger and are not assigned a second task here.

**Final campaign gate:** After P3, run the approved backend, frontend, agent, schema-parity, browser, isolated E2E, safe runtime, documentation, and clean-scope checks. Record unavailable Docker/browser/host/MSRC evidence as a limitation; never convert a blocked check into a passing claim.
