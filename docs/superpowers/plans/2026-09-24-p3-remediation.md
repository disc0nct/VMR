# P3 Production Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Resolve the single canonical P3 documentation-consistency finding after all higher-severity waves are green.

**Architecture:** Establish one checked operational contract for toolchain floors, route counts, seed behavior, test-runner flags, and conditional NATS availability. Generate or assert the contract in CI, then update every operational document together so no stale claim can survive independently.

**Tech Stack:** Markdown, GitHub Actions, Node.js test runner, PowerShell 5.1, Go 1.27, Next.js 16, Vitest 4, Git.

**Spec:** `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md`

## Global Constraints

- Treat `docs/audits/2026-09-24-production-readiness-findings.md` as the canonical authority; this plan owns only the one P3 row named by its task heading.
- Execute P0, then P1, then P2, then this P3 plan. Do not declare the campaign complete while a higher-severity row remains open.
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
- This task changes documentation, non-behavioral comments/metadata required to make the contract truthful, the CI check, and its test only; it must not alter runtime logic, database schema, live services, or live data.
- Every confirmed source defect has a regression test before its production fix. This documentation defect uses an executable contract test because the defect is stale executable prose.
- Every commit passes its documentation contract, `git diff --check`, and the affected repository checks, and leaves the Git working tree clean.

## Canonical Ownership

| Task | Canonical IDs |
| ---: | --- |
| 1 | `OP-021` |

---

### Task 1: Establish and enforce one operational documentation contract

**Files:**
- Modify: `AGENTS.md:4,24-33`
- Modify: `docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md:197-218`
- Modify: `docs/superpowers/plans/2026-09-24-production-readiness-audit.md:141-150`
- Read: `agent/supervisor/go.mod:3-7`
- Modify: `.github/workflows/ci.yml:54-65`
- Read: `run-windows.ps1:1-3`
- Modify: `run-windows.bat:3-5`
- Modify: `docs/install.md:3,7`
- Modify: `setup-onprem.sh:12,294-300`
- Read: `backend/src/seed.ts:114-117`
- Modify: `README.md:16-21,80-95`
- Modify: `docs/runbook.md:154-158`
- Modify: `backend/tests/e2e/t01-t10.e2e.test.ts:12`
- Read: `docker-compose.yml:30-34`
- Read: `backend/src/lib/nats.ts:22-30,56-102,109-139`
- Read: `backend/src/worker/command-bus.ts:20-77`
- Read: `backend/src/modules/remediation/routes.ts:2058-2069`
- Read: `backend/src/modules/scan/routes.ts:111-117`
- Create: `scripts/operational-docs-contract.test.mjs`
- Modify: `.github/workflows/ci.yml:14-21,67-104`

**Interfaces:**
- Consumes: executable manifests/workflows, build output route classification, seed source, E2E runner configuration, and conditional NATS implementation.
- Produces: `scripts/operational-docs-contract.test.mjs` with machine-checked assertions and synchronized documentation values.

- [ ] **Step 1: Write the failing documentation contract test**

```js
test("all operational documents agree with executable contracts", () => {
  const goVersion = read("agent/supervisor/go.mod").match(/^go\s+(\S+)/m)[1];
  const ciGo = read(".github/workflows/ci.yml").match(/go-version:\s*(\S+)/)[1];
  const nodeFloor = JSON.parse(read("package.json")).engines.node;
  const seed = read("backend/src/seed.ts");
  const e2e = read("backend/tests/e2e/t01-t10.e2e.test.ts");
  const nats = read("backend/src/lib/nats.ts");

  const documentedGoFloors = () => [read("AGENTS.md"), read("run-windows.bat"), read("docs/install.md")]
    .map((text) => text.match(/Go(?: language)?\s*(\d+\.\d+)/i)?.[1])
    .filter(Boolean);
  expect(documentedGoFloors()).toEqual([goVersion, ciGo, goVersion]);
  expect(read("run-windows.ps1")).toContain(goVersion);
  expect(read("run-windows.bat")).toContain(goVersion);
  expect(read("README.md")).toContain("zero CVEs");
  expect(read("docs/install.md")).toContain("zero CVEs");
  expect(seed).toMatch(/0 vulnerabilities seeded|zero CVEs/);
  expect(e2e).toContain("--fileParallelism false");
  expect(e2e).not.toContain("--runInBand");
  expect(read("README.md")).toMatch(/17 (app )?routes/);
  expect(read("docs/runbook.md")).toMatch(/17 (app )?routes/);
  expect(nats).toMatch(/NATS_URL/);
  expect(read("AGENTS.md")).toMatch(/conditional.*NATS|NATS.*conditional/i);
});
```

- [ ] **Step 2: Run and verify RED**

From the repository root:

```powershell
node --test scripts/operational-docs-contract.test.mjs
```

Expected: FAIL because Go floors, route counts, seed wording, test-runner flags, and NATS wording disagree across the cited files.

- [ ] **Step 3: Synchronize the executable documentation contract**

1. Set one Go floor from `agent/supervisor/go.mod` and CI, then update stale PS/BAT/install/README/runbook prose or comments to that exact value without changing launcher behavior.
2. Set one Node floor from `package.json` and Docker/CI evidence; do not claim a runtime the lockfile cannot support.
3. State that the seed creates zero CVEs and that scanners/builds create catalog data; update every route count to the current build-classified value.
4. Replace the Jest-only `--runInBand` example with the repository Vitest `--fileParallelism false` contract.
5. Describe NATS as conditional: inactive when `NATS_URL` is empty, selected when configured, with DB-backed recovery still available. Do not describe it as unconditionally active or wholly absent.
6. Add the contract test to CI before the documentation/build gates. It must read only tracked executable sources and produce a nonzero result on a stale match.

- [ ] **Step 4: Run GREEN and documentation gates**

```powershell
node --test scripts/operational-docs-contract.test.mjs
git diff --check
$pattern=('T'+'BD|T'+'ODO|F'+'IXME'); Select-String -Path AGENTS.md,README.md,docs/install.md,docs/runbook.md -Pattern $pattern
```

Expected: the contract test passes, `git diff --check` emits no errors, and the forbidden-marker scan emits no matches. Verify CI YAML parses and the Go/Node/route/seed/NATS assertions remain green.

- [ ] **Step 5: Commit**

```powershell
git add AGENTS.md docs/superpowers/specs/2026-09-24-production-readiness-campaign-design.md docs/superpowers/plans/2026-09-24-production-readiness-audit.md .github/workflows/ci.yml run-windows.bat docs/install.md setup-onprem.sh README.md docs/runbook.md backend/tests/e2e/t01-t10.e2e.test.ts scripts/operational-docs-contract.test.mjs
git commit -m "docs(audit): align operational documentation contract"
```

**Dependencies/order:** Execute only after P2 completion gate. This is the final implementation task in the ranked campaign.

**Rollback/verification:** Revert all synchronized files and the CI contract check together. Run the contract test from a clean checkout, inspect each changed document against its executable source, and confirm no runtime source/schema/live-data file was altered by this task.

---

## Cross-Plan Coverage Matrix

| Plan | Canonical rows | Task range | Required entry gate | Completion evidence |
| --- | ---: | --- | --- | --- |
| `docs/superpowers/plans/2026-09-24-p0-remediation.md` | 6 | Tasks 1-6 | P0 is first; disposable hostile probes are permitted | Six focused commits, backend/Go GREEN gates, signed envelope/result/redirect/kernel tests |
| `docs/superpowers/plans/2026-09-24-p1-remediation.md` | 77 | Tasks 1-36 | P0 completion gate is green | 36 focused commits, backend/frontend/Go/deployment/E2E gates, no unresolved lower-wave row |
| `docs/superpowers/plans/2026-09-24-p2-remediation.md` | 47 | Tasks 1-31 | P0 and P1 completion gates are green | 31 focused commits, resource/UI/worker/operations gates, explicit report-period decision |
| `docs/superpowers/plans/2026-09-24-p3-remediation.md` | 1 | Task 1 | P0, P1, and P2 completion gates are green | Documentation contract test, CI check, synchronized docs, clean scope |

**Execution order:** P0 → P1 → P2 → P3. A failed gate stops promotion to the next plan. Cross-lane merged aliases remain recorded only in the canonical ledger and are not assigned a second task here.

**Final campaign gate:** After P3, run the approved backend, frontend, agent, schema-parity, browser, isolated E2E, safe runtime, documentation, and clean-scope checks. Record unavailable Docker/browser/host evidence as a limitation; never convert a blocked check into a passing claim.
