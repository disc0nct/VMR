# Testing

The verification architecture, by layer. CI order in `.github/workflows/ci.yml`
is the baseline order: backend → frontend → agent → deployment contracts.

## Backend — vitest (`backend/`)

```
npm run prisma:generate:sqlite            # provider-EXPLICIT
npx tsc -p tsconfig.check.json --noEmit   # "lint": typecheck src+tests
npx vitest run --fileParallelism false
```

- **`fileParallelism: false` is load-bearing** — parallel workers fork the
  audit hash-chain on the same `prevHash` and flake on SQLite. Never re-enable.
- **Test databases are provisioned, never copied** —
  `backend/tests/global-setup-isolated-db.mjs` →
  `backend/tests/provision-isolated-db.mjs` (`npm run test:provision`, the
  same entry CI runs): applies the SQLite migration history to a throwaway
  `test.db` (never `db push`, never a copy of `dev.db`), seeds + verifies the
  required rows, and stages the tracked MSU fixtures. Workers get an absolute
  `DATABASE_URL`; `VMR_TEST_DB=test-<lane>.db` gives a parallel run its own
  file. Per-run dbs are reaped by age (never by name).
- `dev.db` is **hashed, never opened for writing** — the run aborts if it
  changed. `test.db*` is gitignored.

## Frontend — node tests + `tsc --noEmit` + `eslint` + `next build` (`frontend/`)

```
npx tsc --noEmit
npx eslint .          # `any` is warn-by-design for API payloads
npx vitest run
npx next build
```

- **There is no jsdom and no @testing-library.** `lib/hook-host.ts` is the
  ONE React-hooks host: it runs the real component (state, refs, memo,
  callbacks, effects, dep rules, cleanups) and hands back the real element
  tree, so `expect(renderedText).toContain(...)` IS a behavioural assertion.
  Source-text assertions are rejected as evidence.
- Playwright specs run through `playwright.config.ts`, which collects six
  specs by explicit list (33 tests, `workers: 1`, `retries: 0`):
  `e2e`, `audit-paging`, `accessibility-actions`, `console-a11y` (axe WCAG
  2 A/AA over six surfaces, with a planted-violation control),
  `posture-actions`, `responsive-tabs`. Specs live in `frontend/tests/` and
  are excluded from vitest; `spec-collection.test.ts` fails the build on any
  spec nobody runs (its `DEFERRED` allowlist is empty). Fixture writes are
  gated by `VMR_E2E_FIXTURES=1`, and the e2e job raises the per-user limiter
  for the test stack only (`VMR_USER_RATE_LIMIT_PER_MIN`).
- Known liability: `components/review-fixes.test.tsx` greps source text and
  must not grow new source-text assertions.

## Agent — Go (`agent/supervisor/`)

```
go vet ./...
go test ./... -count=1
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o /tmp/vmr-agent-linux-amd64 .
```

## Live smoke — `backend/e2e-test.ps1`

Boots `dist/main.js` (:3001 free, seeded + fully migrated `dev.db`), enrolls
a device, and reports **the process exit code plus a machine-readable
`E2E_EXIT_STATUS: pass=.. fail=.. errors=.. missing=.. exit=..` line**. The
`E2E_CLEANUP` line reports what cleanup cost (`portQueries` — a regression to
per-node TCP-table probing shows as a number).

## Five PowerShell contract suites — Windows-only, in the `e2e-contract` CI job

Each runs and asserts `TotalCount > 0` **and** `skipped == 0`:

1. `backend/e2e-test.contract.test.ps1` (20 tests, ~14–25 min; every device
   enrollment waits out the real 30 s quiesce poll)
2. `backend/scripts/backup-restore.contract.test.ps1`
3. `scripts/build-agents.contract.test.ps1`
4. `scripts/sync-trivy.contract.test.ps1`
5. `scripts/windows-lifecycle.contract.test.ps1` — needs :3000/:3001
   exclusively; asserts each fixture owns its port

Written for Pester 3.4/4 `Should` syntax (Windows image ships it).

## Deployment contracts

- `backend/tests/migration-provider.test.ts` and
  `backend/tests/chain-check.contract.test.ts` run in the normal `backend` job.
- **Documentation contract** — `scripts/documentation-contract.test.mjs`
  executes the launcher, parses real parameter blocks, and dispatches the real
  `vmrctl` behind every documented command; Windows half runs in the
  `e2e-contract` job (fails on a skip).
- All `.github/workflows/*.yml` files are re-derived by the same gate.
- **API contract drift** — `npm --prefix backend run openapi:check`
  regenerates the spec from the live Express tree and fails if
  `docs/api/openapi.json` or the route-count block in `docs/api/README.md`
  is stale (194 operations). Client parity is pinned by
  `backend/tests/openapi.contract.test.ts`,
  `backend/tests/vmrctl-openapi.contract.test.ts`,
  `frontend/lib/openapi-paths.contract.test.ts`, and
  `agent/supervisor/openapi_contract_test.go`.

## PostgreSQL parity contracts

`npm run test:pg` is the no-skip local PostgreSQL gate. It uses
`VMR_TEST_POSTGRES_URL` when supplied, otherwise starts a one-off Compose
container with generated test-only credentials, enforces
`VMR_REQUIRE_POSTGRES=1`, runs the native migration/wiring/provider files, and
checks Vitest's JSON report for zero tests, skipped tests and missing files.
See [`database.md`](database.md#postgresql-parity-gate) for Docker and
external-server commands.

## Supply-chain contracts

The supply-chain workflow has its own network-bound job graph; it does not
change the baseline order in `ci.yml` or `deployment-contract.yml`.

```
npm run test:supply-chain
npx vitest run scripts/supply-chain.contract.test.mjs --fileParallelism false
```

`scripts/supply-chain.contract.test.mjs` exercises the shipped script functions
with complete external-tool fixtures and real temporary artifact files. It
proves the npm audit arguments/artifact, CycloneDX validation and separate
inventories, fixed-versus-unfixed Trivy gates, OS-only image gating, Go-floor
derivation and govulncheck invocation. It also parses `supply-chain.yml` as YAML
and checks its triggers, Go floor, build steps and `always()` evidence uploads.
It does not grep source text and does not require Docker.

The real read-only checks are `npm run audit:security`, `npm run audit:go`,
`npm run sbom`, `npm run scan:fs`, and—when Docker and both built images are
available—`npm run scan:images`. Missing tools fail with actionable messages.
Workflow YAML should also be run through `actionlint` when installed; the local
contract suite remains the no-extra-tool parser/behavior gate.

## The defect classes these prevent

1. **A test that cannot fail** — the campaign found a dozen; each is caught
   by proving against a revert. Negative claims need a positive control in the
   same test ("no poller ran" passes if the poller never started).
2. **A skipped destructive test is a lost wipe** — the destructive gate
   (`backend/tests/destructive-db.ts`) REFUSES rather than skips, and
   `settings/reset.test.ts` asserts every declared destructive case ran.
3. **A green run that skipped its own work** — a timeout reported as failure;
   no raised timeouts; measure with `--reporter=verbose`.

Full details: `AGENTS.md` (test isolation rules, timeouts, quotas),
`docs/architecture.md#verification-architecture`.
