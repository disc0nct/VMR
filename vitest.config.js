import { defineConfig } from "vitest/config";
import path from "node:path";
import { fileURLToPath } from "node:url";

// The throwaway database's URL is ABSOLUTE here for the same reason it is in
// backend/vitest.config.js, and the two MUST agree: the destructive gate refuses to run when the
// DATABASE_URL it observes is not the one the provisioner says it created. A root run and a backend
// run therefore resolve the same file, from `import.meta.url` rather than `process.cwd()` so the
// answer does not depend on which directory the runner happened to start in.
//
// The relative form this replaces was resolved by Prisma against the generated client's baked
// `relativePath`, which follows whichever checkout last ran `prisma generate`. Measured 2026-09-28:
// `migrate deploy` reported 24 migrations applied to one file while the suite read another and
// failed with `no such table: _prisma_migrations`.
const here = path.dirname(fileURLToPath(import.meta.url));
const prismaDir = path.join(here, "backend", "prisma");
const testDbName = process.env.VMR_TEST_DB || "test.db";
const testDbPath = path.resolve(prismaDir, testDbName);
export default defineConfig({
  test: {
    // Sequential: parallel workers fork the audit hash-chain (two processes
    // appending with the same prevHash).
    fileParallelism: false,
    // TEST-INPUT PROVISIONING: globalSetup runs
    // backend/tests/provision-isolated-db.mjs, which migrates + seeds a
    // throwaway database and stages the hash-checked MSU fixtures, so a clean
    // checkout (no dev.db, no test.db, no agent/dist/msu) still gets every
    // input and suite fixtures never write to the live database. The URL below is
    // ABSOLUTE, so it is cwd-independent by construction rather than by relying on
    // where Prisma happens to resolve a relative path. See
    // backend/tests/provision-isolated-db.mjs.
    // Array form, sweep FIRST. Every entry must have a DEFAULT export: vitest 4.1.11 rejects a
    // globalSetup module that only named-exports `setup` with `invalid globalSetup file` and
    // aborts the run, which was measured rather than assumed. Teardowns returned from every
    // entry's default export do run, so the provisioning teardown below is unaffected.
    // See backend/tests/global-setup-sweep-test-dbs.ts.
    globalSetup: [
      "./backend/tests/global-setup-sweep-test-dbs.ts",
      "./backend/tests/global-setup-isolated-db.mjs",
    ],
    // NOTE: no setupFiles here by design — backend/tests/setup-index-stamp.ts
    // is a backend Prisma shim (backend/vitest.config.js loads it). Loading it
    // from the ROOT config would force backend Prisma state into frontend
    // suites; root runs are not part of CI (CI runs per-workspace configs).
    //
    // CONSEQUENCE, STATED RATHER THAN LEFT TO BE DISCOVERED, AND NOW MEASURED.
    // Because the per-file database clone (backend/tests/per-file-test-db.ts) is
    // a setupFile, a ROOT run gets the shared per-run database while a BACKEND
    // run gets one clone per file. The DATABASE_URL published here is still the
    // SAME absolute run-level URL the backend config publishes — the divergence
    // is the per-file clone, not the path — so a file that locates the database
    // from this string still finds the file this run provisioned.
    //
    // WHAT THE EXPOSURE IS, MEASURED BY RUNNING IT rather than by reading this
    // comment: backend/tests/per-file-test-db.test.ts runs a real child vitest with
    // no setupFiles configured, two probe files each holding a PrismaClient built
    // from process.env.DATABASE_URL, and REQUIRES the run to fail with a named
    // sibling leak. That case is the proof this paragraph is true, and it fails
    // loudly if a future change closes the route without the comment being
    // corrected. It is the one isolation route in this repository that is open,
    // it is open by design, and root runs are not in CI — the per-workspace jobs
    // run `backend/vitest.config.js` and `frontend/vitest.config.ts`, so the open
    // route is not on any gate.
    env: {
      // Same VMR_TEST_DB lane parameterisation as backend/vitest.config.js — a
      // root run and a backend run must not disagree about which throwaway file
      // is in play.
      DATABASE_URL: `file:${testDbPath.replace(/\\/g, "/")}`,
    },
    exclude: [
      // The whole Playwright directory, not the one file the include pattern happens to match
      // today. frontend/vitest.config.ts already excludes `tests/**` for exactly this reason
      // (@playwright/test is not a dependency, so vitest chokes on the import), and this config
      // named a SINGLE SPEC instead - the same class of rule as a hard-coded id, and it rots the
      // moment a second spec lands. MEASURED on this checkout: a root run collected
      // accessibility-actions, audit-paging, posture-actions and responsive-tabs, and each threw
      // "Playwright Test did not expect test.describe() to be called here." See
      // backend/tests/worktree-collection.test.ts.
      "frontend/tests/**",
      "node_modules/**",
      "**/node_modules/**",
      ".git/**",
      "**/e2e.playwright/**",
      // NESTED GIT WORKTREES ARE NOT PART OF THIS CHECKOUT. The include below is
      // "**/*.{test,spec}.?(c|m)[jt]s?(x)", and a nested worktree at .worktrees/<name>/
      // is a full copy of the repository, so its test files match that pattern perfectly.
      // Nothing excluded them. MEASURED on this checkout with three lanes live:
      // **2184 of 3136 collected files were under .worktrees/** - most of the "suite"
      // was other checkouts. Three consequences, none of which announce themselves:
      //   1. a run EXECUTES STALE COPIES of suites from another checkout, so green can
      //      be reporting a commit that is not the one under test;
      //   2. the result depends on WHICH WORKTREES EXIST AT THE TIME, so two runs of the
      //      same command on the same commit collect different file counts and a flake
      //      becomes uninterpretable;
      //   3. observed directly, it CRASHES - a test file inside a half-removed worktree
      //      read a repo file relative to itself and died with ENOENT on
      //      ".worktrees/gate/docker-compose.yml".
      // This is very likely WHY no CI job runs a root vitest (see AGENTS.md): the gate was
      // not merely unrun, it was unrunnable-in-principle on a machine with worktrees.
      // The "**/" prefix is the depth-agnostic form; a bare ".worktrees/**" matches only
      // at the root. Locked by backend/tests/worktree-collection.test.ts.
      "**/.worktrees/**",
      // never run compiled output — src/ is the source of truth (cwd-independent globs)
      "**/dist/**",
      "**/dist-scripts/**",
      "**/.next/**",
      "**/coverage/**",
      // node:test suites (scripts/*.test.mjs) are run with `node --test`, not
      // vitest — they are executable gates, not vitest files. The
      // `*.contract.test.mjs` family is the exception: those ARE vitest suites
      // (P2 Task 30's compose-bootstrap gate is one), so they are left out of
      // the exclusion and collected like any other test file.
      "scripts/!(*.contract).test.mjs",
    ],
    include: ["**/*.{test,spec}.?(c|m)[jt]s?(x)"],
  },
});
