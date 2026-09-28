import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Sequential: parallel workers fork the audit hash-chain (two processes
    // appending with the same prevHash).
    fileParallelism: false,
    // TEST-INPUT PROVISIONING: globalSetup runs
    // backend/tests/provision-isolated-db.mjs, which migrates + seeds a
    // throwaway database and stages the hash-checked MSU fixtures, so a clean
    // checkout (no dev.db, no test.db, no agent/dist/msu) still gets every
    // input and suite fixtures never write to the live database. Relative
    // SQLite paths resolve against backend/prisma (schema location), so this is
    // cwd-independent. See backend/tests/provision-isolated-db.mjs.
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
    env: {
      // Same VMR_TEST_DB lane parameterisation as backend/vitest.config.js — a
      // root run and a backend run must not disagree about which throwaway file
      // is in play.
      DATABASE_URL: `file:./${process.env.VMR_TEST_DB || "test.db"}`,
    },
    exclude: [
      "frontend/tests/e2e.spec.ts",
      "node_modules/**",
      "**/node_modules/**",
      ".git/**",
      "**/e2e.playwright/**",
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
