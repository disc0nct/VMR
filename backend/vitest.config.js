import { defineConfig } from "vitest/config";

// Backend test config — same contract as the repo-root config, plus
// TEST-DB ISOLATION: globalSetup copies backend/prisma/dev.db -> test.db and
// DATABASE_URL points every worker at the copy, so suite fixtures
// (CVE-2099-*, test devices/tasks) can never pollute the live database the
// running server uses. See tests/global-setup-isolated-db.mjs.
// fileParallelism stays false: parallel workers fork the audit hash-chain
// (two processes appending with the same prevHash) — sequential by design.
// ORDERING CONTRACT (P2 doc): test.db is copied ONCE per run, not per file —
// isolation between files rests on manual deleteMany cleanups + uid()-prefixed
// fixtures (ttr-*, tiso-*, tev-*, dev_cancel_*, CVE-2099-*) plus reset.test.ts's
// snapshot/restore. Files run sequentially in discovery order; a crashed file
// (or cwd bug) can leave fixtures for later files, so keep the uid-prefix
// discipline and never assert on table-wide counts without scoping to your
// own fixtures.
export default defineConfig({
  test: {
    fileParallelism: false,
    globalSetup: "./tests/global-setup-isolated-db.mjs",
    // Test-only Prisma middleware emulating the writers' index stamping for
    // direct-DB seeds (tests/setup-index-stamp.ts). Never loaded by the
    // running server.
    setupFiles: ["./tests/setup-index-stamp.ts", "./tests/setup-test-identities.ts"],
    env: {
      // Overridable per run: two concurrent vitest runs in one checkout must not
      // share a database file, or they rm/copy each other's copy and contaminate
      // fixtures and the audit hash-chain. VMR_TEST_DB is a bare filename the
      // global setup creates; the default preserves the single-run path.
      // See tests/global-setup-isolated-db.mjs.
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
      "**/.next/**",
      "**/coverage/**",
    ],
    include: ["**/*.{test,spec}.?(c|m)[jt]s?(x)"],
  },
});
