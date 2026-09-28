import { defineConfig } from "vitest/config";
// Backend test config — same contract as the repo-root config, plus
// TEST-INPUT PROVISIONING: globalSetup runs tests/provision-isolated-db.mjs,
// which migrates + seeds a throwaway database and stages the hash-checked MSU
// fixtures, then points DATABASE_URL (here) and the VMR_TEST_MSU_ROOT test-only
// store seam (exported by the setup) at those throwaway inputs. A clean checkout
// with no dev.db, no test.db and no agent/dist/msu provisions every input it
// needs; dev.db is only ever hashed, never written. Suite fixtures
// (CVE-2099-*, test devices/tasks) can never pollute the live database the
// running server uses. See tests/global-setup-isolated-db.mjs.
// fileParallelism stays false: parallel workers fork the audit hash-chain
// (two processes appending with the same prevHash) — sequential by design.
// ORDERING CONTRACT (P2 doc): the throwaway database is provisioned ONCE per
// run, not per file — isolation between files rests on manual deleteMany
// cleanups + uid()-prefixed fixtures (ttr-*, tiso-*, tev-*, dev_cancel_*,
// CVE-2099-*) plus reset.test.ts's snapshot/restore. Files run sequentially in
// discovery order; a crashed file (or cwd bug) can leave fixtures for later
// files, so keep the uid-prefix discipline and never assert on table-wide
// counts without scoping to your own fixtures. The provisioned rows carry
// reserved ids (cmt_testseed_*) — never delete or assert on them.
export default defineConfig({
  test: {
    fileParallelism: false,
    // ORDER MATTERS. The sweep runs FIRST so that per-run test databases abandoned by earlier
    // runs (one per VMR_TEST_DB=<name> invocation, 106 files / 368 MB measured on this checkout)
    // are gone before anything else touches the directory; it can never take a database a run in
    // flight is using, because it decides from mtime age and not from the name it recognises.
    // See tests/global-setup-sweep-test-dbs.ts, and tests/msu-mirror-reaper.mjs, which reaps the
    // same class of leak for MSU mirrors from the second entry.
    globalSetup: [
      "./tests/global-setup-sweep-test-dbs.ts",
      "./tests/global-setup-isolated-db.mjs",
    ],
    // Test-only Prisma middleware emulating the writers' index stamping for
    // direct-DB seeds (tests/setup-index-stamp.ts). Never loaded by the
    // running server.
    setupFiles: ["./tests/setup-index-stamp.ts", "./tests/setup-test-identities.ts"],
    env: {
      // Overridable per run: two concurrent vitest runs in one checkout must not
      // share a database file, or they rm/copy each other's copy and contaminate
      // fixtures and the audit hash-chain. VMR_TEST_DB is a bare filename the
      // the provisioner creates; the default preserves the single-run path.
      // See tests/provision-isolated-db.mjs.
      DATABASE_URL: `file:./${process.env.VMR_TEST_DB || "test.db"}`,
    },
    exclude: [
      "frontend/tests/e2e.spec.ts",
      "node_modules/**",
      "**/node_modules/**",
      ".git/**",
      "**/e2e.playwright/**",
      // A nested git worktree under this workspace is a DIFFERENT CHECKOUT, not a source
      // directory, and nothing excluded its test files. Measured on this box: 2184 of 3136
      // files a root-config collection gathered lived under .worktrees/. See the ROOT
      // vitest.config.js for the full account of what that caused. Locked by
      // tests/worktree-collection.test.ts.
      "**/.worktrees/**",
      // never run compiled output — src/ is the source of truth (cwd-independent globs)
      "**/dist/**",
      "**/dist-scripts/**",
      "**/.next/**",
      "**/coverage/**",
    ],
    include: ["**/*.{test,spec}.?(c|m)[jt]s?(x)"],
  },
});
