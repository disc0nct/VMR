import { defineConfig } from "vitest/config";
import path from "node:path";
import { fileURLToPath } from "node:url";

// The throwaway database's URL is ABSOLUTE, and the reason is not tidiness.
//
// This used to publish the relative form `file:./<name>.db`, and `testDatabaseUrl()` in
// tests/provision-isolated-db.mjs published the same string, so the two agreed and the destructive
// gate's "is DATABASE_URL the database this lane provisioned?" check passed. Both are now
// absolute, which keeps them in agreement AND removes a real failure mode:
//
// Prisma finds the schema through the generated client, and that client bakes a `relativePath`
// computed from wherever `prisma generate` last ran. A RELATIVE `file:` URL is resolved against
// that path, not against this config, so when the baked path pointed somewhere else the migrations
// were applied to one file while the workers - and the verifier - read another. Measured
// 2026-09-28: `migrate deploy` exited 0 reporting 24 migrations applied, and the run then failed
// with `no such table: _prisma_migrations` on a database that demonstrably held all 24 rows when
// read back by another route. Both statements were true, about two different files.
//
// Resolved from `import.meta.url` rather than `process.cwd()` on purpose: the root config and this
// config both collect the same files, so a cwd-derived path has two answers for one file and the
// suite is green in one lane and red in the other.
const here = path.dirname(fileURLToPath(import.meta.url));
const prismaDir = path.join(here, "prisma");
const testDbName = process.env.VMR_TEST_DB || "test.db";
const testDbPath = path.resolve(prismaDir, testDbName);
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
// run by applying the migration history, and then CLONED PER FILE by
// tests/per-file-test-db.ts (the FIRST setupFile below). The clone is a byte copy
// of that one migrated+seeded database — never `db push`, never a copy of
// dev.db — so one file's rows cannot reach a sibling's database.
//
// This REPLACES the rule that used to live here ("isolation between files rests
// on manual deleteMany cleanups + uid()-prefixed fixtures"), and it replaces it
// because that rule is a CONVENTION, not a property of the code, and WK-041 and
// WK-038 are both times it was not kept: inventory/posture.test.ts leaves four
// undeletable audit events per run, and one leaked scan_freq policy blinds
// another file's positive control. Manual cleanup discipline is still worth
// having — it is what keeps a suite's own database from filling up — but it is no
// longer what stands between two files. The provisioned rows carry reserved ids
// (cmt_testseed_*) — never delete or assert on them.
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
    //
    // ORDER IS LOAD-BEARING HERE, and this is the whole point of the first entry.
    // setupFiles are imported one after another, and ../src/lib/prisma.ts
    // constructs the singleton PrismaClient at IMPORT time, reading DATABASE_URL
    // as it does. So the per-file database (tests/per-file-test-db.ts) must
    // republish DATABASE_URL before setup-index-stamp.ts and
    // setup-test-identities.ts import the client - otherwise every file would get
    // a database it does not read, which is isolation in appearance only.
    setupFiles: [
      "./tests/per-file-test-db.ts",
      "./tests/setup-index-stamp.ts",
      "./tests/setup-test-identities.ts",
    ],
    env: {
      // Overridable per run: two concurrent vitest runs in one checkout must not
      // share a database file, or they rm/copy each other's copy and contaminate
      // fixtures and the audit hash-chain. VMR_TEST_DB is a bare filename the
      // the provisioner creates; the default preserves the single-run path.
      // See tests/provision-isolated-db.mjs.
      DATABASE_URL: `file:${testDbPath.replace(/\\/g, "/")}`,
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
