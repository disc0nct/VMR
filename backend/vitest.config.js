import { defineConfig } from "vitest/config";

// Backend test config — same contract as the repo-root config, plus
// TEST-DB ISOLATION: globalSetup copies backend/prisma/dev.db -> test.db and
// DATABASE_URL points every worker at the copy, so suite fixtures
// (CVE-2099-*, test devices/tasks) can never pollute the live database the
// running server uses. See tests/global-setup-isolated-db.mjs.
// fileParallelism stays false: parallel workers fork the audit hash-chain
// (two processes appending with the same prevHash) — sequential by design.
export default defineConfig({
  test: {
    fileParallelism: false,
    globalSetup: "./tests/global-setup-isolated-db.mjs",
    // Test-only Prisma middleware emulating the writers' index stamping for
    // direct-DB seeds (tests/setup-index-stamp.ts). Never loaded by the
    // running server.
    setupFiles: ["./tests/setup-index-stamp.ts"],
    env: {
      DATABASE_URL: "file:./test.db",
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
