import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Sequential: parallel workers fork the audit hash-chain (two processes
    // appending with the same prevHash).
    fileParallelism: false,
    // TEST-DB ISOLATION: globalSetup copies backend/prisma/dev.db -> test.db
    // and every worker gets DATABASE_URL=file:./test.db, so suite fixtures
    // (CVE-2099-*, test devices/tasks) never write to the live database.
    // Relative SQLite paths resolve against backend/prisma (schema location),
    // so this is cwd-independent. See backend/tests/global-setup-isolated-db.mjs.
    globalSetup: "./backend/tests/global-setup-isolated-db.mjs",
    // NOTE: no setupFiles here by design — backend/tests/setup-index-stamp.ts
    // is a backend Prisma shim (backend/vitest.config.js loads it). Loading it
    // from the ROOT config would force backend Prisma state into frontend
    // suites; root runs are not part of CI (CI runs per-workspace configs).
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
      "**/dist-scripts/**",
      "**/.next/**",
      "**/coverage/**",
    ],
    include: ["**/*.{test,spec}.?(c|m)[jt]s?(x)"],
  },
});
