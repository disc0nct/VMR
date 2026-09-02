import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Test files share backend/prisma/dev.db — parallel workers fork the audit
    // hash-chain (two processes append with the same prevHash). Run sequentially.
    fileParallelism: false,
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
