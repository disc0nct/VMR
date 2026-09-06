import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // fileParallelism:false — SQLite/Node 24 worker flakiness under parallel
    // workers; tests share globalThis side effects (localStorage mocks).
    fileParallelism: false,
    // tests/e2e.spec.ts is a Playwright spec (`npx playwright test ...`) —
    // @playwright/test is not a dependency and vitest chokes on its imports.
    // Exclude it so `npm test` runs only the unit/SSR-smoke suites.
    exclude: ["**/node_modules/**", "tests/**"],
  },
});
