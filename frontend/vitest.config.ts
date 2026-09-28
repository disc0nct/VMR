import { defineConfig } from "vitest/config";
export default defineConfig({
  test: {
    // fileParallelism:false - SQLite/Node 24 worker flakiness under parallel
    // workers; tests share globalThis side effects (localStorage mocks).
    fileParallelism: false,
    // tests/e2e.spec.ts is a Playwright spec (`npx playwright test ...`) -
    // @playwright/test is not a dependency and vitest chokes on its imports.
    // Exclude it so `npm test` runs only the unit/SSR-smoke suites.
    //
    // `.worktrees/**` for the reason given at length in the ROOT vitest.config.js:
    // a nested git worktree is a DIFFERENT CHECKOUT, and nothing excluded its test
    // files. This config is rooted at frontend/, so a worktree at the repo root is
    // normally out of reach - but the rule belongs on all three configs, because
    // remembering it in three places is exactly what let it be missed in all three.
    exclude: ["**/node_modules/**", "tests/**", "**/.worktrees/**"],
  },
});
