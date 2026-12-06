import { defineConfig } from '@playwright/test';

// Every spec under frontend/tests is collected by an EXPLICIT list. A blanket
// `*.spec.ts` glob is still avoided on purpose: it would silently collect a
// half-authored file the moment someone saves it, and there is no gate that
// distinguishes "new spec, intended" from "draft, never run".
//
// frontend/spec-collection.test.ts enforces the other direction: a spec that
// exists but is not named here fails the frontend suite, so this list cannot
// fall behind the directory. DEFERRED there is empty - no authored spec is
// allowed to exist without a runner.
//
// workers=1 + retries=0 are deliberate. The audit hash-chain and SQLite dislike
// parallel writers, and a retry hides a deterministic selector/fixture defect
// behind a flaky label. A red run here is meant to be read, not re-rolled.
export default defineConfig({
  testDir: 'frontend/tests',
  testMatch: [
    'e2e.spec.ts',
    'audit-paging.spec.ts',
    'posture-actions.spec.ts',
    'responsive-tabs.spec.ts',
    'accessibility-actions.spec.ts',
    'console-a11y.spec.ts',
    'ai-panel.spec.ts',
  ],
  timeout: 120_000,
  expect: { timeout: 15_000 },
  retries: 0,
  workers: 1,
  reporter: [['list']],
  outputDir: 'test-results',
  use: {
    baseURL: process.env.PLAYWRIGHT_BASE_URL || 'http://localhost:3000',
    headless: true,
    // Failure evidence lands in test-results/, which CI uploads. There are no
    // screenshot BASELINES: these are diagnostics, never comparisons.
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
  },
});
