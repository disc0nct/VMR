import { defineConfig } from '@playwright/test';

// T3: the smoke spec (login → findings → remediate → audit CHAIN VALID) used
// to run on bare `npx playwright test` defaults — no baseURL/retries, timing
// fragile. This pins workers=1 (audit hash-chain + sqlite dislike parallel
// writers), 2 retries on CI, and a 2-minute per-test budget for cold boots.
//
// `testMatch` is an EXPLICIT LIST, not a bare `*.spec.ts`: the narrow pattern
// was deliberate, and a blanket glob would also collect
// `posture-actions.spec.ts`, whose selectors have never been executed against a
// live stack (it is DEFERRED in frontend/spec-collection.test.ts, which fails
// the build on any spec the runner will not collect). Every file added here is
// a spec that runs in the `e2e` job against a booted stack.
export default defineConfig({
  testDir: 'frontend/tests',
  testMatch: ['e2e.spec.ts', 'audit-paging.spec.ts', 'ai-panel.spec.ts'],
  timeout: 120000,
  retries: process.env.CI ? 2 : 0,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: process.env.PLAYWRIGHT_BASE_URL || 'http://localhost:3000',
    headless: true,
  },
});
