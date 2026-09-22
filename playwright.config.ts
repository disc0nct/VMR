import { defineConfig } from '@playwright/test';

// T3: the smoke spec (login → findings → remediate → audit CHAIN VALID) used
// to run on bare `npx playwright test` defaults — no baseURL/retries, timing
// fragile. This pins workers=1 (audit hash-chain + sqlite dislike parallel
// writers), 2 retries on CI, and a 2-minute per-test budget for cold boots.
export default defineConfig({
  testDir: 'frontend/tests',
  testMatch: 'e2e.spec.ts',
  timeout: 120000,
  retries: process.env.CI ? 2 : 0,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: process.env.PLAYWRIGHT_BASE_URL || 'http://localhost:3000',
    headless: true,
  },
});
