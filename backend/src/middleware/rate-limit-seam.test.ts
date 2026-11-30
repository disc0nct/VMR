import { describe, expect, it } from 'vitest';
import { e2eAiLimitPoints } from './rateLimit.js';

describe('e2e AI rate-limit seam', () => {
  it('keeps the published limits by default and in production', () => {
    expect(e2eAiLimitPoints(10, {} as NodeJS.ProcessEnv)).toBe(10);
    expect(e2eAiLimitPoints(10, { NODE_ENV: 'production' } as NodeJS.ProcessEnv)).toBe(10);
    expect(e2eAiLimitPoints(10, {
      VMR_E2E_AI_UNLIMITED: '1',
      NODE_ENV: 'production',
    } as NodeJS.ProcessEnv)).toBe(10);
  });

  it('raises the counter only for the non-production e2e lane', () => {
    expect(e2eAiLimitPoints(10, {
      VMR_E2E_AI_UNLIMITED: '1',
      NODE_ENV: 'development',
    } as NodeJS.ProcessEnv)).toBe(1000);
    expect(e2eAiLimitPoints(3, {
      VMR_E2E_AI_UNLIMITED: '1',
      NODE_ENV: 'test',
    } as NodeJS.ProcessEnv)).toBe(1000);
  });
});
