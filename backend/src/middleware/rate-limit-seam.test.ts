import { describe, expect, it } from 'vitest';
import { e2eAiLimitPoints, e2eGeneralLimitPoints } from './rateLimit.js';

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

describe('e2e general rate-limit seam', () => {
  it('keeps the published user/ip limits by default and in production', () => {
    expect(e2eGeneralLimitPoints(100, {} as NodeJS.ProcessEnv)).toBe(100);
    expect(e2eGeneralLimitPoints(100, {
      VMR_E2E_RATE_UNLIMITED: '1',
      NODE_ENV: 'production',
    } as NodeJS.ProcessEnv)).toBe(100);
  });

  it('raises the user limit without lowering the ip limit in the e2e lane', () => {
    expect(e2eGeneralLimitPoints(100, {
      VMR_E2E_RATE_UNLIMITED: '1',
      NODE_ENV: 'development',
    } as NodeJS.ProcessEnv)).toBe(1000);
    expect(e2eGeneralLimitPoints(1000, {
      VMR_E2E_RATE_UNLIMITED: '1',
      NODE_ENV: 'test',
    } as NodeJS.ProcessEnv)).toBe(1000);
  });
});
