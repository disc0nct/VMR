import { describe, expect, it } from 'vitest';
import { loginRateLimitPoints } from './routes.js';

describe('login rate-limit seam', () => {
  it('keeps the production 5/5-minute guard by default', () => {
    expect(loginRateLimitPoints({} as NodeJS.ProcessEnv)).toBe(5);
    expect(loginRateLimitPoints({ NODE_ENV: 'production' } as NodeJS.ProcessEnv)).toBe(5);
  });

  it('allows the e2e lane a higher counter only outside production', () => {
    expect(loginRateLimitPoints({
      VMR_E2E_LOGIN_UNLIMITED: '1',
      NODE_ENV: 'development',
    } as NodeJS.ProcessEnv)).toBe(1000);
    expect(loginRateLimitPoints({
      VMR_E2E_LOGIN_UNLIMITED: '1',
      NODE_ENV: 'test',
    } as NodeJS.ProcessEnv)).toBe(1000);
  });

  it('refuses the e2e flag in production', () => {
    expect(loginRateLimitPoints({
      VMR_E2E_LOGIN_UNLIMITED: '1',
      NODE_ENV: 'production',
    } as NodeJS.ProcessEnv)).toBe(5);
  });
});
