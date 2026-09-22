import jwt from 'jsonwebtoken';
import { getJwtSecret } from '../src/lib/vault.js';

/**
 * Hermetic test JWTs (P2). Sign with the app's own secret source — vault
 * getJwtSecret() reads live env with the same dev fallback the verifier
 * uses — never a per-file default constant. Per-file
 * `process.env.JWT_SECRET || '<default>'` constants work only by accident of
 * the gitignored backend/.env: on fresh checkouts without it, any file whose
 * default disagrees with the verifier mints tokens the app rejects
 * (paranoia.test.ts used a _for_local default). New tests must use this
 * helper; legacy files migrate opportunistically.
 */
export function testJwtSecret(): string {
  return getJwtSecret();
}

export function testBearer(role: string, tenantId = 't_default', sub?: string): string {
  const s = sub || `test-${role.toLowerCase()}-${Math.random().toString(36).slice(2, 8)}`;
  return `Bearer ${jwt.sign({ sub: s, email: `${s}@test.local`, role, tenantId }, getJwtSecret(), { expiresIn: '1h' })}`;
}
