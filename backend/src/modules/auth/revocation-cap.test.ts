import { describe, it, expect } from 'vitest';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { app } from '../../main.js';
import { revokedMemory, revokeToken, isTokenRevoked } from './routes.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

// Cap contract: the in-memory fast-path map never grows past 10000 entries.
// On overflow the OLDEST entries (insertion order) are evicted; the durable
// cache backend is unaffected, so revocation itself never regresses.
const CAP = 10000;

describe('revocation memory map eviction (security fix)', () => {
  it('revokeToken caps the map at 10000 and evicts the oldest entries', async () => {
    const total = CAP + 5;
    for (let i = 0; i < total; i++) {
      await revokeToken(`tok-cap-${i}`);
    }
    expect(revokedMemory.size).toBeLessThanOrEqual(CAP);
    // The 5 oldest tokens must have been evicted from the memory map
    expect(revokedMemory.has('tok-cap-0')).toBe(false);
    expect(revokedMemory.has('tok-cap-4')).toBe(false);
    // The newest tokens must survive
    expect(revokedMemory.has(`tok-cap-${total - 1}`)).toBe(true);
  }, 30000);

  it('capRevokedMemory is idempotent at/below the cap', async () => {
    const before = revokedMemory.size;
    expect(before).toBeLessThanOrEqual(CAP);
    // calling again evicts nothing
    const { capRevokedMemory } = await import('./routes.js');
    expect(capRevokedMemory()).toBe(0);
    expect(revokedMemory.size).toBe(before);
  });

  it('logout still revokes end-to-end (eviction never breaks isTokenRevoked)', async () => {
    // POST /logout passes the main write-chain gate, so use a write-capable role
    const token = jwt.sign({ sub: 'test-evict', email: 'evict@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
    const lo = await request(app).post('/api/v1/auth/logout').set('Authorization', `Bearer ${token}`);
    expect(lo.status).toBe(200);
    expect(await isTokenRevoked(token)).toBe(true);
  });
});
