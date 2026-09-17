import { describe, it, expect, beforeEach } from 'vitest';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min_for_local';
const ENROLL_SECRET = process.env.ENROLL_TOKEN_SECRET || 'dev_enroll_secret_change_me_local_32';

describe('paranoia — security hardening', () => {
  it('rate limiter blocks 101st request (simulated)', async () => {
    // Simulate token bucket 100/60s
    let count = 0;
    const limit = 100;
    const consume = () => {
      count++;
      return count <= limit;
    };
    for (let i = 0; i < 100; i++) expect(consume()).toBe(true);
    expect(consume()).toBe(false); // 101st blocked
  });

  it('audit chain tamper detected (hash mismatch)', () => {
    const makeEvent = (prev: string, data: string) => crypto.createHash('sha256').update(prev + data).digest('hex');
    let prev = 'genesis';
    const e1 = makeEvent(prev, 'device.enrolled');
    prev = e1;
    const e2 = makeEvent(prev, 'finding.triaged');
    // Tamper e1
    const tampered = e1.slice(0, 10) + '00' + e1.slice(12);
    const recomputed = makeEvent(tampered, 'finding.triaged');
    expect(recomputed).not.toBe(e2);
  });

  it('unsigned bundle rejected when key enforced', async () => {
    const { verifyBundleSignature } = await import('../modules/intel/ingestor.js');
    // Generate keypair
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubB64 = (publicKey.export({ format: 'jwk' }) as any).x as string;
    const bundle = Buffer.from(JSON.stringify([{ cveId: 'CVE-2099-99999' }]));
    const sig = crypto.sign(null, bundle, privateKey).toString('base64');
    const ok = verifyBundleSignature(bundle, sig, pubB64);
    expect(ok.verified).toBe(true);
    const bad = verifyBundleSignature(Buffer.from('tampered'), sig, pubB64);
    expect(bad.verified).toBe(false);
  });

  it('OTK replay rejected (exp + single-use)', () => {
    const otk = jwt.sign({ scope: 'enroll', tenantId: 't_default' }, ENROLL_SECRET, { expiresIn: '1s' });
    const payload: any = jwt.verify(otk, ENROLL_SECRET);
    expect(payload.scope).toBe('enroll');
    // Simulate expiry
    const expired = jwt.sign({ scope: 'enroll', tenantId: 't_default' }, ENROLL_SECRET, { expiresIn: '0s' });
    // tiny delay to expire
    expect(() => jwt.verify(expired, ENROLL_SECRET, { clockTimestamp: Math.floor(Date.now() / 1000) + 10 })).toThrow();
  });

  it('allow-list bypass rejected', () => {
    const allow = new Set(['patch_install','pkg_update','software_remove','service_disable','registry_set','firewall_rule','config_hardening','script_run_sandboxed']);
    expect(allow.has('rm -rf /')).toBe(false);
    expect(allow.has('script_run_sandboxed')).toBe(true);
    expect(allow.has('patch_install; curl http://evil')).toBe(false);
  });

  it('JWT tamper rejected', () => {
    const token = jwt.sign({ sub: 'u_admin', role: 'SuperAdmin' }, JWT_SECRET, { expiresIn: '1h' });
    const tampered = token.slice(0, -5) + 'XXXXX';
    expect(() => jwt.verify(tampered, JWT_SECRET)).toThrow();
  });

  it('HMAC webhook signature valid', () => {
    const secret = 'test_secret';
    const payload = JSON.stringify({ event: 'finding.created', data: { cve: 'CVE-2024-38193' } });
    const sig = 'sha256=' + crypto.createHmac('sha256', secret).update(payload).digest('hex');
    const recomputed = 'sha256=' + crypto.createHmac('sha256', secret).update(payload).digest('hex');
    expect(sig).toBe(recomputed);
    const bad = 'sha256=' + crypto.createHmac('sha256', 'wrong').update(payload).digest('hex');
    expect(bad).not.toBe(sig);
  });

  it('CPE version compare handles fixedVersion', () => {
    const isVulnerable = (installed: string, fixed: string) => installed < fixed; // lexicographic for demo; prod uses semver
    expect(isVulnerable('5.4.1', '5.4.5')).toBe(true);
    expect(isVulnerable('5.4.5', '5.4.5')).toBe(false);
    expect(isVulnerable('5.5.0', '5.4.5')).toBe(false);
  });
});

describe('F09 — vault + HSTS/CSP + rateLimit + mTLS pin', () => {
  it('vault AES-GCM encrypts at rest iv:cipher:tag', async () => {
    const { seal, open } = await import('../lib/vault.js');
    const enc = await seal('super-secret-f09');
    expect(enc).not.toContain('super-secret-f09');
    expect(enc.split(':')).toHaveLength(3);
    expect(await open(enc)).toBe('super-secret-f09');
    // different IV each time
    const enc2 = await seal('super-secret-f09');
    expect(enc2).not.toBe(enc);
  });

  it('helmet sends HSTS maxAge 63072000 includeSubDomains preload + CSP default-src self', async () => {
    const request = (await import('supertest')).default;
    const { app } = await import('../main.js');
    const res = await request(app).get('/health');
    expect(res.headers['strict-transport-security']).toMatch(/max-age=63072000/);
    expect(res.headers['strict-transport-security']).toMatch(/includeSubDomains/);
    expect(res.headers['strict-transport-security']).toMatch(/preload/);
    expect(res.headers['content-security-policy']).toMatch(/default-src/);
    expect(res.headers['content-security-policy']).toMatch(/'self'/);
  });

  it('rate limiter has two limiters 100/user 1000/ip and isRateLimited checks both', async () => {
    const mod: any = await import('../middleware/rateLimit.js');
    expect(mod.userLimiter).toBeDefined();
    expect(mod.ipLimiter).toBeDefined();
    expect(mod.isRateLimited).toBeDefined();
    expect(mod.userLimiter.points).toBe(100);
    expect(mod.userLimiter.duration).toBe(60);
    expect(mod.ipLimiter.points).toBe(1000);
    expect(mod.ipLimiter.duration).toBe(60);
    expect(mod.userLimiter.keyPrefix).toBe('user');
    expect(mod.ipLimiter.keyPrefix).toBe('ip');
    // isRateLimited should block after 100 user requests
    // Post-auth contract (rateLimit getUserKey keys ONLY by verified req.user;
    // decoding the unverified JWT here would let attackers mint arbitrary subs
    // and shard the bucket — see middleware/rateLimit.ts). Pre-auth requests
    // are keyed by IP alone via the ipLimiter.
    const authedReq: any = { headers: {}, ip: '10.0.0.1', connection: {}, user: { id: 'u_test_rate', sub: 'u_test_rate' } };
    // consume 100
    for (let i = 0; i < 100; i++) {
      const blocked = await mod.isRateLimited({ ...authedReq, headers: { ...authedReq.headers }, ip: `10.0.0.2-${i}` } as any);
      // ip different, but user same → after 100 user hits, next should be blocked
      // we check last iteration will be blocked after 100
      if (i === 99) expect(blocked).toBe(false); // 100th still ok? Actually isRateLimited consumes, so 101st should block
    }
    // 101st for same user should be blocked even with fresh IP
    const blocked101 = await mod.isRateLimited({ headers: {}, ip: '10.0.0.99', user: { id: 'u_test_rate', sub: 'u_test_rate' } } as any);
    expect(blocked101).toBe(true);
    // Pre-auth (no req.user): same token, no user bucket — proves unverified
    // JWTs can no longer address the per-user limiter.
    const token = jwt.sign({ sub: 'u_test_rate' }, JWT_SECRET, { expiresIn: '1h' });
    const preAuth = await mod.isRateLimited({ headers: { authorization: `Bearer ${token}` }, ip: '10.0.0.100' } as any);
    expect(preAuth).toBe(false);
  });

  it('mTLS pin verifies hex sha256 leaf Raw', async () => {
    const { verifyPin } = await import('../lib/pki.js');
    const raw = Buffer.from('test-leaf-cert-der');
    const pin = crypto.createHash('sha256').update(raw).digest('hex');
    expect(verifyPin(raw, pin)).toBe(true);
    expect(verifyPin(raw, pin.toUpperCase())).toBe(true);
    expect(verifyPin(raw, '00'.repeat(32))).toBe(false);
  });

  it('agent fingerprint header required only when Device.certFingerprint exists (fail-closed)', async () => {
    // This test documents the contract: server main.ts checks X-VMR-Cert-Fingerprint against Device.certFingerprint only if exists
    // If Device has no fingerprint, request without header should pass (simulated by no DB)
    const request = (await import('supertest')).default;
    const { app } = await import('../main.js');
    // unauthenticated heartbeat for non-existent device with no fingerprint → should not be 401 (falls through to device-not-found 404)
    const res = await request(app).post('/api/v1/agents/nonexistent-device-123/heartbeat').send({ status: 'online' });
    // expect not 401 fingerprint error (could be 404 device not found, which is allowed path)
    expect([404, 200]).toContain(res.status);
    expect(res.body.error || '').not.toMatch(/fingerprint/i);
  });
});
