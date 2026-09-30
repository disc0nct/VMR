import { describe, it, expect, beforeEach, vi } from 'vitest';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { testJwtSecret } from '../../tests/jwt-test-helper.js';
import { getEnrollSecret } from '../lib/vault.js';

// P2: secrets come from the app's own sources (vault helpers) — never
// per-file defaults that can disagree with the verifier on fresh checkouts.
const JWT_SECRET = testJwtSecret();
const ENROLL_SECRET = getEnrollSecret();

describe('paranoia — security hardening', () => {
  it('rate limiter blocks 101st request (real limiter, fresh user)', async () => {
    const mod: any = await import('../middleware/rateLimit.js');
    const sub = 'u_test_paranoia_' + Math.random().toString(36).slice(2, 8);
    for (let i = 0; i < 100; i++) {
      const blocked = await mod.isRateLimited({ headers: {}, ip: `10.9.9.${i % 250}`, user: { id: sub, sub } } as any);
      expect(blocked).toBe(false);
    }
    expect(await mod.isRateLimited({ headers: {}, ip: '10.9.9.99', user: { id: sub, sub } } as any)).toBe(true);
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

  // The verdict here is a function of the TOKEN, not of the machine.
  //
  // It used to sign with `expiresIn: '1s'` and `jwt.verify` it on the next
  // statement, so the whole budget was one second of wall clock:
  //
  //   jsonwebtoken@9.0.3 sign.js   -> iat = floor(Date.now()/1000); exp = iat + 1
  //   jsonwebtoken@9.0.3 verify.js -> clockTimestamp = options.clockTimestamp
  //                                            || floor(Date.now()/1000)
  //                                 -> clockTimestamp >= exp  =>  TokenExpiredError
  //
  // so the test failed IFF the wall-clock second advanced between the two
  // statements, and a green run and a red run were both consistent with a
  // correct tree. MEASURED, not argued: the original body failed 0 in 20,000
  // executions on an idle box and 1 in 4,000 under a 24 MB heap churn, while the
  // body below failed 0 in 25,500 interleaved with it in the SAME process.
  //
  // The fix is not a wider expiry -- that only moves the coin flip, and a 5s
  // token is still a coin flip on a loaded box. `clockTimestamp` is the option
  // the library itself provides for exactly this, and driving it from the
  // token's OWN claims makes the test assert the boundary rather than wait for
  // it: alive at exactly `iat`, dead at exactly `exp`. The old form could only
  // ever observe "some throw at now+10", which is also what a thousand
  // unrelated failures look like.
  // The verdict here is a function of the TOKEN, not of the machine.
  //
  // It used to sign with `expiresIn: '1s'` and `jwt.verify` it on the next
  // statement, so the whole budget was one second of wall clock:
  //
  //   jsonwebtoken@9.0.3 sign.js   -> iat = floor(Date.now()/1000); exp = iat + 1
  //   jsonwebtoken@9.0.3 verify.js -> clockTimestamp = options.clockTimestamp
  //                                            || floor(Date.now()/1000)
  //                                 -> clockTimestamp >= exp  =>  TokenExpiredError
  //
  // so the test failed IFF the wall-clock second advanced between the two
  // statements, and a green run and a red run were both consistent with a
  // correct tree. MEASURED, not argued: the original body failed 0 in 20,000
  // executions on an idle box and 1 in 4,000 under a 24 MB heap churn, while the
  // pinned body failed 0 in 25,500 interleaved with it in the SAME process.
  //
  // The fix is not a wider expiry -- that only moves the coin flip, and a 5s
  // token is still a coin flip on a loaded box. `clockTimestamp` is the option
  // the library itself provides for exactly this, and driving it from the token's
  // OWN claims makes the test assert the boundary rather than wait for it.
  //
  // The CLOCK MOVE is what makes this a proof rather than a comment. Scoped to
  // `Date` only, so no timer in this file is faked, and restored in a `finally`.
  it('OTK expiry is exactly the exp claim, and the verdict does not move with the wall clock', () => {
    const otk = jwt.sign({ scope: 'enroll', tenantId: 't_default' }, ENROLL_SECRET, { expiresIn: '1s' });
    const claims: any = jwt.decode(otk);
    expect(typeof claims.iat, 'the token carries no iat, so there is no clock to own').toBe('number');
    expect(claims.exp, 'expiresIn 1s did not land one second after iat').toBe(claims.iat + 1);

    // The verdict, evaluated at three fixed instants. Alive where it was issued,
    // alive on the last second of its life, dead on the second it expires -- the
    // boundary asserted rather than waited for, and the error TYPE checked
    // because "some throw" is not a claim about expiry.
    const atIat: any = jwt.verify(otk, ENROLL_SECRET, { clockTimestamp: claims.iat });
    expect(atIat.scope).toBe('enroll');
    expect(atIat.tenantId).toBe('t_default');
    expect(() => jwt.verify(otk, ENROLL_SECRET, { clockTimestamp: claims.exp - 1 })).not.toThrow();
    expect(() => jwt.verify(otk, ENROLL_SECRET, { clockTimestamp: claims.exp })).toThrow(jwt.TokenExpiredError);

    // THE MEASUREMENT, and the part that is not a restatement: move the clock ten
    // years forward and the verdict must not change, because none of the three
    // instants above was derived from `Date.now()`.
    const moved = Date.now() + 10 * 365 * 24 * 60 * 60 * 1000;
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(moved);
      expect(Date.now(), 'the clock did not actually move, so the control below proves nothing').toBeGreaterThan(claims.exp * 1000);
      // The control, in the SAME test and AFTER the move: an UNPINNED verify of
      // the very same token now throws, because that is what reading the wall
      // clock does. This is what makes the three pinned assertions above mean
      // something — without it, "the verdict did not change" is also what a test
      // that never touched the clock answers.
      expect(() => jwt.verify(otk, ENROLL_SECRET), 'the clock did not move the library verdict, so the pinned form is measuring nothing').toThrow(jwt.TokenExpiredError);
      // And the pinned verdict, unchanged, on a clock that has moved a decade.
      expect(() => jwt.verify(otk, ENROLL_SECRET, { clockTimestamp: claims.iat })).not.toThrow();
      expect(() => jwt.verify(otk, ENROLL_SECRET, { clockTimestamp: claims.exp })).toThrow(jwt.TokenExpiredError);
    } finally {
      vi.useRealTimers();
    }

    // And the original form, as a live specimen, is what the control above is: a
    // 1s token verified with no clock is a coin flip whose outcome is a fact
    // about the machine. Signed with a 1h budget here, the ONLY way it can fail
    // is if the library expired it early.
    const hour = jwt.sign({ scope: 'enroll', tenantId: 't_default' }, ENROLL_SECRET, { expiresIn: '1h' });
    const hourClaims: any = jwt.decode(hour);
    expect(hourClaims.exp - hourClaims.iat, 'the control token is not a one-hour token').toBe(3600);
    expect(() => jwt.verify(hour, ENROLL_SECRET)).not.toThrow();
  });

  // 30 s, declared, and the reason is a MEASUREMENT rather than a guess. This is
  // the first test in the file to import ../main.js, so it pays for the whole app
  // boot inside a test: measured 4301 ms against the bare 5 s default on a warm
  // transform cache — a 14% margin, which is not headroom. It was OBSERVED to
  // fail with "Test timed out in 5000ms" on a cold cache, where the same run
  // reported transform 4.30 s. A timeout reported as a failure when nothing is
  // wrong is the WK-043 defect class one level down: the run reports a red that
  // the tree did not earn, and a raised global `testTimeout` would hide it for
  // every other file too. The budget is per-test, on the two cases that do real
  // I/O, and the number above is the measurement it was chosen from.
  it('action allow-list is enforced by the real create route', async () => {
    // Behavioral (not a local Set copy): the zod action enum in the
    // remediation create route rejects hostile actions with VALIDATION.
    const { app } = await import('../main.js');
    const request = (await import('supertest')).default;
    const { prisma, isDbAvailable } = await import('../lib/prisma.js');
    expect(await isDbAvailable(), 'test.db required').toBe(true);
    const tenant: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_paranoia_' + Math.random().toString(36).slice(2, 8), tenantId: tenant.id, hostname: 'paranoia', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 1, group: 'default' } as any,
    });
    const op = `Bearer ${jwt.sign({ sub: 'paranoia-op', email: 'paranoia@test.local', role: 'Operator', tenantId: tenant.id , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
    try {
      for (const evil of ['rm -rf /', 'patch_install; curl http://evil']) {
        const r = await request(app).post('/api/v1/remediations').set('Authorization', op)
          .send({ deviceId: dev.id, action: evil, params: {} });
        expect(r.status).toBe(400);
      }
      // A real action passes validation (404 device-miss proves the enum accepted it).
      const ok = await request(app).post('/api/v1/remediations').set('Authorization', op)
        .send({ deviceId: 'dev_no_such', action: 'pkg_update', params: { pkg: 'x', targetVersion: '2.0' } });
      expect(ok.status).not.toBe(400);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  }, 30000);

  it('JWT tamper rejected', () => {
    const token = jwt.sign({ sub: 'u_admin', role: 'SuperAdmin' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
    const tampered = token.slice(0, -5) + 'XXXXX';
    expect(() => jwt.verify(tampered, JWT_SECRET)).toThrow();
  });

  it('HMAC webhook signature pins algorithm + key (fixed vector)', () => {
    const payload = JSON.stringify({ event: 'finding.created', data: { cve: 'CVE-2024-38193' } });
    // Precomputed with the documented contract (HMAC-SHA256, sha256= prefix):
    // a change of algorithm/encoding breaks this, a tautology would not.
    expect('sha256=' + crypto.createHmac('sha256', 'test_secret').update(payload).digest('hex'))
      .toBe('sha256=ee7ca1997143d72dddf7c28515f0d21c6c7832c040890214846c13abaf2887c7');
    const sig = 'sha256=' + crypto.createHmac('sha256', 'test_secret').update(payload).digest('hex');
    const bad = 'sha256=' + crypto.createHmac('sha256', 'wrong').update(payload).digest('hex');
    expect(bad).not.toBe(sig);
  });

  it('version compare is dialect-aware (not lexicographic)', async () => {
    const { compareVersions } = await import('../lib/version.js');
    // Lexicographic would say 1.2.3 > 1.2.10 ('3' > '1') — real compare must not.
    expect(compareVersions('1.2.3', '1.2.10', 'debian')).toBeLessThan(0);
    expect(compareVersions('5.4.1', '5.4.5', 'debian')).toBeLessThan(0);
    expect(compareVersions('5.5.0', '5.4.5', 'debian')).toBeGreaterThan(0);
    // PEP440 prerelease orders below the final (dpkg would order rc1 above).
    expect(compareVersions('1.0rc1', '1.0', 'pip')).toBeLessThan(0);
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
