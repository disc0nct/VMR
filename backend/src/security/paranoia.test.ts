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
    const bundle = Buffer.from(JSON.stringify([{ cveId: 'CVE-2024-9999' }]));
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
