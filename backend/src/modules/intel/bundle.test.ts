import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import { verifyBundleSignature, parseBundle } from './ingestor.js';

describe('intel bundle', () => {
  // BE-058: this case USED to assert the defect — `verified: true` with
  // `reason: 'no_key_stub'`, i.e. a field named `verified` whose value was a
  // skip. It now asserts the named refusal. The depth behind it (the CALLER
  // refusing, the positive control that a signed bundle still verifies, the
  // injectivity of the failure modes and the observability of a refusal) lives
  // in ./be058-bundle-signature.test.ts, because a test of the verifier alone
  // cannot observe whether anything enforces its verdict.
  it('refuses with a named state when no key is set', () => {
    const savedKey = process.env.INTEL_PUBLIC_KEY;
    delete process.env.INTEL_PUBLIC_KEY;
    try {
      const bundle = Buffer.from(JSON.stringify([{ cveId: 'CVE-2024-0001', cvss: 7.5 }]));
      const res = verifyBundleSignature(bundle, undefined);
      expect(res.verified).toBe(false);
      expect(res.state).toBe('no-key');
    } finally {
      if (savedKey === undefined) delete process.env.INTEL_PUBLIC_KEY;
      else process.env.INTEL_PUBLIC_KEY = savedKey;
    }
  });

  it('parses JSON array', () => {
    const bundle = Buffer.from(JSON.stringify([{ cveId: 'CVE-2024-0002', cvss: 9.0, kev: true }]));
    const arr = parseBundle(bundle, 'bundle.json');
    expect(arr.length).toBe(1);
    expect(arr[0].cveId).toBe('CVE-2024-0002');
  });

  it('fails bad signature when key set', () => {
    // generate ephemeral keypair
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubB64 = publicKey.export({ format: 'jwk' }).x as string;
    const savedKey = process.env.INTEL_PUBLIC_KEY;
    process.env.INTEL_PUBLIC_KEY = pubB64;
    const bundle = Buffer.from('hello world');
    const sig = crypto.sign(null, bundle, privateKey).toString('base64');
    const ok = verifyBundleSignature(bundle, sig, pubB64);
    expect(ok.verified).toBe(true);
    expect(ok.state).toBe('ed25519-ok');
    const bad = verifyBundleSignature(Buffer.from('tampered'), sig, pubB64);
    expect(bad.verified).toBe(false);
    expect(bad.state).toBe('bad-signature');
    if (savedKey === undefined) delete process.env.INTEL_PUBLIC_KEY;
    else process.env.INTEL_PUBLIC_KEY = savedKey;
  });
});
