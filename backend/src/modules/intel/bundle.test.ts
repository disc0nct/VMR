import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import { verifyBundleSignature, parseBundle } from './ingestor.js';

describe('intel bundle', () => {
  it('verifies stub when no key', () => {
    const bundle = Buffer.from(JSON.stringify([{ cveId: 'CVE-2024-0001', cvss: 7.5 }]));
    const res = verifyBundleSignature(bundle, undefined);
    expect(res.verified).toBe(true);
    expect(res.reason).toBe('no_key_stub');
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
    process.env.INTEL_PUBLIC_KEY = pubB64;
    const bundle = Buffer.from('hello world');
    const sig = crypto.sign(null, bundle, privateKey).toString('base64');
    const ok = verifyBundleSignature(bundle, sig, pubB64);
    expect(ok.verified).toBe(true);
    const bad = verifyBundleSignature(Buffer.from('tampered'), sig, pubB64);
    expect(bad.verified).toBe(false);
    delete process.env.INTEL_PUBLIC_KEY;
  });
});
