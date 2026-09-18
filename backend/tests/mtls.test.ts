import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

// Task 6 Phase B — mTLS/EST behind MTLS_CA_PATH (default off).
// Hermetic: pure helpers only, no sockets, no DB. Contract under test:
//  - mTLS requests client certs ONLY when MTLS_CA_PATH is set (default off,
//    fingerprint+JWT behavior byte-identical).
//  - CRL-check hook delegates to the existing file CRL with a TODO for
//    CRL-DP/OCSP, and never throws into the TLS handshake path.

const SAVED = process.env.MTLS_CA_PATH;

beforeEach(() => {
  vi.resetModules();
  delete process.env.MTLS_CA_PATH;
});

afterEach(() => {
  if (SAVED === undefined) delete process.env.MTLS_CA_PATH;
  else process.env.MTLS_CA_PATH = SAVED;
  vi.resetModules();
});

describe('mtls flag gating (default off)', () => {
  it('disabled when MTLS_CA_PATH unset; enabled when set', async () => {
    const { isMtlsEnabled, mtlsCaPath } = await import('../src/lib/mtls.js');
    expect(mtlsCaPath()).toBeNull();
    expect(isMtlsEnabled()).toBe(false);
    process.env.MTLS_CA_PATH = '  ';
    expect(isMtlsEnabled()).toBe(false);
    process.env.MTLS_CA_PATH = '/tls/mtls-ca.crt';
    expect(mtlsCaPath()).toBe('/tls/mtls-ca.crt');
    expect(isMtlsEnabled()).toBe(true);
  });

  it('server TLS options stay empty (no client-cert request) when disabled', async () => {
    const { mtlsServerOptions } = await import('../src/lib/mtls.js');
    expect(mtlsServerOptions('')).toEqual({});
  });

  it('server TLS options request-but-not-require client certs when enabled', async () => {
    process.env.MTLS_CA_PATH = '/tls/mtls-ca.crt';
    const { mtlsServerOptions } = await import('../src/lib/mtls.js');
    const opts: any = mtlsServerOptions('fake-ca-pem');
    // requestCert (ask) + rejectUnauthorized:false (verify at the app-layer
    // fingerprint gate, which stays authoritative — Task-1 403/404/401/503
    // semantics byte-identical during migration).
    expect(opts.requestCert).toBe(true);
    expect(opts.rejectUnauthorized).toBe(false);
    expect(opts.ca).toBe('fake-ca-pem');
  });

  it('tlsTerminatedAtNode is a pure predicate over key/cert presence', async () => {
    const { tlsTerminatedAtNode } = await import('../src/lib/mtls.js');
    const exists = (p: string) => p === '/tls/key' || p === '/tls/cert';
    expect(tlsTerminatedAtNode({ keyPath: '/tls/key', certPath: '/tls/cert', exists })).toBe(true);
    expect(tlsTerminatedAtNode({ keyPath: '/tls/key', certPath: undefined, exists })).toBe(false);
    expect(tlsTerminatedAtNode({ keyPath: '/tls/missing', certPath: '/tls/cert', exists })).toBe(false);
  });
});

describe('CRL-check hook stub', () => {
  it('delegates to the injected revocation check and never throws', async () => {
    const { isClientCertRevoked } = await import('../src/lib/mtls.js');
    expect(isClientCertRevoked('abc123', () => true)).toBe(true);
    expect(isClientCertRevoked('abc123', () => false)).toBe(false);
    // Checker outage fails safe-open here to mirror isRevoked today; the
    // device-identity gate above still fails closed on DB outage (main.ts).
    expect(isClientCertRevoked('abc123', () => { throw new Error('crl dp down'); })).toBe(false);
  });

  it('default checker is the existing file-CRL isRevoked (no new revocation source)', async () => {
    const { isClientCertRevoked } = await import('../src/lib/mtls.js');
    // A random serial is not revoked in any environment (pure read, no writes).
    expect(isClientCertRevoked('ffffffffffdeadbeef00')).toBe(false);
  });
});
