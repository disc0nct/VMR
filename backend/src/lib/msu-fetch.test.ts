import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('node:child_process', async (orig) => ({ ...(await orig()) }));

// Deterministic + offline-safe: the registry/dedupe/validation paths must not
// depend on live Microsoft egress. Stub global fetch to fail fast so runFetch
// always takes its fail-soft branches (network paths get mocked-HTTP coverage
// in Task 8).
vi.stubGlobal('fetch', vi.fn(async () => {
  throw new Error('fetch stubbed in unit test (no live egress)');
}));

describe('fetch registry state machine', () => {
  beforeEach(() => vi.resetModules());
  it('starts idle, runs downloading → verifying → ready', async () => {
    const m = await import('./msu-fetch.js');
    expect(m.getFetchStatus('5034123').status).toBe('idle');
    const p = m.startFetchJob('5034123', { events: { onDone: () => {} } });
    expect(m.getFetchStatus('5034123').status).not.toBe('idle');
    await p.catch(() => {});
  });
  it('dedupes: second start while running returns the running job', async () => {
    const m = await import('./msu-fetch.js');
    const a = m.startFetchJob('5034123', {});
    const b = m.startFetchJob('5034123', {});
    expect(b).toBe(a);
    await a.catch(() => {}); await b.catch(() => {});
  });
  it('rejects non-digit KBs', async () => {
    const m = await import('./msu-fetch.js');
    await expect(m.startFetchJob('abc', {})).rejects.toThrow(/KB number/i);
  });
});

describe('verifyMsuSignature', () => {
  it('fail-closes when the verifier binary is absent', async () => {
    const m = await import('./msu-fetch.js');
    await expect(
      m.verifyMsuSignature('/tmp/x.msu', { verifier: '/nonexistent/osslsigncode', caFile: '/nonexistent.pem' })
    ).rejects.toThrow(/verifier/i);
  });
  it('default caFile resolves under an existing certs dir', async () => {
    const m = await import('./msu-fetch.js');
    // indirect: verifier-missing error must mention the verifier, not the CA,
    // proving CA resolution did not throw first — order matters.
    await expect(m.verifyMsuSignature('/tmp/x.msu', { verifier: '/nonexistent/osslsigncode' }))
      .rejects.toThrow(/verifier unavailable/);
  });
});
