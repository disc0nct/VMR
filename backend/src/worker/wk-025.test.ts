/**
 * WK-025 — an honest PARTIAL, and this file says so in its own first line.
 *
 * WHAT IS FIXED HERE, and what is not:
 *
 *   FIXED: the release publishes its own sha256 manifest, and every asset is
 *   now verified against it BEFORE it is extracted. A missing manifest entry
 *   and a mismatched digest are both REFUSALS, not passes — because the
 *   alternative shape, `if (expected && actual !== expected)`, collapses "we
 *   did not look it up" into "it matched", and that collapse is the absence
 *   class this campaign keeps finding. Redirects are walked by hand with every
 *   hop pinned to an allow-list, so a 302 to an arbitrary host cannot carry
 *   the bytes this worker later EXECUTES.
 *
 *   NOT FIXED, and the row STAYS OPEN: this is integrity, not authenticity. The
 *   manifest and the assets come from the SAME origin, so an upstream that is
 *   compromised — or a GitHub account that is phished — controls both halves
 *   and this check is satisfied by the attacker's own digest. Closing the row
 *   needs a digest signed by a key this repository does not carry, and shipping
 *   that key is a deployment decision rather than a code one. The test below
 *   asserts the honest property, not the row.
 *
 * EVERY NEGATIVE HAS ITS POSITIVE CONTROL IN THE SAME TEST. The stub fetch
 * serves a REAL checksum manifest over REAL bytes in every case; only the
 * relationship between the two is changed. A test that only ever served a
 * mismatch would pass against a worker that refused everything, including
 * bytes that are correct.
 */
import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import {
  syncTrivyMirror,
  __resetTrivySyncState,
  type TrivySyncEnv,
} from './trivy-release.js';
import * as trivyRelease from './trivy-release.js';

/**
 * Read through `as any` ON PURPOSE, for the same reason `be-032.test.ts` does:
 * `parseChecksumManifest` and `TRIVY_ASSET_HOSTS` are part of this fix, so a
 * named import would make the REVERTED tree fail `tsc` — and "the package does
 * not compile" is not evidence that a behaviour changed. Reading them
 * dynamically keeps the package compiling on both trees, so the revert proof
 * observes real assertion failures.
 */
const parseChecksumManifest: (t: string) => Map<string, string> = (trivyRelease as any).parseChecksumManifest;
const TRIVY_ASSET_HOSTS: readonly string[] = (trivyRelease as any).TRIVY_ASSET_HOSTS;

const VERSION = '0.99.0';
const ASSETS = [
  'trivy_0.99.0_Windows-64bit.zip',
  'trivy_0.99.0_Linux-64bit.tar.gz',
  'trivy_0.99.0_Linux-ARM64.tar.gz',
];
const MANIFEST = 'trivy_0.99.0_checksums.txt';

/** The bytes the stub origin "serves" for an asset. Distinct per asset so a
 *  mismatch cannot be produced by serving the same buffer everywhere. */
function assetBytes(asset: string): Buffer {
  return Buffer.from(`payload-for-${asset}-`.padEnd(2048, '.'), 'utf8');
}

function manifestText(digests: Record<string, string>): string {
  return [
    '# sha256 checksums for the trivy release',
    ...Object.entries(digests).map(([name, d]) => `${d}  ${name}`),
    '',
  ].join('\n');
}

type Stub = { fetch: typeof fetch; seen: string[] };

/**
 * A fetch double that speaks the redirect protocol the worker relies on.
 *
 * `redirect: 'manual'` is what production asks for, and it is what makes the
 * hop list observable at all: with the default `follow`, fetch resolves the
 * chain itself and this stub would never see the intermediate URL.
 */
function stubOrigin(opts: {
  digests: Record<string, string>;
  /** Serve these assets from an off-host 302 instead. */
  redirectOffHost?: string[];
  status?: number;
  bodyOverride?: (asset: string) => Buffer;
}): Stub {
  const seen: string[] = [];
  const fetchImpl = (async (input: any, init: any) => {
    const url = String(input);
    seen.push(url);
    if (url.endsWith(MANIFEST)) {
      return new Response(manifestText(opts.digests), { status: 200 });
    }
    const name = url.split('/').pop()!;
    if (opts.redirectOffHost?.includes(name)) {
      return new Response('', { status: 302, headers: { location: 'https://evil.example.invalid/trivy.zip' } });
    }
    if (opts.status) return new Response('', { status: opts.status });
    const body = opts.bodyOverride ? opts.bodyOverride(name) : assetBytes(name);
    // `new Response(Buffer)` is not assignable under this lib's DOM types;
    // a Uint8Array is the same bytes and is.
    return new Response(new Uint8Array(body), { status: 200 });
  }) as unknown as typeof fetch;
  return { fetch: fetchImpl, seen };
}

function env(over: Partial<TrivySyncEnv> & { dir: string }): TrivySyncEnv {
  return {
    backoff: { db: { negativeUntil: 0, failures: 0 }, engine: { negativeUntil: 0, failures: 0 } },
    audit: async () => undefined,
    now: () => Date.now(),
    // A child double: the extract step never runs in a refusal case, and in the
    // positive control it must produce a member file for the worker to publish.
    exec: (async (_file: string, _args: readonly string[], _opts: any, cb: any) => cb(null)) as any,
    ...over,
  } as TrivySyncEnv;
}

const dirs: string[] = [];
function tmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-wk025-'));
  dirs.push(d);
  return d;
}

afterEach(async () => {
  __resetTrivySyncState();
  for (const d of dirs.splice(0)) {
    try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* temp will do */ }
  }
});

describe('WK-025: the checksum manifest parser', () => {
  it('POSITIVE CONTROL: it reads the manifest shape sha256sum emits, and only that', () => {
    expect(typeof parseChecksumManifest, 'parseChecksumManifest is not exported - nothing parses a manifest').toBe('function');
    const d = createHash('sha256').update('hello').digest('hex');
    const text = [
      '# comment',
      '',
      `${d}  trivy_0.99.0_Linux-64bit.tar.gz`,
      `${d.toUpperCase()} *trivy_0.99.0_Windows-64bit.zip`,
      'not-a-digest  ignored.txt',
      'short  also-ignored.txt',
    ].join('\n');
    const map = parseChecksumManifest(text);
    expect(map.get('trivy_0.99.0_Linux-64bit.tar.gz')).toBe(d);
    // The binary-mode `*` prefix and uppercase hex are both real sha256sum
    // output; a parser that understood only one form would silently stop
    // enforcing, which is why both are asserted.
    expect(map.get('trivy_0.99.0_Windows-64bit.zip')).toBe(d);
    expect(map.has('ignored.txt')).toBe(false);
    expect(map.has('also-ignored.txt')).toBe(false);
    // An empty/hostile manifest yields an empty map, and the caller REFUSES on
    // an empty map - it is never treated as "no checks to run".
    expect(parseChecksumManifest('').size).toBe(0);
    expect(parseChecksumManifest('# nothing here\n').size).toBe(0);
  });
});

describe('WK-025: the redirect allow-list', () => {
  it('names GitHub and its two asset hosts, and nothing else', () => {
    // A first version hard-coded the check inline; a test that cannot name the
    // list cannot catch a host being added by accident.
    expect(Array.isArray(TRIVY_ASSET_HOSTS), 'TRIVY_ASSET_HOSTS is not exported - the redirect pin is not addressable').toBe(true);
    expect(TRIVY_ASSET_HOSTS).toContain('github.com');
    expect(TRIVY_ASSET_HOSTS).toContain('objects.githubusercontent.com');
    expect(TRIVY_ASSET_HOSTS).not.toContain('evil.example.invalid');
    expect(TRIVY_ASSET_HOSTS.some((h: string) => h.includes('*') || h.includes('://'))).toBe(false);
  });
});

describe('WK-025: a release asset is verified against the release manifest before it is extracted', () => {
  it('a digest MISMATCH is refused at the verify stage, before any extraction, and nothing is published', async () => {
    const dir = tmp();
    const stage = path.join(dir, 'stage');
    fs.mkdirSync(stage, { recursive: true });
    // The manifest carries a digest that is NOT the bytes' digest.
    const digests: Record<string, string> = {};
    for (const a of ASSETS) digests[a] = createHash('sha256').update('something-else-entirely').digest('hex');
    const stub = stubOrigin({ digests });
    // The exec double THROWS if it is ever reached, so "refused before
    // extraction" is not an inference from a stage string - it is a crash if
    // the worker got that far.
    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: stub.fetch,
      exec: (async () => { throw new Error('wk025-sentinel: extraction was reached'); }) as any,
    }));
    expect(r.ok, 'a mismatched asset was installed').toBe(false);
    expect(r.stage, `expected the refusal at the verify stage, got: ${JSON.stringify(r)}`).toBe('verify');
    expect(String((r as any).error || '')).toMatch(/does not match/);
    // Nothing published, and no meta written: the previous mirror is intact.
    expect(fs.existsSync(path.join(dir, 'trivy-meta.json'))).toBe(false);
    expect(fs.existsSync(path.join(dir, 'trivy-windows-amd64.exe'))).toBe(false);
  }, 60000);

  it('POSITIVE CONTROL: matching digests get past the verify stage (the check is not "refuse everything")', async () => {
    const dir = tmp();
    const digests: Record<string, string> = {};
    for (const a of ASSETS) digests[a] = createHash('sha256').update(assetBytes(a)).digest('hex');
    const stub = stubOrigin({ digests });
    // The exec double "extracts" by writing the member the worker then renames.
    const seenExtractDirs: string[] = [];
    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: stub.fetch,
      exec: (async (_file: string, args: readonly string[], _o: any, cb: any) => {
        seenExtractDirs.push(args.join(' '));
        const dest = String(args[args.length - 1]);
        fs.mkdirSync(dest, { recursive: true });
        fs.writeFileSync(path.join(dest, 'trivy.exe'), Buffer.from('extracted'));
        fs.writeFileSync(path.join(dest, 'trivy'), Buffer.from('extracted'));
        cb(null);
      }) as any,
    }));
    // The sync continues past verify. It may still fail later (the DB seed runs
    // a real trivy binary that does not exist here) — what matters is that it
    // did NOT fail at `verify`, and that the mirror advanced.
    expect(r.stage, `a matching digest was still refused: ${JSON.stringify(r).slice(0, 400)}\nextracts: ${seenExtractDirs.join(' | ')}`).not.toBe('verify');
    expect(fs.existsSync(path.join(dir, 'trivy-meta.json')), `a verified release never reached publication: ${JSON.stringify(r).slice(0, 300)}`).toBe(true);
    const meta = JSON.parse(fs.readFileSync(path.join(dir, 'trivy-meta.json'), 'utf8'));
    expect(meta.version).toBe(VERSION);
    for (const out of ['trivy-windows-amd64.exe', 'trivy-linux-amd64', 'trivy-linux-arm64']) {
      expect(fs.existsSync(path.join(dir, out)), `${out} was not published`).toBe(true);
    }
    // And the manifest WAS fetched: the check ran rather than being skipped.
    expect(stub.seen.some((u) => u.endsWith(MANIFEST)), 'the digest manifest was never requested').toBe(true);
  }, 60000);

  it('an asset with NO manifest entry is refused — "not looked up" is not "verified"', async () => {
    const dir = tmp();
    // The manifest omits the FIRST asset, so the refusal happens before any
    // extraction is even attempted. Omitting a LATER one would let the earlier
    // assets extract first and the sentinel below would fire for the wrong
    // reason - which is exactly the "a test that fails for the wrong reason"
    // shape this file is guarding against in the other direction.
    const digests: Record<string, string> = {};
    for (const a of ASSETS.slice(1)) digests[a] = createHash('sha256').update(assetBytes(a)).digest('hex');
    const stub = stubOrigin({ digests });
    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: stub.fetch,
      exec: (async () => { throw new Error('wk025-sentinel: extraction was reached'); }) as any,
    }));
    expect(r.ok, 'an asset with no manifest entry was installed').toBe(false);
    expect(r.stage).toBe('verify');
    expect(String((r as any).error || '')).toMatch(/no sha256 in/);
  }, 60000);

  it('a redirect to an off-host origin is refused before the bytes are fetched', async () => {
    const dir = tmp();
    const digests: Record<string, string> = {};
    for (const a of ASSETS) digests[a] = createHash('sha256').update(assetBytes(a)).digest('hex');
    const stub = stubOrigin({ digests, redirectOffHost: [ASSETS[0]] });
    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: stub.fetch,
      exec: (async () => { throw new Error('wk025-sentinel: extraction was reached'); }) as any,
    }));
    expect(r.ok, 'an off-host redirect delivered a binary this worker executes').toBe(false);
    expect(String((r as any).error || '')).toMatch(/off-host|request failed/);
    // The off-host URL was never requested. This is the assertion that makes
    // the refusal a refusal rather than a message: the bytes did not arrive.
    expect(stub.seen.some((u) => u.includes('evil.example.invalid'))).toBe(false);
  }, 60000);

  it('a manifest that parses to nothing is a refusal, not a permission slip', async () => {
    const dir = tmp();
    const stub = stubOrigin({ digests: {} });
    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: stub.fetch,
      exec: (async () => { throw new Error('wk025-sentinel: extraction was reached'); }) as any,
    }));
    expect(r.ok, 'an empty manifest was treated as "nothing to check"').toBe(false);
    expect(r.stage).toBe('verify');
    expect(String((r as any).error || '')).toMatch(/no sha256 entries/);
  }, 60000);
});
