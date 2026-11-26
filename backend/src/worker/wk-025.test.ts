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
 * WAVE 4 ADDITION, and it is the same absence class pointed the other way: the
 * byte cap P2 Task 23 put on the ASSETS was never applied to the MANIFEST they
 * are verified against, which was read with a bare `await res.text()`. So the one
 * input in this verification path with no ceiling at all was attacker-
 * influenceable text from an upstream host, and the parser walked all of it. A
 * release serving a huge "checksums.txt" exhausted this process's heap before a
 * single digest was compared — the worker DIED rather than refusing. `read
 * BoundedText` applies the same two-bound shape (declared length, then a
 * metered stream) and the tests drive `syncTrivyMirror`, because the absence was
 * in the CALLER's choice of `res.text()` and a test of the helper alone would
 * say nothing about that choice. This closes the bound, NOT the row: an attacker
 * who controls upstream can still serve a self-consistent manifest under it.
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
      exec: (async (_file: string, args: readonly string[], o: any, cb: any) => {
        seenExtractDirs.push(args.join(' '));
        // The extraction destination crosses as an env var on the PowerShell
        // branch (extractZip); tar keeps its argv form.
        const dest = String(o?.env?.VMR_TRIVY_DEST || args[args.length - 1]);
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

  it('a manifest that spells an asset name in a DIFFERENT CASE still verifies it', async () => {
    // Measured live (2026-11-24, trivy 0.76.2): upstream renamed the release
    // asset `trivy_<v>_Windows-64bit.zip` to `trivy_<v>_windows-64bit.zip` in
    // the checksum manifest. GitHub's download URL serves either case, so the
    // bytes arrive — and an exact-name digest lookup then refused a perfectly
    // verified asset at the `verify` stage, so the explicit install of every
    // newer engine failed. The manifest's job is binding BYTES to a name; the
    // name's case is not part of that binding.
    const dir = tmp();
    const stage = path.join(dir, 'stage');
    fs.mkdirSync(stage, { recursive: true });
    const digests: Record<string, string> = {};
    for (const a of ASSETS) digests[a] = createHash('sha256').update(assetBytes(a)).digest('hex');
    // The manifest spells the Windows asset exactly the way trivy 0.76.2 does.
    const lower: Record<string, string> = { ...digests };
    delete lower[ASSETS[0]];
    lower[ASSETS[0].toLowerCase()] = digests[ASSETS[0]];
    const stub = stubOrigin({ digests: lower });
    const seenExtractDirs: string[] = [];
    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: stub.fetch,
      exec: (async (_file: string, args: readonly string[], o: any, cb: any) => {
        seenExtractDirs.push(args.join(' '));
        // The extraction destination now crosses as an env var (extractZip):
        // tar keeps argv, PowerShell gets VMR_TRIVY_DEST.
        const dest = String(o?.env?.VMR_TRIVY_DEST || args[args.length - 1]);
        fs.mkdirSync(dest, { recursive: true });
        fs.writeFileSync(path.join(dest, 'trivy.exe'), Buffer.from('extracted'));
        fs.writeFileSync(path.join(dest, 'trivy'), Buffer.from('extracted'));
        cb(null);
      }) as any,
    }));
    expect(r.stage, `a case-renamed manifest entry was treated as missing: ${JSON.stringify(r).slice(0, 300)}\nextracts: ${seenExtractDirs.join(' | ')}`).not.toBe('verify');
    expect(fs.existsSync(path.join(dir, 'trivy-meta.json')), 'a verified, case-renamed release never reached publication').toBe(true);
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

/**
 * WAVE 4: the asset path got a byte cap in P2 Task 23 and the MANIFEST path -
 * added by this same row - did not, so `await res.text()` read an unbounded
 * body from a redirect-pinned but still upstream host, and the parser then walked
 * it. That is a self-DoS on a security control: a release serving a huge
 * "checksums.txt" exhausts this process's heap before a single digest is
 * compared, and the worker DIES rather than refusing.
 *
 * The unit under test is `syncTrivyMirror`, not `readBoundedText`, because the
 * absence was in the CALLER: it chose `res.text()` where the asset path chose a
 * metered stream, and a test of the helper alone says nothing about that choice.
 */
describe('WK-025 (wave 4): the checksum manifest is bounded like the assets it verifies', () => {
  /** A stub origin whose manifest is `bytes` of attacker-chosen text. */
  function manifestSizedStub(bytes: number, declare: boolean): { fetch: typeof fetch; seen: string[] } {
    const seen: string[] = [];
    // Padding of a size the worker must refuse, laid out as valid-looking
    // comment lines so the refusal cannot be attributed to a parse failure: the
    // parser is never reached if the cap works.
    const filler = '# '.padEnd(98, 'x') + '\n';
    const body = Buffer.from(filler.repeat(Math.ceil(bytes / filler.length)).slice(0, bytes), 'utf8');
    const fetchImpl = (async (input: any) => {
      const url = String(input);
      seen.push(url);
      if (url.endsWith(MANIFEST)) {
        const headers: Record<string, string> = {};
        if (declare) headers['content-length'] = String(body.length);
        return new Response(new Uint8Array(body), { status: 200, headers });
      }
      const name = url.split('/').pop()!;
      return new Response(new Uint8Array(assetBytes(name)), { status: 200 });
    }) as unknown as typeof fetch;
    return { fetch: fetchImpl, seen };
  }

  it('refuses an over-cap manifest BEFORE reading it, and never touches an asset', async () => {
    const dir = tmp();
    // 4 MB against a 1 MB cap: a 4x margin, so this is a bound and not a race.
    const stub = manifestSizedStub(4 * 1024 * 1024, true);
    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: stub.fetch,
      maxManifestBytes: 1024 * 1024,
      exec: (async () => { throw new Error('wk025-sentinel: extraction was reached'); }) as any,
    }));
    expect(r.ok, 'a 4 MB manifest was accepted and the worker read all of it').toBe(false);
    expect(r.stage, `expected the refusal at the download stage, got: ${JSON.stringify(r).slice(0, 300)}`).toBe('download');
    expect(String((r as any).error || '')).toMatch(/exceeds the 1048576 byte cap/);
    // The decisive assertion: the ASSETS were never requested. A cap applied
    // after the read would still have downloaded three ~50MB binaries first.
    const assetRequests = stub.seen.filter((u) => ASSETS.some((a) => u.endsWith(a)));
    expect(assetRequests, 'assets were downloaded despite an unusable manifest').toEqual([]);
    expect(fs.existsSync(path.join(dir, 'trivy-meta.json')), 'the mirror advanced on a refused manifest').toBe(false);
    expect(fs.existsSync(path.join(dir, 'trivy-windows-amd64.exe')), 'a binary was published from a refused manifest').toBe(false);
  }, 60000);

  it('refuses a LYING content-length too - a chunked response that declares a lie is still metered', async () => {
    const dir = tmp();
    // Same 4 MB body, but declaring 10 bytes: the declared check cannot catch
    // this one, so it is the STREAM meter that has to. Without a metered read
    // the whole 4 MB is buffered and the case passes for the wrong reason.
    const stub = manifestSizedStub(4 * 1024 * 1024, false);
    const fetchImpl = (async (input: any) => {
      const url = String(input);
      const name = url.split('/').pop()!;
      if (url.endsWith(MANIFEST)) {
        const filler = '# '.padEnd(98, 'x') + '\n';
        const body = Buffer.from(filler.repeat(Math.ceil((4 * 1024 * 1024) / filler.length)), 'utf8');
        return new Response(new Uint8Array(body), { status: 200, headers: { 'content-length': '10' } });
      }
      return new Response(new Uint8Array(assetBytes(name)), { status: 200 });
    }) as unknown as typeof fetch;
    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: fetchImpl,
      maxManifestBytes: 1024 * 1024,
      exec: (async () => { throw new Error('wk025-sentinel: extraction was reached'); }) as any,
    }));
    expect(r.ok, 'a 4 MB manifest with a lying content-length was accepted').toBe(false);
    expect(r.stage, `expected the stream meter to refuse it, got: ${JSON.stringify(r).slice(0, 300)}`).toBe('download');
    expect(String((r as any).error || '')).toMatch(/exceeded the 1048576 byte cap after/);
  }, 60000);

  it('POSITIVE CONTROL: an UNDER-cap manifest is read and its digests enforced - the bound is a bound, not "refuse the manifest"', async () => {
    const dir = tmp();
    // ~200 KB, comfortably under the cap, and generated FROM the served bytes,
    // so the only thing that can let this through is the cap being absent from
    // a different direction: a worker that refused everything would fail here.
    const digests: Record<string, string> = {};
    for (const a of ASSETS) digests[a] = createHash('sha256').update(assetBytes(a)).digest('hex');
    const padding = '# ' + 'x'.repeat(200_000) + '\n';
    const stub = stubOrigin({ digests });
    const inner = stub.fetch as unknown as (i: any, o?: any) => Promise<Response>;
    const fetchImpl = (async (input: any, opts: any) => {
      const url = String(input);
      if (url.endsWith(MANIFEST)) {
        return new Response(manifestText(digests) + padding, { status: 200, headers: { 'content-length': String(manifestText(digests).length + padding.length) } });
      }
      return inner(input, opts);
    }) as unknown as typeof fetch;

    const r = await syncTrivyMirror(VERSION, env({
      dir,
      fetch: fetchImpl,
      maxManifestBytes: 1024 * 1024,
      exec: (async (_file: string, _args: readonly string[], o: any, cb: any) => {
        // The extraction destination crosses as an env var on the PowerShell
        // branch (extractZip); tar keeps its argv form.
        const dest = String(o?.env?.VMR_TRIVY_DEST || _args[_args.length - 1]);
        fs.mkdirSync(dest, { recursive: true });
        fs.writeFileSync(path.join(dest, 'trivy.exe'), Buffer.from('extracted'));
        fs.writeFileSync(path.join(dest, 'trivy'), Buffer.from('extracted'));
        cb(null);
      }) as any,
    }));
    expect(r.stage, `a 200 KB manifest was refused: ${JSON.stringify(r).slice(0, 300)}`).not.toBe('download');
    expect(fs.existsSync(path.join(dir, 'trivy-meta.json')), `a bounded manifest did not reach publication: ${JSON.stringify(r).slice(0, 300)}`).toBe(true);
    expect(JSON.parse(fs.readFileSync(path.join(dir, 'trivy-meta.json'), 'utf8')).version).toBe(VERSION);
    // And the enforcement is still real: the same served bytes with a manifest
    // that does NOT list them is refused, at the cap's other end.
    const liar = stubOrigin({ digests: {} });
    const liarRes = await syncTrivyMirror('0.98.0', env({
      dir: tmp(),
      fetch: liar.fetch,
      maxManifestBytes: 1024 * 1024,
      exec: (async () => { throw new Error('wk025-sentinel: extraction was reached'); }) as any,
    }));
    expect(liarRes.ok, 'an empty manifest slipped past the bounded reader').toBe(false);
    expect(liarRes.stage).toBe('verify');
  }, 60000);
});
