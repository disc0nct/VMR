/**
 * BE-026: the LAST two whole-buffering sites, and the reason the row survived
 * three waves as "partially fixed".
 *
 * WHAT WAS STILL OPEN when this file was written (both confirmed by reading the
 * code, not by trusting a wave summary):
 *
 *   1. `POST /settings/packages/stage` (`modules/settings/routes.ts:251-316`)
 *      read the WHOLE uploaded installer with `fs.readFileSync(file.path)` at
 *      :261 purely so `createHash('sha256').update(installerBytes)` at :294 could
 *      write a digest into `packages-meta.json`. `multer`'s own limit is 150 MiB.
 *      The route already streamed the copy at :279, so the buffering existed for
 *      the digest alone. This is the site wave 3 named and wave 4 could not
 *      reach.
 *
 *   2. `resolveOfflinePkg` (`lib/offline-pkg-sources.ts`) ran
 *      `await res.arrayBuffer()` on every mirror candidate. THIS is the "absence
 *      one level down" the row was stuck on: wave 4 closed the staging route in
 *      `modules/remediation/routes.ts` (which is not this lane's file), but that
 *      route STREAMS what this resolver already buffered, so fixing only the
 *      route left the whole artifact resident one level above it.
 *
 * WHY THE INSTRUMENTS ARE WHAT THEY ARE, and why three of them were wrong first.
 *
 * Site 1 is measured with `vi.mock('node:fs')`. The campaign's standing warning
 * is that PATCHING the `node:fs` CJS exports object does not reach the ESM
 * namespace an `import fs from 'node:fs'` binds to, so a `vi.spyOn(fs, ...)`
 * observes nothing. That warning is about `vi.spyOn`, and it is correct - but
 * `vi.mock` intercepts at module RESOLUTION, which is a different mechanism,
 * and whether it reaches a MODULE-SCOPE STATIC import was measured here rather
 * than assumed: a probe importing `worker/offline-bundle-gc.ts` (whose own
 * `import fs from 'node:fs'` is module-scope and static) observed its
 * `readFileSync` call on `.../meta.json`. That probe is why this file uses
 * `vi.mock`, and the positive control is repeated inside the site-1 test.
 *
 * Before that, three memory-based instruments were tried and all three were
 * wrong, each caught by running the test with the fix reverted:
 *   - a before/after `heapUsed` delta read nothing, because `readFileSync`
 *     allocates off-heap and the buffer is unreachable by the time the response
 *     arrives;
 *   - an absolute off-heap PEAK cannot work either, because the TEST shares the
 *     process: with `supertest().attach()` superagent buffers the whole
 *     multipart body on the client side, and the peak grew 54.9 MiB when the
 *     artifact grew 40.0 MiB WITH THE FIX IN PLACE;
 *   - after replacing the client with a streaming `http.request` the peak still
 *     read ~71 MiB, because a fresh `Buffer.from` copy per 1 MiB chunk leaves one
 *     unreachable external allocation per chunk and `process.memoryUsage()
 *     .external` is cumulative-until-collected (no `global.gc` in this suite).
 *     Reusing one buffer with awaited backpressure fixed the CLIENT, and the
 *     measurement then showed 1.1 MiB growth at 80 MiB on the fixed shape versus
 *     a 40 MiB-shaped step on the reverted one - but a bound that needs four
 *     rounds of calibration to separate two shapes is a bound I would be tuning
 *     to the answer, so the memory instrument was dropped. The call-shape
 *     instrument below is decidable on its own text.
 *
 * Site 2 is measured by making the stub's whole-body accessor (`arrayBuffer`)
 * THROW, which is a behavioural impossibility rather than a call count, and it
 * has its own positive control in the fallback-arm test. Every negative claim has
 * a positive control in the same test.
 */
import { describe, it, expect, afterEach, afterAll, beforeAll, beforeEach, vi } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

// THE INSTRUMENT. Every whole-file read and every open/read pair the code under
// test performs is recorded, so the negative claim is about what the ROUTE
// actually called rather than about a substring in a file.
//
// `vi.mock` (not `vi.spyOn`) is required here, and the difference is the point.
// `vi.spyOn(fs, 'readFileSync')` patches the `node:fs` CJS exports object, which
// is NOT the object an `import fs from 'node:fs'` inside `modules/settings/
// routes.ts` binds to - the campaign has two lanes' worth of evidence that such a
// spy silently observes nothing while reporting success. `vi.mock` intercepts at
// module resolution, so it does reach that binding. Measured, not assumed: a
// probe that imported `worker/offline-bundle-gc.ts` - whose `import fs from
// 'node:fs'` is module-scope and static, the same shape as the route's - observed
// its `readFileSync('<sha>/meta.json')` call here.
//
// The read SEQUENCE is recorded too (`readSync` calls per descriptor), because
// "opened the file" and "read it in windows" are different claims and only the
// second one is the fix.
type FsCall = { name: string; path: string };
const fsCalls: FsCall[] = [];
let stagingRoot = '';

vi.mock('node:fs', async (importOriginal) => {
  const actual: any = await importOriginal();
  const record = (name: string) => (...args: any[]) => {
    try { fsCalls.push({ name, path: String(args[0] ?? '') }); } catch { /* recording must never break the code under test */ }
    return actual.default[name](...args);
  };
  const names = ['readFileSync', 'copyFileSync', 'openSync', 'readSync', 'writeFileSync', 'createReadStream', 'createWriteStream'] as const;
  const mock: any = { ...actual, default: { ...actual.default } };
  for (const n of names) {
    mock[n] = record(n);
    mock.default[n] = record(n);
  }
  return mock;
});

import { app } from '../src/main.js';
import { AGENT_MIRROR_TEST_ROOT_ENV, packagesDir } from '../src/lib/agent-mirror.js';
import { resolveOfflinePkg, type FetchImpl } from '../src/lib/offline-pkg-sources.js';
import { prisma } from '../src/lib/prisma.js';
import { requireDb } from './require-db.js';
import { ensureTestUser, testBearer } from './jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 8);

let superAuth = '';
beforeAll(async () => {
  const tenantId = (await prisma.tenant.findFirst({ where: { name: 'default' } }) || (await prisma.tenant.create({ data: { name: 'default' } as any }))).id;
  await ensureTestUser('be026-w5ops', 'SuperAdmin', { tenantId });
  superAuth = testBearer('SuperAdmin', tenantId, 'be026-w5ops');
});

// ===========================================================================
// SITE 1: a staged installer is HASHED AS A STREAM
// ===========================================================================

describe('BE-026 site 1: a staged installer is hashed without ever being read whole', () => {
  const staged: string[] = [];
  let mirror: string | null = null;

  let prevSeam: string | undefined;
  let server: http.Server | null = null;
  let port = 0;

  /**
   * `app` is a bare Express app, not a listening server - supertest binds one per
   * request, which is exactly the machinery this test cannot use. So this suite
   * owns ONE server on an ephemeral port for the lifetime of the file, and
   * `listenPort()` hands its port to the streaming client. Bound to 127.0.0.1 and
   * to port 0 so it can never collide with the real :3000/:3001.
   */
  async function listenPort(): Promise<number> {
    if (!server) {
      server = http.createServer(app);
      await new Promise<void>((resolve, reject) => {
        server!.once('error', reject);
        server!.listen(0, '127.0.0.1', () => resolve());
      });
      const addr = server.address();
      port = typeof addr === 'object' && addr ? addr.port : 0;
    }
    if (!port) throw new Error('the test server bound no port');
    return port;
  }

  beforeAll(() => {
    // The staging target is the ONE packages dir (lib/agent-mirror.ts) and the
    // test-only mirror seam is how a suite redirects it. `VMR_TEST_AGENT_MIRROR`
    // redirects mirror CONTENT only; it is honoured under NODE_ENV=test, which
    // vitest sets, and it must never send a suite into the developer's real
    // agent/dist. `agentMirrorRoot()` resolves per call, so setting the env var
    // after import is the supported order.
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-be026-mirror-'));
    prevSeam = process.env[AGENT_MIRROR_TEST_ROOT_ENV];
    process.env[AGENT_MIRROR_TEST_ROOT_ENV] = root;
    mirror = root;
  });

  afterAll(async () => {
    if (prevSeam === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
    else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = prevSeam;
    if (mirror) { try { fs.rmSync(mirror, { recursive: true, force: true }); } catch {} }
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
    }
  });

  afterEach(() => {
    for (const f of staged.splice(0)) {
      try { fs.rmSync(path.join(packagesDir(), f), { force: true }); } catch {}
    }
  });

  /**
   * POST a real `multipart/form-data` body to the listening test server, writing
   * the file to the socket in 1 MiB slices and ending the request with a
   * chunked-encoded terminator.
   *
   * WHY NOT `supertest().attach()`. Measured, not assumed: superagent buffers the
   * whole multipart body into a `Buffer` before sending it, so the CLIENT half of
   * this same test process allocates the entire artifact. That is a test-harness
   * cost, but it is indistinguishable from the server's, and it made the
   * measurement worthless - the first two versions of this test were green or
   * useless for exactly this reason (see the note on `stageAndMeasure`).
   *
   * This is also the more faithful client: a real installer upload from a browser
   * or an agent arrives as a stream too, and a test that can only exercise the
   * route through a client that buffers first cannot observe a server that does
   * not. Multer's disk storage then writes the arriving stream to its own temp
   * file, exactly as it does in production.
   */
  async function postMultipartStreaming(appName: string, version: string, filePath: string): Promise<{ status: number; body: any }> {
    const port = await listenPort();
    const boundary = `----be026w5ops${uid()}`;
    const head = Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="app"\r\n\r\n${appName}\r\n` +
      `--${boundary}\r\nContent-Disposition: form-data; name="version"\r\n\r\n${version}\r\n` +
      `--${boundary}\r\nContent-Disposition: form-data; name="installer"; filename="${appName}.exe"\r\n` +
      `Content-Type: application/octet-stream\r\n\r\n`,
      'utf8',
    );
    const tail = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');
    const totalSize = fs.statSync(filePath).size;

    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: '127.0.0.1',
          port,
          method: 'POST',
          path: '/api/v1/settings/packages/stage',
          headers: {
            'content-type': `multipart/form-data; boundary=${boundary}`,
            // A known total length, not chunked: multer's disk storage streams
            // either way, and a known length is the shape a browser sends.
            'content-length': String(head.length + totalSize + tail.length),
            authorization: superAuth,
          },
        },
        (res) => {
          const parts: Buffer[] = [];
          res.on('data', (c) => parts.push(c));
          res.on('end', () => {
            const text = Buffer.concat(parts).toString('utf8');
            let body: any = text;
            try { body = JSON.parse(text); } catch { /* a non-JSON body is a failure worth showing raw */ }
            resolve({ status: res.statusCode || 0, body });
          });
        },
      );
      req.on('error', reject);
      req.write(head);
      // BACKPRESSURE is what makes this measurement honest, and it is also what
      // makes buffer REUSE safe. Two measured facts, in order:
      //
      //  1. Ignoring the `false` return from `req.write` makes Node queue the
      //     entire remaining body in this process's socket write buffer - a
      //     whole-artifact allocation made by the TEST, measured at 88.4 MiB for
      //     a 40 MiB upload with the fix in place.
      //  2. With `drain` awaited, `req.write` has handed the bytes to the socket
      //     and Node no longer retains them, so the SAME 1 MiB buffer can be
      //     refilled for the next slice. Passing a fresh `Buffer.from(...)` copy
      //     per slice instead leaves one unreachable 1 MiB external allocation
      //     per chunk, and because nothing forces a GC in this process those
      //     never come back down - `process.memoryUsage().external` is
      //     cumulative-until-collected, so the sampler then measured the TEST's
      //     own garbage (71.8 MiB for a 40 MiB upload) rather than anyone's
      //     residency. `global.gc` is not exposed to this suite and the vitest
      //     config is not this lane's to change.
      //
      // So: one reused buffer, one awaited drain, and the only remaining
      // whole-artifact allocation in the process is the server's.
      const put = (buf: Buffer) =>
        new Promise<void>((res2, rej2) => {
          if (req.write(buf)) return res2();
          req.once('drain', () => res2());
          req.once('error', rej2);
        });
      (async () => {
        const fd = fs.openSync(filePath, 'r');
        try {
          const slice = Buffer.allocUnsafe(1024 * 1024);
          let offset = 0;
          for (;;) {
            const n = fs.readSync(fd, slice, 0, slice.length, offset);
            if (n <= 0) break;
            offset += n;
            await put(n === slice.length ? slice : slice.subarray(0, n));
          }
        } finally { fs.closeSync(fd); }
        req.end(tail);
      })().catch((e) => { try { req.destroy(e as Error); } catch {} reject(e); });
    });
  }

  /**
   * Stage an installer of `mib` MiB, returning what the ROUTE did to the
   * filesystem while doing it.
   *
   * `mib: 8` is deliberate. With the `fs`-call instrument in place the artifact
   * no longer has to be huge to be measurable - the claim is about WHICH CALLS
   * were made, not about how many bytes moved - and 8 MiB through a real socket
   * with real backpressure keeps this test near a second instead of the minutes a
   * 150 MiB upload would cost. The size still matters for one thing: a 64 KiB
   * window over 8 MiB is 128 reads, so a streaming read is unambiguously a
   * sequence and a whole-file read is unambiguously a single call.
   */
  async function stageAndRecord(appName: string, version: string, mib: number) {
    const CHUNK = 1024 * 1024;
    const tmp = path.join(os.tmpdir(), `be026-src-${uid()}.exe`);
    const digest = await (async () => {
      const hash = crypto.createHash('sha256');
      // ONE reused buffer for fixture creation, so the fixture itself leaves no
      // unreachable external allocations in the test process.
      const slice = Buffer.allocUnsafe(CHUNK);
      const fd = fs.openSync(tmp, 'w');
      try {
        for (let i = 0; i < mib; i++) {
          slice.fill((i % 251) + 1);
          hash.update(slice);
          fs.writeSync(fd, slice);
        }
      } finally { fs.closeSync(fd); }
      return hash.digest('hex');
    })();
    const total = CHUNK * mib;

    // Mark the boundary of the request so the assertions below can scope to the
    // ROUTE's calls and ignore this suite's own fixture I/O, which uses the same
    // mocked module.
    fsCalls.length = 0;
    let res: any;
    try {
      res = await postMultipartStreaming(appName, version, tmp);
    } finally {
      try { fs.rmSync(tmp, { force: true }); } catch {}
    }
    return { res, digest, total, calls: fsCalls.splice(0) };
  }

  /** Whole-file reads the route made against the multer temp dir it uploads to. */
  function wholeFileReadsOnUpload(calls: FsCall[]): FsCall[] {
    return calls.filter((c) => c.name === 'readFileSync' && c.path.includes(`${path.sep}vmr-stage${path.sep}`));
  }

  it('stages an 8 MiB installer correctly, and hashes the upload through a windowed read rather than a whole-file read', async () => {
    await requireDb('be-026-unbounded-read');
    const tag = uid();
    const run = await stageAndRecord(`w5ops${tag}`, '1.0.0', 8);

    expect(run.res.status, `stage refused: ${JSON.stringify(run.res.body).slice(0, 300)}`).toBe(200);

    // --- CONTROLS, first and in this order, so the negatives below are about a
    // route that really staged. On the whole-buffering shape all of these were
    // ALSO correct, which is exactly why they cannot carry the proof.
    expect(run.res.body.sha256, 'the streamed digest does not match the uploaded file').toBe(run.digest);
    expect(Number(run.res.body.sizeBytes), 'the streamed size does not match the uploaded file').toBe(run.total);
    const dest = path.join(packagesDir(), `${run.res.body.app}-${run.res.body.version}.exe`);
    staged.push(path.basename(dest));
    expect(fs.existsSync(dest), `nothing was staged at ${dest}`).toBe(true);
    expect(fs.statSync(dest).size, 'the staged artifact is not the size that was uploaded').toBe(run.total);
    expect(crypto.createHash('sha256').update(fs.readFileSync(dest)).digest('hex'), 'the staged bytes differ from the uploaded bytes').toBe(run.digest);
    // `packages-meta.json` is the record the digest pass exists to serve, so it is
    // the observable that this pass produced something. It carries
    // app+version+file and NOT a digest - asserting one would be asserting a field
    // the route never wrote.
    const meta = JSON.parse(fs.readFileSync(path.join(packagesDir(), 'packages-meta.json'), 'utf8'));
    expect(meta.apps?.[run.res.body.app]?.file, 'packages-meta.json names no staged file').toContain('.exe');

    // --- POSITIVE CONTROL FOR THE INSTRUMENT, in the same test. `copyFileSync` is
    // the route's own staging call and the file it names is the destination in the
    // mirror, so observing it proves this `vi.mock` really does reach the route's
    // module-scope `import fs from 'node:fs'`. Without this, "no whole-file read"
    // would be satisfied just as well by an instrument that sees nothing at all -
    // which is the exact failure the campaign's `fs`-spy warning describes, and the
    // reason this control is not optional.
    // Matched on the multer TEMP DIRECTORY, which is the `copyFileSync` SOURCE -
    // `copyFileSync(src, dest)` and this recorder keeps `args[0]`, which is the
    // staging temp file. (Matching on the mirror's packages directory observed
    // nothing and read as a dead instrument; the source path is the reliable half,
    // and the staged file's existence is asserted above regardless.)
    const copies = run.calls.filter((c) => c.name === 'copyFileSync' && c.path.includes(`${path.sep}vmr-stage${path.sep}`));
    expect(
      copies.length,
      `the fs instrument observed no copyFileSync for the staged file, so it cannot be trusted to observe a readFileSync either: ${JSON.stringify(run.calls.slice(0, 40))}`,
    ).toBeGreaterThan(0);

    // --- THE DEFECT, asserted after the controls so a failure names it. The route
    // must not read the multer temp file whole. On the pre-fix shape this is a
    // single `readFileSync` of the 8 MiB upload.
    const whole = wholeFileReadsOnUpload(run.calls);
    expect(
      whole.length,
      `the ${(run.total / 1048576).toFixed(0)} MiB upload was read whole by the route: ${JSON.stringify(whole)}`,
    ).toBe(0);

    // --- AND THE POSITIVE HALF OF THE CLAIM, because "did not call
    // readFileSync" is also satisfied by a route that never looked at the file.
    //
    // THE INSTRUMENT MOVED, AND THE CLAIM DID NOT. This half used to require `openSync`
    // plus more than 16 `readSync` calls, which was the right way to observe the SYNCHRONOUS
    // windowed loop that lived in this module. That loop is gone: the digest is now the shared
    // async `lib/file-digest.ts`, which walks the file with `createReadStream`, so neither
    // `openSync` nor `readSync` is called at all and the old instrument reports "the route never
    // opened the uploaded file" for a route that digested it correctly.
    //
    // A test that fails because the implementation stopped matching it is a STALE test, not a
    // regression, and the discipline is to re-point it at the claim rather than at the mechanism
    // the mechanism happens to use now. The claim is unchanged and still exactly BE-026's: the
    // upload is read in bounded windows rather than whole.
    const streamed = run.calls.filter(
      (c) => c.name === 'createReadStream' && String(c.path).includes(`${path.sep}vmr-stage${path.sep}`),
    );
    expect(
      streamed.length,
      `the route never opened the uploaded file for streaming: ${JSON.stringify(run.calls.slice(0, 40))}`,
    ).toBeGreaterThan(0);
    // The windowed read is what `createReadStream` gives us, so there is no per-window syscall
    // left to count. The positive control that the digest is REAL is the assertion above it, which
    // compares the route's recorded digest against an independently computed sha256 of the staged
    // bytes - a route that opened the file and hashed nothing could not pass that.
  }, 180000);
});

// ===========================================================================
// SITE 2: the resolver digests a mirror candidate as a STREAM
// ===========================================================================

/**
 * A fetch stub that makes the WHOLE-BODY accessor unusable.
 *
 * `arrayBuffer` throws. That is the instrument: on the pre-fix resolver
 * (`await res.arrayBuffer()`) this stub makes the resolve FAIL, so a green run
 * is impossible while the whole-buffering shape is in place. It is strictly
 * stronger than counting calls, because it also fails when the code buffers
 * through some other path.
 *
 * `pulls` counts chunks handed out, which is the positive control: a resolver
 * that never read the body at all would also avoid `arrayBuffer`, so the test
 * asserts the stream really was drained.
 */
function streamingFetchStub(body: Buffer, opts?: { declaredLength?: number | null; capBytes?: number }) {
  // `pulls` counts chunks the stream produced, and it is NOT a claim about
  // consumption: a `ReadableStream` eagerly calls `pull` once to fill its queue
  // the moment it is constructed, so `pulls` is 1 even when nothing ever reads
  // it. `readers` is the claim that matters - the resolver touching the body at
  // all is `body.getReader()`, and that is what a header short-circuit must
  // avoid.
  const state = { pulls: 0, readers: 0, wholeBodyCalls: 0, maxChunk: 0, cancelled: false };
  const CH = 256 * 1024;
  const fetchImpl: FetchImpl = async () => {
    let i = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (i >= body.length) { controller.close(); return; }
        const end = Math.min(i + CH, body.length);
        const chunk = new Uint8Array(body.subarray(i, end));
        i = end;
        state.pulls++;
        if (chunk.length > state.maxChunk) state.maxChunk = chunk.length;
        controller.enqueue(chunk);
      },
      cancel() { state.cancelled = true; },
    });
    const counted = {
      getReader(...args: any[]) { state.readers++; return (stream as any).getReader(...args); },
    } as unknown as ReadableStream<Uint8Array>;
    return {
      ok: true,
      status: 200,
      headers: {
        get: (n: string) => {
          if (String(n).toLowerCase() !== 'content-length') return null;
          // `declaredLength: null` models a chunked upstream that says nothing,
          // which is the case the content-length check cannot catch.
          return opts?.declaredLength == null ? null : String(opts.declaredLength);
        },
      },
      body: counted,
      arrayBuffer: async () => { state.wholeBodyCalls++; throw new Error('WHOLE-BODY READ: the resolver buffered the artifact'); },
    } as any;
  };
  return { fetchImpl, state };
}

describe('BE-026 site 2: resolveOfflinePkg digests a mirror candidate without buffering it', () => {
  it('returns the correct digest and size for a 4 MiB artifact, reading the body as a stream', async () => {
    const body = crypto.randomBytes(4 * 1024 * 1024);
    const digest = crypto.createHash('sha256').update(body).digest('hex');
    // No content-length declared: the honest shape for a chunked upstream and
    // the one that proves nothing here depends on the header.
    const { fetchImpl, state } = streamingFetchStub(body, { declaredLength: null });

    const r = await resolveOfflinePkg({ pkg: 'openssl', targetVersion: '1.2.3', distro: 'ubuntu', arch: 'x64' }, { fetchImpl });
    expect(r.ok, `resolve refused: ${JSON.stringify(r).slice(0, 300)}`).toBe(true);
    if (r.ok !== true) return;
    expect(r.sha256, 'the streamed digest does not match the artifact').toBe(digest);
    expect(Number(r.size), 'the streamed size does not match the artifact').toBe(body.length);
    expect(r.url).toContain('/pool/');

    // CONTROLS, same test. Without these the assertions above could be
    // satisfied by a resolver that answered from `content-length` alone.
    expect(state.wholeBodyCalls, 'the resolver fell back to a whole-body read').toBe(0);
    expect(state.pulls, 'the body was never pulled, so the digest did not come from the stream').toBeGreaterThanOrEqual(2);
  });

  it('a body that crosses the cap MID-STREAM is cancelled, and the refusal says how far it got', async () => {
    // 4 MiB against a 1 MiB cap, with no declared length, so the content-length
    // check cannot decide it. The pre-fix shape would have buffered all 4 MiB
    // and only then compared - which is the absence this row is about.
    const body = crypto.randomBytes(4 * 1024 * 1024);
    const cap = 1024 * 1024;
    const { fetchImpl, state } = streamingFetchStub(body, { declaredLength: null });

    const r = await resolveOfflinePkg({ pkg: 'openssl', targetVersion: '1.2.3', distro: 'ubuntu', arch: 'x64' }, { fetchImpl, maxBytes: cap });

    // THE DEFECT, asserted first: the refusal names a MID-STREAM abort, not a
    // post-hoc size comparison. On the whole-buffering shape the stub's
    // `arrayBuffer` throws, this candidate is skipped, and the loop falls
    // through to an UNREACHABLE-mirror answer - so the failure names the defect.
    expect(r.ok, 'an oversize artifact was accepted').toBe(false);
    if (r.ok !== false) return;
    expect(r.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(String(r.reason), 'the refusal does not report a mid-stream abort').toMatch(/mid-stream|exceeded/i);
    // A cap nobody reports hitting is the same defect one level down: the
    // overshoot is stated, in bytes, with the cap it crossed.
    expect(String(r.reason), 'the refusal does not report how many bytes it read').toMatch(/\d+ bytes/);
    expect(String(r.reason), 'the refusal does not name the cap').toContain(String(cap));

    // CONTROLS. The stream really was read and then stopped: it was pulled at
    // least twice (so the resolver was streaming, not skipping the body), the
    // whole-body accessor was never used, and the transfer was CANCELLED - a
    // cap that reads the entire 4 MiB and only then compares has bounded nothing
    // on the wire.
    expect(state.wholeBodyCalls, 'the resolver fell back to a whole-body read').toBe(0);
    expect(state.pulls, 'the body was never pulled, so the cap was not enforced mid-stream').toBeGreaterThanOrEqual(2);
    expect(state.pulls * 256 * 1024, 'the resolver drained the WHOLE body, so the cap was post-hoc').toBeLessThan(body.length);
    expect(state.cancelled, 'the transfer was not cancelled at the cap, so the whole body was still fetched').toBe(true);
  });

  it('a declared oversize length is refused by the header check, and the fallback arm still works for a bodyless stub', async () => {
    // Arm 1: the header check. Unchanged behaviour, pinned so the streaming
    // work above did not quietly remove it.
    const oversize = crypto.randomBytes(1024);
    const declared = await streamingFetchStub(oversize, { declaredLength: 5 * 1024 * 1024 });
    const r1 = await resolveOfflinePkg({ pkg: 'openssl', targetVersion: '1.2.3', distro: 'ubuntu', arch: 'x64' }, { fetchImpl: declared.fetchImpl, maxBytes: 1024 });
    expect(r1.ok, 'a declared oversize artifact was accepted').toBe(false);
    if (r1.ok === false) {
      expect(r1.code).toBe('UPSTREAM_UNAVAILABLE');
      expect(String(r1.reason)).toContain(String(5 * 1024 * 1024));
    }
    // The header path must not have TOUCHED the body at all. `readers`, not
    // `pulls`: a ReadableStream calls `pull` eagerly on construction, so `pulls`
    // is 1 here even for a resolver that never reads a byte, and asserting on it
    // would be a claim that cannot fail.
    expect(declared.state.readers, 'the header refusal acquired a body reader anyway').toBe(0);
    expect(declared.state.wholeBodyCalls, 'the header refusal fell through to a whole-body read').toBe(0);

    // Arm 2: POSITIVE CONTROL for the instrument. A stub with NO `body` falls
    // back to `arrayBuffer`, and that fallback is a real (if post-hoc) cap. This
    // is what proves the throws-on-arrayBuffer stub above is a live instrument
    // rather than something any resolver would pass by accident - here the very
    // same accessor is the ONLY way to get a digest and it works.
    const small = Buffer.from('be026-w5ops-fallback-arm-payload');
    const fallbackDigest = crypto.createHash('sha256').update(small).digest('hex');
    let called = 0;
    const bodyless: FetchImpl = async () => ({
      ok: true,
      status: 200,
      headers: { get: (n: string) => (String(n).toLowerCase() === 'content-length' ? String(small.length) : null) },
      arrayBuffer: async () => { called++; return new Uint8Array(small); },
    } as any);
    const r2 = await resolveOfflinePkg({ pkg: 'openssl', targetVersion: '1.2.3', distro: 'ubuntu', arch: 'x64' }, { fetchImpl: bodyless });
    expect(r2.ok, `the bodyless fallback arm failed: ${JSON.stringify(r2).slice(0, 200)}`).toBe(true);
    if (r2.ok === true) {
      expect(r2.sha256).toBe(fallbackDigest);
      expect(Number(r2.size)).toBe(small.length);
    }
    expect(called, 'the fallback arm never called arrayBuffer, so arm 1 proved nothing').toBe(1);
  });
});
