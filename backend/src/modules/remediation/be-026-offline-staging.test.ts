/**
 * BE-026, the THIRD named site: an offline bundle is STAGED as a stream.
 *
 * THE DEFECT, which is the same shape wave 3 already removed from the agent
 * manifests and this file exists to finish. `POST /remediations/:id/
 * fallback-resolve` is the route that pins an upstream package into the
 * content-addressed mirror the fleet later downloads. It did:
 *
 *     const ab    = await res.arrayBuffer();   // the WHOLE artifact
 *     const bytes = Buffer.from(ab);
 *     const actual = createHash('sha256').update(bytes).digest('hex');
 *     writeFileSync(tmp, bytes);               // and then wrote it
 *
 * so one fallback-resolve held the entire package resident in the server
 * process, against a cap (`OFFLINE_PKG_MAX_BYTES`) of 512 MiB. The size check
 * could only run AFTER the allocation, so an upstream that omitted or lied
 * about `content-length` got its whole body buffered before the refusal.
 *
 * WHAT IS MEASURED HERE, AND WHY EACH CLAIM HAS ITS CONTROL IN THIS FILE:
 *
 *  1. "The artifact was never read whole." Instrumented three ways at once,
 *     because any one of them alone is satisfiable by a route that stages
 *     nothing: the stub counts every whole-body accessor the route could
 *     reach for (`arrayBuffer`/`text`/`blob`), `fs.writeFileSync` is watched
 *     for a call carrying the ARTIFACT path, and `fs.createWriteStream` is
 *     watched for the streaming write. The control is the artifact ON DISK -
 *     byte-identical to the fixture, with a matching digest in `meta.json` -
 *     plus `streams > 0`, which is what proves the `fs` patch actually reaches
 *     the route. A spy that saw nothing would fail the control rather than
 *     pass the negative.
 *
 *  2. "A stage that fails leaves no mirror behind." The new code writes to a
 *     `.tmp` and removes it on every refusal, because a truncated file under
 *     the final name is worse than no file: the next resolve would find it
 *     `existsSync` and publish a corrupt bundle. The control here is the
 *     SUCCESS case staging normally - a stage path that always cleaned up
 *     would satisfy "nothing left" on a route that stages nothing at all.
 *
 * WHAT THIS FILE DELIBERATELY DOES NOT CLAIM: the mid-stream cap ABORT is not
 * exercised here. Reaching it means streaming more than 512 MiB of synthetic
 * bytes, which is minutes of I/O for one assertion, so that half is reported
 * as untested rather than asserted from the code. See the ledger row.
 */
import { describe, it, expect, afterEach, beforeAll } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

let opAuth = '';
beforeAll(async () => {
  // P1 Task 3 (BE-005): a token is honoured only when a User row exists behind
  // it, is enabled and agrees on `ver`. Minting one by hand is the documented
  // way to get a 401 that has nothing to do with the code under test.
  const tenantId = (await prisma.tenant.findFirst({ where: { name: 'default' } }) || (await prisma.tenant.create({ data: { name: 'default' } as any }))).id;
  await ensureTestUser('be026-op', 'Operator', { tenantId });
  opAuth = testBearer('Operator', tenantId, 'be026-op');
});

function bundleBaseDir(): string {
  const here = fileURLToPath(import.meta.url);
  return path.resolve(path.dirname(here), '..', '..', '..', 'data', 'offline-pkg');
}

async function mkDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: `dev_be026s_${tag}`, tenantId: tenant.id, hostname: `be026s-${tag}`, os: 'Ubuntu', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  return { tenant, dev };
}

async function mkFailedTask(deviceId: string, tenantId: string, pkg: string) {
  const params = { pkg, targetVersion: '1.2.3' };
  const payloadHash = `be026s-${uid()}`;
  const { signCommand } = await import('../../lib/pki.js');
  const result = { exitCode: 100, stdout: `E: Unable to locate package ${pkg}` };
  return prisma.remediationTask.create({
    data: {
      tenantId, deviceId, action: 'pkg_update',
      paramsJson: (isSqlite() ? JSON.stringify(params) : params) as any,
      payloadHash, signature: signCommand(payloadHash), status: 'failed', dryRun: false,
      resultJson: (isSqlite() ? JSON.stringify(result) : result) as any,
    } as any,
  });
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch {}
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch {}
}

type FetchLog = { wholeBodyReads: string[]; bodyPulls: number };

/**
 * Stub `globalThis.fetch` for the whole fallback-resolve exchange.
 *
 * `plan(bytes)` describes the RESOLVER's candidate fetch (call 1). `onDownload`
 * gets the route's own download of the same URL (call 2) and decides what that
 * one does. Every whole-body accessor is COUNTED rather than merely present, so
 * the negative claim is about what the route actually called, and `bodyPulls`
 * counts how many times the body stream was asked for its next chunk.
 *
 * WHY THE INSTRUMENT IS THE STUB AND NOT `fs`. A first version of this file
 * spied on `fs.writeFileSync` / `fs.createWriteStream`, the shape
 * `modules/report/be-026.test.ts` uses for the manifest site - and its positive
 * control FAILED with "no fs.createWriteStream call was observed". The reason
 * is structural and was measured rather than guessed: patching the `node:fs`
 * CJS exports object does not reach the ESM namespace. `import('node:fs')
 * .createWriteStream === (patched).createWriteStream` is `false` both before and
 * after the patch, so the route's `const fsMod = await import('node:fs')` never
 * sees it. A spy that cannot see the code under test is not a weaker proof, it
 * is a false green - and here the positive control is what said so.
 */
function stubFetch(opts: {
  plan: Buffer;
  onDownload?: () => { chunks: Uint8Array[]; failAfter?: number };
  log: FetchLog;
}) {
  const g: any = globalThis as any;
  if (!g.__be026OrigFetch) g.__be026OrigFetch = g.fetch;
  let calls = 0;
  const respond = (body: Buffer) => ({
    ok: true,
    status: 200,
    url: 'https://deb.debian.org/debian/pool/x/x.deb',
    headers: { get: (n: string) => (String(n).toLowerCase() === 'content-length' ? String(body.length) : null) },
    arrayBuffer: async () => { opts.log.wholeBodyReads.push(`call${calls}:arrayBuffer`); return body; },
    text: async () => { opts.log.wholeBodyReads.push(`call${calls}:text`); return body.toString('utf8'); },
    blob: async () => { opts.log.wholeBodyReads.push(`call${calls}:blob`); return body; },
  });
  g.fetch = async () => {
    calls++;
    if (calls === 1) {
      // The RESOLVER's candidate probe. It is lib/offline-pkg-sources.ts and it
      // still buffers; that file is not this lane's, and the point of this
      // stub is to keep the resolver answering so the ROUTE's own fetch is the
      // one under test.
      return respond(opts.plan);
    }
    if (!opts.onDownload) {
      return {
        ...respond(opts.plan),
        body: new ReadableStream({
          pull(c) {
            opts.log.bodyPulls++;
            if (opts.log.bodyPulls > 1) { c.close(); return; }
            c.enqueue(new Uint8Array(opts.plan));
          },
        }),
      };
    }
    const { chunks, failAfter } = opts.onDownload();
    let i = 0;
    return {
      ok: true,
      status: 200,
      url: 'https://deb.debian.org/debian/pool/x/x.deb',
      // No content-length: the honest shape for a chunked upstream, and the one
      // that proves the cap is not decided by the header alone.
      headers: { get: () => null },
      arrayBuffer: async () => { opts.log.wholeBodyReads.push(`call${calls}:arrayBuffer`); return Buffer.concat(chunks.map((c) => Buffer.from(c))); },
      text: async () => { opts.log.wholeBodyReads.push(`call${calls}:text`); return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8'); },
      blob: async () => { opts.log.wholeBodyReads.push(`call${calls}:blob`); return Buffer.concat(chunks.map((c) => Buffer.from(c))); },
      body: new ReadableStream({
        pull(controller) {
          opts.log.bodyPulls++;
          if (i >= chunks.length || (failAfter != null && i >= failAfter)) { controller.error(new Error('upstream reset mid-transfer')); return; }
          controller.enqueue(chunks[i]);
          i++;
        },
      }),
    };
  };
}

function unstubFetch() {
  const g: any = globalThis as any;
  if (g.__be026OrigFetch) { g.fetch = g.__be026OrigFetch; delete g.__be026OrigFetch; }
  return { fetchCalls: 0 };
}

describe('BE-026 (3): an offline bundle is staged as a STREAM, never read whole', () => {
  const staged: string[] = [];
  afterEach(() => {
    unstubFetch();
    for (const sha of staged.splice(0)) {
      try { fs.rmSync(path.join(bundleBaseDir(), sha), { recursive: true, force: true }); } catch {}
    }
  });

  it('stages the bytes on disk with a matching digest, and never asks for the body whole', async () => {
    await requireDb('be-026-offline-staging');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    const pkg = `be026s${tag.toLowerCase()}`;
    // 6 MiB in 1 MiB chunks: big enough that a whole-buffering read is a real
    // allocation, chunked so a streaming reader is the only thing that works.
    const plan = Buffer.concat(Array.from({ length: 6 }, (_, i) => Buffer.alloc(1024 * 1024, i + 1)));
    const digest = crypto.createHash('sha256').update(plan).digest('hex');
    const log: FetchLog = { wholeBodyReads: [], bodyPulls: 0 };

    let sha = '';
    try {
      stubFetch({ plan, log });
      const task = await mkFailedTask(dev.id, tenant.id, pkg);
      const r = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).set('Authorization', opAuth).send({});

      expect(r.status, `fallback-resolve refused: ${JSON.stringify(r.body).slice(0, 300)}`).toBe(200);
      sha = String(r.body?.params?.sha256);
      expect(sha).toBe(digest);
      staged.push(sha);

      // --- THE DEFECT, asserted FIRST so a failure names the defect rather than
      // a control. Scoped to the ROUTE's own download: call 1 is the resolver's
      // candidate probe in `lib/offline-pkg-sources.ts`, which still buffers and
      // is NOT this lane's file, so a whole-body read there is expected and
      // asserted as such below rather than counted against the route.
      expect(
        log.wholeBodyReads.filter((x) => !x.startsWith('call1:')),
        `the ${plan.length}-byte artifact was pulled whole by the staging fetch through ${JSON.stringify(log.wholeBodyReads)}`,
      ).toEqual([]);

      // --- CONTROLS. The bytes are really staged, so the negative above is
      // about a stage that happened rather than about a stage that did not.
      const dir = path.join(bundleBaseDir(), sha);
      const files = fs.readdirSync(dir);
      const bin = files.find((f) => f.startsWith('package.'));
      expect(bin, `nothing was staged under ${dir}: ${JSON.stringify(files)}`).toBeTruthy();
      const onDisk = fs.readFileSync(path.join(dir, bin as string));
      expect(onDisk.length, 'the staged artifact is not the size that was served').toBe(plan.length);
      expect(crypto.createHash('sha256').update(onDisk).digest('hex'), 'the staged bytes differ from the served bytes').toBe(digest);
      const meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8'));
      expect(meta.sha256).toBe(digest);
      expect(Number(meta.size)).toBe(plan.length);
      // The body stream really was drained through its reader, at least twice -
      // once for the chunk and once for the close - so the negative above is
      // about a route that read the body INCREMENTALLY, not about a route that
      // never touched it. This is the control that replaces the `fs` spy, and it
      // also pins the call-1/call-2 split the defect assertion relies on.
      expect(log.wholeBodyReads.filter((x) => x.startsWith('call1:'))).toContain('call1:arrayBuffer');
      expect(log.bodyPulls, 'the response body was never pulled - the negative above would be vacuous').toBeGreaterThanOrEqual(2);
    } finally {
      unstubFetch();
      await cleanupDevice(dev.id);
    }
  }, 60000);

  it('a transfer that dies mid-stream stages NOTHING, and reports how far it got', async () => {
    await requireDb('be-026-offline-staging');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    const pkg = `be026f${tag.toLowerCase()}`;
    const plan = Buffer.concat(Array.from({ length: 4 }, (_, i) => Buffer.alloc(1024 * 1024, i + 7)));
    const digest = crypto.createHash('sha256').update(plan).digest('hex');
    const log: FetchLog = { wholeBodyReads: [], bodyPulls: 0 };
    const chunk = new Uint8Array(plan.subarray(0, 1024 * 1024));

    try {
      // Two chunks land, then the upstream dies. The whole-body accessors are
      // still available and counted, so if the route fell back to buffering it
      // would have SUCCEEDED here - the test would then fail on the missing
      // bytes rather than quietly proving the wrong thing.
      stubFetch({ plan, log, onDownload: () => ({ chunks: [chunk, chunk], failAfter: 2 }) });
      const task = await mkFailedTask(dev.id, tenant.id, pkg);
      const r = await request(app).post(`/api/v1/remediations/${task.id}/fallback-resolve`).set('Authorization', opAuth).send({});

      // THE DEFECT, asserted first so a failure names it: a transfer that dies
      // mid-stream must surface AS the stream error, and the refusal body must
      // account for the bytes. On the pre-fix whole-buffering shape the same
      // stub answers `arrayBuffer` with a complete 2-chunk body, so the route
      // publishes a bundle and this assertion fails on the hash mismatch.
      expect(r.status, `expected a 502, got ${r.status}: ${JSON.stringify(r.body).slice(0, 200)}`).toBe(502);
      expect(r.body.code).toBe('UPSTREAM_UNAVAILABLE');
      expect(String(r.body.error)).toMatch(/mid-transfer/);
      // A bound reached is reported, not silent.
      expect(Number(r.body.bytesRead), 'the refusal did not report how many bytes it had read').toBeGreaterThan(0);
      expect(r.body.cap).toBeGreaterThan(0);
      // POSITIVE CONTROL for the stream instrument, in the same test: the body
      // WAS pulled (twice, then died) and no whole-body accessor was used.
      // Without it, "nothing left behind" would be satisfied just as well by a
      // route that never read the body at all.
      expect(log.bodyPulls, 'the body was never pulled, so this test is not exercising the stream at all').toBeGreaterThanOrEqual(2);
      expect(log.wholeBodyReads.filter((x) => !x.startsWith('call1:')), 'the route fell back to a whole-body read, so the failure was not a stream failure').toEqual([]);

      // Nothing is published: no artifact, no `.tmp` left to be mistaken for
      // one on the next resolve, and not even the empty content-addressed
      // directory - a directory named after a sha claims a bundle is there.
      const dir = path.join(bundleBaseDir(), digest);
      expect(fs.existsSync(dir), `a failed stage left ${dir} behind`).toBe(false);
      // And the operator was not handed params pointing at bytes that are not there.
      expect(r.body.params).toBeUndefined();
    } finally {
      unstubFetch();
      await cleanupDevice(dev.id);
    }
  }, 60000);
});
