/**
 * Durable asynchronous KB fetch (P2 Task 4 / BE-034).
 *
 * The defect: `POST /api/v1/lifecycle/kb-fetch/:kb` is documented as a 202
 * submission, but the handler `await`ed `startFetchJob()` — the full download,
 * Authenticode verify and catalog write — and only then answered. A 1.5 GB MSU
 * therefore held a request handler (and any proxy in front of it) for the whole
 * transfer, and there was no job identity to poll: status lived in a
 * process-local Map, so a restart or a second process could not see it.
 *
 * These tests stand up a real `node:http` server in front of the REAL
 * downloader (`__setAllowlistForTests` is the vitest-guarded egress hatch the
 * msu-fetch integration suite already uses) and PARK its response: the transfer
 * is genuinely held open, so "the 202 came back before the download finished"
 * is a measured fact about a real in-flight download and not a stub. The
 * fixture bytes come from the provisioned MSU mirror published through the
 * VMR_TEST_MSU_ROOT seam (lib/msu-store.ts); agent/dist is never read here.
 *
 * Each test mints its own principal: authRequired spends 100 points/min per
 * user id, and a polling loop would otherwise 429 itself.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import request from 'supertest';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';

// --- the MSU store mirror ---------------------------------------------------
// Read AFTER the global setup has published the seam; stage one here only for a
// single-file run, so this file is self-sufficient. src/main.js and the msu
// libs resolve the store per call, so the dynamic imports below are what keeps
// the mirror in play for the whole run.
if (!process.env.VMR_TEST_MSU_ROOT) {
  const { stageMsuFixtures } = await import('../../../tests/provision-isolated-db.mjs');
  process.env.VMR_TEST_MSU_ROOT = stageMsuFixtures({ log: (m: string) => console.log(m) }).dir;
}

const { app } = await import('../../main.js');
const { __setAllowlistForTests } = await import('../../lib/msu-egress.js');
const { msuDir } = await import('../../lib/msu-store.js');
const { loadMsuCatalog, saveMsuCatalogAtomic } = await import('../../modules/agent/routes.js');
const { forgetMsuJob, loadMsuJobStore } = await import('../../lib/msu-job.js');
const { prisma } = await import('../../lib/prisma.js');

// Genuine Microsoft-signed bytes, pinned by the provisioned catalog. The small
// fixture keeps the slow-stream test short while still exercising the real
// sha256 + Authenticode path.
const CATALOG = loadMsuCatalog();
const FIXTURE = CATALOG['4577586'];
if (!FIXTURE) throw new Error('KB4577586 is not in the provisioned MSU mirror catalog — the provisioner must stage it first');
// This file drives REAL downloads into REAL files, so assert in the file itself
// that the bytes it writes land in the provisioned per-run mirror and never in
// the operator's agent/dist. (The suite-wide guard in
// tests/agent-dist-guard.mjs content-hashes agent/dist around every run; this is
// the local, per-file half of that promise.)
{
  const realDist = path.resolve(fileURLToPath(new URL('../../../../agent/dist', import.meta.url)));
  if (path.resolve(process.env.VMR_TEST_MSU_ROOT!) === realDist) {
    throw new Error(`VMR_TEST_MSU_ROOT points at the operator-owned agent/dist (${realDist}) — refusing to run`);
  }
  if (!path.resolve(msuDir()).startsWith(path.resolve(process.env.VMR_TEST_MSU_ROOT!))) {
    throw new Error('msuDir() escaped the VMR_TEST_MSU_ROOT mirror');
  }
}
const FIXTURE_PATH = path.join(msuDir(), FIXTURE.file);
const FIXTURE_BYTES = fs.readFileSync(FIXTURE_PATH);
const FIXTURE_SIZE = FIXTURE_BYTES.length;

// KBs unique to this file (89992xx), absent from the provisioned catalog.
const KB_HELD = '8999201';
const KB_DIE = '8999202';
const KB_SLOW = '8999203';
const KB_S1 = '8999204';
const KB_S2 = '8999205';
const KB_S3 = '8999206';
const KB_DISC = '8999207';
const MY_KBS = [KB_HELD, KB_DIE, KB_SLOW, KB_S1, KB_S2, KB_S3, KB_DISC];

// How long the fixture server withholds its headers. The 202 has to beat this.
const HOLD_MS = 3000;
// Safety valve: if the code under test blocks the request, the parked response
// is released so the RED run fails on an assertion instead of hanging.
const SAFETY_MS = 20_000;
// The 202 budget. Comfortably under HOLD_MS, generous for a loaded lane.
const ACCEPT_BUDGET_MS = 1500;

let HAS_VERIFIER = false;
try { execFileSync('osslsigncode', ['--version'], { stdio: 'ignore' }); HAS_VERIFIER = true; } catch { HAS_VERIFIER = false; }

// --- fixture CDN that can be parked ---------------------------------------

interface Parked { res: http.ServerResponse; kind: string; released: boolean }
const parked: Parked[] = [];
let base = '';
let cdn: http.Server | null = null;
let live: http.Server | null = null;
let livePort = 0;

function respond(h: Parked, mode: 'gone' | 'die' | 'slow'): void {
  if (mode === 'gone') { h.res.writeHead(404); h.res.end(); return; }
  if (mode === 'die') {
    // 200 + a truthful Content-Length, then a truncated body: the downloader
    // has already opened its .part file, so this is the leak-bearing failure.
    h.res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(FIXTURE_SIZE) });
    h.res.write(FIXTURE_BYTES.subarray(0, 32768));
    setTimeout(() => h.res.destroy(), 25);
    return;
  }
  h.res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(FIXTURE_SIZE) });
  const chunks = 24;
  const size = Math.ceil(FIXTURE_BYTES.length / chunks);
  let i = 0;
  const tick = (): void => {
    if (i >= chunks) { h.res.end(); return; }
    h.res.write(FIXTURE_BYTES.subarray(i * size, Math.min((i + 1) * size, FIXTURE_BYTES.length)));
    i += 1;
    setTimeout(tick, 40);
  };
  setTimeout(tick, 40);
}

function release(kind: string, mode: 'gone' | 'die' | 'slow'): number {
  let n = 0;
  for (let i = parked.length - 1; i >= 0; i -= 1) {
    const h = parked[i];
    if (h.kind !== kind || h.released) continue;
    h.released = true;
    parked.splice(i, 1);
    respond(h, mode);
    n += 1;
  }
  return n;
}

function releaseAll(mode: 'gone' | 'die' | 'slow'): void {
  for (const h of [...parked]) { h.released = true; respond(h, mode); }
  parked.length = 0;
}

/**
 * The POST returns before the downloader's request has even reached the fixture
 * CDN (it is admitted by the queue, then fetched on the next tick), so a test
 * that releases "right after the 202" would release nothing. Wait for the
 * transfer to actually be in flight before letting go of it.
 */
async function waitParked(kind: string, count = 1, timeoutMs = 20_000): Promise<void> {
  const started = Date.now();
  for (;;) {
    if (parked.filter((h) => h.kind === kind && !h.released).length >= count) return;
    if (Date.now() - started > timeoutMs) throw new Error(`fixture CDN never received ${count} request(s) for ${kind}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}

/** Release only once the transfer is provably in flight, so the release cannot
 * race ahead of the downloader's request and leave it parked forever. */
async function releaseAfterArrival(kind: string, mode: 'gone' | 'die' | 'slow', count = 1): Promise<number> {
  await waitParked(kind, count);
  return release(kind, mode);
}

/**
 * Drain every outstanding job, reading the DURABLE store rather than the HTTP
 * API. Two reasons: it costs no rate-limiter points (authRequired spends
 * 100/min per principal and a polling suite can 429 itself), and a job that
 * outlives its test must be a hard failure, not a slot silently held against
 * the next file in the run.
 */
async function drainStoreJobs(timeoutMs = 30_000): Promise<void> {
  const started = Date.now();
  for (;;) {
    const active = Object.values(loadMsuJobStore()).filter((j) => j.status === 'queued' || j.status === 'downloading' || j.status === 'verifying');
    if (!active.length) return;
    releaseAll('gone');
    if (Date.now() - started > timeoutMs) {
      throw new Error(`MSU jobs still active after drain: ${active.map((j) => `KB${j.kb}:${j.status}`).join(', ')}`);
    }
    await new Promise((r) => setTimeout(r, 100));
  }
}

let safety: NodeJS.Timeout | null = null;

// --- request helpers --------------------------------------------------------

function authFor(sub: string): string {
  return testBearer('Operator', undefined, sub);
}

async function postKbFetch(kb: string, sub: string, body: Record<string, unknown>) {
  return request(app).post(`/api/v1/lifecycle/kb-fetch/${kb}`).set('Authorization', authFor(sub)).send(body);
}
async function getJobByKb(kb: string, sub: string) {
  return request(app).get(`/api/v1/lifecycle/kb-fetch/${kb}`).set('Authorization', authFor(sub));
}
async function getJobById(jobId: string, sub: string) {
  return request(app).get(`/api/v1/lifecycle/kb-fetch/job/${jobId}`).set('Authorization', authFor(sub));
}
type JobView = {
  status: string; kb?: string; jobId?: string; accepted?: boolean;
  error?: string | null; errorCode?: string | null; partFile?: string | null;
  percent?: number | null; bytes?: number; file?: string | null; sha256?: string | null;
  startedAt?: string | null; finishedAt?: string | null;
};

/** Poll the durable job view until it is terminal (or the predicate matches). */
async function pollJob(jobId: string, sub: string, ok: (j: JobView) => boolean, timeoutMs = 30_000): Promise<JobView> {
  const started = Date.now();
  let last: JobView = { status: 'unknown' };
  // A hard request cap turns "the fixture never let go" into an honest failure
  // instead of a 429 from authRequired's 100-points-per-user-per-minute
  // bucket, which would report a limiter artifact as a broken feature.
  for (let attempt = 0; attempt < 60; attempt += 1) {
    const r = await getJobById(jobId, sub);
    if (r.status !== 200) throw new Error(`GET /kb-fetch/job/${jobId} answered ${r.status} (body=${JSON.stringify(r.body)})`);
    last = r.body as JobView;
    if (ok(last)) return last;
    if (Date.now() - started > timeoutMs) break;
    await new Promise((r2) => setTimeout(r2, 150));
  }
  throw new Error(`job ${jobId} never satisfied the predicate (last=${JSON.stringify(last)})`);
}
const isTerminal = (j: JobView): boolean => j.status === 'ready' || j.status === 'error';

function scrubKb(kb: string): void {
  const catalog = loadMsuCatalog();
  if (catalog[kb]) { delete catalog[kb]; saveMsuCatalogAtomic(catalog); }
  for (const [jobId, job] of Object.entries(loadMsuJobStore())) {
    if (job.kb === kb) forgetMsuJob(jobId);
  }
  try {
    for (const f of fs.readdirSync(msuDir())) {
      if (f.startsWith(`KB${kb}-`) || f.startsWith(`KB${kb}.`)) { try { fs.unlinkSync(path.join(msuDir(), f)); } catch { /* keep going */ } }
    }
  } catch { /* mirror has no msu dir */ }
}
function msuFilesFor(kb: string): string[] {
  try { return fs.readdirSync(msuDir()).filter((f) => f.startsWith(`KB${kb}-`) || f.startsWith(`KB${kb}.`)); } catch { return []; }
}

/**
 * Wait for the audit event this test's action produces.
 *
 * `since` MUST be the moment the ACTION began, not the moment this poll starts.
 * Both call sites poll only after `pollJob(..., isTerminal)` has already
 * returned, i.e. after the detached job has written its completion event — so a
 * `since` captured here is LATER than the row being waited for, the `createdAt`
 * filter excludes it, and the poll spins out its full timeout. That is not
 * hypothetical: the first version of this fix captured `Date.now()` here and
 * failed exactly those two tests, timing out 15 s apiece.
 *
 * The timeout is deliberately measured from a SEPARATE clock (`pollStart`).
 * Conflating the two is the same bug wearing a different hat: the action may
 * legitimately have taken longer than `timeoutMs` (a 90 s MSU transfer does),
 * and a timeout measured from `since` would then expire on the first
 * iteration, before the poll had looked at all.
 *
 * Why a time bound instead of the pre-test `deleteMany` this replaces: deleting
 * an audit row from the middle of a hash chain is the tamper
 * `GET /api/v1/audit/verify` reports, to every suite that ran afterwards and
 * with no evidence of which one did it. `createdAt: desc` also means the poll
 * returns the NEWEST matching row, so it no longer depends on the natural order
 * `findFirst` happens to see in an accumulating table.
 */
async function waitForAudit(action: string, targetId: string, since: number, timeoutMs = 15_000): Promise<boolean> {
  const pollStart = Date.now();
  for (;;) {
    const row = await prisma.auditEvent.findFirst({
      where: { action, targetId, createdAt: { gte: new Date(since) } },
      orderBy: { createdAt: 'desc' },
    });
    if (row) return true;
    if (Date.now() - pollStart > timeoutMs) return false;
    await new Promise((r) => setTimeout(r, 150));
  }
}

// --- hooks ------------------------------------------------------------------

beforeAll(async () => {
  cdn = http.createServer((req, res) => {
    const url = req.url || '/';
    if (url === '/gone.msu') { res.writeHead(404); res.end(); return; }
    if (url === '/hold.msu' || url === '/die.msu' || url === '/slow.msu') { parked.push({ res, kind: url, released: false }); return; }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => cdn!.listen(0, '127.0.0.1', () => r()));
  base = `http://127.0.0.1:${(cdn!.address() as net.AddressInfo).port}`;
  __setAllowlistForTests(['127.0.0.1']);
  live = http.createServer(app);
  await new Promise<void>((r) => live!.listen(0, '127.0.0.1', () => r()));
  livePort = (live!.address() as net.AddressInfo).port;
  for (const kb of MY_KBS) scrubKb(kb);
});

afterAll(async () => {
  __setAllowlistForTests(null);
  releaseAll('gone');
  await new Promise<void>((r) => live!.close(() => r()));
  await new Promise<void>((r) => cdn!.close(() => r()));
  for (const kb of MY_KBS) scrubKb(kb);
  // BE-055: the audit rows for these KBs STAY. `waitForAudit` is bounded by
  // `since` now, so it no longer needs a pre-test delete to be honest, and a
  // delete here removed rows from the middle of the hash chain.
});

beforeEach(() => {
  safety = setTimeout(() => releaseAll('gone'), SAFETY_MS);
});

afterEach(async () => {
  if (safety) { clearTimeout(safety); safety = null; }
  await drainStoreJobs();
  for (const kb of MY_KBS) scrubKb(kb);
  // BE-055: no audit delete here — see the note in `waitForAudit`. Per-test
  // freshness comes from the poll's `since` bound instead.
});

// --- existing contract (must not regress) -----------------------------------

describe('kb-fetch: pre-existing route contract', () => {
  it('GET unknown KB is idle (Operator)', async () => {
    const res = await getJobByKb('5034123', 'test-operator');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('idle');
  });
  it('POST rejects non-allowlisted downloadUrl with 400', async () => {
    const res = await postKbFetch('5034123', 'test-operator', { downloadUrl: 'https://evil.com/x.msu' });
    expect(res.status).toBe(400);
  });
  it('POST rejects catalog search-page links: only direct .msu files are downloadable', async () => {
    const res = await postKbFetch('5052006', 'test-operator', { downloadUrl: 'https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5052006' });
    expect(res.status).toBe(400);
    expect(String(res.body?.error || '')).toMatch(/direct .msu/i);
  });
  it('Viewer cannot start fetches', async () => {
    const res = await request(app).post('/api/v1/lifecycle/kb-fetch/5034123').set('Authorization', testBearer('Viewer'));
    expect(res.status).toBe(403);
  });
  it('upload accepts a tiny file for verification (413 size gate proven live in Task 8)', async () => {
    const res = await request(app).post('/api/v1/lifecycle/msu-upload')
      .set('Authorization', testBearer('Operator')).attach('msu', Buffer.alloc(10), { filename: 'KB1.msu' });
    expect([201, 400, 422]).toContain(res.status);
  });
});

// --- the fix ----------------------------------------------------------------

describe('durable asynchronous KB fetch', () => {
  it('answers 202 with a durable job identity while the transfer is still held open', { timeout: 60_000 }, async () => {
    const sub = await ensureTestUser('kb-t4-held', 'Operator');
    const started = Date.now();
    const res = await postKbFetch(KB_HELD, sub, { downloadUrl: `${base}/hold.msu` });
    const elapsed = Date.now() - started;
    await waitParked('/hold.msu');

    // The response arrived while the fixture CDN is still withholding headers.
    expect(parked.filter((h) => h.kind === '/hold.msu' && !h.released).length).toBe(1);
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ accepted: true, status: 'queued', kb: KB_HELD });
    expect(typeof res.body.jobId).toBe('string');
    expect(res.body.jobId.length).toBeGreaterThan(8);
    // MEASURED, not asserted-from-a-comment: the handler returned well inside
    // the window the transfer was held for.
    console.log(`[MEASURE] accept latency while a transfer is held open: ${elapsed} ms (hold=${HOLD_MS} ms, budget=${ACCEPT_BUDGET_MS} ms)`);
    expect(elapsed).toBeLessThan(ACCEPT_BUDGET_MS);

    // The accepted snapshot is not a promise of completion: the job is now
    // downloading, and is reachable by its durable id.
    const jobId = String(res.body.jobId);
    const live1 = await pollJob(jobId, sub, (j) => j.status === 'downloading' || j.status === 'verifying');
    expect(['downloading', 'verifying']).toContain(live1.status);

    // Release: the download fails, and the failure is reported truthfully.
    expect(await releaseAfterArrival('/hold.msu', 'gone')).toBe(1);
    const done = await pollJob(jobId, sub, isTerminal);
    expect(done.status).toBe('error');
    expect(String(done.error)).toMatch(/HTTP 404/);
    expect(done.errorCode).toBe('UPSTREAM_HTTP');
    expect(done.finishedAt).toEqual(expect.any(String));
    // The by-KB poll agrees with the by-id poll.
    const byKb = await getJobByKb(KB_HELD, sub);
    expect(byKb.status).toBe(200);
    expect(byKb.body.jobId).toBe(jobId);
    expect(byKb.body.status).toBe('error');
    expect(await waitForAudit('lifecycle.msu_fetch_failed', KB_HELD, started)).toBe(true);
    expect(msuFilesFor(KB_HELD)).toEqual([]); // no .part survived the terminal path
  });

  it('releases the request handler: a 202 does not cost the transfer time', { timeout: 60_000 }, async () => {
    // Explicit budget assertion on its own, so a regression to the awaited
    // promise cannot hide behind the assertions of another test.
    const sub = await ensureTestUser('kb-t4-budget', 'Operator');
    const samples: number[] = [];
    for (const kb of [KB_S1, KB_S2]) {
      const started = Date.now();
      const res = await postKbFetch(kb, sub, { downloadUrl: `${base}/hold.msu` });
      samples.push(Date.now() - started);
      expect(res.status).toBe(202);
    }
    // Two accepted submissions, both far inside HOLD_MS.
    expect(Math.max(...samples)).toBeLessThan(ACCEPT_BUDGET_MS);
    expect(samples[0] + samples[1]).toBeLessThan(HOLD_MS);
    await releaseAfterArrival('/hold.msu', 'gone', 2);
  });

  it('attaches a second POST to the live job instead of queueing a duplicate', { timeout: 60_000 }, async () => {
    const sub = await ensureTestUser('kb-t4-attach', 'Operator');
    const first = await postKbFetch(KB_HELD, sub, { downloadUrl: `${base}/hold.msu` });
    expect(first.status).toBe(202);
    const second = await postKbFetch(KB_HELD, sub, { downloadUrl: `${base}/hold.msu` });
    expect(second.status).toBe(200); // attached, not accepted
    expect(second.body.jobId).toBe(first.body.jobId);
    expect(second.body.accepted).toBe(false);
    // Exactly one transfer was started for the KB.
    await waitParked('/hold.msu');
    expect(parked.filter((h) => h.kind === '/hold.msu' && !h.released).length).toBe(1);
    await releaseAfterArrival('/hold.msu', 'gone');
  });

  it('keeps the job when the initiating client disconnects', { timeout: 60_000 }, async () => {
    const sub = await ensureTestUser('kb-t4-disc', 'Operator');
    const auth = authFor(sub);
    const payload = JSON.stringify({ downloadUrl: `${base}/hold.msu` });
    const accepted = await new Promise<{ status: number; json: any; socket: net.Socket | null }>((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1', port: livePort, path: `/api/v1/lifecycle/kb-fetch/${KB_DISC}`,
        method: 'POST', headers: { Authorization: auth, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
      });
      let raw = '';
      req.on('response', (res) => {
        res.setEncoding('utf8');
        res.on('data', (c: string) => { raw += c; });
        res.on('end', () => resolve({ status: res.statusCode!, json: raw ? JSON.parse(raw) : {}, socket: req.socket }));
      });
      req.on('error', reject);
      req.end(payload);
    });
    expect(accepted.status).toBe(202);
    const jobId = String(accepted.json.jobId);
    // The client hangs up with the accepted snapshot in hand.
    accepted.socket?.destroy();

    // The job outlives the connection that started it.
    await releaseAfterArrival('/hold.msu', 'gone');
    const done = await pollJob(jobId, sub, isTerminal);
    expect(done.status).toBe('error');
    expect(done.errorCode).toBe('UPSTREAM_HTTP');
    expect(await getJobById(jobId, sub).then((r) => r.status)).toBe(200);
  });

  it('holds the third concurrent fetch queued instead of failing it', { timeout: 90_000 }, async () => {
    const sub = await ensureTestUser('kb-t4-cap', 'Operator');
    // Two held transfers take both slots of the process-wide two-fetch pool.
    const s1 = postKbFetch(KB_S1, sub, { downloadUrl: `${base}/hold.msu` });
    const s2 = postKbFetch(KB_S2, sub, { downloadUrl: `${base}/hold.msu` });
    const [r1, r2] = await Promise.all([s1, s2]);
    expect(r1.status).toBe(202);
    expect(r2.status).toBe(202);
    const third = await postKbFetch(KB_S3, sub, { downloadUrl: `${base}/hold.msu` });
    // Pre-fix this was `202 { status: 'error', error: 'fetch pool full (2
    // concurrent) — try again shortly' }`: a durable queue is a different
    // contract from a synchronous refusal.
    expect(third.status).toBe(202);
    expect(third.body).toMatchObject({ accepted: true, status: 'queued' });
    const thirdId = String(third.body.jobId);
    await new Promise((r) => setTimeout(r, 250));
    const stillQueued = await getJobById(thirdId, sub);
    expect(stillQueued.body.status).toBe('queued');
    expect(stillQueued.body.startedAt).toBeNull();

    // Freeing one slot admits it, without a new submission.
    await releaseAfterArrival('/hold.msu', 'gone', 2);
    // Admitted: the job's own transfer reaches the CDN, and is then let go.
    await waitParked('/hold.msu');
    expect(await release('/hold.msu', 'gone')).toBe(1);
    const done = await pollJob(thirdId, sub, isTerminal);
    expect(done.status).toBe('error');
    expect(done.startedAt).toEqual(expect.any(String));
  });

  it('reclaims the .part file of a transfer that dies mid-body', { timeout: 60_000 }, async () => {
    const sub = await ensureTestUser('kb-t4-die', 'Operator');
    const res = await postKbFetch(KB_DIE, sub, { downloadUrl: `${base}/die.msu` });
    expect(res.status).toBe(202);
    const jobId = String(res.body.jobId);
    await waitParked('/die.msu');
    expect(await release('/die.msu', 'die')).toBe(1);
    const done = await pollJob(jobId, sub, isTerminal);
    expect(done.status).toBe('error');
    expect(done.bytes).toBeGreaterThan(0); // bytes really were on disk before the cut
    // The truncated .part is gone: the terminal path cleans it.
    expect(msuFilesFor(KB_DIE)).toEqual([]);
    expect(loadMsuJobStore()[jobId].partFile).toBeNull();
  });

  it('streams a real signed MSU to a ready job and audits the detached completion', { timeout: 120_000 }, async () => {
    const sub = await ensureTestUser('kb-t4-ready', 'Operator');
    const fetchStarted = Date.now();
    const res = await postKbFetch(KB_SLOW, sub, { downloadUrl: `${base}/slow.msu` });
    expect(res.status).toBe(202);
    const jobId = String(res.body.jobId);
    expect(await releaseAfterArrival('/slow.msu', 'slow')).toBe(1);

    // Progress is durable and truthful while the bytes are still moving.
    const moving = await pollJob(jobId, sub, (j) => (j.bytes ?? 0) > 0 && j.status !== 'ready');
    expect(moving.percent).not.toBeNull();
    expect(moving.percent).toBeGreaterThan(0);
    expect(moving.percent).toBeLessThan(100);

    const done = await pollJob(jobId, sub, isTerminal, 90_000);
    if (!HAS_VERIFIER) {
      // No Authenticode verifier here (CI does not install one): the fetch
      // still has to reach an HONEST terminal state rather than hang.
      expect(done.status).toBe('error');
      expect(done.errorCode).toBe('VERIFY_FAILED');
      expect(msuFilesFor(KB_SLOW)).toEqual([]);
      return;
    }
    expect(done.status).toBe('ready');
    expect(done.percent).toBe(100);
    expect(done.sha256).toBe(FIXTURE.sha256); // byte-identity through the pipeline
    expect(String(done.file)).toMatch(/\.msu$/);
    expect(loadMsuCatalog()[KB_SLOW]).toEqual({ file: done.file, sha256: FIXTURE.sha256 });
    // The completion audit is written by the JOB, after the request is gone —
    // and by the time `pollJob` above returned terminal, so `since` is the
    // moment the FETCH was requested, not the moment this poll began.
    expect(await waitForAudit('lifecycle.msu_fetch_ready', KB_SLOW, fetchStarted, 30_000)).toBe(true);
  });

  it('answers 200 for a real job id and 404 for one the store does not hold', { timeout: 60_000 }, async () => {
    // Both halves, deliberately: a bare "unknown id is 404" would also pass with
    // the whole job route deleted (the router answers 404 for an unmatched
    // path), which is a check that cannot fail for the reason it claims.
    const sub = await ensureTestUser('kb-t4-404', 'Operator');
    const accepted = await postKbFetch(KB_S1, sub, { downloadUrl: `${base}/hold.msu` });
    expect(accepted.status).toBe(202);
    const jobId = String(accepted.body.jobId);
    const known = await getJobById(jobId, sub);
    expect(known.status).toBe(200);
    expect(known.body.jobId).toBe(jobId);
    const unknown = await getJobById('00000000-dead-beef-0000-000000000000', sub);
    expect(unknown.status).toBe(404);
    expect(unknown.body.jobId).toBe('00000000-dead-beef-0000-000000000000');
    await releaseAfterArrival('/hold.msu', 'gone');
  });
});
