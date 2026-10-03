/**
 * Durable MSU fetch job store (P2 Task 4 / BE-034).
 *
 * The store is the fix's load-bearing surface: `POST /kb-fetch/:kb` used to
 * `await startFetchJob()` and answer 202 only after the whole download +
 * Authenticode verify + catalog write, so one slow MSU occupied a request
 * handler for as long as the transfer took. These tests drive the store with a
 * DELAYED FAKE RUNNER (a test-only seam, refused outside vitest) so the queue,
 * the two-fetch admission gate, the progress channel, the terminal settle and
 * the boot reconcile are all exercised without a network egress, a real signed
 * MSU, or a timing-dependent download. The production runner itself is proven
 * end to end against a real localhost downloader in
 * `modules/lifecycle/kb-fetch.test.ts`.
 *
 * Every assertion here reads the DURABLE file (loadMsuJobStore reads the JSON
 * off disk, not an in-memory cache) — a store that only cached in a module
 * variable would pass these tests while losing every job on restart, which is
 * the defect being fixed.
 *
 * The store root is the VMR_TEST_MSU_ROOT seam (lib/msu-store.ts), honored only
 * under NODE_ENV=test, set to a mkdtemp in beforeAll and restored in afterAll.
 * agent/dist is operator-owned and is never read or written here.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MAX_CONCURRENT_FETCHES } from './msu-fetch.js';
import type { FetchJobSnapshot, FetchStatePatch } from './msu-fetch.js';
import {
  MSU_JOB_MAX_RECORDS,
  __resetMsuJobQueueForTests,
  __setMsuJobRunnerForTests,
  activeMsuJobCount,
  classifyMsuJobError,
  forgetMsuJob,
  getMsuJob,
  latestMsuJobForKb,
  loadMsuJobStore,
  msuJobStorePath,
  reconcileMsuJobs,
  submitMsuFetchJob,
  type MsuJobRecord,
} from './msu-job.js';

// --- fixtures ----------------------------------------------------------------

const KB_QUEUED = '8999101';
const KB_SLOT_A = '8999102';
const KB_SLOT_B = '8999103';
const KB_SLOT_C = '8999104';
const KB_FAILING = '8999105';
const KB_READY = '8999106';

interface HeldJob {
  hooks: { onState: (patch: FetchStatePatch) => void };
  resolve: (snap: FetchJobSnapshot) => void;
  reject: (err: Error) => void;
}
const held = new Map<string, HeldJob>();

/** A runner that parks every job until the test resolves it. */
function installHeldRunner(): void {
  __setMsuJobRunnerForTests((job, hooks) => new Promise<FetchJobSnapshot>((resolve, reject) => {
    held.set(job.kb, { hooks, resolve, reject });
  }));
}

function readySnap(kb: string, file: string, sha256: string, bytes = 1024): FetchJobSnapshot {
  return { kb, status: 'ready', percent: 100, bytes, totalBytes: bytes, error: null, file, sha256 };
}
function errorSnap(kb: string, message: string, bytes = 4096): FetchJobSnapshot {
  return { kb, status: 'error', percent: null, bytes, totalBytes: null, error: message };
}

/** Poll the DURABLE file until `kb`'s newest job satisfies `ok`. */
async function waitForKb(kb: string, ok: (j: MsuJobRecord) => boolean, timeoutMs = 5000): Promise<MsuJobRecord> {
  const started = Date.now();
  for (;;) {
    const j = latestMsuJobForKb(kb);
    if (j && ok(j)) return j;
    if (Date.now() - started > timeoutMs) throw new Error(`job for KB${kb} never satisfied the predicate (last=${JSON.stringify(j)})`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

function plant(record: MsuJobRecord): MsuJobRecord {
  const store = loadMsuJobStore();
  store[record.jobId] = record;
  const target = msuJobStorePath();
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, JSON.stringify(store, null, 2) + '\n');
  return record;
}

function blankRecord(kb: string, over: Partial<MsuJobRecord> = {}): MsuJobRecord {
  return {
    jobId: `planted-${kb}`,
    kb,
    status: 'queued',
    percent: null,
    bytes: 0,
    totalBytes: null,
    errorCode: null,
    error: null,
    file: null,
    sha256: null,
    downloadUrl: null,
    cveId: null,
    tenantId: null,
    actorId: null,
    partFile: null,
    attempts: 0,
    createdAt: '2026-09-26T00:00:00.000Z',
    updatedAt: '2026-09-26T00:00:00.000Z',
    startedAt: null,
    finishedAt: null,
    ...over,
  };
}

let priorRoot: string | undefined;
let tmpRoot = '';

beforeAll(() => {
  priorRoot = process.env.VMR_TEST_MSU_ROOT;
  tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-msu-jobs-'));
  process.env.VMR_TEST_MSU_ROOT = tmpRoot;
});

afterAll(() => {
  __setMsuJobRunnerForTests(null);
  __resetMsuJobQueueForTests();
  if (priorRoot === undefined) delete process.env.VMR_TEST_MSU_ROOT;
  else process.env.VMR_TEST_MSU_ROOT = priorRoot;
  try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
});

beforeEach(() => {
  installHeldRunner();
  __resetMsuJobQueueForTests();
  held.clear();
  try { fs.rmSync(msuJobStorePath(), { force: true }); } catch { /* nothing to clear */ }
});

afterEach(() => {
  __setMsuJobRunnerForTests(null);
  __resetMsuJobQueueForTests();
  held.clear();
});

// --- tests -------------------------------------------------------------------

describe('durable MSU fetch job store', () => {
  it('writes the store through the VMR_TEST_MSU_ROOT seam, never agent/dist', () => {
    // Resolved per call, after the seam is published: a module-scope constant
    // would have captured the pre-seam operator path.
    const p = msuJobStorePath();
    expect(path.resolve(p).startsWith(path.resolve(tmpRoot))).toBe(true);
  });

  it('returns an accepted queued snapshot and persists the record durably', () => {
    const accepted = submitMsuFetchJob({ kb: KB_QUEUED, tenantId: 't_default', actorId: 'test-operator' });
    expect(accepted.status).toBe('queued');
    expect(accepted.kb).toBe(KB_QUEUED);
    expect(accepted.jobId).toEqual(expect.any(String));
    expect(accepted.jobId.length).toBeGreaterThan(8);
    expect(accepted.tenantId).toBe('t_default');
    expect(accepted.actorId).toBe('test-operator');
    expect(accepted.errorCode).toBeNull();
    expect(accepted.error).toBeNull();
    expect(accepted.startedAt).toBeNull();
    expect(accepted.finishedAt).toBeNull();
    expect(Number.isNaN(Date.parse(accepted.createdAt))).toBe(false);
    expect(Number.isNaN(Date.parse(accepted.updatedAt))).toBe(false);

    // The record survives a re-read of the FILE (no in-memory cache can fake it).
    const onDisk = loadMsuJobStore()[accepted.jobId];
    expect(onDisk).toMatchObject({ kb: KB_QUEUED, tenantId: 't_default', actorId: 'test-operator' });
    expect(getMsuJob(accepted.jobId)?.jobId).toBe(accepted.jobId);
    expect(latestMsuJobForKb(KB_QUEUED)?.jobId).toBe(accepted.jobId);
  });

  it('admits at most two downloads and holds the rest queued until a slot frees', async () => {
    // Three submissions against a runner that never completes: the third must
    // NOT be started. Pre-fix the third answer was a synchronous
    // "fetch pool full (2 concurrent)" ERROR snapshot, which is a different
    // (and worse) contract than a durable queue.
    expect(MAX_CONCURRENT_FETCHES).toBe(2);
    const a = submitMsuFetchJob({ kb: KB_SLOT_A });
    const b = submitMsuFetchJob({ kb: KB_SLOT_B });
    const c = submitMsuFetchJob({ kb: KB_SLOT_C });

    await waitForKb(KB_SLOT_A, (j) => j.status === 'downloading');
    await waitForKb(KB_SLOT_B, (j) => j.status === 'downloading');
    // Give the pump a chance to (wrongly) admit the third.
    await new Promise((r) => setTimeout(r, 50));
    expect(held.has(KB_SLOT_C)).toBe(false);
    expect(latestMsuJobForKb(KB_SLOT_C)?.status).toBe('queued');
    expect(activeMsuJobCount()).toBe(3); // two running + one waiting

    held.get(KB_SLOT_A)!.resolve(readySnap(KB_SLOT_A, 'KB8999102-x.msu', 'a'.repeat(64)));
    await waitForKb(KB_SLOT_C, (j) => j.status === 'downloading');
    expect(held.has(KB_SLOT_C)).toBe(true);

    held.get(KB_SLOT_B)!.resolve(readySnap(KB_SLOT_B, 'KB8999103-x.msu', 'b'.repeat(64)));
    held.get(KB_SLOT_C)!.resolve(readySnap(KB_SLOT_C, 'KB8999104-x.msu', 'c'.repeat(64)));
    await waitForKb(KB_SLOT_C, (j) => j.status === 'ready');
    expect(latestMsuJobForKb(KB_SLOT_A)?.status).toBe('ready');
    expect(latestMsuJobForKb(KB_SLOT_B)?.status).toBe('ready');
    expect(activeMsuJobCount()).toBe(0);
    expect(c.status).toBe('queued'); // the accepted snapshot never lies about admission
  });

  it('persists the runner progress channel to the store', async () => {
    const accepted = submitMsuFetchJob({ kb: KB_SLOT_A });
    await waitForKb(KB_SLOT_A, (j) => j.status === 'downloading');
    const partFile = path.join(msuJobStorePath(), '..', 'msu', 'KB8999102-partial.msu.1.part');
    fs.mkdirSync(path.dirname(partFile), { recursive: true });
    fs.writeFileSync(partFile, 'x');

    held.get(KB_SLOT_A)!.hooks.onState({ status: 'downloading', bytes: 512, totalBytes: 1024, percent: 50, partFile });
    const midway = await waitForKb(KB_SLOT_A, (j) => j.bytes === 512);
    expect(midway).toMatchObject({ status: 'downloading', bytes: 512, totalBytes: 1024, percent: 50, partFile });
    // Read the file, not the API: a cache would not prove durability.
    expect(loadMsuJobStore()[accepted.jobId]).toMatchObject({ bytes: 512, percent: 50, partFile });

    held.get(KB_SLOT_A)!.hooks.onState({ status: 'verifying', percent: null, partFile });
    expect(await waitForKb(KB_SLOT_A, (j) => j.status === 'verifying')).toMatchObject({ percent: null });

    fs.rmSync(partFile, { force: true });
  });

  it('settles a failure with a stable error code and deletes its .part file', async () => {
    const partFile = path.join(path.dirname(msuJobStorePath()), 'msu', 'KB8999105-partial.msu.1.part');
    fs.mkdirSync(path.dirname(partFile), { recursive: true });
    fs.writeFileSync(partFile, 'partial bytes');
    submitMsuFetchJob({ kb: KB_FAILING });
    await waitForKb(KB_FAILING, (j) => j.status === 'downloading');
    held.get(KB_FAILING)!.hooks.onState({ partFile });

    held.get(KB_FAILING)!.resolve(errorSnap(KB_FAILING, 'download failed: HTTP 404'));
    const done = await waitForKb(KB_FAILING, (j) => j.status === 'error');
    expect(done.errorCode).toBe('UPSTREAM_HTTP');
    expect(done.error).toMatch(/HTTP 404/);
    expect(done.finishedAt).not.toBeNull();
    expect(done.partFile).toBeNull();
    expect(fs.existsSync(partFile)).toBe(false); // cleaned on the terminal path
  });

  it('settles a success with the indexed file and digest, clearing the part file', async () => {
    const partFile = path.join(path.dirname(msuJobStorePath()), 'msu', 'KB8999106-partial.msu.1.part');
    fs.mkdirSync(path.dirname(partFile), { recursive: true });
    fs.writeFileSync(partFile, 'partial bytes');
    submitMsuFetchJob({ kb: KB_READY });
    await waitForKb(KB_READY, (j) => j.status === 'downloading');
    held.get(KB_READY)!.hooks.onState({ partFile });

    held.get(KB_READY)!.resolve(readySnap(KB_READY, 'KB8999106-final.msu', 'd'.repeat(64), 2048));
    const done = await waitForKb(KB_READY, (j) => j.status === 'ready');
    expect(done).toMatchObject({ percent: 100, file: 'KB8999106-final.msu', sha256: 'd'.repeat(64), partFile: null, finishedAt: expect.any(String) });
    expect(fs.existsSync(partFile)).toBe(false);
  });

  it('never unlinks a part path that escapes the MSU store', async () => {
    // A hand-edited/hostile store must not turn terminal cleanup into an
    // arbitrary-file delete. The operator's own files are outside the store.
    const outsider = path.join(tmpRoot, 'not-the-msu-store.txt');
    fs.writeFileSync(outsider, 'operator data');
    const rec = blankRecord(KB_FAILING, { status: 'downloading', partFile: outsider });
    plant(rec);
    installHeldRunner();
    reconcileMsuJobs();
    expect(loadMsuJobStore()[rec.jobId].status).toBe('error');
    expect(fs.existsSync(outsider)).toBe(true);
  });

  it('interrupts a job left downloading by a previous process and pumps a pending one', async () => {
    const orphanPart = path.join(path.dirname(msuJobStorePath()), 'msu', 'KB8999107-orphan.msu.1.part');
    fs.mkdirSync(path.dirname(orphanPart), { recursive: true });
    fs.writeFileSync(orphanPart, 'half a download');
    plant(blankRecord('8999107', { status: 'downloading', partFile: orphanPart, startedAt: '2026-09-26T00:00:01.000Z' }));
    plant(blankRecord(KB_SLOT_C, { jobId: 'planted-pending', status: 'queued' }));

    const report = reconcileMsuJobs();
    expect(report.interrupted).toBe(1);
    expect(report.requeued).toBeGreaterThanOrEqual(1);
    const interrupted = loadMsuJobStore()['planted-8999107'];
    expect(interrupted.status).toBe('error');
    expect(interrupted.errorCode).toBe('INTERRUPTED');
    expect(interrupted.finishedAt).not.toBeNull();
    expect(fs.existsSync(orphanPart)).toBe(false); // the crash's .part is reclaimed
    // The pending record is admitted, not silently dropped.
    await waitForKb(KB_SLOT_C, (j) => j.status === 'downloading');
  });

  it('bounds the store and never drops a non-terminal job', () => {
    const store = loadMsuJobStore();
    for (let i = 0; i < MSU_JOB_MAX_RECORDS + 25; i += 1) {
      store[`old-${i}`] = blankRecord(String(7000000 + i), {
        jobId: `old-${i}`,
        status: 'ready',
        createdAt: new Date(2026, 0, 1, 0, 0, i % 60).toISOString(),
        updatedAt: new Date(2026, 0, 1, 0, 0, i % 60).toISOString(),
        finishedAt: new Date(2026, 0, 1, 0, 0, i % 60).toISOString(),
      });
    }
    store['live-job'] = blankRecord('8999199', { jobId: 'live-job', status: 'downloading' });
    plant(store['live-job']);
    const target = msuJobStorePath();
    fs.writeFileSync(target, JSON.stringify(store, null, 2) + '\n');

    // Any mutation re-bounds the file.
    expect(Object.keys(loadMsuJobStore()).length).toBeGreaterThan(MSU_JOB_MAX_RECORDS); // planting is not the writer under test
    submitMsuFetchJob({ kb: KB_QUEUED });
    const after = loadMsuJobStore();
    expect(Object.keys(after).length).toBeLessThanOrEqual(MSU_JOB_MAX_RECORDS);
    expect(after['live-job']).toBeDefined();
  });

  it('forgets a job on request', () => {
    const accepted = submitMsuFetchJob({ kb: KB_QUEUED });
    expect(getMsuJob(accepted.jobId)).not.toBeNull();
    expect(forgetMsuJob(accepted.jobId)).toBe(true);
    expect(getMsuJob(accepted.jobId)).toBeNull();
    expect(forgetMsuJob(accepted.jobId)).toBe(false);
    expect(loadMsuJobStore()[accepted.jobId]).toBeUndefined();
  });

  it('refuses a submission with no KB or a non-allowlisted download url', () => {
    expect(() => submitMsuFetchJob({ kb: 'KB' })).toThrow(/KB number required/i);
    expect(() => submitMsuFetchJob({ kb: KB_QUEUED, downloadUrl: 'https://evil.example/x.msu' })).toThrow(/allowlist|direct/i);
    expect(loadMsuJobStore()).toEqual({}); // a refusal records nothing
  });
});

describe('MSU job failure classification', () => {
  it.each([
    ['download failed: HTTP 503', 'UPSTREAM_HTTP'],
    ['resolved URL is not on the Microsoft CDN allowlist', 'ALLOWLIST'],
    ['redirect leaves Microsoft CDN allowlist: evil.example', 'ALLOWLIST'],
    ['Authenticode verification FAILED for KB1.msu: bad digest', 'VERIFY_FAILED'],
    ['MSU verifier unavailable (osslsigncode not installed) — refusing to index KB1.msu', 'VERIFY_FAILED'],
    ['no direct MSU download found for this KB (the server may be offline) — upload the .msu manually', 'NO_DOWNLOAD'],
    ['disk reservation exceeded — free space or clear the MSU cache and retry', 'DISK_RESERVED'],
    ['fetch timed out', 'TIMEOUT'],
    ['fetch pool full (2 concurrent) — try again shortly', 'POOL_FULL'],
    ['The operation was aborted due to timeout', 'TIMEOUT'],
    ['other: socket hang up', 'DOWNLOAD_FAILED'],
    [null, 'INTERNAL'],
  ])('maps %s to the stable code %s', (message, code) => {
    expect(classifyMsuJobError(message as string | null)).toBe(code);
  });

  it('refuses to arm the runner seam outside vitest', () => {
    const saved = process.env.VITEST;
    delete process.env.VITEST;
    try {
      expect(() => __setMsuJobRunnerForTests(() => Promise.resolve(errorSnap('1', 'x')))).toThrow(/vitest/i);
    } finally {
      if (saved !== undefined) process.env.VITEST = saved;
    }
  });
});
