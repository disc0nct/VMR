// Async ingest queue tests: enqueue -> worker drains -> findings land and
// scans complete; 404 preserved for unknown devices; poison jobs
// dead-letter after max attempts without stalling the worker.
import { describe, it, expect, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../main.js';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { processInventoryJob } from '../modules/inventory/routes.js';
import {
  enqueueIngestJob,
  startIngestWorker,
  stopIngestWorker,
  drainIngestWorker,
  runIngestTick,
  isIngestWorkerRunning,
  ingestWorkerShuttingDown,
  ingestActiveTicks,
  waitForIngestJob,
  getIngestJob,
  deleteIngestJob,
  readJournalEntries,
  replayJournal,
  tryClaimIngestDevice,
  releaseIngestDevice,
} from './ingest-queue.js';
import { ingestLeasePath, inspectIngestLease } from './ingest-lease.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

function trivyBody(cve: string, pkg: string) {
  return {
    hostname: 'ing-q-host',
    os: 'Linux',
    osVersion: '22.04',
    arch: 'x64',
    collectors: {
      trivy: [{ cve, pkg, installed: '1.0', fixed: '2.0', cvss: 9.1, severity: 'CRITICAL', kev: false }],
    },
  };
}

async function createDevice(id: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  return prisma.device.create({
    data: { id, tenantId: tenant.id, hostname: 'ing-q-' + id.slice(-4), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'servers' } as any,
  });
}

async function cleanupDevice(id: string, cves: string[]) {
  try {
    const vulns: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: cves } }, select: { id: true } });
    if (vulns.length) {
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
    }
  } catch {}
  try { await prisma.scan.deleteMany({ where: { deviceId: id } }); } catch {}
  try { await prisma.software.deleteMany({ where: { deviceId: id } }); } catch {}
  try { await prisma.remediationTask.deleteMany({ where: { deviceId: id } }); } catch {}
  try { await prisma.agent.deleteMany({ where: { deviceId: id } }); } catch {}
  try { await prisma.device.delete({ where: { id } }); } catch {}
}

afterEach(() => {
  stopIngestWorker();
});

describe('ingest queue', () => {
  it('drains an enqueued trivy payload into findings and completes scans', async () => {
    await requireDb('worker/ingest-queue.test.ts');
    const deviceId = 'dev_ing_q_' + uid();
    const cve = 'CVE-2099-INGQ' + uid().toUpperCase();
    const pkg = 'ingqpkg' + uid();
    await createDevice(deviceId);
    const scan = await prisma.scan.create({ data: { deviceId, status: 'requested' } as any });
    try {
      const jobId = await enqueueIngestJob(deviceId, trivyBody(cve, pkg));
      expect(typeof jobId).toBe('string');
      startIngestWorker({ concurrency: 1, pollMs: 50 });
      const terminal = await waitForIngestJob(jobId, 30000);
      expect(terminal).toBe('done');
      const finding = await prisma.finding.findFirst({ where: { deviceId, vulnerability: { cveId: cve } } });
      expect(finding?.status).toBe('open');
      const sc: any = await prisma.scan.findUnique({ where: { id: scan.id } });
      expect(sc?.status).toBe('completed');
    } finally {
      await cleanupDevice(deviceId, [cve]);
    }
  }, 60000);

  it('preserves 404 for unknown devices (route + extracted job)', async () => {
    await requireDb('worker/ingest-queue.test.ts');
    const missing = 'dev_ing_missing_' + uid();
    // Direct job call returns null (the route maps it to 404).
    const direct = await processInventoryJob(missing, trivyBody('CVE-2099-INGQX', 'ingqx'));
    expect(direct).toBeNull();
    // Route path (sync under NODE_ENV=test) still 404s.
    const r = await request(app)
      .post(`/api/v1/agents/${missing}/inventory`)
      .set('Authorization', bearer('Analyst'))
      .send(trivyBody('CVE-2099-INGQY', 'ingqy'));
    expect(r.status).toBe(404);
    // Zod validation still 400s before any queue work.
    const devId = 'dev_ing_q_' + uid();
    const cve = 'CVE-2099-INGQ' + uid().toUpperCase();
    await createDevice(devId);
    try {
      const bad = await request(app)
        .post(`/api/v1/agents/${devId}/inventory`)
        .set('Authorization', bearer('Analyst'))
        .send({ hostname: 'x' });
      expect(bad.status).toBe(400);
    } finally {
      await cleanupDevice(devId, [cve]);
    }
  }, 60000);

  it('dead-letters a poison job after max attempts without hanging the worker', async () => {
    await requireDb('worker/ingest-queue.test.ts');
    const prevBase = process.env.VMR_INGEST_RETRY_BASE_MS;
    process.env.VMR_INGEST_RETRY_BASE_MS = '100';
    const missing = 'dev_ing_gone_' + uid();
    const deviceId = 'dev_ing_q_' + uid();
    const cve = 'CVE-2099-INGQ' + uid().toUpperCase();
    const pkg = 'ingqpkg' + uid();
    let poisonId = '';
    let validId = '';
    try {
      // No device row: every attempt fails (device deleted mid-flight).
      poisonId = await enqueueIngestJob(missing, trivyBody('CVE-2099-INGQZ', 'ingqz'));
      startIngestWorker({ concurrency: 1, pollMs: 50 });
      const terminal = await waitForIngestJob(poisonId, 30000);
      expect(terminal).toBe('dead');
      const poison = getIngestJob(poisonId);
      expect(poison?.status).toBe('dead');
      expect(poison?.attempts).toBe(3);
      const events = readJournalEntries(poisonId).map((e: any) => e.event);
      expect(events).toContain('enqueued');
      expect(events).toContain('dead');
      // The worker is still alive: a later valid job drains normally.
      await createDevice(deviceId);
      validId = await enqueueIngestJob(deviceId, trivyBody(cve, pkg));
      expect(await waitForIngestJob(validId, 30000)).toBe('done');
      const finding = await prisma.finding.findFirst({ where: { deviceId, vulnerability: { cveId: cve } } });
      expect(finding?.status).toBe('open');
    } finally {
      if (poisonId) deleteIngestJob(poisonId);
      if (validId) deleteIngestJob(validId);
      await cleanupDevice(deviceId, [cve]);
      if (prevBase === undefined) delete process.env.VMR_INGEST_RETRY_BASE_MS;
      else process.env.VMR_INGEST_RETRY_BASE_MS = prevBase;
    }
  }, 60000);

  it('journals exactly one terminal outcome per job, and it is the last line', async () => {
    // The journal is what recovery trusts, so a transition that publishes state
    // before its journal line leaves a record the durable trail cannot explain
    // (a `dead` record with no `dead` event is a dead-letter nobody can ever
    // account for). The other way this breaks is a second terminal line for one
    // job: GET /devices/ingest/:jobId answers from the LAST journal line when the
    // payload is gone, so a completed job would read as dead. Both terminal paths
    // are checked here, and the claim carries its owner so an operator can see
    // which process ingested a host.
    await requireDb('worker/ingest-queue.test.ts');
    const prevBase = process.env.VMR_INGEST_RETRY_BASE_MS;
    process.env.VMR_INGEST_RETRY_BASE_MS = '100';
    const deviceId = 'dev_ing_q_' + uid();
    const cve = 'CVE-2099-INGQT' + uid().toUpperCase();
    const okId = 'dev_ing_gone_' + uid();
    let jobId = '';
    let deadId = '';
    const terminal = (id: string) => readJournalEntries(id).map((e: any) => e.event);
    try {
      await createDevice(deviceId);
      jobId = await enqueueIngestJob(deviceId, trivyBody(cve, 'ingqtrn' + uid()));
      // No device row, so every attempt fails and the job dead-letters.
      deadId = await enqueueIngestJob(okId, trivyBody('CVE-2099-INGQTZ' + uid().toUpperCase(), 'ingqtrnd'));
      startIngestWorker({ concurrency: 2, pollMs: 50 });

      expect(await waitForIngestJob(jobId, 30000)).toBe('done');
      expect(await waitForIngestJob(deadId, 30000)).toBe('dead');

      // Completed: the payload is gone, so the journal is the whole account.
      const ok = terminal(jobId);
      expect(ok[0]).toBe('enqueued');
      expect(ok.filter((e) => e === 'claimed')).toHaveLength(1);
      expect(ok.filter((e) => e === 'done' || e === 'dead')).toHaveLength(1);
      expect(ok[ok.length - 1]).toBe('done');
      expect(getIngestJob(jobId)).toBeNull();

      // Dead-lettered: the record survives and must agree with the journal.
      const dead = terminal(deadId);
      expect(dead.filter((e) => e === 'done' || e === 'dead')).toHaveLength(1);
      expect(dead[dead.length - 1]).toBe('dead');
      expect(getIngestJob(deadId)?.status).toBe('dead');
      expect(getIngestJob(deadId)?.attempts).toBe(3);

      // Every claim names the process that took it: on a shared queue that is
      // the only way to tell one ingest from two.
      for (const id of [jobId, deadId]) {
        const claim = readJournalEntries(id).find((e: any) => e.event === 'claimed');
        expect(claim).toBeTruthy();
        expect(typeof claim.owner).toBe('string');
        expect(claim.owner.length).toBeGreaterThan(0);
      }
    } finally {
      if (jobId) deleteIngestJob(jobId);
      if (deadId) deleteIngestJob(deadId);
      await cleanupDevice(deviceId, [cve]);
      if (prevBase === undefined) delete process.env.VMR_INGEST_RETRY_BASE_MS;
      else process.env.VMR_INGEST_RETRY_BASE_MS = prevBase;
    }
  }, 90000);

  it('per-device claim is exclusive until released', () => {
    const key = 'dev_claim_' + uid();
    expect(tryClaimIngestDevice(key)).toBe(true);
    expect(tryClaimIngestDevice(key)).toBe(false);
    expect(tryClaimIngestDevice('')).toBe(false);
    releaseIngestDevice(key);
    expect(tryClaimIngestDevice(key)).toBe(true);
    releaseIngestDevice(key);
    releaseIngestDevice('never-claimed'); // no-throw
  });

  it('serializes same-device jobs: second waits while first processes', async () => {
    await requireDb('worker/ingest-queue.test.ts');
    const deviceId = 'dev_ing_ser_' + uid();
    const cve1 = 'CVE-2099-INGQS1' + uid().toUpperCase();
    const cve2 = 'CVE-2099-INGQS2' + uid().toUpperCase();
    await createDevice(deviceId);
    // Earlier tests in this file may have left a tick in flight. Drain against
    // the CURRENT queue directory before redirecting this test to a temp one;
    // otherwise the explicit tick below can return EMPTY and wait forever.
    stopIngestWorker();
    await drainIngestWorker(30000);
    const prevQueueDir = process.env.VMR_INGEST_QUEUE_DIR;
    const queueDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-serialize-'));
    process.env.VMR_INGEST_QUEUE_DIR = queueDir;
    let releaseFirst: () => void = () => {};
    let releaseSecond: () => void = () => {};
    try {
      const j1 = await enqueueIngestJob(deviceId, trivyBody(cve1, 'ingqser1'));
      const j2 = await enqueueIngestJob(deviceId, trivyBody(cve2, 'ingqser2'));
      const firstGate = new Promise<void>((resolve) => { releaseFirst = resolve; });
      const secondGate = new Promise<void>((resolve) => { releaseSecond = resolve; });
      const entered: string[] = [];
      let firstEnteredResolve!: () => void;
      let secondEnteredResolve!: () => void;
      const firstEntered = new Promise<void>((resolve) => { firstEnteredResolve = resolve; });
      const secondEntered = new Promise<void>((resolve) => { secondEnteredResolve = resolve; });
      const processGated = async (job: any) => {
        entered.push(job.jobId);
        if (job.jobId === j1) { firstEnteredResolve(); await firstGate; }
        if (job.jobId === j2) { secondEnteredResolve(); await secondGate; }
        return processInventoryJob(job.deviceId, job.body);
      };
      startIngestWorker({ concurrency: 2, pollMs: 600_000, process: processGated });

      // ONE explicit tick. The first job stays inside the processor. If the
      // per-device claim is broken, the second processor enters in this same
      // tick and stays entered behind its own gate; the assertion below fails.
      const tick1 = runIngestTick({ now: Date.now() + 60_000 });
      await firstEntered;
      await new Promise((r) => setTimeout(r, 20));
      expect(entered, 'second same-device processor entered while the first was in flight').toEqual([j1]);
      expect(getIngestJob(j2)?.status).toBe('pending');
      releaseFirst();
      await tick1;
      expect(readJournalEntries(j1).some((e: any) => e.event === 'done')).toBe(true);
      expect(entered, 'second same-device processor entered in the first tick').toEqual([j1]);

      // The next tick may take the second job, and only then.
      const tick2 = runIngestTick({ now: Date.now() + 60_000 });
      await secondEntered;
      releaseSecond();
      await tick2;
      expect(readJournalEntries(j2).some((e: any) => e.event === 'done')).toBe(true);
      expect(entered).toEqual([j1, j2]);

      // No duplicate findings from interleaved processing.
      const f1 = await prisma.finding.count({ where: { deviceId, vulnerability: { cveId: cve1 } } });
      const f2 = await prisma.finding.count({ where: { deviceId, vulnerability: { cveId: cve2 } } });
      expect(f1).toBe(1);
      expect(f2).toBe(1);
    } finally {
      releaseFirst();
      releaseSecond();
      stopIngestWorker();
      try { await drainIngestWorker(30000); } catch { /* drain failure is reported by its own contract */ }
      if (prevQueueDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
      else process.env.VMR_INGEST_QUEUE_DIR = prevQueueDir;
      try { fs.rmSync(queueDir, { recursive: true, force: true }); } catch { /* best effort */ }
      await cleanupDevice(deviceId, [cve1, cve2]);
    }
  }, 90000);

  it('GET /devices/ingest/:jobId exposes status without the payload body', async () => {
    await requireDb('worker/ingest-queue.test.ts');
    const deviceId = 'dev_ing_q_' + uid();
    await createDevice(deviceId);
    try {
      const jobId = await enqueueIngestJob(deviceId, trivyBody('CVE-2099-INGQJ' + uid().toUpperCase(), 'ingqj' + uid()));
      const r = await request(app).get(`/api/v1/devices/ingest/${jobId}`).set('Authorization', bearer('Analyst'));
      expect(r.status).toBe(200);
      expect(r.body.job.jobId).toBe(jobId);
      expect(typeof r.body.job.status).toBe('string');
      // The ~23MB payload body must never ride the status response.
      expect('body' in (r.body.job || {})).toBe(false);
      const miss = await request(app).get('/api/v1/devices/ingest/ing_nonexistent').set('Authorization', bearer('Analyst'));
      expect(miss.status).toBe(404);
      await deleteIngestJob(jobId);
    } finally {
      await cleanupDevice(deviceId, []);
    }
  }, 30000);

  it('GET /devices/ingest/:jobId answers terminal states from the journal', async () => {
    // Completed jobs have their payload file removed — the endpoint must
    // still report done/dead from the journal (this is what the E2E waits
    // on; a file-only lookup 404s and the waiter spins until timeout).
    await requireDb('worker/ingest-queue.test.ts');
    const prevDir = process.env.VMR_INGEST_QUEUE_DIR;
    const tmp = path.join(os.tmpdir(), 'vmr-ingest-test-' + uid());
    fs.mkdirSync(tmp, { recursive: true });
    process.env.VMR_INGEST_QUEUE_DIR = tmp;
    const deviceId = 'dev_ing_q_' + uid();
    await createDevice(deviceId);
    try {
      const jobId = await enqueueIngestJob(deviceId, trivyBody('CVE-2099-INGQJ2' + uid().toUpperCase(), 'ingqj2' + uid()));
      // Simulate worker completion exactly as processOneJob leaves it: no
      // payload file, terminal journal entry.
      fs.rmSync(path.join(tmp, jobId + '.json'));
      fs.appendFileSync(
        path.join(tmp, 'journal.jsonl'),
        JSON.stringify({ at: new Date().toISOString(), event: 'done', jobId, deviceId }) + '\n',
      );
      const r = await request(app).get(`/api/v1/devices/ingest/${jobId}`).set('Authorization', bearer('Analyst'));
      expect(r.status).toBe(200);
      expect(r.body.job.jobId).toBe(jobId);
      expect(r.body.job.status).toBe('done');
      expect('body' in (r.body.job || {})).toBe(false);
    } finally {
      if (prevDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
      else process.env.VMR_INGEST_QUEUE_DIR = prevDir;
      try { fs.rmSync(tmp, { recursive: true, force: true }); } catch {}
      await cleanupDevice(deviceId, []);
    }
  }, 30000);
});

/**
 * P2 Task 24: the shutdown contract of the only worker in the process that
 * holds CROSS-PROCESS claims.
 *
 * The three properties, and the vacuity trap each one walks into:
 *
 *  1. A tick that starts after the stop hook claims NOTHING. The trap is a
 *     queue with no pending job, where "claimed 0" is also what a broken
 *     worker reports. Closed by enqueuing a job the worker demonstrably
 *     processes first (a positive control with a real terminal journal line),
 *     and only then stopping and ticking again.
 *
 *  2. The drain WAITS for in-flight work, so its outcome is real. The trap is
 *     a drain that returns instantly because nothing was in flight. Closed by
 *     holding a job open behind a gate the test controls, proving the drain
 *     promise is still pending while the job runs, and that the job's terminal
 *     journal line exists afterwards.
 *
 *  3. The worker never has more jobs in flight than its concurrency limit, and
 *     stopping it does not over-subscribe the pool. The trap is a pool size of
 *     1 where the second job is skipped by the per-device filter rather than by
 *     the shutdown latch, so the assertion watches the PROCESSOR's own
 *     concurrency count.
 */
describe('ingest queue — shutdown drain (P2 Task 24)', () => {
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  it('never exceeds its concurrency limit across a stop, and the in-flight job still reaches a terminal journal line', async () => {
    // The concurrency invariant, written against the PRE-EXISTING API only
    // (`runIngestTick`, `stopIngestWorker`, `startIngestWorker`, `getIngestJob`,
    // `readJournalEntries`) so it is behavioural rather than an assertion that
    // some new export exists.
    //
    // What it pins: with `concurrency: 1` the worker never has two jobs in
    // flight, and that stays true ACROSS a stop. The stop is where a shutdown
    // drain runs ticks while the process is going down, so it is the one moment
    // an over-subscribed pool would be started.
    //
    // HONEST SCOPE. The shutdown LATCH is what actually refuses the post-stop
    // claim, so this test would pass on a latch-only fix; it is the invariant
    // assertion, not the thing that pins the latch. What pins the latch is the
    // first test in this file ("a tick after the stop claims nothing"), and what
    // pins the drain is the two after it. The terminal-journal assertion at the
    // end is here because it is the outcome that matters: the job that WAS
    // started has to finish, not be abandoned.
    //
    // It also pins a fact learned the hard way: `stopIngestWorker` resets the
    // in-flight counter to 0, and that reset is REQUIRED. A processor that
    // wedges holds its slot for the life of the process, so a worker that is
    // stopped and started again can only work if the counter is released.
    // Removing the reset starves every later tick in the same process, which is
    // exactly how ingest-multi-process.test.ts failed during this task.
    await requireDb('ingest-drain/concurrency-gate');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-drain4-'));
    const prevDir = process.env.VMR_INGEST_QUEUE_DIR;
    process.env.VMR_INGEST_QUEUE_DIR = dir;
    const devA = 'dev_ing_d5_' + uid();
    const devB = 'dev_ing_d6_' + uid();
    let jobA = '';
    let jobB = '';
    try {
      await createDevice(devA);
      await createDevice(devB);
      let release!: () => void;
      const gate = new Promise<void>((r) => { release = r; });
      let inFlight = 0;
      let peak = 0;
      // A long poll so the interval never fires a tick of its own: every tick in
      // this test is one the test started, which is what makes the count an
      // observation rather than a race with a timer.
      startIngestWorker({
        concurrency: 1,
        pollMs: 600_000,
        process: async () => {
          inFlight += 1;
          peak = Math.max(peak, inFlight);
          try { await gate; return { ok: true }; } finally { inFlight -= 1; }
        },
      });
      jobA = await enqueueIngestJob(devA, trivyBody('CVE-2099-DRN5' + uid().toUpperCase(), 'drn5' + uid()));
      // Deliberately NOT awaited: this tick is the in-flight one.
      const tickA = runIngestTick({ now: Date.now() });
      // Wait until the processor has actually been ENTERED, so the pool is
      // genuinely occupied rather than merely claimed.
      while (inFlight === 0) await sleep(5);
      jobB = await enqueueIngestJob(devB, trivyBody('CVE-2099-DRN6' + uid().toUpperCase(), 'drn6' + uid()));

      // POSITIVE CONTROL: the pool is genuinely full, so `claimed 0` from the
      // next tick is the GATE answering and not an empty queue.
      const whileFull = await runIngestTick({ now: Date.now() });
      expect(whileFull.claimed).toBe(0);
      expect(getIngestJob(jobB)?.status).toBe('pending');

      // Stop mid-flight, then tick again. Nothing new may start.
      stopIngestWorker();
      const afterStop = await runIngestTick({ now: Date.now() });
      expect(afterStop.claimed).toBe(0);
      expect(getIngestJob(jobB)?.status).toBe('pending');
      expect(getIngestJob(jobB)?.attempts ?? 0).toBe(0);

      // THE invariant: one slot, one job, at no point.
      expect(peak).toBe(1);

      // And the job that WAS started finished properly rather than being
      // abandoned: exactly one terminal line, and it is the last one.
      release();
      await tickA;
      const events = readJournalEntries(jobA).map((e: any) => e.event);
      expect(events.filter((e) => e === 'done' || e === 'dead')).toHaveLength(1);
      expect(events[events.length - 1]).toBe('done');
      expect(peak).toBe(1);
    } finally {
      if (jobA) deleteIngestJob(jobA);
      if (jobB) deleteIngestJob(jobB);
      await cleanupDevice(devA, []);
      await cleanupDevice(devB, []);
      if (prevDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
      else process.env.VMR_INGEST_QUEUE_DIR = prevDir;
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      stopIngestWorker();
      startIngestWorker({ concurrency: 1, pollMs: 600_000 });
    }
  }, 30000);

  it('stops claiming after the stop hook, and a tick after the stop claims nothing', async () => {
    await requireDb('ingest-drain/stop-claims');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-drain-'));
    const prevDir = process.env.VMR_INGEST_QUEUE_DIR;
    process.env.VMR_INGEST_QUEUE_DIR = dir;
    const deviceId = 'dev_ing_d1_' + uid();
    let jobId = '';
    try {
      // POSITIVE CONTROL: the worker really does process a job. Without this,
      // the "claims nothing after stop" assertion below is satisfied by a
      // worker that never worked.
      await createDevice(deviceId);
      const controlId = await enqueueIngestJob(deviceId, trivyBody('CVE-2099-DRN1' + uid().toUpperCase(), 'drn1' + uid()));
      startIngestWorker({ concurrency: 1, pollMs: 30 });
      expect(await waitForIngestJob(controlId, 30000)).toBe('done');
      expect(readJournalEntries(controlId).filter((e: any) => e.event === 'done')).toHaveLength(1);

      // Now the property. A NEW job appears; the stopped worker must not take it.
      stopIngestWorker();
      expect(ingestWorkerShuttingDown()).toBe(true);
      expect(isIngestWorkerRunning()).toBe(false);
      const otherDevice = 'dev_ing_d2_' + uid();
      await createDevice(otherDevice);
      jobId = await enqueueIngestJob(otherDevice, trivyBody('CVE-2099-DRN2' + uid().toUpperCase(), 'drn2' + uid()));

      // Drive the tick directly, which is what the interval would have done.
      const tick = await runIngestTick({ now: Date.now() });
      expect(tick.claimed).toBe(0);
      // And the record is untouched: not processing, not consumed.
      const rec = getIngestJob(jobId);
      expect(rec?.status).toBe('pending');
      expect(rec?.attempts ?? 0).toBe(0);
      // No journal line was written for a job nobody worked on.
      expect(readJournalEntries(jobId).map((e: any) => e.event)).not.toContain('claimed');

      await cleanupDevice(otherDevice, []);
    } finally {
      if (jobId) deleteIngestJob(jobId);
      await cleanupDevice(deviceId, []);
      if (prevDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
      else process.env.VMR_INGEST_QUEUE_DIR = prevDir;
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      stopIngestWorker();
      startIngestWorker({ concurrency: 1, pollMs: 600_000 });
    }
  }, 60000);

  it('drain WAITS for an in-flight job and its terminal journal line is real', async () => {
    await requireDb('ingest-drain/waits');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-drain2-'));
    const prevDir = process.env.VMR_INGEST_QUEUE_DIR;
    process.env.VMR_INGEST_QUEUE_DIR = dir;
    const deviceId = 'dev_ing_d3_' + uid();
    const cve = 'CVE-2099-DRN3' + uid().toUpperCase();
    let jobId = '';
    try {
      await createDevice(deviceId);
      // A real inventory pipeline, held open behind a gate the test owns. The
      // job IS claimed and IS processing; the drain must not report it finished
      // while the body is still running.
      let release!: () => void;
      const gate = new Promise<void>((r) => { release = r; });
      let entered!: () => void;
      const enteredPromise = new Promise<void>((r) => { entered = r; });
      startIngestWorker({
        concurrency: 1,
        pollMs: 30,
        process: async () => { entered(); await gate; return { ok: true }; },
      });
      jobId = await enqueueIngestJob(deviceId, trivyBody(cve, 'drn3' + uid()));
      await enteredPromise; // the job is genuinely mid-flight
      expect(getIngestJob(jobId)?.status).toBe('processing');
      expect(ingestActiveTicks()).toBeGreaterThan(0);

      // Stop, then drain. The drain must still be pending — a drain that
      // returned immediately would be reporting an outcome for work still
      // running, which is the property under test.
      stopIngestWorker();
      let settled = false;
      const draining = drainIngestWorker(5000).then((r) => { settled = true; return r; });
      await sleep(80);
      expect(settled).toBe(false); // it is genuinely waiting
      expect(getIngestJob(jobId)?.status).toBe('processing');

      release();
      const result = await draining;
      expect(result.drained).toBe(true);
      expect(settled).toBe(true);
      // The outcome the drain waited for is REAL: exactly one terminal line,
      // and it is the last one. Never `done` for work that did not finish.
      const events = readJournalEntries(jobId).map((e: any) => e.event);
      expect(events.filter((e) => e === 'done' || e === 'dead')).toHaveLength(1);
      expect(events[events.length - 1]).toBe('done');
    } finally {
      if (jobId) deleteIngestJob(jobId);
      await cleanupDevice(deviceId, [cve]);
      if (prevDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
      else process.env.VMR_INGEST_QUEUE_DIR = prevDir;
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      stopIngestWorker();
      startIngestWorker({ concurrency: 1, pollMs: 600_000 });
    }
  }, 60000);

  it('a drain that runs out of budget releases the lease and leaves the job recoverable, never done', async () => {
    // The honest-failure half. An over-budget drain must NOT report the work
    // as finished: the record stays `processing` (which the stranded-job
    // sweep requeues on the next scan) and the lease is dropped so another
    // owner can take it over immediately rather than after a whole TTL.
    //
    // Vacuity: the job is held open behind a gate the test never opens until
    // the assertion, so `drained: false` cannot be reported by a drain that
    // simply had nothing to do.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-drain3-'));
    const prevDir = process.env.VMR_INGEST_QUEUE_DIR;
    process.env.VMR_INGEST_QUEUE_DIR = dir;
    const deviceId = 'dev_ing_d4_' + uid();
    let jobId = '';
    try {
      await createDevice(deviceId);
      let release!: () => void;
      const gate = new Promise<void>((r) => { release = r; });
      let entered!: () => void;
      const enteredPromise = new Promise<void>((r) => { entered = r; });
      startIngestWorker({ concurrency: 1, pollMs: 30, process: async () => { entered(); await gate; return { ok: true }; } });
      jobId = await enqueueIngestJob(deviceId, trivyBody('CVE-2099-DRN4' + uid().toUpperCase(), 'drn4' + uid()));
      await enteredPromise;

      // POSITIVE CONTROL: the lease really exists while the job is in flight,
      // so "released" below is a change and not an absence.
      const leaseWhileHeld = inspectIngestLease(jobId, dir);
      expect(leaseWhileHeld.state).toBe('held');

      stopIngestWorker();
      const result = await drainIngestWorker(60);
      expect(result.drained).toBe(false);
      expect(result.leasesReleased).toBeGreaterThanOrEqual(1);

      // The claim is gone, so the next poller — here or in a restarted
      // process — can take the job on its very next scan.
      expect(fs.existsSync(ingestLeasePath(jobId, dir))).toBe(false);
      // And the record is NOT terminal. This is the half that stops the lie.
      const rec = getIngestJob(jobId);
      expect(rec?.status).toBe('processing');
      expect(readJournalEntries(jobId).map((e: any) => e.event)).not.toContain('done');
      expect(readJournalEntries(jobId).map((e: any) => e.event)).not.toContain('dead');

      release();
      await sleep(30);
    } finally {
      if (jobId) deleteIngestJob(jobId);
      await cleanupDevice(deviceId, []);
      if (prevDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
      else process.env.VMR_INGEST_QUEUE_DIR = prevDir;
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      stopIngestWorker();
      startIngestWorker({ concurrency: 1, pollMs: 600_000 });
    }
  }, 60000);
});

// ─── BE-012 / WK-C001: a CONFIGURED store outage on the async ingest path ────
//
// `ingestPipeline` is the whole inventory pipeline (software upsert, alias
// correlation, trivy ingest, resolvers, audits, auto-remediation triggers) and
// it is a MUTATION, so it goes through `withDbWrite`: with a configured
// DATABASE_URL a primary that throws becomes a typed `DB_UNAVAILABLE` and the
// memory fallback arm is never consulted. `processOneJob` then treats that as a
// FAILURE — retry with backoff, and after `INGEST_MAX_ATTEMPTS` a dead-letter
// carrying the reason — rather than treating a non-null result as completion.
//
// The gap this closes: nothing in this file injected a store outage, so the
// whole branch was unproven. `WK-C001`'s evidence is explicit that the
// pre-fix false `done` was reachable for a "fallback-known device", and that is
// exactly the id the second test uses.
//
// HOW THE OUTAGE IS INJECTED, and why not `vi.mock`
//
// `vi.spyOn` at the call the production code ACTUALLY makes:
//   * `prisma.$queryRaw` — the exact statement `isDbAvailable()` runs. A store
//     that cannot answer `SELECT 1` is genuinely unusable, and this is the
//     probe the availability gate depends on.
//   * `prisma.device.findUnique` — the FIRST durable call `ingestPipeline`
//     makes, and the one whose failure is what a real mid-ingest outage looks
//     like. Nothing above the database boundary is stubbed.
//
// `vi.mock` is deliberately NOT used. vitest 4.1.11 reports an error thrown by
// a `vi.mock`-module function as a TEST ERROR even when production code CATCHES
// it, so a mocked failure can never prove a `catch` block works; and a
// `vi.spyOn` on a re-exported function binding does not reach a static ESM
// import. The two calls above are property lookups on a shared singleton, which
// is the case `vi.spyOn` does reach — and `trips` records every injected
// failure, so a test that never reached the write fails rather than passing.
//
// THE ORDERING CLAIM THIS DOES NOT MAKE, stated rather than faked: the
// journal-before-publish ordering inside one transition (journal line, then the
// record write) is not observable from outside the module — `appendJournalAsync`
// and `writeJobFileAsync` are module-private and there is no seam between them,
// so a test could only poll for a window it may never see, which is the
// unfailable shape. What IS observable, and is asserted, is the consequence
// that ordering exists to produce: after a dead-letter, a restart replay trusts
// the journal, finds one terminal line, and requeues nothing.
describe('BE-012: a store outage on the ingest path is a failure, never a terminal success', () => {
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  /** A real Prisma-shaped pool exhaustion — an error the pipeline can see. */
  function poolExhausted(op: string): Error {
    return Object.assign(
      new Error(
        `Timed out fetching a new connection from the connection pool (more than 20 connections). ` +
          `Current connection pool timeout: 10 seconds [${op}]`,
      ),
      { code: 'P2024', clientVersion: '5.22.0' },
    );
  }

  /**
   * Fail the store the way a real outage does, and RECORD that it was reached.
   * Returns an `arm`/`disarm` pair so the window is explicit rather than being
   * closed by an `afterEach` that a rewrite could orphan.
   *
   * `probe` chooses WHICH real outage this is, because BE-012's affected flow
   * names two and they exercise different code:
   *   - `'down'` — the availability probe itself cannot answer. This is the
   *     operator-visible outage, and it is the case a route-level availability
   *     check could plausibly cover.
   *   - `'up'`   — the database is REACHABLE at request start and the ingest
   *     write fails. No availability check can help here, so this is the case
   *     that actually pins the write boundary rather than the probe. It is also
   *     the shape the BE-053 ledger row describes: "a configured primary that
   *     throws swallows the failure and consults the memory fallback".
   */
  function armStoreOutage(trips: string[], probe: 'down' | 'up' = 'down'): { arm: () => void; disarm: () => void } {
    let restore: Array<() => void> = [];
    return {
      arm: () => {
        const raw =
          probe === 'down'
            ? vi.spyOn(prisma, '$queryRaw').mockRejectedValue(poolExhausted('SELECT 1'))
            : null;
        // The pipeline's own first durable read. A `trips` entry is written on
        // every call, so "nothing was published" below is a claim about a
        // pipeline that demonstrably ran and demonstrably failed.
        const read = vi.spyOn(prisma.device, 'findUnique').mockImplementation((async (args: any) => {
          trips.push(`device.findUnique(${String(args?.where?.id ?? '?')})`);
          throw poolExhausted('Device.findUnique');
        }) as any);
        restore = [() => raw?.mockRestore(), () => read.mockRestore()];
      },
      disarm: () => {
        for (const fn of restore) {
          try { fn(); } catch {}
        }
        restore = [];
      },
    };
  }

  /**
   * Terminal state, read from the DURABLE trail and cross-checked against the
   * record.
   *
   * `waitForIngestJob` is the right helper for a job the interval is draining
   * asynchronously, but both tests below drive every tick themselves, so the
   * job is already terminal — and its payload already deleted — by the time a
   * waiter starts. That helper deliberately refuses to call an UNOBSERVED
   * absence a success (collapsing "not written yet" into `done` is exactly what
   * made a poison job read as finished), so it correctly times out. The
   * JOURNAL is the record recovery trusts, so it is the right first answer, and
   * the two are required to agree — a journal line the record contradicts is
   * the defect, not a detail.
   */
  async function terminalOutcome(jobId: string, timeoutMs = 20000): Promise<'done' | 'dead'> {
    const start = Date.now();
    for (;;) {
      const events = readJournalEntries(jobId).map((e: any) => e.event);
      const record = getIngestJob(jobId);
      if (events.includes('dead')) {
        expect(record, `${jobId}: a dead journal line with no record at all`).not.toBeNull();
        expect(record?.status, `${jobId}: a dead journal line with the record saying "${String(record?.status)}"`).toBe('dead');
        return 'dead';
      }
      if (events.includes('done')) {
        expect(record, `${jobId}: a done journal line with the payload still on disk`).toBeNull();
        return 'done';
      }
      if (Date.now() - start > timeoutMs) throw new Error('timed out waiting for a terminal journal line for ' + jobId);
      await new Promise((r) => setTimeout(r, 25));
    }
  }

  it('retries, publishes no done event, advances nothing, and the retry converges once the store returns', async () => {
    await requireDb('ingest-store-outage/retry');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-outage-'));
    const prevDir = process.env.VMR_INGEST_QUEUE_DIR;
    const prevBase = process.env.VMR_INGEST_RETRY_BASE_MS;
    process.env.VMR_INGEST_QUEUE_DIR = dir;
    process.env.VMR_INGEST_RETRY_BASE_MS = '100';
    const deviceId = 'dev_ing_so_' + uid();
    const cveOk = 'CVE-2099-SOOK' + uid().toUpperCase();
    const cveOut = 'CVE-2099-SOOX' + uid().toUpperCase();
    const pkgOk = 'soook' + uid();
    const pkgOut = 'sooox' + uid();
    let okJob = '';
    let outJob = '';
    const trips: string[] = [];
    // A TOTAL outage: the availability probe cannot answer either. This is the
    // case an operator sees, and the one where a route-level availability check
    // could plausibly have papered over the missing write boundary.
    const outage = armStoreOutage(trips, 'down');
    try {
      await createDevice(deviceId);
      // A deliberately STALE agent row, so the control ingest below is a real
      // transition rather than a no-op. It also documents what a half-ran
      // ingest would corrupt: an ingest that advances the agent's liveness clock
      // without writing its findings shows a healthy, just-checked-in host.
      await prisma.agent.upsert({
        where: { deviceId },
        update: {},
        create: { deviceId, version: '1.0.0', status: 'offline', lastHeartbeat: new Date(Date.now() - 3600_000) } as any,
      });

      // ── POSITIVE CONTROL ──────────────────────────────────────────────────
      // A real ingest through the real worker, one tick driven by the test so
      // every tick in this file is an observation and not a race with a timer.
      // This is what makes "no done event" and "lastSeen did not move" claims
      // below about a pipeline that demonstrably works.
      startIngestWorker({ concurrency: 1, pollMs: 600_000 });
      okJob = await enqueueIngestJob(deviceId, trivyBody(cveOk, pkgOk));
      const controlTick = await runIngestTick({ now: Date.now() });
      expect(controlTick.claimed, 'the control job was not claimed, so the worker is not draining').toBe(1);
      expect(await terminalOutcome(okJob), 'the control ingest did not reach a terminal journal line').toBe('done');
      expect(readJournalEntries(okJob).filter((e: any) => e.event === 'done')).toHaveLength(1);
      const controlFinding = await prisma.finding.findFirst({
        where: { deviceId, vulnerability: { cveId: cveOk } },
      });
      expect(controlFinding?.status, 'the control ingest wrote no finding, so the pipeline is not doing its job').toBe('open');
      const afterControl: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { lastSeen: true } });
      const agentAfterControl: any = await prisma.agent.findUnique({ where: { deviceId }, select: { lastHeartbeat: true, status: true } });
      expect(agentAfterControl.status, 'the control ingest must mark the host online').toBe('active');
      expect(agentAfterControl.lastHeartbeat.getTime()).toBeGreaterThan(Date.now() - 120_000);

      // ── THE OUTAGE ────────────────────────────────────────────────────────
      const lastSeenBefore: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { lastSeen: true } });
      outage.arm();
      outJob = await enqueueIngestJob(deviceId, trivyBody(cveOut, pkgOut));
      const outageTick = await runIngestTick({ now: Date.now() });
      outage.disarm();

      expect(outageTick.claimed, 'the outage job was never claimed, so nothing below is a claim about a failed ingest').toBe(1);
      expect(trips.length, 'the injected store failure was never reached').toBeGreaterThan(0);
      expect(trips.join(' ')).toContain(deviceId);

      // PROVEN BY THE JOURNAL, not by the status of a request nobody made: there
      // is no `done` line, and there IS a `failed` line, so the outcome was
      // recorded as a failure and the record write followed it.
      const events = readJournalEntries(outJob).map((e: any) => e.event);
      expect(events, 'a failed ingest published a terminal success').not.toContain('done');
      expect(events).toContain('failed');
      expect(events.filter((e: any) => e === 'done' || e === 'dead')).toHaveLength(0);

      // The record agrees, the payload is RETAINED (durable completion deletes
      // it), and the reason is durable and names the store rather than being
      // blank.
      const rec = getIngestJob(outJob);
      expect(rec, 'the payload file was deleted for an ingest that did not commit').not.toBeNull();
      expect(fs.existsSync(path.join(dir, outJob + '.json')), 'the payload must survive a failed attempt').toBe(true);
      expect(rec?.status).toBe('pending');
      expect(rec?.attempts).toBe(1);
      expect(String(rec?.lastError), 'the retry reason must be recorded, not blank').toMatch(/Database temporarily unavailable/i);
      const failedLine = readJournalEntries(outJob).find((e: any) => e.event === 'failed');
      expect(String(failedLine?.error)).toMatch(/Database temporarily unavailable/i);

      // NOTHING ADVANCED. An interrupted ingest that still moved `lastSeen`
      // shows a healthy just-checked-in host whose findings were never written.
      const lastSeenAfter: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { lastSeen: true } });
      expect(lastSeenAfter.lastSeen.getTime(), 'a failed ingest advanced lastSeen').toBe(lastSeenBefore.lastSeen.getTime());
      const agentAfter: any = await prisma.agent.findUnique({ where: { deviceId }, select: { lastHeartbeat: true, status: true } });
      expect(agentAfter, 'the agent row vanished during a failed ingest').not.toBeNull();
      // The control already marked the host online, so `status` is not the
      // signal here — the LIVELINESS CLOCK is. A failed attempt that advanced
      // `lastHeartbeat` is what tells the fleet view "just checked in" for an
      // ingest whose findings were never written.
      expect(
        agentAfter.lastHeartbeat.getTime(),
        'a failed ingest advanced the agent heartbeat',
      ).toBe(agentAfterControl.lastHeartbeat.getTime());
      expect(await prisma.finding.count({ where: { deviceId, vulnerability: { cveId: cveOut } } })).toBe(0);
      expect(await prisma.software.count({ where: { deviceId, name: pkgOut } })).toBe(0);

      // ── THE RETRY CONVERGES ───────────────────────────────────────────────
      // One tick past the backoff, with the store healthy. If the failure had
      // corrupted the payload or burned the run, this could not complete.
      const retryTick = await runIngestTick({ now: Date.now() + 600_000 });
      expect(retryTick.claimed).toBe(1);
      expect(await terminalOutcome(outJob), 'the retry never completed once the store returned').toBe('done');
      expect(await prisma.finding.count({ where: { deviceId, vulnerability: { cveId: cveOut } } })).toBe(1);
      const eventsAfter: any[] = readJournalEntries(outJob).map((e: any) => e.event);
      expect(eventsAfter.filter((e: any) => e === 'done' || e === 'dead'), 'exactly one terminal line, ever').toHaveLength(1);
      expect(eventsAfter[eventsAfter.length - 1]).toBe('done');
    } finally {
      outage.disarm();
      vi.restoreAllMocks();
      if (okJob) deleteIngestJob(okJob);
      if (outJob) deleteIngestJob(outJob);
      await cleanupDevice(deviceId, [cveOk, cveOut]);
      if (prevDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
      else process.env.VMR_INGEST_QUEUE_DIR = prevDir;
      if (prevBase === undefined) delete process.env.VMR_INGEST_RETRY_BASE_MS;
      else process.env.VMR_INGEST_RETRY_BASE_MS = prevBase;
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      stopIngestWorker();
      startIngestWorker({ concurrency: 1, pollMs: 600_000 });
    }
  }, 90000);

  it('dead-letters an outage that never clears — availability down AND a failed write — and the worker still drains', async () => {
    await requireDb('ingest-store-outage/dead-letter');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-ingest-dead-'));
    const prevDir = process.env.VMR_INGEST_QUEUE_DIR;
    const prevBase = process.env.VMR_INGEST_RETRY_BASE_MS;
    process.env.VMR_INGEST_QUEUE_DIR = dir;
    process.env.VMR_INGEST_RETRY_BASE_MS = '100';
    const deviceId = 'dev_ing_dd_' + uid();
    const cveOk = 'CVE-2099-DDDK' + uid().toUpperCase();
    const cveDead = 'CVE-2099-DDDX' + uid().toUpperCase();
    // The id the in-memory demo store seeds. It is the one device a
    // `withDb`-style fallback COULD answer for, which is why it is the id the
    // false-terminal-success defect was reachable through.
    const fallbackKnownDevice = 'dev_001';
    let okJob = '';
    let ghostJob = '';
    let deadJob = '';
    let recoveredJob = '';
    const trips: string[] = [];
    const outageDown = armStoreOutage(trips, 'down');
    const outageUp = armStoreOutage(trips, 'up');
    try {
      await createDevice(deviceId);
      // The fallback store is a DIFFERENT store. Establishing that this id has
      // no device row anywhere is what makes "the fallback was not consulted"
      // a claim about the memory store rather than about the database.
      expect(
        await prisma.device.count({ where: { id: fallbackKnownDevice } }),
        'this id must not exist in the database, or the fallback is not the only thing that could answer for it',
      ).toBe(0);

      // ── POSITIVE CONTROL ──────────────────────────────────────────────────
      // The worker really drains a job, and `done` is really reachable. Without
      // this, "the job dead-lettered" is also what a worker that had simply
      // stopped working would report.
      startIngestWorker({ concurrency: 1, pollMs: 600_000 });
      okJob = await enqueueIngestJob(deviceId, trivyBody(cveOk, 'dddk' + uid()));
      expect((await runIngestTick({ now: Date.now() })).claimed).toBe(1);
      expect(await terminalOutcome(okJob), 'the control job must drain').toBe('done');

      // ── OUTAGE 1 of 2: the AVAILABILITY PROBE ITSELF fails, on the one device
      // id the in-memory demo store can answer for. This is the exact
      // false-terminal-success the row describes, and it is SELF-CONTAINED: the
      // pre-fix `withDb` form takes the fallback arm without running the
      // pipeline, so the store seeds itself here and then reports `done` for a
      // host whose database row does not exist. Nothing earlier in this file
      // needs to have run for that to happen.
      outageDown.arm();
      ghostJob = await enqueueIngestJob(fallbackKnownDevice, trivyBody(cveDead, 'dddx' + uid()));
      for (let attempt = 0; attempt < 3; attempt++) {
        // Each tick is driven past the retry backoff, so the attempt count is
        // an observation rather than a race with a timer.
        await runIngestTick({ now: Date.now() + attempt * 600_000 });
      }
      outageDown.disarm();
      expect(
        await terminalOutcome(ghostJob),
        'a store outage was reported as a COMPLETED ingest for a host with no database row',
      ).toBe('dead');
      // …and it was not a success dressed as a failure either: one terminal
      // line, it is `dead`, and it is the last one.
      const ghostEvents = readJournalEntries(ghostJob).map((e: any) => e.event);
      expect(ghostEvents, 'an outage published a terminal success').not.toContain('done');
      expect(ghostEvents.filter((e: any) => e === 'done' || e === 'dead'), 'exactly one terminal line, ever').toHaveLength(1);
      expect(ghostEvents[ghostEvents.length - 1], 'the terminal line must be the last one').toBe('dead');
      // The memory store may hold whatever it likes; the PLATFORM's state must
      // not have acquired a host out of it.
      expect(await prisma.device.count({ where: { id: fallbackKnownDevice } })).toBe(0);

      // ── OUTAGE 2 of 2: the primary is REACHABLE and the ingest write fails.
      // This is the case no availability check can rescue, on a device that
      // exists — so the load-bearing claim is the REASON the dead-letter
      // records, not just its existence.
      trips.length = 0;
      outageUp.arm();
      deadJob = await enqueueIngestJob(deviceId, trivyBody(cveDead, 'dddx2' + uid()));
      for (let attempt = 0; attempt < 3; attempt++) {
        await runIngestTick({ now: Date.now() + (attempt + 4) * 600_000 });
      }
      outageUp.disarm();
      expect(trips.length, 'the injected write failure was never reached, so nothing below is a claim about a failed ingest').toBeGreaterThan(0);
      expect(trips.join(' ')).toContain(deviceId);
      // And the device this job names really is in the database, so "device not
      // found" would be a falsehood rather than a fact.
      expect(await prisma.device.count({ where: { id: deviceId } })).toBe(1);

      expect(await terminalOutcome(deadJob), 'a write outage must never be reported as a completed ingest').toBe('dead');
      const events = readJournalEntries(deadJob).map((e: any) => e.event);
      expect(events, 'an outage published a terminal success').not.toContain('done');
      expect(events.filter((e: any) => e === 'done' || e === 'dead'), 'exactly one terminal line, ever').toHaveLength(1);
      expect(events[events.length - 1], 'the terminal line must be the last one').toBe('dead');

      const rec = getIngestJob(deadJob);
      expect(rec?.status).toBe('dead');
      expect(rec?.attempts).toBe(3);
      // The durable reason NAMES THE STORE. Laundering an outage into "device
      // not found" is the other half of the defect: the host exists, and a
      // read of the device table is precisely what failed.
      expect(String(rec?.lastError), 'the dead-letter does not name the store outage').toMatch(/Database temporarily unavailable/i);
      expect(String(rec?.lastError), 'an outage was reported as an unknown device').not.toMatch(/device not found/i);
      const deadLine = readJournalEntries(deadJob).find((e: any) => e.event === 'dead');
      expect(String(deadLine?.error)).toMatch(/Database temporarily unavailable/i);
      // The dead-letter keeps its payload, so the failure can be diagnosed.
      expect(fs.existsSync(path.join(dir, deadJob + '.json'))).toBe(true);
      // And the memory fallback did not invent a host in the platform's state.
      expect(await prisma.device.count({ where: { id: fallbackKnownDevice } })).toBe(0);

      // ── THE CONSEQUENCE THE ORDERING EXISTS TO PRODUCE ──────────────────────
      // `replayJournal()` is what a restarted process trusts. It must be able to
      // account for this job from the journal alone: one terminal line, nothing
      // requeued, nothing resurrected, no second terminal event. A record
      // published before its journal line would leave the durable trail unable
      // to explain it, and that is what this checks.
      const linesBeforeReplay = readJournalEntries(deadJob).length;
      expect(replayJournal(), 'a dead-lettered job was requeued by recovery').toBe(0);
      const afterReplay = readJournalEntries(deadJob);
      expect(afterReplay.length, 'recovery appended to a settled job').toBe(linesBeforeReplay);
      expect(afterReplay.filter((e: any) => e.event === 'done' || e.event === 'dead')).toHaveLength(1);
      expect(getIngestJob(deadJob)?.status).toBe('dead');
      expect(getIngestJob(deadJob)?.attempts).toBe(3);

      // ── THE WORKER IS STILL ALIVE ─────────────────────────────────────────
      // The dead-letter is an accounting of one job, not a broken poller. This
      // is the positive control on the whole test: with the store healthy again
      // the very next job completes.
      recoveredJob = await enqueueIngestJob(deviceId, trivyBody(cveOk, 'dddk2' + uid()));
      expect((await runIngestTick({ now: Date.now() })).claimed).toBe(1);
      expect(await terminalOutcome(recoveredJob), 'the worker stopped working after a dead-letter').toBe('done');
      expect(readJournalEntries(recoveredJob).filter((e: any) => e.event === 'done')).toHaveLength(1);
    } finally {
      outageDown.disarm();
      outageUp.disarm();
      vi.restoreAllMocks();
      if (okJob) deleteIngestJob(okJob);
      if (ghostJob) deleteIngestJob(ghostJob);
      if (deadJob) deleteIngestJob(deadJob);
      if (recoveredJob) deleteIngestJob(recoveredJob);
      await cleanupDevice(deviceId, [cveOk, cveDead]);
      await prisma.operationRun.deleteMany({ where: { targetId: { in: [deviceId, fallbackKnownDevice] } } }).catch(() => {});
      if (prevDir === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
      else process.env.VMR_INGEST_QUEUE_DIR = prevDir;
      if (prevBase === undefined) delete process.env.VMR_INGEST_RETRY_BASE_MS;
      else process.env.VMR_INGEST_RETRY_BASE_MS = prevBase;
      try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
      stopIngestWorker();
      startIngestWorker({ concurrency: 1, pollMs: 600_000 });
    }
    void sleep;
  }, 90000);
});
