// Async ingest queue tests: enqueue -> worker drains -> findings land and
// scans complete; 404 preserved for unknown devices; poison jobs
// dead-letter after max attempts without stalling the worker.
import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../main.js';
import { prisma, isDbAvailable } from '../lib/prisma.js';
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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
    const deviceId = 'dev_ing_ser_' + uid();
    const cve1 = 'CVE-2099-INGQS1' + uid().toUpperCase();
    const cve2 = 'CVE-2099-INGQS2' + uid().toUpperCase();
    await createDevice(deviceId);
    try {
      const j1 = await enqueueIngestJob(deviceId, trivyBody(cve1, 'ingqser1'));
      const j2 = await enqueueIngestJob(deviceId, trivyBody(cve2, 'ingqser2'));
      startIngestWorker({ concurrency: 2, pollMs: 30 });
      // j1 is picked up first; while it is still in-flight, j2 must read
      // pending (per-device claim) rather than processing concurrently.
      // Pre-fix both go processing in the same batch.
      let sawPending = false;
      for (let i = 0; i < 200; i++) {
        const s1 = getIngestJob(j1)?.status;
        const s2 = getIngestJob(j2)?.status;
        if (s1 === 'processing' && s2 === 'pending') { sawPending = true; break; }
        if (s1 === undefined || s2 === undefined) break; // j1 already drained — missed the window
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(sawPending).toBe(true);
      expect(await waitForIngestJob(j1, 30000)).toBe('done');
      expect(await waitForIngestJob(j2, 30000)).toBe('done');
      // No duplicate findings from interleaved processing.
      const f1 = await prisma.finding.count({ where: { deviceId, vulnerability: { cveId: cve1 } } });
      const f2 = await prisma.finding.count({ where: { deviceId, vulnerability: { cveId: cve2 } } });
      expect(f1).toBe(1);
      expect(f2).toBe(1);
    } finally {
      await cleanupDevice(deviceId, [cve1, cve2]);
    }
  }, 90000);

  it('GET /devices/ingest/:jobId exposes status without the payload body', async () => {
    if (!(await isDbAvailable())) return;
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
    if (!(await isDbAvailable())) return;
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
