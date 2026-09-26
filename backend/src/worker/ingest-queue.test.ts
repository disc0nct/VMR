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
import { processInventoryJob } from '../modules/inventory/routes.js';
import {
  enqueueIngestJob,
  startIngestWorker,
  stopIngestWorker,
  waitForIngestJob,
  getIngestJob,
  deleteIngestJob,
  readJournalEntries,
  tryClaimIngestDevice,
  releaseIngestDevice,
} from './ingest-queue.js';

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
