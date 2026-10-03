import { describe, it, expect, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { getRun, runIsComplete } from '../../lib/operation-run.js';
import { inventoryIngestRunId } from './routes.js';
import { requireDb } from '../../../tests/require-db.js';

// Round-6 LIVE E2E regression (the purged-package class): correlation findings
// whose evidence package DISAPPEARS from a later inventory must resolve to
// verified_fixed EVEN WHEN that inventory carries no trivy section. The
// version-compare resolver was historically nested inside if(trivy) and
// silently skipped post-remediation (task-triggered) inventories - 4,074
// purged linux-headers findings on the live Lubuntu host stayed open until the
// 2026-09-15 E2E exposed it.

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const uid = () => Math.random().toString(36).slice(2, 8);

async function bearer() {
  return `Bearer ${jwt.sign({ sub: 'diag-op', email: 'diag-op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
}

describe('correlation absence resolver (trivy-optional)', () => {
  it('closes correlation finding when its package vanishes from a NO-TRIVY inventory', async () => {
        await requireDb('corr-resolver');
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const pkgName = 'ft-vanish-' + uid();
    const dev: any = await prisma.device.create({ data: { id: 'dev_vn_' + uid(), tenantId: t!.id, hostname: 'vn-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });
    const v: any = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-' + (String(Date.now()).slice(-5) + uid()).replace(/[^0-9]/g, '7'), cvss: 7.2, fixedVersion: '2.0', aliases: pkgName } as any });
    const ev = { software: { name: pkgName, version: '1.0', vendor: 'debian' }, matchedAlias: true };
    await prisma.software.create({ data: { deviceId: dev.id, name: pkgName, version: '1.0', vendor: 'debian' } as any });
    const f: any = await prisma.finding.create({ data: { tenantId: t!.id, deviceId: dev.id, vulnerabilityId: v.id, status: 'open', riskScore: 60, evidenceJson: JSON.stringify(ev) } as any });
    try {
      // POST the SAME software list minus the remediated package; NO trivy key.
      const payload = {
        hostname: dev.hostname, os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64',
        collectors: { software: [{ name: 'keep-alive-pkg', version: '1', vendor: 'debian' }, { name: 'bundler', version: '2', vendor: 'debian' }] },
      };
      const r = await request(app).post('/api/v1/devices/' + dev.id + '/inventory').set('Authorization', await bearer()).send(payload);
      expect(r.status).toBe(200);
      const after: any = await prisma.finding.findUnique({ where: { id: f.id } });
      expect(after?.status).toBe('verified_fixed');
      expect(String(after?.dismissedReason || after?.evidenceJson || '')).toBeTruthy();
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.scan.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.device.delete({ where: { id: dev.id } }).catch(() => {});
      await prisma.vulnerability.delete({ where: { id: v.id } }).catch(() => {});
    }
  }, 60000);
});

/**
 * P1 Task 13: the ingest is a RESUMABLE RUN, so an interrupted one is
 * detectable instead of being inferred from a filesystem journal that exists
 * only for the async path.
 *
 * The measured defect (backend/src/lib/measure-interruptions.ts): the pipeline's
 * first durable write is `Device.lastSeen = now()`, so a crash after it left the
 * fleet view showing a healthy, just-checked-in host whose findings were never
 * written - and NOTHING in the database recorded that an ingest had started.
 */
describe('inventory ingest is a recorded run (P1 Task 13)', () => {
  const t13 = uid();

  afterEach(async () => {
    const rows: any[] = await prisma.operationRun.findMany({ where: { id: { startsWith: `inventory_ingest:dev_p1t13_ing_${t13}` } }, select: { id: true } });
    const ids = rows.map((r) => String(r.id));
    if (ids.length) {
      await prisma.operationOutbox.deleteMany({ where: { runId: { in: ids } } });
      await prisma.operationRun.deleteMany({ where: { id: { in: ids } } });
    }
  });

  it('a successful ingest leaves a succeeded run, and an interrupted one leaves a run that is NOT complete', async () => {
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
    expect(t, 'this file needs the seeded default tenant').toBeTruthy();
    const deviceId = `dev_p1t13_ing_${t13}`;
    const auth = await bearer();
    await prisma.device.create({ data: { id: deviceId, tenantId: t!.id, hostname: `p1t13-ing-${t13}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any });

    try {
      // THE POSITIVE CONTROL, in the same test and before the interruption: the
      // very same POST succeeds and records a `succeeded` run. Without it,
      // "no run says the ingest finished" below would also be satisfied by an
      // ingest that never records anything at all.
      const body = {
        hostname: `p1t13-ing-${t13}`, os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64',
        collectors: { software: [{ name: 'p1t13-pkg-a', version: '1', vendor: 'debian' }] },
      };
      const ok = await request(app).post(`/api/v1/devices/${deviceId}/inventory`).set('Authorization', auth).send(body);
      expect(ok.status).toBe(200);
      expect(ok.body.accepted).toBe(true);
      const goodId = inventoryIngestRunId(deviceId, body);
      const good: any = await getRun(goodId);
      expect(good, 'a successful ingest recorded no run at all').not.toBeNull();
      expect(good.kind).toBe('inventory_ingest');
      expect(good.targetId).toBe(deviceId);
      expect(good.state).toBe('succeeded');
      expect(runIsComplete(good.state)).toBe(true);
      expect(good.attempt).toBe(1);
      // The checkpoint names how far it got, as a fact rather than a guess.
      expect(good.step).toBe('ingest-applied');
      // POSITIVE CONTROL for the software write the run describes: the package
      // really is in the database, so "the run succeeded" is about real work.
      expect(await prisma.software.count({ where: { deviceId, name: 'p1t13-pkg-a' } })).toBe(1);

      // THE INTERRUPTION, injected at the call the pipeline really makes. The
      // device row has already been written by this point (lastSeen and the
      // hostname are the first writes), which is exactly the state the
      // measurement found: a current-looking host whose work stopped half way.
      const realUpdate = prisma.software.update;
      let injected = false;
      (prisma.software as any).update = async (args: any) => {
        if (!injected) {
          injected = true;
          throw new Error('fixture:interrupted-mid-ingest');
        }
        return realUpdate.call(prisma.software, args);
      };
      const body2 = {
        hostname: `p1t13-ing-${t13}`, os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64',
        collectors: { software: [{ name: 'p1t13-pkg-a', version: '2', vendor: 'debian' }, { name: 'p1t13-pkg-b', version: '1', vendor: 'debian' }] },
      };
      let res: any = null;
      try {
        res = await request(app).post(`/api/v1/devices/${deviceId}/inventory`).set('Authorization', auth).send(body2);
      } finally {
        (prisma.software as any).update = realUpdate;
      }
      expect(injected, 'the interruption was never reached').toBe(true);
      // The interrupted ingest is a RETRYABLE failure, never a success. The code
      // is the ORIGINAL `DB_UNAVAILABLE`, not a run-specific one: a deliberate
      // refusal passes through a run with its own status and code, so the
      // console's typed handling of an ingest outage is unchanged.
      expect(res.status).toBe(503);
      expect(res.body?.code).toBe('DB_UNAVAILABLE');
      expect(String(res.body?.error ?? '')).toMatch(/retry|temporarily/i);

      // DETECTABILITY: a durable record exists, keyed by device + payload, and
      // it says the ingest did not finish.
      const badId = inventoryIngestRunId(deviceId, body2);
      const bad: any = await getRun(badId);
      expect(bad, 'an interrupted ingest left no record that it ever started').not.toBeNull();
      expect(bad.state).toBe('failed');
      expect(runIsComplete(bad.state), 'an interrupted ingest was readable as complete').toBe(false);
      expect(bad.errorCode, 'the run did not record the refusal the pipeline raised').toBe('DB_UNAVAILABLE');
      // The recorded text is the REFUSAL's, not the fixture's: the pipeline's own
      // `withDbWrite` caught the throw and re-raised it as a typed DB_UNAVAILABLE,
      // and a run records the verdict its work reached. What proves this row is
      // about THIS attempt and not a stale one is `attempt` moving to 2 on the
      // retry below - a stale row would still say 1.
      // And it is not the same run as the successful one: a new payload is new
      // work, and conflating the two would hide the first attempt's outcome.
      expect(badId).not.toBe(goodId);

      // RESUMABLE: re-posting the SAME payload continues the same run.
      const retry = await request(app).post(`/api/v1/devices/${deviceId}/inventory`).set('Authorization', auth).send(body2);
      expect(retry.status).toBe(200);
      const after: any = await getRun(badId);
      expect(after.id, 'the retry started a second run instead of continuing this one').toBe(badId);
      expect(after.state).toBe('succeeded');
      expect(after.attempt).toBe(2);
      expect(runIsComplete(after.state)).toBe(true);
      // Converged: the package the interrupted attempt never wrote is now there,
      // and the one it did write is not duplicated.
      expect(await prisma.software.count({ where: { deviceId, name: 'p1t13-pkg-b' } })).toBe(1);
      expect(await prisma.software.count({ where: { deviceId, name: 'p1t13-pkg-a' } })).toBe(1);
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId } }).catch(() => {});
      await prisma.scan.deleteMany({ where: { deviceId } }).catch(() => {});
      await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
    }
  }, 90000);
});
