import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../main.js';
import { prisma, isDbAvailable } from './prisma.js';
import { applyEolUplift, eolSlaCap, computeRiskScore } from './risk.js';
import { refreshDeviceLifecycle } from './lifecycle-sync.js';
import { requireDb } from '../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}

// Reserved test fixtures only (see vuln/routes.test.ts conventions):
// product testos / cycle 2099|2100 releases + CVE-2099-60001 + one device.
const DEVICE_ID = 'dev_eol_sync_t5';
const CVE = 'CVE-2099-60001';
const SW_NAME = 'eoltestpkg';
const DETECTOR_ID = 'EOL-TESTOS-2099';
const EOL_DATE_ISO = '2026-01-01'; // past EOL (grace ends ~2026-01-31)
const SUPPORTED_DATE_ISO = '2030-01-01'; // far future -> supported

function parseEv(v: any): any {
  return typeof v === 'string' ? JSON.parse(v) : v;
}

async function sweep() {
  // `requireDb`, NOT the two-line `const dbOk = await isDbAvailable(); if (!dbOk)
  // return;` - which is a THIRD spelling of the same guard, and the reason this
  // site was invisible to the ratchet: the detector matches the guard where the
  // probe is inlined in the condition, so binding it to a variable first moves the
  // shape outside what the instrument walks.
  //
  // A silent return from `sweep()` means the FIXTURE'S CLEANUP did not happen and
  // the tests went on to run against the previous run's rows. `isDbAvailable()`
  // is also false for a mere "database is locked", so a contended box quietly
  // disabled this file's cleanup rather than reporting that it could not clean.
  await requireDb('lib/lifecycle-sync.test.ts: sweep()');
  try {
    await prisma.finding.deleteMany({ where: { deviceId: DEVICE_ID } });
    await prisma.device.deleteMany({ where: { id: DEVICE_ID } });
    await prisma.finding.deleteMany({ where: { vulnerability: { cveId: { in: [CVE] } } } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { cveId: { in: [CVE] } } }).catch(() => {});
    const detectors = await prisma.vulnerability.findMany({
      where: { cveId: { startsWith: 'EOL-' }, aliases: { contains: 'lifecycle-detector' } },
      select: { id: true },
    });
    if (detectors.length) {
      await prisma.finding.deleteMany({ where: { vulnerabilityId: { in: detectors.map((d: any) => d.id) } } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: detectors.map((d: any) => d.id) } } }).catch(() => {});
    }
    await prisma.lifecycleRelease.deleteMany({ where: { product: { in: ['testos', 'testos2'] } } });
  } catch {}
}

async function createDevice(os: string, osVersion: string) {
  await prisma.device.deleteMany({ where: { id: DEVICE_ID } });
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  return prisma.device.create({
    data: { id: DEVICE_ID, tenantId: tenant?.id || 't_default', hostname: 'eol-sync-host', os, osVersion, arch: 'x64', criticality: 4, group: 'servers' } as any,
  });
}

function ingest(body: any) {
  return request(app).post(`/api/v1/devices/${DEVICE_ID}/inventory`).set('Authorization', bearer('Analyst')).send(body);
}

const EOL_BODY = { os: 'testos', osVersion: '2099', osBuild: '2099', collectors: { software: [{ name: SW_NAME, version: '1.0.0', vendor: 'TestVendor' }] } };

describe('applyEolUplift / eolSlaCap (pure)', () => {
  it('uplifts +15 only for eol state, capped at 100', () => {
    expect(applyEolUplift(84, 'eol')).toBe(99);
    expect(applyEolUplift(85, 'eol')).toBe(100);
    expect(applyEolUplift(100, 'eol')).toBe(100);
    expect(applyEolUplift(0, 'eol')).toBe(15);
    expect(applyEolUplift(70, 'supported')).toBe(70);
    expect(applyEolUplift(70, 'extended_support')).toBe(70);
    expect(applyEolUplift(70, 'approaching_eol')).toBe(70);
    expect(applyEolUplift(70, 'eol_grace')).toBe(70);
    expect(applyEolUplift(70, 'unknown')).toBe(70);
  });
  it('eolSlaCap returns 15 days only for eol', () => {
    expect(eolSlaCap('eol')).toBe(15);
    expect(eolSlaCap('supported')).toBeNull();
    expect(eolSlaCap('extended_support')).toBeNull();
    expect(eolSlaCap('approaching_eol')).toBeNull();
    expect(eolSlaCap('eol_grace')).toBeNull();
    expect(eolSlaCap('unknown')).toBeNull();
  });
});

describe('refreshDeviceLifecycle (direct)', () => {
  beforeEach(async () => {
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: 'testos', cycle: '2099' } },
      update: { eolDate: new Date(`${EOL_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
      create: { product: 'testos', cycle: '2099', eolDate: new Date(`${EOL_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
    });
  });
  afterEach(sweep);

  it('returns {state, daysSinceEol} and persists Device lifecycle fields', async () => {
    await createDevice('testos', '2099');
    const out = await refreshDeviceLifecycle(DEVICE_ID);
    expect(out.state).toBe('eol');
    expect(typeof out.daysSinceEol).toBe('number');
    expect(out.daysSinceEol).toBeGreaterThanOrEqual(240);
    const dev: any = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
    expect(dev.lifecycleState).toBe('eol');
    expect(dev.daysSinceEol).toBe(out.daysSinceEol);
    expect(dev.lifecycleCheckedAt).toBeTruthy();
  });
});

describe('EOL ingest hook', () => {
  beforeEach(async () => {
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: 'testos', cycle: '2099' } },
      update: { eolDate: new Date(`${EOL_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
      create: { product: 'testos', cycle: '2099', eolDate: new Date(`${EOL_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
    });
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: 'testos', cycle: '2100' } },
      update: { eolDate: new Date(`${SUPPORTED_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
      create: { product: 'testos', cycle: '2100', eolDate: new Date(`${SUPPORTED_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
    });
    await prisma.vulnerability.upsert({
      where: { cveId: CVE },
      update: { cvss: 9.8, kev: true, aliases: SW_NAME, fixedVersion: '9.9.9' },
      create: { cveId: CVE, cvss: 9.8, kev: true, description: 'Test vuln for lifecycle sync', aliases: SW_NAME, fixedVersion: '9.9.9' },
    });
  });
  afterEach(sweep);

  it('EOL ingest persists osBuild, creates detector finding, uplifts + compresses open findings', async () => {
    await createDevice('testos', '2099');
    // CVE-2099-60001 was discovered before the OS went EOL: risk 41, SLA 30 days.
    const vuln: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE } });
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const pre = await prisma.finding.create({
      data: {
        tenantId: tenant?.id || 't_default',
        deviceId: DEVICE_ID,
        vulnerabilityId: vuln.id,
        status: 'open',
        riskScore: 41,
        slaDue: new Date(Date.now() + 30 * 86400000),
        evidenceJson: JSON.stringify({ test: 'pre-eol' }),
      } as any,
    });
    const base = computeRiskScore({ cvss: 9.8, isKev: true, criticality: 4 });
    expect(base).toBeLessThan(100); // sanity: the cap must actually engage below

    const res = await ingest(EOL_BODY);
    expect(res.status).toBe(200);
    expect(res.body.source).toBe('db');

    const dev: any = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
    expect(dev!.osBuild).toBe('2099'); // Task 4 persistence via the real handler
    expect(dev!.lifecycleState).toBe('eol');
    expect(dev!.daysSinceEol).toBeGreaterThanOrEqual(240);

    const detVuln: any = await prisma.vulnerability.findUnique({ where: { cveId: DETECTOR_ID } });
    expect(detVuln).toBeTruthy();
    expect(String(detVuln.aliases)).toContain('lifecycle-detector');
    expect(String(detVuln.description)).toContain(`reached end of life on ${EOL_DATE_ISO}`);

    const detFinding: any = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerabilityId: detVuln.id } });
    expect(detFinding.status).toBe('open');
    expect(detFinding.riskScore).toBe(95);
    expect(detFinding.riskScore).toBeGreaterThanOrEqual(90);
    expect(new Date(detFinding.slaDue).getTime()).toBeLessThanOrEqual(Date.now() + 15 * 86400000 + 60000);
    expect(new Date(detFinding.slaDue).getTime()).toBeGreaterThan(Date.now());
    const ev = parseEv(detFinding.evidenceJson);
    expect(ev.lifecycle.state).toBe('eol');
    expect(ev.lifecycle.daysSinceEol).toBe(dev.daysSinceEol);
    expect(ev.lifecycle.eolDate).toBe(EOL_DATE_ISO);

    // The CVE finding got the +15 uplift capped at 100 and SLA compressed to <= 15d.
    const f: any = await prisma.finding.findUnique({ where: { id: pre.id } });
    expect(f.status).toBe('open');
    expect(f.riskScore).toBe(Math.min(100, base + 15));
    expect(f.riskScore).toBe(100);
    expect(new Date(f.slaDue).getTime()).toBeLessThanOrEqual(Date.now() + 15 * 86400000 + 60000);

    const audit = await prisma.auditEvent.findFirst({ where: { action: 'lifecycle.eol_detected', targetId: detFinding.id } });
    expect(audit).toBeTruthy();
  });

  it('EOL recompute preserves an existing deadline that is already earlier than the cap', async () => {
    await createDevice('testos', '2099');
    const vuln: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE } });
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const earlier = new Date(Date.now() + 86400000);
    const pre = await prisma.finding.create({
      data: { tenantId: tenant?.id || 't_default', deviceId: DEVICE_ID, vulnerabilityId: vuln.id, status: 'open', riskScore: 41, slaDue: earlier, evidenceJson: JSON.stringify({ test: 'earlier-than-eol-cap' }) } as any,
    });
    const res = await ingest(EOL_BODY);
    expect(res.status).toBe(200);
    const after = await prisma.finding.findUnique({ where: { id: pre.id } });
    expect(after!.riskScore).toBe(100);
    expect(after!.slaDue).toEqual(earlier);
  });

  it('is idempotent: repeated EOL ingest keeps a single open detector and capped risk', async () => {
    await createDevice('testos', '2099');
    const r1 = await ingest(EOL_BODY);
    expect(r1.status).toBe(200);
    const r2 = await ingest(EOL_BODY);
    expect(r2.status).toBe(200);

    const detFindings = await prisma.finding.findMany({
      where: { deviceId: DEVICE_ID, vulnerability: { cveId: DETECTOR_ID } },
    });
    expect(detFindings.length).toBe(1);
    expect(detFindings[0].status).toBe('open');
    expect(detFindings[0].riskScore).toBe(95);

    const cveFinding: any = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE } } });
    expect(cveFinding.riskScore).toBe(100); // not 115 — no double uplift
  });

  it('supported identity on a second ingest resolves the detector to verified_fixed', async () => {
    await createDevice('testos', '2099');
    await ingest(EOL_BODY);
    const det = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: DETECTOR_ID } } });
    expect(det!.status).toBe('open');

    const res2 = await ingest({ os: 'testos', osVersion: '2100', osBuild: '2100', collectors: { software: [{ name: SW_NAME, version: '1.0.0' }] } });
    expect(res2.status).toBe(200);
    const dev: any = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
    expect(dev.lifecycleState).toBe('supported');

    const resolved: any = await prisma.finding.findUnique({ where: { id: det!.id } });
    expect(resolved).toBeTruthy(); // row kept, never deleted
    expect(resolved.status).toBe('verified_fixed');

    const audit = await prisma.auditEvent.findFirst({ where: { action: 'lifecycle.supported_restored', targetId: det!.id } });
    expect(audit).toBeTruthy();

    // uplift stripped on resolve: back to the scanner-computed base risk
    const base = computeRiskScore({ cvss: 9.8, isKev: true, criticality: 4 });
    const cveFinding: any = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE } } });
    expect(cveFinding.riskScore).toBe(base);
    expect(cveFinding.status).toBe('open');
  });

  it('eol→eol product change resolves the stale detector and opens the new one at 95', async () => {
    await prisma.lifecycleRelease.upsert({
      where: { product_cycle: { product: 'testos2', cycle: '2099' } },
      update: { eolDate: new Date(`${EOL_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
      create: { product: 'testos2', cycle: '2099', eolDate: new Date(`${EOL_DATE_ISO}T00:00:00.000Z`), extendedDate: null },
    });
    await createDevice('testos', '2099');
    const r1 = await ingest(EOL_BODY);
    expect(r1.status).toBe(200);
    const oldDet: any = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: DETECTOR_ID } } });
    expect(oldDet!.status).toBe('open');
    expect(oldDet!.riskScore).toBe(95);
    const cveFinding: any = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE } } });
    expect(cveFinding.riskScore).toBe(100);

    // Same device re-imaged onto a DIFFERENT EOL product: stale detector must
    // resolve, the new one must open at 95, nothing else may change risk.
    const res2 = await ingest({ os: 'testos2', osVersion: '2099', osBuild: '2099', collectors: { software: [{ name: SW_NAME, version: '1.0.0' }] } });
    expect(res2.status).toBe(200);
    const dev: any = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
    expect(dev.lifecycleState).toBe('eol');

    const stale: any = await prisma.finding.findUnique({ where: { id: oldDet!.id } });
    expect(stale.status).toBe('verified_fixed'); // resolved, never deleted
    expect(stale.riskScore).toBe(95); // recompute must never touch the pinned detector risk
    const supersededAudit = await prisma.auditEvent.findFirst({ where: { action: 'lifecycle.supported_restored', targetId: oldDet!.id } });
    expect(supersededAudit).toBeTruthy();

    const newVuln: any = await prisma.vulnerability.findUnique({ where: { cveId: 'EOL-TESTOS2-2099' } });
    expect(newVuln).toBeTruthy();
    const newDet: any = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerabilityId: newVuln.id } });
    expect(newDet.status).toBe('open');
    expect(newDet.riskScore).toBe(95);
    expect(new Date(newDet.slaDue).getTime()).toBeLessThanOrEqual(Date.now() + 15 * 86400000 + 60000);
    const ev = parseEv(newDet.evidenceJson);
    expect(ev.lifecycle.state).toBe('eol');

    // exactly one open detector remains, and it is the new product's
    const openRows = await prisma.finding.findMany({ where: { deviceId: DEVICE_ID, status: 'open' }, include: { vulnerability: true } as any });
    const openDetectors: any[] = openRows.filter((f: any) => String(f.vulnerability.cveId).startsWith('EOL-') || String(f.vulnerability.aliases).includes('lifecycle-detector'));
    expect(openDetectors.length).toBe(1);
    expect(openDetectors[0].vulnerability.cveId).toBe('EOL-TESTOS2-2099');

    // no other finding changed risk: the CVE finding keeps its capped uplift
    const cveAfter: any = await prisma.finding.findUnique({ where: { id: cveFinding.id } });
    expect(cveAfter.status).toBe('open');
    expect(cveAfter.riskScore).toBe(100);
  });

  it('unknown OS records unknown state, creates no detector, leaves findings untouched', async () => {
    await createDevice('frobnix', '1.0');
    const res = await ingest({ os: 'frobnix', osVersion: '1.0', collectors: { software: [{ name: SW_NAME, version: '1.0.0' }] } });
    expect(res.status).toBe(200);
    const dev: any = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
    expect(dev.lifecycleState).toBe('unknown');
    expect(dev.daysSinceEol).toBeNull();

    const detCount = await prisma.vulnerability.count({ where: { cveId: { startsWith: 'EOL-' }, aliases: { contains: 'lifecycle-detector' } } });
    expect(detCount).toBe(0);

    const cveFinding: any = await prisma.finding.findFirst({ where: { deviceId: DEVICE_ID, vulnerability: { cveId: CVE } } });
    expect(cveFinding.riskScore).toBe(computeRiskScore({ cvss: 9.8, isKev: true, criticality: 4 }));
  });

  // Regression (review C1): the Go agent reports os:"Linux" with the distro
  // name only in osVersion (PRETTY_NAME) + osBuild. The seeded real-vocabulary
  // release row must be joined (no fixture release created here) — before the
  // fix this ingest recorded `unknown`.
  it('real agent Linux shape joins the seeded ubuntu/22.04 release row', async () => {
    const seeded: any = await prisma.lifecycleRelease.findUnique({ where: { product_cycle: { product: 'ubuntu', cycle: '22.04' } } });
    expect(seeded).toBeTruthy(); // seeded snapshot vocabulary, not a test fixture
    // Keep the fixture outside the 180-day approaching-EOL window as the
    // calendar advances; the snapshot's fixed date otherwise decays.
    await prisma.lifecycleRelease.update({
      where: { product_cycle: { product: 'ubuntu', cycle: '22.04' } },
      data: { eolDate: new Date(Date.now() + 365 * 86400000) },
    });
    await createDevice('Linux', 'Ubuntu 22.04.5 LTS (Jammy Jellyfish)');
    const res = await ingest({
      os: 'Linux',
      osVersion: 'Ubuntu 22.04.5 LTS (Jammy Jellyfish)',
      osBuild: '22.04 kernel 5.15.0-91-generic',
      collectors: { software: [{ name: SW_NAME, version: '1.0.0' }] },
    });
    expect(res.status).toBe(200);
    const dev: any = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
    expect(dev.osBuild).toBe('22.04 kernel 5.15.0-91-generic');
    // ubuntu/22.04 is kept > 180d out by the relative fixture above → supported, joined:
    // daysSinceEol is a NUMBER (0 pre-EOL), never the null of `unknown`.
    expect(dev.lifecycleState).toBe('supported');
    expect(dev.daysSinceEol).toBe(0);
    expect(dev.lifecycleCheckedAt).toBeTruthy();
    // no EOL detector for a supported identity
    const detCount = await prisma.vulnerability.count({ where: { cveId: 'EOL-UBUNTU-22.04', aliases: { contains: 'lifecycle-detector' } } });
    expect(detCount).toBe(0);
  });
});
