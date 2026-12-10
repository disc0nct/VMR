// Production-readiness (2026-09-15): trivy findings must never blank out the
// Package column. Three real-drop surfaces fixed here with red-green coverage:
//  1. create with pkg:'' (fs-mode lockfile records without PkgName) -> falls
//     back to the scan target so the row is never package-less;
//  2. reopen must NOT clobber a previously-filled package identity;
//  3. reopen must also merge, not replace, when the scanner reports a real pkg.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { processInventoryJob } from './routes.js';
import { deriveFindingPackage } from '../../lib/finding-package.js';
import { requireDb } from '../../../tests/require-db.js';

const uid = () => Math.random().toString(36).slice(2, 8);
let deviceId = '';
let tenantId = '';
const createdCves: string[] = [];

function body(trivy: any[], software?: any[]) {
  return {
    hostname: 'trivypkg-test',
    os: 'Linux',
    osVersion: '22.04',
    arch: 'x64',
    collectors: { software: software || [{ name: 'trivydummy' + uid(), version: '1.0' }], trivy },
  };
}

async function findingFor(cve: string) {
  const v: any = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
  if (!v) return null;
  const f: any = await prisma.finding.findFirst({ where: { deviceId, vulnerabilityId: v.id } });
  if (!f) return null;
  const ev = typeof f.evidenceJson === 'string' ? JSON.parse(f.evidenceJson) : f.evidenceJson;
  return { ...f, ev, derived: deriveFindingPackage(ev) };
}

beforeAll(async () => {
    await requireDb('trivy-package');
  let t = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!t) t = await prisma.tenant.create({ data: { name: 'default' } as any });
  tenantId = t.id;
  deviceId = 'dev_trivypkg_' + uid();
  await prisma.device.create({ data: { id: deviceId, tenantId, hostname: 'trivypkg-test', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 3, group: 'servers' } as any });
});

afterAll(async () => {
  if (!(await isDbAvailable())) return;
  const vulns: any[] = await prisma.vulnerability.findMany({ where: { cveId: { in: createdCves } }, select: { id: true } }).catch(() => []);
  if (vulns.length) {
    await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
    await prisma.vulnerability.deleteMany({ where: { id: { in: vulns.map((v: any) => v.id) } } }).catch(() => {});
  }
  await prisma.software.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.delete({ where: { id: deviceId } }).catch(() => {});
});

describe('trivy ingest package identity', () => {
  it('create: blank pkg falls back to the scan target (never package-less)', async () => {
        await requireDb('trivy-package');
    const cve = 'CVE-2099-TPK1' + uid().toUpperCase();
    createdCves.push(cve);
    await processInventoryJob(deviceId, body([{ cve, pkg: '', installed: '1.0', fixed: '2.0', cvss: 7.5, severity: 'HIGH', target: 'requirements.txt' }]));
    const f = await findingFor(cve);
    expect(f).toBeTruthy();
    expect(f!.ev.pkg).toBe('requirements.txt');
    expect(f!.derived).toBe('requirements.txt');
  });

  it('reopen with a real pkg updates it and keeps scanner provenance', async () => {
        await requireDb('trivy-package');
    const cve = 'CVE-2099-TPK2' + uid().toUpperCase();
    createdCves.push(cve);
    await processInventoryJob(deviceId, body([{ cve, pkg: 'firstpkg', installed: '1.0', fixed: '2.0', target: '/' }]));
    const v: any = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
    await prisma.finding.update({ where: { id: (await findingFor(cve))!.id }, data: { status: 'verified_fixed' } });
    await processInventoryJob(deviceId, body([{ cve, pkg: 'secondpkg', installed: '1.0', fixed: '2.0', target: '/' }]));
    const f = await findingFor(cve);
    expect(f!.status).toBe('open');
    expect(f!.ev.pkg).toBe('secondpkg');
    expect(f!.derived).toBe('secondpkg');
  });

  it('reopen with a BLANK pkg must NOT clobber the prior package identity', async () => {
        await requireDb('trivy-package');
    const cve = 'CVE-2099-TPK3' + uid().toUpperCase();
    const pkgName = 'tpk3pkg' + uid();
    createdCves.push(cve);
    // seed the vulnerability with a name alias so correlation creates a software-named finding
    await prisma.vulnerability.create({ data: { cveId: cve, aliases: pkgName, fixedVersion: '9.0', cvss: 8.0 } as any });
    await processInventoryJob(deviceId, body([], [{ name: pkgName, version: '1.0' }]));
    const f0 = await findingFor(cve);
    expect(f0).toBeTruthy();
    expect(f0!.derived).toBe(pkgName);
    // resolve then let trivy (without correlation support this cycle) re-report
    // the same CVE with a BLANK pkg - the reopen must not erase the identity
    await prisma.finding.update({ where: { id: f0!.id }, data: { status: 'verified_fixed' } });
    await processInventoryJob(deviceId, body([{ cve, pkg: '', installed: '1.0', fixed: '9.1', cvss: 8.0, target: '/' }]));
    const f1 = await findingFor(cve);
    expect(f1!.status).toBe('open');
    expect(f1!.derived).toBe(pkgName);
  });

  it('same CVE hitting TWO packages keeps both names (unique row, no silent drop)', async () => {
        await requireDb('trivy-package');
    const cve = 'CVE-2099-TPK4' + uid().toUpperCase();
    const pA = 'tpk4liba' + uid();
    const pB = 'tpk4libb' + uid();
    createdCves.push(cve);
    await processInventoryJob(deviceId, body([
      { cve, pkg: pA, installed: '1.0', fixed: '2.0', cvss: 7.0, target: '/' },
      { cve, pkg: pB, installed: '1.0', fixed: '2.0', cvss: 9.0, target: '/' },
    ]));
    const f = await findingFor(cve);
    expect(f).toBeTruthy();
    expect(f!.derived).toBe(pB); // highest CVSS entry kept as primary
    expect(f!.ev.alsoPkgs).toContain(pA); // secondary name preserved, not dropped
    const v: any = await prisma.vulnerability.findUnique({ where: { cveId: cve } });
    expect(v.aliases).toContain(pA.toLowerCase());
    expect(v.aliases).toContain(pB.toLowerCase());
  });

  // Live failure (Ubuntu lab host): the first 3,131-CVE ingest produced
  // ZERO trivy findings — one rejected row in the 500-way Promise.all chunk
  // fan-out (the bare update arm) threw out of the loop into the stage
  // catch and aborted the whole ingest, silently. The update arm must be
  // per-row isolated like the create arm: the failing CVE keeps stale
  // catalog metadata, every finding still lands.
  it('one failing vuln upsert must not abort the whole trivy ingest', async () => {
        await requireDb('trivy-package');
    const badCve = 'CVE-2099-TPK5' + uid().toUpperCase();
    const good1 = 'CVE-2099-TPK6' + uid().toUpperCase();
    const good2 = 'CVE-2099-TPK7' + uid().toUpperCase();
    createdCves.push(badCve, good1, good2);
    // Pre-existing catalog row -> its entry takes the UPDATE path.
    await prisma.vulnerability.create({ data: { cveId: badCve, aliases: 'tpk5', fixedVersion: '2.0', cvss: 5.0 } as any });
    // Failure injection at the client middleware seam: a one-shot throw on
    // this CVE's update simulates the SQLite-busy rejection. (vi.spyOn on
    // prisma.vulnerability.update does NOT intercept calls — Prisma vends a
    // fresh bound method per access, measured live — while $use wraps the
    // shared client every production call goes through. The middleware
    // stays registered for the file; the armed flag makes it inert after
    // this test.)
    let armed = true;
    let updateAttempts = 0;
    (prisma as any).$use(async (params: any, next: any) => {
      if (armed && params.model === 'Vulnerability' && params.action === 'update' && params.args?.where?.cveId === badCve) {
        updateAttempts++;
        armed = false;
        throw new Error('simulated SQLITE_BUSY');
      }
      return next(params);
    });
    try {
      await processInventoryJob(deviceId, body([
        { cve: badCve, pkg: 'tpk5pkg', installed: '1.0', fixed: '2.0', cvss: 9.0, target: '/' },
        { cve: good1, pkg: 'tpk6pkg', installed: '1.0', fixed: '2.0', cvss: 7.0, target: '/' },
        { cve: good2, pkg: 'tpk7pkg', installed: '1.0', fixed: '2.0', cvss: 8.0, target: '/' },
      ]));
    } finally {
      armed = false;
    }
    // Positive control: the failing update really was attempted (and refused).
    expect(updateAttempts).toBe(1);
    for (const cve of [badCve, good1, good2]) {
      const f = await findingFor(cve);
      expect(f, cve).toBeTruthy();
      expect(f!.evidenceKind, cve).toBe('trivy');
    }
    // The refused update must leave the pre-existing row untouched: stale
    // metadata is the accepted degradation, and silently applying the
    // update on a retry would mask the failure accounting.
    const badRow: any = await prisma.vulnerability.findUnique({ where: { cveId: badCve } });
    expect(badRow.cvss).toBe(5.0);
  });
});
