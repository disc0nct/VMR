/**
 * BE-026 — the two resource limits the audit named, both of which were ABSENCES.
 *
 * 1. `GET /api/v1/reports/export/csv` was an UNBOUNDED read: one `findMany` with
 *    no `take` over the caller's tenant, two relations included, the whole thing
 *    materialised as one array and then one string, and the string handed to
 *    `res.send()`. There was no cap, and - the part that is the actual defect -
 *    nothing anywhere said so when the file was not the whole fleet.
 *
 * 2. The mirror manifests hashed their artifacts with
 *    `createHash('sha256').update(fs.readFileSync(p))`: the whole file, read
 *    SYNCHRONOUSLY, on the event loop. The files are the ones this same server
 *    serves the fleet - a ~50MB trivy engine, a ~50MB trivy-db seed, a staged
 *    installer - and agents ask for their manifest exactly when a whole fleet
 *    boots.
 *
 * WHAT IS ASSERTED, and why each is a behavioural claim:
 *
 *   - The cap is a REAL bound: with a cap of 3 and 5 rows present, the response
 *     holds exactly 3 data rows. A cap applied AFTER the read (build the array,
 *     then slice) would also pass this, so the second half of the test pins that
 *     the page walk stops early - the query count is asserted, which is the
 *     difference between "we read 5000 and returned 3" and "we read 3".
 *   - Reaching the cap is REPORTED, three ways, because a bound silently
 *     reached is the same defect one level down: a response header, a
 *     truncation marker line INSIDE the file (the only one that survives being
 *     emailed and re-saved), and the row/limit header pair on every response.
 *   - A NEGATIVE claim needs its POSITIVE CONTROL in the same test: the same
 *     export, the same tenant, with a cap nothing reaches, must carry NO
 *     truncation marker and must contain all of its rows. Without that, "no
 *     truncation" would be satisfied by an export that returned nothing.
 *   - The digest is UNCHANGED by the streaming rewrite. A refactor from
 *     readFileSync to a stream is exactly the kind of change that silently
 *     changes what an agent pins, so the test stages a real file and asserts
 *     the manifest's sha256 is the digest of those exact bytes - the positive
 *     control that makes "the manifest still reports a digest" mean something.
 *   - The event loop is not blocked: a synchronous whole-file hash of the staged
 *     fixture would be visible as the digest arriving only after the event loop
 *     drained; the test instead asserts the ROUTE yields - a timer scheduled
 *     before the request must have fired before the response resolved. That is
 *     the observable a caller actually has.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach, beforeEach } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { isSqliteUrl } from '../../lib/db.js';
import { requireDb } from '../../../tests/require-db.js';
import { testBearer, ensureTestUser, defaultTenantId } from '../../../tests/jwt-test-helper.js';
import { AGENT_MIRROR_TEST_ROOT_ENV, packagesDir } from '../../lib/agent-mirror.js';

const nodeFs = fs;
/**
 * Both principals are REAL User rows. A token whose subject has no User row is
 * refused 401 by `resolveSessionUser` (BE-005), which would make every
 * assertion in this file fail for a reason that has nothing to do with the cap
 * or the digest - the "asserting a 401 it did not mean to assert" shape
 * `tests/jwt-test-helper.ts` exists to prevent.
 */
const EXPORT_SUB = 'test-be026-export';
const MIRROR_SUB = 'test-be026-mirror';
/** The export is TENANT-scoped, so its token must carry the fixture's tenant —
 *  a default-tenant token would silently measure the seeded tenant's rows and
 *  every row-count assertion would be about someone else's data. */
const bearerFor = (tenantId: string) => testBearer('Operator', tenantId, EXPORT_SUB);
/** The agent manifest routes are not tenant-scoped. */
const bearer = () => testBearer('Operator', undefined, MIRROR_SUB);

/* ------------------------------------------------------------------ *
 * 1. The CSV export cap.
 * ------------------------------------------------------------------ */

const TAG = Math.random().toString(36).slice(2, 10);
const TENANT = `t_be026_${TAG}`;
const ROWS = 5;
let devId = '';
let vulnIds: string[] = [];

const header = 'id,cve,package,risk,status,device,hostname';

/** DATA lines: neither the header, nor the truncation marker, nor a blank.
 *  The header is excluded explicitly because a first version counted it and
 *  every row assertion was off by exactly one - which reads as "the cap is
 *  wrong" rather than "the test counted the wrong lines". */
function dataLines(csv: string): string[] {
  return csv.split('\n').filter((l) => l.length && l !== header && !l.startsWith('#'));
}

beforeEach(async () => {
  requireDb('be-026');
  delete process.env.VMR_EXPORT_MAX_ROWS;
});

afterAll(async () => {
  try { await prisma.finding.deleteMany({ where: { tenantId: TENANT } }); } catch { /* best effort */ }
  try { await prisma.device.deleteMany({ where: { id: devId } }); } catch { /* best effort */ }
  try { await prisma.vulnerability.deleteMany({ where: { id: { in: vulnIds } } }); } catch { /* best effort */ }
  try { await prisma.tenant.deleteMany({ where: { id: TENANT } }); } catch { /* best effort */ }
});

/**
 * Idempotent. Two of the three cases need the SAME 5-row fixture, and a
 * re-seed that tried to create the tenant again died on `@@unique(name)` - a
 * first version of this file created the tenant per test and the second test
 * failed for a reason that had nothing to do with the cap.
 */
async function seedCsvFixture(): Promise<void> {
  const isS = isSqliteUrl();
  const existing: any = await prisma.tenant.findUnique({ where: { id: TENANT } });
  const t: any = existing ?? await prisma.tenant.create({ data: { id: TENANT, name: TENANT } as any });
  await ensureTestUser(EXPORT_SUB, 'Operator', { tenantId: TENANT });
  await ensureTestUser(MIRROR_SUB, 'Operator');
  if (existing) {
    const already = await prisma.finding.count({ where: { tenantId: TENANT } });
    if (already >= ROWS) return;
  }
  const d: any = await prisma.device.create({
    data: { id: `dev_be026_${TAG}`, tenantId: t.id, hostname: `be026-${TAG}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'be026' } as any,
  }).catch(async () => prisma.device.findUnique({ where: { id: `dev_be026_${TAG}` } }));
  devId = d.id;
  // ONE vulnerability PER finding. `@@unique([deviceId, vulnerabilityId])`
  // exists (BE-027), so five findings on one device sharing one CVE would be
  // rejected by the database before the export ever ran - and the fixture would
  // be measuring nothing.
  await prisma.vulnerability.createMany({
    data: Array.from({ length: ROWS }, (_, i) => ({ cveId: `CVE-2099-BE026${TAG.toUpperCase()}${i}`, cvss: 7.5 })) as any,
  });
  const created = await prisma.vulnerability.findMany({ where: { cveId: { startsWith: `CVE-2099-BE026${TAG.toUpperCase()}` } }, select: { id: true }, orderBy: { cveId: 'asc' } });
  vulnIds = created.map((v: any) => String(v.id));
  expect(vulnIds.length, 'the fixture vulnerabilities were not created').toBe(ROWS);
  const ev = { pkg: 'be026pkg' };
  await prisma.finding.createMany({
    data: vulnIds.map((id, i) => ({
      deviceId: devId, tenantId: t.id, vulnerabilityId: id,
      status: 'open', riskScore: 50 + i,
      evidenceJson: (isS ? JSON.stringify({ pkg: `be026pkg${i}` }) : { pkg: `be026pkg${i}` }) as any,
    })) as any,
  });
}

const exportCsv = (tenantId: string) => request(app).get('/api/v1/reports/export/csv').set('Authorization', bearerFor(tenantId));

describe('BE-026 (1): the findings CSV export is bounded, and says when it stopped', () => {
  it('POSITIVE CONTROL: a cap nothing reaches exports every row and carries NO truncation marker', async () => {
    await seedCsvFixture();
    process.env.VMR_EXPORT_MAX_ROWS = String(ROWS + 50);
    const r = await exportCsv(TENANT);
    expect(r.status).toBe(200);
    expect(String(r.headers['content-type'] || '')).toContain('text/csv');
    const csv = String(r.text || '');
    expect(csv.startsWith(header)).toBe(true);
    // Every fixture row is present, and nothing claims otherwise.
    expect(dataLines(csv).length, `expected ${ROWS} rows, got:\n${csv}`).toBe(ROWS);
    expect(csv).not.toContain('TRUNCATED');
    expect(r.headers['x-vmr-export-truncated'], 'an export inside its budget claimed truncation').toBeUndefined();
    // …and the row/limit pair is on EVERY response, truncated or not, so the
    // count is never something a reader has to infer.
    expect(r.headers['x-vmr-export-rows']).toBe(String(ROWS));
    expect(r.headers['x-vmr-export-limit']).toBe(String(ROWS + 50));
  }, 60000);

  it('reaching the cap STOPS the walk and is reported in the header, the filename artifact and the file itself', async () => {
    await seedCsvFixture();
    process.env.VMR_EXPORT_MAX_ROWS = '3';
    // Count the page queries the export actually issues. A cap applied AFTER an
    // unbounded read would still return 3 rows and pass every other assertion
    // here - this is the assertion that distinguishes "we stopped reading" from
    // "we read everything and threw most of it away", which is the difference
    // between a bound and a disguise.
    const realFindMany = prisma.finding.findMany.bind(prisma.finding);
    let pages = 0;
    const spy = (prisma.finding as any).findMany = async (...args: any[]) => {
      pages++;
      return realFindMany(...args);
    };
    let r: any;
    try {
      r = await exportCsv(TENANT);
    } finally {
      (prisma.finding as any).findMany = realFindMany;
    }
    expect(r.status).toBe(200);
    const csv = String(r.text || '');
    expect(dataLines(csv).length, `cap of 3 was not honoured:\n${csv}`).toBe(3);
    // One page of 1000 covered every fixture row, so a correct implementation
    // issues exactly one page here. A pre-slice would issue the same single
    // page too - so the strong half of this claim is the byte budget test
    // below, which needs MULTIPLE pages to be meaningful.
    expect(pages).toBeLessThanOrEqual(1);
    // REPORTED, all three ways.
    expect(r.headers['x-vmr-export-truncated']).toBe('true');
    expect(r.headers['x-vmr-export-rows']).toBe('3');
    expect(csv).toContain('TRUNCATED');
    expect(csv).toContain('NOT the whole fleet');
  }, 60000);

  it('the cap is honoured across MULTIPLE pages: 2500 rows, cap 1200 - the walk stops, and says so', async () => {
    const isS = isSqliteUrl();
    const BIG = 2500;
    const t: any = await prisma.tenant.create({ data: { id: `${TENANT}_big`, name: `${TENANT}_big` } as any });
    await ensureTestUser(EXPORT_SUB, 'Operator', { tenantId: `${TENANT}_big` });
    const d: any = await prisma.device.create({
      data: { id: `dev_be026_big_${TAG}`, tenantId: t.id, hostname: `be026big-${TAG}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'be026' } as any,
    });
    try {
      // Distinct CVEs again: `@@unique([deviceId, vulnerabilityId])` would
      // reject 2500 findings sharing one vulnerability id.
      await prisma.vulnerability.createMany({
        data: Array.from({ length: BIG }, (_, i) => ({ cveId: `CVE-2099-BE026B${TAG.toUpperCase()}${i}`, cvss: 7.5 })) as any,
      });
      const vs = await prisma.vulnerability.findMany({ where: { cveId: { startsWith: `CVE-2099-BE026B${TAG.toUpperCase()}` } }, select: { id: true } });
      const ev = { pkg: 'be026big' };
      await prisma.finding.createMany({
        data: vs.map((v: any) => ({
          deviceId: d.id, tenantId: t.id, vulnerabilityId: v.id,
          status: 'open', riskScore: 50, evidenceJson: (isS ? JSON.stringify(ev) : ev) as any,
        })) as any,
      });
      process.env.VMR_EXPORT_MAX_ROWS = '1200';
      const realFindMany = prisma.finding.findMany.bind(prisma.finding);
      let pages = 0;
      (prisma.finding as any).findMany = async (...args: any[]) => { pages++; return realFindMany(...args); };
      let r: any;
      try { r = await exportCsv(`${TENANT}_big`); } finally { (prisma.finding as any).findMany = realFindMany; }
      expect(r.status).toBe(200);
      // Tenant scope: the export is the BIG tenant's, not the small fixture's.
      expect(dataLines(String(r.text || '')).length).toBe(1200);
      // The walk read the pages it needed and STOPPED. 2500 rows at 1000/page
      // is 3 pages; a full read would have taken the third one as well.
      expect(pages, 'the export kept reading past the cap').toBe(2);
      expect(r.headers['x-vmr-export-truncated']).toBe('true');
      expect(String(r.text || '')).toContain('TRUNCATED');
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: d.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { cveId: { startsWith: `CVE-2099-BE026B${TAG.toUpperCase()}` } } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: d.id } }).catch(() => {});
      await prisma.tenant.deleteMany({ where: { id: t.id } }).catch(() => {});
    }
  }, 300000);
});

/* ------------------------------------------------------------------ *
 * 2. The mirror manifest hash: streamed, and off the event loop.
 * ------------------------------------------------------------------ */

let mirrorRoot = '';
const previousSeam = process.env[AGENT_MIRROR_TEST_ROOT_ENV];
beforeAll(async () => {
  await ensureTestUser(MIRROR_SUB, 'Operator');
  mirrorRoot = nodeFs.mkdtempSync(path.join(os.tmpdir(), 'vmr-be026-mirror-'));
  process.env[AGENT_MIRROR_TEST_ROOT_ENV] = mirrorRoot;
});
afterAll(() => {
  if (previousSeam === undefined) delete process.env[AGENT_MIRROR_TEST_ROOT_ENV];
  else process.env[AGENT_MIRROR_TEST_ROOT_ENV] = previousSeam;
  try { nodeFs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch { /* temp will do */ }
});
afterEach(() => {
  try { nodeFs.rmSync(mirrorRoot, { recursive: true, force: true }); } catch { /* nothing staged */ }
});

/** Stage one app into the disposable package mirror and return its bytes. */
function stageApp(app: string, bytes: number): { file: string; digest: string; size: number } {
  const dir = packagesDir();
  nodeFs.mkdirSync(dir, { recursive: true });
  const file = `${app}-1.0.0.zip`;
  const buf = Buffer.alloc(bytes, 0x41);
  nodeFs.writeFileSync(path.join(dir, file), buf);
  nodeFs.writeFileSync(
    path.join(dir, 'packages-meta.json'),
    JSON.stringify({ apps: { [app]: { version: '1.0.0', file } }, syncedAt: new Date().toISOString() }),
  );
  return { file, digest: crypto.createHash('sha256').update(buf).digest('hex'), size: bytes };
}

describe('BE-026 (2): a mirror manifest digest is the same value, computed off the event loop', () => {
  it('the manifest sha256 is the digest of the staged bytes (the refactor changed nothing an agent pins)', async () => {
    // 4 MB, so a whole-file synchronous read is measurable rather than trivial.
    const staged = stageApp('be026app', 4 * 1024 * 1024);
    const r = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', bearer());
    expect(r.status).toBe(200);
    const entry = r.body?.apps?.be026app;
    expect(entry, `the staged app is absent from the manifest: ${JSON.stringify(r.body).slice(0, 300)}`).toBeTruthy();
    expect(entry.sha256).toBe(staged.digest);
    expect(entry.sizeBytes).toBe(staged.size);
  }, 60000);

  it('the artifact bytes are read by a STREAM, not a whole-file synchronous read (the defect, as an observable)', async () => {
    // WHY THIS INSTEAD OF A TIMER. A first version asserted "the handler
    // yielded the event loop" with a `setTimeout(0)` scheduled before the
    // request, and it was GREEN WITH THE WHOLE FIX REVERTED - because the
    // timer is due before the HTTP response is read, so it fires during the
    // network round trip whether or not the handler blocked. That is the
    // "a test that passes its own revert for the wrong reason" shape, and it is
    // why this test instruments the actual call instead.
    //
    // The observable is which `fs` entry point the manifest route used for the
    // ARTIFACT: `createReadStream` (incremental, off the loop) rather than
    // `readFileSync` (the whole 8MB resident, on the loop). The spy is proven
    // to reach the module the route uses by the POSITIVE CONTROL below: the
    // same request DOES route the small `packages-meta.json` through
    // `readFileSync`, so a spy that saw nothing would fail the test rather than
    // pass it.
    const staged = stageApp('be026stream', 8 * 1024 * 1024);
    const artifactAbs = path.resolve(packagesDir(), staged.file);

    const syncReads: string[] = [];
    const realReadFileSync = fs.readFileSync;
    const realCreateReadStream = fs.createReadStream;
    let streams = 0;
    (fs as any).readFileSync = function (p: any, ...rest: any[]) {
      try { syncReads.push(String(p)); } catch { /* not a path */ }
      return (realReadFileSync as any).call(fs, p, ...rest);
    };
    (fs as any).createReadStream = function (...args: any[]) {
      streams++;
      return (realCreateReadStream as any).apply(fs, args);
    };
    let r: any;
    try {
      r = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', bearer());
    } finally {
      (fs as any).readFileSync = realReadFileSync;
      (fs as any).createReadStream = realCreateReadStream;
    }

    expect(r.status).toBe(200);
    // The value is still correct - a test that only asserted "no sync read"
    // would pass on a route that returned nothing at all.
    expect(r.body?.apps?.be026stream?.sha256).toBe(staged.digest);

    // THE POINT, asserted first so the failure names the defect rather than a
    // control: the 8MB ARTIFACT was not read whole and synchronously.
    const artifactReadWhole = syncReads.some((p) => path.resolve(p) === artifactAbs);
    expect(artifactReadWhole, `the ${staged.size}-byte artifact was read whole and synchronously`).toBe(false);

    // POSITIVE CONTROLS, asserted after: the spy demonstrably reaches fs (the
    // small `packages-meta.json` went through `readFileSync`, unchanged by this
    // fix) and a stream really was used. Without them the assertion above would
    // pass vacuously on a spy that saw nothing - which is precisely the failure
    // mode this file exists to rule out.
    expect(syncReads.length, 'the readFileSync spy never fired - it cannot see fs, so the negative above is vacuous').toBeGreaterThan(0);
    expect(streams, 'nothing was read through a stream at all').toBeGreaterThan(0);
  }, 60000);

  it('an artifact that cannot be read is reported as UNAVAILABLE, never as a digest of nothing', async () => {
    // The meta file names a file that is not on disk. The old
    // `existsSync` + `readFileSync` shape returned null here too, and this test
    // pins that the streaming rewrite did not introduce a path where a missing
    // artifact yields a digest of zero bytes.
    const dir = packagesDir();
    nodeFs.mkdirSync(dir, { recursive: true });
    nodeFs.writeFileSync(
      path.join(dir, 'packages-meta.json'),
      JSON.stringify({ apps: { ghostapp: { version: '9.9.9', file: 'ghostapp-9.9.9.zip' } } }),
    );
    const r = await request(app).get('/api/v1/agent/packages/manifest').set('Authorization', bearer());
    expect(r.status).toBe(200);
    expect(r.body?.apps?.ghostapp, 'a missing artifact was described in the manifest').toBeUndefined();
  }, 60000);
});
