import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import zlib from 'node:zlib';
import request from 'supertest';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';

/**
 * P1 Task 14 — tenant-keyed compliance persistence, and EXACT evidence
 * directory selection.
 *
 * Two independent leaks, both in the report module:
 *
 *  1. `persistComplianceSnapshot` computed a PLATFORM-WIDE rollup (no tenant
 *     predicate at all) and then wrote it under whichever tenant was named
 *     `default`, with a hardcoded `'t_default'` literal as the fallback.
 *     `POST /compliance/persist` reached it with no request scope whatsoever, so
 *     any authenticated write role could append a snapshot; `GET /compliance`
 *     then listed the last 20 `ComplianceReport` rows of the whole platform to
 *     anyone. A tenant's compliance history — CIS score, SLA compliance,
 *     device/finding counts — was everybody's.
 *
 *  2. `getEvidenceBundle(deviceId)` selected files with
 *     `f.includes(deviceId)` on the ABSOLUTE path. `dev_1` matched `dev_10/…`
 *     and `dev_1x/…`; worse, whenever EVIDENCE_ROOT itself contained the id as
 *     a substring the filter matched EVERY file and silently degraded to no
 *     filter at all. The route had already proved the caller owns the device,
 *     so the download carried other devices' before/after proof.
 *
 * EVIDENCE_ROOT is pinned at MODULE LOAD (evidence.ts reads the env when the
 * module is first imported), so it is set here in the module body and the app
 * is imported dynamically in `beforeAll` — the same ordering
 * evidence-ownership.test.ts relies on.
 */
const uid = () => randomUUID().replace(/-/g, '').slice(0, 8);

let evidenceRoot: string;
evidenceRoot = await mkdtemp(join(tmpdir(), 'vmr-report-evidence-'));
process.env.EVIDENCE_ROOT = evidenceRoot;

let app: any;

const T_A = `t_rep_a_${uid()}`;
const T_B = `t_rep_b_${uid()}`;
const OP_A = `rep-op-a-${uid()}`;
const OP_B = `rep-op-b-${uid()}`;
const SA = `rep-sa-${uid()}`;
/** Names the platform as a whole. A persisted row may never carry it. */
const GHOST = `t_rep_ghost_${uid()}`;

/** `dev_1` is a strict PREFIX of both of these. */
const DEV = 'dev_1';
const DEV_PREFIX = 'dev_10';
const DEV_CONTAINS = 'dev_1x';
const DEV_MANY = 'dev_many';

const authA = () => `Bearer ${testToken({ sub: OP_A, role: 'Analyst', tenantId: T_A })}`;
const authB = () => `Bearer ${testToken({ sub: OP_B, role: 'Analyst', tenantId: T_B })}`;
const authSa = () => `Bearer ${testToken({ sub: SA, role: 'SuperAdmin', tenantId: GHOST })}`;
const authGhost = () => `Bearer ${testToken({ sub: OP_A, role: 'Analyst', tenantId: GHOST })}`;

/** The compliance rows that already existed when this file started. */
let baselineReportIds: string[] = [];

// ── ZIP reader ──────────────────────────────────────────────────────────────
// Central-directory walk (offsets verified against archiver's output) plus a
// per-entry inflate, so the assertions are about what the archive CONTAINS and
// not merely about how many entries it has.
type ZipEntry = { path: string; symlink: boolean; body: string };

function readZip(bytes: Buffer): ZipEntry[] {
  const eocd = bytes.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (eocd < 0) throw new Error('ZIP_EOCD_MISSING');
  const count = bytes.readUInt16LE(eocd + 10);
  let offset = bytes.readUInt32LE(eocd + 16);
  const entries: ZipEntry[] = [];
  for (let i = 0; i < count; i += 1) {
    if (bytes.readUInt32LE(offset) !== 0x02014b50) throw new Error('ZIP_CENTRAL_DIRECTORY_INVALID');
    const method = bytes.readUInt16LE(offset + 10);
    const compressedSize = bytes.readUInt32LE(offset + 20);
    const nameLength = bytes.readUInt16LE(offset + 28);
    const extraLength = bytes.readUInt16LE(offset + 30);
    const commentLength = bytes.readUInt32LE(offset + 32);
    // external file attributes sit at 38; the high 16 bits are the unix mode,
    // and S_IFLNK (0xa000) is how a symlink entry would announce itself.
    const externalAttributes = bytes.readUInt32LE(offset + 38);
    const localOffset = bytes.readUInt32LE(offset + 42);
    const name = bytes.subarray(offset + 46, offset + 46 + nameLength).toString('utf8');
    const localNameLength = bytes.readUInt16LE(localOffset + 26);
    const localExtraLength = bytes.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLength + localExtraLength;
    const raw = bytes.subarray(dataStart, dataStart + compressedSize);
    const body = method === 0 ? raw : zlib.inflateRawSync(raw);
    entries.push({ path: name, symlink: ((externalAttributes >>> 16) & 0xf000) === 0xa000, body: body.toString('utf8') });
    offset += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

/**
 * The text a compliance PDF actually shows.
 *
 * pdfkit writes compressed content streams whose text is hex-encoded AND split
 * into kerned runs — "Tenant: t_rep_a_x" arrives inside one text-showing
 * operator as `[<54> 120 <656e616e743a> 50 <20745f...>] TJ`. So the readable
 * text is recovered by inflating every stream and reassembling the runs per
 * `TJ` array (one line each): a plain byte search for the tenant id finds
 * nothing at all, and a whole-stream replace would leave the kerning numbers
 * wedged between words.
 */
function pdfVisibleText(bytes: Buffer): string {
  const marker = Buffer.from('stream');
  const endMarker = Buffer.from('endstream');
  let content = '';
  let at = bytes.indexOf(marker);
  while (at !== -1) {
    let start = at + marker.length;
    if (bytes[start] === 0x0d) start += 1;
    if (bytes[start] === 0x0a) start += 1;
    const stop = bytes.indexOf(endMarker, start);
    if (stop === -1) break;
    try { content += zlib.inflateSync(bytes.subarray(start, stop)).toString('latin1'); } catch { /* not a flate stream */ }
    // Continue past `endstream` itself — the word contains `stream`.
    at = bytes.indexOf(marker, stop + endMarker.length);
  }
  const lines: string[] = [];
  for (const array of content.match(/\[[^\]]*\]\s*TJ/g) || []) {
    let line = '';
    for (const run of array.match(/<([0-9A-Fa-f]*)>|\(((?:[^()\\]|\\.)*)\)/g) || []) {
      line += run.startsWith('<')
        ? Buffer.from(run.slice(1, -1), 'hex').toString('latin1')
        : run.slice(1, -1).replace(/\\(.)/g, '$1');
    }
    if (line) lines.push(line);
  }
  return lines.join('\n');
}

function binaryParser(res: any, callback: (err: Error | null, body?: Buffer) => void) {
  res.setEncoding('binary');
  let data = '';
  res.on('data', (chunk: any) => { data += chunk; });
  res.on('end', () => callback(null, Buffer.from(data, 'binary')));
}

async function bundle(headers: string, deviceId?: string) {
  const q = deviceId === undefined ? '' : `?deviceId=${encodeURIComponent(deviceId)}`;
  return request(app).get(`/api/v1/reports/evidence/bundle.zip${q}`)
    .set('Authorization', headers).buffer(true).parse(binaryParser);
}

async function seedEvidence(deviceId: string, marker: string, file = 'evidence.json') {
  const dir = join(evidenceRoot, deviceId);
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, file), JSON.stringify({ marker }));
  return marker;
}

/** A directory link from inside one device's tree to another device's tree. */
async function seedLinkedDirectory(fromDevice: string, toDevice: string) {
  await symlink(join(evidenceRoot, toDevice), join(evidenceRoot, fromDevice, 'linked'), 'junction');
}

/** Wipe the tree between tests; the root itself is pinned at module load. */
async function clearTree() {
  for (const entry of await readdir(evidenceRoot).catch(() => [])) {
    await rm(join(evidenceRoot, entry), { recursive: true, force: true });
  }
}

async function newReports(tenantIds: string[]) {
  const rows = await prisma.complianceReport.findMany({ where: { tenantId: { in: tenantIds } }, select: { id: true, tenantId: true, period: true } });
  return rows.filter((r: any) => !baselineReportIds.includes(r.id));
}

beforeAll(async () => {
  expect(await isDbAvailable(), 'test.db required — refusing vacuous green').toBe(true);
  app = (await import('../../main.js')).app;

  await prisma.tenant.createMany({ data: [{ id: T_A, name: T_A }, { id: T_B, name: T_B }] as any });
  await ensureTestUser(OP_A, 'Analyst', { tenantId: T_A });
  await ensureTestUser(OP_B, 'Analyst', { tenantId: T_B });
  await ensureTestUser(SA, 'SuperAdmin', { tenantId: T_A });
  await prisma.device.createMany({
    data: [
      { id: DEV, tenantId: T_A, hostname: 'rep-dev-1', os: 'Linux', osVersion: '1', arch: 'amd64' },
      { id: DEV_MANY, tenantId: T_A, hostname: 'rep-dev-many', os: 'Linux', osVersion: '1', arch: 'amd64' },
    ] as any,
  });
  baselineReportIds = (await prisma.complianceReport.findMany({ select: { id: true } })).map((r: any) => String(r.id));
}, 120000);

afterEach(async () => { await clearTree(); });

afterAll(async () => {
  if (await isDbAvailable()) {
    // Only the rows this file created; everything else is another suite's.
    const created = await prisma.complianceReport.findMany({ where: { id: { notIn: baselineReportIds } }, select: { id: true } }).catch(() => [] as any[]);
    if (created.length) await prisma.complianceReport.deleteMany({ where: { id: { in: created.map((r: any) => r.id) } } }).catch(() => {});
    await prisma.device.deleteMany({ where: { id: { in: [DEV, DEV_MANY] } } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: { in: [T_A, T_B] } } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: { in: [OP_A, OP_B, SA] } } }).catch(() => {});
  }
  delete process.env.EVIDENCE_ROOT;
  try { await rm(evidenceRoot, { recursive: true, force: true }); } catch {}
}, 60000);

describe('P1 Task 14 — compliance persistence is keyed to the resolved tenant', () => {
  it('persists each tenant under its OWN id and lists only the caller tenant history', async () => {
    const created = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', authA()).send({ period: '30d' });
    expect(created.status).toBe(201);
    const alsoB = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', authB()).send({ period: '30d' });
    expect(alsoB.status).toBe(201);

    // Each write is stamped with the tenant whose numbers it holds. Pre-fix
    // BOTH rows came back stamped with the tenant named 'default'.
    expect(created.body.report.tenantId).toBe(T_A);
    expect(alsoB.body.report.tenantId).toBe(T_B);

    const rowsA = await newReports([T_A]);
    const rowsB = await newReports([T_B]);
    expect(rowsA.length).toBeGreaterThan(0);
    expect(rowsB.length).toBeGreaterThan(0);
    expect(rowsA.every((r: any) => r.tenantId === T_A)).toBe(true);
    expect(rowsB.every((r: any) => r.tenantId === T_B)).toBe(true);
    // Nothing was filed under a synthesized default for either of them.
    const strays = await prisma.complianceReport.findMany({
      where: { id: { notIn: baselineReportIds }, tenantId: { notIn: [T_A, T_B] } },
      select: { id: true },
    });
    expect(strays).toEqual([]);

    const listA = await request(app).get('/api/v1/reports/compliance').set('Authorization', authA());
    const listB = await request(app).get('/api/v1/reports/compliance').set('Authorization', authB());
    expect(listA.status).toBe(200);
    expect(listB.status).toBe(200);
    // The HISTORY is tenant data: no predicate here used to hand every tenant's
    // last 20 compliance rows to anyone who asked.
    expect(listA.body.reports.length).toBeGreaterThan(0);
    expect(listA.body.reports.every((r: any) => r.tenantId === T_A)).toBe(true);
    expect(listB.body.reports.every((r: any) => r.tenantId === T_B)).toBe(true);
  }, 60000);

  it('never files a report under a tenant that does not exist', async () => {
    const before = await prisma.complianceReport.findMany({ where: { id: { notIn: baselineReportIds } }, select: { id: true } });
    const r = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', authGhost()).send({ period: '30d' });
    // Fail closed, and say why: the claim names no tenant, so there is no owner
    // to file the snapshot under. Pre-fix this returned 201 and wrote a
    // platform-wide rollup onto the 'default' tenant.
    expect(r.status).toBe(503);
    expect(r.body.code).toBe('TENANT_SCOPE_UNRESOLVED');
    const after = await prisma.complianceReport.findMany({ where: { id: { notIn: baselineReportIds } }, select: { id: true } });
    expect(after.length).toBe(before.length);
  }, 60000);

  it('a SuperAdmin platform view fans out into one report PER TENANT, never one merged row', async () => {
    const r = await request(app).post('/api/v1/reports/compliance/persist').set('Authorization', authSa()).send({ period: '30d' });
    expect(r.status).toBe(201);
    const rows = await prisma.complianceReport.findMany({
      where: { id: { notIn: baselineReportIds } },
      select: { tenantId: true },
    });
    const stamped = new Set(rows.map((x: any) => String(x.tenantId)));
    expect(stamped.has(T_A)).toBe(true);
    expect(stamped.has(T_B)).toBe(true);
    // Every row names a tenant that actually exists — no 'default'-by-fiat row,
    // and no 'platform' pseudo-tenant smuggled into a tenant-keyed table.
    const real = new Set((await prisma.tenant.findMany({ select: { id: true } })).map((t: any) => String(t.id)));
    for (const t of stamped) expect(real.has(t), `row filed under unknown tenant ${t}`).toBe(true);
    // And the fan-out is honest about what it covered.
    const covered = new Set(r.body.reports.map((x: any) => String(x.tenantId)));
    expect(covered.size).toBe(stamped.size);
  }, 120000);

  it('stamps the compliance PDF with the resolved tenant instead of the literal "default"', async () => {
    const r = await request(app).get('/api/v1/reports/compliance/pdf?period=30d').set('Authorization', authA());
    expect(r.status).toBe(200);
    // The route answers `{pdf: <base64>, hash, filename}`.
    const pdf = Buffer.from(String(r.body.pdf || ''), 'base64');
    expect(pdf.subarray(0, 5).toString('latin1')).toBe('%PDF-');
    // The tenant line is drawn on the cover, inside a compressed content
    // stream. Pre-fix it was the constant 'default' for every caller, whatever
    // tenant the metrics in the same document actually came from.
    const visible = pdfVisibleText(pdf);
    expect(visible).toContain(`Tenant: ${T_A}`);
    expect(visible).not.toContain('Tenant: default');
  }, 60000);
});

describe('P1 Task 14 — the bundle reads the EXACT device directory', () => {
  it('excludes prefix, contains, separator and symlinked evidence for dev_1', async () => {
    const own = await seedEvidence(DEV, 'own-marker');
    const prefix = await seedEvidence(DEV_PREFIX, 'prefix-marker');
    const contains = await seedEvidence(DEV_CONTAINS, 'contains-marker');
    // A deeper file so the walk really recurses inside the owned device.
    await mkdir(join(evidenceRoot, DEV, 'f_1'), { recursive: true });
    await writeFile(join(evidenceRoot, DEV, 'f_1', 'pre.json'), JSON.stringify({ marker: 'nested-marker' }));
    // A directory link planted INSIDE dev_1 pointing at dev_10: following it
    // would put another device's proof in this bundle under a plausible path.
    let linkPlanted = true;
    try { await seedLinkedDirectory(DEV, DEV_PREFIX); } catch { linkPlanted = false; }

    const res = await bundle(authA(), DEV);
    expect(res.status).toBe(200);
    const entries = readZip(res.body as Buffer);

    // Nothing from another device's directory, by name...
    for (const e of entries) {
      expect(e.symlink, `symlink entry archived: ${e.path}`).toBe(false);
      expect(e.path.split('/')[0], `foreign root in ${e.path}`).toBe(DEV);
      expect(e.path).not.toMatch(/(^|\/)\.\.(\/|$)/);
    }
    const paths = entries.map((e) => e.path).sort();
    expect(paths).toEqual([`${DEV}/evidence.json`, `${DEV}/f_1/pre.json`].sort());
    // ...nor by content, which is the part a filename check alone would miss.
    const blob = entries.map((e) => e.body).join('\n');
    expect(blob).toContain(own);
    expect(blob).toContain('nested-marker');
    expect(blob).not.toContain(prefix);
    expect(blob).not.toContain(contains);
    if (linkPlanted) expect(blob).not.toContain(prefix);
  }, 60000);

  it('still refuses a device the caller does not own (the exact match is not the only check)', async () => {
    await seedEvidence(DEV_PREFIX, 'prefix-marker');
    const res = await bundle(authA(), DEV_PREFIX);
    expect(res.status).toBe(404);
  }, 60000);

  it('REPORTS truncation instead of silently dropping files past the cap', async () => {
    const { EVIDENCE_BUNDLE_CAPS } = await import('./evidence.js');
    const total = EVIDENCE_BUNDLE_CAPS.maxFiles + 5;
    const dir = join(evidenceRoot, DEV_MANY, 'f_many');
    await mkdir(dir, { recursive: true });
    for (let i = 0; i < total; i += 1) await writeFile(join(dir, `f${i}.json`), JSON.stringify({ marker: 'many', i }));

    const res = await bundle(authA(), DEV_MANY);
    expect(res.status).toBe(200);
    const entries = readZip(res.body as Buffer);
    // The cap still holds...
    expect(entries.length).toBe(EVIDENCE_BUNDLE_CAPS.maxFiles);
    // ...and the fact that it held is now visible to the caller. Pre-fix the
    // archive was capped with slice(0, 500) and said nothing, so a truncated
    // bundle was indistinguishable from a complete one.
    expect(res.headers['x-evidence-truncated']).toBe('true');
    expect(res.headers['x-evidence-truncation-reason']).toBe('file-count');
    expect(Number(res.headers['x-evidence-matched-files'])).toBe(total);
    expect(Number(res.headers['x-evidence-files'])).toBe(EVIDENCE_BUNDLE_CAPS.maxFiles);
  }, 120000);

  it('does not claim truncation when the whole device tree fit', async () => {
    await seedEvidence(DEV, 'own-marker');
    const res = await bundle(authA(), DEV);
    expect(res.status).toBe(200);
    expect(res.headers['x-evidence-truncated']).toBe('false');
    expect(res.headers['x-evidence-truncation-reason']).toBeUndefined();
    expect(existsSync(join(evidenceRoot, DEV))).toBe(true);
  }, 60000);
});
