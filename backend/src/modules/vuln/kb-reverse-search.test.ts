import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
// BE-036: the guard is now a `requireDb()` call, which cannot return a boolean
// and so cannot be used to skip. The `isDbAvailable()` in `afterAll` is left
// alone deliberately — that one is "clean up if there is a store", not "pass
// without asserting".
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const analyst = () => `Bearer ${jwt.sign({ sub: 'test-analyst', email: 'a@test.local', role: 'Analyst', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

// Synthetic KB + CVEs (never real CVE ids)
const KB = 'KB2099777';
const KB_DIGITS = '2099777';
const CVE_A = 'CVE-2099-KB' + uid().toUpperCase().slice(0, 3) + 'A';
const CVE_B = 'CVE-2099-KB' + uid().toUpperCase().slice(0, 3) + 'B';
const DEV = 'dev_kb_' + uid();
let fIds: string[] = [];
let vIds: string[] = [];

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  await prisma.device.upsert({
    where: { id: DEV },
    update: {},
    create: { id: DEV, tenantId: (tenant as any).id, hostname: 'kb-host', os: 'Windows', osVersion: '10.0.19045', arch: 'x64', group: 'workstations', criticality: 3 } as any,
  }).catch(() => {});
  const vA: any = await prisma.vulnerability.upsert({
    where: { cveId: CVE_A },
    update: { fixedVersion: KB, description: `fixed by ${KB}` },
    create: { cveId: CVE_A, cvss: 8.5, kev: false, description: `fixed by ${KB}`, fixedVersion: KB, aliases: 'windows' } as any,
  });
  vIds.push(vA.id);
  const vB: any = await prisma.vulnerability.upsert({
    where: { cveId: CVE_B },
    update: {},
    create: { cveId: CVE_B, cvss: 7.0, kev: false, description: 'os patch fixture', fixedVersion: '10.0.19045.9999', aliases: 'windows' } as any,
  });
  vIds.push(vB.id);
  const fA: any = await prisma.finding.create({
    data: { tenantId: (tenant as any).id, deviceId: DEV, vulnerabilityId: vA.id, status: 'open', riskScore: 85, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify({ osVersion: '10.0.19045', missingKb: KB }) : { osVersion: '10.0.19045', missingKb: KB }) as any } as any,
  });
  fIds.push(fA.id);
  const fB: any = await prisma.finding.create({
    data: { tenantId: (tenant as any).id, deviceId: DEV, vulnerabilityId: vB.id, status: 'open', riskScore: 70, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify({ osVersion: '10.0.19045', missingKb: KB }) : { osVersion: '10.0.19045', missingKb: KB }) as any } as any,
  });
  fIds.push(fB.id);
}

async function teardown() {
  for (const id of fIds) await prisma.finding.delete({ where: { id } }).catch(() => {});
  for (const id of vIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
  await prisma.device.delete({ where: { id: DEV } }).catch(() => {});
  fIds = []; vIds = [];
}

describe('KB reverse search (q=KBnnnnn)', () => {
  it('returns linked findings + kbHint { kb, cves }', async () => {
    await requireDb('vuln/kb-reverse-search.test.ts');
    await setup();
    try {
      const r = await request(app).get(`/api/v1/findings?q=${KB}`).set('Authorization', analyst());
      expect(r.status).toBe(200);
      expect(r.body.kbHint).toBeTruthy();
      expect(r.body.kbHint.kb).toBe(KB);
      expect(Array.isArray(r.body.kbHint.cves)).toBe(true);
      expect(r.body.kbHint.cves).toContain(CVE_A);
      const got = new Set((r.body.findings || []).map((f: any) => f.vulnerability?.cveId));
      expect(got.has(CVE_A)).toBe(true);
      expect(got.has(CVE_B)).toBe(true);
      // Bare digits also resolve
      const r2 = await request(app).get(`/api/v1/findings?q=${KB_DIGITS}`).set('Authorization', analyst());
      expect(r2.status).toBe(200);
      expect(r2.body.kbHint?.kb).toBe(KB);
      // Lowercase kb prefix also resolves
      const r3 = await request(app).get(`/api/v1/findings?q=${KB.toLowerCase()}`).set('Authorization', analyst());
      expect(r3.status).toBe(200);
      expect(r3.body.kbHint?.cves).toContain(CVE_A);
    } finally {
      await teardown();
    }
  });

  afterAll(async () => {
    if (await isDbAvailable()) await teardown().catch(() => {});
  });
});
