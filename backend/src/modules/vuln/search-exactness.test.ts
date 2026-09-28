import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
// BE-036: three cases that used to `return` on a false `isDbAvailable()` and so
// reported success having asserted nothing. `requireDb()` cannot return a
// boolean, so there is no value a caller could skip with. The `afterAll`
// `isDbAvailable()` is a teardown question, not a skip, and stays.
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const analyst = () => `Bearer ${jwt.sign({ sub: 'test-analyst', email: 'a@test.local', role: 'Analyst', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');

const PKG = 'exactpkg' + uid().toLowerCase();
const CVE_EXACT = 'CVE-2099-EX' + uid().toUpperCase().slice(0, 4) + 'A';
const CVE_SUB = 'CVE-2099-EX' + uid().toUpperCase().slice(0, 4) + 'B';
let fIds: string[] = [];
let vIds: string[] = [];
const DEV = 'dev_exact_' + uid();

async function setup() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  await prisma.device.upsert({
    where: { id: DEV },
    update: {},
    create: { id: DEV, tenantId: (tenant as any).id, hostname: 'exact-host', os: 'Linux', osVersion: '22.04', arch: 'x64', group: 'servers', criticality: 3 } as any,
  }).catch(() => {});
  // Exact: alias equals pkg + evidence pkg equals pkg
  const vExact: any = await prisma.vulnerability.upsert({
    where: { cveId: CVE_EXACT },
    update: { aliases: PKG },
    create: { cveId: CVE_EXACT, cvss: 7.5, kev: false, description: 'unrelated description without the token', aliases: PKG } as any,
  });
  vIds.push(vExact.id);
  const fExact: any = await prisma.finding.create({
    data: { tenantId: (tenant as any).id, deviceId: DEV, vulnerabilityId: vExact.id, status: 'open', riskScore: 60, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify({ pkg: PKG, installed: '1.0' }) : { pkg: PKG, installed: '1.0' }) as any } as any,
  });
  fIds.push(fExact.id);
  // Substring: description merely contains the token, no alias/evidence equality
  const vSub: any = await prisma.vulnerability.upsert({
    where: { cveId: CVE_SUB },
    update: { aliases: 'other', description: `this mentions ${PKG} inside a longer description` },
    create: { cveId: CVE_SUB, cvss: 7.5, kev: false, description: `this mentions ${PKG} inside a longer description`, aliases: 'other' } as any,
  });
  vIds.push(vSub.id);
  const fSub: any = await prisma.finding.create({
    data: { tenantId: (tenant as any).id, deviceId: DEV, vulnerabilityId: vSub.id, status: 'open', riskScore: 95, slaDue: new Date(Date.now() + 86400000), evidenceJson: (isSqlite() ? JSON.stringify({ test: true }) : { test: true }) as any } as any,
  });
  fIds.push(fSub.id);
}

async function teardown() {
  for (const id of fIds) await prisma.finding.delete({ where: { id } }).catch(() => {});
  for (const id of vIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
  await prisma.device.delete({ where: { id: DEV } }).catch(() => {});
  fIds = []; vIds = [];
}

describe('Search exactness + pkg: qualifier + severity param', () => {
  it('(a) ranks exact package/alias equality before substring/description matches', async () => {
    await requireDb('vuln/search-exactness.test.ts');
    await setup();
    try {
      const r = await request(app).get(`/api/v1/findings?q=${PKG}&limit=10`).set('Authorization', analyst());
      expect(r.status).toBe(200);
      const ids = (r.body.findings || []).map((f: any) => f.vulnerability?.cveId);
      expect(ids).toContain(CVE_EXACT);
      expect(ids).toContain(CVE_SUB);
      // Exact row first despite lower risk (60 vs 95)
      expect(ids[0]).toBe(CVE_EXACT);
    } finally {
      await teardown();
    }
  });

  it('(b) q=pkg:<name> matches exact case-insensitive package evidence only', async () => {
    await requireDb('vuln/search-exactness.test.ts');
    await setup();
    try {
      const r = await request(app).get(`/api/v1/findings?q=pkg:${PKG}`).set('Authorization', analyst());
      expect(r.status).toBe(200);
      const ids = (r.body.findings || []).map((f: any) => f.vulnerability?.cveId);
      expect(ids).toContain(CVE_EXACT);
      expect(ids).not.toContain(CVE_SUB);
      // Case-insensitive
      const r2 = await request(app).get(`/api/v1/findings?q=pkg:${PKG.toUpperCase()}`).set('Authorization', analyst());
      expect(r2.status).toBe(200);
      expect((r2.body.findings || []).map((f: any) => f.vulnerability?.cveId)).toContain(CVE_EXACT);
    } finally {
      await teardown();
    }
  });

  it('(c) explicit severity param uses risk bands (critical>=90, high 70-89, medium 40-69, low 0-39)', async () => {
    await requireDb('vuln/search-exactness.test.ts');
    await setup();
    try {
      const med = await request(app).get(`/api/v1/findings?severity=medium`).set('Authorization', analyst());
      expect(med.status).toBe(200);
      for (const f of (med.body.findings || [])) {
        expect(Number(f.riskScore)).toBeGreaterThanOrEqual(40);
        expect(Number(f.riskScore)).toBeLessThanOrEqual(69);
      }
      // Our exact fixture is risk 60 (medium) so it must appear; sub fixture 95 must not
      const ids = (med.body.findings || []).map((f: any) => f.vulnerability?.cveId);
      expect(ids).toContain(CVE_EXACT);
      expect(ids).not.toContain(CVE_SUB);
    } finally {
      await teardown();
    }
  });

  afterAll(async () => {
    if (await isDbAvailable()) await teardown().catch(() => {});
  });
});
