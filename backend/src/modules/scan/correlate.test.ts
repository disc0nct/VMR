import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const op = () => bearer('Operator');

// Distinctive fixtures that NO hardcoded rule (xz/nginx) could ever match.
const CVE_REAL = 'CVE-2099-07701';
const ALIAS_PKG = 'zztestpkg';
const UNRELATED_PKG = 'qqqzz-nohit-plugh-xyzzy';

async function ensureTestVuln() {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    let v: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_REAL } });
    if (!v) {
      v = await prisma.vulnerability.create({
        data: { cveId: CVE_REAL, cvss: 7.5, kev: false, description: 'Correlate-test vuln (not hardcoded)', fixedVersion: '9.9.9', aliases: ALIAS_PKG } as any,
      });
    }
    return v;
  }
  const mod: any = await import('../vuln/routes.js');
  let v = (mod.vulns as any[]).find((x: any) => x.cveId === CVE_REAL);
  if (!v) {
    v = { id: 'v_corr_' + Math.random().toString(36).slice(2, 6), cveId: CVE_REAL, cvss: 7.5, kev: false, description: 'Correlate-test vuln (not hardcoded)', aliases: ALIAS_PKG, fixedVersion: '9.9.9' };
    (mod.vulns as any[]).push(v);
  }
  return v;
}

describe('POST /findings/correlate uses the real alias+version matcher', () => {
  it('matches a non-hardcoded CVE by alias + older version', async () => {
    await ensureTestVuln();
    const r = await request(app).post('/api/v1/findings/correlate')
      .set('Authorization', op())
      .send({ software: [{ name: ALIAS_PKG, version: '1.0.0' }] });
    expect(r.status).toBe(200);
    const hits = (r.body.matches || []).filter((m: any) => m.vulnerability?.cveId === CVE_REAL);
    expect(hits.length).toBeGreaterThanOrEqual(1);
    expect(hits[0].software.name).toBe(ALIAS_PKG);
    expect(typeof hits[0].riskScore).toBe('number');
  });

  it('does not match a fixed version or an unrelated package', async () => {
    await ensureTestVuln();
    const r = await request(app).post('/api/v1/findings/correlate')
      .set('Authorization', op())
      .send({ software: [
        { name: ALIAS_PKG, version: '10.0.0' }, // newer than fixedVersion 9.9.9
        { name: UNRELATED_PKG, version: '1.0' }, // matches no alias
      ] });
    expect(r.status).toBe(200);
    const ours = (r.body.matches || []).filter((m: any) => m.vulnerability?.cveId === CVE_REAL);
    expect(ours).toEqual([]);
    expect((r.body.matches || []).filter((m: any) => m.software?.name === UNRELATED_PKG)).toEqual([]);
  });

  it('still validates input and caps oversized payloads', async () => {
    const bad = await request(app).post('/api/v1/findings/correlate').set('Authorization', op()).send({ software: 'nope' });
    expect(bad.status).toBe(400);
    const huge = await request(app).post('/api/v1/findings/correlate').set('Authorization', op()).send({ software: new Array(2001).fill({ name: 'x', version: '1' }) });
    expect(huge.status).toBe(413);
  });

  afterAll(async () => {
    if (!(await isDbAvailable())) {
      try {
        const mod: any = await import('../vuln/routes.js');
        const idx = (mod.vulns as any[]).findIndex((x: any) => x.cveId === CVE_REAL);
        if (idx >= 0) (mod.vulns as any[]).splice(idx, 1);
      } catch {}
      return;
    }
    try {
      const v: any = await prisma.vulnerability.findUnique({ where: { cveId: CVE_REAL } });
      if (v) {
        await prisma.finding.deleteMany({ where: { vulnerabilityId: v.id } }).catch(() => {});
        await prisma.vulnerability.delete({ where: { id: v.id } }).catch(() => {});
      }
    } catch {}
  });
});
