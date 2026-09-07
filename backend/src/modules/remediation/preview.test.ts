// Tier-2 dry-run preview: POST /remediations/preview must reflect the exact
// gating rules of the real trigger — global toggle, breaker, policy threshold,
// device heartbeat, open-task dedup, and the 24h recent-terminal suppression —
// without creating anything.
import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
const sa = () => bearer('SuperAdmin');
const uid = () => Math.random().toString(36).slice(2, 8);
const CVE = 'CVE-2099-22222';
const PKG = 'dev_preview_t2';

async function createDeviceWithAgent(hostname: string, heartbeatAgeMs: number) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
  const dev: any = await prisma.device.create({
    data: { id: 'dev_pv_' + uid(), tenantId: tenant.id, hostname, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 5, group: 'servers' } as any,
  });
  await prisma.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active', lastHeartbeat: new Date(Date.now() - heartbeatAgeMs) } as any });
  return dev;
}

async function createFinding(dev: any, risk: number) {
  const vuln = await prisma.vulnerability.upsert({
    where: { cveId: CVE },
    update: {},
    create: { cveId: CVE, cvss: 9.8, kev: false, description: 'preview test', publishedAt: new Date(), fixedVersion: '9.9.9', aliases: PKG } as any,
  });
  const f: any = await prisma.finding.create({
    data: { tenantId: dev.tenantId, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: risk, slaDue: new Date() } as any,
  });
  return { vuln, finding: f };
}

async function cleanup(ids: string[], policyId: string | null, vulnId: string) {
  for (const id of ids) {
    try { await prisma.remediationTask.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.finding.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.software.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.agent.deleteMany({ where: { deviceId: id } }); } catch {}
    try { await prisma.device.delete({ where: { id } }); } catch {}
  }
  if (policyId) await prisma.policy.delete({ where: { id: policyId } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { cveId: CVE } }).catch(() => {});
  await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, update: { value: 'false' }, create: { key: 'auto_remediation_enabled', value: 'false' } });
}

describe('POST /remediations/preview (dry-run)', () => {
  it('reports wouldCreate/blocked with real trigger semantics', async () => {
    if (!(await isDbAvailable())) return;
    await prisma.platformSetting.upsert({ where: { key: 'auto_remediation_enabled' }, update: { value: 'true' }, create: { key: 'auto_remediation_enabled', value: 'true' } });
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const pol = await prisma.policy.create({ data: { tenantId: tenant.id, type: 'auto_remediate', name: 'preview-t2', enabled: true, configJson: JSON.stringify({ riskThreshold: 10, requireApproval: false, allowActions: ['pkg_update'] }) } as any });

    const fresh = await createDeviceWithAgent('pv-fresh-' + uid(), 0);
    const stale = await createDeviceWithAgent('pv-stale-' + uid(), 30 * 60 * 1000);
    const lowRisk = await createDeviceWithAgent('pv-low-' + uid(), 0);
    const { vuln } = await createFinding(fresh, 95);
    await createFinding(stale, 95);
    await createFinding(lowRisk, 5); // below threshold

    try {
      const r = await request(app).post('/api/v1/remediations/preview').set('Authorization', sa());
      expect(r.status).toBe(200);
      expect(r.body.globalEnabled).toBe(true);
      expect(r.body.policy.riskThreshold).toBe(10);
      expect(r.body.breaker).toHaveProperty('tripped');

      const freshEntry = r.body.wouldCreate.find((e: any) => e.deviceId === fresh.id);
      expect(freshEntry).toBeTruthy();
      expect(freshEntry.cve).toBe(CVE);
      expect(freshEntry.risk).toBe(95);

      const staleEntry = r.body.blocked.find((e: any) => e.deviceId === stale.id);
      expect(staleEntry).toBeTruthy();
      expect(staleEntry.reason).toContain('offline');

      // low-risk finding must be absent from both lists
      expect(r.body.wouldCreate.find((e: any) => e.deviceId === lowRisk.id)).toBeUndefined();
      expect(r.body.blocked.find((e: any) => e.deviceId === lowRisk.id)).toBeUndefined();

      // simulated open task -> preview flips to "already queued"
      await prisma.remediationTask.create({ data: {
        tenantId: tenant.id, deviceId: fresh.id, findingId: null, action: 'pkg_update',
        paramsJson: JSON.stringify({ pkg: PKG, targetVersion: '9.9.9', cve: CVE }),
        payloadHash: 'sha256:test', status: 'scheduled',
      } as any });
      const r2 = await request(app).post('/api/v1/remediations/preview').set('Authorization', sa());
      expect(r2.status).toBe(200);
      const nowQueued = r2.body.blocked.find((e: any) => e.deviceId === fresh.id);
      expect(nowQueued).toBeTruthy();
      expect(nowQueued.reason).toContain('already queued');
    } finally {
      await cleanup([fresh.id, stale.id, lowRisk.id], pol.id, vuln.id);
    }
  }, 60000);

  it('Viewer role is rejected', async () => {
    const r = await request(app).post('/api/v1/remediations/preview').set('Authorization', bearer('Viewer'));
    expect([401, 403]).toContain(r.status);
  });
});
