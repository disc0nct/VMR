import { describe, it, expect } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { isSqliteUrl } from '../../lib/db.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 10);
const json = (value: any) => isSqliteUrl() ? JSON.stringify(value) : value;

async function fixture(tag: string) {
  await requireDb('inventory/automatic-transition-audit.test.ts');
  const tenant: any = await prisma.tenant.create({ data: { name: `audit-transition-${tag}-${uid()}` } as any });
  const subject = `audit-transition-${tag}-${uid()}`;
  await ensureTestUser(subject, 'Analyst', { tenantId: tenant.id });
  const device: any = await prisma.device.create({
    data: {
      id: `dev_audit_transition_${tag}_${uid()}`,
      tenantId: tenant.id,
      hostname: `audit-transition-${tag}`,
      os: 'Linux',
      osVersion: '22.04',
      arch: 'x64',
      criticality: 2,
      group: 'default',
    } as any,
  });
  return { tenant, device, auth: testBearer('Analyst', tenant.id, subject) };
}

async function findingFor(
  tenantId: string,
  deviceId: string,
  kind: 'trivy' | 'correlation',
  pkg: string,
  status = 'open',
) {
  const cveId = `CVE-2099-AUDIT-${uid().toUpperCase()}`;
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId, cvss: 7.5, fixedVersion: '2.0', aliases: pkg } as any,
  });
  const evidence = kind === 'trivy'
    ? { scanner: 'trivy', pkg, installed: '1.0', fixed: '2.0' }
    : { software: { name: pkg, version: '1.0', vendor: 'debian' }, matchedAlias: true };
  const finding: any = await prisma.finding.create({
    data: {
      tenantId,
      deviceId,
      vulnerabilityId: vuln.id,
      status,
      riskScore: 70,
      evidenceKind: kind,
      evidenceJson: json(evidence),
    } as any,
  });
  if (kind === 'correlation') {
    await prisma.software.create({ data: { deviceId, name: pkg, version: '1.0', vendor: 'debian' } as any });
  }
  return { vuln, finding };
}

async function rejectAuditInsert(action: string, targetId: string): Promise<string> {
  if (!/^[A-Za-z0-9_-]+$/.test(targetId)) throw new Error('unsafe audit trigger target');
  const trigger = `audit_reject_${uid().replace(/[^A-Za-z0-9_]/g, '')}`;
  await prisma.$executeRawUnsafe(
    `CREATE TRIGGER "${trigger}" BEFORE INSERT ON "AuditEvent" ` +
    `WHEN NEW.action = '${action}' AND NEW.targetId = '${targetId}' ` +
    `BEGIN SELECT RAISE(ABORT, 'audit-write-sentinel'); END`,
  );
  return trigger;
}

async function dropTrigger(trigger: string | null): Promise<void> {
  if (!trigger) return;
  await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "${trigger}"`).catch(() => {});
}

async function ignoreFindingResolution(findingId: string): Promise<string> {
  if (!/^[A-Za-z0-9_-]+$/.test(findingId)) throw new Error('unsafe finding trigger target');
  const trigger = `finding_ignore_${uid().replace(/[^A-Za-z0-9_]/g, '')}`;
  await prisma.$executeRawUnsafe(
    `CREATE TRIGGER "${trigger}" BEFORE UPDATE ON "Finding" ` +
    `WHEN OLD.id = '${findingId}' AND NEW.status = 'verified_fixed' ` +
    `BEGIN SELECT RAISE(IGNORE); END;`,
  );
  return trigger;
}

async function postInventory(deviceId: string, auth: string, collectors: any) {
  return request(app)
    .post(`/api/v1/devices/${deviceId}/inventory`)
    .set('Authorization', auth)
    .send({ hostname: 'audit-transition-host', os: 'Linux', osVersion: '22.04', arch: 'x64', collectors });
}

describe('automatic finding transitions commit with their required audit', () => {
  it('scanner-absence resolution commits per chunk and rolls back only the chunk whose audit insert fails', async () => {
    const { tenant, device, auth } = await fixture('scanner-chunk');
    const created: any[] = [];
    let trigger: string | null = null;
    try {
      for (let i = 0; i < 13; i++) created.push(await findingFor(tenant.id, device.id, 'trivy', `scanner-chunk-${i}-${uid()}`));
      const toResolve = created.slice(1).sort((a, b) => String(a.finding.id).localeCompare(String(b.finding.id)));
      trigger = await rejectAuditInsert('finding.auto_resolved', toResolve[toResolve.length - 1].finding.id);

      const response = await postInventory(device.id, auth, {
        trivy: [{ cve: created[0].vuln.cveId, pkg: 'scanner-seen', installed: '1.0', fixed: '2.0', cvss: 7.5, severity: 'HIGH' }],
      });
      expect(response.status).toBe(200);

      const after = await prisma.finding.findMany({ where: { deviceId: device.id } });
      const byId = new Map(after.map((row: any) => [String(row.id), row]));
      const committed = toResolve.slice(0, 10);
      const rolledBack = toResolve.slice(10);
      for (const item of committed) expect(String(byId.get(item.finding.id)?.status), item.finding.id).toBe('verified_fixed');
      for (const item of rolledBack) expect(String(byId.get(item.finding.id)?.status), item.finding.id).toBe('open');
      expect(String(byId.get(created[0].finding.id)?.status)).toBe('open');

      const audits: any[] = await prisma.auditEvent.findMany({
        where: { action: 'finding.auto_resolved', targetId: { in: toResolve.map((item) => item.finding.id) } },
      });
      expect(audits.length).toBe(10);
      expect(audits.every((row) => row.tenantId === tenant.id && row.actorId === null)).toBe(true);
      expect(audits.some((row) => row.targetId === rolledBack[0].finding.id)).toBe(false);
    } finally {
      await dropTrigger(trigger);
      await prisma.finding.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.scan.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: device.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: created.map((item) => item.vuln.id) } } }).catch(() => {});
    }
  }, 90000);

  it('does not audit a finding whose resolution compare-and-set loses', async () => {
    const { tenant, device, auth } = await fixture('scanner-cas-loser');
    const created: any[] = [];
    let trigger: string | null = null;
    try {
      const winner = await findingFor(tenant.id, device.id, 'trivy', `scanner-cas-winner-${uid()}`);
      const loser = await findingFor(tenant.id, device.id, 'trivy', `scanner-cas-loser-${uid()}`);
      created.push(winner, loser);
      trigger = await ignoreFindingResolution(loser.finding.id);

      const response = await postInventory(device.id, auth, {
        trivy: [{ cve: `CVE-2099-SEEN-${uid().toUpperCase()}`, pkg: 'scanner-seen', installed: '1.0', fixed: '2.0', cvss: 7.5, severity: 'HIGH' }],
      });
      expect(response.status).toBe(200);

      expect(String((await prisma.finding.findUnique({ where: { id: winner.finding.id } }))?.status)).toBe('verified_fixed');
      expect(String((await prisma.finding.findUnique({ where: { id: loser.finding.id } }))?.status), 'the ignored CAS must not close the finding').toBe('open');
      expect(await prisma.auditEvent.count({ where: { action: 'finding.auto_resolved', targetId: winner.finding.id } })).toBe(1);
      expect(await prisma.auditEvent.count({ where: { action: 'finding.auto_resolved', targetId: loser.finding.id } }), 'a losing CAS must never be audited as resolved').toBe(0);
    } finally {
      await dropTrigger(trigger);
      await prisma.finding.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.scan.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: device.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: created.map((item) => item.vuln.id) } } }).catch(() => {});
    }
  }, 60000);

  it('correlation resolution commits per chunk and rolls back only the chunk whose audit insert fails', async () => {
    const { tenant, device, auth } = await fixture('correlation-chunk');
    const created: any[] = [];
    let trigger: string | null = null;
    try {
      for (let i = 0; i < 12; i++) created.push(await findingFor(tenant.id, device.id, 'correlation', `correlation-chunk-${i}-${uid()}`));
      const ordered = created.slice().sort((a, b) => String(a.finding.id).localeCompare(String(b.finding.id)));
      trigger = await rejectAuditInsert('finding.auto_resolved', ordered[ordered.length - 1].finding.id);
      const keepAlive = Array.from({ length: 6 }, (_, i) => ({ name: `keep-alive-${i}-${uid()}`, version: '1.0', vendor: 'debian' }));

      const response = await postInventory(device.id, auth, { software: keepAlive });
      expect(response.status).toBe(200);

      const after = await prisma.finding.findMany({ where: { deviceId: device.id } });
      const byId = new Map(after.map((row: any) => [String(row.id), row]));
      for (const item of ordered.slice(0, 10)) expect(String(byId.get(item.finding.id)?.status), item.finding.id).toBe('verified_fixed');
      for (const item of ordered.slice(10)) expect(String(byId.get(item.finding.id)?.status), item.finding.id).toBe('open');
      const audits: any[] = await prisma.auditEvent.findMany({
        where: { action: 'finding.auto_resolved', targetId: { in: ordered.map((item) => item.finding.id) } },
      });
      expect(audits.length).toBe(10);
      expect(audits.every((row) => row.tenantId === tenant.id && row.actorId === null)).toBe(true);
    } finally {
      await dropTrigger(trigger);
      await prisma.finding.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.scan.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: device.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: created.map((item) => item.vuln.id) } } }).catch(() => {});
    }
  }, 90000);

  it('trivy rediscovery writes finding.reopened under the real non-default tenant', async () => {
    const { tenant, device, auth } = await fixture('trivy-reopen');
    const created: any[] = [];
    try {
      const item = await findingFor(tenant.id, device.id, 'trivy', `trivy-reopen-${uid()}`, 'verified_fixed');
      created.push(item);
      const response = await postInventory(device.id, auth, {
        trivy: [{ cve: item.vuln.cveId, pkg: 'trivy-reopen-pkg', installed: '1.0', fixed: '2.0', cvss: 7.5, severity: 'HIGH' }],
      });
      expect(response.status).toBe(200);
      const after: any = await prisma.finding.findUnique({ where: { id: item.finding.id } });
      expect(String(after?.status)).toBe('open');
      const audit: any = await prisma.auditEvent.findFirst({ where: { action: 'finding.reopened', targetId: item.finding.id } });
      expect(audit, 'trivy rediscovery committed a reopen without its audit').toBeTruthy();
      expect(audit.tenantId).toBe(tenant.id);
      expect(audit.actorId).toBeNull();
    } finally {
      await prisma.finding.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.scan.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: device.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: created.map((row) => row.vuln.id) } } }).catch(() => {});
    }
  }, 60000);

  it('trivy rediscovery leaves the finding settled when its reopen audit cannot be written', async () => {
    const { tenant, device, auth } = await fixture('trivy-reopen-rollback');
    const created: any[] = [];
    let trigger: string | null = null;
    try {
      const item = await findingFor(tenant.id, device.id, 'trivy', `trivy-reopen-rollback-${uid()}`, 'verified_fixed');
      created.push(item);
      trigger = await rejectAuditInsert('finding.reopened', item.finding.id);
      const response = await postInventory(device.id, auth, {
        trivy: [{ cve: item.vuln.cveId, pkg: 'trivy-reopen-pkg', installed: '1.0', fixed: '2.0', cvss: 7.5, severity: 'HIGH' }],
      });
      expect(response.status).toBe(200);
      const after: any = await prisma.finding.findUnique({ where: { id: item.finding.id } });
      expect(String(after?.status), 'the reopen survived a failed audit insert').toBe('verified_fixed');
      expect(await prisma.auditEvent.count({ where: { action: 'finding.reopened', targetId: item.finding.id } })).toBe(0);
    } finally {
      await dropTrigger(trigger);
      await prisma.finding.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.software.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.scan.deleteMany({ where: { deviceId: device.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: device.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: { in: created.map((row) => row.vuln.id) } } }).catch(() => {});
    }
  }, 60000);
});
