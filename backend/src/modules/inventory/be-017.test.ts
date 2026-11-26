/**
 * BE-017 - a scanner-driven reopen must not be able to overturn an operator's
 * terminal decision.
 *
 * `reopenCorrelationFinding()` is called from the correlation path with a row the
 * CALLER read earlier in the same ingest. It checked that read's status and then
 * wrote `status:'open'` by id alone, with no status in the write predicate - so
 * an operator who dismissed / false-positived / risk-accepted the finding inside
 * that window had the decision erased by the next inventory, with no refusal and
 * no audit, and the finding re-entered the open remediation/SLA queue.
 *
 * The write is now a compare-and-set against the CURRENT row. The interesting
 * property is therefore a NEGATIVE one ("an operator decision survives a rescan"),
 * so every case here is paired: the same function, the same call, once with the
 * decision standing and once with nothing in between. A negative claim alone
 * would pass just as well if the reopen never worked at all.
 */
import { describe, it, expect, vi } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { isSqliteUrl } from '../../lib/db.js';
import * as auditRoutes from '../audit/routes.js';
import { reopenCorrelationFinding, FINDING_REOPENABLE_CAS, FINDING_REOPENABLE_STATUSES } from './routes.js';

const uid = (): string => Math.random().toString(36).slice(2, 10);
let tenantId = '';
const deviceIds: string[] = [];
const vulnIds: string[] = [];
const findingIds: string[] = [];

// This is the FIXTURE BUILDER, and it is called only from test bodies, so the
// right guard is one that throws: a database that is missing or unreachable must
// fail the case that needs it, not hand back a `false` the caller turns into a
// silent pass. It returns void, so there is no longer a value a caller could skip
// on — and the four early returns that consumed one are DELETED below rather than
// left behind as dead skips.
async function ensureTenant(): Promise<void> {
  await requireDb('modules/inventory/be-017.test.ts');
  if (!tenantId) {
    const t = await prisma.tenant.findFirst({ where: { name: 'default' } });
    // A missing seeded tenant is a broken provision, not a reason to pass.
    if (!t) throw new Error('no tenant named `default` exists: the isolated test DB was not seeded');
    tenantId = t.id;
  }
}

async function seed(status: string, tag: string, ownerTenantId: string = tenantId): Promise<{ finding: any; vuln: any; device: any }> {
  const device = await prisma.device.create({
    data: { id: `be017_dev_${tag}_${uid()}`, tenantId: ownerTenantId, hostname: `be017-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'be017' } as any,
  });
  deviceIds.push(device.id);
  const vuln = await prisma.vulnerability.create({
    data: { id: `be017_vuln_${tag}_${uid()}`, cveId: `CVE-2099-BE017${tag.toUpperCase()}`, cvss: 7.5, fixedVersion: '3.0.14', aliases: 'be017pkg' } as any,
  });
  vulnIds.push(vuln.id);
  const isS = isSqliteUrl();
  const finding = await prisma.finding.create({
    data: {
      tenantId: ownerTenantId, deviceId: device.id, vulnerabilityId: vuln.id, status,
      riskScore: 70, slaDue: new Date(Date.now() + 86400000),
      evidenceJson: (isS ? JSON.stringify({ software: { name: 'be017pkg', version: '3.0.2' } }) : { software: { name: 'be017pkg', version: '3.0.2' } }) as any,
    } as any,
  });
  findingIds.push(finding.id);
  return { finding, vuln, device };
}

const statusOf = async (id: string): Promise<string> => String((await prisma.finding.findUnique({ where: { id } }))?.status || 'missing');

async function cleanup(): Promise<void> {
  for (const id of findingIds.splice(0)) { try { await prisma.finding.deleteMany({ where: { id } }); } catch { /* best effort */ } }
  for (const id of vulnIds.splice(0)) { try { await prisma.vulnerability.deleteMany({ where: { id } }); } catch { /* best effort */ } }
  for (const id of deviceIds.splice(0)) { try { await prisma.device.deleteMany({ where: { id } }); } catch { /* best effort */ } }
}

const SOFTWARE = { name: 'be017pkg', version: '3.0.2', vendor: 'test' };

describe('BE-017: a rescan reopen is a compare-and-set, not an unconditional write', () => {
  it('the CAS predicate is the selection set, and it excludes every operator decision', () => {
    // If these two lists could drift apart, the write would fire on a status the
    // selection refused (or stop firing on one it allowed) and the two would
    // disagree in the only direction that matters: a write.
    expect([...FINDING_REOPENABLE_CAS].sort()).toEqual([...FINDING_REOPENABLE_STATUSES].sort());
    for (const closed of ['dismissed', 'false_positive', 'risk_accepted']) {
      expect(FINDING_REOPENABLE_CAS).not.toContain(closed);
    }
  });

  it('POSITIVE CONTROL: a settled finding whose state did NOT change is reopened', async () => {
    await ensureTenant();
    try {
      const { finding, vuln, device } = await seed('failed', 'pos');
      // The caller's read, then the reopen - nothing in between.
      const read: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      const reopened = await reopenCorrelationFinding(read, vuln, SOFTWARE, device);
      expect(reopened).toBe(true);
      expect(await statusOf(finding.id)).toBe('open');
    } finally { await cleanup(); }
  }, 30000);

  it('REFUSES to reopen a finding an operator dismissed in the window', async () => {
    await ensureTenant();
    try {
      const { finding, vuln, device } = await seed('failed', 'dis');
      // The caller's read happens FIRST, exactly as in the correlation path...
      const read: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(String(read.status)).toBe('failed');
      // ...and the operator closes it before the write lands.
      await prisma.finding.update({ where: { id: finding.id }, data: { status: 'dismissed' } });

      const reopened = await reopenCorrelationFinding(read, vuln, SOFTWARE, device);
      expect(reopened).toBe(false);
      expect(await statusOf(finding.id)).toBe('dismissed');
    } finally { await cleanup(); }
  }, 30000);

  it('REFUSES for false_positive and risk_accepted too - not just dismissed', async () => {
    await ensureTenant();
    try {
      for (const [closed, tag] of [['false_positive', 'fp'], ['risk_accepted', 'ra']] as const) {
        const { finding, vuln, device } = await seed('verified_fixed', tag);
        const read: any = await prisma.finding.findUnique({ where: { id: finding.id } });
        await prisma.finding.update({ where: { id: finding.id }, data: { status: closed } });
        const reopened = await reopenCorrelationFinding(read, vuln, SOFTWARE, device);
        expect(reopened, closed).toBe(false);
        expect(await statusOf(finding.id), closed).toBe(closed);
        await cleanup();
      }
    } finally { await cleanup(); }
  }, 30000);

  it('a reopen that loses the race does not rewrite the risk/SLA/evidence it computed', async () => {
    // The refusal has to be a REFUSAL, not a partial write: the risk score, the
    // SLA date and the evidence blob all travel with the status, so a lost CAS
    // that still stamped them would leave a dismissed finding carrying a
    // freshly-computed remediation deadline.
    await ensureTenant();
    try {
      const { finding, vuln, device } = await seed('failed', 'partial');
      const read: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      const slaBefore = read.slaDue ? new Date(read.slaDue).toISOString() : null;
      await prisma.finding.update({ where: { id: finding.id }, data: { status: 'dismissed' } });

      expect(await reopenCorrelationFinding(read, vuln, SOFTWARE, device)).toBe(false);
      const after: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(String(after.status)).toBe('dismissed');
      expect(after.slaDue ? new Date(after.slaDue).toISOString() : null).toBe(slaBefore);
      // The evidence still describes the state the operator saw, with no
      // `reopenedAt` stamp on it.
      const ev = typeof after.evidenceJson === 'string' ? JSON.parse(after.evidenceJson || '{}') : (after.evidenceJson || {});
      expect(ev.reopenedAt).toBeUndefined();
    } finally { await cleanup(); }
  }, 30000);

  it('writes the reopen audit under the finding real non-default tenant', async () => {
    await ensureTenant();
    const tenant: any = await prisma.tenant.create({ data: { name: `be017-tenant-${uid()}` } as any });
    try {
      const { finding, vuln, device } = await seed('verified_fixed', 'tenant', tenant.id);
      const read: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(await reopenCorrelationFinding(read, vuln, SOFTWARE, device)).toBe(true);
      const audit: any = await prisma.auditEvent.findFirst({ where: { action: 'finding.reopened', targetId: finding.id } });
      expect(audit, 'the reopen produced no audit event').toBeTruthy();
      expect(audit.tenantId, 'the reopen was attributed to the default tenant').toBe(tenant.id);
      expect(audit.actorId).toBeNull();
    } finally { await cleanup(); }
  }, 30000);

  it('rolls back a reopen when its required audit cannot be written, while a control reopen still commits', async () => {
    await ensureTenant();
    try {
      const control = await seed('failed', 'atomic-control');
      const failing = await seed('verified_fixed', 'atomic-failing');
      const realAppend = auditRoutes.appendAudit;
      const realDurable = auditRoutes.appendAuditDurable;
      const appendSpy = vi.spyOn(auditRoutes, 'appendAudit').mockImplementation(async (event: any) => {
        if (event?.action === 'finding.reopened' && event?.targetId === failing.finding.id) throw new Error('be017-sentinel: reopen audit refused');
        return realAppend(event);
      });
      const durableSpy = vi.spyOn(auditRoutes, 'appendAuditDurable').mockImplementation(async (client: any, event: any) => {
        if (event?.action === 'finding.reopened' && event?.targetId === failing.finding.id) throw new Error('be017-sentinel: reopen audit refused');
        return realDurable(client, event);
      });
      try {
        const controlRead: any = await prisma.finding.findUnique({ where: { id: control.finding.id } });
        const failingRead: any = await prisma.finding.findUnique({ where: { id: failing.finding.id } });
        expect(await reopenCorrelationFinding(controlRead, control.vuln, SOFTWARE, control.device)).toBe(true);
        expect(await statusOf(control.finding.id)).toBe('open');
        expect(await prisma.auditEvent.count({ where: { action: 'finding.reopened', targetId: control.finding.id } })).toBe(1);

        expect(await reopenCorrelationFinding(failingRead, failing.vuln, SOFTWARE, failing.device), 'the failed audit was swallowed after committing the reopen').toBe(false);
        expect(await statusOf(failing.finding.id), 'the reopen survived its failed audit').toBe('verified_fixed');
        expect(await prisma.auditEvent.count({ where: { action: 'finding.reopened', targetId: failing.finding.id } })).toBe(0);
      } finally {
        appendSpy.mockRestore();
        durableSpy.mockRestore();
      }
    } finally { await cleanup(); }
  }, 30000);
});
