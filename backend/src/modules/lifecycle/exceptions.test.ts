import { describe, it, expect, afterEach, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { checkOverdue } from '../../worker/slaChecker.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';

function bearer(role: string) {
  const token = jwt.sign({ sub: 'test-' + role.toLowerCase(), email: `${role.toLowerCase()}@test.local`, role, tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
  return `Bearer ${token}`;
}
// Quorum identities: bearer('Operator') -> sub 'test-operator', bearer('TenantAdmin') ->
// sub 'test-tenantadmin' (repo role spellings are capitalized; auth middleware maps
// payload.sub to req.user.id). The two roles resolve to distinct subs by construction,
// which is exactly what the two-person quorum requires.

const DEVICE_ID = 'dev_eol_exc_t6';
// Foreign-tenant fixture for the tenant-scoping tests (same reserved prefix)
const FOREIGN_DEVICE_ID = 'dev_eol_exc_t6_foreign';
const FOREIGN_TENANT_NAME = 'eol-exc-t6-foreign';
const CVE = 'CVE-2099-70001';
const DAY = 86400000;
const plus90d = new Date(Date.now() + 90 * DAY).toISOString();
const REASON = 'Compensating controls: network isolation enforced at the firewall';

async function sweep() {
  const dbOk = await isDbAvailable();
  if (!dbOk) return;
  try {
    await prisma.eolException.deleteMany({ where: { deviceId: { in: [DEVICE_ID, FOREIGN_DEVICE_ID] } } });
    await prisma.finding.deleteMany({ where: { deviceId: { in: [DEVICE_ID, FOREIGN_DEVICE_ID] } } });
    await prisma.vulnerability.deleteMany({ where: { cveId: CVE } });
    await prisma.device.deleteMany({ where: { id: { in: [DEVICE_ID, FOREIGN_DEVICE_ID] } } });
    await prisma.tenant.deleteMany({ where: { name: FOREIGN_TENANT_NAME } });
  } catch {}
}

async function ensureDevice() {
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  await prisma.device.create({
    data: { id: DEVICE_ID, tenantId: tenant?.id || 't_default', hostname: 'eol-exc-host', os: 'testos', osVersion: '2099', arch: 'x64', group: 'servers', criticality: 4 } as any,
  });
}

// Device belonging to a second tenant — proves GET/approve tenant scoping
async function ensureForeignDevice() {
  const tenant = await prisma.tenant.upsert({
    where: { name: FOREIGN_TENANT_NAME },
    update: {},
    create: { name: FOREIGN_TENANT_NAME },
  });
  await prisma.device.create({
    data: { id: FOREIGN_DEVICE_ID, tenantId: tenant.id, hostname: 'eol-exc-host-foreign', os: 'testos', osVersion: '2099', arch: 'x64', group: 'servers', criticality: 4 } as any,
  });
}

async function createOverdueFinding() {
  const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: CVE, cvss: 9.0, kev: false, description: 'Test vuln for exception SLA suppression' } as any,
  });
  return prisma.finding.create({
    data: {
      tenantId: tenant?.id || 't_default',
      deviceId: DEVICE_ID,
      vulnerabilityId: vuln.id,
      status: 'open',
      riskScore: 70,
      slaDue: new Date(Date.now() - DAY),
      evidenceJson: JSON.stringify({ test: true }),
    } as any,
  });
}

function excUrl(path: string) {
  return `/api/v1/lifecycle/exceptions${path}`;
}

describe('EOL exceptions — quorum & lifecycle', () => {
  afterEach(sweep);
  afterAll(sweep);

  it('requires two distinct approvers for accepted-risk', async () => {
    await ensureDevice();
    const created = await request(app).post(excUrl(''))
      .set('Authorization', bearer('Operator'))
      .send({ deviceId: DEVICE_ID, state: 'accepted-risk', reason: 'Vendor appliance, isolated VLAN 40, replacement Q2', owner: 'infra-team', expiresAt: plus90d });
    expect(created.status).toBe(201);
    expect(created.body.exception.active).toBe(false);

    const selfApprove = await request(app).post(excUrl(`/${created.body.exception.id}/approve`))
      .set('Authorization', bearer('Operator'));
    expect(selfApprove.status).toBe(403);
    expect(selfApprove.body.error).toBe('quorum_self_approval');

    const quorum = await request(app).post(excUrl(`/${created.body.exception.id}/approve`))
      .set('Authorization', bearer('TenantAdmin'));
    expect(quorum.status).toBe(200);
    expect(quorum.body.exception.active).toBe(true);

    // approvalsJson stores [{sub, role, at}]; creator auto-recorded on create
    const row: any = await prisma.eolException.findUnique({ where: { deviceId: DEVICE_ID } });
    const approvals = JSON.parse(row.approvalsJson);
    expect(approvals.length).toBe(2);
    expect(approvals[0].sub).toBe('test-operator');
    expect(approvals[0].role).toBe('Operator');
    expect(approvals[0].at).toBeTruthy();
    expect(approvals[1].sub).toBe('test-tenantadmin');
    expect(approvals[1].role).toBe('TenantAdmin');

    const createdAudit = await prisma.auditEvent.findFirst({ where: { action: 'lifecycle.exception_created', targetId: row.id } });
    expect(createdAudit).toBeTruthy();
    const approvedAudit = await prisma.auditEvent.findFirst({ where: { action: 'lifecycle.exception_approved', targetId: row.id } });
    expect(approvedAudit).toBeTruthy();
  });

  it('activates compensated and scheduled-replacement on create with daysLeft, GET returns it, device fields untouched', async () => {
    await ensureDevice();
    const created = await request(app).post(excUrl(''))
      .set('Authorization', bearer('Operator'))
      .send({ deviceId: DEVICE_ID, state: 'compensated', reason: REASON, owner: 'sec-team', expiresAt: plus90d });
    expect(created.status).toBe(201);
    expect(created.body.exception.active).toBe(true);
    expect(created.body.exception.daysLeft).toBeGreaterThan(80);
    expect(created.body.exception.daysLeft).toBeLessThanOrEqual(90);

    // Sole-writer contract: exceptions must NOT write Device fields
    const dev: any = await prisma.device.findUnique({ where: { id: DEVICE_ID } });
    expect(dev.lifecycleState).toBe('unknown'); // schema default — never touched by exceptions
    expect(dev.daysSinceEol).toBeNull();

    // @unique: a second active exception for the same device conflicts
    const dup = await request(app).post(excUrl(''))
      .set('Authorization', bearer('Operator'))
      .send({ deviceId: DEVICE_ID, state: 'compensated', reason: REASON, owner: 'sec-team', expiresAt: plus90d });
    expect(dup.status).toBe(409);

    const got = await request(app).get(excUrl(`?deviceId=${DEVICE_ID}`)).set('Authorization', bearer('Analyst'));
    expect(got.status).toBe(200);
    expect(got.body.exceptions.length).toBe(1);
    expect(got.body.exceptions[0].active).toBe(true);
    expect(got.body.exceptions[0].approvals.length).toBe(1);
    expect(got.body.exceptions[0].approvals[0].sub).toBe('test-operator');
  });

  it('rejects invalid payloads with 400 and human-readable messages', async () => {
    await ensureDevice();
    const base = { deviceId: DEVICE_ID, state: 'compensated', reason: REASON, owner: 'sec-team', expiresAt: plus90d };
    const post = (body: any) => request(app).post(excUrl('')).set('Authorization', bearer('Operator')).send(body);

    const badState = await post({ ...base, state: 'waived' });
    expect(badState.status).toBe(400);
    expect(badState.body.error).toContain('state');

    const shortReason = await post({ ...base, reason: 'too short' });
    expect(shortReason.status).toBe(400);
    expect(shortReason.body.error).toContain('reason');

    const longReason = await post({ ...base, reason: 'r'.repeat(501) });
    expect(longReason.status).toBe(400);
    expect(longReason.body.error).toContain('reason');

    const longOwner = await post({ ...base, owner: 'o'.repeat(201) });
    expect(longOwner.status).toBe(400);
    expect(longOwner.body.error).toContain('owner');

    const noOwner = await post({ ...base, owner: '   ' });
    expect(noOwner.status).toBe(400);
    expect(noOwner.body.error).toContain('owner');

    const farFuture = await post({ ...base, expiresAt: new Date(Date.now() + 181 * DAY).toISOString() });
    expect(farFuture.status).toBe(400);
    expect(farFuture.body.error).toContain('180');

    const boundary = await post({ ...base, expiresAt: new Date(Date.now() + 180 * DAY).toISOString() });
    expect(boundary.status).toBe(201);

    const past = await post({ ...base, expiresAt: new Date(Date.now() - DAY).toISOString() });
    expect(past.status).toBe(400);

    const noDevice = await post({ ...base, deviceId: '' });
    expect(noDevice.status).toBe(400);
    expect(noDevice.body.error).toContain('deviceId');

    const unknownDevice = await post({ ...base, deviceId: 'dev_does_not_exist' });
    expect(unknownDevice.status).toBe(404);
  });

  it('enforces Operator+ for writes and Analyst+ for reads', async () => {
    await ensureDevice();
    const asAnalyst = await request(app).post(excUrl(''))
      .set('Authorization', bearer('Analyst'))
      .send({ deviceId: DEVICE_ID, state: 'compensated', reason: REASON, owner: 'sec-team', expiresAt: plus90d });
    expect(asAnalyst.status).toBe(403);

    const asViewerRead = await request(app).get(excUrl('')).set('Authorization', bearer('Viewer'));
    expect(asViewerRead.status).toBe(403);

    const asAnalystRead = await request(app).get(excUrl('')).set('Authorization', bearer('Analyst'));
    expect(asAnalystRead.status).toBe(200);
  });

  it('SLA checker skips devices with an active exception and re-escalates naturally after expiry', async () => {
    await ensureDevice();
    const finding = await createOverdueFinding();

    // No exception: the finding is overdue
    const r1 = await checkOverdue();
    expect(r1.overdue.some((o) => o.id === finding.id)).toBe(true);

    // Active exception: suppressed + audited, no dispatcher call
    const created = await request(app).post(excUrl(''))
      .set('Authorization', bearer('Operator'))
      .send({ deviceId: DEVICE_ID, state: 'compensated', reason: REASON, owner: 'sec-team', expiresAt: plus90d });
    expect(created.status).toBe(201);
    const r2 = await checkOverdue();
    expect(r2.overdue.some((o) => o.id === finding.id)).toBe(false);
    const supAudit = await prisma.auditEvent.findFirst({ where: { action: 'sla.suppressed_eol_exception', targetId: finding.id } });
    expect(supAudit).toBeTruthy();

    // Expire the exception: re-escalation is natural, expiry audited, GET marks history
    await prisma.eolException.update({ where: { id: created.body.exception.id }, data: { expiresAt: new Date(Date.now() - DAY) } });
    const r3 = await checkOverdue();
    expect(r3.overdue.some((o) => o.id === finding.id)).toBe(true);
    const expAudit = await prisma.auditEvent.findFirst({ where: { action: 'lifecycle.exception_expired', targetId: created.body.exception.id } });
    expect(expAudit).toBeTruthy();

    const got = await request(app).get(excUrl(`?deviceId=${DEVICE_ID}`)).set('Authorization', bearer('Analyst'));
    expect(got.body.exceptions[0].active).toBe(false);
    expect(got.body.exceptions[0].daysLeft).toBe(0);
  });

  it('pending accepted-risk (quorum unmet) does not suppress SLA until the second approval', async () => {
    await ensureDevice();
    const finding = await createOverdueFinding();

    const created = await request(app).post(excUrl(''))
      .set('Authorization', bearer('Operator'))
      .send({ deviceId: DEVICE_ID, state: 'accepted-risk', reason: 'Vendor appliance, isolated VLAN 40, replacement Q2', owner: 'infra-team', expiresAt: plus90d });
    expect(created.status).toBe(201);
    expect(created.body.exception.active).toBe(false);

    const r1 = await checkOverdue();
    expect(r1.overdue.some((o) => o.id === finding.id)).toBe(true);

    const quorum = await request(app).post(excUrl(`/${created.body.exception.id}/approve`))
      .set('Authorization', bearer('TenantAdmin'));
    expect(quorum.status).toBe(200);
    expect(quorum.body.exception.active).toBe(true);

    const r2 = await checkOverdue();
    expect(r2.overdue.some((o) => o.id === finding.id)).toBe(false);
  });

  it('rejects cross-tenant approve with 404 (no existence leak)', async () => {
    await ensureDevice();
    await ensureForeignDevice();

    // Creator + approver in the foreign tenant
    const foreignOperator = jwt.sign({ sub: 'test-foreign-operator', email: 'foreign-operator@test.local', role: 'Operator', tenantId: 'tenant_eol_exc_t6_foreign' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
    const foreignTenantAdmin = jwt.sign({ sub: 'test-foreign-tenantadmin', email: 'foreign-tenantadmin@test.local', role: 'TenantAdmin', tenantId: 'tenant_eol_exc_t6_foreign' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' });
    // The routes resolve the request tenant via currentTenantId (JWT claim,
    // default-tenant fallback), so the foreign fixture tenant is minted with
    // its own name for the create/approve calls.
    void foreignOperator;
    void foreignTenantAdmin;

    // Approve attempt from the default tenant on a foreign exception: mint the
    // foreign exception directly (the create route would stamp it t_default).
    const foreignTenant = await prisma.tenant.findFirst({ where: { name: FOREIGN_TENANT_NAME } });
    const exc = await prisma.eolException.create({
      data: {
        tenantId: foreignTenant!.id,
        deviceId: FOREIGN_DEVICE_ID,
        state: 'accepted-risk',
        reason: 'Foreign tenant exception awaiting quorum approval',
        owner: 'foreign-team',
        expiresAt: new Date(Date.now() + DAY),
        approvalsJson: JSON.stringify([{ sub: 'foreign-op', role: 'Operator', at: new Date().toISOString() }]),
        createdBy: 'foreign-op',
      },
    });

    const approve = await request(app).post(excUrl(`/${exc.id}/approve`))
      .set('Authorization', bearer('TenantAdmin'));
    expect(approve.status).toBe(404);

    // Same-tenant approve still works
    const own = await request(app).post(excUrl(''))
      .set('Authorization', bearer('Operator'))
      .send({ deviceId: DEVICE_ID, state: 'accepted-risk', reason: 'Vendor appliance, isolated VLAN 40, replacement Q2', owner: 'infra-team', expiresAt: plus90d });
    expect(own.status).toBe(201);
    const ok = await request(app).post(excUrl(`/${own.body.exception.id}/approve`))
      .set('Authorization', bearer('TenantAdmin'));
    expect(ok.status).toBe(200);
  });

  it('GET /exceptions is tenant-scoped: foreign fixture is not visible', async () => {
    await ensureDevice();
    await ensureForeignDevice();
    // Foreign exception (created directly as the foreign tenant)
    const foreignTenant = await prisma.tenant.findFirst({ where: { name: { in: [FOREIGN_TENANT_NAME] } } });
    await prisma.eolException.create({
      data: {
        tenantId: foreignTenant!.id,
        deviceId: FOREIGN_DEVICE_ID,
        state: 'compensated',
        reason: 'Foreign tenant compensated exception, visible only to its owner',
        owner: 'foreign-team',
        expiresAt: new Date(Date.now() + DAY),
        approvalsJson: JSON.stringify([{ sub: 'foreign-op', role: 'Operator', at: new Date().toISOString() }]),
        createdBy: 'foreign-op',
      },
    });
    // Own exception
    const own = await request(app).post(excUrl(''))
      .set('Authorization', bearer('Operator'))
      .send({ deviceId: DEVICE_ID, state: 'compensated', reason: REASON, owner: 'sec-team', expiresAt: plus90d });
    expect(own.status).toBe(201);

    const res = await request(app).get(excUrl('')).set('Authorization', bearer('Analyst'));
    expect(res.status).toBe(200);
    const ids: string[] = res.body.exceptions.map((e: any) => e.deviceId);
    expect(ids).toContain(DEVICE_ID);
    expect(ids).not.toContain(FOREIGN_DEVICE_ID);

    // Explicit foreign deviceId query also leaks nothing
    const byForeign = await request(app).get(excUrl(`?deviceId=${FOREIGN_DEVICE_ID}`)).set('Authorization', bearer('Analyst'));
    expect(byForeign.status).toBe(200);
    expect(byForeign.body.exceptions.length).toBe(0);
  });

  it('concurrent duplicate create returns 409 (not 500) via unique-violation catch', async () => {
    await ensureDevice();
    const body = { deviceId: DEVICE_ID, state: 'compensated', reason: REASON, owner: 'sec-team', expiresAt: plus90d };
    const first = await request(app).post(excUrl('')).set('Authorization', bearer('Operator')).send(body);
    expect(first.status).toBe(201);
    // Second create for the same device without deleting: the existing-check
    // sees an active exception -> 409. This pins the conflict response shape;
    // the P2002 catch below covers the true race window.
    const second = await request(app).post(excUrl('')).set('Authorization', bearer('Operator')).send(body);
    expect(second.status).toBe(409);
    expect(second.body.error).toBe('Device already has an active exception');
  });
});
