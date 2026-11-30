import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { startFakeSmtp, type FakeSmtp } from '../../../tests/fake-smtp.js';
import { resetReportSchedulerForTests, runReportSchedulerPass } from '../../worker/report-scheduler.js';

const ADMIN = 'report-schedule-admin';
const OPERATOR = 'report-schedule-operator';
const ENV = ['SMTP_HOST', 'SMTP_PORT', 'SMTP_FROM', 'SMTP_SECURE', 'SMTP_USER', 'SMTP_PASS'] as const;

let tenantId = '';
let admin = '';
let operator = '';
let fake: FakeSmtp;
let saved: Record<string, string | undefined> = {};

function configureSmtp(): void {
  process.env.SMTP_HOST = '127.0.0.1';
  process.env.SMTP_PORT = String(fake.port);
  process.env.SMTP_FROM = 'vmr@example.test';
}

async function clean(): Promise<void> {
  await prisma.reportSchedule.deleteMany({ where: { tenantId } }).catch(() => {});
}

beforeAll(async () => {
  await requireDb('modules/report/report-schedule.test.ts');
  tenantId = await defaultTenantId();
  await ensureTestUser(ADMIN, 'SuperAdmin', { tenantId });
  await ensureTestUser(OPERATOR, 'Operator', { tenantId });
  admin = `Bearer ${testToken({ sub: ADMIN, role: 'SuperAdmin', tenantId, ver: 1 })}`;
  operator = `Bearer ${testToken({ sub: OPERATOR, role: 'Operator', tenantId, ver: 1 })}`;
  fake = await startFakeSmtp();
  for (const key of ENV) saved[key] = process.env[key];
  configureSmtp();
});

beforeEach(async () => {
  fake.messages.length = 0;
  resetReportSchedulerForTests();
  await clean();
  for (const key of ENV) delete process.env[key];
  configureSmtp();
});

afterAll(async () => {
  await clean();
  await fake.close();
  for (const key of ENV) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
});

describe('F-16 scheduled report API and worker', () => {
  it('reports defaults and the SMTP status for a tenant with no schedule', async () => {
    const res = await request(app).get('/api/v1/reports/schedule').set('Authorization', admin);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ enabled: false, cadence: 'weekly', smtpConfigured: true, nextRunAt: null });
  }, 30000);

  it('only SuperAdmin/TenantAdmin may change the schedule, and invalid input is named', async () => {
    const denied = await request(app).put('/api/v1/reports/schedule').set('Authorization', operator)
      .send({ enabled: true, recipients: ['soc@example.test'] });
    expect(denied.status).toBe(403);

    const badRecipient = await request(app).put('/api/v1/reports/schedule').set('Authorization', admin)
      .send({ enabled: true, recipients: ['not-an-address'] });
    expect(badRecipient.status).toBe(400);
    expect(badRecipient.body.code).toBe('VALIDATION');

    const noRecipients = await request(app).put('/api/v1/reports/schedule').set('Authorization', admin)
      .send({ enabled: true, recipients: [] });
    expect(noRecipients.status).toBe(400);

    const badCadence = await request(app).put('/api/v1/reports/schedule').set('Authorization', admin)
      .send({ enabled: false, cadence: 'hourly' });
    expect(badCadence.status).toBe(400);

    const created = await request(app).put('/api/v1/reports/schedule').set('Authorization', admin).send({
      enabled: true,
      cadence: 'daily',
      hourUtc: 7,
      period: '7d',
      recipients: ['soc@example.test', 'ciso@example.test'],
    });
    expect(created.status, JSON.stringify(created.body)).toBe(200);
    expect(created.body).toMatchObject({ enabled: true, cadence: 'daily', period: '7d', smtpConfigured: true });
    expect(created.body.recipients).toEqual(['soc@example.test', 'ciso@example.test']);
    expect(typeof created.body.nextRunAt).toBe('string');

    const read = await request(app).get('/api/v1/reports/schedule').set('Authorization', admin);
    expect(read.body).toMatchObject({ enabled: true, cadence: 'daily', period: '7d', lastStatus: null });
  }, 30000);

  it('sends a test email and refuses when SMTP is not configured', async () => {
    const sent = await request(app).post('/api/v1/reports/schedule/test').set('Authorization', admin)
      .send({ to: ['soc@example.test'] });
    expect(sent.status, JSON.stringify(sent.body)).toBe(200);
    expect(sent.body).toMatchObject({ ok: true, delivered: true });
    expect(fake.messages).toHaveLength(1);
    expect(fake.messages[0].data).toContain('Subject: [VMR] SMTP test');

    for (const key of ENV) delete process.env[key];
    const refused = await request(app).post('/api/v1/reports/schedule/test').set('Authorization', admin)
      .send({ to: ['soc@example.test'] });
    expect(refused.status).toBe(409);
    expect(refused.body.code).toBe('SMTP_NOT_CONFIGURED');
    expect(fake.messages).toHaveLength(1);
  }, 30000);

  it('runs the configured report now, records delivered, and advances the anchor', async () => {
    await request(app).put('/api/v1/reports/schedule').set('Authorization', admin).send({
      enabled: true, cadence: 'daily', hourUtc: 7, period: '7d', recipients: ['soc@example.test'],
    });
    const run = await request(app).post('/api/v1/reports/schedule/run').set('Authorization', admin).send({});
    expect(run.status, JSON.stringify(run.body)).toBe(200);
    expect(run.body).toMatchObject({ ok: true, delivered: true, period: '7d' });
    expect(fake.messages).toHaveLength(1);
    expect(fake.messages[0].data).toContain('VMR scheduled vulnerability report');

    const row = await prisma.reportSchedule.findUnique({ where: { tenantId } });
    expect(row?.lastStatus).toBe('delivered');
    expect(row?.lastRunAt).not.toBeNull();
  }, 30000);

  it('worker sends a due schedule once, then declines without SMTP instead of advancing it', async () => {
    await request(app).put('/api/v1/reports/schedule').set('Authorization', admin).send({
      enabled: true, cadence: 'daily', hourUtc: 0, period: '7d', recipients: ['soc@example.test'],
    });
    await prisma.reportSchedule.update({
      where: { tenantId },
      data: { lastRunAt: new Date(Date.now() - 2 * 24 * 3600 * 1000) },
    });

    const first = await runReportSchedulerPass(new Date());
    expect(first).toMatchObject({ ran: true, sent: 1, failed: 0 });
    expect(fake.messages).toHaveLength(1);

    const second = await runReportSchedulerPass(new Date());
    expect(second).toMatchObject({ ran: true, sent: 0, failed: 0 });
    expect(fake.messages).toHaveLength(1);

    const before = await prisma.reportSchedule.findUnique({ where: { tenantId } });
    for (const key of ENV) delete process.env[key];
    const declined = await runReportSchedulerPass(new Date(Date.now() + 48 * 3600 * 1000));
    expect(declined).toMatchObject({ ran: false, declined: 'smtp-unavailable' });
    const after = await prisma.reportSchedule.findUnique({ where: { tenantId } });
    expect(after?.lastRunAt?.toISOString()).toBe(before?.lastRunAt?.toISOString());
  }, 30000);
});
