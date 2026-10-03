import { describe, it, expect, afterAll } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

// Regression: GET /api/v1/remediations ignored limit/offset (unbounded
// findMany). Now mirrors the findings route: ?limit clamped 1–1000 (default
// 500), ?offset >= 0 (default 0), `total` = pre-page filtered count, and the
// envelope stays backward-compatible ({ tasks, total, source } + limit/offset).
describe('remediation list pagination + errorCode filter', () => {
  const devId = 'dev_rem_page_' + uid();
  const taskIds: string[] = [];

  async function mkTask(tag: string) {
    const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
      deviceId: devId, action: 'pkg_update', params: { pkg: `page-pkg-${tag}`, targetVersion: '9.9' },
    });
    expect(c.status).toBe(201);
    taskIds.push(c.body.task.id);
    return c.body.task.id as string;
  }

  async function toTerminal(id: string, toolMissing: boolean) {
    await request(app).post(`/api/v1/remediations/${id}/approve`).set('Authorization', op()).send({});
    await request(app).post(`/api/v1/remediations/${id}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
    const stdout = toolMissing
      ? `'winget' is not recognized as an internal or external command`
      : `upgraded page-probe to 9.9`;
    const r = await request(app).post(`/api/v1/remediations/${id}/result`).set('Authorization', op()).send({ exitCode: 0, stdout });
    expect(r.status).toBe(200);
    return r.body.task;
  }

  it('pages with disjoint windows and a stable total', async () => {
    await requireDb('modules/remediation/pagination.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    await prisma.device.create({ data: { id: devId, tenantId: tenant.id, hostname: 'rem-page-e2e', os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any }).catch(() => null);
    for (const tag of ['a', 'b', 'c', 'd', 'e']) await mkTask(tag);

    const q = (qs: string) => request(app).get(`/api/v1/remediations?deviceId=${devId}${qs}`).set('Authorization', op());
    const w0 = await q('&limit=2&offset=0');
    expect(w0.status).toBe(200);
    expect(w0.body.tasks.length).toBe(2);
    expect(w0.body.total).toBe(5);
    expect(w0.body.limit).toBe(2);
    expect(w0.body.offset).toBe(0);
    // backward-compatible envelope keys still present
    expect(Array.isArray(w0.body.tasks)).toBe(true);
    expect(typeof w0.body.source).toBe('string');

    const w1 = await q('&limit=2&offset=2');
    expect(w1.body.tasks.length).toBe(2);
    expect(w1.body.total).toBe(5);
    const w2 = await q('&limit=2&offset=4');
    expect(w2.body.tasks.length).toBe(1);
    expect(w2.body.total).toBe(5);

    const ids = (b: any) => (b.body.tasks as any[]).map((t: any) => t.id);
    const all = [...ids(w0), ...ids(w1), ...ids(w2)];
    expect(new Set(all).size).toBe(5); // disjoint windows, full coverage
  });

  it('clamps limit/offset and defaults sanely', async () => {
    await requireDb('modules/remediation/pagination.test.ts');
    const q = (qs: string) => request(app).get(`/api/v1/remediations?deviceId=${devId}${qs}`).set('Authorization', op());
    const def = await q('');
    expect(def.status).toBe(200);
    expect(def.body.limit).toBe(500);
    expect(def.body.offset).toBe(0);
    expect(def.body.total).toBe(5);
    expect(def.body.tasks.length).toBe(5);

    const zero = await q('&limit=0');
    expect(zero.body.limit).toBe(1);
    expect(zero.body.tasks.length).toBe(1);
    const huge = await q('&limit=5000');
    expect(huge.body.limit).toBe(1000);
    expect(huge.body.total).toBe(5);
    const neg = await q('&offset=-5&limit=2');
    expect(neg.body.offset).toBe(0);
    expect(neg.body.tasks.length).toBe(2);
  });

  it('?errorCode= filters exact matches and composes with status/deviceId', async () => {
    await requireDb('modules/remediation/pagination.test.ts');
    const missingId = await mkTask('tm');
    const okId = await mkTask('ok');
    const tMissing = await toTerminal(missingId, true);
    const tOk = await toTerminal(okId, false);
    expect(tMissing.status).toBe('failed');
    expect(tMissing.resultJson.errorCode).toBe('TOOL_MISSING');
    expect(tOk.status).toBe('success');
    expect(tOk.resultJson.errorCode).toBeUndefined();

    const q = (qs: string) => request(app).get(`/api/v1/remediations?deviceId=${devId}${qs}`).set('Authorization', op());
    const only = await q('&errorCode=TOOL_MISSING');
    expect(only.status).toBe(200);
    expect(only.body.total).toBe(1);
    expect(only.body.tasks[0].id).toBe(missingId);
    expect(only.body.tasks[0].resultJson.errorCode).toBe('TOOL_MISSING');

    // exact match, not substring
    const sub = await q('&errorCode=TOOL_MISS');
    expect(sub.body.total).toBe(0);
    expect(sub.body.tasks).toEqual([]);
    const nope = await q('&errorCode=NO_SUCH_CODE');
    expect(nope.body.total).toBe(0);

    // composes with status
    const withStatus = await q('&errorCode=TOOL_MISSING&status=failed');
    expect(withStatus.body.total).toBe(1);
    const clash = await q('&errorCode=TOOL_MISSING&status=success');
    expect(clash.body.total).toBe(0);

    // unfiltered total grew to 7 but windows still page it
    const all = await q('&limit=3&offset=0');
    expect(all.body.total).toBe(7);
    expect(all.body.tasks.length).toBe(3);
  });

  afterAll(async () => {
    if (!(await isDbAvailable())) return;
    await prisma.remediationTask.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.agent.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.scan.deleteMany({ where: { deviceId: devId } }).catch(() => {});
    await prisma.device.delete({ where: { id: devId } }).catch(() => {});
  });
});
