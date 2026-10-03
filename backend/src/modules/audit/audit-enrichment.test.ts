import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { appendAudit } from './routes.js';

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const sa = () => `Bearer ${jwt.sign({ sub: 'test-sa', email: 'sa@test.local', role: 'SuperAdmin', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

describe('Audit payload enrichment', () => {
  it('needs_attention list payloads include reason + owning task link (legacy rows derived)', async () => {
    await requireDb('modules/audit/audit-enrichment.test.ts');
    const taskId = 't_legacy_' + uid();
    // Legacy shape without reason/taskId (as task-timeouts wrote before the fix)
    await appendAudit({ action: 'remediation.needs_attention', targetType: 'remediation', targetId: taskId, afterJson: { deviceId: 'dev_x', action: 'pkg_update', retriesExhausted: 3, classification: 'timeout' } });
    const r = await request(app).get(`/api/v1/audit?action=remediation.needs_attention&limit=50`).set('Authorization', sa());
    expect(r.status).toBe(200);
    const ev = (r.body.events || []).find((e: any) => e.targetId === taskId);
    expect(ev).toBeTruthy();
    expect(ev.afterJson.reason).toBeTruthy();
    expect(ev.afterJson.reason).toMatch(/retries exhausted/i);
    expect(ev.afterJson.taskId).toBe(taskId);
  });

  it('new needs_attention appends already carry reason + taskId', async () => {
    await requireDb('modules/audit/audit-enrichment.test.ts');
    const taskId = 't_new_' + uid();
    await appendAudit({ action: 'remediation.needs_attention', targetType: 'remediation', targetId: taskId, afterJson: { reason: 'verify_inconclusive', attempts: 2, cve: 'CVE-2099-FAKE', taskId, deviceId: 'dev_y' } });
    const r = await request(app).get(`/api/v1/audit?action=remediation.needs_attention&limit=50`).set('Authorization', sa());
    const ev = (r.body.events || []).find((e: any) => e.targetId === taskId);
    expect(ev?.afterJson?.reason).toBe('verify_inconclusive');
    expect(ev?.afterJson?.taskId).toBe(taskId);
  });

  it('auto_scan_requested audit includes scanId where available', async () => {
    await requireDb('modules/audit/audit-enrichment.test.ts');
    // Auto-scan emit is gated on the auto_verify_remediation setting (prod may pin it off)
    const prev = await prisma.platformSetting.findUnique({ where: { key: 'auto_verify_remediation' } }).catch(() => null);
    await prisma.platformSetting.upsert({
      where: { key: 'auto_verify_remediation' },
      update: { value: 'true' },
      create: { key: 'auto_verify_remediation', value: 'true' } as any,
    }).catch(() => {});
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_audit_' + uid(), tenantId: (tenant as any).id, hostname: 'audit-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'servers' } as any,
    });
    try {
      const c = await request(app).post('/api/v1/remediations').set('Authorization', op()).send({
        deviceId: dev.id, action: 'pkg_update', params: { pkg: 'audit-probe', targetVersion: '1.0' },
      });
      expect(c.status).toBe(201);
      const taskId = c.body.task.id;
      await request(app).post(`/api/v1/remediations/${taskId}/approve`).set('Authorization', op()).send({});
      await request(app).post(`/api/v1/remediations/${taskId}/schedule`).set('Authorization', op()).send({ windowId: 'immediate', force: true });
      const res = await request(app).post(`/api/v1/remediations/${taskId}/result`).set('Authorization', op()).send({ exitCode: 0, stdout: 'ok upgraded' });
      expect(res.status).toBe(200);
      expect(res.body.task.status).toBe('success');
      const auditRes = await request(app).get(`/api/v1/audit?action=remediation.auto_scan_requested&limit=50`).set('Authorization', sa());
      expect(auditRes.status).toBe(200);
      const ev = (auditRes.body.events || []).find((e: any) => e.targetId === taskId);
      expect(ev).toBeTruthy();
      expect(ev.afterJson.deviceId).toBe(dev.id);
      expect(ev.afterJson.scanId).toBeTruthy();
      const scan: any = await prisma.scan.findUnique({ where: { id: ev.afterJson.scanId } }).catch(() => null);
      expect(scan).toBeTruthy();
    } finally {
      try {
        if (prev) await prisma.platformSetting.update({ where: { key: 'auto_verify_remediation' }, data: { value: (prev as any).value } }).catch(() => {});
        else await prisma.platformSetting.delete({ where: { key: 'auto_verify_remediation' } }).catch(() => {});
      } catch {}
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });
});
