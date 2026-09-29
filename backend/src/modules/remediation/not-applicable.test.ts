import { describe, it, expect } from 'vitest';
import request from 'supertest';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';
import { app } from '../../main.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { stdoutIndicatesNotApplicable, isNotApplicableExit } from '../../lib/auto-verify.js';
import { requireDb } from '../../../tests/require-db.js';

/**
 * R3 MSU applicability classification: a patch_install whose host proves the
 * update is NOT APPLICABLE (wusa WU_E_NOT_SUPPORTED 0x80240017 / DISM
 * Error 50 "not supported") must be classified NOT_APPLICABLE — not a generic
 * failure — and the linked finding auto-suppressed with an audit note instead
 * of burning another approval cycle. (Live E2E: KB5066587/KB4577586 on a
 * Win10-1507 box whose servicing stack rejects modern MSUs.)
 * NOTE: DISM Error 5 (access denied) is deliberately NOT applicability — it
 * is a privilege failure, retryable, and must stay a generic failure.
 */
describe('not-applicable classifiers (pure)', () => {
  it('flags wusa 0x80240017 (2149842967)', () => {
    expect(isNotApplicableExit(2149842967)).toBe(true);
  });
  it('ignores success/reboot/failure exits', () => {
    expect(isNotApplicableExit(0)).toBe(false);
    expect(isNotApplicableExit(3010)).toBe(false);
    expect(isNotApplicableExit(1)).toBe(false);
    expect(isNotApplicableExit(127)).toBe(false);
  });
  it('rejects non-numbers', () => {
    expect(isNotApplicableExit('2149842967' as any)).toBe(false);
    expect(isNotApplicableExit(NaN)).toBe(false);
  });
  it('flags DISM Error 50 with not-supported language', () => {
    expect(stdoutIndicatesNotApplicable('--- DISM msu fallback ---\n\nError: 50\n\nThe request is not supported.')).toBe(true);
    expect(stdoutIndicatesNotApplicable('DISM Error: 50 - The request is not supported')).toBe(true);
  });
  it('does NOT flag DISM Error 5 (access denied is privilege, not applicability)', () => {
    expect(stdoutIndicatesNotApplicable('DISM Error: 5 - Access is denied.')).toBe(false);
  });
  it('does NOT flag unrelated output', () => {
    expect(stdoutIndicatesNotApplicable('installed successfully')).toBe(false);
    expect(stdoutIndicatesNotApplicable('')).toBe(false);
    expect(stdoutIndicatesNotApplicable(null as any)).toBe(false);
  });
});

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me_32_chars_min';
const op = () => `Bearer ${jwt.sign({ sub: 'test-operator', email: 'op@test.local', role: 'Operator', tenantId: 't_default' , ver: 1 }, JWT_SECRET, { expiresIn: '1h' })}`;
const uid = () => Math.random().toString(36).slice(2, 8);

describe('NOT_APPLICABLE result ingest + finding suppression (integration)', () => {
  it('failed KB result with 0x80240017 classifies + dismisses the linked finding with audit note', async () => {
        await requireDb('not-applicable');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const isSqlite = (process.env.DATABASE_URL || '').startsWith('file:');
    const dev: any = await prisma.device.create({
      data: { id: 'dev_na_' + tag, tenantId: tenant.id, hostname: 'na-' + tag, os: 'Windows', osVersion: '10.0.10240', arch: 'x64', criticality: 2, group: 'workstations' } as any,
    });
    try {
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: 'CVE-2099-00991' } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-00991', cvss: 7.5, kev: false, description: 'KB fixture', fixedVersion: 'KB999991' } as any });
      const finding = await prisma.finding.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id,
          status: 'open', riskScore: 70,
          evidenceJson: (isSqlite ? JSON.stringify({ kb: 'KB999991' }) : { kb: 'KB999991' }) as any,
          slaDue: new Date(Date.now() + 86400000),
        } as any,
      });
      const params = { kb: 'KB999991' };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
      const { signCommand } = await import('../../lib/pki.js');
      const task = await prisma.remediationTask.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, findingId: finding.id, action: 'patch_install',
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          payloadHash, signature: signCommand(payloadHash), status: 'dispatched', dryRun: false,
        } as any,
      });
      const stdout = 'patch_install: wusa exit 2149842967 - DISM fallback\n--- DISM msu fallback ---\n\nError: 50\n\nThe request is not supported.';
      const r = await request(app).post(`/api/v1/remediations/${task.id}/result`).set('Authorization', op()).send({
        exitCode: 2149842967, stdout,
      });
      expect(r.status).toBe(200);
      expect(r.body.task.status).toBe('failed');
      expect(r.body.task.resultJson.errorCode).toBe('NOT_APPLICABLE');
      const f: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(f.status).toBe('dismissed');
      expect(String(f.dismissedReason || '')).toMatch(/not applicable/i);
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.finding.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });

  it('does not suppress verified_fixed findings on NOT_APPLICABLE', async () => {      await requireDb('not-applicable');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const isSqlite = (process.env.DATABASE_URL || '').startsWith('file:');
    const dev: any = await prisma.device.create({
      data: { id: 'dev_na2_' + tag, tenantId: tenant.id, hostname: 'na2-' + tag, os: 'Windows', osVersion: '10.0.10240', arch: 'x64', criticality: 2, group: 'workstations' } as any,
    });
    try {
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: 'CVE-2099-00992' } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-00992', cvss: 7.5, kev: false, description: 'KB fixture 2' } as any });
      const finding = await prisma.finding.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id,
          status: 'verified_fixed', riskScore: 70,
          evidenceJson: (isSqlite ? JSON.stringify({ kb: 'KB999992' }) : { kb: 'KB999992' }) as any,
          slaDue: new Date(Date.now() + 86400000),
        } as any,
      });
      const params = { kb: 'KB999992' };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
      const { signCommand } = await import('../../lib/pki.js');
      const task = await prisma.remediationTask.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, findingId: finding.id, action: 'patch_install',
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          payloadHash, signature: signCommand(payloadHash), status: 'dispatched', dryRun: false,
        } as any,
      });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/result`).set('Authorization', op()).send({
        exitCode: 2149842967, stdout: 'wusa exit 2149842967',
      });
      expect(r.status).toBe(200);
      expect(r.body.task.resultJson.errorCode).toBe('NOT_APPLICABLE');
      const f: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(f.status).toBe('verified_fixed');
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.finding.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });

  it('does not suppress in_progress findings on NOT_APPLICABLE (allowlist: open/triaged only)', async () => {
        await requireDb('not-applicable');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });
    const tag = uid();
    const isSqlite = (process.env.DATABASE_URL || '').startsWith('file:');
    const dev: any = await prisma.device.create({
      data: { id: 'dev_na3_' + tag, tenantId: tenant.id, hostname: 'na3-' + tag, os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 2, group: 'workstations' } as any,
    });
    try {
      let vuln = await prisma.vulnerability.findUnique({ where: { cveId: 'CVE-2099-00993' } });
      if (!vuln) vuln = await prisma.vulnerability.create({ data: { cveId: 'CVE-2099-00993', cvss: 7.5, kev: false, description: 'KB fixture 3' } as any });
      const finding = await prisma.finding.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id,
          status: 'in_progress', riskScore: 70,
          evidenceJson: (isSqlite ? JSON.stringify({ kb: 'KB999993' }) : { kb: 'KB999993' }) as any,
          slaDue: new Date(Date.now() + 86400000),
        } as any,
      });
      const params = { kb: 'KB999993' };
      const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
      const { signCommand } = await import('../../lib/pki.js');
      const task = await prisma.remediationTask.create({
        data: {
          tenantId: tenant.id, deviceId: dev.id, findingId: finding.id, action: 'patch_install',
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          payloadHash, signature: signCommand(payloadHash), status: 'dispatched', dryRun: false,
        } as any,
      });
      const r = await request(app).post(`/api/v1/remediations/${task.id}/result`).set('Authorization', op()).send({
        exitCode: 2149842967, stdout: 'wusa exit 2149842967',
      });
      expect(r.status).toBe(200);
      expect(r.body.task.resultJson.errorCode).toBe('NOT_APPLICABLE');
      const f: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(f.status).toBe('in_progress');
    } finally {
      try { await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.finding.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.agent.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.scan.deleteMany({ where: { deviceId: dev.id } }); } catch {}
      try { await prisma.device.delete({ where: { id: dev.id } }); } catch {}
    }
  });
});
