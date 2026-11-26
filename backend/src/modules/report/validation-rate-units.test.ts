/**
 * `remediation.validationRate` must be a RATE: a percentage of tasks that
 * reached a terminal success and were validated.
 *
 * THE DEFECT. The wire mapping published `validationRateAlt`, which divided a
 * FINDING count (every `verified_fixed` finding in the window) by a TASK count
 * (`tasks.length`). The live campaign answered `validationRate: 12150` on a
 * dashboard whose label reads "Post validation %" - 729 closed findings over 6
 * tasks. A percentage above 100 is the visible symptom; the defect is that the
 * numerator and denominator are different populations.
 *
 * WHAT IS ASSERTED, and why the fixture is built to fail on the old code:
 *   - 3 verified_fixed findings and 2 tasks (one `success`, one `verified`).
 *   - Old mapping: round(3 / 2 * 100) = 150 -> out of range.
 *   - New mapping: round(1 / 2 * 100) = 50, with findings coverage exposed
 *     separately as `validationRateRaw` = round(3 / 3 * 100) = 100.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const TENANT = 't_valrate_' + uid();
const USER = 'valrate-' + uid();
const DEVICE = 'dev_valrate_' + uid();
const VULN_IDS: string[] = [];
const FINDING_IDS: string[] = [];
const TASK_IDS: string[] = [];

beforeAll(async () => {
  requireDb();
  await prisma.tenant.create({ data: { id: TENANT, name: 'valrate-' + uid() } as any }).catch(() => {});
  await ensureTestUser(USER, 'Analyst', { tenantId: TENANT });
  await prisma.device.create({
    data: { id: DEVICE, tenantId: TENANT, hostname: 'valrate-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'valrate' } as any,
  });
  // Three findings the fleet has closed.
  for (let i = 0; i < 3; i += 1) {
    const v: any = await prisma.vulnerability.create({ data: { cveId: `CVE-2099-VALRATE-${i}-${uid().toUpperCase()}`, cvss: 7.5 } as any });
    VULN_IDS.push(v.id);
    const f: any = await prisma.finding.create({
      data: { tenantId: TENANT, deviceId: DEVICE, vulnerabilityId: v.id, status: 'verified_fixed', riskScore: 70, evidenceJson: JSON.stringify({ software: { name: 'openssl', version: '3.0.0' } }) } as any,
    });
    FINDING_IDS.push(f.id);
  }
  // Two tasks that reached a terminal success; one of them was validated.
  for (const status of ['success', 'verified']) {
    const t: any = await prisma.remediationTask.create({
      data: {
        tenantId: TENANT, deviceId: DEVICE, findingId: FINDING_IDS[0], action: 'pkg_update',
        paramsJson: JSON.stringify({ pkg: 'openssl' }), payloadHash: 'ph-' + uid(), signature: 'sig-' + uid(), status,
      } as any,
    });
    TASK_IDS.push(t.id);
  }
});

afterAll(async () => {
  await prisma.remediationTask.deleteMany({ where: { id: { in: TASK_IDS } } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { id: { in: FINDING_IDS } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: { in: VULN_IDS } } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: DEVICE } }).catch(() => {});
  await prisma.user.deleteMany({ where: { email: `${USER}@test.local` } }).catch(() => {});
  await prisma.tenant.deleteMany({ where: { id: TENANT } }).catch(() => {});
});

describe('report summary post-validation rate', () => {
  it('is task-over-task, bounded to 0..100, with findings coverage kept separate', async () => {
    const res = await request(app)
      .get('/api/v1/reports/summary')
      .set('Authorization', testBearer('Analyst', TENANT, USER));
    expect(res.status).toBe(200);
    const remediation = res.body.remediation || {};
    // 1 validated task out of 2 terminal successes.
    expect(remediation.validationRate).toBe(50);
    // Findings coverage: 3 of 3 closed.
    expect(remediation.validationRateRaw).toBe(100);
    // The invariant the old mapping violated outright.
    expect(remediation.validationRate).toBeLessThanOrEqual(100);
    expect(remediation.validationRate).toBeGreaterThanOrEqual(0);
  }, 30_000);
});
