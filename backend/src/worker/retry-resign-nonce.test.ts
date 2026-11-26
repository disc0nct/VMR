/**
 * A swept retry must be DISPATCHABLE the moment the sweep finishes.
 *
 * THE DEFECT, AS MEASURED. `sweepTimedOutTasks()` re-signs the retry row so it
 * never inherits the timed-out attempt's signature. That re-sign went through
 * `issueTaskCommand(..., persistence: 'delivery')` WITHOUT `recordAttempt:
 * false`, and a delivery attempt is persisted as a `commandNonce` row in state
 * `ready` with the delivery TTL (300 s). `createReservation` treats ANY
 * unexpired ready/reserved row for the task as a live attempt, so the retry
 * answered COMMAND_ATTEMPT_ACTIVE to every dispatch for five minutes - longer
 * than the dispatch window - and was swept to failed again without ever being
 * delivered. The live campaign counted 108 `attempt_lease_held` rows on one
 * run_scan retry.
 *
 * WHAT IS ASSERTED. The sweep is driven for real against a real database, and
 * then the CONSUMER that broke is driven for real: `beginCommandAttempt` on the
 * retry must succeed. That is the behaviour the operator lost.
 *
 * THE POSITIVE CONTROL is the first half: the original row is genuinely
 * `failed`, a `scheduled` retry genuinely exists, and its signature genuinely
 * changed - so a sweep that never reached the row cannot satisfy "the retry is
 * dispatchable" by having produced no retry at all.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { beginCommandAttempt } from '../lib/command-store.js';
import { sweepTimedOutTasks } from './task-timeouts.js';
import { actionTimeoutMs } from '../modules/remediation/timeouts.js';
import { requireDb } from '../../tests/require-db.js';

const uid = () => Math.random().toString(36).slice(2, 8);

const created: { deviceIds: string[]; findingIds: string[]; vulnIds: string[]; taskIds: string[] } = {
  deviceIds: [],
  findingIds: [],
  vulnIds: [],
  taskIds: [],
};

afterEach(async () => {
  for (const id of created.taskIds) {
    await prisma.commandNonce.deleteMany({ where: { taskId: id } }).catch(() => {});
    await prisma.remediationTask.delete({ where: { id } }).catch(() => {});
  }
  for (const id of created.findingIds) await prisma.finding.delete({ where: { id } }).catch(() => {});
  for (const id of created.vulnIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
  for (const id of created.deviceIds) await prisma.device.delete({ where: { id } }).catch(() => {});
  created.deviceIds = [];
  created.findingIds = [];
  created.vulnIds = [];
  created.taskIds = [];
});

describe('task-timeouts retry re-sign', () => {
  it('leaves the retry dispatchable (no phantom live attempt)', async () => {
    requireDb();
    const tag = uid();
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } as any });

    const dev: any = await prisma.device.create({
      data: {
        id: 'dev_retry_nonce_' + tag,
        tenantId: tenant.id,
        hostname: 'retry-nonce-' + tag,
        os: 'Linux',
        osVersion: '22.04',
        arch: 'x64',
        criticality: 2,
        group: 'default',
      } as any,
    });
    created.deviceIds.push(dev.id);

    const vuln: any = await prisma.vulnerability.create({
      data: { cveId: `CVE-2099-RETRYNONCE-${tag}`, cvss: 7.5, kev: false, description: 'retry nonce probe' } as any,
    });
    created.vulnIds.push(vuln.id);

    const finding: any = await prisma.finding.create({
      data: {
        tenantId: tenant.id,
        deviceId: dev.id,
        vulnerabilityId: vuln.id,
        status: 'in_progress',
        riskScore: 95,
        evidenceJson: JSON.stringify({ pkg: 'openssl', fixed: '3.0.2-0ubuntu1.15' }),
      } as any,
    });
    created.findingIds.push(finding.id);

    const action = 'pkg_update';
    const task: any = await prisma.remediationTask.create({
      data: {
        tenantId: tenant.id,
        deviceId: dev.id,
        findingId: finding.id,
        action,
        paramsJson: JSON.stringify({ pkg: 'openssl', targetVersion: '3.0.2-0ubuntu1.15' }),
        payloadHash: 'ph-' + tag,
        signature: 'sig-original-' + tag,
        status: 'dispatched',
      } as any,
    });
    created.taskIds.push(task.id);
    // Older than the action budget so the sweep selects it.
    await prisma.remediationTask.update({
      where: { id: task.id },
      data: { updatedAt: new Date(Date.now() - actionTimeoutMs(action) - 60_000) } as any,
    });

    const outcome = await sweepTimedOutTasks(Date.now());
    expect(outcome.timedOut).toBeGreaterThanOrEqual(1);

    // POSITIVE CONTROL: the row was swept and a retry exists.
    const failedRow: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
    expect(failedRow.status).toBe('failed');
    const retry: any = await prisma.remediationTask.findFirst({
      where: { deviceId: dev.id, action, status: 'scheduled' },
      orderBy: { createdAt: 'desc' },
    });
    expect(retry, 'the sweep created no retry - the assertion below would be vacuous').toBeTruthy();
    created.taskIds.push(retry.id);
    // The retry was re-signed, not left with the timed-out attempt's stamp.
    expect(String(retry.signature)).not.toBe(String(task.signature));

    // THE ASSERTION: the retry can be dispatched. With a phantom `ready`
    // commandNonce row this throws COMMAND_ATTEMPT_ACTIVE.
    const now = new Date();
    const reservation = await beginCommandAttempt(
      {
        taskId: retry.id,
        deviceId: dev.id,
        tenantId: tenant.id,
        action,
        dryRun: false,
        now,
        expiresAt: new Date(now.getTime() + 120_000),
      },
      {},
    );
    expect(reservation.taskId).toBe(retry.id);
    expect(String(reservation.nonce || '').length).toBeGreaterThan(0);
  }, 30_000);
});
