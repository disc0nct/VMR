import { describe, it, expect } from 'vitest';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { CANDIDATE_FACT_TTL_MS, hasAuthenticatedCandidateFact } from '../../lib/auto-verify.js';
import { computePkgPreflightHash } from '../../lib/result-proof.js';
import { checkCandidateAvailable, dispatchTaskCore, previewDispatchGates } from './routes.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const preflight = (over: Record<string, unknown> = {}) => ({
  source: 'apt-cache-policy', package: 'cand-pkg', installed: '1.0', candidate: '1.0', status: 'ok',
  observedAt: new Date().toISOString(), ...over,
});
const attestedResult = (over: Record<string, unknown> = {}) => {
  const value: Record<string, any> = {
    exitCode: 0, stdout: 'already newest', pkgPreflight: preflight(),
    attestation: 'device', attestationSig: 'ed25519:test', ...over,
  };
  const pkgPreflightHash = computePkgPreflightHash(value.pkgPreflight);
  return {
    ...value,
    pkgPreflightHash,
    resultProof: {
      version: 2,
      pkgPreflightHash,
      signature: value.attestationSig,
      ...(value.resultProof || {}),
    },
  };
};

function receiptProjection(result: any) {
  return {
    exitCode: Number(result?.exitCode ?? 0),
    ...(result?.pkgPreflight && typeof result.pkgPreflight === 'object' ? { pkgPreflight: result.pkgPreflight, pkgPreflightHash: computePkgPreflightHash(result.pkgPreflight) } : {}),
  };
}

async function addReceipt(task: any, over: Record<string, unknown> = {}) {
  const taskResult = typeof task.resultJson === 'string' ? JSON.parse(task.resultJson) : (task.resultJson || {});
  return prisma.commandResultReceipt.create({
    data: {
      nonceHash: 'candidate-receipt-' + uid(), taskId: task.id, deviceId: task.deviceId,
      tenantId: task.tenantId, action: 'pkg_update', resultKind: 'execution', simulated: false,
      exitCode: 0, attestation: 'device', signature: 'ed25519:test', completedAt: new Date(),
      resultJson: JSON.stringify(receiptProjection(taskResult)),
      ...over,
    } as any,
  });
}

async function setPriorFact(prior: any, receipt: any, result: any, taskOverrides: Record<string, unknown> = {}) {
  await prisma.commandResultReceipt.update({
    where: { id: receipt.id },
    data: { exitCode: Number(result.exitCode ?? 0), resultJson: JSON.stringify(receiptProjection(result)) } as any,
  });
  await prisma.remediationTask.update({
    where: { id: prior.id },
    data: { resultJson: JSON.stringify(result), ...taskOverrides } as any,
  });
}

async function fixture() {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } } as any);
  const tag = uid();
  const dev: any = await prisma.device.create({
    data: { id: 'dev_cgate_' + tag, tenantId: tenant.id, hostname: 'cgate-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  await prisma.software.create({ data: { deviceId: dev.id, name: 'cand-pkg', version: '1.0', vendor: 'debian' } as any });
  const prior: any = await prisma.remediationTask.create({
    data: {
      tenantId: tenant.id, deviceId: dev.id, action: 'pkg_update', targetPkg: 'cand-pkg',
      paramsJson: JSON.stringify({ pkg: 'cand-pkg', targetVersion: '2.0' }), payloadHash: 'sha256:prior',
      status: 'verify_failed', resultJson: JSON.stringify(attestedResult()),
    } as any,
  });
  const receipt: any = await addReceipt(prior);
  const task: any = await prisma.remediationTask.create({
    data: {
      tenantId: tenant.id, deviceId: dev.id, action: 'pkg_update', targetPkg: 'cand-pkg',
      paramsJson: JSON.stringify({ pkg: 'cand-pkg', targetVersion: '2.0' }), payloadHash: 'sha256:next', status: 'scheduled',
    } as any,
  });
  return { dev, prior, receipt, task };
}

async function cleanup(deviceId: string) {
  await prisma.commandResultReceipt.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.remediationTask.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.software.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.scan.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
}

describe('candidate dispatch gate', () => {
  it('uses the latest same-device/same-package fact with TTL and installed-identity guards', async () => {
    await requireDb('remediation/candidate-gate.test.ts');
    const { dev, prior, receipt, task } = await fixture();
    try {
      expect(await hasAuthenticatedCandidateFact(prior, JSON.parse(String(prior.resultJson))), 'positive control: fixture receipt authenticates its exact fact').toBe(true);
      const blocked = await checkCandidateAvailable(task);
      expect(blocked).toMatchObject({ ok: false, code: 'CANDIDATE_BELOW_TARGET', candidate: '1.0', installed: '1.0', targetVersion: '2.0', sourceTaskId: prior.id });
      expect(blocked.fixPath).toMatch(/apt-get update|repositor/i);

      await setPriorFact(prior, receipt, attestedResult({ pkgPreflight: preflight({ candidate: '2.0' }) }));
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      await setPriorFact(prior, receipt, attestedResult({ pkgPreflight: preflight({ candidate: '1.5' }) }));
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      await setPriorFact(prior, receipt, attestedResult({ pkgPreflight: preflight({ observedAt: new Date(Date.now() - CANDIDATE_FACT_TTL_MS - 60_000).toISOString() }) }));
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      await setPriorFact(prior, receipt, attestedResult());
      await prisma.software.updateMany({ where: { deviceId: dev.id, name: 'cand-pkg' }, data: { version: '1.1' } });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      await prisma.software.deleteMany({ where: { deviceId: dev.id, name: 'cand-pkg' } });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);
      await prisma.software.create({ data: { deviceId: dev.id, name: 'cand-pkg', version: '1.0', vendor: 'debian' } } as any);

      await setPriorFact(prior, receipt, attestedResult({ exitCode: 3010 }));
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      await setPriorFact(prior, receipt, { exitCode: 0, stdout: 'old agent' });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      await prisma.remediationTask.update({ where: { id: prior.id }, data: { targetPkg: 'another-pkg', resultJson: JSON.stringify(attestedResult()) } as any });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);
    } finally {
      await cleanup(dev.id);
    }
  }, 60_000);

  it('lets the newest same-device result win and ignores a foreign device', async () => {
    await requireDb('remediation/candidate-gate.test.ts');
    const { dev, prior, task } = await fixture();
    let foreignDeviceId = '';
    try {
      await prisma.remediationTask.update({ where: { id: prior.id }, data: { updatedAt: new Date(Date.now() - 120_000) } as any });
      const newer: any = await prisma.remediationTask.create({
        data: {
          tenantId: task.tenantId, deviceId: dev.id, action: 'pkg_update', targetPkg: 'cand-pkg',
          paramsJson: JSON.stringify({ pkg: 'cand-pkg', targetVersion: '2.0' }), payloadHash: 'sha256:newer',
          status: 'verify_failed', resultJson: JSON.stringify(attestedResult({ pkgPreflight: preflight({ candidate: '2.0' }) })),
          updatedAt: new Date(),
        } as any,
      });
      await addReceipt(newer);
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      const foreign: any = await prisma.device.create({
        data: { id: 'dev_cgate_foreign_' + uid(), tenantId: task.tenantId, hostname: 'foreign-' + uid(), os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
      });
      foreignDeviceId = foreign.id;
      await prisma.software.create({ data: { deviceId: foreign.id, name: 'cand-pkg', version: '1.0', vendor: 'debian' } } as any);
      await prisma.remediationTask.create({
        data: {
          tenantId: task.tenantId, deviceId: foreign.id, action: 'pkg_update', targetPkg: 'cand-pkg',
          paramsJson: JSON.stringify({ pkg: 'cand-pkg', targetVersion: '2.0' }), payloadHash: 'sha256:foreign',
          status: 'verify_failed', resultJson: JSON.stringify(attestedResult()),
          updatedAt: new Date(Date.now() + 1000),
        } as any,
      });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      await prisma.remediationTask.delete({ where: { id: newer.id } });
      expect((await checkCandidateAvailable(task)).ok).toBe(false);
    } finally {
      await cleanup(dev.id);
      if (foreignDeviceId) await cleanup(foreignDeviceId);
    }
  }, 60_000);

  it('does not let a newer unauthenticated result mask an older genuine candidate block', async () => {
    await requireDb('remediation/candidate-gate.test.ts');
    const { dev, task } = await fixture();
    try {
      await prisma.remediationTask.create({
        data: {
          tenantId: task.tenantId, deviceId: dev.id, action: 'pkg_update', targetPkg: 'cand-pkg',
          paramsJson: JSON.stringify({ pkg: 'cand-pkg', targetVersion: '2.0' }), payloadHash: 'sha256:operator-newer',
          status: 'failed', resultJson: JSON.stringify({ exitCode: 1, stdout: 'operator result' }),
          updatedAt: new Date(Date.now() + 60_000),
        } as any,
      });
      const blocked = await checkCandidateAvailable(task);
      expect(blocked.ok).toBe(false);
      expect(blocked.code).toBe('CANDIDATE_BELOW_TARGET');
    } finally {
      await cleanup(dev.id);
    }
  }, 60_000);

  it('rejects copied proof metadata that disagrees with the authenticated receipt', async () => {
    await requireDb('remediation/candidate-gate.test.ts');
    const { dev, prior, task } = await fixture();
    try {
      const genuine = JSON.parse(String(prior.resultJson));
      expect(await hasAuthenticatedCandidateFact(prior, genuine), 'positive control: the unmodified receipt-backed fact is genuine').toBe(true);

      for (const mutate of [
        (value: any) => { value.resultProof.signature = 'ed25519:different'; },
        (value: any) => { value.resultProof.pkgPreflightHash = '0'.repeat(64); },
        (value: any) => { value.attestationSig = 'ed25519:different'; },
      ]) {
        const altered = structuredClone(genuine);
        mutate(altered);
        await prisma.remediationTask.update({ where: { id: prior.id }, data: { resultJson: JSON.stringify(altered) } as any });
        expect(await hasAuthenticatedCandidateFact(prior, altered), 'copied proof metadata must match the receipt signature and digest').toBe(false);
        expect((await checkCandidateAvailable(task)).ok).toBe(true);
      }
    } finally {
      await cleanup(dev.id);
    }
  }, 60_000);

  it('ignores operator-claimed, dry-run and simulated facts, and retires a fact after newer inventory', async () => {
    await requireDb('remediation/candidate-gate.test.ts');
    const { dev, prior, receipt, task } = await fixture();
    try {
      // Positive control first: the genuine device fact blocks.
      expect((await checkCandidateAvailable(task)).ok).toBe(false);

      // A receipt for the same task is not enough: the fact must match the
      // exact preflight projection stored by the authenticated result path.
      await prisma.commandResultReceipt.update({
        where: { id: receipt.id },
        data: { resultJson: JSON.stringify({ exitCode: 0, pkgPreflight: preflight({ candidate: '2.0' }) }) } as any,
      });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);
      await setPriorFact(prior, receipt, attestedResult());
      expect((await checkCandidateAvailable(task)).ok).toBe(false);

      // A write-role result with no device attestation is not a host fact.
      await prisma.remediationTask.update({ where: { id: prior.id }, data: { resultJson: JSON.stringify({ exitCode: 0, pkgPreflight: preflight() }) } as any });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      // A dry run cannot speak for the host's repositories.
      await setPriorFact(prior, receipt, attestedResult(), { dryRun: true });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      // A simulated receipt is not device evidence either.
      await prisma.remediationTask.update({ where: { id: prior.id }, data: { dryRun: false } as any });
      await prisma.commandResultReceipt.update({ where: { id: receipt.id }, data: { simulated: true } as any });
      expect((await checkCandidateAvailable(task)).ok).toBe(true);

      // Restore genuine evidence. A heartbeat is contact, not inventory: it
      // must not retire the repository fact by itself.
      await prisma.commandResultReceipt.update({ where: { id: receipt.id }, data: { simulated: false } as any });
      expect((await checkCandidateAvailable(task)).ok).toBe(false);
      await prisma.device.update({ where: { id: dev.id }, data: { lastSeen: new Date(Date.now() + 60_000) } as any });
      expect((await checkCandidateAvailable(task)).ok).toBe(false);

      // After apt metadata/repositories are repaired, a completed inventory
      // scan retires the old fact without waiting for the six-hour TTL.
      await prisma.scan.create({
        data: { deviceId: dev.id, status: 'completed', startedAt: new Date(), finishedAt: new Date(Date.now() + 60_000) },
      });
      const refreshed = await checkCandidateAvailable(task);
      expect(refreshed.ok).toBe(true);
      expect(refreshed.verdict?.reason).toBe('inventory-newer-than-fact');
    } finally {
      await cleanup(dev.id);
    }
  }, 60_000);

  it('blocks dispatch even with force and exposes the same advisory preview', async () => {
    await requireDb('remediation/candidate-gate.test.ts');
    const { dev, task } = await fixture();
    try {
      const preview = await previewDispatchGates(task);
      expect(preview.candidate).toMatchObject({ ok: false, reason: 'candidate-below-target' });

      let statusCode = 0;
      let body: any = null;
      const res: any = {
        status(code: number) { statusCode = code; return this; },
        json(value: any) { body = value; return this; },
      };
      await dispatchTaskCore({
        params: { id: task.id }, body: { windowId: 'immediate', force: true },
        user: { role: 'SuperAdmin', tenantId: 't_default' }, headers: {},
      }, res);
      expect(statusCode).toBe(409);
      expect(body.code).toBe('CANDIDATE_BELOW_TARGET');
      expect(body.fixPath).toMatch(/apt-get update|repositor/i);
      const after: any = await prisma.remediationTask.findUnique({ where: { id: task.id } });
      expect(after.status).toBe('scheduled');
    } finally {
      await cleanup(dev.id);
    }
  }, 60_000);
});
