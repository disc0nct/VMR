import { describe, it, expect } from 'vitest';
import { prisma } from './prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { autoVerifySuccessTasks, candidateVerdict, candidateTargetVersionFor, CANDIDATE_FACT_TTL_MS } from './auto-verify.js';
import { computePkgPreflightHash } from './result-proof.js';

const NOW_MS = Date.UTC(2026, 10, 25, 12, 0, 0);
const NOW = new Date(NOW_MS).toISOString();
const fact = (over: Record<string, unknown> = {}) => ({
  source: 'apt-cache-policy',
  package: 'openssl',
  installed: '1.0',
  candidate: '1.0',
  status: 'ok',
  observedAt: NOW,
  ...over,
});
const freshFact = (pkg: string, over: Record<string, unknown> = {}) => fact({ package: pkg, observedAt: new Date().toISOString(), ...over });

describe('candidate target resolution', () => {
  it('uses task target, then host evidence, then the vulnerability fallback', () => {
    const evidence = { fixed: '2.1', fixedVersion: '2.0' };
    const vulnerability = { fixedVersion: '1.9' };
    expect(candidateTargetVersionFor({ targetVersion: '3.0' }, evidence, vulnerability)).toBe('3.0');
    expect(candidateTargetVersionFor({ targetVersion: '  ' }, evidence, vulnerability)).toBe('2.1');
    expect(candidateTargetVersionFor({}, { fixedVersion: '2.0' }, vulnerability)).toBe('2.0');
    expect(candidateTargetVersionFor({}, {}, vulnerability)).toBe('1.9');
  });
});

describe('candidateVerdict (structured apt candidate policy)', () => {
  it('blocks only when the installed identity is the below-target candidate', () => {
    const blocked = candidateVerdict({
      pkgPreflight: fact(), targetVersion: '2.0', installedVersion: '1.0', targetPkg: 'openssl', now: NOW,
    });
    expect(blocked.blocks).toBe(true);
    expect(blocked.reason).toBe('candidate-below-target');
    expect(blocked.candidate).toBe('1.0');
    expect(blocked.target).toBe('2.0');

    // Positive control: the exact target is enough.
    expect(candidateVerdict({
      pkgPreflight: fact({ candidate: '2.0' }), targetVersion: '2.0', installedVersion: '1.0', targetPkg: 'openssl', now: NOW,
    }).blocks).toBe(false);
  });

  it('does not block when installed is older than the available candidate', () => {
    const verdict = candidateVerdict({
      pkgPreflight: fact({ candidate: '1.5' }), targetVersion: '2.0', installedVersion: '1.0', targetPkg: 'openssl', now: NOW,
    });
    expect(verdict.blocks).toBe(false);
    expect(verdict.reason).toBe('installed-below-candidate');
  });

  it('fails open for no fact, an unreadable fact, and a different package', () => {
    expect(candidateVerdict({ targetVersion: '2.0', now: NOW })).toMatchObject({ blocks: false, reason: 'no-fact' });
    expect(candidateVerdict({ pkgPreflight: [], targetVersion: '2.0', now: NOW })).toMatchObject({ blocks: false, reason: 'no-fact' });
    expect(candidateVerdict({ pkgPreflight: { candidate: '1.0' }, targetVersion: '2.0', now: NOW })).toMatchObject({ blocks: false, reason: 'invalid-fact' });
    expect(candidateVerdict({
      pkgPreflight: fact({ package: 'libssl3' }), targetVersion: '2.0', installedVersion: '1.0', targetPkg: 'openssl', now: NOW,
    })).toMatchObject({ blocks: false, reason: 'package-mismatch' });
  });

  it('ignores stale and future-dated facts', () => {
    const staleAt = new Date(Date.parse(NOW) - CANDIDATE_FACT_TTL_MS - 1).toISOString();
    expect(candidateVerdict({
      pkgPreflight: fact({ observedAt: staleAt }), targetVersion: '2.0', installedVersion: '1.0', targetPkg: 'openssl', now: NOW,
    })).toMatchObject({ blocks: false, reason: 'stale' });
    expect(candidateVerdict({
      pkgPreflight: fact({ observedAt: new Date(NOW_MS + 3_600_000).toISOString() }), targetVersion: '2.0', installedVersion: '1.0', targetPkg: 'openssl', now: NOW,
    })).toMatchObject({ blocks: false, reason: 'stale' });
  });

  it('requires the current installed identity to still match the fact', () => {
    expect(candidateVerdict({
      pkgPreflight: fact(), targetVersion: '2.0', installedVersion: '1.1', targetPkg: 'openssl', now: NOW,
    })).toMatchObject({ blocks: false, reason: 'installed-moved' });
  });

  it('exempts reboot-required results and reports unreachable probes without blocking', () => {
    expect(candidateVerdict({
      pkgPreflight: fact(), targetVersion: '2.0', installedVersion: '1.0', targetPkg: 'openssl', rebootRequired: true, now: NOW,
    })).toMatchObject({ blocks: false, reason: 'reboot-exempt' });
    expect(candidateVerdict({
      pkgPreflight: fact({ status: 'unreachable', candidate: '', detail: 'apt-cache failed' }),
      targetVersion: '2.0', installedVersion: '1.0', targetPkg: 'openssl', now: NOW,
    })).toMatchObject({ blocks: false, reason: 'candidate-unreachable' });
  });
});

describe('auto-verify candidate precedence and old-agent fallback', () => {
  it('lets the structured fact override prose in both directions, with positive controls', async () => {
    await requireDb('lib/auto-verify-candidate.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } } as any);
    const tag = Math.random().toString(36).slice(2, 8);
    const dev: any = await prisma.device.create({
      data: { id: 'dev_cand_' + tag, tenantId: tenant.id, hostname: 'cand-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    const vulnIds: string[] = [];
    const taskIds: string[] = [];
    const findingIds: string[] = [];
    try {
      const cases: Array<{ key: string; preflight: Record<string, unknown> | null; stdout: string; exitCode?: number; attested?: boolean; want: string }> = [
        { key: 'below', preflight: {}, stdout: `Setting up below-${tag} (9.9)`, want: 'verify_failed' },
        { key: 'meets', preflight: { candidate: '2.0' }, stdout: `meets-${tag} is already the newest version (1.0)`, want: 'success' },
        { key: 'newer', preflight: { candidate: '1.5' }, stdout: `Setting up newer-${tag} (9.9)`, want: 'verified' },
        { key: 'stale', preflight: { observedAt: new Date(Date.now() - CANDIDATE_FACT_TTL_MS - 60_000).toISOString() }, stdout: `Setting up stale-${tag} (9.9)`, want: 'verified' },
        { key: 'reboot', preflight: {}, stdout: `Setting up reboot-${tag} (9.9)`, exitCode: 3010, want: 'verified' },
        { key: 'old-noop', preflight: null, stdout: `old-noop-${tag} is already the newest version (1.0)`, want: 'verify_failed' },
        { key: 'old-proof', preflight: null, stdout: `Setting up old-proof-${tag} (9.9)`, want: 'verified' },
        { key: 'operator-below', preflight: {}, stdout: `Setting up operator-below-${tag} (9.9)`, attested: false, want: 'verified' },
      ];
      for (const c of cases) {
        const pkg = `${c.key}-${tag}`;
        const vuln: any = await prisma.vulnerability.create({
          data: { cveId: `CVE-2099-CAND-${tag}-${c.key}`, cvss: 8.0, fixedVersion: '2.0', description: 'candidate precedence fixture' } as any,
        });
        vulnIds.push(vuln.id);
        const finding: any = await prisma.finding.create({
          data: {
            tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 80,
            slaDue: new Date(Date.now() + 86_400_000),
            evidenceJson: JSON.stringify({ software: { name: pkg, version: '1.0', vendor: 'debian' } }),
          } as any,
        });
        findingIds.push(finding.id);
        const resultJson: any = { exitCode: c.exitCode ?? 0, stdout: c.stdout };
        if (c.preflight) {
          resultJson.pkgPreflight = freshFact(pkg, c.preflight);
          resultJson.pkgPreflightHash = computePkgPreflightHash(resultJson.pkgPreflight);
        }
        if (c.attested !== false) {
          resultJson.attestation = 'device';
          resultJson.attestationSig = 'ed25519:test';
          resultJson.resultProof = { version: 2, pkgPreflightHash: resultJson.pkgPreflightHash, signature: resultJson.attestationSig };
        }
        const task: any = await prisma.remediationTask.create({
          data: {
            tenantId: tenant.id, deviceId: dev.id, findingId: finding.id, action: 'pkg_update',
            paramsJson: JSON.stringify({ pkg, targetVersion: '2.0' }), payloadHash: 'sha256:test', status: 'success',
            resultJson: JSON.stringify(resultJson),
          } as any,
        });
        taskIds.push(task.id);
        if (c.attested !== false) {
          await prisma.commandResultReceipt.create({
            data: {
              nonceHash: 'auto-candidate-' + Math.random().toString(36).slice(2, 12), taskId: task.id, deviceId: dev.id,
              tenantId: tenant.id, action: 'pkg_update', resultKind: 'execution', simulated: false,
              exitCode: Number(resultJson.exitCode), attestation: 'device', signature: resultJson.attestationSig,
              completedAt: new Date(), resultJson: JSON.stringify({ exitCode: Number(resultJson.exitCode), pkgPreflight: resultJson.pkgPreflight, pkgPreflightHash: resultJson.pkgPreflightHash }),
            } as any,
          });
        }
      }

      await autoVerifySuccessTasks(dev.id);

      for (let i = 0; i < cases.length; i++) {
        const c = cases[i];
        const task: any = await prisma.remediationTask.findUnique({ where: { id: taskIds[i] } });
        const rj = typeof task.resultJson === 'string' ? JSON.parse(task.resultJson) : task.resultJson;
        expect(task.status, `${c.key} task status`).toBe(c.want);
        if (c.key === 'below') {
          expect(rj.errorCode).toBe('CANDIDATE_BELOW_TARGET');
          expect(rj.verifyFailed).toMatchObject({ reason: 'candidate-below-target', candidate: '1.0', target: '2.0', installed: '1.0' });
          const finding: any = await prisma.finding.findUnique({ where: { id: findingIds[i] } });
          expect(finding.status).toBe('failed');
          const audits: any[] = await prisma.auditEvent.findMany({ where: { targetId: taskIds[i], action: 'remediation.verify_failed' } });
          expect(audits.length).toBeGreaterThan(0);
          const findingAudits: any[] = await prisma.auditEvent.findMany({ where: { targetId: findingIds[i], action: 'finding.auto_failed' } });
          expect(findingAudits.length).toBeGreaterThan(0);
        }
        if (c.key === 'meets') {
          expect(rj.verificationAttempts).toBe(1);
          expect(rj.verifyFailed).toBeUndefined();
        }
        if (c.key === 'operator-below') expect(rj.errorCode).toBeUndefined();
        if (c.key === 'old-noop') expect(rj.verifyFailed?.reason).toBe('no-op-update');
        if (c.key === 'old-proof' || c.key === 'newer' || c.key === 'stale' || c.key === 'reboot') expect(rj.verified).toBe(true);
      }
    } finally {
      await prisma.commandResultReceipt.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.finding.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: dev.id } }).catch(() => {});
      for (const id of vulnIds) await prisma.vulnerability.delete({ where: { id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
    }
  }, 60_000);

  it('does not fail a finding belonging to another device', async () => {
    await requireDb('lib/auto-verify-candidate.test.ts');
    let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } } as any);
    const tag = Math.random().toString(36).slice(2, 8);
    const makeDevice = (suffix: string) => prisma.device.create({
      data: { id: `dev_cand_scope_${suffix}_${tag}`, tenantId: tenant.id, hostname: `scope-${suffix}-${tag}`, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    const own: any = await makeDevice('own');
    const foreign: any = await makeDevice('foreign');
    const vuln: any = await prisma.vulnerability.create({
      data: { cveId: `CVE-2099-CAND-SCOPE-${tag}`, cvss: 8.0, fixedVersion: '2.0', description: 'candidate device scope fixture' } as any,
    });
    try {
      const pkg = 'scope-' + tag;
      const makeFinding = (deviceId: string) => prisma.finding.create({
        data: {
          tenantId: tenant.id, deviceId, vulnerabilityId: vuln.id, status: 'open', riskScore: 80,
          slaDue: new Date(Date.now() + 86_400_000),
          evidenceJson: JSON.stringify({ software: { name: pkg, version: '1.0', vendor: 'debian' } }),
        } as any,
      });
      const ownFinding: any = await makeFinding(own.id);
      const foreignFinding: any = await makeFinding(foreign.id);
      const makeTask = async (deviceId: string, findingId: string) => {
        const pkgPreflight = freshFact(pkg);
        const resultJson = { exitCode: 0, stdout: `Setting up ${pkg} (9.9)`, pkgPreflight, pkgPreflightHash: computePkgPreflightHash(pkgPreflight), attestation: 'device', attestationSig: 'ed25519:test', resultProof: { version: 2, pkgPreflightHash: computePkgPreflightHash(pkgPreflight), signature: 'ed25519:test' } };
        const task: any = await prisma.remediationTask.create({
          data: {
            tenantId: tenant.id, deviceId, findingId, action: 'pkg_update',
            paramsJson: JSON.stringify({ pkg, targetVersion: '2.0' }), payloadHash: 'sha256:test', status: 'success',
            resultJson: JSON.stringify(resultJson),
          } as any,
        });
        await prisma.commandResultReceipt.create({
          data: {
            nonceHash: 'auto-scope-' + Math.random().toString(36).slice(2, 12), taskId: task.id, deviceId,
            tenantId: tenant.id, action: 'pkg_update', resultKind: 'execution', simulated: false,
            exitCode: 0, attestation: 'device', signature: resultJson.attestationSig, completedAt: new Date(),
            resultJson: JSON.stringify({ exitCode: 0, pkgPreflight: resultJson.pkgPreflight, pkgPreflightHash: resultJson.pkgPreflightHash }),
          } as any,
        });
        return task;
      };
      await makeTask(own.id, ownFinding.id);
      const drifted: any = await makeTask(own.id, foreignFinding.id);

      await autoVerifySuccessTasks(own.id);

      const ownAfter: any = await prisma.finding.findUnique({ where: { id: ownFinding.id } });
      const foreignAfter: any = await prisma.finding.findUnique({ where: { id: foreignFinding.id } });
      expect(ownAfter.status).toBe('failed');
      expect(foreignAfter.status).toBe('open');
      const ownAudits: any[] = await prisma.auditEvent.findMany({ where: { targetId: ownFinding.id, action: 'finding.auto_failed' } });
      const foreignAudits: any[] = await prisma.auditEvent.findMany({ where: { targetId: foreignFinding.id, action: 'finding.auto_failed' } });
      expect(ownAudits.length).toBeGreaterThan(0);
      expect(foreignAudits.length).toBe(0);
      const driftedAfter: any = await prisma.remediationTask.findUnique({ where: { id: drifted.id } });
      expect(driftedAfter.status).toBe('verify_failed');
    } finally {
      await prisma.commandResultReceipt.deleteMany({ where: { deviceId: { in: [own.id, foreign.id] } } }).catch(() => {});
      await prisma.finding.deleteMany({ where: { deviceId: { in: [own.id, foreign.id] } } }).catch(() => {});
      await prisma.remediationTask.deleteMany({ where: { deviceId: own.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: { in: [own.id, foreign.id] } } }).catch(() => {});
    }
  }, 60_000);
});
