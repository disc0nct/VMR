import { afterAll, beforeAll, describe, it, expect } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { hashCommandNonce } from '../../lib/command-store.js';
import { signResultProofV2 } from '../../lib/result-proof.js';
import { computePkgPreflightHash } from '../../lib/result-proof.js';
import { redactDiagnosticStream } from '../../lib/diagnostic-redaction.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testToken, defaultTenantId } from '../../../tests/jwt-test-helper.js';
import { CANDIDATE_FACT_TTL_MS } from '../../lib/auto-verify.js';

const OPERATOR_SUB = 'candidate-operator';
let operatorToken = '';
beforeAll(async () => {
  const tenantId = await defaultTenantId();
  await ensureTestUser(OPERATOR_SUB, 'Operator', { tenantId });
  operatorToken = `Bearer ${await testToken({ sub: OPERATOR_SUB, role: 'Operator', tenantId })}`;
});
afterAll(async () => {
  await prisma.user.deleteMany({ where: { id: OPERATOR_SUB } }).catch(() => {});
});
const uid = () => Math.random().toString(36).slice(2, 8);
const fact = (pkg: string, over: Record<string, unknown> = {}) => ({
  source: 'apt-cache-policy', package: pkg, installed: '1.0', candidate: '1.0', status: 'ok',
  observedAt: new Date().toISOString(), ...over,
});

async function seed(pkg: string, action = 'pkg_update', status = 'dispatched', resultJson: any = null) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } } as any);
  const tag = uid();
  const dev: any = await prisma.device.create({
    data: { id: 'dev_cres_' + tag, tenantId: tenant.id, hostname: 'cres-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
  });
  const vuln: any = await prisma.vulnerability.create({
    data: { cveId: `CVE-2099-CRES-${tag}`, cvss: 8.0, fixedVersion: '2.0', description: 'candidate result fixture' } as any,
  });
  const finding: any = await prisma.finding.create({
    data: {
      tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 80,
      slaDue: new Date(Date.now() + 86_400_000),
      evidenceJson: JSON.stringify({ software: { name: pkg, version: '1.0', vendor: 'debian' } }),
    } as any,
  });
  const params = action === 'software_remove' ? { name: pkg } : { pkg, targetVersion: '2.0' };
  const task: any = await prisma.remediationTask.create({
    data: {
      tenantId: tenant.id, deviceId: dev.id, findingId: finding.id, action, targetPkg: pkg,
      paramsJson: JSON.stringify(params), payloadHash: 'sha256:test', status,
      resultJson: resultJson ? JSON.stringify(resultJson) : null,
    } as any,
  });
  return { dev, vuln, finding, task };
}

async function cleanup(deviceId: string, vulnId: string) {
  await prisma.commandResultReceipt.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.commandNonce.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.finding.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.remediationTask.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.software.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.scan.deleteMany({ where: { deviceId } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: vulnId } }).catch(() => {});
  await prisma.device.deleteMany({ where: { id: deviceId } }).catch(() => {});
}

describe('pkgPreflight result ingest', () => {
  it('ignores operator-claimed preflight on ingest; a genuine receipt still parks the task', async () => {
    await requireDb('remediation/result-candidate.test.ts');
    const cases: Array<{ key: string; action?: string; exitCode?: number; preflight: Record<string, unknown> | null; want: string }> = [
      { key: 'operator-below', preflight: {}, want: 'success' },
      { key: 'meets', preflight: { candidate: '2.0' }, want: 'success' },
      { key: 'newer', preflight: { candidate: '1.5' }, want: 'success' },
      { key: 'reboot', exitCode: 3010, preflight: {}, want: 'success' },
      { key: 'stale', preflight: { observedAt: new Date(Date.now() - CANDIDATE_FACT_TTL_MS - 60_000).toISOString() }, want: 'success' },
      { key: 'old-agent', preflight: null, want: 'success' },
      { key: 'other-action', action: 'software_remove', preflight: {}, want: 'success' },
    ];
    const seeded: Array<Awaited<ReturnType<typeof seed>>> = [];
    try {
      for (const c of cases) {
        const pkg = `${c.key}-${uid()}`;
        const fx = await seed(pkg, c.action);
        seeded.push(fx);
        const body: any = { exitCode: c.exitCode ?? 0, stdout: `Setting up ${pkg} (9.9)` };
        if (c.preflight) body.pkgPreflight = fact(pkg, c.preflight);
        const r = await request(app).post(`/api/v1/remediations/${fx.task.id}/result`).set('Authorization', operatorToken).send(body);
        expect(r.status, c.key).toBe(200);
        expect(r.body.task.status, c.key).toBe(c.want);
        if (c.key === 'reboot') expect(r.body.task.resultJson.rebootRequired).toBe(true);
        expect(r.body.task.resultJson.errorCode).toBeUndefined();
      }
    } finally {
      for (const fx of seeded) await cleanup(fx.dev.id, fx.vuln.id);
    }
  }, 60_000);

  it('resumes an unapplied receipt after a failed candidate transition', async () => {
    await requireDb('remediation/result-candidate.test.ts');
    const pkg = 'replay-' + uid();
    const fx = await seed(pkg);
    const nonce = 'nonce-candidate-replay-' + uid();
    const nonceHash = hashCommandNonce(nonce);
    const rawStdout = `Setting up ${pkg} (9.9) password=alpha`;
    const alteredStdout = `Setting up ${pkg} (9.9) password=beta`;
    const storedStdout = redactDiagnosticStream(rawStdout).text;
    const postHash = 'sha256:' + crypto.createHash('sha256').update(rawStdout).digest('hex');
    const params = JSON.parse(String(fx.task.paramsJson));
    const preHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex');
    const pkgPreflight = fact(pkg);
    const pkgPreflightHash = computePkgPreflightHash(pkgPreflight);
    const receiptResult = { exitCode: 0, stdout: storedStdout, preHash, postHash, pkgPreflight, pkgPreflightHash };
    const now = new Date();
    const keys = crypto.generateKeyPairSync('ed25519');
    const publicJwk = keys.publicKey.export({ format: 'jwk' });
    const publicKeyB64 = String(publicJwk.x);
    const privateDer = keys.privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer;
    const privateSeedB64 = privateDer.subarray(-32).toString('base64url');
    const fingerprint = crypto.createHash('sha256').update(Buffer.from(publicKeyB64, 'base64url')).digest('hex');
    const proof = signResultProofV2({
      taskId: fx.task.id, deviceId: fx.dev.id, tenantId: fx.task.tenantId, action: 'pkg_update', nonce,
      resultKind: 'execution', simulated: false, kernelState: null, exitCode: 0, rawExitCode: 0,
      rebootRequired: false, completedAt: now.toISOString(), pkgPreflightHash,
    }, nonce, privateSeedB64);
    const { verifyResultProof } = await import('../../lib/result-proof.js');
    expect(verifyResultProof(proof, {
      taskId: fx.task.id, deviceId: fx.dev.id, tenantId: fx.task.tenantId, action: 'pkg_update', nonce,
    }, publicKeyB64), 'positive control: the fixture proof must verify against its own public key').toBe(true);
    try {
      await prisma.deviceResultKey.create({
        data: { deviceId: fx.dev.id, keyId: 'replay-key', publicKeyB64, fingerprint, proofAlgorithm: 'Ed25519', proof: 'fixture' } as any,
      });
      await prisma.commandNonce.create({
        data: {
          taskId: fx.task.id, deviceId: fx.dev.id, tenantId: fx.task.tenantId, action: 'pkg_update',
          nonceHash, envelopeHash: '0'.repeat(64), envelopeJson: '{}', dryRun: false, attempt: 1,
          state: 'ready', claimToken: 'replay-fixture', issuedAt: now, expiresAt: new Date(Date.now() + 300_000),
        } as any,
      });
      const tamperedPreflight = await request(app).post(`/api/v1/remediations/${fx.task.id}/result`).set('Authorization', operatorToken).send({
        exitCode: 0, stdout: storedStdout, preHash, postHash, nonce,
        pkgPreflight: fact(pkg, { candidate: '2.0' }), resultProof: proof,
      });
      expect(tamperedPreflight.status).toBe(409);
      expect(tamperedPreflight.body.code).toBe('COMMAND_RESULT_CONFLICT');
      expect(await prisma.commandResultReceipt.count({ where: { nonceHash } })).toBe(0);
      expect((await prisma.remediationTask.findUnique({ where: { id: fx.task.id } }))?.status).toBe('dispatched');
      await prisma.commandNonce.update({ where: { nonceHash }, data: { state: 'consumed', consumedAt: now } as any });
      await prisma.commandResultReceipt.create({
        data: {
          nonceHash, taskId: fx.task.id, deviceId: fx.dev.id, tenantId: fx.task.tenantId, action: 'pkg_update',
          resultKind: 'execution', simulated: false, exitCode: 0, rawExitCode: 0, rebootRequired: false,
          preHash, postHash, attestation: 'device', signature: proof.signature, completedAt: proof.completedAt,
          resultKeyId: 'replay-key', resultPublicKeyB64: publicKeyB64,
          resultJson: JSON.stringify(receiptResult),
        } as any,
      });
      const body = {
        exitCode: 0, stdout: alteredStdout, preHash, postHash, nonce, pkgPreflight,
        resultProof: proof,
      };
      const invalidProof = await request(app).post(`/api/v1/remediations/${fx.task.id}/result`).set('Authorization', operatorToken).send({
        ...body, resultProof: { ...proof, signature: 'ed25519:' + 'A'.repeat(86) },
      });
      expect(invalidProof.status).toBe(409);
      expect(invalidProof.body.code).toBe('RESULT_REPLAY');
      expect((await prisma.remediationTask.findUnique({ where: { id: fx.task.id } }))?.status).toBe('dispatched');

      await prisma.commandResultReceipt.update({ where: { nonceHash }, data: { taskId: 'foreign-task' } as any });
      const foreignReceipt = await request(app).post(`/api/v1/remediations/${fx.task.id}/result`).set('Authorization', operatorToken).send(body);
      expect(foreignReceipt.status).toBe(409);
      expect(foreignReceipt.body.code).toBe('RESULT_REPLAY');
      await prisma.commandResultReceipt.update({ where: { nonceHash }, data: { taskId: fx.task.id } as any });

      // Rotate the device's active result key before replay. The receipt must
      // still verify with the public key that authenticated the original result.
      const rotated = crypto.generateKeyPairSync('ed25519');
      const rotatedPublic = String((rotated.publicKey.export({ format: 'jwk' }) as any).x);
      const rotatedFingerprint = crypto.createHash('sha256').update(Buffer.from(rotatedPublic, 'base64url')).digest('hex');
      await prisma.deviceResultKey.update({ where: { deviceId: fx.dev.id }, data: { keyId: 'rotated-key', publicKeyB64: rotatedPublic, fingerprint: rotatedFingerprint, rotatedAt: new Date() } as any });

      const recoveryBody = { ...body, stdout: storedStdout };
      const recovered = await request(app).post(`/api/v1/remediations/${fx.task.id}/result`).set('Authorization', operatorToken).send(recoveryBody);
      expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);
      expect(recovered.body.task.status).toBe('verify_failed');
      expect(recovered.body.task.resultJson.errorCode).toBe('CANDIDATE_BELOW_TARGET');
      expect(recovered.body.task.resultJson.stdout).toBe(storedStdout);
      expect(recovered.body.task.resultJson.stdout).not.toContain('beta');
      const finding: any = await prisma.finding.findUnique({ where: { id: fx.finding.id } });
      expect(finding.status).toBe('failed');

      // Positive control: once the transition is terminal, the same receipt is
      // still one-shot and cannot apply a second time.
      const replay = await request(app).post(`/api/v1/remediations/${fx.task.id}/result`).set('Authorization', operatorToken).send(recoveryBody);
      expect(replay.status).toBe(409);
      expect(replay.body.code).toBe('RESULT_REPLAY');
    } finally {
      await prisma.commandResultReceipt.deleteMany({ where: { nonceHash } }).catch(() => {});
      await prisma.commandNonce.deleteMany({ where: { nonceHash } }).catch(() => {});
      await cleanup(fx.dev.id, fx.vuln.id);
    }
  }, 60_000);

  it('rejects a non-object pkgPreflight without consuming the live task', async () => {
    await requireDb('remediation/result-candidate.test.ts');
    const pkg = 'malformed-' + uid();
    const fx = await seed(pkg);
    try {
      for (const pkgPreflight of ['not-an-object', [], null]) {
        const r = await request(app).post(`/api/v1/remediations/${fx.task.id}/result`).set('Authorization', operatorToken).send({ exitCode: 0, stdout: 'ok', pkgPreflight });
        expect(r.status).toBe(400);
        expect(r.body.code).toBe('VALIDATION');
        const after: any = await prisma.remediationTask.findUnique({ where: { id: fx.task.id } });
        expect(after.status).toBe('dispatched');
      }
    } finally {
      await cleanup(fx.dev.id, fx.vuln.id);
    }
  }, 60_000);
});

describe('manual verify uses the same structured candidate fact', () => {
  it('cannot be talked out of a below-target candidate by stdout prose', async () => {
    await requireDb('remediation/result-candidate.test.ts');
    const cases: Array<{ key: string; preflight: Record<string, unknown> | null; exitCode?: number; installed?: string; attested?: boolean; want: boolean }> = [
      { key: 'below', preflight: {}, want: false },
      { key: 'meets', preflight: { candidate: '2.0' }, want: true },
      { key: 'moved', preflight: {}, installed: '2.0', want: true },
      { key: 'reboot', preflight: {}, exitCode: 3010, want: true },
      { key: 'old-agent', preflight: null, want: true },
      { key: 'operator-claimed', preflight: {}, installed: '1.0', attested: false, want: false },
    ];
    const seeded: Array<Awaited<ReturnType<typeof seed>>> = [];
    try {
      for (const c of cases) {
        const pkg = `${c.key}-${uid()}`;
        const resultJson: any = { exitCode: c.exitCode ?? 0, stdout: `Setting up ${pkg} (9.9)` };
        if (c.preflight) {
          resultJson.pkgPreflight = fact(pkg, c.preflight);
          resultJson.pkgPreflightHash = computePkgPreflightHash(resultJson.pkgPreflight);
        }
        if (c.attested !== false) {
          resultJson.attestation = 'device';
          resultJson.attestationSig = 'ed25519:test';
          resultJson.resultProof = { version: 2, pkgPreflightHash: resultJson.pkgPreflightHash, signature: resultJson.attestationSig };
        }
        const fx = await seed(pkg, 'pkg_update', 'success', resultJson);
        seeded.push(fx);
        if (c.attested !== false) {
          await prisma.commandResultReceipt.create({
            data: {
              nonceHash: 'manual-candidate-' + uid(), taskId: fx.task.id, deviceId: fx.dev.id,
              tenantId: fx.task.tenantId, action: 'pkg_update', resultKind: 'execution', simulated: false,
              exitCode: Number(resultJson.exitCode), attestation: 'device', signature: resultJson.attestationSig,
              completedAt: new Date(), resultJson: JSON.stringify({ exitCode: Number(resultJson.exitCode), pkgPreflight: resultJson.pkgPreflight, pkgPreflightHash: resultJson.pkgPreflightHash }),
            } as any,
          });
        }
        if (c.installed) await prisma.software.create({ data: { deviceId: fx.dev.id, name: pkg, version: c.installed, vendor: 'debian' } as any });
        await prisma.scan.create({ data: { deviceId: fx.dev.id, status: 'completed', startedAt: new Date(), finishedAt: new Date(Date.now() + 1000) } } as any);
        const r = await request(app).post(`/api/v1/remediations/${fx.task.id}/verify`).set('Authorization', operatorToken).send({});
        expect(r.status, c.key).toBe(200);
        expect(r.body.verified, c.key).toBe(c.want);
        if (c.key === 'below') {
          expect(r.body.evidence.method).toBe('candidate-preflight');
          expect(r.body.evidence.candidateVerdict).toMatchObject({ blocks: true, reason: 'candidate-below-target' });
          expect(r.body.task.status).toBe('failed');
        }
        if (c.key === 'operator-claimed') {
          expect(r.body.evidence.method).not.toBe('candidate-preflight');
        }
        if (c.want) expect(r.body.task.status).toBe('verified');
      }
    } finally {
      for (const fx of seeded) await cleanup(fx.dev.id, fx.vuln.id);
    }
  }, 60_000);
});
