import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { appendAudit } from '../modules/audit/routes.js';
import {
  auditCheckpointKeyFingerprint,
  ensureAuditCheckpointKeyring,
  verifyAuditCheckpointBytes,
} from '../lib/pki.js';
import {
  auditCheckpointReader,
  latestAuditCheckpoint,
} from '../lib/audit-checkpoint-store.js';
import { verifyAuditCheckpoints } from '../lib/audit-checkpoint-verify.js';
import {
  resetAuditCheckpointForTests,
  runAuditCheckpointPass,
} from './audit-checkpoint.js';

let trustDir = '';
let priorCaDir: string | undefined;
let priorVitest: string | undefined;

beforeAll(async () => {
  await requireDb('worker/audit-checkpoint.test.ts');
  trustDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-checkpoint-keys-'));
  priorCaDir = process.env.VMR_CA_DIR;
  priorVitest = process.env.VITEST;
  process.env.VMR_CA_DIR = trustDir;
  process.env.VITEST = 'true';
  ensureAuditCheckpointKeyring(trustDir);
});

afterEach(async () => {
  resetAuditCheckpointForTests();
  await prisma.auditCheckpoint.deleteMany({}).catch(() => {});
});

afterAll(() => {
  if (priorCaDir === undefined) delete process.env.VMR_CA_DIR;
  else process.env.VMR_CA_DIR = priorCaDir;
  if (priorVitest === undefined) delete process.env.VITEST;
  else process.env.VITEST = priorVitest;
  try { fs.rmSync(trustDir, { recursive: true, force: true }); } catch { /* temp will do */ }
});

describe('audit checkpoint worker', () => {
  it('signs one bounded window and the verifier accepts the persisted prefix', async () => {
    await appendAudit({ action: 'checkpoint-test.first', targetType: 'test', targetId: 'one' });
    await appendAudit({ action: 'checkpoint-test.second', targetType: 'test', targetId: 'two' });

    const outcome = await runAuditCheckpointPass(new Date(Date.now() + 60_000), {
      graceMs: 0,
      maxPerPass: 1,
    });
    expect(outcome.ran).toBe(true);
    expect(outcome.created).toBe(1);
    expect(outcome.lastSeq).toBe(1);

    const latest = await latestAuditCheckpoint();
    expect(latest).not.toBeNull();
    expect(latest!.seq).toBe(1);
    expect(latest!.signature).toMatch(/^ed25519:/);

    const verification = await verifyAuditCheckpoints(
      auditCheckpointReader(),
      (input) => verifyAuditCheckpointBytes(input.bytes, input.signature, input.keyId, input.keyFingerprint),
    );
    expect(verification.checkpointValid).toBe(true);
    expect(verification.sealedPrefixContentVerified).toBe(false);
    expect(verification.limitations).toEqual([
      expect.objectContaining({ code: 'SEALED_PREFIX_CONTENT_NOT_VERIFIED' }),
    ]);
    expect(verification.attestedEvents).toBeGreaterThanOrEqual(1);
  }, 30000);

  it('refuses to extend history when the newest checkpoint key is gone', async () => {
    await appendAudit({ action: 'checkpoint-test.mismatch', targetType: 'test', targetId: 'replace' });
    const first = await runAuditCheckpointPass(new Date(Date.now() + 60_000), { graceMs: 0, maxPerPass: 1 });
    expect(first.ran).toBe(true);
    expect(first.created).toBe(1);

    const file = path.join(trustDir, 'audit-checkpoint.ed25519.json');
    const original = fs.readFileSync(file, 'utf8');
    try {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      const pub = publicKey.export({ format: 'jwk' }) as any;
      const priv = privateKey.export({ format: 'jwk' }) as any;
      const keyId = 'acp-replaced-test';
      const publicKeyB64 = String(pub.x);
      fs.writeFileSync(file, JSON.stringify({
        version: 1,
        activeKeyId: keyId,
        keys: [{
          version: 1,
          keyId,
          publicKeyB64,
          privateKeyB64: String(priv.d),
          keyFingerprint: auditCheckpointKeyFingerprint(publicKeyB64),
          status: 'active',
          retiredAt: null,
        }],
      }, null, 2) + '\n', { mode: 0o600 });

      const outcome = await runAuditCheckpointPass(new Date(Date.now() + 60_000), { graceMs: 0 });
      expect(outcome.ran).toBe(false);
      expect(outcome.declined).toBe('keyring-mismatch');
      expect((await latestAuditCheckpoint())?.seq).toBe(first.lastSeq);
    } finally {
      fs.writeFileSync(file, original, { mode: 0o600 });
    }
  }, 30000);

  it('declines without a keyring instead of minting one', async () => {
    const missing = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-checkpoint-missing-'));
    const saved = process.env.VMR_CA_DIR;
    process.env.VMR_CA_DIR = missing;
    try {
      const outcome = await runAuditCheckpointPass(new Date(Date.now() + 60_000), { graceMs: 0 });
      expect(outcome.ran).toBe(false);
      expect(outcome.declined).toBe('keyring-unavailable');
      expect(fs.existsSync(path.join(missing, 'audit-checkpoint.ed25519.json'))).toBe(false);
    } finally {
      process.env.VMR_CA_DIR = saved;
      fs.rmSync(missing, { recursive: true, force: true });
    }
  }, 30000);
});
