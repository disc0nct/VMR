import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { ensureAuditCheckpointKeyring } from '../../lib/pki.js';

const ADMIN = 'cp-route-admin';
const OPERATOR = 'cp-route-operator';
let trustDir = '';
let priorCaDir: string | undefined;
let adminToken = '';
let operatorToken = '';

beforeAll(async () => {
  await requireDb('modules/audit/checkpoints.test.ts');
  const tenantId = await defaultTenantId();
  await ensureTestUser(ADMIN, 'SuperAdmin', { tenantId });
  await ensureTestUser(OPERATOR, 'Operator', { tenantId });
  adminToken = `Bearer ${testToken({ sub: ADMIN, role: 'SuperAdmin', tenantId, ver: 1 })}`;
  operatorToken = `Bearer ${testToken({ sub: OPERATOR, role: 'Operator', tenantId, ver: 1 })}`;
  trustDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-checkpoint-route-'));
  priorCaDir = process.env.VMR_CA_DIR;
  process.env.VMR_CA_DIR = trustDir;
  ensureAuditCheckpointKeyring(trustDir);
});

afterEach(async () => {
  await prisma.auditCheckpoint.deleteMany({}).catch(() => {});
});

afterAll(() => {
  if (priorCaDir === undefined) delete process.env.VMR_CA_DIR;
  else process.env.VMR_CA_DIR = priorCaDir;
  try { fs.rmSync(trustDir, { recursive: true, force: true }); } catch { /* temp will do */ }
});

describe('audit checkpoint routes', () => {
  it('requires SuperAdmin to run a pass and exposes metadata without tail bodies', async () => {
    const denied = await request(app).post('/api/v1/audit/checkpoints/run').set('Authorization', operatorToken).send({});
    expect(denied.status).toBe(403);

    const run = await request(app).post('/api/v1/audit/checkpoints/run?graceMs=0').set('Authorization', adminToken).send({});
    expect(run.status, JSON.stringify(run.body)).toBe(200);
    expect(run.body.ok).toBe(true);
    expect(run.body.created).toBeGreaterThanOrEqual(1);

    const list = await request(app).get('/api/v1/audit/checkpoints').set('Authorization', adminToken);
    expect(list.status).toBe(200);
    expect(list.body.keyringConfigured).toBe(true);
    expect(list.body.sealedPrefixContentVerified).toBe(false);
    expect(Array.isArray(list.body.checkpoints)).toBe(true);
    expect(list.body.checkpoints.length).toBeGreaterThanOrEqual(1);

    const verify = await request(app).get('/api/v1/audit/checkpoints/verify').set('Authorization', operatorToken);
    expect(verify.status).toBe(200);
    expect(verify.body.checkpointValid, JSON.stringify(verify.body.failures)).toBe(true);
    expect(verify.body.sealedPrefixContentVerified).toBe(false);
    expect(typeof verify.body.tailEvents).toBe('number');
  }, 30000);
});
