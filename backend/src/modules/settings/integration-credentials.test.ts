import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser, testToken } from '../../../tests/jwt-test-helper.js';
import { deleteSecret } from '../../lib/vault.js';
import { integrationCredentialKey } from '../../lib/integration-credentials.js';
import { loadVaultKeyRing } from '../../lib/secret-box.js';

const ADMIN = 'f14-settings-admin';
const OPERATOR = 'f14-settings-operator';
const JIRA_KEYS = [
  integrationCredentialKey('jira', 'url'),
  integrationCredentialKey('jira', 'email'),
  integrationCredentialKey('jira', 'apiToken'),
  integrationCredentialKey('jira', 'project'),
];
const savedEnv: Record<string, string | undefined> = {};
const ENV_NAMES = ['JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT', 'VAULT_KEYS', 'VAULT_ACTIVE_KEY_ID', 'REDIS_URL'] as const;

let tenantId = '';
let adminToken = '';
let operatorToken = '';

async function cleanJira(): Promise<void> {
  for (const key of JIRA_KEYS) await deleteSecret(key).catch(() => {});
}

beforeAll(async () => {
  await requireDb('settings/integration-credentials.test.ts');
  tenantId = await defaultTenantId();
  await ensureTestUser(ADMIN, 'SuperAdmin', { tenantId });
  await ensureTestUser(OPERATOR, 'Operator', { tenantId });
  adminToken = `Bearer ${testToken({ sub: ADMIN, role: 'SuperAdmin', tenantId, ver: 1 })}`;
  operatorToken = `Bearer ${testToken({ sub: OPERATOR, role: 'Operator', tenantId, ver: 1 })}`;
  for (const name of ENV_NAMES) savedEnv[name] = process.env[name];
  for (const name of ENV_NAMES) delete process.env[name];
});

afterEach(async () => {
  await cleanJira();
  for (const name of ENV_NAMES) {
    if (savedEnv[name] === undefined) delete process.env[name];
    else process.env[name] = savedEnv[name] as string;
  }
});

beforeEach(() => {
  // The shared test process may have REDIS_URL set while no Redis is listening;
  // the vault must be allowed to use its single-instance memory cache here.
  delete process.env.REDIS_URL;
});

describe('F-14 settings: encrypted integration credentials', () => {
  it('stores a credential, never returns plaintext, and audits the operator', async () => {
    const put = await request(app)
      .put('/api/v1/settings/integrations/jira')
      .set('Authorization', adminToken)
      .send({ values: { url: 'https://jira.example.net', email: 'vmr@example.net', apiToken: 'f14-secret-value' } });
    expect(put.status, JSON.stringify(put.body)).toBe(200);
    expect(put.body.ok).toBe(true);
    expect(JSON.stringify(put.body)).not.toContain('f14-secret-value');

    const row: any = await prisma.secretVault.findUnique({ where: { key: integrationCredentialKey('jira', 'apiToken') } });
    expect(row).toBeTruthy();
    expect(String(row.value)).not.toContain('f14-secret-value');

    const status = await request(app).get('/api/v1/settings/integrations').set('Authorization', adminToken);
    expect(status.status).toBe(200);
    const jira = status.body.providers.find((p: any) => p.id === 'jira');
    expect(jira.configured).toBe(true);
    const tokenField = jira.fields.find((f: any) => f.name === 'apiToken');
    expect(tokenField).toMatchObject({ configured: true, source: 'vault', secret: true });
    expect(tokenField).not.toHaveProperty('value');
    expect(JSON.stringify(status.body)).not.toContain('f14-secret-value');

    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: 'integration.credential_set', targetType: 'integration', targetId: 'jira' },
      orderBy: { createdAt: 'desc' },
    });
    expect(audit?.actorId).toBe(ADMIN);
    expect(JSON.stringify(audit)).not.toContain('f14-secret-value');
  });

  it('requires SuperAdmin to read integration status', async () => {
    const deniedRead = await request(app)
      .get('/api/v1/settings/integrations')
      .set('Authorization', operatorToken);
    expect(deniedRead.status).toBe(403);
  });

  it('refuses non-SuperAdmin writes and invalid endpoints', async () => {
    const denied = await request(app)
      .put('/api/v1/settings/integrations/jira')
      .set('Authorization', operatorToken)
      .send({ values: { apiToken: 'operator-must-not-set-this' } });
    expect(denied.status).toBe(403);

    const invalid = await request(app)
      .put('/api/v1/settings/integrations/jira')
      .set('Authorization', adminToken)
      .send({ values: { url: 'file:///etc/passwd' } });
    expect(invalid.status).toBe(400);
    expect(invalid.body.code).toBe('INVALID_VALUE');

    const partiallyInvalid = await request(app)
      .put('/api/v1/settings/integrations/jira')
      .set('Authorization', adminToken)
      .send({ values: { apiToken: 'must-not-persist', url: 'file:///etc/passwd' } });
    expect(partiallyInvalid.status).toBe(400);
    expect(await prisma.secretVault.findUnique({ where: { key: integrationCredentialKey('jira', 'apiToken') } })).toBeNull();

    const unknown = await request(app)
      .put('/api/v1/settings/integrations/no-such-provider')
      .set('Authorization', adminToken)
      .send({ values: { token: 'x' } });
    expect(unknown.status).toBe(404);

    // Zod's record preserves Object.prototype names as own keys; a provider
    // contract lookup that does not check own-property membership would seal and
    // audit an undeclared `integration:jira:constructor` row.
    for (const field of ['constructor', 'toString']) {
      const proto = await request(app)
        .put('/api/v1/settings/integrations/jira')
        .set('Authorization', adminToken)
        .send({ values: { [field]: 'must-not-persist' } });
      expect(proto.status, `${field}: ${JSON.stringify(proto.body)}`).toBe(400);
      expect(proto.body.code).toBe('UNKNOWN_FIELD');
      expect(await prisma.secretVault.findUnique({ where: { key: integrationCredentialKey('jira', field) } })).toBeNull();
    }
  });

  it('clears a field and restores the environment fallback for the next read', async () => {
    process.env.JIRA_API_TOKEN = 'environment-fallback-token';
    await request(app)
      .put('/api/v1/settings/integrations/jira')
      .set('Authorization', adminToken)
      .send({ values: { apiToken: 'vault-value' } })
      .expect(200);

    const before: any = await request(app).get('/api/v1/settings/integrations').set('Authorization', adminToken);
    expect(before.body.providers.find((p: any) => p.id === 'jira').fields.find((f: any) => f.name === 'apiToken').source).toBe('vault');

    await request(app)
      .put('/api/v1/settings/integrations/jira')
      .set('Authorization', adminToken)
      .send({ values: { apiToken: '' } })
      .expect(200);

    const after: any = await request(app).get('/api/v1/settings/integrations').set('Authorization', adminToken);
    const field = after.body.providers.find((p: any) => p.id === 'jira').fields.find((f: any) => f.name === 'apiToken');
    expect(field).toMatchObject({ configured: true, source: 'environment', secret: true });
    expect(field).not.toHaveProperty('value');
    expect(await prisma.secretVault.findUnique({ where: { key: integrationCredentialKey('jira', 'apiToken') } })).toBeNull();

    // A second clear of the same absent row is a no-op, not a second deletion
    // claim in the audit chain.
    const clearsBefore = await prisma.auditEvent.count({
      where: { action: 'integration.credential_cleared', targetType: 'integration', targetId: 'jira' },
    });
    expect(clearsBefore).toBeGreaterThan(0);
    await request(app)
      .put('/api/v1/settings/integrations/jira')
      .set('Authorization', adminToken)
      .send({ values: { apiToken: '' } })
      .expect(200);
    const clearsAfter = await prisma.auditEvent.count({
      where: { action: 'integration.credential_cleared', targetType: 'integration', targetId: 'jira' },
    });
    expect(clearsAfter).toBe(clearsBefore);
  });

  it('exposes a trusted SuperAdmin-only key-rotation route with an audit record', async () => {
    const denied = await request(app).post('/api/v1/settings/vault/rotate').set('Authorization', operatorToken).send({});
    expect(denied.status).toBe(403);

    // Seed at least one active row so an all-zero no-op cannot pass the
    // scanned/alreadyActive assertions below.
    await request(app)
      .put('/api/v1/settings/integrations/jira')
      .set('Authorization', adminToken)
      .send({ values: { apiToken: 'rotate-me' } })
      .expect(200);

    const ring = loadVaultKeyRing();
    const active = ring.keys.get(ring.activeKeyId);
    expect(active).toBeTruthy();
    process.env.VAULT_KEYS = `${ring.activeKeyId}:${Buffer.from(active!).toString('hex')}`;
    process.env.VAULT_ACTIVE_KEY_ID = ring.activeKeyId;

    const rotated = await request(app).post('/api/v1/settings/vault/rotate').set('Authorization', adminToken).send({});
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(200);
    expect(rotated.body.ok).toBe(true);
    expect(rotated.body.counts).toMatchObject({
      scanned: expect.any(Number),
      rewrapped: expect.any(Number),
      alreadyActive: expect.any(Number),
      conflicts: expect.any(Number),
      failed: expect.any(Number),
    });
    expect(rotated.body.counts.scanned).toBeGreaterThanOrEqual(1);
    expect(rotated.body.counts.alreadyActive).toBeGreaterThanOrEqual(1);
    expect(rotated.body.counts.failed).toBe(0);
    expect(rotated.body.counts.conflicts).toBe(0);
    expect(
      rotated.body.counts.rewrapped
      + rotated.body.counts.alreadyActive
      + rotated.body.counts.conflicts
      + rotated.body.counts.failed,
    ).toBe(rotated.body.counts.scanned);
    const audit: any = await prisma.auditEvent.findFirst({
      where: { action: 'vault.keys_rewrapped', targetType: 'vault', targetId: 'secret-vault' },
      orderBy: { createdAt: 'desc' },
    });
    expect(audit?.actorId).toBe(ADMIN);
  });

  it('refuses to report a clean rotation when a row could not be rewrapped', async () => {
    const ring = loadVaultKeyRing();
    const active = ring.keys.get(ring.activeKeyId);
    expect(active).toBeTruthy();
    process.env.VAULT_KEYS = `${ring.activeKeyId}:${Buffer.from(active!).toString('hex')}`;
    process.env.VAULT_ACTIVE_KEY_ID = ring.activeKeyId;

    const brokenKey = 'integration:jira:broken-rotation';
    await prisma.secretVault.create({ data: { key: brokenKey, value: 'not-a-vault-ciphertext' } });
    try {
      const rotated = await request(app).post('/api/v1/settings/vault/rotate').set('Authorization', adminToken).send({});
      expect(rotated.status, JSON.stringify(rotated.body)).toBe(409);
      expect(rotated.body.code).toBe('VAULT_ROTATION_INCOMPLETE');
      expect(rotated.body.counts.failed).toBeGreaterThanOrEqual(1);
      const audit: any = await prisma.auditEvent.findFirst({
        where: { action: 'vault.rotation_incomplete', targetType: 'vault', targetId: 'secret-vault' },
        orderBy: { createdAt: 'desc' },
      });
      expect(audit?.actorId).toBe(ADMIN);
    } finally {
      await prisma.secretVault.deleteMany({ where: { key: brokenKey } });
    }
  });
});
