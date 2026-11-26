import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { prisma } from './prisma.js';
import { deleteSecret, getSecret, setSecret } from './vault.js';
import {
  readIntegrationValue,
  readIntegrationConfig,
  integrationProviderStatus,
  setIntegrationValues,
  integrationCredentialKey,
} from './integration-credentials.js';
import { requireDb } from '../../tests/require-db.js';

const JIRA_ENV_NAMES = ['JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT'] as const;
const ENV_NAMES = [...JIRA_ENV_NAMES, 'REDIS_URL'] as const;
const KEYS = [
  integrationCredentialKey('jira', 'url'),
  integrationCredentialKey('jira', 'email'),
  integrationCredentialKey('jira', 'apiToken'),
  integrationCredentialKey('jira', 'project'),
];
const saved: Record<string, string | undefined> = {};

async function cleanKeys(): Promise<void> {
  for (const key of KEYS) await deleteSecret(key).catch(() => {});
}

describe('integration credentials: vault first, environment fallback, no plaintext status', () => {
  beforeEach(async () => {
    await requireDb('lib/integration-credentials.test.ts');
    for (const name of ENV_NAMES) {
      saved[name] = process.env[name];
      delete process.env[name];
    }
    await cleanKeys();
  });

  afterEach(async () => {
    await cleanKeys();
    for (const name of ENV_NAMES) {
      if (saved[name] === undefined) delete process.env[name];
      else process.env[name] = saved[name] as string;
    }
  });

  it('uses environment values when no vault row exists and reports their source', async () => {
    process.env.JIRA_URL = 'https://jira.env.example';
    process.env.JIRA_EMAIL = 'env@example.test';
    process.env.JIRA_API_TOKEN = 'env-token';
    process.env.JIRA_PROJECT = 'OPS';

    const cfg = await readIntegrationConfig('jira');
    expect(cfg).toMatchObject({
      url: 'https://jira.env.example',
      email: 'env@example.test',
      apiToken: 'env-token',
      project: 'OPS',
    });

    const status = await integrationProviderStatus('jira');
    expect(status.configured).toBe(true);
    expect(status.fields.find((f) => f.name === 'apiToken')).toMatchObject({
      configured: true,
      source: 'environment',
      secret: true,
    });
    expect(status.fields.find((f) => f.name === 'apiToken')).not.toHaveProperty('value');
    expect(status.fields.find((f) => f.name === 'url')).toMatchObject({ source: 'environment' });
    expect(status.fields.find((f) => f.name === 'url')?.value).toBe('https://jira.env.example');
  });

  it('prefers a vault row over an environment value and authenticates the row', async () => {
    process.env.JIRA_API_TOKEN = 'stale-env-token';
    await setSecret(integrationCredentialKey('jira', 'apiToken'), 'vault-token');

    expect(await readIntegrationValue('jira', 'apiToken')).toBe('vault-token');
    const status = await integrationProviderStatus('jira');
    expect(status.fields.find((f) => f.name === 'apiToken')).toMatchObject({
      configured: true,
      source: 'vault',
      secret: true,
    });
    expect(status.fields.find((f) => f.name === 'apiToken')).not.toHaveProperty('value');
  });

  it('writes and clears one field with an audit event, never storing plaintext in the audit', async () => {
    await setIntegrationValues('jira', { apiToken: 'audited-secret' }, { actorId: null });
    expect(await getSecret(integrationCredentialKey('jira', 'apiToken'))).toBe('audited-secret');
    const setAudit = await prisma.auditEvent.findFirst({
      where: { action: 'integration.credential_set', targetType: 'integration', targetId: 'jira' },
      orderBy: { createdAt: 'desc' },
    });
    expect(setAudit).toBeTruthy();
    expect(setAudit?.actorId).toBeNull();
    expect(JSON.stringify(setAudit)).not.toContain('audited-secret');
    expect(JSON.stringify(setAudit)).not.toContain('apiToken":"audited');

    await setIntegrationValues('jira', { apiToken: '' }, { actorId: null });
    expect(await getSecret(integrationCredentialKey('jira', 'apiToken'))).toBeNull();
    expect(await prisma.auditEvent.count({
      where: { action: 'integration.credential_cleared', targetType: 'integration', targetId: 'jira' },
    })).toBe(1);
  });
});
