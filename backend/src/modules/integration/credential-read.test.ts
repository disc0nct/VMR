import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { requireDb } from '../../../tests/require-db.js';
import { __setPinnedTransportForTests } from '../../lib/public-destination.js';
import { deleteSecret, setSecret } from '../../lib/vault.js';
import { integrationCredentialKey } from '../../lib/integration-credentials.js';
import { createJiraTicket } from './dispatcher.js';

const ENV = ['JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN', 'JIRA_PROJECT', 'REDIS_URL'] as const;
const KEYS = [
  integrationCredentialKey('jira', 'url'),
  integrationCredentialKey('jira', 'email'),
  integrationCredentialKey('jira', 'apiToken'),
  integrationCredentialKey('jira', 'project'),
];
const saved: Record<string, string | undefined> = {};
let auth = '';
let calls = 0;

beforeEach(async () => {
  await requireDb('integration/credential-read.test.ts');
  for (const name of ENV) {
    saved[name] = process.env[name];
    delete process.env[name];
  }
  for (const key of KEYS) await deleteSecret(key).catch(() => {});
  auth = '';
  calls = 0;
  __setPinnedTransportForTests({
    resolver: async () => [{ address: '93.184.216.34', family: 4 }],
    connect: async (destination: any, init: any) => {
      calls++;
      auth = String(init?.headers?.Authorization || init?.headers?.authorization || '');
      return {
        peerAddress: destination.address,
        response: new Response(JSON.stringify({ key: 'VMR-14', id: '10014' }), {
          status: 201,
          headers: { 'content-type': 'application/json' },
        }),
      };
    },
  });
  await setSecret(integrationCredentialKey('jira', 'url'), 'https://jira.example.net');
  await setSecret(integrationCredentialKey('jira', 'email'), 'vmr@example.net');
  await setSecret(integrationCredentialKey('jira', 'apiToken'), 'vault-jira-token');
});

afterEach(async () => {
  __setPinnedTransportForTests(null);
  for (const key of KEYS) await deleteSecret(key).catch(() => {});
  for (const name of ENV) {
    if (saved[name] === undefined) delete process.env[name];
    else process.env[name] = saved[name] as string;
  }
});

describe('F-14 adapter reads the encrypted integration settings', () => {
  it('creates a Jira ticket from vault credentials with no Jira environment variables', async () => {
    const result = await createJiraTicket({ cve: 'CVE-2026-1414', risk: 91, host: 'lab-01' });

    expect(result.real).toBe(true);
    expect(result.key).toBe('VMR-14');
    expect(calls).toBe(1);
    expect(auth).toBe(`Basic ${Buffer.from('vmr@example.net:vault-jira-token').toString('base64')}`);
    expect(result.fact).toMatchObject({ delivered: true, status: 201, id: 'VMR-14', provider: 'jira' });
  });
});
