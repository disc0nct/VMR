import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser } from '../../../tests/jwt-test-helper.js';
import { prisma } from '../../lib/prisma.js';
import { parseJsonField } from '../../lib/db.js';
import { verifyChainReport } from '../../lib/audit-chain.js';
import { VmrError } from '../../lib/errors.js';
import { aiCredentialAad, openAiCredential } from './crypto.js';
import {
  deleteAiCredential,
  listAiCredentials,
  resolveAiCredential,
  resolveAiCredentialForScope,
  upsertAiCredential,
} from './credentials.js';
import type { AiActor } from './types.js';

const USER_A = 'ai-task3-user-a';
const USER_A2 = 'ai-task3-user-a2';
const USER_B = 'ai-task3-user-b';
const TENANT_B = 'ai-task3-tenant-b';
const KEY_A = 'sk-task3-personal-sentinel';
const KEY_TEAM = 'sk-task3-team-sentinel';
const KEY_ENV = 'sk-task3-env-sentinel';
const MASTER_KEY = '44'.repeat(32);
const AI_ENV_NAMES = [
  'VMR_AI_PROVIDER', 'VMR_AI_BASE_URL', 'VMR_AI_NETWORK_MODE', 'VMR_AI_MODEL', 'VMR_AI_API_KEY',
] as const;
const savedEnv = new Map<string, string | undefined>();

let tenantA: string;
let actorA: AiActor;
let actorA2: AiActor;
let actorB: AiActor;

function setEnv(name: string, value: string | undefined): void {
  if (!savedEnv.has(name)) savedEnv.set(name, process.env[name]);
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

function setEnvCredential(): void {
  setEnv('VMR_AI_PROVIDER', 'openai');
  setEnv('VMR_AI_MODEL', 'gpt-env');
  setEnv('VMR_AI_API_KEY', KEY_ENV);
  setEnv('VMR_AI_BASE_URL', undefined);
  setEnv('VMR_AI_NETWORK_MODE', undefined);
}

beforeAll(async () => {
  await requireDb('AI credentials');
  tenantA = await defaultTenantId();
  await prisma.tenant.create({ data: { id: TENANT_B, name: `ai-task3-${randomUUID()}` } });
  await ensureTestUser(USER_A, 'Analyst', { tenantId: tenantA });
  await ensureTestUser(USER_A2, 'Analyst', { tenantId: tenantA });
  await ensureTestUser(USER_B, 'Analyst', { tenantId: TENANT_B });
  actorA = { id: USER_A, email: `${USER_A}@test.local`, role: 'Analyst', tenantId: tenantA };
  actorA2 = { id: USER_A2, email: `${USER_A2}@test.local`, role: 'Analyst', tenantId: tenantA };
  actorB = { id: USER_B, email: `${USER_B}@test.local`, role: 'Analyst', tenantId: TENANT_B };
});

beforeEach(async () => {
  await prisma.aiCredential.deleteMany({ where: { tenantId: { in: [tenantA, TENANT_B] } } });
  for (const name of AI_ENV_NAMES) setEnv(name, undefined);
  setEnv('VAULT_KEYS', `test:${MASTER_KEY}`);
  setEnv('VAULT_ACTIVE_KEY_ID', 'test');
  setEnv('VAULT_MASTER_KEY', undefined);
});

afterAll(() => {
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

describe('AI credential resolution and storage', () => {
  it('resolves user, then tenant, then environment and honours disabled fallthrough', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
    });
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    setEnvCredential();

    expect(await resolveAiCredential(tenantA, USER_A)).toMatchObject({
      source: 'user', provider: 'openai', model: 'gpt-personal', apiKey: KEY_A, last4: KEY_A.slice(-4),
    });
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: '', enabled: false,
    });
    expect(await resolveAiCredential(tenantA, USER_A)).toMatchObject({
      source: 'tenant', model: 'gpt-team', apiKey: KEY_TEAM,
    });
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: '', enabled: false,
    });
    expect(await resolveAiCredential(tenantA, USER_A)).toMatchObject({
      source: 'env', model: 'gpt-env', apiKey: KEY_ENV,
    });
  });

  it('saves a key-only credential for discovery-first setup, then accepts the picked model', async () => {
    // First save: no model yet — the modal cannot discover models before a
    // row exists, and cannot save before a model is known without this path.
    const saved = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'nvidia', apiKey: KEY_A,
    });
    expect(saved.model).toBe('');
    expect(saved.last4).toBe(KEY_A.slice(-4));

    // Discovery resolves the model-less row; chat/test resolution does not.
    await expect(resolveAiCredentialForScope(actorA, 'me', { allowEmptyModel: true })).resolves.toMatchObject({
      provider: 'nvidia', model: '', apiKey: KEY_A,
    });
    await expect(resolveAiCredentialForScope(actorA, 'me')).rejects.toMatchObject({
      code: 'AI_CREDENTIAL_UNREADABLE', status: 503,
    });

    // Chat resolution skips the model-less personal row and falls through.
    setEnvCredential();
    expect(await resolveAiCredential(tenantA, USER_A)).toMatchObject({
      source: 'env', model: 'gpt-env', apiKey: KEY_ENV,
    });

    // A blank-model update preserves the stored model; an explicit one sets it.
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'nvidia', model: 'meta/llama-3.1-8b-instruct', apiKey: '',
    });
    const preserved = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'nvidia', model: '', apiKey: '',
    });
    expect(preserved.model).toBe('meta/llama-3.1-8b-instruct');
    expect(await resolveAiCredential(tenantA, USER_A)).toMatchObject({
      source: 'user', provider: 'nvidia', model: 'meta/llama-3.1-8b-instruct', apiKey: KEY_A,
    });
  });

  it('returns the durable non-secret keyRef and a secret-free env cache identity', async () => {
    const saved = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    const stored = await resolveAiCredential(tenantA, USER_A);
    expect(stored.keyRef).toBe(saved.keyRef);
    expect(stored.keyRef).toMatch(/^ai_[0-9a-f]{32}$/);
    expect(JSON.stringify(stored)).not.toContain(saved.keyRef + KEY_A);

    await deleteAiCredential(tenantA, actorA, 'me');
    setEnvCredential();
    const env = await resolveAiCredential(tenantA, USER_A);
    expect(env.keyRef).toBeUndefined();
    expect(env.cacheIdentity).toContain(`${tenantA}:${USER_A}:openai:https://api.openai.com/v1`);
    expect(env.cacheIdentity).not.toContain(KEY_ENV);
  });

  it('reports the stored enabled state without exposing the credential secret', async () => {
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    expect((await listAiCredentials(tenantA, actorA)).mine?.enabled).toBe(true);

    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: '', enabled: false,
    });
    const listed = await listAiCredentials(tenantA, actorA);
    expect(listed.mine?.enabled).toBe(false);
    expect(JSON.stringify(listed)).not.toContain(KEY_A);
  });

  it('resolves an explicit saved scope even when disabled and never falls through to a shadowing row', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'anthropic', model: 'claude-team', apiKey: KEY_TEAM, enabled: false,
    });
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    expect((await resolveAiCredential(tenantA, USER_A)).source).toBe('user');
    expect(await resolveAiCredentialForScope(admin, 'tenant-default')).toMatchObject({
      source: 'tenant', provider: 'anthropic', model: 'claude-team', apiKey: KEY_TEAM,
    });
    await expect(resolveAiCredentialForScope(actorA, 'tenant-default')).rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    await expect(resolveAiCredentialForScope(actorA2, 'me')).rejects.toMatchObject({ code: 'AI_NOT_CONFIGURED', status: 409 });
  });

  it('denies a user from another tenant before resolving any tenant key', async () => {
    await upsertAiCredential(tenantA, { ...actorA, role: 'TenantAdmin' }, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
    });
    await expect(resolveAiCredential(tenantA, USER_B)).rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    await expect(upsertAiCredential(tenantA, actorB, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    })).rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
  });

  it('keeps personal keys private from another user in the same tenant', async () => {
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    const listed = await listAiCredentials(tenantA, actorA2);
    expect(listed.mine).toBeNull();
    await expect(resolveAiCredential(tenantA, USER_A2)).rejects.toMatchObject({ code: 'AI_NOT_CONFIGURED' });
    expect(JSON.stringify(listed)).not.toContain(KEY_A);
  });

  it('stores a v2 envelope, preserves keyRef and secret on a blank update, and audits metadata only', async () => {
    const first = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: `  ${KEY_A}  `,
    });
    const row = await prisma.aiCredential.findUniqueOrThrow({ where: { scopeKey: `user:${tenantA}:${USER_A}` } });
    expect(row.secretEnc).not.toBe(KEY_A);
    expect(row.secretEnc).not.toContain(KEY_A);
    expect(row.secretEnc?.startsWith('v2.test.')).toBe(true);
    expect(openAiCredential(row.secretEnc!, aiCredentialAad(tenantA, row.scopeKey, 'openai'), {
      activeKeyId: 'test', keys: new Map([['test', Buffer.from(MASTER_KEY, 'hex')]]),
    })).toBe(KEY_A);
    expect(first).toMatchObject({ scope: 'me', source: 'user', provider: 'openai', model: 'gpt-personal', last4: KEY_A.slice(-4) });
    expect(first).not.toHaveProperty('secretEnc');
    expect(first).not.toHaveProperty('apiKey');

    const second = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal-next', apiKey: '   ',
    });
    const updated = await prisma.aiCredential.findUniqueOrThrow({ where: { id: row.id } });
    expect(second.keyRef).toBe(first.keyRef);
    expect(updated.secretEnc).toBe(row.secretEnc);
    expect((await resolveAiCredential(tenantA, USER_A)).apiKey).toBe(KEY_A);

    const audits = await prisma.auditEvent.findMany({ where: { action: 'ai.credential_saved', tenantId: tenantA } });
    expect(audits.length).toBeGreaterThanOrEqual(2);
    const auditText = JSON.stringify(audits);
    expect(auditText).not.toContain(KEY_A);
    expect(auditText).not.toContain(row.secretEnc);
    const rows = await prisma.auditEvent.findMany({ orderBy: [{ createdAt: 'asc' }, { id: 'asc' }] });
    for (const event of rows) {
      event.beforeJson = parseJsonField(event.beforeJson);
      event.afterJson = parseJsonField(event.afterJson);
      (event as any).createdAt = event.createdAt.toISOString();
    }
    expect(verifyChainReport(rows).valid).toBe(true);
  });

  it('re-seals a preserved secret under the new provider AAD when the provider changes', async () => {
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    const before = await prisma.aiCredential.findUniqueOrThrow({ where: { scopeKey: `user:${tenantA}:${USER_A}` } });
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'anthropic', model: 'claude-test', apiKey: '',
    });
    const after = await prisma.aiCredential.findUniqueOrThrow({ where: { id: before.id } });
    expect(after.secretEnc).not.toBe(before.secretEnc);
    expect((await resolveAiCredential(tenantA, USER_A)).apiKey).toBe(KEY_A);
    expect(() => openAiCredential(after.secretEnc!, aiCredentialAad(tenantA, after.scopeKey, 'openai'), {
      activeKeyId: 'test', keys: new Map([['test', Buffer.from(MASTER_KEY, 'hex')]]),
    })).toThrow();
  });

  it('supports a keyless local credential and requires a key for a new cloud credential', async () => {
    await expect(upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: '   ',
    })).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });

    const metadata = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'ollama', model: 'local-model',
    });
    const row = await prisma.aiCredential.findUniqueOrThrow({ where: { id: metadata.id } });
    expect(row.secretEnc).toBeNull();
    expect(row.labelLast4).toBeNull();
    expect(metadata.last4).toBeUndefined();
    expect(await resolveAiCredential(tenantA, USER_A)).toMatchObject({
      source: 'user', provider: 'ollama', model: 'local-model',
      baseUrl: 'http://127.0.0.1:11434/v1', networkMode: 'local',
    });
    expect((await resolveAiCredential(tenantA, USER_A)).apiKey).toBeUndefined();
  });

  it('enforces one non-null scopeKey per scope', async () => {
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    const row = await prisma.aiCredential.findUniqueOrThrow({ where: { scopeKey: `user:${tenantA}:${USER_A}` } });
    expect(row.scopeKey).toBe(`user:${tenantA}:${USER_A}`);
    await expect(prisma.aiCredential.create({
      data: {
        tenantId: tenantA, userId: USER_A, scopeKey: row.scopeKey, provider: 'openai',
        model: 'duplicate', keyRef: randomUUID(),
      },
    })).rejects.toMatchObject({ code: 'P2002' });
  });

  it('fails closed on a wrong master key and never falls back to environment plaintext', async () => {
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    setEnvCredential();
    expect((await resolveAiCredential(tenantA, USER_A)).apiKey).toBe(KEY_A);
    setEnv('VAULT_KEYS', `test:${'55'.repeat(32)}`);
    await expect(resolveAiCredential(tenantA, USER_A)).rejects.toMatchObject({
      code: 'AI_CREDENTIAL_UNREADABLE', status: 503,
    });
  });

  it('maps key-storage failures to a typed VmrError before any durable write', async () => {
    setEnv('VAULT_KEYS', 'not-a-valid-ring');
    const promise = upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    await expect(promise).rejects.toBeInstanceOf(VmrError);
    await expect(promise).rejects.toMatchObject({ code: 'AI_KEY_STORAGE_UNAVAILABLE', status: 503 });
    expect(await prisma.aiCredential.count({ where: { tenantId: tenantA, userId: USER_A } })).toBe(0);
  });

  it('refuses credential writes in no-database demo mode', async () => {
    const configuredDb = process.env.DATABASE_URL;
    setEnv('DATABASE_URL', undefined);
    try {
      await expect(upsertAiCredential(tenantA, actorA, 'me', {
        provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
      })).rejects.toMatchObject({ code: 'DB_UNAVAILABLE', status: 503 });
    } finally {
      if (configuredDb === undefined) delete process.env.DATABASE_URL;
      else process.env.DATABASE_URL = configuredDb;
    }
  });

  it('allows only tenant admins to manage the tenant default or set a custom endpoint', async () => {
    await expect(upsertAiCredential(tenantA, actorA, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
    })).rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    await expect(upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A, baseUrl: 'https://personal.example/v1',
    })).rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });

    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    const team = await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
      baseUrl: 'https://team.example/v1', networkMode: 'cloud',
    });
    expect(team.baseUrlHost).toBe('team.example');
    expect(team.baseUrl).toBe('https://team.example/v1');
    const analystView = await listAiCredentials(tenantA, actorA);
    expect(analystView.tenantDefault?.baseUrlHost).toBeUndefined();
    expect(analystView.tenantDefault?.baseUrl).toBeUndefined();
    const adminView = await listAiCredentials(tenantA, admin);
    expect(adminView.tenantDefault?.baseUrlHost).toBe('team.example');
    expect(adminView.tenantDefault?.baseUrl).toBe('https://team.example/v1');
  });

  it('preserves an omitted team endpoint and restores the preset only on explicit clear', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
      baseUrl: 'https://team.example/v1', networkMode: 'cloud',
    });
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team-next', apiKey: '', networkMode: 'cloud',
    });
    expect((await prisma.aiCredential.findFirstOrThrow({ where: { tenantId: tenantA, userId: null } })).baseUrl)
      .toBe('https://team.example/v1');

    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team-next', apiKey: '', networkMode: 'cloud', clearBaseUrl: true,
    });
    expect((await prisma.aiCredential.findFirstOrThrow({ where: { tenantId: tenantA, userId: null } })).baseUrl)
      .toBe('https://api.openai.com/v1');
  });

  it('clears a custom team endpoint when changing to a preset provider', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', apiKey: KEY_TEAM,
      baseUrl: 'https://custom.example/v1', networkMode: 'cloud',
    });
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team-next', apiKey: '', networkMode: 'cloud',
    });
    expect((await prisma.aiCredential.findFirstOrThrow({ where: { tenantId: tenantA, userId: null } })).baseUrl)
      .toBe('https://api.openai.com/v1');
  });

  it('clears an overridden team endpoint when changing between preset providers', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
      baseUrl: 'https://override.example/v1', networkMode: 'cloud',
    });
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'anthropic', model: 'claude-team-next', apiKey: '', networkMode: 'cloud',
    });
    expect((await prisma.aiCredential.findFirstOrThrow({ where: { tenantId: tenantA, userId: null } })).baseUrl)
      .toBe('https://api.anthropic.com/v1');
  });

  it('honours an explicitly supplied endpoint even when the preset provider changes', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
    });
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'anthropic', model: 'claude-team', apiKey: '',
      baseUrl: 'https://explicit.example/v1', networkMode: 'cloud',
    });
    expect((await prisma.aiCredential.findFirstOrThrow({ where: { tenantId: tenantA, userId: null } })).baseUrl)
      .toBe('https://explicit.example/v1');
  });

  it('keeps full team URLs and hosts out of save and delete audit payloads', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    const fullUrl = 'https://audit-secret.example.test/private/v1';
    const saved = await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', apiKey: KEY_TEAM,
      baseUrl: fullUrl, networkMode: 'cloud',
    });
    const savedEvent = await prisma.auditEvent.findFirstOrThrow({
      where: { action: 'ai.credential_saved', targetId: saved.keyRef, tenantId: tenantA },
    });
    expect(savedEvent.beforeJson).toBeNull();
    const savedAfter = parseJsonField(savedEvent.afterJson);
    expect(savedAfter).toMatchObject({ provider: 'custom', model: 'team-model', keyRef: saved.keyRef });
    expect(savedAfter).not.toHaveProperty('baseUrl');
    expect(savedAfter).not.toHaveProperty('baseUrlHost');
    expect(JSON.stringify(savedAfter)).not.toContain(fullUrl);
    expect(JSON.stringify(savedAfter)).not.toContain('audit-secret.example.test');

    await deleteAiCredential(tenantA, admin, 'tenant-default');
    const deletedEvent = await prisma.auditEvent.findFirstOrThrow({
      where: { action: 'ai.credential_deleted', targetId: saved.keyRef, tenantId: tenantA },
    });
    const deletedBefore = parseJsonField(deletedEvent.beforeJson);
    expect(deletedBefore).toMatchObject({ provider: 'custom', model: 'team-model', keyRef: saved.keyRef });
    expect(deletedBefore).not.toHaveProperty('baseUrl');
    expect(deletedBefore).not.toHaveProperty('baseUrlHost');
    expect(JSON.stringify(deletedBefore)).not.toContain(fullUrl);
    expect(JSON.stringify(deletedBefore)).not.toContain('audit-secret.example.test');
  });

  it('preserves custom endpoints when omitted and refuses explicit custom clearing', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', apiKey: KEY_TEAM,
      baseUrl: 'https://custom.example/v1', networkMode: 'cloud',
    });
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model-next', apiKey: '', networkMode: 'cloud',
    });
    expect((await prisma.aiCredential.findFirstOrThrow({ where: { tenantId: tenantA, userId: null } })).baseUrl)
      .toBe('https://custom.example/v1');
    await expect(upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model-next', apiKey: '', networkMode: 'cloud', clearBaseUrl: true,
    })).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    await expect(upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A, clearBaseUrl: true,
    })).rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
  });

  it('never pairs a personal key with the tenant custom endpoint', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM, baseUrl: 'https://team.example/v1',
    });
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    const resolved = await resolveAiCredential(tenantA, USER_A);
    expect(resolved).toMatchObject({
      source: 'user', apiKey: KEY_A, baseUrl: 'https://api.openai.com/v1',
    });
    expect(resolved.baseUrl).not.toBe('https://team.example/v1');
    expect(resolved.apiKey).not.toBe(KEY_TEAM);
  });

  it('inherits only a matching enabled team endpoint for custom/local personal credentials', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await expect(upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'custom', model: 'team-model', apiKey: KEY_A,
    })).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', apiKey: KEY_TEAM,
      baseUrl: 'https://custom.example/v1', networkMode: 'cloud',
    });
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'custom', model: 'personal-model', apiKey: KEY_A,
    });
    expect(await resolveAiCredential(tenantA, USER_A)).toMatchObject({
      source: 'user', provider: 'custom', apiKey: KEY_A, baseUrl: 'https://custom.example/v1', networkMode: 'cloud',
    });
  });

  it('inherits the team network mode together with a custom endpoint', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', apiKey: KEY_TEAM,
      baseUrl: 'https://custom.example/v1', networkMode: 'local',
    });
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'custom', model: 'personal-model', apiKey: KEY_A,
    });
    expect(await resolveAiCredential(tenantA, USER_A)).toMatchObject({
      source: 'user', apiKey: KEY_A, baseUrl: 'https://custom.example/v1', networkMode: 'local',
    });
    expect((await listAiCredentials(tenantA, actorA)).mine?.networkMode).toBe('local');
  });

  it('allows a keyless personal custom credential on an inherited local endpoint', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model',
      baseUrl: 'https://custom.example/v1', networkMode: 'local',
    });
    await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'custom', model: 'personal-model', apiKey: '',
    });
    const resolved = await resolveAiCredential(tenantA, USER_A);
    expect(resolved).toMatchObject({
      source: 'user', provider: 'custom', baseUrl: 'https://custom.example/v1', networkMode: 'local',
    });
    expect(resolved.apiKey).toBeUndefined();
  });

  it('validates an inherited team endpoint before saving a personal credential', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    const team = await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'custom', model: 'team-model', apiKey: KEY_TEAM,
      baseUrl: 'https://custom.example/v1', networkMode: 'cloud',
    });
    await prisma.aiCredential.update({ where: { id: team.id }, data: { baseUrl: 'not-a-url' } });
    await expect(upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'custom', model: 'personal-model', apiKey: KEY_A,
    })).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    expect(await prisma.aiCredential.count({ where: { tenantId: tenantA, userId: USER_A } })).toBe(0);
  });

  it('generates independent random keyRefs that remain unique across users', async () => {
    const first = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-a', apiKey: KEY_A,
    });
    const second = await upsertAiCredential(tenantA, actorA2, 'me', {
      provider: 'openai', model: 'gpt-a2', apiKey: `${KEY_A}-2`,
    });
    expect(first.keyRef).toMatch(/^ai_[0-9a-f]{32}$/);
    expect(second.keyRef).toMatch(/^ai_[0-9a-f]{32}$/);
    expect(second.keyRef).not.toBe(first.keyRef);
  });

  it('refuses a corrupted personal URL instead of resolving it with a team key', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
    });
    const mine = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    expect((await resolveAiCredential(tenantA, USER_A)).apiKey).toBe(KEY_A);
    await prisma.aiCredential.update({
      where: { id: mine.id },
      data: { baseUrl: 'https://personal.invalid/v1' },
    });
    await expect(resolveAiCredential(tenantA, USER_A)).rejects.toMatchObject({
      code: 'AI_CREDENTIAL_UNREADABLE', status: 503,
    });
  });

  it('rejects a non-string API key before storing anything', async () => {
    await expect(upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: 123 as never,
    })).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    expect(await prisma.aiCredential.count({ where: { tenantId: tenantA, userId: USER_A } })).toBe(0);
  });

  it('deletes only the caller scope and records a secret-free audit event', async () => {
    const admin: AiActor = { ...actorA, role: 'TenantAdmin' };
    await upsertAiCredential(tenantA, admin, 'tenant-default', {
      provider: 'openai', model: 'gpt-team', apiKey: KEY_TEAM,
    });
    const mine = await upsertAiCredential(tenantA, actorA, 'me', {
      provider: 'openai', model: 'gpt-personal', apiKey: KEY_A,
    });
    await deleteAiCredential(tenantA, actorA, 'me');
    expect(await prisma.aiCredential.findUnique({ where: { id: mine.id } })).toBeNull();
    expect(await prisma.aiCredential.count({ where: { tenantId: tenantA, userId: null } })).toBe(1);
    const audit = await prisma.auditEvent.findFirstOrThrow({ where: { action: 'ai.credential_deleted', targetId: mine.keyRef } });
    expect(JSON.stringify(audit)).not.toContain(KEY_A);
    expect(JSON.stringify(audit)).not.toContain(mine.keyRef + KEY_A);
  });
});
