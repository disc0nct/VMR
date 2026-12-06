import crypto from 'node:crypto';
import { randomUUID } from 'node:crypto';
import type { PrismaClient } from '@prisma/client';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser } from '../../../tests/jwt-test-helper.js';
import { prisma } from '../../lib/prisma.js';
import {
  aiCredentialAad,
  aiThreadAad,
  aiThreadTitleAad,
  openAiCredential,
  openAiThreadText,
  rewrapAiCredentials,
  rewrapAiThreadMessages,
  sealAiCredential,
  sealAiThreadText,
} from './crypto.js';
import { SecretOpeningError, sealEnvelope, type VaultKeyRing } from '../../lib/secret-box.js';
import { rewrapAllSecrets } from '../../lib/vault.js';

const OLD_KEY = '11'.repeat(32);
const NEW_KEY = '22'.repeat(32);
const WRONG_KEY = '33'.repeat(32);
const oldRing: VaultKeyRing = { activeKeyId: 'old', keys: new Map([['old', Buffer.from(OLD_KEY, 'hex')]]) };
const newRing: VaultKeyRing = {
  activeKeyId: 'new',
  keys: new Map([
    ['old', Buffer.from(OLD_KEY, 'hex')],
    ['new', Buffer.from(NEW_KEY, 'hex')],
  ]),
};
const wrongRing: VaultKeyRing = { activeKeyId: 'old', keys: new Map([['old', Buffer.from(WRONG_KEY, 'hex')]]) };

let tenantId: string;
let scopeKey: string;
let threadUserId: string;
const savedEnv = new Map<string, string | undefined>();

/** Fixture prefix: only these thread rows are created and removed by this file. */
const THREAD_PREFIX = 'ai-task5-thread-';
const THREAD_USER = 'ai-task5-thread-user';

/** Per-file databases isolate files, but absolute rotation counts need a clean file. */
async function deleteFixtureThreads(): Promise<void> {
  const ids = (await prisma.aiThread.findMany({
    where: { id: { startsWith: THREAD_PREFIX } },
    select: { id: true },
  })).map((row) => row.id);
  if (ids.length > 0) {
    await prisma.aiThreadMessage.deleteMany({ where: { threadId: { in: ids } } });
  }
  await prisma.aiThread.deleteMany({ where: { id: { startsWith: THREAD_PREFIX } } });
}

function setEnv(name: string, value: string | undefined): void {
  if (!savedEnv.has(name)) savedEnv.set(name, process.env[name]);
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

function wrappedDek(ciphertext: string, ring: VaultKeyRing): Buffer {
  const kid = ciphertext.split('.')[1];
  const [ivHex, ciphertextHex, tagHex] = ciphertext.split('.')[3].split('/');
  const key = ring.keys.get(kid);
  if (!key) throw new Error('test fixture key missing');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAAD(Buffer.from(`vmr:secret-box:v2:dek:${kid}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(ciphertextHex, 'hex')), decipher.final()]);
}

function tamperPayload(ciphertext: string): string {
  const parts = ciphertext.split('.');
  const payload = parts[2].split('/');
  payload[1] = `${payload[1][0] === '0' ? '1' : '0'}${payload[1].slice(1)}`;
  parts[2] = payload.join('/');
  return parts.join('.');
}

interface SeededThread {
  threadId: string;
  messageId: string;
  titleAad: string;
  messageAad: string;
}

async function seedThread(options: {
  title: string;
  text: string;
  ring?: VaultKeyRing;
  messageId?: string;
}): Promise<SeededThread> {
  const threadId = `${THREAD_PREFIX}${randomUUID()}`;
  const messageId = options.messageId ?? `ai-task5-message-${randomUUID()}`;
  const titleAad = aiThreadTitleAad(tenantId, threadUserId, threadId);
  const messageAad = aiThreadAad(tenantId, threadUserId, threadId, messageId);
  const ring = options.ring ?? oldRing;
  await prisma.aiThread.create({
    data: {
      id: threadId,
      tenantId,
      userId: threadUserId,
      titleEnc: sealAiThreadText(options.title, titleAad, ring),
    },
  });
  await prisma.aiThreadMessage.create({
    data: {
      id: messageId,
      threadId,
      role: 'user',
      textEnc: sealAiThreadText(options.text, messageAad, ring),
      provider: 'openai',
      model: 'gpt-test',
      source: 'user',
      contextPolicy: 'metadata_only',
      contextType: 'finding',
      contextId: 'finding-fixture',
      contextLabel: 'CVE-2099-0001',
      usagePrompt: 12,
      usageCompletion: 0,
    },
  });
  return { threadId, messageId, titleAad, messageAad };
}

beforeAll(async () => {
  await requireDb('AI crypto');
  tenantId = await defaultTenantId();
  scopeKey = `tenant:${tenantId}`;
  threadUserId = await ensureTestUser(THREAD_USER, 'Analyst', { tenantId });
});

beforeEach(async () => {
  await deleteFixtureThreads();
  await prisma.aiCredential.deleteMany({ where: { tenantId, scopeKey } });
  await prisma.secretVault.deleteMany({ where: { key: 'ai-crypto:rotation-test' } });
  setEnv('VAULT_KEYS', `old:${OLD_KEY},new:${NEW_KEY}`);
  setEnv('VAULT_ACTIVE_KEY_ID', 'new');
  setEnv('VAULT_MASTER_KEY', undefined);
  setEnv('REDIS_URL', undefined);
});

afterAll(async () => {
  await deleteFixtureThreads();
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

describe('AI credential secret-box v2', () => {
  it('binds AAD to the exact tenant, scope and provider', () => {
    expect(aiCredentialAad('tenant-a', 'user:tenant-a:user-a', 'openai'))
      .toBe('ai:tenant-a:user:tenant-a:user-a:openai');
  });

  it('uses a fresh DEK for every seal and never stores plaintext', () => {
    const aad = aiCredentialAad(tenantId, scopeKey, 'openai');
    const first = sealAiCredential('same-secret', aad, oldRing);
    const second = sealAiCredential('same-secret', aad, oldRing);

    expect(first).not.toContain('same-secret');
    expect(first).not.toBe(second);
    expect(wrappedDek(first, oldRing).equals(wrappedDek(second, oldRing))).toBe(false);
    expect(openAiCredential(first, aad, oldRing)).toBe('same-secret');
  });

  it.each([
    ['another tenant', 'ai:tenant-b:tenant:tenant-a:openai'],
    ['another scope', 'ai:tenant-a:user:tenant-a:another-user:openai'],
    ['another provider', 'ai:tenant-a:tenant:tenant-a:anthropic'],
  ])('rejects a copied envelope under %s', (_name, wrongAad) => {
    const aad = aiCredentialAad(tenantId, scopeKey, 'openai');
    const ciphertext = sealAiCredential('copy-me', aad, oldRing);
    expect(() => openAiCredential(ciphertext, wrongAad, oldRing)).toThrow(SecretOpeningError);
    try {
      openAiCredential(ciphertext, wrongAad, oldRing);
    } catch (error) {
      expect(error).toMatchObject({ code: 'TAMPERED' });
    }
  });

  it('rejects the generic vault AAD instead of sealing with a default context', () => {
    expect(() => sealAiCredential('secret', 'vault:default', oldRing)).toThrow(TypeError);
    expect(() => openAiCredential('v2.old.payload', 'vault:default', oldRing)).toThrow(TypeError);
  });

  it('rejects legacy hex instead of accepting it as an AI credential', () => {
    const legacy = `${'00'.repeat(12)}:${'00'.repeat(4)}:${'00'.repeat(16)}`;
    expect(() => openAiCredential(legacy, aiCredentialAad(tenantId, scopeKey, 'openai'), oldRing))
      .toThrowError(expect.objectContaining({ code: 'MALFORMED' }));
  });

  it('fails closed under the wrong master key', () => {
    const aad = aiCredentialAad(tenantId, scopeKey, 'openai');
    const ciphertext = sealAiCredential('master-key-secret', aad, oldRing);
    expect(() => openAiCredential(ciphertext, aad, wrongRing))
      .toThrowError(expect.objectContaining({ code: 'TAMPERED' }));
  });

  it('rewraps an old-kid row under the active key and verifies an active row', async () => {
    const aad = aiCredentialAad(tenantId, scopeKey, 'openai');
    const oldCiphertext = sealAiCredential('rotate-me', aad, oldRing);
    const row = await prisma.aiCredential.create({
      data: { tenantId, scopeKey, provider: 'openai', model: 'gpt-test', secretEnc: oldCiphertext, keyRef: randomUUID() },
    });

    expect(await rewrapAiCredentials(newRing, prisma)).toEqual({
      scanned: 1, rewrapped: 1, alreadyActive: 0, conflicts: 0, failed: 0,
    });
    const rotated = await prisma.aiCredential.findUniqueOrThrow({ where: { id: row.id } });
    expect(rotated.secretEnc?.startsWith('v2.new.')).toBe(true);
    expect(openAiCredential(rotated.secretEnc!, aad, newRing)).toBe('rotate-me');
    expect(await rewrapAiCredentials(newRing, prisma)).toEqual({
      scanned: 1, rewrapped: 0, alreadyActive: 1, conflicts: 0, failed: 0,
    });
  });

  it('counts a tampered active envelope as failed and leaves its ciphertext unchanged', async () => {
    const aad = aiCredentialAad(tenantId, scopeKey, 'openai');
    const tampered = tamperPayload(sealAiCredential('tamper-me', aad, newRing));
    const row = await prisma.aiCredential.create({
      data: { tenantId, scopeKey, provider: 'openai', model: 'gpt-test', secretEnc: tampered, keyRef: randomUUID() },
    });

    expect(await rewrapAiCredentials(newRing, prisma)).toEqual({
      scanned: 1, rewrapped: 0, alreadyActive: 0, conflicts: 0, failed: 1,
    });
    expect((await prisma.aiCredential.findUniqueOrThrow({ where: { id: row.id } })).secretEnc).toBe(tampered);
  });

  it('does not scan keyless local rows', async () => {
    await prisma.aiCredential.create({
      data: { tenantId, scopeKey, provider: 'ollama', model: 'local-model', secretEnc: null, keyRef: randomUUID() },
    });
    expect(await rewrapAiCredentials(newRing, prisma)).toEqual({
      scanned: 0, rewrapped: 0, alreadyActive: 0, conflicts: 0, failed: 0,
    });
  });

  it('uses id + ciphertext compare-and-swap so a concurrent credential update wins', async () => {
    const aad = aiCredentialAad(tenantId, scopeKey, 'openai');
    const oldCiphertext = sealAiCredential('race-me', aad, oldRing);
    const row = { id: 'credential-race', tenantId, scopeKey, provider: 'openai', secretEnc: oldCiphertext };
    let predicate: Record<string, unknown> | undefined;
    const db = {
      aiCredential: {
        findMany: async () => [row],
        updateMany: async (args: { where: Record<string, unknown> }) => {
          predicate = args.where;
          return { count: 0 };
        },
      },
    } as unknown as PrismaClient;

    expect(await rewrapAiCredentials(newRing, db)).toEqual({
      scanned: 1, rewrapped: 0, alreadyActive: 0, conflicts: 1, failed: 0,
    });
    expect(predicate).toEqual({ id: row.id, secretEnc: oldCiphertext });
    expect(row.secretEnc).toBe(oldCiphertext);
  });

  it('includes an AI failure in the existing rotation-incomplete counts', async () => {
    const aad = aiCredentialAad(tenantId, scopeKey, 'openai');
    const tampered = tamperPayload(sealAiCredential('broken-rotation', aad, newRing));
    const row = await prisma.aiCredential.create({
      data: { tenantId, scopeKey, provider: 'openai', model: 'gpt-test', secretEnc: tampered, keyRef: randomUUID() },
    });
    const counts = await rewrapAllSecrets();
    expect(counts).toMatchObject({ scanned: 1, rewrapped: 0, alreadyActive: 0, conflicts: 0, failed: 1 });
    expect((await prisma.aiCredential.findUniqueOrThrow({ where: { id: row.id } })).secretEnc).toBe(tampered);
  });

  it('merges AI rows into the existing vault rotation pass', async () => {
    const aad = aiCredentialAad(tenantId, scopeKey, 'openai');
    const aiRow = await prisma.aiCredential.create({
      data: {
        tenantId, scopeKey, provider: 'openai', model: 'gpt-test',
        secretEnc: sealAiCredential('vault-rotation-ai', aad, oldRing), keyRef: randomUUID(),
      },
    });
    const vault = await prisma.secretVault.create({
      data: { key: 'ai-crypto:rotation-test', value: sealEnvelope('vault-rotation-generic', 'ai-crypto:rotation-test', oldRing) },
    });
    const expectedScanned = await prisma.secretVault.count() + 1;

    const counts = await rewrapAllSecrets();
    expect(counts.scanned).toBe(expectedScanned);
    expect(counts.failed).toBe(0);
    expect(counts.conflicts).toBe(0);
    expect((await prisma.aiCredential.findUniqueOrThrow({ where: { id: aiRow.id } })).secretEnc?.startsWith('v2.new.')).toBe(true);
    expect((await prisma.secretVault.findUniqueOrThrow({ where: { key: vault.key } })).value.startsWith('v2.new.')).toBe(true);
  });
});

describe('AI thread secret-box v2', () => {
  it('builds the AAD from tenant, user, thread and message identities only', () => {
    expect(aiThreadAad('tenant-a', 'user-a', 'thread-a', 'message-a'))
      .toBe('ai-thread:tenant-a:user-a:thread-a:message-a');
    expect(aiThreadTitleAad('tenant-a', 'user-a', 'thread-a'))
      .toBe('ai-thread:tenant-a:user-a:thread-a:title');

    expect(() => aiThreadAad('', 'user-a', 'thread-a', 'message-a')).toThrow(TypeError);
    expect(() => aiThreadAad('tenant-a', '', 'thread-a', 'message-a')).toThrow(TypeError);
    expect(() => aiThreadAad('tenant-a', 'user-a', '', 'message-a')).toThrow(TypeError);
    expect(() => aiThreadAad('tenant-a', 'user-a', 'thread-a', '')).toThrow(TypeError);
    // A colon inside an identity would make the delimited AAD ambiguous.
    expect(() => aiThreadAad('tenant:a', 'user-a', 'thread-a', 'message-a')).toThrow(TypeError);
    expect(() => aiThreadAad('tenant-a', 'user-a', 'thread-a', 'message\na')).toThrow(TypeError);
  });

  it('refuses a generic or credential AAD instead of sealing thread text under it', () => {
    const aad = aiThreadAad(tenantId, threadUserId, 'thread-a', 'message-a');
    const ciphertext = sealAiThreadText('thread text', aad, oldRing);
    expect(openAiThreadText(ciphertext, aad, oldRing), 'positive control: the thread AAD opens its own envelope')
      .toBe('thread text');

    expect(() => sealAiThreadText('thread text', 'vault:default', oldRing)).toThrow(TypeError);
    expect(() => openAiThreadText(ciphertext, 'vault:default', oldRing)).toThrow(TypeError);
    expect(() => sealAiThreadText('thread text', aiCredentialAad(tenantId, scopeKey, 'openai'), oldRing))
      .toThrow(TypeError);
    expect(() => openAiThreadText(ciphertext, aiCredentialAad(tenantId, scopeKey, 'openai'), oldRing))
      .toThrow(TypeError);
  });

  it('uses a fresh DEK for every seal and never stores plaintext', () => {
    const aad = aiThreadAad(tenantId, threadUserId, 'thread-a', 'message-a');
    const first = sealAiThreadText('private prompt', aad, oldRing);
    const second = sealAiThreadText('private prompt', aad, oldRing);

    expect(first).not.toContain('private prompt');
    expect(second).not.toContain('private prompt');
    expect(first).not.toBe(second);
    expect(wrappedDek(first, oldRing).equals(wrappedDek(second, oldRing))).toBe(false);
    expect(openAiThreadText(first, aad, oldRing)).toBe('private prompt');
  });

  it.each([
    ['another tenant', aiThreadAad('tenant-b', 'user-a', 'thread-a', 'message-a')],
    ['another user', aiThreadAad('tenant-a', 'user-b', 'thread-a', 'message-a')],
    ['another thread', aiThreadAad('tenant-a', 'user-a', 'thread-b', 'message-a')],
    ['another message', aiThreadAad('tenant-a', 'user-a', 'thread-a', 'message-b')],
    ['the thread title slot', aiThreadTitleAad('tenant-a', 'user-a', 'thread-a')],
  ])('rejects a copied thread envelope under %s', (_name, wrongAad) => {
    const ownAad = aiThreadAad('tenant-a', 'user-a', 'thread-a', 'message-a');
    const ciphertext = sealAiThreadText('copy-me', ownAad, oldRing);
    expect(openAiThreadText(ciphertext, ownAad, oldRing), 'positive control: the envelope opens in its own chain')
      .toBe('copy-me');
    expect(() => openAiThreadText(ciphertext, wrongAad, oldRing)).toThrow(SecretOpeningError);
    try {
      openAiThreadText(ciphertext, wrongAad, oldRing);
    } catch (error) {
      expect(error).toMatchObject({ code: 'TAMPERED' });
    }
  });

  it('rejects legacy hex instead of accepting it as thread text', () => {
    const aad = aiThreadAad(tenantId, threadUserId, 'thread-a', 'message-a');
    const valid = sealAiThreadText('legacy-control', aad, oldRing);
    expect(openAiThreadText(valid, aad, oldRing), 'positive control: a v2 envelope opens')
      .toBe('legacy-control');

    const legacy = `${'00'.repeat(12)}:${'00'.repeat(4)}:${'00'.repeat(16)}`;
    expect(() => openAiThreadText(legacy, aad, oldRing))
      .toThrowError(expect.objectContaining({ code: 'MALFORMED' }));
  });

  it('fails closed under the wrong master key', () => {
    const aad = aiThreadAad(tenantId, threadUserId, 'thread-a', 'message-a');
    const ciphertext = sealAiThreadText('master-key-thread', aad, oldRing);
    expect(openAiThreadText(ciphertext, aad, oldRing), 'positive control: the sealing key opens it')
      .toBe('master-key-thread');
    expect(() => openAiThreadText(ciphertext, aad, wrongRing))
      .toThrowError(expect.objectContaining({ code: 'TAMPERED' }));
  });

  it('rewraps thread titles and messages under the active key, then only verifies them', async () => {
    const seed = await seedThread({ title: 'Rotate title', text: 'Rotate message' });

    expect(await rewrapAiThreadMessages(newRing, prisma)).toEqual({
      scanned: 2, rewrapped: 2, alreadyActive: 0, conflicts: 0, failed: 0,
    });

    const rotatedThread = await prisma.aiThread.findUniqueOrThrow({ where: { id: seed.threadId } });
    const rotatedMessage = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: seed.messageId } });
    expect(rotatedThread.titleEnc.startsWith('v2.new.')).toBe(true);
    expect(rotatedMessage.textEnc.startsWith('v2.new.')).toBe(true);
    expect(rotatedThread.titleEnc).not.toContain('Rotate title');
    expect(rotatedMessage.textEnc).not.toContain('Rotate message');
    expect(openAiThreadText(rotatedThread.titleEnc, seed.titleAad, newRing)).toBe('Rotate title');
    expect(openAiThreadText(rotatedMessage.textEnc, seed.messageAad, newRing)).toBe('Rotate message');

    expect(await rewrapAiThreadMessages(newRing, prisma)).toEqual({
      scanned: 2, rewrapped: 0, alreadyActive: 2, conflicts: 0, failed: 0,
    });
  });

  it('preserves a thread\'s updatedAt when rotating its title so retention and ordering do not reset', async () => {
    const seed = await seedThread({ title: 'Retention title', text: 'Retention message' });
    const past = new Date('2026-01-01T00:00:00.000Z');
    await prisma.aiThread.update({ where: { id: seed.threadId }, data: { updatedAt: past } });

    expect(await rewrapAiThreadMessages(newRing, prisma)).toEqual({
      scanned: 2, rewrapped: 2, alreadyActive: 0, conflicts: 0, failed: 0,
    });

    const rotated = await prisma.aiThread.findUniqueOrThrow({ where: { id: seed.threadId } });
    expect(rotated.titleEnc.startsWith('v2.new.')).toBe(true);
    expect(openAiThreadText(rotated.titleEnc, seed.titleAad, newRing)).toBe('Retention title');
    // 30-day retention and newest-first listing are both derived from updatedAt.
    expect(rotated.updatedAt.getTime()).toBe(past.getTime());
  });

  it('uses id + ciphertext + updatedAt compare-and-swap so a concurrent thread write wins', async () => {
    const updatedAt = new Date('2026-01-01T00:00:00.000Z');
    const titleAad = aiThreadTitleAad(tenantId, threadUserId, 'thread-race');
    const messageAad = aiThreadAad(tenantId, threadUserId, 'thread-race', 'message-race');
    const titleEnc = sealAiThreadText('race title', titleAad, oldRing);
    const textEnc = sealAiThreadText('race text', messageAad, oldRing);
    const predicates: Record<string, unknown>[] = [];
    const db = {
      aiThread: {
        findMany: async () => [{ id: 'thread-race', tenantId, userId: threadUserId, titleEnc, updatedAt }],
        updateMany: async (args: { where: Record<string, unknown> }) => {
          predicates.push(args.where);
          return { count: 0 };
        },
      },
      aiThreadMessage: {
        findMany: async () => [{
          id: 'message-race',
          threadId: 'thread-race',
          textEnc,
          thread: { tenantId, userId: threadUserId },
        }],
        updateMany: async (args: { where: Record<string, unknown> }) => {
          predicates.push(args.where);
          return { count: 0 };
        },
      },
    } as unknown as PrismaClient;

    expect(await rewrapAiThreadMessages(newRing, db)).toEqual({
      scanned: 2, rewrapped: 0, alreadyActive: 0, conflicts: 2, failed: 0,
    });
    expect(predicates).toEqual([
      { id: 'thread-race', titleEnc, updatedAt },
      { id: 'message-race', textEnc },
    ]);
  });

  it('counts a concurrent append bump as a conflict instead of overwriting the old title', async () => {
    const seed = await seedThread({ title: 'Bumped title', text: 'unused message' });
    const before = await prisma.aiThread.findUniqueOrThrow({ where: { id: seed.threadId } });
    const bumpedAt = new Date(before.updatedAt.getTime() + 60_000);
    const db = {
      aiThread: {
        findMany: (args: any) => prisma.aiThread.findMany(args),
        updateMany: async (args: any) => {
          // An append lands between the read and the compare-and-swap.
          await prisma.aiThread.update({ where: { id: args.where.id }, data: { updatedAt: bumpedAt } });
          return prisma.aiThread.updateMany(args);
        },
      },
      aiThreadMessage: {
        findMany: async () => [],
        updateMany: async () => ({ count: 0 }),
      },
    } as unknown as PrismaClient;

    expect(await rewrapAiThreadMessages(newRing, db)).toEqual({
      scanned: 1, rewrapped: 0, alreadyActive: 0, conflicts: 1, failed: 0,
    });

    const after = await prisma.aiThread.findUniqueOrThrow({ where: { id: seed.threadId } });
    expect(after.titleEnc).toBe(before.titleEnc);
    expect(after.updatedAt.getTime()).toBe(bumpedAt.getTime());
  });

  it('rotates thread history in id-ordered pages instead of one unbounded read', async () => {
    const titleCalls: Array<Record<string, any>> = [];
    const messageCalls: Array<Record<string, any>> = [];
    const updatedAt = new Date('2026-01-01T00:00:00.000Z');
    let titlePage = 0;
    const makeTitle = (id: string) => ({
      id,
      tenantId,
      userId: threadUserId,
      updatedAt,
      titleEnc: sealAiThreadText(id, aiThreadTitleAad(tenantId, threadUserId, id), newRing),
    });
    const db = {
      aiThread: {
        findMany: async (args: any) => {
          titleCalls.push(args);
          titlePage += 1;
          if (titlePage === 1) {
            return Array.from(
              { length: Number(args.take) },
              (_, index) => makeTitle(`page-title-${String(index).padStart(3, '0')}`),
            );
          }
          if (titlePage === 2) return [makeTitle('page-title-zzz')];
          return [];
        },
        updateMany: async () => ({ count: 1 }),
      },
      aiThreadMessage: {
        findMany: async (args: any) => {
          messageCalls.push(args);
          return [];
        },
        updateMany: async () => ({ count: 1 }),
      },
    } as unknown as PrismaClient;

    const counts = await rewrapAiThreadMessages(newRing, db);
    const take = Number(titleCalls[0].take);
    expect(take).toBeGreaterThan(0);
    expect(titleCalls).toHaveLength(2);
    expect(titleCalls[0]).toMatchObject({ orderBy: { id: 'asc' }, take });
    expect(titleCalls[0].where).toBeUndefined();
    const lastFirstPageId = `page-title-${String(take - 1).padStart(3, '0')}`;
    expect(titleCalls[1]).toMatchObject({
      where: { id: { gt: lastFirstPageId } },
      orderBy: { id: 'asc' },
      take,
    });
    expect(counts).toEqual({
      scanned: take + 1, rewrapped: 0, alreadyActive: take + 1, conflicts: 0, failed: 0,
    });

    expect(messageCalls).toHaveLength(1);
    expect(messageCalls[0]).toMatchObject({ orderBy: { id: 'asc' }, take });
  });

  it('counts tampered active thread titles and messages as failed and leaves them unchanged', async () => {
    await seedThread({ title: 'Valid title', text: 'Valid text', ring: newRing });

    const badTitleThreadId = `${THREAD_PREFIX}${randomUUID()}`;
    const badMessageThreadId = `${THREAD_PREFIX}${randomUUID()}`;
    const badTitle = tamperPayload(sealAiThreadText(
      'tampered title', aiThreadTitleAad(tenantId, threadUserId, badTitleThreadId), newRing,
    ));
    const badMessage = tamperPayload(sealAiThreadText(
      'tampered text',
      aiThreadAad(tenantId, threadUserId, badMessageThreadId, 'message-bad'),
      newRing,
    ));
    await prisma.aiThread.create({
      data: { id: badTitleThreadId, tenantId, userId: threadUserId, titleEnc: badTitle },
    });
    await prisma.aiThread.create({
      data: {
        id: badMessageThreadId,
        tenantId,
        userId: threadUserId,
        titleEnc: sealAiThreadText(
          'intact title', aiThreadTitleAad(tenantId, threadUserId, badMessageThreadId), newRing,
        ),
      },
    });
    await prisma.aiThreadMessage.create({
      data: { id: 'message-bad', threadId: badMessageThreadId, role: 'user', textEnc: badMessage },
    });

    expect(await rewrapAiThreadMessages(newRing, prisma)).toEqual({
      scanned: 5, rewrapped: 0, alreadyActive: 3, conflicts: 0, failed: 2,
    });
    expect((await prisma.aiThread.findUniqueOrThrow({ where: { id: badTitleThreadId } })).titleEnc).toBe(badTitle);
    expect((await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: 'message-bad' } })).textEnc).toBe(badMessage);
  });

  it('merges thread failures into the existing vault rotation-incomplete counts', async () => {
    const before = await rewrapAllSecrets();
    const threadId = `${THREAD_PREFIX}${randomUUID()}`;
    const messageId = `ai-task5-message-${randomUUID()}`;
    const tampered = tamperPayload(sealAiThreadText(
      'never stored', aiThreadAad(tenantId, threadUserId, threadId, messageId), newRing,
    ));
    await prisma.aiThread.create({
      data: {
        id: threadId,
        tenantId,
        userId: threadUserId,
        titleEnc: sealAiThreadText('valid title', aiThreadTitleAad(tenantId, threadUserId, threadId), newRing),
      },
    });
    await prisma.aiThreadMessage.create({
      data: { id: messageId, threadId, role: 'user', textEnc: tampered },
    });

    const after = await rewrapAllSecrets();
    expect(after.scanned - before.scanned).toBe(2);
    expect(after.rewrapped - before.rewrapped).toBe(0);
    expect(after.failed - before.failed).toBe(1);
    expect((await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: messageId } })).textEnc).toBe(tampered);
  });
});

describe('AI thread persistence model', () => {
  it('stores sealed title and text and cascades messages and threads from their owner', async () => {
    const cascadeTenant = 'ai-task5-cascade-tenant';
    const cascadeUser = 'ai-task5-cascade-user';
    await prisma.tenant.upsert({
      where: { id: cascadeTenant },
      update: {},
      create: { id: cascadeTenant, name: 'ai-task5-cascade-tenant' },
    });
    await ensureTestUser(cascadeUser, 'Analyst', { tenantId: cascadeTenant });

    const threadId = `${THREAD_PREFIX}${randomUUID()}`;
    const messageId = `ai-task5-message-${randomUUID()}`;
    const title = 'Cascade title';
    const text = 'Cascade message text';
    await prisma.aiThread.create({
      data: {
        id: threadId,
        tenantId: cascadeTenant,
        userId: cascadeUser,
        titleEnc: sealAiThreadText(title, aiThreadTitleAad(cascadeTenant, cascadeUser, threadId), oldRing),
        messages: {
          create: {
            id: messageId,
            role: 'assistant',
            textEnc: sealAiThreadText(
              text, aiThreadAad(cascadeTenant, cascadeUser, threadId, messageId), oldRing,
            ),
          },
        },
      },
    });

    const stored = await prisma.aiThread.findUniqueOrThrow({
      where: { id: threadId },
      include: { messages: true },
    });
    expect(stored.titleEnc).not.toContain(title);
    expect(stored.messages).toHaveLength(1);
    expect(stored.messages[0].textEnc).not.toContain(text);

    await prisma.user.delete({ where: { id: cascadeUser } });
    expect(await prisma.aiThread.findUnique({ where: { id: threadId } })).toBeNull();
    expect(await prisma.aiThreadMessage.count({ where: { id: messageId } })).toBe(0);
    await prisma.tenant.delete({ where: { id: cascadeTenant } });
  });
});
