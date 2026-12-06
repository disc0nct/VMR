import { randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { requireDb } from '../../../tests/require-db.js';
import { defaultTenantId, ensureTestUser } from '../../../tests/jwt-test-helper.js';
import { prisma } from '../../lib/prisma.js';
import { parseJsonField } from '../../lib/db.js';
import { isEnvelope, loadVaultKeyRing } from '../../lib/secret-box.js';
import { updateAiTenantConfig } from './config.js';
import {
  aiThreadAad,
  aiThreadTitleAad,
  openAiThreadText,
  sealAiThreadText,
} from './crypto.js';
import {
  AI_THREAD_DEFAULT_TITLE,
  AI_THREAD_DETAIL_BYTE_LIMIT,
  AI_THREAD_DETAIL_MESSAGE_LIMIT,
  AI_THREAD_LIST_LIMIT,
  AI_THREAD_TITLE_MAX,
  createAiThread,
  deleteAiThread,
  deriveAiThreadTitle,
  getAiThread,
  listAiThreads,
} from './threads.js';
import * as threadStore from './threads.js';
import type { AiActor, AiContextPreview } from './types.js';

const RUN_ID = randomUUID().slice(0, 8);
const USER_A = `ai-task6-user-a-${RUN_ID}`;
const USER_A2 = `ai-task6-user-a2-${RUN_ID}`;
const ADMIN_A = `ai-task6-admin-a-${RUN_ID}`;
const USER_B = `ai-task6-user-b-${RUN_ID}`;
const ADMIN_B = `ai-task6-admin-b-${RUN_ID}`;
const TENANT_B = `ai-task6-tenant-b-${RUN_ID}`;
const MASTER_KEY = '66'.repeat(32);
const TITLE_SENTINEL = 'private-thread-title-sentinel-task6';
const MESSAGE_SENTINEL = 'private-thread-message-sentinel-task6';
const savedEnv = new Map<string, string | undefined>();

let tenantA: string;
let actorA: AiActor;
let actorA2: AiActor;
let adminA: AiActor;
let actorB: AiActor;
let adminB: AiActor;

function setEnv(name: string, value: string | undefined): void {
  if (!savedEnv.has(name)) savedEnv.set(name, process.env[name]);
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

async function enableHistory(tenantId: string, actor: AiActor, enabled = true): Promise<void> {
  await updateAiTenantConfig(tenantId, actor, { historyEnabled: enabled });
}

function storeFunction(name: string): (...args: any[]) => any {
  const fn = (threadStore as any)[name];
  expect(fn, `thread store export ${name} must exist`).toBeTypeOf('function');
  return fn;
}

const ASSISTANT_METADATA = {
  provider: 'openai', model: 'gpt-thread-test', source: 'env', contextPolicy: 'off',
  contextType: null, contextId: null, contextLabel: null, usagePrompt: 4, usageCompletion: 2,
  contextPreview: null,
};

const CONTEXT_PREVIEW: AiContextPreview = {
  pointer: { type: 'finding', id: 'finding-preview-fixture' },
  label: 'CVE-2099-0042 on web-01',
  policy: 'metadata_only',
  truncated: false,
  fields: ['cveId', 'packageName'],
  grounding: [
    { kind: 'finding', id: 'finding-preview-fixture', label: 'CVE-2099-0042 on web-01', href: '/findings?deviceId=device-1&q=CVE-2099-0042' },
    { kind: 'evidence', id: 'device-1', label: 'Evidence', href: '/devices/device-1#evidence' },
  ],
};

interface SeededThread {
  id: string;
}

async function seedMessage(
  thread: SeededThread,
  owner: AiActor,
  role: 'user' | 'assistant',
  text: string,
  createdAt: Date,
): Promise<string> {
  const id = `ai-task6-message-${randomUUID()}`;
  const ring = loadVaultKeyRing();
  await prisma.aiThreadMessage.create({
    data: {
      id,
      threadId: thread.id,
      role,
      textEnc: sealAiThreadText(text, aiThreadAad(owner.tenantId, owner.id, thread.id, id), ring),
      provider: 'openai',
      model: 'gpt-task6',
      source: 'user',
      contextPolicy: 'metadata_only',
      contextType: 'finding',
      contextId: 'finding-fixture',
      contextLabel: 'CVE-2099-0001',
      usagePrompt: 12,
      usageCompletion: 3,
      createdAt,
    },
  });
  return id;
}

async function seedMessages(
  thread: SeededThread,
  owner: AiActor,
  entries: Array<{ role: 'user' | 'assistant'; text: string; createdAt: Date }>,
): Promise<string[]> {
  const ring = loadVaultKeyRing();
  const ids = entries.map(() => `ai-task6-message-${randomUUID()}`);
  for (let start = 0; start < entries.length; start += 100) {
    await prisma.aiThreadMessage.createMany({
      data: entries.slice(start, start + 100).map((entry, offset) => {
        const id = ids[start + offset];
        return {
          id,
          threadId: thread.id,
          role: entry.role,
          textEnc: sealAiThreadText(entry.text, aiThreadAad(owner.tenantId, owner.id, thread.id, id), ring),
          provider: entry.role === 'assistant' ? 'openai' : null,
          model: entry.role === 'assistant' ? 'gpt-task6' : null,
          source: entry.role === 'assistant' ? 'user' : null,
          contextPolicy: entry.role === 'assistant' ? 'metadata_only' : null,
          contextType: entry.role === 'assistant' ? 'finding' : null,
          contextId: entry.role === 'assistant' ? 'finding-fixture' : null,
          contextLabel: entry.role === 'assistant' ? 'CVE-2099-0001' : null,
          usagePrompt: entry.role === 'assistant' ? 12 : null,
          usageCompletion: entry.role === 'assistant' ? 3 : null,
          createdAt: entry.createdAt,
        };
      }),
    });
  }
  return ids;
}

function auditText(events: Array<{ beforeJson: unknown; afterJson: unknown }>): string {
  return JSON.stringify(events.map((event) => ({
    before: parseJsonField(event.beforeJson),
    after: parseJsonField(event.afterJson),
  })));
}

beforeAll(async () => {
  await requireDb('AI threads');
  tenantA = await defaultTenantId();
  await prisma.tenant.create({ data: { id: TENANT_B, name: `ai-task6-${randomUUID()}` } });
  await ensureTestUser(USER_A, 'Analyst', { tenantId: tenantA });
  await ensureTestUser(USER_A2, 'Analyst', { tenantId: tenantA });
  await ensureTestUser(ADMIN_A, 'TenantAdmin', { tenantId: tenantA });
  await ensureTestUser(USER_B, 'Analyst', { tenantId: TENANT_B });
  await ensureTestUser(ADMIN_B, 'TenantAdmin', { tenantId: TENANT_B });
  actorA = { id: USER_A, email: `${USER_A}@test.local`, role: 'Analyst', tenantId: tenantA };
  actorA2 = { id: USER_A2, email: `${USER_A2}@test.local`, role: 'Analyst', tenantId: tenantA };
  adminA = { id: ADMIN_A, email: `${ADMIN_A}@test.local`, role: 'TenantAdmin', tenantId: tenantA };
  actorB = { id: USER_B, email: `${USER_B}@test.local`, role: 'Analyst', tenantId: TENANT_B };
  adminB = { id: ADMIN_B, email: `${ADMIN_B}@test.local`, role: 'TenantAdmin', tenantId: TENANT_B };
});

beforeEach(async () => {
  await prisma.aiThread.deleteMany({ where: { tenantId: { in: [tenantA, TENANT_B] } } });
  await prisma.aiTenantConfig.deleteMany({ where: { tenantId: { in: [tenantA, TENANT_B] } } });
  setEnv('VAULT_KEYS', `test:${MASTER_KEY}`);
  setEnv('VAULT_ACTIVE_KEY_ID', 'test');
  setEnv('VAULT_MASTER_KEY', undefined);
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(async () => {
  // Fixture user/tenant ids are unique per run. Remove the thread and config
  // rows this file wrote; the audit ledger is append-only, so the fixture
  // actors' events intentionally remain in this disposable per-file database
  // rather than being deleted (or orphaned by deleting their User rows).
  await prisma.aiThread.deleteMany({ where: { tenantId: { in: [tenantA, TENANT_B] } } });
  await prisma.aiTenantConfig.deleteMany({ where: { tenantId: { in: [tenantA, TENANT_B] } } });
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

describe('AI thread title derivation', () => {
  it('collapses whitespace, bounds the title to 80 characters and defaults an empty prompt', () => {
    expect(AI_THREAD_TITLE_MAX).toBe(80);
    expect(deriveAiThreadTitle('  Investigate CVE-2099-0042\n\non   web-01  '))
      .toBe('Investigate CVE-2099-0042 on web-01');
    expect(deriveAiThreadTitle('a'.repeat(200))).toHaveLength(80);
    expect(deriveAiThreadTitle('a'.repeat(80))).toBe('a'.repeat(80));
    expect(deriveAiThreadTitle('')).toBe(AI_THREAD_DEFAULT_TITLE);
    expect(deriveAiThreadTitle(undefined)).toBe(AI_THREAD_DEFAULT_TITLE);
    expect(deriveAiThreadTitle('\u0000\u0007\u200b')).toBe(AI_THREAD_DEFAULT_TITLE);

    // A surrogate pair at the boundary is dropped whole, never split in half.
    const emojiBoundary = deriveAiThreadTitle(`${'a'.repeat(79)}😀tail`);
    expect(emojiBoundary).toHaveLength(79);
    expect(emojiBoundary.endsWith('\uD83D')).toBe(false);
  });
});

describe('AI thread store', () => {
  it('creates an owner thread with a sealed title derived from the first prompt', async () => {
    await enableHistory(tenantA, adminA);
    const prompt = `  ${TITLE_SENTINEL}\n\n  `;
    const created = await createAiThread(actorA, prompt);

    expect(created).toMatchObject({
      title: TITLE_SENTINEL,
      messageCount: 0,
    });
    expect(created.id).toEqual(expect.any(String));
    expect(created.createdAt).toBeInstanceOf(Date);
    expect(created.updatedAt).toBeInstanceOf(Date);

    const row = await prisma.aiThread.findUniqueOrThrow({ where: { id: created.id } });
    expect(row).toMatchObject({ tenantId: tenantA, userId: USER_A });
    expect(isEnvelope(row.titleEnc), 'the stored title is a secret-box v2 envelope').toBe(true);
    expect(row.titleEnc).not.toContain(TITLE_SENTINEL);

    const ring = loadVaultKeyRing();
    expect(openAiThreadText(row.titleEnc, aiThreadTitleAad(tenantA, USER_A, created.id), ring))
      .toBe(TITLE_SENTINEL);
    // The title envelope is bound to its exact owner chain.
    expect(() => openAiThreadText(
      row.titleEnc,
      aiThreadTitleAad(tenantA, USER_A2, created.id),
      ring,
    )).toThrow();

    const audits = await prisma.auditEvent.findMany({
      where: { tenantId: tenantA, action: 'ai.thread_created', targetId: created.id },
    });
    expect(audits).toHaveLength(1);
    expect(auditText(audits)).not.toContain(TITLE_SENTINEL);
    expect(auditText(audits)).not.toContain(MESSAGE_SENTINEL);

    // The brief's one-argument interface still works: no first prompt means the
    // deterministic default title, sealed exactly like a derived one.
    const untitled = await createAiThread(actorA);
    expect(untitled.title).toBe(AI_THREAD_DEFAULT_TITLE);
    const untitledRow = await prisma.aiThread.findUniqueOrThrow({ where: { id: untitled.id } });
    expect(isEnvelope(untitledRow.titleEnc)).toBe(true);
    expect(openAiThreadText(
      untitledRow.titleEnc,
      aiThreadTitleAad(tenantA, USER_A, untitled.id),
      ring,
    )).toBe(AI_THREAD_DEFAULT_TITLE);
  });

  it('requires the tenant history capability, and a create writes nothing while it is off', async () => {
    const before = await prisma.aiThread.count({ where: { tenantId: tenantA } });
    await expect(createAiThread(actorA, TITLE_SENTINEL))
      .rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    expect(await prisma.aiThread.count({ where: { tenantId: tenantA } })).toBe(before);

    // Positive control: enabling the capability creates the same request.
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, TITLE_SENTINEL);
    expect(created.title).toBe(TITLE_SENTINEL);

    await enableHistory(tenantA, adminA, false);
    await expect(createAiThread(actorA, 'another prompt'))
      .rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    expect(await prisma.aiThread.count({ where: { tenantId: tenantA } })).toBe(before + 1);
  });

  it('keeps existing owner threads readable and deletable after history is disabled', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, TITLE_SENTINEL);
    await enableHistory(tenantA, adminA, false);

    expect((await listAiThreads(actorA)).threads.map((thread) => thread.id)).toEqual([created.id]);
    expect((await getAiThread(actorA, created.id)).title).toBe(TITLE_SENTINEL);
    expect(await deleteAiThread(actorA, created.id)).toBeUndefined();
    expect(await prisma.aiThread.findUnique({ where: { id: created.id } })).toBeNull();
  });

  it('lists own threads newest first with a decrypted title and message count, never a sibling or admin view', async () => {
    await enableHistory(tenantA, adminA);
    await enableHistory(TENANT_B, adminB);

    const older = await createAiThread(actorA, 'older prompt');
    const newer = await createAiThread(actorA, 'newer prompt');
    await prisma.aiThread.update({
      where: { id: older.id },
      data: { updatedAt: new Date('2020-01-01T00:00:00.000Z') },
    });
    await prisma.aiThread.update({
      where: { id: newer.id },
      data: { updatedAt: new Date('2026-01-01T00:00:00.000Z') },
    });
    await seedMessage(older, actorA, 'user', 'first turn', new Date('2020-01-01T00:00:00.000Z'));
    await seedMessage(older, actorA, 'assistant', 'second turn', new Date('2020-01-01T00:00:01.000Z'));

    const sibling = await createAiThread(actorA2, 'sibling prompt');
    const adminOwn = await createAiThread(adminA, 'admin prompt');
    const foreign = await createAiThread(actorB, 'foreign tenant prompt');

    const ownPage = await listAiThreads(actorA);
    const own = ownPage.threads;
    expect(ownPage.nextCursor).toBeNull();
    expect(own.map((thread) => thread.id)).toEqual([newer.id, older.id]);
    expect(own.map((thread) => thread.title)).toEqual(['newer prompt', 'older prompt']);
    expect(own.find((thread) => thread.id === older.id)?.messageCount).toBe(2);
    expect(own.map((thread) => thread.id)).not.toContain(sibling.id);
    expect(own.map((thread) => thread.id)).not.toContain(adminOwn.id);
    expect(own.map((thread) => thread.id)).not.toContain(foreign.id);

    // A tenant admin sees only the threads they own, never a tenant-wide list.
    expect((await listAiThreads(adminA)).threads.map((thread) => thread.id)).toEqual([adminOwn.id]);
    expect((await listAiThreads(actorA2)).threads.map((thread) => thread.id)).toEqual([sibling.id]);
    expect((await listAiThreads(actorB)).threads.map((thread) => thread.id)).toEqual([foreign.id]);
  });

  it('paginates the owner list by keyset: 100 newest, then the remainder, oldest reachable', async () => {
    expect(AI_THREAD_LIST_LIMIT).toBe(100);
    const ring = loadVaultKeyRing();
    const base = new Date('2026-06-01T00:00:00.000Z').getTime();
    const total = AI_THREAD_LIST_LIMIT + 5;
    const idFor = (index: number) => `ai-task6-list-cap-${RUN_ID}-${index}`;
    const rows = Array.from({ length: total }, (_, index) => ({
      id: idFor(index),
      tenantId: tenantA,
      userId: USER_A,
      titleEnc: sealAiThreadText(`thread ${index}`, aiThreadTitleAad(tenantA, USER_A, idFor(index)), ring),
      createdAt: new Date(base),
      updatedAt: new Date(base + index * 60_000),
    }));
    await prisma.aiThread.createMany({ data: rows });

    const first = await listAiThreads(actorA);
    expect(first.threads).toHaveLength(AI_THREAD_LIST_LIMIT);
    expect(first.threads[0].id).toBe(idFor(total - 1));
    expect(first.threads[first.threads.length - 1].id).toBe(idFor(total - AI_THREAD_LIST_LIMIT));
    expect(first.nextCursor).toBe(idFor(total - AI_THREAD_LIST_LIMIT));

    const second = await listAiThreads(actorA, first.nextCursor!);
    expect(second.threads.map((thread) => thread.id)).toEqual(
      Array.from({ length: total - AI_THREAD_LIST_LIMIT }, (_, index) => idFor(total - AI_THREAD_LIST_LIMIT - 1 - index)),
    );
    expect(second.nextCursor).toBeNull();
    expect(second.threads[second.threads.length - 1].id).toBe(idFor(0));

    // No id from the first page is repeated, and the oldest row is reachable.
    const firstIds = new Set(first.threads.map((thread) => thread.id));
    for (const thread of second.threads) expect(firstIds.has(thread.id)).toBe(false);
  });

  it('uses id desc as the keyset tiebreak when updatedAt is equal', async () => {
    const ring = loadVaultKeyRing();
    const updatedAt = new Date('2026-06-10T00:00:00.000Z');
    const ids = ['a', 'b', 'c'].map((suffix) => `ai-task6-cursor-tie-${RUN_ID}-${suffix}`);
    await prisma.aiThread.createMany({
      data: ids.map((id) => ({
        id,
        tenantId: tenantA,
        userId: USER_A,
        titleEnc: sealAiThreadText(`tie ${id}`, aiThreadTitleAad(tenantA, USER_A, id), ring),
        createdAt: updatedAt,
        updatedAt,
      })),
    });

    const first = await listAiThreads(actorA);
    expect(first.threads.map((thread) => thread.id)).toEqual([ids[2], ids[1], ids[0]]);
    expect(first.nextCursor).toBeNull();

    const afterB = await listAiThreads(actorA, ids[1]);
    expect(afterB.threads.map((thread) => thread.id)).toEqual([ids[0]]);
    expect(afterB.nextCursor).toBeNull();
    const afterA = await listAiThreads(actorA, ids[0]);
    expect(afterA.threads).toEqual([]);
    expect(afterA.nextCursor).toBeNull();
  });

  it('rejects a foreign, unknown or malformed cursor with 400 VALIDATION', async () => {
    await enableHistory(tenantA, adminA);
    const sibling = await createAiThread(actorA2, 'sibling prompt');
    for (const cursor of [sibling.id, `missing-${randomUUID()}`, '', 'x'.repeat(129), 'bad\u0000cursor']) {
      await expect(listAiThreads(actorA, cursor)).rejects.toMatchObject({ code: 'VALIDATION', status: 400 });
    }
    // Positive control: an own cursor is accepted as a boundary.
    const own = await createAiThread(actorA, 'own prompt');
    const page = await listAiThreads(actorA, own.id);
    expect(page.threads).toEqual([]);
    expect(page.nextCursor).toBeNull();
  });

  it('keeps the newest 500 messages while reporting the full visible count', async () => {
    expect(AI_THREAD_DETAIL_MESSAGE_LIMIT).toBe(500);
    expect(AI_THREAD_DETAIL_BYTE_LIMIT).toBe(1_048_576);
    const ring = loadVaultKeyRing();
    const threadId = `ai-task6-detail-cap-${RUN_ID}`;
    await prisma.aiThread.create({
      data: {
        id: threadId,
        tenantId: tenantA,
        userId: USER_A,
        titleEnc: sealAiThreadText('long conversation', aiThreadTitleAad(tenantA, USER_A, threadId), ring),
        updatedAt: new Date('2026-07-01T00:00:00.000Z'),
      },
    });
    const total = AI_THREAD_DETAIL_MESSAGE_LIMIT + 5;
    const base = new Date('2026-07-01T00:00:00.000Z').getTime();
    const messages = Array.from({ length: total }, (_, index) => {
      const id = `ai-task6-detail-cap-msg-${RUN_ID}-${index}`;
      return {
        id,
        threadId,
        role: 'user',
        textEnc: sealAiThreadText(`message ${index}`, aiThreadAad(tenantA, USER_A, threadId, id), ring),
        createdAt: new Date(base + index * 1_000),
      };
    });
    for (let start = 0; start < messages.length; start += 100) {
      await prisma.aiThreadMessage.createMany({ data: messages.slice(start, start + 100) });
    }

    const detail = await getAiThread(actorA, threadId);
    expect(detail.messageCount).toBe(total);
    expect(detail.messages).toHaveLength(AI_THREAD_DETAIL_MESSAGE_LIMIT);
    expect(detail.messages[0].text).toBe(`message ${total - AI_THREAD_DETAIL_MESSAGE_LIMIT}`);
    expect(detail.messages[detail.messages.length - 1].text).toBe(`message ${total - 1}`);
    expect(detail.messages.map((message) => message.text)).not.toContain('message 0');
    expect(detail.truncated).toBe(true);
  });

  it('stops before decrypting an oversized older row and reports truncation', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'byte budget older');
    const base = Date.parse('2026-07-02T00:00:00.000Z');
    const hugeId = `ai-task6-byte-old-${RUN_ID}`;
    await prisma.aiThreadMessage.create({
      data: {
        id: hugeId,
        threadId: created.id,
        role: 'user',
        // Deliberately not a valid envelope: if the detail reader decrypts a
        // row the byte budget already rejected, this test fails as unreadable.
        textEnc: 'f'.repeat(AI_THREAD_DETAIL_BYTE_LIMIT * 2 + 2),
        createdAt: new Date(base),
      },
    });
    await seedMessage(created, actorA, 'user', 'newer small one', new Date(base + 1_000));
    await seedMessage(created, actorA, 'user', 'newer small two', new Date(base + 2_000));

    const detail = await getAiThread(actorA, created.id);
    expect(detail.messageCount).toBe(3);
    expect(detail.messages.map((message) => message.text)).toEqual(['newer small one', 'newer small two']);
    expect(detail.truncated).toBe(true);
  });

  it('always returns an oversized newest message and truncates older rows', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'byte budget newest');
    const base = Date.parse('2026-07-03T00:00:00.000Z');
    await seedMessage(created, actorA, 'user', 'older small answer', new Date(base));
    const hugeId = `ai-task6-byte-new-${RUN_ID}`;
    const hugeText = 'x'.repeat(AI_THREAD_DETAIL_BYTE_LIMIT + 1);
    await prisma.aiThreadMessage.create({
      data: {
        id: hugeId,
        threadId: created.id,
        role: 'assistant',
        textEnc: sealAiThreadText(
          hugeText,
          aiThreadAad(tenantA, actorA.id, created.id, hugeId),
          loadVaultKeyRing(),
        ),
        provider: 'openai',
        model: 'gpt-task6',
        createdAt: new Date(base + 1_000),
      },
    });

    const detail = await getAiThread(actorA, created.id);
    expect(detail.messageCount).toBe(2);
    expect(detail.messages).toHaveLength(1);
    expect(detail.messages[0].text).toBe(hugeText);
    expect(detail.truncated).toBe(true);
  });

  it('excludes reserved placeholders from the detail count and byte-budget result', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'placeholder budget');
    await seedMessage(created, actorA, 'user', 'visible one', new Date('2026-07-04T00:00:00.000Z'));
    await seedMessage(created, actorA, 'assistant', 'visible two', new Date('2026-07-04T00:00:01.000Z'));
    const placeholderId = `ai-task6-placeholder-${RUN_ID}`;
    await prisma.aiThreadMessage.create({
      data: {
        id: placeholderId,
        threadId: created.id,
        role: 'assistant',
        textEnc: sealAiThreadText(
          '',
          aiThreadAad(tenantA, actorA.id, created.id, placeholderId),
          loadVaultKeyRing(),
        ),
        reservedAt: new Date(),
        expiresAt: new Date(Date.now() + 60_000),
        createdAt: new Date('2026-07-04T00:00:02.000Z'),
      },
    });

    const detail = await getAiThread(actorA, created.id);
    expect(detail.messageCount).toBe(2);
    expect(detail.messages.map((message) => message.text)).toEqual(['visible one', 'visible two']);
    expect(detail.truncated).toBe(false);
  });

  it('finishes a turn reserved before history is disabled, then refuses new thread work', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'mid-turn history change');
    const reserve = storeFunction('appendAiThreadUserMessage');
    const complete = storeFunction('completeAiThreadAssistantMessage');
    const reserveMode = storeFunction('reserveAiThreadModeTurn');
    const reservation = await reserve(actorA, created.id, 'reserved before disable', 10 * 60 * 1_000);

    await enableHistory(tenantA, adminA, false);
    await complete(actorA, created.id, reservation.assistantId, 'persisted after disable', ASSISTANT_METADATA);

    const detail = await getAiThread(actorA, created.id);
    expect(detail.messages.map((message) => [message.role, message.text])).toEqual([
      ['user', 'reserved before disable'],
      ['assistant', 'persisted after disable'],
    ]);
    await expect(reserve(actorA, created.id, 'new append after disable', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    await expect(reserveMode(actorA, created.id, 'regenerate', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
    await expect(createAiThread(actorA, 'new thread after disable'))
      .rejects.toMatchObject({ code: 'AI_FORBIDDEN', status: 403 });
  });

  it('reads and decrypts own messages with their metadata, and answers every foreign or unknown id with 404', async () => {
    await enableHistory(tenantA, adminA);
    await enableHistory(TENANT_B, adminB);
    const created = await createAiThread(actorA, TITLE_SENTINEL);
    const firstAt = new Date('2026-02-01T00:00:00.000Z');
    const secondAt = new Date('2026-02-01T00:00:01.000Z');
    await seedMessage(created, actorA, 'user', 'user turn text', firstAt);
    await seedMessage(created, actorA, 'assistant', 'assistant turn text', secondAt);

    // Positive control: the owner reads the thread before each refusal below.
    const detail = await getAiThread(actorA, created.id);
    expect(detail).toMatchObject({
      id: created.id,
      title: TITLE_SENTINEL,
      messageCount: 2,
      truncated: false,
    });
    expect(detail.messages.map((message) => [message.role, message.text])).toEqual([
      ['user', 'user turn text'],
      ['assistant', 'assistant turn text'],
    ]);
    expect(detail.messages[1]).toMatchObject({
      provider: 'openai',
      model: 'gpt-task6',
      source: 'user',
      contextPolicy: 'metadata_only',
      contextType: 'finding',
      contextId: 'finding-fixture',
      contextLabel: 'CVE-2099-0001',
      usagePrompt: 12,
      usageCompletion: 3,
    });
    expect(detail.messages[1].createdAt).toEqual(secondAt);

    const sibling = await createAiThread(actorA2, 'sibling prompt');
    const foreign = await createAiThread(actorB, 'foreign tenant prompt');
    for (const id of [sibling.id, foreign.id, `missing-${randomUUID()}`]) {
      await expect(getAiThread(actorA, id)).rejects.toMatchObject({ code: 'NOT_FOUND', status: 404 });
    }
    // The same rows are readable by their actual owners, so the 404s are scoped, not missing data.
    expect((await getAiThread(actorA2, sibling.id)).title).toBe('sibling prompt');
    expect((await getAiThread(actorB, foreign.id)).title).toBe('foreign tenant prompt');
  });

  it('deletes an own thread with its messages and gives the same 404 for deleted, foreign and unknown ids', async () => {
    await enableHistory(tenantA, adminA);
    await enableHistory(TENANT_B, adminB);
    const created = await createAiThread(actorA, TITLE_SENTINEL);
    await seedMessage(created, actorA, 'user', MESSAGE_SENTINEL, new Date('2026-03-01T00:00:00.000Z'));

    expect(await deleteAiThread(actorA, created.id)).toBeUndefined();
    expect(await prisma.aiThread.findUnique({ where: { id: created.id } })).toBeNull();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(0);

    const deletionAudits = await prisma.auditEvent.findMany({
      where: { tenantId: tenantA, action: 'ai.thread_deleted', targetId: created.id },
    });
    expect(deletionAudits).toHaveLength(1);
    expect(parseJsonField(deletionAudits[0].beforeJson)).toEqual({ messageCount: 1 });
    expect(auditText(deletionAudits)).not.toContain(TITLE_SENTINEL);
    expect(auditText(deletionAudits)).not.toContain(MESSAGE_SENTINEL);

    const sibling = await createAiThread(actorA2, 'sibling prompt');
    const foreign = await createAiThread(actorB, 'foreign tenant prompt');
    const missingId = `missing-${randomUUID()}`;
    const errors: Array<{ message: string; code?: string; status?: number }> = [];
    for (const id of [created.id, sibling.id, foreign.id, missingId]) {
      // Previously-deleted own id, same-tenant foreign id, foreign-tenant id and
      // never-existing id must all be indistinguishable to the caller.
      const error = await deleteAiThread(actorA, id).then(
        () => { throw new Error(`DELETE unexpectedly succeeded for ${id}`); },
        (caught) => caught as { message: string; code?: string; status?: number },
      );
      errors.push(error);
    }
    for (const error of errors) {
      expect(error).toMatchObject({ code: 'NOT_FOUND', status: 404, message: 'AI thread not found' });
    }
    const shapes = errors.map((error) => `${error.code}|${error.status}|${error.message}`);
    expect(new Set(shapes).size, 'DELETE reveals foreign/unknown/deleted existence').toBe(1);
    expect(await prisma.aiThread.findUnique({ where: { id: sibling.id } })).not.toBeNull();
    expect(await prisma.aiThread.findUnique({ where: { id: foreign.id } })).not.toBeNull();

    // Positive control: the refused rows are real and their owners can delete them.
    expect(await deleteAiThread(actorA2, sibling.id)).toBeUndefined();
    expect(await deleteAiThread(actorB, foreign.id)).toBeUndefined();
  });

  it('conditional delete removes only an empty thread and refuses a reserved turn', async () => {
    await enableHistory(tenantA, adminA);
    const empty = await createAiThread(actorA, 'empty cleanup');
    expect(await deleteAiThread(actorA, empty.id, { onlyIfEmpty: true })).toBeUndefined();
    expect(await prisma.aiThread.findUnique({ where: { id: empty.id } })).toBeNull();

    const created = await createAiThread(actorA, 'reserved cleanup');
    const reservation = await threadStore.appendAiThreadUserMessage(
      actorA,
      created.id,
      'in flight',
      10 * 60 * 1_000,
    );
    await expect(deleteAiThread(actorA, created.id, { onlyIfEmpty: true }))
      .rejects.toMatchObject({ code: 'CONFLICT', status: 409 });
    expect(await prisma.aiThread.findUnique({ where: { id: created.id } })).not.toBeNull();
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(2);

    // The reserved turn survives the refused cleanup and can settle normally.
    await threadStore.deleteAiThreadAssistantPlaceholder(actorA, created.id, reservation.assistantId);
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(1);
    expect((await getAiThread(actorA, created.id)).messageCount).toBe(1);
  });

  it('fails closed instead of returning a title or message that cannot be opened', async () => {
    await enableHistory(tenantA, adminA);
    const valid = await createAiThread(actorA, 'valid prompt');
    expect((await getAiThread(actorA, valid.id)).title).toBe('valid prompt');

    const plaintextTitleId = `ai-task6-plaintext-${randomUUID()}`;
    await prisma.aiThread.create({
      data: { id: plaintextTitleId, tenantId: tenantA, userId: USER_A, titleEnc: TITLE_SENTINEL },
    });
    await expect(getAiThread(actorA, plaintextTitleId))
      .rejects.toMatchObject({ code: 'AI_KEY_STORAGE_UNAVAILABLE', status: 503 });
    await expect(listAiThreads(actorA))
      .rejects.toMatchObject({ code: 'AI_KEY_STORAGE_UNAVAILABLE', status: 503 });

    const corruptMessage = await createAiThread(actorA, 'message prompt');
    await prisma.aiThreadMessage.create({
      data: { id: `ai-task6-corrupt-${randomUUID()}`, threadId: corruptMessage.id, role: 'user', textEnc: MESSAGE_SENTINEL },
    });
    await expect(getAiThread(actorA, corruptMessage.id))
      .rejects.toMatchObject({ code: 'AI_KEY_STORAGE_UNAVAILABLE', status: 503 });
  });

  it('reaps a crashed turn placeholder without deleting its retained user message', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const reservation = await reserve(actorA, created.id, 'crashed user turn', 10 * 60 * 1_000);
    const placeholder = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: reservation.assistantId } });
    expect(placeholder.reservedAt).toBeInstanceOf(Date);
    expect(placeholder.expiresAt).toBeInstanceOf(Date);
    expect(placeholder.expiresAt!.getTime() - placeholder.reservedAt!.getTime()).toBe(10 * 60 * 1_000);

    const expiredAt = new Date(Date.now() - 1);
    await prisma.aiThreadMessage.update({ where: { id: placeholder.id }, data: { expiresAt: expiredAt } });
    const reap = storeFunction('reapExpiredAiThreadReservations');
    expect(await reap(Date.now())).toEqual({ deleted: 1 });
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: placeholder.id } })).toBeNull();
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: reservation.userId } })).not.toBeNull();
    expect(await reap(Date.now())).toEqual({ deleted: 0 });
  });

  it('recovers after repeated cleanup failures when the lease reaper runs', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const cleanup = storeFunction('deleteAiThreadAssistantPlaceholder');
    const reservation = await reserve(actorA, created.id, 'cleanup retry turn', 10 * 60 * 1_000);
    const trigger = `ai_task7_cleanup_fail_${randomUUID().replaceAll('-', '')}`;
    await prisma.$executeRawUnsafe(
      `CREATE TRIGGER "${trigger}" BEFORE DELETE ON "AiThreadMessage" ` +
      `BEGIN SELECT RAISE(ABORT, 'cleanup-failure-sentinel'); END`,
    );
    try {
      await expect(cleanup(actorA, created.id, reservation.assistantId)).rejects.toMatchObject({ code: 'DB_UNAVAILABLE' });
      await expect(cleanup(actorA, created.id, reservation.assistantId)).rejects.toMatchObject({ code: 'DB_UNAVAILABLE' });
    } finally {
      await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "${trigger}"`);
    }
    const placeholder = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: reservation.assistantId } });
    expect(placeholder).not.toBeNull();
    const reap = storeFunction('reapExpiredAiThreadReservations');
    expect(await reap(placeholder.expiresAt!.getTime() + 1)).toEqual({ deleted: 1 });
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: placeholder.id } })).toBeNull();
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: reservation.userId } })).not.toBeNull();
  });

  it('reaps an expired placeholder under the parent lock before admitting a new turn', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const first = await reserve(actorA, created.id, 'expired turn', 10 * 60 * 1_000);
    const past = new Date(Date.now() - 60_000);
    await prisma.aiThreadMessage.update({
      where: { id: first.assistantId },
      data: { reservedAt: past, expiresAt: new Date(Date.now() - 1) },
    });

    const second = await reserve(actorA, created.id, 'fresh turn', 10 * 60 * 1_000);
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: first.assistantId } })).toBeNull();
    const live = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: second.assistantId } });
    expect(live.reservedAt).toBeInstanceOf(Date);
    expect(live.expiresAt).toBeInstanceOf(Date);
    expect(live.expiresAt!.getTime()).toBeGreaterThan(Date.now());
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id, role: 'user' } })).toBe(2);
  });

  it('does not let cleanup delete a completed placeholder or fill a reaped placeholder', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const complete = storeFunction('completeAiThreadAssistantMessage');
    const cleanup = storeFunction('deleteAiThreadAssistantPlaceholder');
    const reap = storeFunction('reapExpiredAiThreadReservations');

    const completed = await reserve(actorA, created.id, 'complete first', 10 * 60 * 1_000);
    await complete(actorA, created.id, completed.assistantId, 'completed answer', ASSISTANT_METADATA);
    await cleanup(actorA, created.id, completed.assistantId);
    const filled = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: completed.assistantId } });
    expect(filled).toMatchObject({ provider: 'openai', model: 'gpt-thread-test', reservedAt: null, expiresAt: null });

    const reaped = await reserve(actorA, created.id, 'reap first', 10 * 60 * 1_000);
    const placeholder = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: reaped.assistantId } });
    expect(await reap(placeholder.expiresAt!.getTime() + 1)).toEqual({ deleted: 1 });
    await expect(complete(actorA, created.id, reaped.assistantId, 'late answer', ASSISTANT_METADATA))
      .rejects.toMatchObject({ code: 'CONFLICT', status: 409 });
    await expect(cleanup(actorA, created.id, reaped.assistantId)).resolves.toBeUndefined();
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: reaped.assistantId } })).toBeNull();
  });

  it('orders two completed turns monotonically when both start in the same millisecond', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA);
    const fixedNow = Date.now();
    vi.spyOn(Date, 'now').mockReturnValue(fixedNow);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const complete = storeFunction('completeAiThreadAssistantMessage');
    const first = await reserve(actorA, created.id, 'first same-ms turn', 10 * 60 * 1_000);
    await complete(actorA, created.id, first.assistantId, 'first answer', ASSISTANT_METADATA);
    const second = await reserve(actorA, created.id, 'second same-ms turn', 10 * 60 * 1_000);
    await complete(actorA, created.id, second.assistantId, 'second answer', ASSISTANT_METADATA);

    const rows = await prisma.aiThreadMessage.findMany({
      where: { threadId: created.id },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    expect(rows.map((row) => row.id)).toEqual([first.userId, first.assistantId, second.userId, second.assistantId]);
    expect(rows.map((row) => row.createdAt.getTime())).toEqual([
      fixedNow, fixedNow + 1, fixedNow + 2, fixedNow + 3,
    ]);
  });

  it('round-trips the exact values-free context preview on assistant completion', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const complete = storeFunction('completeAiThreadAssistantMessage');
    const reservation = await reserve(actorA, created.id, 'preview turn', 10 * 60 * 1_000);
    await complete(actorA, created.id, reservation.assistantId, 'preview answer', {
      ...ASSISTANT_METADATA,
      contextPreview: CONTEXT_PREVIEW,
    });

    const stored = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: reservation.assistantId } });
    expect(stored.contextPreviewJson).not.toBeNull();
    expect(JSON.parse(stored.contextPreviewJson!)).toEqual(CONTEXT_PREVIEW);
    const detail = await getAiThread(actorA, created.id);
    expect(detail.messages.find((message) => message.role === 'user')?.contextPreview).toBeNull();
    expect(detail.messages.find((message) => message.role === 'assistant')?.contextPreview).toEqual(CONTEXT_PREVIEW);
  });

  it('keeps null previews readable for completed and old message rows', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const complete = storeFunction('completeAiThreadAssistantMessage');
    const reservation = await reserve(actorA, created.id, 'null preview turn', 10 * 60 * 1_000);
    await complete(actorA, created.id, reservation.assistantId, 'null preview answer', ASSISTANT_METADATA);
    const completed = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: reservation.assistantId } });
    expect(completed.contextPreviewJson).toBeNull();

    const legacy = await createAiThread(actorA, 'legacy row');
    await seedMessage(legacy, actorA, 'assistant', 'old answer', new Date('2026-01-01T00:00:00.000Z'));
    const detail = await getAiThread(actorA, legacy.id);
    expect(detail.messages[0].contextPreview).toBeNull();
    expect((await getAiThread(actorA, created.id)).messages[1].contextPreview).toBeNull();
  });

  it('fails closed on malformed JSON and invalid stored preview shapes', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'malformed preview');
    const assistantId = await seedMessage(created, actorA, 'assistant', 'answer', new Date('2026-01-01T00:00:00.000Z'));
    expect((await getAiThread(actorA, created.id)).messages[0].contextPreview).toBeNull();

    const invalidValues = [
      '{not-json',
      JSON.stringify({ ...CONTEXT_PREVIEW, policy: 'invalid-policy' }),
      JSON.stringify({ ...CONTEXT_PREVIEW, grounding: [{ kind: 'unknown', id: 'x', label: 'x', href: '/x' }] }),
      JSON.stringify({ ...CONTEXT_PREVIEW, unexpected: 'extra-field' }),
    ];
    for (const contextPreviewJson of invalidValues) {
      await prisma.aiThreadMessage.update({ where: { id: assistantId }, data: { contextPreviewJson } });
      await expect(getAiThread(actorA, created.id))
        .rejects.toMatchObject({ code: 'AI_KEY_STORAGE_UNAVAILABLE', status: 503 });
    }
  });

  it('retry reserves one assistant placeholder from stored text without appending a user turn', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'stored retry prompt');
    const userId = await seedMessage(created, actorA, 'user', 'stored retry prompt', new Date('2026-01-01T00:00:00.000Z'));
    const reserveMode = storeFunction('reserveAiThreadModeTurn');
    const complete = storeFunction('completeAiThreadAssistantMessage');

    const reservation = await reserveMode(actorA, created.id, 'retry', 10 * 60 * 1_000);
    expect(reservation).toMatchObject({
      kind: 'retry',
      userText: 'stored retry prompt',
      history: [],
    });
    expect(reservation.assistantId).not.toBe(userId);

    const rows = await prisma.aiThreadMessage.findMany({
      where: { threadId: created.id },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    expect(rows.map((row) => row.role)).toEqual(['user', 'assistant']);
    expect(rows.filter((row) => row.role === 'user')).toHaveLength(1);
    const placeholder = rows[1];
    expect(placeholder).toMatchObject({ provider: null, model: null });
    expect(placeholder.reservedAt).toBeInstanceOf(Date);
    expect(placeholder.expiresAt).toBeInstanceOf(Date);
    expect(openAiThreadText(
      placeholder.textEnc,
      aiThreadAad(tenantA, actorA.id, created.id, placeholder.id),
      loadVaultKeyRing(),
    )).toBe('');
    const pendingDetail = await getAiThread(actorA, created.id);
    expect(pendingDetail.messages.map((message) => message.role)).toEqual(['user']);
    expect(pendingDetail.messageCount).toBe(1);

    await complete(actorA, created.id, reservation.assistantId, 'retry answer', ASSISTANT_METADATA);
    const completed = await getAiThread(actorA, created.id);
    expect(completed.messages.map((message) => [message.role, message.text])).toEqual([
      ['user', 'stored retry prompt'],
      ['assistant', 'retry answer'],
    ]);
    expect(completed.messages.filter((message) => message.role === 'user')).toHaveLength(1);
  });

  it('retry fails closed unless the newest visible turn is an unanswered user message', async () => {
    await enableHistory(tenantA, adminA);
    const reserveMode = storeFunction('reserveAiThreadModeTurn');
    const empty = await createAiThread(actorA);
    await expect(reserveMode(actorA, empty.id, 'retry', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_THREAD_TURN_STATE', status: 409 });

    const answered = await createAiThread(actorA, 'answered');
    await seedMessage(answered, actorA, 'user', 'question', new Date('2026-01-01T00:00:00.000Z'));
    await seedMessage(answered, actorA, 'assistant', 'answer', new Date('2026-01-01T00:00:01.000Z'));
    await expect(reserveMode(actorA, answered.id, 'retry', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_THREAD_TURN_STATE', status: 409 });
    expect(await prisma.aiThreadMessage.count({ where: { threadId: answered.id } })).toBe(2);
  });

  it('regenerate reserves the newest assistant row in place and keeps its old answer visible', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'regenerate prompt');
    await seedMessage(created, actorA, 'user', 'regenerate prompt', new Date('2026-01-01T00:00:00.000Z'));
    const assistantId = await seedMessage(created, actorA, 'assistant', 'old answer', new Date('2026-01-01T00:00:01.000Z'));
    const original = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: assistantId } });
    const reserveMode = storeFunction('reserveAiThreadModeTurn');
    const complete = storeFunction('completeAiThreadAssistantMessage');

    const reservation = await reserveMode(actorA, created.id, 'regenerate', 10 * 60 * 1_000);
    expect(reservation).toMatchObject({
      assistantId,
      kind: 'regenerate',
      userText: 'regenerate prompt',
      history: [],
    });
    const reserved = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: assistantId } });
    expect(reserved.textEnc).toBe(original.textEnc);
    expect(reserved).toMatchObject({
      provider: original.provider,
      model: original.model,
      source: original.source,
      contextPolicy: original.contextPolicy,
      usagePrompt: original.usagePrompt,
      usageCompletion: original.usageCompletion,
    });
    expect(reserved.reservedAt).toBeInstanceOf(Date);
    expect(reserved.expiresAt).toBeInstanceOf(Date);
    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(2);

    const pendingDetail = await getAiThread(actorA, created.id);
    expect(pendingDetail.messages.map((message) => [message.role, message.text])).toEqual([
      ['user', 'regenerate prompt'],
      ['assistant', 'old answer'],
    ]);

    await complete(actorA, created.id, assistantId, 'new answer', {
      ...ASSISTANT_METADATA,
      model: 'gpt-regenerated',
    });
    const rows = await prisma.aiThreadMessage.findMany({
      where: { threadId: created.id },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    });
    expect(rows).toHaveLength(2);
    expect(rows[1].id).toBe(assistantId);
    expect(openAiThreadText(
      rows[1].textEnc,
      aiThreadAad(tenantA, actorA.id, created.id, assistantId),
      loadVaultKeyRing(),
    )).toBe('new answer');
    expect(rows[1]).toMatchObject({ model: 'gpt-regenerated', reservedAt: null, expiresAt: null });
    const detail = await getAiThread(actorA, created.id);
    expect(detail.messages.map((message) => [message.role, message.text])).toEqual([
      ['user', 'regenerate prompt'],
      ['assistant', 'new answer'],
    ]);
  });

  it('regenerate fails closed unless an assistant follows a stored user turn', async () => {
    await enableHistory(tenantA, adminA);
    const reserveMode = storeFunction('reserveAiThreadModeTurn');
    const userOnly = await createAiThread(actorA, 'user only');
    await seedMessage(userOnly, actorA, 'user', 'question', new Date('2026-01-01T00:00:00.000Z'));
    await expect(reserveMode(actorA, userOnly.id, 'regenerate', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_THREAD_TURN_STATE', status: 409 });

    const assistantOnly = await createAiThread(actorA, 'assistant only');
    await seedMessage(assistantOnly, actorA, 'assistant', 'orphan answer', new Date('2026-01-01T00:00:00.000Z'));
    await expect(reserveMode(actorA, assistantOnly.id, 'regenerate', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_THREAD_TURN_STATE', status: 409 });
    expect(await prisma.aiThreadMessage.count({ where: { threadId: assistantOnly.id } })).toBe(1);
  });

  it('mode reservations reject a live turn with AI_THREAD_TURN_IN_PROGRESS', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const reserveMode = storeFunction('reserveAiThreadModeTurn');
    const cleanup = storeFunction('deleteAiThreadAssistantPlaceholder');

    const normal = await reserve(actorA, created.id, 'normal turn', 10 * 60 * 1_000);
    await expect(reserveMode(actorA, created.id, 'retry', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_THREAD_TURN_IN_PROGRESS', status: 409 });
    await expect(reserve(actorA, created.id, 'second normal turn', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_THREAD_TURN_IN_PROGRESS', status: 409 });

    await cleanup(actorA, created.id, normal.assistantId);
    const retry = await reserveMode(actorA, created.id, 'retry', 10 * 60 * 1_000);
    await expect(reserveMode(actorA, created.id, 'retry', 10 * 60 * 1_000))
      .rejects.toMatchObject({ code: 'AI_THREAD_TURN_IN_PROGRESS', status: 409 });
    await cleanup(actorA, created.id, retry.assistantId);

    expect(await prisma.aiThreadMessage.count({ where: { threadId: created.id } })).toBe(1);
  });

  it('cleanup releases regeneration leases without changing the old answer', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'cleanup regeneration');
    await seedMessage(created, actorA, 'user', 'cleanup prompt', new Date('2026-01-01T00:00:00.000Z'));
    const assistantId = await seedMessage(created, actorA, 'assistant', 'old cleanup answer', new Date('2026-01-01T00:00:01.000Z'));
    const reserveMode = storeFunction('reserveAiThreadModeTurn');
    const cleanup = storeFunction('deleteAiThreadAssistantPlaceholder');
    const complete = storeFunction('completeAiThreadAssistantMessage');

    await reserveMode(actorA, created.id, 'regenerate', 10 * 60 * 1_000);
    await cleanup(actorA, created.id, assistantId);
    const released = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: assistantId } });
    expect(released).toMatchObject({ reservedAt: null, expiresAt: null, provider: 'openai', model: 'gpt-task6' });
    expect((await getAiThread(actorA, created.id)).messages[1].text).toBe('old cleanup answer');
    await expect(complete(actorA, created.id, assistantId, 'late regeneration', ASSISTANT_METADATA))
      .rejects.toMatchObject({ code: 'CONFLICT', status: 409 });
    expect((await getAiThread(actorA, created.id)).messages[1].text).toBe('old cleanup answer');
  });

  it('the reaper deletes expired placeholders and releases expired regeneration leases', async () => {
    await enableHistory(tenantA, adminA);
    const reserve = storeFunction('appendAiThreadUserMessage');
    const reserveMode = storeFunction('reserveAiThreadModeTurn');
    const reap = storeFunction('reapExpiredAiThreadReservations');

    const placeholderThread = await createAiThread(actorA);
    const placeholder = await reserve(actorA, placeholderThread.id, 'expired placeholder', 10 * 60 * 1_000);
    await prisma.aiThreadMessage.update({
      where: { id: placeholder.assistantId },
      data: { reservedAt: new Date(Date.now() - 60_000), expiresAt: new Date(Date.now() - 1) },
    });

    const regenerationThread = await createAiThread(actorA, 'expired regeneration');
    await seedMessage(regenerationThread, actorA, 'user', 'regenerate prompt', new Date('2026-01-01T00:00:00.000Z'));
    const assistantId = await seedMessage(regenerationThread, actorA, 'assistant', 'old reaped answer', new Date('2026-01-01T00:00:01.000Z'));
    await reserveMode(actorA, regenerationThread.id, 'regenerate', 10 * 60 * 1_000);
    await prisma.aiThreadMessage.update({
      where: { id: assistantId },
      data: { reservedAt: new Date(Date.now() - 60_000), expiresAt: new Date(Date.now() - 1) },
    });

    expect(await reap(Date.now())).toEqual({ deleted: 1 });
    expect(await prisma.aiThreadMessage.findUnique({ where: { id: placeholder.assistantId } })).toBeNull();
    const preserved = await prisma.aiThreadMessage.findUniqueOrThrow({ where: { id: assistantId } });
    expect(preserved).toMatchObject({ reservedAt: null, expiresAt: null, provider: 'openai', model: 'gpt-task6' });
    expect((await getAiThread(actorA, regenerationThread.id)).messages[1].text).toBe('old reaped answer');
  });

  it('decrypts stored mode history server-side and bounds it to the newest 20 visible messages', async () => {
    await enableHistory(tenantA, adminA);
    const created = await createAiThread(actorA, 'bounded history');
    const base = Date.parse('2026-01-01T00:00:00.000Z');
    await seedMessages(created, actorA, Array.from({ length: 25 }, (_, index) => ({
      role: 'user' as const,
      text: `stored message ${index}`,
      createdAt: new Date(base + index * 1_000),
    })));
    const reserveMode = storeFunction('reserveAiThreadModeTurn');

    const reservation = await reserveMode(actorA, created.id, 'retry', 10 * 60 * 1_000);
    expect(reservation.userText).toBe('stored message 24');
    expect(reservation.history).toHaveLength(19);
    expect(reservation.history[0]).toEqual({ role: 'user', content: 'stored message 5' });
    expect(reservation.history[reservation.history.length - 1]).toEqual({ role: 'user', content: 'stored message 23' });
  });
});
