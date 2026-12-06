import { randomUUID } from 'node:crypto';
import type { AiThread, AiThreadMessage, Prisma } from '@prisma/client';
import { z } from 'zod';
import { prisma } from '../../lib/prisma.js';
import { hasConfiguredDatabase, withDb, withDbWrite, withDurableWrite } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { loadVaultKeyRing, type VaultKeyRing } from '../../lib/secret-box.js';
import { getEffectiveAiConfig } from './config.js';
import { aiThreadAad, aiThreadTitleAad, openAiThreadText, sealAiThreadText } from './crypto.js';
import { AiError } from './errors.js';
import type { AiActor, AiContextPreview } from './types.js';

/** The console shows one line per thread; a long first prompt is truncated once, server-side. */
export const AI_THREAD_TITLE_MAX = 80;
export const AI_THREAD_DEFAULT_TITLE = 'New conversation';
/**
 * Bounds for the read paths, exported so Task 7 enforces the same conversation
 * ceiling when it persists turns. A thread list is capped to the newest 100
 * threads; a thread detail returns the newest messages within 500 rows and a
 * 1 MiB pre-decrypt byte budget, ascending, with `truncated` naming omitted
 * older turns and the total `messageCount` reported separately.
 */
export const AI_THREAD_LIST_LIMIT = 100;
export const AI_THREAD_DETAIL_MESSAGE_LIMIT = 500;
/**
 * Bounds decryption and response bytes for one owner-detail read. The first
 * page still materializes at most 100 encrypted rows before the budget stops
 * the loop, so this is not a bound on the database page itself.
 */
export const AI_THREAD_DETAIL_BYTE_LIMIT = 1_048_576;
const AI_THREAD_DETAIL_PAGE_SIZE = 100;
/** Matches the chat request's own prompt bound, so a saved conversation cannot be larger than a turn. */
const AI_THREAD_PROMPT_MAX = 4000;
const AI_THREAD_ID_MAX = 128;

const UNSAFE_TITLE_CHARACTERS = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+/g;

const aiContextPreviewSchema = z.object({
  pointer: z.object({
    type: z.enum(['finding', 'device']),
    id: z.string().min(1),
  }).strict(),
  label: z.string(),
  policy: z.enum(['off', 'metadata_only', 'full']),
  truncated: z.boolean(),
  fields: z.array(z.string().min(1)),
  grounding: z.array(z.object({
    kind: z.enum(['finding', 'device', 'evidence', 'task']),
    id: z.string().min(1),
    label: z.string(),
    href: z.string().min(1),
  }).strict()).max(5),
}).strict();

function serializeAiContextPreview(preview: AiContextPreview | null): string | null {
  if (preview === null) return null;
  const parsed = aiContextPreviewSchema.safeParse(preview);
  if (!parsed.success) throw new VmrError('VALIDATION', 'AI context preview is invalid');
  return JSON.stringify(parsed.data);
}

function parseAiContextPreview(json: string | null): AiContextPreview | null {
  if (json === null) return null;
  try {
    const parsed = aiContextPreviewSchema.safeParse(JSON.parse(json));
    if (!parsed.success) throw new Error('invalid context preview shape');
    return parsed.data;
  } catch {
    throw threadUnreadable();
  }
}

/** One thread's owner-facing metadata. The title is decrypted for the owner only. */
export interface AiThreadMetadata {
  id: string;
  title: string;
  createdAt: Date;
  updatedAt: Date;
  messageCount: number;
}

/** One decrypted message plus the non-secret per-turn metadata Task 7 stamps on it. */
export interface AiThreadMessageMetadata {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  provider: string | null;
  model: string | null;
  source: string | null;
  contextPolicy: string | null;
  contextType: string | null;
  contextId: string | null;
  contextLabel: string | null;
  usagePrompt: number | null;
  usageCompletion: number | null;
  contextPreview: AiContextPreview | null;
  createdAt: Date;
}

export interface AiThreadDetail extends AiThreadMetadata {
  messages: AiThreadMessageMetadata[];
  /** True when older turns were omitted by the byte budget or row ceiling. */
  truncated: boolean;
}

/** Non-secret assistant-turn metadata stored beside its sealed text. */
export interface AiThreadAssistantMetadata {
  provider: string;
  model: string;
  source: string;
  contextPolicy: string;
  contextType: string | null;
  contextId: string | null;
  contextLabel: string | null;
  usagePrompt: number;
  usageCompletion: number;
  contextPreview: AiContextPreview | null;
}

/** Both durable rows committed before provider work for one persisted turn. */
export interface AiThreadTurnReservation {
  userId: string;
  assistantId: string;
}

export const AI_THREAD_RESERVATION_MIN_LEASE_MS = 10 * 60 * 1_000;

export type AiThreadMode = 'retry' | 'regenerate';

export interface AiThreadModeReservation {
  assistantId: string;
  userText: string;
  history: Array<{ role: 'user' | 'assistant'; content: string }>;
  kind: AiThreadMode;
}

/** Any reserved assistant row blocks a concurrent turn, including in-place regeneration. */
const RESERVED_ASSISTANT_MESSAGE_WHERE: Prisma.AiThreadMessageWhereInput = {
  role: 'assistant',
  reservedAt: { not: null },
  expiresAt: { not: null },
};
/** Only an empty reservation is invisible; a regenerating row keeps its old answer visible. */
const PENDING_ASSISTANT_PLACEHOLDER_WHERE: Prisma.AiThreadMessageWhereInput = {
  ...RESERVED_ASSISTANT_MESSAGE_WHERE,
  provider: null,
  model: null,
};
const VISIBLE_THREAD_MESSAGE_WHERE: Prisma.AiThreadMessageWhereInput = {
  NOT: PENDING_ASSISTANT_PLACEHOLDER_WHERE,
};
const AI_THREAD_MODE_HISTORY_LIMIT = 20;

/** One keyset page of owner threads; `nextCursor` is the last row id or null. */
export interface AiThreadPage {
  threads: AiThreadMetadata[];
  nextCursor: string | null;
}

function requireActor(actor: AiActor | undefined): AiActor {
  if (
    !actor || typeof actor.id !== 'string' || actor.id.length === 0 ||
    typeof actor.tenantId !== 'string' || actor.tenantId.length === 0
  ) {
    throw new AiError('AI_FORBIDDEN', 'AI conversation history requires an authenticated user.');
  }
  return actor;
}

function notFound(): VmrError {
  return new VmrError('NOT_FOUND', 'AI thread not found');
}

function requireThreadId(id: unknown): string {
  // A malformed path parameter is indistinguishable from a missing thread to
  // the caller: both are 404, and neither echoes the input back.
  if (typeof id !== 'string' || id.length === 0 || id.length > AI_THREAD_ID_MAX || /[\0\r\n]/.test(id)) {
    throw notFound();
  }
  return id;
}

function normalizeFirstPrompt(firstPrompt: unknown): string | undefined {
  if (firstPrompt === undefined || firstPrompt === null) return undefined;
  if (typeof firstPrompt !== 'string') throw new VmrError('VALIDATION', 'firstPrompt must be a string');
  if (firstPrompt.length > AI_THREAD_PROMPT_MAX) {
    throw new VmrError('VALIDATION', `firstPrompt must be at most ${AI_THREAD_PROMPT_MAX} characters`);
  }
  return firstPrompt;
}

/** A cursor is either absent or a bounded thread id; it is never a 404. */
function normalizeCursor(cursor: unknown): string | undefined {
  if (cursor === undefined) return undefined;
  if (
    typeof cursor !== 'string' || cursor.length === 0 || cursor.length > AI_THREAD_ID_MAX ||
    /[\0\r\n]/.test(cursor)
  ) {
    throw new VmrError('VALIDATION', 'cursor is invalid');
  }
  return cursor;
}

/**
 * Derive the one-line title from the first user prompt. Whitespace and display
 * control characters collapse first, then the title is capped at 80 UTF-16
 * code units without splitting a surrogate pair. Never returns an empty title.
 */
export function deriveAiThreadTitle(firstPrompt?: string | null): string {
  const normalized = typeof firstPrompt === 'string'
    ? firstPrompt.replace(UNSAFE_TITLE_CHARACTERS, ' ').replace(/\s+/g, ' ').trim()
    : '';
  if (!normalized) return AI_THREAD_DEFAULT_TITLE;
  let title = normalized.slice(0, AI_THREAD_TITLE_MAX);
  if (/[\uD800-\uDBFF]$/.test(title)) title = title.slice(0, -1);
  title = title.trimEnd();
  return title || AI_THREAD_DEFAULT_TITLE;
}

function keyStorageUnavailable(): AiError {
  return new AiError('AI_KEY_STORAGE_UNAVAILABLE', 'AI conversation history key storage is unavailable');
}

function threadUnreadable(): AiError {
  return new AiError('AI_KEY_STORAGE_UNAVAILABLE', 'The stored AI conversation could not be read safely');
}

function durableDatabaseRequired(): VmrError {
  return new VmrError('DB_UNAVAILABLE', 'AI conversation history requires a durable database');
}

function threadLimit(): VmrError {
  return new VmrError('AI_THREAD_LIMIT', `AI conversation threads are limited to ${AI_THREAD_DETAIL_MESSAGE_LIMIT} messages`);
}

function turnInProgress(): AiError {
  return new AiError('AI_THREAD_TURN_IN_PROGRESS', 'An AI turn is already in progress for this conversation.');
}

function turnState(mode: AiThreadMode): AiError {
  return new AiError(
    'AI_THREAD_TURN_STATE',
    mode === 'retry'
      ? 'Retry requires the newest visible message to be an unanswered user turn.'
      : 'Regenerate requires the newest visible message to be an assistant turn preceded by a user turn.',
  );
}

function loadRing(): VaultKeyRing {
  try {
    return loadVaultKeyRing();
  } catch {
    throw keyStorageUnavailable();
  }
}

/** Seal a title under its exact owner/thread chain and prove it round-trips before commit. */
function sealTitle(
  ring: VaultKeyRing,
  tenantId: string,
  userId: string,
  threadId: string,
  title: string,
): string {
  const aad = aiThreadTitleAad(tenantId, userId, threadId);
  try {
    const ciphertext = sealAiThreadText(title, aad, ring);
    if (openAiThreadText(ciphertext, aad, ring) !== title) throw new Error('thread title round trip failed');
    return ciphertext;
  } catch {
    throw keyStorageUnavailable();
  }
}

/** Seal message text under its exact owner/thread/message chain and prove it round-trips. */
function sealMessage(
  ring: VaultKeyRing,
  owner: AiActor,
  threadId: string,
  messageId: string,
  text: string,
): string {
  const aad = aiThreadAad(owner.tenantId, owner.id, threadId, messageId);
  try {
    const ciphertext = sealAiThreadText(text, aad, ring);
    if (openAiThreadText(ciphertext, aad, ring) !== text) throw new Error('thread message round trip failed');
    return ciphertext;
  } catch {
    throw keyStorageUnavailable();
  }
}

function openTitle(
  row: Pick<AiThread, 'id' | 'titleEnc'>,
  owner: AiActor,
  ring: VaultKeyRing,
): string {
  try {
    return openAiThreadText(
      row.titleEnc,
      aiThreadTitleAad(owner.tenantId, owner.id, row.id),
      ring,
    );
  } catch {
    throw threadUnreadable();
  }
}

function openMessageText(
  thread: Pick<AiThread, 'id' | 'tenantId' | 'userId'>,
  row: Pick<AiThreadMessage, 'id' | 'textEnc'>,
  ring: VaultKeyRing,
): string {
  try {
    return openAiThreadText(
      row.textEnc,
      aiThreadAad(thread.tenantId, thread.userId, thread.id, row.id),
      ring,
    );
  } catch {
    throw threadUnreadable();
  }
}

function modeHistoryOf(
  thread: Pick<AiThread, 'id' | 'tenantId' | 'userId'>,
  rows: Array<Pick<AiThreadMessage, 'id' | 'role' | 'textEnc'>>,
  ring: VaultKeyRing,
): Array<{ role: 'user' | 'assistant'; content: string }> {
  return rows.reverse().map((row) => {
    if (row.role !== 'user' && row.role !== 'assistant') throw threadUnreadable();
    return { role: row.role, content: openMessageText(thread, row, ring) };
  });
}

function messageOf(
  thread: Pick<AiThread, 'id' | 'tenantId' | 'userId'>,
  row: AiThreadMessage,
  ring: VaultKeyRing,
): AiThreadMessageMetadata {
  // role is a free String in the schema; a corrupted or foreign value must not
  // reach the console as if it were a real turn.
  if (row.role !== 'user' && row.role !== 'assistant') throw threadUnreadable();
  const text = openMessageText(thread, row, ring);
  const contextPreview = parseAiContextPreview(row.contextPreviewJson ?? null);
  return {
    id: row.id,
    role: row.role,
    text,
    provider: row.provider,
    model: row.model,
    source: row.source,
    contextPolicy: row.contextPolicy,
    contextType: row.contextType,
    contextId: row.contextId,
    contextLabel: row.contextLabel,
    usagePrompt: row.usagePrompt,
    usageCompletion: row.usageCompletion,
    contextPreview,
    createdAt: row.createdAt,
  };
}

function metadataOf(
  row: Pick<AiThread, 'id' | 'createdAt' | 'updatedAt'>,
  title: string,
  messageCount: number,
): AiThreadMetadata {
  return {
    id: row.id,
    title,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    messageCount,
  };
}

/** History is a tenant capability, and even then a user opts in by creating a thread. */
async function requireHistoryEnabled(actor: AiActor): Promise<void> {
  const config = await getEffectiveAiConfig(actor.tenantId);
  if (!config.features.historyEnabled) {
    throw new AiError('AI_FORBIDDEN', 'Conversation history is disabled for this tenant.');
  }
}

/**
 * Create an empty thread owned by `actor`. The optional first prompt is used
 * only to derive the sealed title; it is never stored as a message (Task 7 owns
 * turn persistence). The audit event carries no title or prompt text.
 */
export async function createAiThread(
  actor: AiActor,
  firstPrompt?: string,
): Promise<AiThreadMetadata> {
  const owner = requireActor(actor);
  const prompt = normalizeFirstPrompt(firstPrompt);
  await requireHistoryEnabled(owner);
  if (!hasConfiguredDatabase()) throw durableDatabaseRequired();

  const id = randomUUID();
  const title = deriveAiThreadTitle(prompt);
  const titleEnc = sealTitle(loadRing(), owner.tenantId, owner.id, id, title);

  const row = await withDurableWrite<AiThread>(
    (tx: any) => tx.aiThread.create({
      data: { id, tenantId: owner.tenantId, userId: owner.id, titleEnc },
    }),
    (_tx: any, value: AiThread) => ({
      action: 'ai.thread_created',
      targetType: 'ai-thread',
      targetId: value.id,
      actorId: owner.id,
      tenantId: owner.tenantId,
      afterJson: { messageCount: 0 },
    }),
    async () => { throw durableDatabaseRequired(); },
    { op: 'ai:thread:create' },
  );
  return metadataOf(row, title, 0);
}

/**
 * Owner-only list, newest activity first, keyset-paginated by `updatedAt desc,
 * id desc` at 100 rows per page. The cursor is the last row id of the previous
 * page and must resolve inside the caller's own tenant+user scope; an invalid,
 * foreign or already-deleted cursor is a 400 rather than an empty page.
 */
export async function listAiThreads(actor: AiActor, cursor?: string): Promise<AiThreadPage> {
  const owner = requireActor(actor);
  const cursorId = normalizeCursor(cursor);
  let boundary: { id: string; updatedAt: Date } | undefined;
  if (cursorId !== undefined) {
    boundary = await withDb(
      () => prisma.aiThread.findFirst({
        where: { id: cursorId, tenantId: owner.tenantId, userId: owner.id },
        select: { id: true, updatedAt: true },
      }),
      () => null,
    ) ?? undefined;
    if (!boundary) throw new VmrError('VALIDATION', 'cursor is invalid');
  }

  const where: any = { tenantId: owner.tenantId, userId: owner.id };
  if (boundary) {
    where.OR = [
      { updatedAt: { lt: boundary.updatedAt } },
      { updatedAt: boundary.updatedAt, id: { lt: boundary.id } },
    ];
  }
  const rows = await withDb(
    () => prisma.aiThread.findMany({
      where,
      orderBy: [{ updatedAt: 'desc' }, { id: 'desc' }],
      take: AI_THREAD_LIST_LIMIT,
      select: {
        id: true,
        titleEnc: true,
        createdAt: true,
        updatedAt: true,
        _count: { select: { messages: { where: VISIBLE_THREAD_MESSAGE_WHERE } } },
      },
    }),
    () => [],
  );
  if (rows.length === 0) return { threads: [], nextCursor: null };
  const ring = loadRing();
  return {
    threads: rows.map((row) => metadataOf(row, openTitle(row, owner, ring), row._count.messages)),
    nextCursor: rows.length === AI_THREAD_LIST_LIMIT ? rows[rows.length - 1].id : null,
  };
}

/**
 * Owner-only detail. Resolve the visible count first, then read newest-first in
 * 100-row keyset pages until the 500-row ceiling or the 1 MiB estimated-byte
 * budget is spent. Only the retained rows are decrypted; the result is reversed
 * to the existing ascending display order.
 */
export async function getAiThread(actor: AiActor, id: string): Promise<AiThreadDetail> {
  const owner = requireActor(actor);
  const threadId = requireThreadId(id);
  const row = await withDb(
    () => prisma.aiThread.findFirst({
      where: { id: threadId, tenantId: owner.tenantId, userId: owner.id },
      select: {
        id: true,
        tenantId: true,
        userId: true,
        titleEnc: true,
        createdAt: true,
        updatedAt: true,
        _count: { select: { messages: { where: VISIBLE_THREAD_MESSAGE_WHERE } } },
      },
    }),
    () => null,
  );
  if (!row) throw notFound();

  const kept: AiThreadMessage[] = [];
  let estimatedBytes = 0;
  let boundary: { createdAt: Date; id: string } | undefined;
  while (kept.length < AI_THREAD_DETAIL_MESSAGE_LIMIT) {
    const take = Math.min(AI_THREAD_DETAIL_PAGE_SIZE, AI_THREAD_DETAIL_MESSAGE_LIMIT - kept.length);
    const page = await withDb(
      () => prisma.aiThreadMessage.findMany({
        where: {
          threadId,
          ...VISIBLE_THREAD_MESSAGE_WHERE,
          ...(boundary
            ? {
                OR: [
                  { createdAt: { lt: boundary.createdAt } },
                  { createdAt: boundary.createdAt, id: { lt: boundary.id } },
                ],
              }
            : {}),
        },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        take,
      }),
      () => [],
    );
    if (page.length === 0) break;

    let stop = false;
    for (const message of page) {
      // v2 is a hex envelope, so half its character length is a conservative
      // upper bound on the plaintext bytes. Budget before decrypting.
      const upperBytes = Math.ceil(message.textEnc.length / 2);
      if (kept.length > 0 && estimatedBytes + upperBytes > AI_THREAD_DETAIL_BYTE_LIMIT) {
        stop = true;
        break;
      }
      kept.push(message);
      estimatedBytes += upperBytes;
      if (kept.length >= AI_THREAD_DETAIL_MESSAGE_LIMIT) {
        stop = true;
        break;
      }
    }
    if (stop || estimatedBytes >= AI_THREAD_DETAIL_BYTE_LIMIT) break;
    if (page.length < take || kept.length >= row._count.messages) break;
    const last = page[page.length - 1];
    boundary = { createdAt: last.createdAt, id: last.id };
  }

  const ring = loadRing();
  return {
    ...metadataOf(row, openTitle(row, owner, ring), row._count.messages),
    messages: kept.reverse().map((message) => messageOf(row, message, ring)),
    truncated: kept.length < row._count.messages,
  };
}

interface LockedAiThread {
  updatedAt: Date;
  messageCount: number;
  pendingAssistantCount: number;
  latestMessageCreatedAt: Date | null;
}

/**
 * Take the parent row lock before reading capacity or activity. A no-op UPDATE
 * works on both SQLite and PostgreSQL and, unlike Prisma's `@updatedAt`, does
 * not move the retention clock merely by acquiring the lock.
 */
async function lockAiThreadParent(
  tx: any,
  where: { id: string; tenantId: string; userId: string },
): Promise<void> {
  const touched = await tx.$executeRaw`
    UPDATE "AiThread"
    SET "updatedAt" = "updatedAt"
    WHERE "id" = ${where.id} AND "tenantId" = ${where.tenantId} AND "userId" = ${where.userId}
  `;
  if (touched !== 1) throw notFound();
}

async function readLockedAiThread(
  tx: any,
  where: { id: string; tenantId: string; userId: string },
): Promise<LockedAiThread> {
  const current = await tx.aiThread.findFirst({
    where,
    select: { updatedAt: true, _count: { select: { messages: true } } },
  });
  if (!current) throw notFound();
  const [pendingAssistantCount, latest] = await Promise.all([
    tx.aiThreadMessage.count({ where: { threadId: where.id, ...RESERVED_ASSISTANT_MESSAGE_WHERE } }),
    tx.aiThreadMessage.findFirst({
      where: { threadId: where.id },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      select: { createdAt: true },
    }),
  ]);
  return {
    updatedAt: current.updatedAt,
    messageCount: current._count.messages,
    pendingAssistantCount,
    latestMessageCreatedAt: latest?.createdAt ?? null,
  };
}

async function reapExpiredAiThreadReservationsInTx(
  tx: any,
  now: number,
  threadId?: string,
): Promise<number> {
  const expired = {
    ...RESERVED_ASSISTANT_MESSAGE_WHERE,
    expiresAt: { lt: new Date(now) },
    ...(threadId ? { threadId } : {}),
  };
  // An empty placeholder has no answer to preserve, so it is deleted. An
  // in-place regeneration keeps its previous answer and only loses the lease.
  const removed = await tx.aiThreadMessage.deleteMany({
    where: {
      ...expired,
      provider: null,
      model: null,
    },
  });
  await tx.aiThreadMessage.updateMany({
    where: {
      ...expired,
      OR: [
        { provider: { not: null } },
        { model: { not: null } },
      ],
    },
    data: { reservedAt: null, expiresAt: null },
  });
  return removed.count;
}

/**
 * Crash recovery: delete expired empty placeholders and release expired
 * in-place regeneration leases without touching the previous answer.
 */
export async function reapExpiredAiThreadReservations(now: number = Date.now()): Promise<{ deleted: number }> {
  return withDbWrite(
    async () => ({ deleted: await reapExpiredAiThreadReservationsInTx(prisma, now) }),
    async () => ({ deleted: 0 }),
  );
}

function activityAtOrLater(existing: Date): Date {
  return new Date(Math.max(existing.getTime(), Date.now()));
}

/**
 * Reserve a whole turn before provider work: the sealed user row and a sealed,
 * empty assistant placeholder commit together while the parent is locked. The
 * placeholder consumes capacity but is filtered from owner reads. Its lease
 * enables crash recovery; only one live in-flight turn is admitted per thread.
 */
export async function appendAiThreadUserMessage(
  actor: AiActor,
  id: string,
  text: string,
  leaseMs: number = AI_THREAD_RESERVATION_MIN_LEASE_MS,
): Promise<AiThreadTurnReservation> {
  const owner = requireActor(actor);
  const threadId = requireThreadId(id);
  await requireHistoryEnabled(owner);
  if (!hasConfiguredDatabase()) throw durableDatabaseRequired();
  if (typeof text !== 'string' || text.length === 0 || text.length > AI_THREAD_PROMPT_MAX) {
    throw new VmrError('VALIDATION', 'AI thread message text is invalid');
  }
  if (!Number.isSafeInteger(leaseMs) || leaseMs <= 0) {
    throw new VmrError('VALIDATION', 'AI thread reservation lease is invalid');
  }
  const leaseDuration = Math.max(AI_THREAD_RESERVATION_MIN_LEASE_MS, leaseMs);

  const reservation: AiThreadTurnReservation = { userId: randomUUID(), assistantId: randomUUID() };
  const ring = loadRing();
  const userTextEnc = sealMessage(ring, owner, threadId, reservation.userId, text);
  const placeholderTextEnc = sealMessage(ring, owner, threadId, reservation.assistantId, '');
  const where = { id: threadId, tenantId: owner.tenantId, userId: owner.id };

  return withDurableWrite<AiThreadTurnReservation>(
    async (tx: any) => {
      await lockAiThreadParent(tx, where);
      const now = Date.now();
      await reapExpiredAiThreadReservationsInTx(tx, now, threadId);
      const current = await readLockedAiThread(tx, where);
      if (current.pendingAssistantCount > 0) throw turnInProgress();
      if (current.messageCount + 2 > AI_THREAD_DETAIL_MESSAGE_LIMIT) throw threadLimit();
      const activityAt = activityAtOrLater(current.updatedAt);
      const messageAt = new Date(Math.max(
        now,
        current.latestMessageCreatedAt ? current.latestMessageCreatedAt.getTime() + 1 : 0,
      ));
      await tx.aiThread.updateMany({ where, data: { updatedAt: activityAt } });

      if (current.messageCount === 0) {
        const titleEnc = sealTitle(ring, owner.tenantId, owner.id, threadId, deriveAiThreadTitle(text));
        const renamed = await tx.aiThread.updateMany({ where, data: { titleEnc, updatedAt: activityAt } });
        if (renamed.count !== 1) throw notFound();
      }

      await tx.aiThreadMessage.createMany({
        data: [
          {
            id: reservation.userId,
            threadId,
            role: 'user',
            textEnc: userTextEnc,
            createdAt: messageAt,
          },
          {
            id: reservation.assistantId,
            threadId,
            role: 'assistant',
            textEnc: placeholderTextEnc,
            provider: null,
            model: null,
            source: null,
            contextPolicy: null,
            contextType: null,
            contextId: null,
            contextLabel: null,
            usagePrompt: null,
            usageCompletion: null,
            reservedAt: new Date(now),
            expiresAt: new Date(now + leaseDuration),
            createdAt: new Date(messageAt.getTime() + 1),
          },
        ],
      });
      return reservation;
    },
    () => null,
    async () => { throw durableDatabaseRequired(); },
    { op: 'ai:thread:reserve' },
  );
}

/**
 * Reserve a saved-thread retry or regenerate from the owner's stored turn.
 * Retry appends only an assistant placeholder; regenerate leases the existing
 * assistant row in place so its old answer stays visible until replacement.
 */
export async function reserveAiThreadModeTurn(
  actor: AiActor,
  id: string,
  mode: AiThreadMode,
  leaseMs: number = AI_THREAD_RESERVATION_MIN_LEASE_MS,
): Promise<AiThreadModeReservation> {
  const owner = requireActor(actor);
  const threadId = requireThreadId(id);
  if (mode !== 'retry' && mode !== 'regenerate') {
    throw new VmrError('VALIDATION', 'AI thread mode is invalid');
  }
  await requireHistoryEnabled(owner);
  if (!hasConfiguredDatabase()) throw durableDatabaseRequired();
  if (!Number.isSafeInteger(leaseMs) || leaseMs <= 0) {
    throw new VmrError('VALIDATION', 'AI thread reservation lease is invalid');
  }
  const leaseDuration = Math.max(AI_THREAD_RESERVATION_MIN_LEASE_MS, leaseMs);
  const ring = loadRing();
  const where = { id: threadId, tenantId: owner.tenantId, userId: owner.id };

  return withDurableWrite<AiThreadModeReservation>(
    async (tx: any) => {
      await lockAiThreadParent(tx, where);
      const now = Date.now();
      await reapExpiredAiThreadReservationsInTx(tx, now, threadId);
      const current = await readLockedAiThread(tx, where);
      if (current.pendingAssistantCount > 0) throw turnInProgress();

      const rows = await tx.aiThreadMessage.findMany({
        where: { threadId },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        take: AI_THREAD_MODE_HISTORY_LIMIT,
        select: { id: true, role: true, textEnc: true, createdAt: true },
      }) as Array<Pick<AiThreadMessage, 'id' | 'role' | 'textEnc' | 'createdAt'>>;
      const newest = rows[0];
      if (!newest) throw turnState(mode);
      const threadRef = { id: threadId, tenantId: owner.tenantId, userId: owner.id };
      const activityAt = activityAtOrLater(current.updatedAt);

      if (mode === 'retry') {
        if (newest.role !== 'user') throw turnState(mode);
        if (current.messageCount + 1 > AI_THREAD_DETAIL_MESSAGE_LIMIT) throw threadLimit();
        const userText = openMessageText(threadRef, newest, ring);
        const history = modeHistoryOf(threadRef, rows.slice(1), ring);
        const assistantId = randomUUID();
        const placeholderTextEnc = sealMessage(ring, owner, threadId, assistantId, '');
        const messageAt = new Date(Math.max(
          now,
          current.latestMessageCreatedAt ? current.latestMessageCreatedAt.getTime() + 1 : 0,
        ));
        await tx.aiThread.updateMany({ where, data: { updatedAt: activityAt } });
        await tx.aiThreadMessage.create({
          data: {
            id: assistantId,
            threadId,
            role: 'assistant',
            textEnc: placeholderTextEnc,
            provider: null,
            model: null,
            source: null,
            contextPolicy: null,
            contextType: null,
            contextId: null,
            contextLabel: null,
            usagePrompt: null,
            usageCompletion: null,
            reservedAt: new Date(now),
            expiresAt: new Date(now + leaseDuration),
            createdAt: messageAt,
          },
        });
        return { assistantId, userText, history, kind: 'retry' };
      }

      if (newest.role !== 'assistant') throw turnState(mode);
      const prompt = rows[1];
      if (!prompt || prompt.role !== 'user') throw turnState(mode);
      const userText = openMessageText(threadRef, prompt, ring);
      const history = modeHistoryOf(threadRef, rows.slice(2), ring);
      const reserved = await tx.aiThreadMessage.updateMany({
        where: {
          id: newest.id,
          threadId,
          role: 'assistant',
          reservedAt: null,
          expiresAt: null,
        },
        data: {
          reservedAt: new Date(now),
          expiresAt: new Date(now + leaseDuration),
        },
      });
      if (reserved.count !== 1) throw turnInProgress();
      await tx.aiThread.updateMany({ where, data: { updatedAt: activityAt } });
      return { assistantId: newest.id, userText, history, kind: 'regenerate' };
    },
    () => null,
    async () => { throw durableDatabaseRequired(); },
    { op: 'ai:thread:mode-reserve' },
  );
}

/** Fill the existing assistant reservation only after the provider completed. */
export async function completeAiThreadAssistantMessage(
  actor: AiActor,
  id: string,
  assistantId: string,
  text: string,
  metadata: AiThreadAssistantMetadata,
): Promise<void> {
  const owner = requireActor(actor);
  const threadId = requireThreadId(id);
  const messageId = requireThreadId(assistantId);
  // Deliberately no historyEnabled re-check: a turn that was authorized and
  // reserved before an admin disabled history is allowed to settle and persist.
  if (!hasConfiguredDatabase()) throw durableDatabaseRequired();
  if (typeof text !== 'string' || !metadata) {
    throw new VmrError('VALIDATION', 'AI assistant thread message is invalid');
  }

  const textEnc = sealMessage(loadRing(), owner, threadId, messageId, text);
  const contextPreviewJson = serializeAiContextPreview(metadata.contextPreview);
  const where = { id: threadId, tenantId: owner.tenantId, userId: owner.id };
  await withDurableWrite<void>(
    async (tx: any) => {
      await lockAiThreadParent(tx, where);
      const current = await readLockedAiThread(tx, where);
      await tx.aiThread.updateMany({ where, data: { updatedAt: activityAtOrLater(current.updatedAt) } });
      const filled = await tx.aiThreadMessage.updateMany({
        where: { id: messageId, threadId, ...RESERVED_ASSISTANT_MESSAGE_WHERE },
        data: {
          textEnc,
          provider: metadata.provider,
          model: metadata.model,
          source: metadata.source,
          contextPolicy: metadata.contextPolicy,
          contextType: metadata.contextType,
          contextId: metadata.contextId,
          contextLabel: metadata.contextLabel,
          usagePrompt: metadata.usagePrompt,
          usageCompletion: metadata.usageCompletion,
          contextPreviewJson,
          reservedAt: null,
          expiresAt: null,
        },
      });
      if (filled.count !== 1) throw new VmrError('CONFLICT', 'AI thread assistant reservation is no longer pending');
    },
    () => null,
    async () => { throw durableDatabaseRequired(); },
    { op: 'ai:thread:complete' },
  );
}

/**
 * Release an unfilled reservation without moving the parent's activity clock.
 * A retry placeholder is deleted; an in-place regeneration only loses its lease
 * so the previous answer survives a failed or stopped attempt.
 */
export async function deleteAiThreadAssistantPlaceholder(
  actor: AiActor,
  id: string,
  assistantId: string,
): Promise<void> {
  const owner = requireActor(actor);
  const threadId = requireThreadId(id);
  const messageId = requireThreadId(assistantId);
  if (!hasConfiguredDatabase()) throw durableDatabaseRequired();
  const where = { id: threadId, tenantId: owner.tenantId, userId: owner.id };
  await withDurableWrite<void>(
    async (tx: any) => {
      const parent = await tx.aiThread.findFirst({ where, select: { id: true } });
      if (!parent) return;
      const current = await tx.aiThreadMessage.findFirst({
        where: { id: messageId, threadId, role: 'assistant' },
        select: { provider: true, model: true, reservedAt: true, expiresAt: true },
      });
      if (!current || current.reservedAt === null || current.expiresAt === null) return;
      if (current.provider === null && current.model === null) {
        await tx.aiThreadMessage.deleteMany({
          where: { id: messageId, threadId, ...PENDING_ASSISTANT_PLACEHOLDER_WHERE },
        });
        return;
      }
      await tx.aiThreadMessage.updateMany({
        where: { id: messageId, threadId, ...RESERVED_ASSISTANT_MESSAGE_WHERE },
        data: { reservedAt: null, expiresAt: null },
      });
    },
    () => null,
    async () => { throw durableDatabaseRequired(); },
    { op: 'ai:thread:cleanup' },
  );
}

/**
 * Delete an own thread (and, by cascade, its messages). There is deliberately
 * no idempotent 204 tombstone in this phase: a foreign id, an unknown id and an
 * id this owner already deleted all take the SAME owner-scoped null path and
 * answer 404, so DELETE cannot be used as an existence oracle. Deletion does
 * not require historyEnabled: a tenant disabling the capability must not trap
 * data a user is entitled to erase.
 *
 * `onlyIfEmpty` is the cleanup contract for a thread the console just created:
 * the parent row is locked, so a concurrent reservation either commits before
 * this check (and the delete refuses with CONFLICT) or after the row is gone
 * (and its own transaction 404s). The cleanup can therefore never delete a
 * thread that has acquired a turn.
 */
export async function deleteAiThread(
  actor: AiActor,
  id: string,
  options: { onlyIfEmpty?: boolean } = {},
): Promise<void> {
  const owner = requireActor(actor);
  const threadId = requireThreadId(id);
  const existing = await withDb(
    () => prisma.aiThread.findFirst({
      where: { id: threadId, tenantId: owner.tenantId, userId: owner.id },
      select: { id: true },
    }),
    () => null,
  );
  if (!existing) throw notFound();

  await withDurableWrite<{ messageCount: number }>(
    async (tx: any) => {
      // Lock the parent so a concurrent reservation cannot slip between the
      // empty check and the delete on PostgreSQL; SQLite serializes writers.
      await lockAiThreadParent(tx, { id: threadId, tenantId: owner.tenantId, userId: owner.id });
      // Re-read inside the transaction so the audited message count belongs to
      // the exact row this delete removes. A row removed by a concurrent
      // request answers the same uniform 404 rather than a second success.
      const current = await tx.aiThread.findFirst({
        where: { id: threadId, tenantId: owner.tenantId, userId: owner.id },
        select: { _count: { select: { messages: true } } },
      });
      if (!current) throw notFound();
      if (options.onlyIfEmpty && current._count.messages > 0) {
        throw new VmrError('CONFLICT', 'AI thread is not empty');
      }
      const removed = await tx.aiThread.deleteMany({
        where: { id: threadId, tenantId: owner.tenantId, userId: owner.id },
      });
      if (removed.count !== 1) throw notFound();
      return { messageCount: current._count.messages };
    },
    (_tx: any, value: { messageCount: number }) => ({
      action: 'ai.thread_deleted',
      targetType: 'ai-thread',
      targetId: threadId,
      actorId: owner.id,
      tenantId: owner.tenantId,
      beforeJson: { messageCount: value.messageCount },
      afterJson: null,
    }),
    async () => { throw durableDatabaseRequired(); },
    { op: 'ai:thread:delete' },
  );
}
