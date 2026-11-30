import type { PrismaClient } from '@prisma/client';
import {
  envelopeKeyId,
  isEnvelope,
  openEnvelope,
  sealEnvelope,
} from '../../lib/secret-box.js';
import type { VaultKeyRing } from '../../lib/secret-box.js';
// Type-only: vault dynamically imports this module for its rotation pass.
import type { SecretRewrapCounts } from '../../lib/vault.js';
import type { ProviderId } from './types.js';
import { isProviderId } from './providers.js';

/** Payload AAD is unique to an AI credential's tenant, scope and provider. */
export function aiCredentialAad(tenantId: string, scopeKey: string, provider: ProviderId): string {
  if (!tenantId || !scopeKey || !isProviderId(provider) || /[\0\r\n]/.test(`${tenantId}${scopeKey}${provider}`)) {
    throw new TypeError('AI credential AAD requires tenant, scope and provider identities');
  }
  if (scopeKey !== `tenant:${tenantId}` && !scopeKey.startsWith(`user:${tenantId}:`)) {
    throw new TypeError('AI credential scope must belong to its tenant');
  }
  if (scopeKey.startsWith(`user:${tenantId}:`) && scopeKey.length === `user:${tenantId}:`.length) {
    throw new TypeError('AI credential user scope requires a user id');
  }
  return `ai:${tenantId}:${scopeKey}:${provider}`;
}

function requireAiAad(aad: string): void {
  const parts = typeof aad === 'string' ? aad.split(':') : [];
  if (
    parts.length < 5 || parts[0] !== 'ai' || !parts[1] ||
    !parts.slice(2, -1).join(':') || !isProviderId(parts[parts.length - 1]) || /[\0\r\n]/.test(aad)
  ) {
    throw new TypeError('AI credentials require an ai:<tenant>:<scope>:<provider> AAD');
  }
}

/** Seal under a fresh DEK. AI rows never use the generic vault plaintext cache. */
export function sealAiCredential(plaintext: string, aad: string, ring: VaultKeyRing): string {
  requireAiAad(aad);
  return sealEnvelope(plaintext, aad, ring);
}

/** Open only a v2 envelope; legacy iv:ciphertext:tag hex is deliberately rejected. */
export function openAiCredential(ciphertext: string, aad: string, ring: VaultKeyRing): string {
  requireAiAad(aad);
  return openEnvelope(ciphertext, aad, ring);
}

const THREAD_AAD_PREFIX = 'ai-thread';
/**
 * The thread title has no message row of its own, so it is sealed in the
 * message-id slot under this reserved component. Prisma cuids are alphanumeric,
 * so no real message id can collide with it, and a title envelope can never be
 * opened in a message's identity chain.
 */
const THREAD_TITLE_COMPONENT = 'title';

function threadIdentity(value: unknown, label: string): string {
  // The AAD is colon-delimited, so an identity containing a colon would make
  // two different identity chains produce the same string.
  if (
    typeof value !== 'string' || value.length === 0 ||
    value.includes(':') || /[\0\r\n]/.test(value)
  ) {
    throw new TypeError(`AI thread AAD requires a non-empty ${label} identity without ':' or control characters`);
  }
  return value;
}

/** Bind thread text to one tenant, user, thread and message identity chain. */
export function aiThreadAad(
  tenantId: string,
  userId: string,
  threadId: string,
  messageId: string,
): string {
  threadIdentity(tenantId, 'tenant');
  threadIdentity(userId, 'user');
  threadIdentity(threadId, 'thread');
  threadIdentity(messageId, 'message');
  return `${THREAD_AAD_PREFIX}:${tenantId}:${userId}:${threadId}:${messageId}`;
}

/** The thread title shares the chain, addressed by the reserved title component. */
export function aiThreadTitleAad(tenantId: string, userId: string, threadId: string): string {
  return aiThreadAad(tenantId, userId, threadId, THREAD_TITLE_COMPONENT);
}

function requireAiThreadAad(aad: string): void {
  const parts = typeof aad === 'string' ? aad.split(':') : [];
  if (
    parts.length !== 5 || parts[0] !== THREAD_AAD_PREFIX ||
    parts.slice(1).some((part) => !part) || /[\0\r\n]/.test(aad)
  ) {
    throw new TypeError('AI thread text requires an ai-thread:<tenant>:<user>:<thread>:<message> AAD');
  }
}

/** Seal under a fresh DEK. Thread text never enters the generic vault plaintext cache. */
export function sealAiThreadText(plaintext: string, aad: string, ring: VaultKeyRing): string {
  requireAiThreadAad(aad);
  return sealEnvelope(plaintext, aad, ring);
}

/** Open only a v2 envelope; a foreign identity chain or legacy hex is refused. */
export function openAiThreadText(ciphertext: string, aad: string, ring: VaultKeyRing): string {
  requireAiThreadAad(aad);
  return openEnvelope(ciphertext, aad, ring);
}

/**
 * Rotate every non-null AI secret under the active key. The ciphertext read is
 * part of the update predicate, so a concurrent credential save wins. A failed
 * open or lost compare-and-swap leaves the old row and key untouched and is
 * counted for the existing rotation-incomplete refusal.
 */
export async function rewrapAiCredentials(
  ring: VaultKeyRing,
  db: PrismaClient,
): Promise<SecretRewrapCounts> {
  const counts: SecretRewrapCounts = { scanned: 0, rewrapped: 0, alreadyActive: 0, conflicts: 0, failed: 0 };
  const rows = await db.aiCredential.findMany({
    where: { secretEnc: { not: null } },
    select: { id: true, tenantId: true, scopeKey: true, provider: true, secretEnc: true },
  });

  for (const row of rows) {
    counts.scanned += 1;
    const ciphertext = row.secretEnc!;
    try {
      const aad = aiCredentialAad(row.tenantId, row.scopeKey, row.provider as ProviderId);
      if (isEnvelope(ciphertext) && envelopeKeyId(ciphertext) === ring.activeKeyId) {
        // Rotation is also an integrity pass; an active-but-tampered row fails.
        openAiCredential(ciphertext, aad, ring);
        counts.alreadyActive += 1;
        continue;
      }
      const next = sealAiCredential(openAiCredential(ciphertext, aad, ring), aad, ring);
      const updated = await db.aiCredential.updateMany({
        where: { id: row.id, secretEnc: ciphertext },
        data: { secretEnc: next },
      });
      if (updated.count === 1) counts.rewrapped += 1;
      else counts.conflicts += 1;
    } catch {
      counts.failed += 1;
    }
  }
  return counts;
}

/**
 * Rotation reads in id-ordered pages instead of materialising the whole
 * conversation history: a long-lived tenant can hold years of sealed turns, and
 * a maintenance pass only needs one page at a time. Keyset ordering by primary
 * key is stable while rows are being appended.
 */
const AI_THREAD_ROTATION_PAGE_SIZE = 100;

/**
 * Rotate every sealed thread title and message under the active key. Titles are
 * sealed in the same identity chain as their thread, so a pass that ignored
 * them would leave the active keyset half-applied. The ciphertext read is part
 * of the update predicate, so a concurrent append or rename wins. A failed open
 * or lost compare-and-swap leaves the old row untouched and is counted for the
 * existing rotation-incomplete refusal.
 *
 * A title's `updatedAt` is BOTH a retention clock (30 days) and the newest-first
 * ordering key, so rotation must not bump it. Prisma's `@updatedAt` would set it
 * to "now" on the re-seal, so the read value is written back explicitly and the
 * same value is part of the compare-and-swap: an append that lands mid-pass has
 * already moved `updatedAt`, which makes the write miss and count a conflict
 * instead of overwriting the concurrent state.
 */
export async function rewrapAiThreadMessages(
  ring: VaultKeyRing,
  db: PrismaClient,
): Promise<SecretRewrapCounts> {
  const counts: SecretRewrapCounts = { scanned: 0, rewrapped: 0, alreadyActive: 0, conflicts: 0, failed: 0 };

  let titleCursor: string | undefined;
  for (;;) {
    const threads = await db.aiThread.findMany({
      where: titleCursor ? { id: { gt: titleCursor } } : undefined,
      orderBy: { id: 'asc' },
      take: AI_THREAD_ROTATION_PAGE_SIZE,
      select: { id: true, tenantId: true, userId: true, titleEnc: true, updatedAt: true },
    });
    if (threads.length === 0) break;
    titleCursor = threads[threads.length - 1].id;

    for (const row of threads) {
      counts.scanned += 1;
      const ciphertext = row.titleEnc;
      try {
        const aad = aiThreadTitleAad(row.tenantId, row.userId, row.id);
        if (isEnvelope(ciphertext) && envelopeKeyId(ciphertext) === ring.activeKeyId) {
          openAiThreadText(ciphertext, aad, ring);
          counts.alreadyActive += 1;
          continue;
        }
        const next = sealAiThreadText(openAiThreadText(ciphertext, aad, ring), aad, ring);
        const updated = await db.aiThread.updateMany({
          where: { id: row.id, titleEnc: ciphertext, updatedAt: row.updatedAt },
          data: { titleEnc: next, updatedAt: row.updatedAt },
        });
        if (updated.count === 1) counts.rewrapped += 1;
        else counts.conflicts += 1;
      } catch {
        counts.failed += 1;
      }
    }
    if (threads.length < AI_THREAD_ROTATION_PAGE_SIZE) break;
  }

  let messageCursor: string | undefined;
  for (;;) {
    const messages = await db.aiThreadMessage.findMany({
      where: messageCursor ? { id: { gt: messageCursor } } : undefined,
      orderBy: { id: 'asc' },
      take: AI_THREAD_ROTATION_PAGE_SIZE,
      select: {
        id: true,
        threadId: true,
        textEnc: true,
        thread: { select: { tenantId: true, userId: true } },
      },
    });
    if (messages.length === 0) break;
    messageCursor = messages[messages.length - 1].id;

    for (const row of messages) {
      counts.scanned += 1;
      const ciphertext = row.textEnc;
      try {
        const aad = aiThreadAad(row.thread.tenantId, row.thread.userId, row.threadId, row.id);
        if (isEnvelope(ciphertext) && envelopeKeyId(ciphertext) === ring.activeKeyId) {
          openAiThreadText(ciphertext, aad, ring);
          counts.alreadyActive += 1;
          continue;
        }
        const next = sealAiThreadText(openAiThreadText(ciphertext, aad, ring), aad, ring);
        const updated = await db.aiThreadMessage.updateMany({
          where: { id: row.id, textEnc: ciphertext },
          data: { textEnc: next },
        });
        if (updated.count === 1) counts.rewrapped += 1;
        else counts.conflicts += 1;
      } catch {
        counts.failed += 1;
      }
    }
    if (messages.length < AI_THREAD_ROTATION_PAGE_SIZE) break;
  }
  return counts;
}
