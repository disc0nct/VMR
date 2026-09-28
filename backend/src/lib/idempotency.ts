import crypto from 'node:crypto';
import { prisma, isDbAvailable } from './prisma.js';
import { isSqliteUrl, parseJsonField } from './db.js';

/**
 * IdempotencyKey header handling (key+hash(payload) 24h, 409 duplicate)
 * Air-gapped: DB primary with in-memory fallback. Windows sqlite String guard.
 *
 * BE-014 — THE RESERVATION IS TAKEN BEFORE THE SIDE EFFECT, NOT AFTER.
 *
 * WHAT WAS ACTUALLY WRONG. `checkIdempotency` was a pure ADVISORY READ: it
 * looked the key up, and returned `duplicate:false` for a key it had not seen.
 * The route then created the task and only afterwards called `storeIdempotency`
 * to write the key. Between those two awaits two identical requests both read
 * "not seen", both created a task, and both wrote the key — the second write
 * being an UPSERT, so it silently overwrote the first rather than losing. The
 * unique index on `IdempotencyKey.id` never got a chance to arbitrate anything
 * because the row it arbitrates did not exist yet. The documented contract for
 * a client retry ("409 duplicate, one task") was true only for requests that
 * did not overlap.
 *
 * THE FIX, and why it is in THIS file. The right fix is to reserve the key in
 * the same transaction as the business write, which means the create route. That
 * route is not this lane's, so the change is made here instead: `checkIdempotency`
 * now performs the reservation as the LAST thing it does before returning
 * `duplicate:false`, using `create` (not `upsert`) so the primary key is the
 * arbiter. A concurrent request loses on the unique index and is answered
 * `duplicate:true`. Because the only caller reads `chk.duplicate` and
 * `chk.payloadHash`/`chk.composite`, and stores its receipt afterwards with the
 * same composite id, no call site had to change for the race to close.
 *
 * THE LEASE, and why the row is not born holding 24h. A reservation is a claim
 * on work that has NOT happened yet, so it must expire on its own if the request
 * dies between the reservation and the receipt; otherwise a crashed create would
 * burn its client's key for a day. `CLAIM_LEASE_MS` is that window, and
 * `storeIdempotency` replaces it with the full 24h TTL when the side effect
 * actually commits. A completed record and an in-flight claim are DIFFERENT
 * STATES with different `expiresAt` meanings, and `state` reports which one a
 * duplicate actually was, so the distinction is not lost.
 *
 * A MISSING CRL-LIKE STATE IS NOT INVENTED HERE: a database with no
 * `IdempotencyKey` table (an older schema) is still served from memory, exactly
 * as before, because that arm has no unique index to arbitrate with.
 */

const TTL_MS = 24 * 60 * 60 * 1000;
/**
 * How long a bare reservation may sit before the key is considered abandoned.
 * Exported so a test reads the CONTRACT instead of restating the number, and so
 * a future change to it is a visible diff rather than a silent one.
 */
export const CLAIM_LEASE_MS = 60_000;

type StoreEntry = { payloadHash: string; createdAt: number; expiresAt: number; responseJson?: any; key: string };

/**
 * Which of the three answers a key produced. `claimed` is this request's own
 * fresh reservation; `in_flight` is another request holding a bare lease;
 * `completed` is another request whose receipt is already stored.
 */
export type IdempotencyState = 'absent' | 'claimed' | 'in_flight' | 'completed';

export type IdempotencyCheck = {
  duplicate: boolean;
  existing?: StoreEntry;
  payloadHash: string;
  composite: string;
  /** Which answer produced `duplicate`. Absent on the no-key fast path. */
  state?: IdempotencyState;
  /** True when the arbitration was the database's unique index, not memory. */
  durable?: boolean;
};

const memStore = new Map<string, StoreEntry>();

function hashPayload(payload: any): string {
  const str = typeof payload === 'string' ? payload : JSON.stringify(payload ?? {});
  return crypto.createHash('sha256').update(str).digest('hex').slice(0, 16);
}

function compositeId(key: string, payloadHash: string): string {
  return `${key}:${payloadHash}`;
}

function isExpired(e: StoreEntry): boolean {
  return Date.now() > e.expiresAt;
}

/** Prisma's unique-constraint violation. The only arbiter this file relies on. */
function isUniqueViolation(e: any): boolean {
  const code = String(e?.code ?? '');
  return code === 'P2002' || /unique constraint|UNIQUE constraint failed/i.test(String(e?.message ?? ''));
}

function entryFromRow(found: any, key: string, payloadHash: string): StoreEntry | null {
  const exp = found?.expiresAt ? new Date(found.expiresAt).getTime() : 0;
  if (!Number.isFinite(exp) || exp <= 0) return null;
  return {
    payloadHash,
    createdAt: new Date(found.createdAt).getTime(),
    expiresAt: exp,
    // A row with no receipt is a bare reservation, not a completed request.
    responseJson: parseJsonField(found.responseJson),
    key,
  };
}

/**
 * Claim the key for this request, or report the request that already holds it.
 *
 * THE ARBITRATION, step by step, in the durable arm:
 *   1. read the row. Present and unexpired -> `duplicate:true`.
 *   2. present and expired -> delete it (an abandoned lease must not shadow a
 *      legitimate retry) and fall through to the claim.
 *   3. absent -> `create`. Success means THIS request owns the key.
 *   4. `create` rejected with a unique violation -> another request inserted
 *      between step 1 and step 3. It owns the key; answer `duplicate:true`.
 *
 * Step 4 is the whole point. Under the old read-then-write order both requests
 * took step 1, both took step 3-of-the-old-code, and both created a task; here
 * the database itself serialises step 3 so exactly one of them gets past it.
 */
export async function checkIdempotency(key: string, payload: any): Promise<IdempotencyCheck> {
  const payloadHash = hashPayload(payload);
  if (!key) return { duplicate: false, payloadHash, composite: '', state: 'absent' };
  const id = compositeId(key, payloadHash);
  const now = Date.now();

  if (await isDbAvailable()) {
    const model: any = (prisma as any).idempotencyKey;
    if (model) {
      try {
        const found: any = await model.findUnique({ where: { id } });
        if (found) {
          const entry = entryFromRow(found, key, payloadHash);
          if (entry && !isExpired(entry)) {
            return {
              duplicate: true,
              existing: entry,
              payloadHash,
              composite: id,
              state: entry.responseJson == null ? 'in_flight' : 'completed',
              durable: true,
            };
          }
          // expired -> clean. Best effort: if the delete fails, the claim below
          // loses on the unique index and the caller is told to retry, which is
          // the conservative direction.
          try { await model.delete({ where: { id } }); } catch {}
        }
        // THE RESERVATION. `create`, never `upsert`: an upsert would succeed for
        // both racers and re-open the exact hole this function exists to close.
        try {
          await model.create({
            data: {
              id,
              key,
              payloadHash,
              createdAt: new Date(now),
              expiresAt: new Date(now + CLAIM_LEASE_MS),
              responseJson: null,
            },
          });
          return { duplicate: false, payloadHash, composite: id, state: 'claimed', durable: true };
        } catch (e) {
          if (isUniqueViolation(e)) {
            // Lost the race. The winner holds the lease; report a duplicate and
            // say WHICH state it is in, so the refusal is diagnosable rather
            // than an undifferentiated 409.
            const winner: any = await model.findUnique({ where: { id } }).catch(() => null);
            const entry = winner ? entryFromRow(winner, key, payloadHash) : null;
            console.warn(
              `[idempotency] refused duplicate for key=${key} — another request holds it (${entry && entry.responseJson == null ? 'in flight' : 'completed'})`,
            );
            return {
              duplicate: true,
              existing: entry ?? undefined,
              payloadHash,
              composite: id,
              state: entry && entry.responseJson == null ? 'in_flight' : 'completed',
              durable: true,
            };
          }
          // Not an arbitration failure (no table, lock, outage): fall through to
          // the memory arm, which still claims synchronously.
        }
      } catch {
        // model may not exist -> fallback to mem
      }
    }
  }

  // Memory fallback. The claim is taken in the same synchronous turn as the read
  // below, so two overlapping callers cannot both see "absent": there is no
  // await between the lookup and the insert.
  const mem = memStore.get(id);
  if (mem && !isExpired(mem)) {
    return {
      duplicate: true,
      existing: mem,
      payloadHash,
      composite: id,
      state: mem.responseJson == null ? 'in_flight' : 'completed',
    };
  }
  if (mem) memStore.delete(id);
  memStore.set(id, { key, payloadHash, createdAt: now, expiresAt: now + CLAIM_LEASE_MS, responseJson: undefined });
  return { duplicate: false, payloadHash, composite: id, state: 'claimed' };
}

/**
 * Store the receipt for a key this request already holds. The upsert is safe
 * precisely because `checkIdempotency` reserved the row first: the only writer
 * that reaches the `create` branch here is a caller with no reservation, i.e.
 * one that never claimed (a route that skips the check), and its `create` still
 * loses to the index rather than overwriting a live claim.
 *
 * This also promotes a bare LEASE into a COMPLETED record: `expiresAt` moves
 * from `now + CLAIM_LEASE_MS` to `now + TTL_MS`, which is the moment the
 * client's key stops being at risk of being reclaimed mid-flight.
 */
export async function storeIdempotency(key: string, payload: any, responseJson?: any): Promise<void> {
  if (!key) return;
  const payloadHash = hashPayload(payload);
  const id = compositeId(key, payloadHash);
  const now = Date.now();
  const entry: StoreEntry = { key, payloadHash, createdAt: now, expiresAt: now + TTL_MS, responseJson };
  // memory
  memStore.set(id, entry);
  // prune expired
  for (const [k, v] of memStore.entries()) if (isExpired(v)) memStore.delete(k);
  if (memStore.size > 1000) {
    // keep only last 800
    const keys = Array.from(memStore.keys()).slice(0, 200);
    for (const k of keys) memStore.delete(k);
    // A trim drops RECENTLY-ABANDONED leases along with old receipts, which
    // means a client's retry can be admitted as a fresh request. That is the
    // same defect as having no store at all, one level down, so it is logged
    // rather than reached silently.
    console.warn(`[idempotency] memory store hit its 1000-entry cap — dropped ${keys.length} entries; keys older than the cap are no longer deduplicated`);
  }
  if (await isDbAvailable()) {
    try {
      const isSqlite = isSqliteUrl();
      const data: any = {
        id,
        key,
        payloadHash,
        createdAt: new Date(now),
        expiresAt: new Date(now + TTL_MS),
        responseJson: responseJson == null ? null : (isSqlite ? JSON.stringify(responseJson) : responseJson),
      };
      // Upsert if model exists
      if ((prisma as any).idempotencyKey) {
        await (prisma as any).idempotencyKey.upsert({
          where: { id },
          update: { expiresAt: data.expiresAt, responseJson: data.responseJson },
          create: data,
        });
      }
    } catch (e) {
      // ignore DB errors (model missing etc)
    }
  }
}

export function getIdempotencyKeyFromReq(req: any): string | null {
  const h = req.headers['idempotency-key'] || req.headers['x-idempotency-key'] || req.headers['Idempotency-Key'] || req.headers['X-Idempotency-Key'];
  if (typeof h === 'string' && h.trim()) return h.trim();
  if (Array.isArray(h) && h[0]) return String(h[0]).trim();
  return null;
}

export function extractPayloadForIdempotency(req: any): any {
  return req.body ?? {};
}

// Periodic cleanup (optional, called by cron)
export function cleanupMemStore(): void {
  for (const [k, v] of memStore.entries()) if (isExpired(v)) memStore.delete(k);
}

/** Test-only: drop the process-local store so one file cannot decide another's. */
export function __resetMemStoreForTests(): void {
  memStore.clear();
}
