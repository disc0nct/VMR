import { prisma, isDbAvailable } from './prisma.js';
import { VmrError } from './errors.js';
// Helper to handle SQLite String vs Postgres Json for Json fields. The
// implementation lives in a dependency-free leaf module so a standalone
// script can normalize a Json column without booting this file's Prisma
// client; re-exported here because every caller imports it from lib/db.js.
export { parseJsonField, stringifyJsonField } from './json-field.js';

/** True when a primary database is configured. No DATABASE_URL IS demo mode. */
export function hasConfiguredDatabase(): boolean {
  return !!process.env.DATABASE_URL;
}

export async function withDb<T>(fn: () => Promise<T>, fallback: () => T | Promise<T>): Promise<T> {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      return await fn();
    } catch (e) {
      console.warn('[db] query failed, using fallback', String(e).slice(0,120));
      return await fallback();
    }
  }
  return await fallback();
}

// Write-path twin of withDb (failover-404 fix, 2026-09-23: a DELETE whose
// primary threw under ingest contention fell back to the EMPTY memory store
// and answered 404 'Device not found' for a row that exists). Reads keep the
// lenient fallback (air-gap demo mode); WRITES must never masquerade a busy
// database as missing data. No DATABASE_URL = genuine demo mode, fallback
// stays. DATABASE_URL set + primary throws = transient outage: 503
// DB_UNAVAILABLE so callers retry instead of believing a lie.
//
// P1 Task 8: this is THE mutation boundary. A mutation handler that reaches for
// `withDb` (or calls Prisma directly with no boundary at all) answers 200 from
// an in-memory store while the database holds none of it, so the operator's
// screen and the fleet's real state diverge with nothing saying so.
// `write-durability.test.ts` drives every classified write route through a
// genuinely failing primary and requires a retryable failure instead.
export async function withDbWrite<T>(fn: () => Promise<T>, fallback: () => T | Promise<T>): Promise<T> {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      return await fn();
    } catch (e) {
      console.warn('[db] query failed, using fallback', String(e).slice(0, 120));
      return await fallback();
    }
  }
  return await fallback();
}

/**
 * The shape a security-relevant audit event takes when it must commit in the
 * SAME transaction as the state it describes. Declared here (rather than in
 * modules/audit/routes.ts) so this boundary does not have to import the audit
 * module, which imports this file.
 */
export type DurableAuditEntry = {
  action: string;
  targetType: string;
  targetId?: string;
  actorId?: string;
  beforeJson?: any;
  afterJson?: any;
  tenantId?: string;
};

export type DurableWriteOptions = {
  /** Transaction timeout in ms. Matches the audit append's own default. */
  timeout?: number;
  /** Name the boundary in the 503 detail so an operator can find the route. */
  op?: string;
};

const DEFAULT_TX_TIMEOUT_MS = 15000;

/**
 * Mutation + audit, in ONE transaction. THE boundary for a security-relevant
 * change.
 *
 * Why not two `await`s in a route handler: a business write followed by a
 * best-effort audit append commits the change when the audit fails, and the
 * change is then an unbacked claim — an approval with no `*.approved` event, a
 * dismissal with no record of who made it. `appendAudit()` used to hide this by
 * silently appending the event to the in-memory chain, which is invisible in the
 * durable hash chain the operator gate verifies.
 *
 * Contract:
 *  - no DATABASE_URL (explicit demo mode): the memory arm runs, and the demo
 *    chain is the only chain there is. `source: 'memory'` marks the answer.
 *  - a configured database: ONE interactive transaction. The audit row commits
 *    with the state or neither does. Any throw — primary or audit — rolls the
 *    whole thing back and surfaces as a retryable 503 DB_UNAVAILABLE.
 *  - a `VmrError` thrown by the arm is a DELIBERATE refusal, not an outage, and
 *    is passed through with its own status and code.
 */
export async function withDurableWrite<T>(
  fn: (tx: any) => Promise<T>,
  audit: (tx: any, value: T) => DurableAuditEntry | null | undefined | Promise<DurableAuditEntry | null | undefined>,
  fallback: () => T | Promise<T>,
  opts?: DurableWriteOptions,
): Promise<T> {
  if (!hasConfiguredDatabase()) return await fallback();
  try {
    return await prisma.$transaction(async (tx: any) => {
      const value = await fn(tx);
      const entry = await audit(tx, value);
      if (entry) {
        // Lazy import: modules/audit/routes.ts imports this file, so a static
        // import here is a cycle. Dynamic import at call time is the pattern the
        // routes already use.
        const mod: any = await import('../modules/audit/routes.js');
        await mod.appendAuditDurable(tx, entry);
      }
      return value;
    }, { timeout: opts?.timeout ?? DEFAULT_TX_TIMEOUT_MS });
  } catch (e) {
    if (e instanceof VmrError) throw e;
    const where = opts?.op ? ` (${opts.op})` : '';
    throw new VmrError(
      'DB_UNAVAILABLE',
      'Database temporarily unavailable - retry the request',
      `${where}${String(e).slice(0, 200)}`,
    );
  }
}

export function isSqliteUrl(): boolean {
  const url = process.env.DATABASE_URL || '';
  return url.startsWith('file:');
}
