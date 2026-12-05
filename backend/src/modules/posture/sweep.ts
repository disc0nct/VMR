// Posture verification and the stuck-dispatch sweeper. Pure walk helpers are
// kept here so worker/posture-sweep.ts imports the same implementation.
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { nextKeysetPage, newKeysetTraversal, type KeysetPage, type KeysetSpec } from '../../worker/keyset-cursor.js';
import { appendAuditSafe } from './shared.js';

// Verification hook: called by the posture ingestion route after a new audit
// lands. A verify_pending remediation whose checkId no longer appears in the
// new findings is VERIFIED (evidence = that audit id). Still-flagged checks
// stay verify_pending - the operator decides (re-apply or reject).
//
// Two anti-false-verify bindings (applied when `evidence` is supplied by the
// ingestion route; direct callers without it get the legacy absence check):
//  1. Tool binding: the remediation's propose-time auditor family
//     (paramsJson.auditTool) must match the verifying audit's tool. A
//     lynis->apotrope switch has disjoint check namespaces, so the new audit
//     can never prove the old tool's checks fixed - those rows stay
//     verify_pending instead of mass-verifying by omission.
//  2. Completeness binding: the report's findings array must hold at least
//     failed+warned entries (every fail/warn produces one finding). A short
//     report proves nothing about the missing checks - verify nothing.
export async function verifyPostureRemediations(
  deviceId: string,
  auditId: string,
  flaggedCheckIds: Set<string>,
  evidence?: { tool?: string; failed?: number; warned?: number; findingCount?: number; passed?: number; auditedAt?: string | null },
) {
  if (!(await isDbAvailable())) return;
  try {
    let auditTimeMs: number | null = null;
    if (evidence) {
      const failed = Number(evidence.failed ?? 0);
      const warned = Number(evidence.warned ?? 0);
      const count = Number(evidence.findingCount ?? 0);
      const passed = Number(evidence.passed ?? 0);
      if (Number.isFinite(failed) && Number.isFinite(warned) && Number.isFinite(count) && count < failed + warned) {
        await appendAuditSafe({ action: 'posture.verify_deferred_incomplete', targetType: 'device', targetId: deviceId, afterJson: { auditId, findingCount: count, failed, warned } });
        return;
      }
      // A report that measured nothing (no passes, fails or warnings) is not
      // evidence that a check was fixed; it is evidence the auditor did not
      // measure. Defer rather than mass-verify by omission.
      const measured = (Number.isFinite(failed) ? failed : 0)
        + (Number.isFinite(warned) ? warned : 0)
        + (Number.isFinite(passed) ? passed : 0);
      if (measured <= 0) {
        await appendAuditSafe({ action: 'posture.verify_deferred_empty_report', targetType: 'device', targetId: deviceId, afterJson: { auditId, passed, failed, warned, findingCount: count } });
        return;
      }
      if (evidence.auditedAt) {
        const parsed = Date.parse(String(evidence.auditedAt));
        if (Number.isFinite(parsed)) auditTimeMs = parsed;
      }
    }
    const pending = await prisma.postureRemediation.findMany({ where: { deviceId, status: 'verify_pending' } });
    for (const rem of pending) {
      if (!flaggedCheckIds.has(rem.checkId)) {
        // An audit that ran BEFORE the remediation's last transition cannot
        // prove the change took effect, however late it is delivered. Defer;
        // the next audit (with a newer auditedAt) decides.
        if (auditTimeMs != null && rem.updatedAt instanceof Date && rem.updatedAt.getTime() > auditTimeMs) {
          await appendAuditSafe({ action: 'posture.verify_deferred_pre_audit', targetType: 'device', targetId: deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, auditId, auditedAt: new Date(auditTimeMs).toISOString(), remediationUpdatedAt: rem.updatedAt.toISOString() } });
          continue;
        }
        // Propose-time auditor family (null for legacy rows predating the
        // auditTool stamp). Hoisted so the verified audit below can mark the
        // legacy population measurably.
        let storedTool: string | null = null;
        if (evidence?.tool) {
          try {
            const p = typeof rem.paramsJson === 'string' ? JSON.parse(rem.paramsJson) : rem.paramsJson;
            storedTool = p && typeof p.auditTool === 'string' ? p.auditTool : null;
          } catch { storedTool = null; }
          // Stamped rows on a tool-switched audit stay pending (a lynis->
          // apotrope switch has disjoint check namespaces, so the new audit
          // can never prove the old tool's checks fixed).
          if (storedTool && storedTool !== evidence.tool) {
            await appendAuditSafe({ action: 'posture.verify_deferred_tool_switch', targetType: 'device', targetId: deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, proposedUnder: storedTool, auditTool: evidence.tool, auditId } });
            continue;
          }
        }
        await prisma.postureRemediation.update({
          where: { id: rem.id },
          data: { status: 'verified', verifiedAuditId: auditId },
        });
        await appendAuditSafe({ action: 'posture.remediation_verified', targetType: 'device', targetId: deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, auditId, ...(evidence?.tool ? { auditTool: evidence.tool, legacy: storedTool === null } : {}) } });
      }
    }
  } catch {}
}

// Stuck-dispatch sweeper (driven daily by worker/posture-sweep.ts):
// a 'dispatched' remediation whose agent never reported back within 24h is
// re-armed to 'approved' for redelivery (attempt counter in resultJson);
// after 5 unanswered dispatches it is 'failed' (dispatch-exhausted).
// 'requested' audit requests never collected within 24h expire to 'failed'.
// Never throws - the worker tick must survive a poisoned row.
//
// P2 / WK-015: both walks used to page with `skip` over `orderBy: {updatedAt
// 'asc'}` with NO tiebreaker, and wrote back with an unconditional
// `update({where:{id}})`. `skip` is a position, so a result, a reject or a
// heartbeat that touched `updatedAt` between two page reads moved a row across
// a page boundary and the walk silently dropped it (or read it twice). The
// order was not total either: a bulk posture import writes many rows in the
// same millisecond, and a `updatedAt < cursor` predicate strands the rest of a
// tie block forever. Both walks are now keyset walks on the total order
// `(updatedAt, id)` through worker/keyset-cursor.ts, and every terminal write
// is a compare-and-set on the still-`dispatched` / still-`requested` status, so
// a late agent result can no longer be stomped by the sweeper. Rows that moved,
// lost the CAS, or were seen twice are COUNTED, not hidden.
export interface PostureStuckOutcome {
  redelivered: number;
  exhausted: number;
  expired: number;
  /** Rows a page re-presented that the walk had already read. */
  repeats: number;
  /** Rows the CAS refused: a live result/reject landed first and was kept. */
  skipped: number;
  /** Candidates the walk could not deliver; retried by the next daily run. */
  deferred: number;
}
const POSTURE_STUCK_SPEC: KeysetSpec = { keyField: 'updatedAt', idField: 'id', direction: 'asc' };
/** Pages one walk may read. A fleet with 40k stuck rows drains in 200 pages. */
const POSTURE_STUCK_MAX_PAGES = 2000;

/**
 * Walk a mutable set by keyset, one page per iteration, never by `skip`.
 * `countCandidates` is called ONCE, after the walk, and only to price the rows
 * whose key moved behind the cursor: they are retried by the next run and must
 * be reported rather than mistaken for "there was nothing to do".
 */
async function keysetDrain<T extends Record<string, any>>(
  load: (where: any, orderBy: any, take: number) => Promise<T[]>,
  countCandidates: () => Promise<number>,
  limit: number,
): Promise<{ rows: T[]; repeats: number; deferred: number }> {
  const out: T[] = [];
  const traversal = newKeysetTraversal();
  let repeats = 0;
  for (let page = 0; page < POSTURE_STUCK_MAX_PAGES; page++) {
    let p: KeysetPage<T>;
    try {
      p = await nextKeysetPage(load, traversal.cursor, { limit, spec: POSTURE_STUCK_SPEC, visited: traversal.visited });
    } catch (e: any) { console.warn(`[posture-sweep] keyset page failed: ${String(e?.message || e).slice(0, 300)}`); break; }
    repeats += p.repeats;
    for (const r of p.rows) out.push(r);
    if (!p.hasMore) break;
    // From the last row the QUERY returned, never the last row we kept: a page
    // that is entirely repeats must still advance or the walk never ends.
    traversal.cursor = p.next;
  }
  let deferred = 0;
  if (traversal.visited.size) {
    let eligibleNow = 0;
    try { eligibleNow = await countCandidates(); } catch { eligibleNow = traversal.visited.size; }
    deferred = Math.max(0, Number(eligibleNow) - traversal.visited.size);
  }
  return { rows: out, repeats, deferred };
}

export async function sweepPostureStuck(now: number = Date.now()): Promise<PostureStuckOutcome> {
  const out: PostureStuckOutcome = { redelivered: 0, exhausted: 0, expired: 0, repeats: 0, skipped: 0, deferred: 0 };
  try {
    if (!(await isDbAvailable())) return out;
  } catch { return out; }
  const cutoff = new Date(now - 24 * 60 * 60 * 1000);
  // Whole walk by keyset: the cursor is the last `(updatedAt, id)` the query
  // returned, so a row that is updated or deleted while the walk is reading is
  // neither skipped nor read twice.
  try {
    const stuckWhere = { status: 'dispatched', updatedAt: { lt: cutoff } };
    const stuck = await keysetDrain<any>(
      (where, orderBy, take) => prisma.postureRemediation.findMany({
        where: where ? { AND: [stuckWhere, where] } : stuckWhere,
        orderBy,
        take,
        // updatedAt is the sort key, so it must be SELECTED: a keyset page that
        // cannot read its own key cannot advance. (This exact omission is why a
        // page failure here is logged rather than swallowed - a silently empty
        // sweep is indistinguishable from a fleet with nothing to sweep.)
        select: { id: true, deviceId: true, checkId: true, resultJson: true, updatedAt: true },
      }),
      () => prisma.postureRemediation.count({ where: stuckWhere }),
      200,
    );
    out.repeats += stuck.repeats;
    out.deferred += stuck.deferred;
    console.log(`[posture-sweep] stuck-dispatch candidates=${stuck.rows.length} repeats=${stuck.repeats} deferred=${stuck.deferred}`);
    for (const r of stuck.rows) {
      try {
        let prev: any = {};
        try { prev = typeof r.resultJson === 'string' ? JSON.parse(r.resultJson) : (r.resultJson || {}); } catch { prev = {}; }
        if (!prev || typeof prev !== 'object') prev = {};
        const attempts = Number((prev as any).attempts || 0) + 1;
        const merged: any = { ...prev, redelivered: true, attempts };
        const target = attempts >= 5 ? 'failed' : 'approved';
        if (attempts >= 5) merged.reason = 'dispatch-exhausted';
        // CAS: only a still-'dispatched' row may transition. An agent result or
        // an operator reject that landed first is the newer truth, so this
        // write must not overwrite it.
        const applied = await prisma.postureRemediation.updateMany({ where: { id: r.id, status: 'dispatched' }, data: { status: target, resultJson: JSON.stringify(merged) } });
        if (applied.count !== 1) { out.skipped++; continue; }
        if (attempts >= 5) {
          out.exhausted += 1;
          await appendAuditSafe({ action: 'posture.remediation_dispatch_exhausted', targetType: 'device', targetId: r.deviceId, afterJson: { remediationId: r.id, checkId: r.checkId, attempts } });
        } else {
          out.redelivered += 1;
          await appendAuditSafe({ action: 'posture.remediation_redelivered', targetType: 'device', targetId: r.deviceId, afterJson: { remediationId: r.id, checkId: r.checkId, attempts } });
        }
      } catch { out.skipped++; }
    }
  } catch {}
  try {
    const staleWhere = { status: 'requested', updatedAt: { lt: cutoff } };
    const stale = await keysetDrain<any>(
      (where, orderBy, take) => prisma.postureAuditRequest.findMany({
        where: where ? { AND: [staleWhere, where] } : staleWhere,
        orderBy,
        take,
        select: { id: true, deviceId: true, updatedAt: true },
      }),
      () => prisma.postureAuditRequest.count({ where: staleWhere }),
      200,
    );
    out.repeats += stale.repeats;
    out.deferred += stale.deferred;
    console.log(`[posture-sweep] expired-request candidates=${stale.rows.length} repeats=${stale.repeats} deferred=${stale.deferred}`);
    for (const s of stale.rows) {
      try {
        // Same CAS rule: a request the agent already collected is not 'failed'.
        const applied = await prisma.postureAuditRequest.updateMany({ where: { id: s.id, status: 'requested' }, data: { status: 'failed', reason: 'expired-never-collected' } });
        if (applied.count !== 1) { out.skipped++; continue; }
        out.expired += 1;
        await appendAuditSafe({ action: 'posture.audit_request_expired', targetType: 'device', targetId: s.deviceId, afterJson: { requestId: s.id } });
      } catch { out.skipped++; }
    }
  } catch {}
  return out;
}
