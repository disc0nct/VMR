// Triage/assignment decisions: validation, tenant guard, compare-and-set and
// the adjacent audit event. Extracted from routes.ts unchanged.
import { VmrError } from '../../lib/errors.js';
import { FINDING_OPERATOR_CLOSED, FINDING_STATUSES, MITIGATION_CONTROL_TYPES } from '../../lib/statuses.js';
import { prisma } from '../../lib/prisma.js';
import { withDb, withDurableWrite, parseJsonField, isSqliteUrl } from '../../lib/db.js';
import { lockUserRow } from '../../lib/user-row-lock.js';
import { findings } from './stores.js';
import { TRIAGE_ROLE_ORDER } from './roles.js';

/**
 * F-04: the expiry date a dismissal / risk acceptance may carry.
 *
 * `Finding.dismissedUntil` has existed in BOTH schemas since the beginning and
 * nothing ever wrote it: the triage API accepted the field in a request body and
 * dropped it, so an accepted risk never resurfaced. The contract is deliberately
 * narrow - only the two statuses that are a time-bounded operator decision may
 * carry one (a proven false positive is permanent), and a past date is refused
 * rather than silently stored (it would reopen on the next sweep, which reads as
 * the platform ignoring the operator).
 */
/**
 * F-04 / F-05: one parser for every "this decision expires at" field.
 *
 * `null`/empty means "no window". A date-only value means through the END of
 * that day (the `firstTo` convention above), never 00:00Z. A past date is
 * refused rather than stored - it would reopen on the next sweep, which reads
 * as the platform ignoring the operator.
 */
export function parseFutureDate(raw: unknown, field = 'date', now: number = Date.now()): Date | null {
  if (raw === undefined || raw === null || raw === '') return null;
  const s = String(raw);
  const d = new Date(s);
  if (!Number.isFinite(d.getTime())) throw { status: 400, error: `${field} must be a valid ISO date (YYYY-MM-DD or full timestamp)` };
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) d.setUTCHours(23, 59, 59, 999);
  if (d.getTime() <= now) throw { status: 400, error: `${field} must be in the future` };
  return d;
}

/** Back-compat name for the dismissal window. */
export function parseDismissedUntil(raw: unknown, now: number = Date.now()): Date | null {
  return parseFutureDate(raw, 'dismissedUntil', now);
}

/**
 * F-05: a `mitigated` finding must carry the compensating control that
 * justifies it. A status alone is an unbacked claim; the reference is what an
 * auditor checks, and the expiry is when the claim has to be re-argued.
 *
 * `MITIGATION_CONTROL_TYPES` lives in `lib/statuses.ts` (imported above) so the
 * console picker and this validator share one list.
 */
export interface MitigationEvidence {
  controlType: string;
  reference: string;
  notes: string | null;
  expiresAt: Date | null;
}

export function parseMitigation(raw: unknown, now: number = Date.now()): MitigationEvidence {
  const m: any = raw;
  if (!m || typeof m !== 'object') {
    throw { status: 400, error: 'A mitigated finding requires mitigation evidence (controlType + reference)' };
  }
  const controlType = String(m.controlType ?? '').trim();
  if (!(MITIGATION_CONTROL_TYPES as readonly string[]).includes(controlType)) {
    throw { status: 400, error: `mitigation.controlType must be one of: ${MITIGATION_CONTROL_TYPES.join(', ')}` };
  }
  const reference = String(m.reference ?? '').trim();
  if (reference.length < 3 || reference.length > 200) {
    throw { status: 400, error: 'mitigation.reference must be 3-200 characters (a change ticket, rule id or control reference)' };
  }
  const notes = m.notes == null ? null : String(m.notes).trim().slice(0, 500);
  const expiresAt = parseFutureDate(m.expiresAt, 'mitigation.expiresAt', now);
  return { controlType, reference, notes: notes || null, expiresAt };
}

export async function triageFindingById(id: string, opts: { role: string | null; actorId: string | null; status?: string; dismissedReason?: string; dismissedUntil?: string | Date | null; mitigation?: unknown; expectedStatus?: string | null; tenantId?: string | null }) {
  const { role, actorId, status, dismissedReason, tenantId } = opts;
  const order = role ? (TRIAGE_ROLE_ORDER[role] ?? -1) : -1;
  const targetStatus = status || 'triaged';
  // RoleGate: Analyst+ can triage and mark false positives; Operator+ can dismiss or
  // accept risk (both demand a written justification); false_positive requires an
  // optional reason (the auditor wants a note, the analyst gets speed).
  if (!role || order < 2) {
    throw { status: 403, error: 'Forbidden: Analyst+ required for triage' };
  }
  if (targetStatus === 'risk_accepted' && order < 3) {
    throw { status: 403, error: 'Forbidden: Operator+ required to accept risk' };
  }
  if (targetStatus === 'dismissed' && order < 3) {
    throw { status: 403, error: 'Forbidden: Operator+ required to dismiss' };
  }
  // F-05: a compensating control is an operator-level risk decision, like risk
  // acceptance. Analyst+ may propose it; only Operator+ may assert it.
  if (targetStatus === 'mitigated' && order < 3) {
    throw { status: 403, error: 'Forbidden: Operator+ required to mark a finding mitigated' };
  }
  if ((targetStatus === 'dismissed' || targetStatus === 'risk_accepted') && (!dismissedReason || String(dismissedReason).trim().length < 5)) {
    throw { status: 400, error: `dismissedReason required (min 5 chars) when ${targetStatus === 'dismissed' ? 'dismissing' : 'accepting risk'}` };
  }
  // Canonical finding vocabulary (lib/statuses.ts) — never restate literals here.
  const allowedStatuses = [...FINDING_STATUSES];
  if (!allowedStatuses.includes(targetStatus)) {
    throw { status: 400, error: 'Invalid status' };
  }
  // F-04: expiry belongs only to the two time-bounded operator decisions.
  // A false positive is a permanent verdict; `open`/`triaged` must never carry
  // a dismissal expiry at all.
  const expiryBearing = targetStatus === 'dismissed' || targetStatus === 'risk_accepted';
  const dismissedUntil = expiryBearing ? parseDismissedUntil(opts.dismissedUntil) : null;
  // F-05: mitigation evidence is mandatory for the status and cleared for
  // every other status, so a reopened/resolved row cannot keep a stale claim.
  const mitigation = targetStatus === 'mitigated' ? parseMitigation(opts.mitigation) : null;
  // Tenant guard (round-8 finding 1): triage/dismiss writes are tenant-scoped
  // like every other finding write — a non-SuperAdmin caller moves ONLY rows
  // in their own tenant (404, never 403: no cross-tenant existence
  // disclosure). Checked BEFORE withDb. It used to say "withDb swallows arm
  // throws into the memory fallback, so an in-arm throw would not reliably 404"
  // — that is no longer true and the guard is now the better of the two: a
  // store that cannot be read raises DB_UNAVAILABLE (both triage doors
  // re-throw it, so the request answers a retryable 503), while an UNREADABLE
  // owner still fails closed at 404 exactly as before. Errors fail closed
  // (unknown owner or unresolvable caller tenant → 404).
  if (role !== 'SuperAdmin') {
    const owner: string | null = await withDb(async () => {
      const f: any = await prisma.finding.findUnique({ where: { id }, select: { tenantId: true } });
      return f ? String((f as any).tenantId || '') : null;
    }, async () => {
      const f = findings.find(x => x.id === id);
      return f ? String((f as any)?.tenantId || '') : null;
    });
    if (!tenantId || owner === null || owner !== String(tenantId)) {
      throw { status: 404, error: 'Not found' };
    }
  }
  // P1 Task 8: the triage write and its `finding.triage` audit event are ONE
  // transaction. Before, the audit was a best-effort `try {} catch {}` AFTER a
  // committed update, so a failing append left a dismissal / false positive /
  // risk acceptance with no record of who made it — an unbacked claim on a
  // security decision. The append now happens on the same transaction client, so
  // a failed audit rolls the status change back with it.
  let prevStatus = '';
  const result = await withDurableWrite<any>(async (tx: any) => {
    const f: any = await tx.finding.findUnique({ where: { id: id } });
    if (!f) return null;
    // F-12 / M5: optimistic concurrency as a REAL compare-and-set. A
    // findUnique-then-update is only atomic by accident on SQLite's single
    // writer; on Postgres at READ COMMITTED a second transaction can commit
    // between the read and the write and still win silently. The status
    // predicate now lives on the WRITE itself, so the losing tab is refused by
    // the database, not by a prior observation. Omitted by callers that intend
    // to be unconditional (the bulk route loops by design).
    prevStatus = f.status;
    const updateData = {
      status: targetStatus,
      dismissedReason: [...FINDING_OPERATOR_CLOSED].includes(targetStatus) ? (dismissedReason || null) : null,
      // F-04: persist the bounded exception window. Cleared on every other
      // status so a reopened row can never keep a stale expiry.
      dismissedUntil: dismissedUntil,
      // F-05: mitigation evidence is the claim itself. Stored as JSON text on
      // sqlite / Json on pg (the same duality evidenceJson uses), and cleared
      // for every non-mitigated status.
      mitigationJson: mitigation
        ? (isSqliteUrl()
          ? JSON.stringify({ controlType: mitigation.controlType, reference: mitigation.reference, notes: mitigation.notes, expiresAt: mitigation.expiresAt ? mitigation.expiresAt.toISOString() : null })
          : { controlType: mitigation.controlType, reference: mitigation.reference, notes: mitigation.notes, expiresAt: mitigation.expiresAt ? mitigation.expiresAt.toISOString() : null })
        : null,
      mitigationExpiresAt: mitigation?.expiresAt ?? null,
      lastSeen: new Date(),
      // Evidence unchanged here — do not rewrite evidenceJson verbatim
      // (a verbatim rewrite without ...findingIndexFields risks index drift
      // on sqlite/postgres duality; triage only moves status).
    } as any;
    let updated: any;
    if (opts.expectedStatus != null) {
      const cas = await tx.finding.updateMany({
        where: { id: id, status: String(opts.expectedStatus) },
        data: updateData,
      });
      if (Number(cas?.count || 0) !== 1) {
        const current: any = await tx.finding.findUnique({ where: { id: id }, select: { status: true } });
        const nowStatus = String(current?.status ?? 'missing');
        throw new VmrError('CONFLICT', `This finding changed while you were triaging it (now "${nowStatus}"). Reload the row and re-apply your decision.`, {
          code: 'STALE_WRITE', expectedStatus: String(opts.expectedStatus), currentStatus: nowStatus, findingId: id,
        });
      }
      updated = await tx.finding.findUniqueOrThrow({ where: { id: id }, include: { vulnerability: true, device: true } });
    } else {
      updated = await tx.finding.update({
        where: { id: id },
        data: updateData,
        include: { vulnerability: true, device: true },
      });
    }
    // Operator-closed decisions usually apply to the PACKAGE, not one CVE
    // (round-5 B1: a proven Ubuntu backport FP re-surfaced for every sibling
    // CVE of the same package). Surface the siblings so the UI can offer
    // "apply to all N" (which posts back through /findings/bulk).
    let siblings: any[] = [];
    if ([...FINDING_OPERATOR_CLOSED].includes(targetStatus)) {
      try {
        const { deriveFindingPackage } = await import('../../lib/finding-package.js');
        const myPkg = deriveFindingPackage(updated.evidenceJson);
        if (myPkg) {
          // Structured evidence package equality on the indexed column
          // (dialect-safe; the JS pass below still demands exact derived-name
          // identity, the LIKE arm only narrows).
          const samePkg: any[] = await tx.finding.findMany({
            where: {
              deviceId: updated.deviceId,
              status: { in: ['open', 'triaged'] },
              id: { not: updated.id },
              evidencePkg: myPkg,
            },
            include: { vulnerability: { select: { cveId: true } } },
            take: 200,
          });
          siblings = samePkg
            .filter((x: any) => deriveFindingPackage(x.evidenceJson) === myPkg)
            .slice(0, 50)
            .map((x: any) => ({ id: x.id, cve: x.vulnerability?.cveId, riskScore: x.riskScore }));
        }
      } catch { /* sibling surfacing is advisory */ }
    }
    return { finding: { ...updated, firstSeen: updated.firstSeen.toISOString(), lastSeen: updated.lastSeen.toISOString(), slaDue: updated.slaDue?.toISOString(), dismissedUntil: updated.dismissedUntil ? updated.dismissedUntil.toISOString() : null, mitigation: parseJsonField(updated.mitigationJson), mitigationExpiresAt: updated.mitigationExpiresAt ? updated.mitigationExpiresAt.toISOString() : null, evidenceJson: parseJsonField(updated.evidenceJson) }, siblings, source: 'db' };
  }, (_tx: any, value: any) => {
    if (!value?.finding) return null;
    return {
      action: 'finding.triage',
      targetType: 'finding',
      targetId: value.finding.id,
      actorId: actorId || undefined,
      tenantId: value.finding.tenantId,
      beforeJson: { status: prevStatus },
      afterJson: { status: targetStatus, dismissedReason: dismissedReason || null, dismissedUntil: dismissedUntil ? dismissedUntil.toISOString() : null, mitigation: mitigation ? { controlType: mitigation.controlType, reference: mitigation.reference, notes: mitigation.notes, expiresAt: mitigation.expiresAt ? mitigation.expiresAt.toISOString() : null } : null },
    };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL): the memory store is the whole platform
    // there, and its chain is a memory chain.
    const f = findings.find(x => x.id === id);
    if (!f) return null;
    const prev = f.status;
    f.status = targetStatus;
    if ([...FINDING_OPERATOR_CLOSED].includes(targetStatus)) {
      (f as any).dismissedReason = dismissedReason;
      (f as any).dismissedUntil = dismissedUntil ? dismissedUntil.toISOString() : null;
    } else {
      delete (f as any).dismissedReason;
      delete (f as any).dismissedUntil;
    }
    if (targetStatus === 'mitigated' && mitigation) {
      (f as any).mitigationJson = { controlType: mitigation.controlType, reference: mitigation.reference, notes: mitigation.notes, expiresAt: mitigation.expiresAt ? mitigation.expiresAt.toISOString() : null };
      (f as any).mitigationExpiresAt = mitigation.expiresAt ? mitigation.expiresAt.toISOString() : null;
    } else {
      delete (f as any).mitigationJson;
      delete (f as any).mitigationExpiresAt;
    }
    f.lastSeen = new Date().toISOString();
    try {
      const auditMod: any = await import('../audit/routes.js');
      await auditMod.appendAudit({ action: 'finding.triage', targetType: 'finding', targetId: f.id, actorId: actorId || undefined, tenantId: (f as any).tenantId, beforeJson: { status: prev }, afterJson: { status: targetStatus, dismissedReason: dismissedReason || null, dismissedUntil: dismissedUntil ? dismissedUntil.toISOString() : null, mitigation: mitigation ? { controlType: mitigation.controlType, reference: mitigation.reference } : null } });
    } catch {}
    return { finding: f, source: 'memory' };
  }, { op: 'vuln:finding-triage' });
  if (!result) throw { status: 404, error: 'Not found' };
  return result;
}

/**
 * F-06: individual ownership. `assigneeId` is a User in the SAME tenant as the
 * finding; the API refuses a cross-tenant assignment (404 for the finding is
 * not enough - a valid finding with a foreign assignee would leak the
 * assignment into another tenant's queue).
 *
 * The write is a compare-and-set on the status the caller saw (when supplied),
 * for the same reason triage is: an assignment racing a dismissal must not
 * overwrite the operator's decision.
 */
export async function assignFindingById(id: string, opts: { role: string | null; actorId: string | null; tenantId?: string | null; assigneeId?: string | null; expectedStatus?: string | null }) {
  const order = opts.role ? (TRIAGE_ROLE_ORDER[opts.role] ?? -1) : -1;
  if (!opts.role || order < 2) throw { status: 403, error: 'Forbidden: Analyst+ required to assign findings' };
  const assigneeId = opts.assigneeId == null || String(opts.assigneeId).trim() === '' ? null : String(opts.assigneeId).trim();

  let prevAssignee: string | null = null;
  const result = await withDurableWrite<any>(async (tx: any) => {
    const f: any = await tx.finding.findUnique({ where: { id: id }, select: { id: true, tenantId: true, status: true, assigneeId: true } });
    if (!f) return null;
    if (opts.role !== 'SuperAdmin' && (!opts.tenantId || String(f.tenantId) !== String(opts.tenantId))) {
      // VmrError, not a plain object: withDurableWrite answers any non-VmrError
      // throw as a retryable 503, which would report a tenant refusal as an
      // outage.
      throw new VmrError('NOT_FOUND', 'Not found');
    }
    if (assigneeId) {
      await lockUserRow(tx, assigneeId);
      const u: any = await tx.user.findUnique({ where: { id: assigneeId }, select: { id: true, tenantId: true, enabled: true } });
      if (!u || String(u.tenantId) !== String(f.tenantId)) {
        throw new VmrError('VALIDATION', 'The assignee must be a user in the finding\'s tenant');
      }
      if (u.enabled === false) throw new VmrError('VALIDATION', 'The assignee is disabled');
    }
    if (opts.expectedStatus != null && String(f.status) !== String(opts.expectedStatus)) {
      throw new VmrError('CONFLICT', `This finding changed while you were assigning it (now "${f.status}"). Reload the row and try again.`, {
        code: 'STALE_WRITE', currentStatus: String(f.status), findingId: id,
      });
    }
    prevAssignee = f.assigneeId ? String(f.assigneeId) : null;
    const cas = await tx.finding.updateMany({
      where: { id: id, ...(opts.expectedStatus != null ? { status: String(opts.expectedStatus) } : {}) },
      data: { assigneeId: assigneeId, lastSeen: new Date() } as any,
    });
    if (Number(cas?.count || 0) !== 1) {
      throw new VmrError('CONFLICT', 'This finding changed while you were assigning it. Reload the row and try again.', { code: 'STALE_WRITE', findingId: id });
    }
    const updated: any = await tx.finding.findUniqueOrThrow({ where: { id: id }, include: { vulnerability: true, device: true } });
    return {
      finding: {
        ...updated,
        firstSeen: updated.firstSeen.toISOString(),
        lastSeen: updated.lastSeen.toISOString(),
        slaDue: updated.slaDue ? updated.slaDue.toISOString() : null,
        dismissedUntil: updated.dismissedUntil ? updated.dismissedUntil.toISOString() : null,
        mitigation: parseJsonField(updated.mitigationJson),
        mitigationExpiresAt: updated.mitigationExpiresAt ? updated.mitigationExpiresAt.toISOString() : null,
        evidenceJson: parseJsonField(updated.evidenceJson),
      },
      source: 'db',
    };
  }, (_tx: any, value: any) => {
    if (!value?.finding) return null;
    return {
      action: 'finding.assigned',
      targetType: 'finding',
      targetId: id,
      actorId: opts.actorId || undefined,
      tenantId: value.finding.tenantId,
      beforeJson: { assigneeId: prevAssignee },
      afterJson: { assigneeId: assigneeId, status: value.finding.status },
    };
  }, async () => {
    const f = findings.find((x) => x.id === id);
    if (!f) return null;
    const prev = (f as any).assigneeId ?? null;
    (f as any).assigneeId = assigneeId;
    try {
      const auditMod: any = await import('../audit/routes.js');
      await auditMod.appendAudit({ action: 'finding.assigned', targetType: 'finding', targetId: id, actorId: opts.actorId || undefined, tenantId: (f as any).tenantId, beforeJson: { assigneeId: prev }, afterJson: { assigneeId } });
    } catch {}
    return { finding: f, source: 'memory' };
  }, { op: 'vuln:finding-assign' });
  if (!result) throw { status: 404, error: 'Not found' };
  return result;
}
