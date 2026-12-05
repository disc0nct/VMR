// Posture remediation HTTP handlers: list, propose, approve and reject.
// Route registrations stay in routes.ts, in their original order.
import { prisma } from '../../lib/prisma.js';
import { withDb, withDurableWrite } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { postureCatalogFor } from '../../lib/posture-catalog.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { jwtActor, scopedTenantId } from './shared.js';
import {
  createRemediationSchema,
  casApprove,
  withProvenance,
  catalogStaleConflict,
} from './remediation-state.js';

// Fleet-wide / per-device listing with the latest audit context.
export async function listDeviceRemediations(req: any, res: any): Promise<void> {
  const { deviceInTenant } = await import('../../lib/tenant.js');
  let allowed: any = null;
  try { allowed = await deviceInTenant(req.params.id, req); } catch { return res.status(500).json({ error: 'Tenant check failed' }); }
  if (!allowed) return res.status(404).json({ error: 'Not found' });
  const result = await withDb(async () => {
    const rows: any[] = await prisma.postureRemediation.findMany({
      where: { deviceId: req.params.id },
      orderBy: { updatedAt: 'desc' },
      take: 200,
    });
    return rows.map(withProvenance);
  }, async () => []);
  return res.json({ remediations: result || [] });
}

export async function listPostureRemediations(req: any, res: any): Promise<void> {
  const deviceId = typeof req.query.deviceId === 'string' ? req.query.deviceId : undefined;
  if (deviceId) {
    const { deviceInTenant } = await import('../../lib/tenant.js');
    let allowed: any = null;
    try { allowed = await deviceInTenant(deviceId, req); } catch { return res.status(500).json({ error: 'Tenant check failed' }); }
    if (!allowed) return res.status(404).json({ error: 'Not found' });
  }
  const result = await withDb(async () => {
    if (deviceId) {
      const rows: any[] = await prisma.postureRemediation.findMany({
        where: { deviceId },
        orderBy: { updatedAt: 'desc' },
        take: 500,
        include: { device: { select: { hostname: true } } },
      });
      return rows.map(withProvenance);
    }
    // Tenant prefilter (TN2): without it a tenant-A list call leaks
    // tenant-B rows. Fail-closed default: an unresolvable tenant (null tid)
    // sees an EMPTY set, never the unscoped fleet. Every JWT carries a tenant
    // claim, so no legitimate caller needs the legacy unscoped fallback.
    //
    // BE-065: the `catch {}` that used to sit here turned an UNREADABLE device
    // store into `tenantIds: []` and the page answered `remediations: []` - the
    // console drew a tenant with no outstanding posture work, for a store it
    // had never been able to ask. An unresolvable tenant still yields an empty
    // set (that is the `if (tid)` guard, and it is not a catch); only a store
    // that could not be read now reaches the `withDb` boundary, which answers
    // a retryable 503 DB_UNAVAILABLE and does not consult the demo arm.
    let scope: any = { deviceId: { in: [] } };
    const tid = await scopedTenantId(req);
    if (tid) {
      const tdevs = await prisma.device.findMany({ where: { tenantId: tid }, select: { id: true } });
      scope = { deviceId: { in: tdevs.map((d: any) => d.id) } };
    }
    const rows: any[] = await prisma.postureRemediation.findMany({
      where: scope,
      orderBy: { updatedAt: 'desc' },
      take: 500,
      include: { device: { select: { hostname: true } } },
    });
    return rows.map(withProvenance);
  }, async () => []);
  return res.json({ remediations: result || [] });
}

// Propose a remediation for a check: the check must currently be failing in
// the device's latest audit and must exist in the platform-reviewed catalog.
export async function proposePostureRemediation(req: any, res: any): Promise<void> {
  const actor = jwtActor((req as any).user);
  if (!actor) return res.status(401).json({ error: 'Authentication required' });
  const parsed = createRemediationSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  const checkId = parsed.data.checkId.trim().toUpperCase();
  const entry = postureCatalogFor(checkId);
  if (!entry) {
    return res.status(404).json({ error: `Check ${checkId} is not in the posture remediation catalog - the platform only offers reviewed, idempotent changes`, code: 'NOT_CATALOGUED' });
  }
  const result = await withDurableWrite<any>(async (tx: any) => {
    const dev = await tx.device.findUnique({ where: { id: req.params.id }, select: { id: true, os: true, tenantId: true } });
    if (!dev) return null;
    {
      // Tenant guard (round-3 TN2): approved remediations execute on the host.
      const { currentTenantId } = await import('../../lib/tenant.js');
      const tid = await currentTenantId(req);
      if (tid && String(dev.tenantId) !== String(tid)) return null;
    }
    if (!String(dev.os || '').toLowerCase().includes('linux')) {
      return { conflict: 'This catalog entry targets Linux hosts' };
    }
    // Live finding required: remediate what the auditor actually flagged.
    const latestAudit = await tx.postureAudit.findFirst({
      where: { deviceId: req.params.id },
      orderBy: { createdAt: 'desc' },
      include: { findings: { where: { checkId } } },
    });
    if (!latestAudit || !latestAudit.findings.length) {
      return { conflict: `Check ${checkId} is not failing in the latest audit of this device - nothing to remediate` };
    }
    // One active remediation per check per device.
    const active = await tx.postureRemediation.findFirst({
      where: { deviceId: req.params.id, checkId, status: { in: ['proposed', 'approved', 'dispatched', 'applied', 'verify_pending'] } },
    });
    if (active) return { conflict: `An active posture remediation for ${checkId} already exists (${active.status})`, existing: active };
    // Provenance stamp: which catalog revision produced this script hash,
    // so a later catalog edit cannot silently change an approved change.
    let catalogVersion = '1';
    let scriptSha = hashPayloadShort(entry.script);
    try {
      const mod: any = await import('../../lib/posture-catalog.js');
      catalogVersion = String(mod.CATALOG_VERSION ?? '1');
      if (typeof mod.scriptSha === 'function') scriptSha = String(mod.scriptSha(entry.script));
    } catch {}
    const remediation = await tx.postureRemediation.create({
      data: {
        deviceId: req.params.id,
        checkId,
        title: entry.title,
        action: entry.action,
        // auditTool binds verification to the auditor family that flagged the
        // check (lynis vs apotrope have disjoint check namespaces — a tool
        // switch must not mass-verify the other tool's pending rows).
        paramsJson: JSON.stringify({ script: entry.script, catalogVersion, scriptSha, auditTool: latestAudit.tool }),
        rationale: entry.rationale,
        requestedBy: actor,
      },
    });
    return { remediation };
  }, (_tx: any, value: any) => {
    if (!value?.remediation) return null;
    // P1 Task 8: in the same transaction as the proposal, so a queued change can
    // never exist without the `posture.remediation_proposed` event that says who
    // queued it.
    return { action: 'posture.remediation_proposed', targetType: 'device', targetId: req.params.id, afterJson: { remediationId: value.remediation.id, checkId, requestedBy: actor } };
  }, async () => null, { op: 'posture:propose-remediation' });
  if (result === null) return res.status(404).json({ error: 'Device not found' });
  if ('conflict' in (result as any)) return res.status(409).json(result);
  return res.json({ ok: true, remediation: (result as any).remediation });
}

// Single approval (config edits, not package mutations) - approved tasks are
// dispatched by collectCommands on the agent's next heartbeat.
export async function approvePostureRemediation(req: any, res: any): Promise<void> {
  const actor = jwtActor((req as any).user);
  if (!actor) return res.status(401).json({ error: 'Authentication required' });
  const result = await withDurableWrite<any>(async (tx: any) => {
    const rem: any = await tx.postureRemediation.findUnique({ where: { id: req.params.id } });
    if (!rem) return null;
    {
      const { deviceInTenant } = await import('../../lib/tenant.js');
      let allowed: any = null;
      try { allowed = await deviceInTenant(rem.deviceId, req); } catch { throw new VmrError('INTERNAL', 'Tenant check failed'); }
      if (!allowed) return null;
    }
    if (rem.status !== 'proposed') return { conflict: `Cannot approve from ${rem.status}` };
    // Two-person approval gate (platformSetting posture_two_approvals,
    // default off = single-approve legacy behavior). When on, the first
    // approve records firstApproval in resultJson and keeps 'proposed';
    // only a DIFFERENT actor completes the transition to 'approved'.
    let twoOn = false;
    try {
      const s: any = await tx.platformSetting.findUnique({ where: { key: 'posture_two_approvals' } });
      twoOn = !!s && String(s.value).toLowerCase() === 'true';
    } catch {}
    if (twoOn) {
      let prev: any = {};
      try { prev = typeof rem.resultJson === 'string' ? JSON.parse(rem.resultJson) : (rem.resultJson || {}); } catch { prev = {}; }
      if (!prev || typeof prev !== 'object') prev = {};
      const first = (prev as any).firstApproval;
      if (!first || typeof first.by !== 'string' || !first.by) {
        // Stale-catalog check belongs on the FIRST approval too: otherwise a
        // first approver can pin a superseded script and the second approver
        // only learns at completion time (previously checked on second only).
        const staleFirst = await catalogStaleConflict(rem);
        if (staleFirst) return staleFirst;
        const merged = { ...prev, firstApproval: { by: actor, at: new Date().toISOString() } };
        const updated = await casApprove(tx, rem, { resultJson: JSON.stringify(merged) });
        if (!updated) return { conflict: 'Another approval landed on this remediation first - reload and approve again', code: 'STATE_RACE' };
        return { remediation: updated, needSecond: true, auditKind: 'first_approval' };
      }
      if (String(first.by) === String(actor)) {
        return { conflict: 'Second approval must come from a different approver', code: 'NEED_SECOND_APPROVER' };
      }
      const staleSecond = await catalogStaleConflict(rem);
      if (staleSecond) return staleSecond;
      const merged = { ...prev, secondApproval: { by: actor, at: new Date().toISOString() } };
      const updated = await casApprove(tx, rem, { status: 'approved', approvedBy: actor, resultJson: JSON.stringify(merged) });
      if (!updated) return { conflict: 'Another approval landed on this remediation first - reload and approve again', code: 'STATE_RACE' };
      return { remediation: updated, auditKind: 'approved' };
    }
    const staleSingle = await catalogStaleConflict(rem);
    if (staleSingle) return staleSingle;
    const updated = await casApprove(tx, rem, { status: 'approved', approvedBy: actor });
    if (!updated) return { conflict: 'Another approval landed on this remediation first - reload and approve again', code: 'STATE_RACE' };
    return { remediation: updated, auditKind: 'approved' };
  }, (_tx: any, value: any) => {
    // P1 Task 8: the approval and its event are one transaction. An approval
    // that executes a config change on a host must never be able to commit
    // without the record of who approved it.
    if (!value?.remediation) return null;
    const rem = value.remediation;
    return value.auditKind === 'first_approval'
      ? { action: 'posture.remediation_first_approval', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, by: actor } }
      : { action: 'posture.remediation_approved', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, approvedBy: actor } };
  }, async () => null, { op: 'posture:approve-remediation' });
  if (result === null) return res.status(404).json({ error: 'Not found' });
  if ('conflict' in (result as any)) return res.status(409).json(result);
  if ((result as any).needSecond) return res.json({ ok: true, remediation: (result as any).remediation, needSecond: true });
  return res.json({ ok: true, remediation: (result as any).remediation });
}

export async function rejectPostureRemediation(req: any, res: any): Promise<void> {
  const actor = jwtActor((req as any).user);
  if (!actor) return res.status(401).json({ error: 'Authentication required' });
  const reason = String(req.body?.reason || '').trim();
  if (reason.length < 5) return res.status(400).json({ error: 'reason is required (min 5 chars)' });
  const result = await withDurableWrite<any>(async (tx: any) => {
    const rem: any = await tx.postureRemediation.findUnique({ where: { id: req.params.id } });
    if (!rem) return null;
    {
      const { deviceInTenant } = await import('../../lib/tenant.js');
      let allowed: any = null;
      try { allowed = await deviceInTenant(rem.deviceId, req); } catch { throw new VmrError('INTERNAL', 'Tenant check failed'); }
      if (!allowed) return null;
    }
    // verify_pending is rejectable: "applied change did not satisfy the
    // audit" is exactly when an operator rejects and re-proposes with a
    // corrected catalog script (live: the first KRNL-5820 script only
    // covered limits.conf - the next audit still flagged the check).
    // 'dispatched' is rejectable too: recall a change still queued on the
    // host. The fresh resultJson below drops any pending firstApproval,
    // so a rejected two-person flow restarts cleanly.
    if (!['proposed', 'approved', 'dispatched', 'verify_pending', 'failed'].includes(rem.status)) return { conflict: `Cannot reject from ${rem.status}` };
    // Conditional write on the READ status: the agent's result handler moves
    // dispatched->verify_pending/failed via the same conditional pattern. An
    // unconditional update here would clobber a result that landed between
    // our read and this write (applied change orphaned as 'rejected', never
    // verified). Loser of the race gets an explicit 409, never silent loss.
    const rejected = await tx.postureRemediation.updateMany({
      where: { id: rem.id, status: rem.status },
      data: { status: 'rejected', resultJson: JSON.stringify({ rejectReason: reason, rejectedBy: actor }) },
    });
    if (rejected.count === 0) return { conflict: `Remediation moved from ${rem.status} while rejecting — reload and retry`, code: 'STATE_RACE' };
    const updated: any = await tx.postureRemediation.findUnique({ where: { id: rem.id } });
    return { remediation: updated };
  }, (_tx: any, value: any) => {
    // Same transaction as the rejection: an operator's "no" must be as
    // forensically durable as their "yes".
    if (!value?.remediation) return null;
    return { action: 'posture.remediation_rejected', targetType: 'device', targetId: value.remediation.deviceId, afterJson: { remediationId: value.remediation.id, checkId: value.remediation.checkId, reason } };
  }, async () => null, { op: 'posture:reject-remediation' });
  if (result === null) return res.status(404).json({ error: 'Not found' });
  if ('conflict' in (result as any)) return res.status(409).json(result);
  return res.json({ ok: true, remediation: (result as any).remediation });
}
