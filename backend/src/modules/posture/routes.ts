import { Router } from 'express';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDurableWrite, hasConfiguredDatabase } from '../../lib/db.js';
import { VmrError, warn } from '../../lib/errors.js';
import { signCommand } from '../../lib/pki.js';
import { issueCommandEnvelope, acceptCommandResult } from '../../lib/command-store.js';
import { deriveCommandArtifacts, type CommandEnvelopeV1 } from '../../lib/command-envelope.js';
import { serverKeyId } from '../../lib/pki.js';
import { POSTURE_CATALOG, postureCatalogFor } from '../../lib/posture-catalog.js';
import { effectivePostureTime } from '../../lib/posture-report.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { nextKeysetPage, newKeysetTraversal, type KeysetPage, type KeysetSpec } from '../../worker/keyset-cursor.js';

/**
 * AG-001: the posture producer seam. Posture has its own lifecycle
 * (PostureAuditRequest / PostureRemediation), not RemediationTask rows, so there
 * is nothing to claim in the command store - but the wire shape is identical:
 * one canonical signed envelope with a fresh single-use nonce per delivery.
 */
async function issuePostureCommand(input: {
  taskId: string;
  deviceId: string;
  action: string;
  params: Record<string, unknown>;
  /**
   * AG-002: the outer SIGNED dry-run field. Posture audit requests and posture
   * remediations are always issued as real work, so the value is stated
   * explicitly here rather than left to a default: every producer declares it,
   * and a `dryRun` key inside `params` is ordinary data the agent ignores.
   */
  dryRun?: boolean;
}): Promise<CommandEnvelopeV1> {
  let tenantId: string | null = null;
  try {
    const dev: any = await prisma.device.findUnique({ where: { id: input.deviceId }, select: { tenantId: true } });
    tenantId = dev?.tenantId ? String(dev.tenantId) : null;
  } catch { /* device unreadable: the envelope still binds the device id */ }
  const issued = await issueCommandEnvelope({
    persistence: 'delivery',
    taskId: input.taskId,
    deviceId: input.deviceId,
    tenantId,
    action: input.action,
    dryRun: input.dryRun === true,
    params: input.params,
    artifacts: deriveCommandArtifacts(input.params, { keyId: serverKeyId() }),
  });
  return issued.envelope;
}

/**
 * POSTURE WORKFLOW (own remediation domain - deliberately separate from the
 * CVE/KB RemediationTask pipeline):
 *
 * 1. Audit requests: operator clicks "Run audit now" -> PostureAuditRequest
 *    (requested). collectCommands() in the inventory module delivers it as a
 *    signed posture_audit command (Scan pattern) and marks it running. The
 *    agent pushes the report to POST /agents/:id/posture, whose ingestion
 *    completes the request (see completeRunningRequests exported for reuse).
 * 2. Posture remediations: posture findings -> PostureRemediation (proposed)
 *    using a PLATFORM-REVIEWED catalog script -> single approval -> dispatch
 *    via collectCommands (the agent's action executor is shared) -> applied/
 *    failed from the command result -> verify_pending -> VERIFIED when the
 *    next audit no longer reports the checkId (evidence = that audit id).
 *    Suggestion text from auditors is advisory input only - the actual
 *    change is always a catalog script reviewed as code.
 */

export const postureRouter = Router();

// --- helpers -------------------------------------------------------------

async function appendAuditSafe(entry: any) {
  try {
    const { appendAudit } = await import('../audit/routes.js');
    await appendAudit(entry);
  } catch {}
}

function jwtActor(user: any): string {
  const raw = user?.id || user?.sub || user?.email;
  return typeof raw === 'string' && raw.trim() ? raw.trim() : '';
}

// Tenant resolution for posture reads: currentTenantId() (JWT claim with
// default-tenant fallback) first, then the raw JWT claim resolved against the
// tenant table. Null = unresolvable: callers MUST treat null as an empty set
// (fail closed), never as an unscoped fleet view. The user field is
// req.user.tenantId (see lib/tenant.ts).
async function scopedTenantId(req: any): Promise<string | null> {
  try {
    const { currentTenantId } = await import('../../lib/tenant.js');
    const tid = await currentTenantId(req);
    if (tid) return tid;
  } catch {}
  const raw = String(req?.user?.tenantId || '').trim();
  if (!raw) return null;
  try {
    const t: any = await prisma.tenant.findFirst({ where: { OR: [{ id: raw }, { name: raw }] }, select: { id: true } });
    if (t?.id) return t.id;
  } catch {}
  return raw;
}

// Stale-catalog guard: propose-time pins {catalogVersion, scriptSha} live in
// paramsJson (kept a string; parsed defensively). Approval recomputes the
// current pin and refuses when the catalog moved under a proposed change.
function storedCatalogPin(rem: any): { catalogVersion: string; scriptSha: string } | null {
  try {
    const p = typeof rem.paramsJson === 'string' ? JSON.parse(rem.paramsJson) : rem.paramsJson;
    if (!p || typeof p !== 'object') return null;
    if (p.catalogVersion === undefined || p.scriptSha === undefined) return null;
    return { catalogVersion: String(p.catalogVersion), scriptSha: String(p.scriptSha) };
  } catch { return null; }
}

async function currentCatalogPin(checkId: string): Promise<{ catalogVersion: string; scriptSha: string } | null> {
  try {
    const cat: any = await import('../../lib/posture-catalog.js');
    const entry = typeof cat.postureCatalogFor === 'function' ? cat.postureCatalogFor(checkId) : null;
    if (!entry) return null;
    const catalogVersion = String(cat.CATALOG_VERSION ?? '1');
    let sha = '';
    try {
      if (typeof cat.scriptSha === 'function') sha = String(cat.scriptSha(entry.script));
      else {
        const h: any = await import('../../lib/hash.js');
        sha = String(h.hashPayloadShort(entry.script));
      }
    } catch {
      try {
        const h: any = await import('../../lib/hash.js');
        sha = String(h.hashPayloadShort(entry.script));
      } catch { sha = ''; }
    }
    return { catalogVersion, scriptSha: sha };
  } catch { return null; }
}

/** BE-016: the raw resultJson text exactly as the DATABASE holds it. */
function rawResultJson(row: any): string | null {
  const raw = row?.resultJson;
  return typeof raw === 'string' ? raw : raw == null ? null : JSON.stringify(raw);
}

/**
 * BE-016: the two-person approval's COMPARE-AND-SET.
 *
 * PostureRemediation.resultJson is String on BOTH providers (allowlisted for
 * unguarded JSON.stringify in src/lib/pg-parity.test.ts), so this is a scalar
 * and a scalar equality predicate is portable. It is deliberately NOT a
 * `contains`: that compiles to JSONB containment on postgres and silently
 * matches nothing, which is the exact trap pg-parity exists to stop.
 *
 * The predicate is the value the decision was computed from, plus the status
 * the transition starts at. A second approver that read the same `proposed` row
 * and commits first makes this count 0, and a `count: 0` is REPORTED as a 409 -
 * never absorbed. The previous `update({ where: { id } })` carried no predicate
 * at all, so the loser overwrote the winner's vote with its own: a two-person
 * gate whose recorded first approver was whichever write landed last, and whose
 * quorum could be walked through by two simultaneous presses.
 *
 * Returns the committed row, or `null` when the CAS was lost.
 */
async function casApprove(tx: any, rem: any, data: Record<string, unknown>): Promise<any | null> {
  const cas = await tx.postureRemediation.updateMany({
    where: { id: rem.id, status: 'proposed', resultJson: rawResultJson(rem) },
    data: data as any,
  });
  if (Number(cas?.count ?? 0) !== 1) return null;
  return tx.postureRemediation.findUnique({ where: { id: rem.id } });
}

// provenance alike: parsed defensively from paramsJson, null when absent.
function provenanceOf(row: any): { catalogVersion: string; scriptSha: string } | null {
  return storedCatalogPin(row);
}

function withProvenance(row: any): any {
  return { ...row, provenance: provenanceOf(row) };
}

// Approval-time catalog comparison. Returns a 409 payload when the stored
// pin exists and disagrees with (or outlived) the current catalog, else
// null. Legacy rows without pins predate provenance: nothing to compare.
async function catalogStaleConflict(rem: any): Promise<any | null> {
  const stored = storedCatalogPin(rem);
  if (!stored) return null;
  const current = await currentCatalogPin(rem.checkId);
  const msg = `Posture catalog changed since this remediation was proposed (stored v${stored.catalogVersion} vs current v${current ? current.catalogVersion : 'unknown'}) - re-propose to review the current script`;
  if (!current || stored.catalogVersion !== current.catalogVersion || stored.scriptSha !== current.scriptSha) {
    return { conflict: msg, error: msg, code: 'CATALOG_STALE', stored, current: current ?? { catalogVersion: null, scriptSha: null } };
  }
  return null;
}

// --- 1. Audit requests ---------------------------------------------------

postureRouter.post('/devices/:id/audit-request', asyncHandler(async (req, res) => {
  const actor = jwtActor((req as any).user);
  if (!actor) return res.status(401).json({ error: 'Authentication required' });
  const result = await withDurableWrite<any>(async (tx: any) => {
    const dev = await tx.device.findUnique({ where: { id: req.params.id }, select: { id: true, tenantId: true } });
    if (!dev) return null;
    {
      // Tenant guard (round-3 TN2): audits queue commands onto the host.
      const { currentTenantId } = await import('../../lib/tenant.js');
      const tid = await currentTenantId(req);
      if (tid && String(dev.tenantId) !== String(tid)) return null;
    }
    // One live request per device: requested|running absorbs re-clicks.
    const live = await tx.postureAuditRequest.findFirst({
      where: { deviceId: req.params.id, status: { in: ['requested', 'running'] } },
    });
    if (live) return { request: live, duplicate: true };
    // The database also refuses a second live row (partial unique index). If a
    // concurrent request won that race, return ITS row instead of a 500.
    let request: any;
    try {
      request = await tx.postureAuditRequest.create({
        data: { deviceId: req.params.id, requestedBy: actor },
      });
    } catch (error: any) {
      if (String(error?.code || '') !== 'P2002') throw error;
      const raced = await tx.postureAuditRequest.findFirst({
        where: { deviceId: req.params.id, status: { in: ['requested', 'running'] } },
      });
      if (!raced) throw error;
      return { request: raced, duplicate: true };
    }
    return { request, duplicate: false };
  }, (_tx: any, value: any) => {    if (!value || value.duplicate) return null;
    return { action: 'posture.audit_requested', targetType: 'device', targetId: req.params.id, afterJson: { requestId: value.request.id, requestedBy: actor } };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL).
    await ensureFallbackSeeded();
    const d = devices.find((x: any) => x.id === req.params.id);
    if (!d) return null;
    return { request: { id: `mem-${Date.now()}`, status: 'requested' }, duplicate: false };
  }, { op: 'posture:audit-request' });
  if (!result) return res.status(404).json({ error: 'Device not found' });
  return res.json({ ok: true, ...result });
}));

// Called by the posture ingestion route: a fresh report proves any live
// request for this device was satisfied. `requested` counts too: a scheduled
// or boot audit that landed before the command was collected has already
// produced the audit the operator asked for, so re-delivering it would run the
// same auditor twice for nothing.
export async function completeRunningRequests(deviceId: string, auditId: string) {
  if (!(await isDbAvailable())) return;
  try {
    await prisma.postureAuditRequest.updateMany({
      where: { deviceId, status: { in: ['running', 'requested'] } },
      data: { status: 'completed', auditId },
    });
  } catch {}
}

// Called by collectCommands (inventory module): deliver requested audits as
// signed posture_audit commands and mark them running. Stale running (>30min)
// re-arms once, exactly like the Scan pattern.
export async function collectPostureCommands(deviceId: string): Promise<{ commands: any[]; marked: boolean }> {
  const commands: any[] = [];
  let marked = false;
  if (!(await isDbAvailable())) return { commands, marked };
  try {
    const staleBefore = new Date(Date.now() - 30 * 60 * 1000);
    const reqs = await prisma.postureAuditRequest.findMany({
      where: { deviceId, OR: [{ status: 'requested' }, { status: 'running', updatedAt: { lt: staleBefore } }] },
      take: 2,
    });
    for (const r of reqs) {
      // AG-001: a requested posture audit is a signed command. The audit is
      // read-only, but it PROVISIONS an auditor binary and runs it, so it gets
      // the same canonical envelope as every other action.
      const envelope = await issuePostureCommand({
        taskId: r.id,
        deviceId,
        action: 'posture_audit',
        params: {},
      });
      commands.push(envelope);
      await prisma.postureAuditRequest.update({ where: { id: r.id }, data: { status: 'running' } });
      marked = true;
    }
  } catch {}
  return { commands, marked };
}

// --- 2. Posture remediations ---------------------------------------------

const createRemediationSchema = z.object({
  checkId: z.string().min(1).max(128),
});

// Fleet-wide / per-device listing with the latest audit context.
postureRouter.get('/devices/:id/remediations', asyncHandler(async (req, res) => {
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
}));

postureRouter.get('/remediations', asyncHandler(async (req, res) => {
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
}));

// Propose a remediation for a check: the check must currently be failing in
// the device's latest audit and must exist in the platform-reviewed catalog.
postureRouter.post('/devices/:id/remediations', asyncHandler(async (req, res) => {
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
}));

// Single approval (config edits, not package mutations) - approved tasks are
// dispatched by collectCommands on the agent's next heartbeat.
postureRouter.post('/remediations/:id/approve', asyncHandler(async (req, res) => {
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
}));

postureRouter.post('/remediations/:id/reject', asyncHandler(async (req, res) => {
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
}));

// Catalog listing for the UI (which findings offer a Remediate button).
postureRouter.get('/catalog', (_req, res) => {
  res.json({
    catalog: POSTURE_CATALOG.map((e) => ({ checkId: e.checkId, title: e.title, os: e.os, action: e.action, verifyHint: e.verifyHint, rationale: e.rationale })),
  });
});

// Fleet-wide posture page feed: the LATEST audit per device, its findings
// flattened with device context + the current remediation state per
// (deviceId, checkId). Dedicated to the /posture page (Findings-page-style).
postureRouter.get('/findings', asyncHandler(async (req, res) => {
  const page = Math.max(1, parseInt(String(req.query.page || '1'), 10) || 1);
  const pageSize = Math.min(500, Math.max(1, parseInt(String(req.query.pageSize || '100'), 10) || 100));
  const result = await withDb(async () => {
    // Tenant prefilter (TN2): only this tenant's devices feed the fleet
    // page. Fail-closed: an unresolvable tenant yields an empty device set,
    // never the whole fleet (previous null-tid branch enumerated every
    // device row for SuperAdmin-without-tenant/no-user callers).
    //
    // BE-065: `catch { tenantIds = []; }` here made an UNREADABLE device store
    // answer `audits: []` - a fleet page with zero hosts, which is what a
    // perfectly-audited fleet looks like. It defeated the `withDb` boundary
    // this read already sits behind. The `if (tid)` guard (an unresolvable
    // tenant -> empty set) is NOT a catch and is unchanged.
    let tenantIds: string[] = [];
    const tid = await scopedTenantId(req);
    if (tid) {
      const tdevs = await prisma.device.findMany({ where: { tenantId: tid }, select: { id: true } });
      tenantIds = tdevs.map((d: any) => d.id);
    }
    // Device-anchored latest-per-device: groupBy lists every device holding
    // audits (no take:300 pre-truncate, so fleets past 300 devices keep all
    // hosts); a lightweight id scan resolves each device's latest audit id
    // and only those audits (+findings) are fetched, capped at 5000.
    const groups: any[] = await (prisma.postureAudit.groupBy as any)({
      by: ['deviceId'],
      where: { deviceId: { in: tenantIds } },
      _max: { createdAt: true },
    });
    const auditedIds = groups.map((g: any) => String(g.deviceId));
    let audits: any[] = [];
    // Hoisted for the truncation flag below (hosts past the 5000-audit cap
    // must be signalled, not silently dropped).
    let latestIds: string[] = [];
    let capped: string[] = [];
    if (auditedIds.length) {
      const idScan: any[] = await prisma.postureAudit.findMany({
        where: { deviceId: { in: auditedIds } },
        select: { id: true, deviceId: true, auditedAt: true, createdAt: true },
        orderBy: { createdAt: 'desc' },
      });
      // Latest by the AUDIT instant. A delayed queued report has a later
      // createdAt but an older auditedAt; it must not displace a fresher audit.
      const best = new Map<string, { id: string; t: number }>();
      for (const row of idScan) {
        const did = String(row.deviceId);
        const t = effectivePostureTime(row);
        const current = best.get(did);
        if (!current || t > current.t) best.set(did, { id: String(row.id), t });
      }
      latestIds = [...best.values()].sort((a, b) => b.t - a.t).map((v) => v.id);
      capped = latestIds.slice(0, 5000);
      if (capped.length) {
        audits = await prisma.postureAudit.findMany({
          where: { id: { in: capped } },
          include: { findings: true, device: { select: { hostname: true, postureScore: true, postureGrade: true, postureTool: true, postureToolVersion: true } } },
        });
      }
    }
    const latestByDevice = new Map<string, any>();
    for (const a of audits) latestByDevice.set(String(a.deviceId), a);
    const deviceIds = [...latestByDevice.keys()];
    // Feeds are honestly capped: past 5000 audits / 2000 remediations the
    // page sets truncated flags instead of silently dropping hosts (a dropped
    // host reads as "healthy", and a dropped remediation reads as "none").
    const auditsTruncated = latestIds.length > capped.length;
    const rems = deviceIds.length
      ? await prisma.postureRemediation.findMany({ where: { deviceId: { in: deviceIds } }, orderBy: { updatedAt: 'desc' }, take: 2001 })
      : [];
    const remsTruncated = rems.length > 2000;
    if (remsTruncated) rems.length = 2000;
    const remState = new Map<string, any>();
    for (const r of rems) {
      const key = `${r.deviceId}:${r.checkId}`;
      if (!remState.has(key)) remState.set(key, r); // first = most recent
    }
    // Evidence excerpt for UI display: why a remediation failed (command
    // output / reject reason) - verified rows carry the evidence audit id.
    const evidenceExcerpt = (r: any): string | null => {
      try {
        const rj = typeof r.resultJson === 'string' ? JSON.parse(r.resultJson) : r.resultJson;
        if (!rj) return null;
        return String(rj.rejectReason || rj.stdout || '').slice(0, 160) || null;
      } catch { return null; }
    };
    const devices = [...latestByDevice.values()].map((a: any) => ({
      deviceId: a.deviceId,
      hostname: a.device?.hostname || a.deviceId,
      tool: a.tool,
      toolVersion: a.toolVersion,
      postureTool: a.device?.postureTool ?? a.tool ?? null,
      postureToolVersion: a.device?.postureToolVersion ?? a.toolVersion ?? null,
      score: a.score,
      grade: a.grade,
      failedCount: a.failedCount,
      warnedCount: a.warnedCount,
      passedCount: a.passedCount,
      lastAuditAt: a.auditedAt ?? a.createdAt,
      auditedAt: a.auditedAt ?? null,
    }));
    // Skipped hosts (field-test round 3): devices with NO audit ever but a
    // completed request carrying an honest skip reason (out-of-scope OS build,
    // e.g. Apotrope floor Win10 21H2). The fleet page lists them explicitly so
    // "no card" is never mistaken for "nothing to see".
    let skippedHosts: any[] = [];
    try {
      const auditedSet = new Set(devices.map((d: any) => String(d.deviceId)));
      const allDevs: any[] = await prisma.device.findMany({ where: { id: { in: tenantIds } }, select: { id: true, hostname: true } });
      const missing = allDevs.filter((d: any) => !auditedSet.has(String(d.id)));
      if (missing.length) {
        const skipReqs = await prisma.postureAuditRequest.findMany({
          where: { deviceId: { in: missing.map((d: any) => d.id) }, status: 'completed', reason: { not: null } },
          orderBy: { updatedAt: 'desc' },
        });
        const byDevice = new Map<string, any>();
        for (const r of skipReqs) if (!byDevice.has(r.deviceId)) byDevice.set(r.deviceId, r);
        skippedHosts = missing
          .filter((d: any) => byDevice.has(d.id))
          .map((d: any) => {
            const r = byDevice.get(d.id);
            return { deviceId: d.id, hostname: d.hostname, reason: String(r.reason).slice(0, 300), at: r.updatedAt };
          });
      }
    } catch { /* skipped-list is additive; never break the findings payload */ }
    const findings: any[] = [];
    for (const a of latestByDevice.values()) {
      for (const f of a.findings) {
        const rem = remState.get(`${a.deviceId}:${f.checkId}`);
        findings.push({
          findingId: f.id,
          deviceId: a.deviceId,
          hostname: a.device?.hostname || a.deviceId,
          checkId: f.checkId,
          title: f.title,
          severity: f.severity,
          status: f.status,
          cisId: f.cisId,
          suggestion: f.suggestion,
          auditedAt: a.auditedAt ?? a.createdAt,
          remediation: rem ? { id: rem.id, status: rem.status, action: rem.action, verifiedAuditId: rem.verifiedAuditId, updatedAt: rem.updatedAt, evidence: evidenceExcerpt(rem) } : null,
          catalogued: !!postureCatalogFor(f.checkId),
        });
      }
    }
    // Severity then checkId for a stable, risk-first table.
    const sevRank: Record<string, number> = { high: 0, medium: 1, low: 2, info: 3 };
    findings.sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9) || a.checkId.localeCompare(b.checkId));
    const total = findings.length;
    const paged = findings.slice((page - 1) * pageSize, page * pageSize);
    return { devices, findings: paged, total, page, pageSize, skippedHosts, truncated: { audits: auditsTruncated, remediations: remsTruncated }, catalog: POSTURE_CATALOG.map((e) => ({ checkId: e.checkId, title: e.title, os: e.os, verifyHint: e.verifyHint, rationale: e.rationale })) };
  }, async () => ({ devices: [], findings: [], total: 0, page, pageSize, skippedHosts: [], truncated: { audits: false, remediations: false }, catalog: [] }));
  return res.json(result);
}));

// Per-device audit history (latest 100, newest first). Tenant-guarded: a
// foreign device answers 404, never an empty list (no existence oracle).
postureRouter.get('/devices/:id/history', asyncHandler(async (req, res) => {
  const { deviceInTenant } = await import('../../lib/tenant.js');
  let allowed: any = null;
  try { allowed = await deviceInTenant(req.params.id, req); } catch { return res.status(500).json({ error: 'Tenant check failed' }); }
  if (!allowed) return res.status(404).json({ error: 'Not found' });
  const result = await withDb(async () => {
    const rows = await prisma.postureAudit.findMany({
      where: { deviceId: req.params.id },
      orderBy: { createdAt: 'desc' },
      take: 100,
      select: { id: true, tool: true, toolVersion: true, score: true, grade: true, passedCount: true, failedCount: true, warnedCount: true, auditedAt: true, createdAt: true },
    });
    // The history is ordered by the audit instant, not the delivery instant.
    return rows.sort((a: any, b: any) => effectivePostureTime(b) - effectivePostureTime(a));
  }, async () => []);
  return res.json({ audits: result || [] });
}));

// Top uncatalogued checks fleet-wide: latest-per-device findings whose
// checkId has no platform-reviewed remediation, grouped by checkId.
// Same tenant scoping as GET /findings.
postureRouter.get('/uncatalogued-top', asyncHandler(async (req, res) => {
  const result = await withDb(async () => {
    let tenantIds: string[] = [];
    const tid = await scopedTenantId(req);
    if (tid) {
      const tdevs = await prisma.device.findMany({ where: { tenantId: tid }, select: { id: true } });
      tenantIds = tdevs.map((d: any) => d.id);
    }
    // Device-anchored like GET /findings: every device's latest audit feeds
    // the grouping (no take:300 pre-truncate on large fleets).
    const groups2: any[] = await (prisma.postureAudit.groupBy as any)({
      by: ['deviceId'],
      where: { deviceId: { in: tenantIds } },
      _max: { createdAt: true },
    });
    const auditedIds = groups2.map((g: any) => String(g.deviceId));
    let audits: any[] = [];
    if (auditedIds.length) {
      const idScan: any[] = await prisma.postureAudit.findMany({
        where: { deviceId: { in: auditedIds } },
        select: { id: true, deviceId: true },
        orderBy: { createdAt: 'desc' },
      });
      const seen = new Set<string>();
      const latestIds: string[] = [];
      for (const row of idScan) {
        const did = String(row.deviceId);
        if (!seen.has(did)) { seen.add(did); latestIds.push(String(row.id)); }
      }
      const capped = latestIds.slice(0, 5000);
      if (capped.length) {
        audits = await prisma.postureAudit.findMany({
          where: { id: { in: capped } },
          include: { findings: true },
        });
      }
    }
    const latestByDevice = new Map<string, any>();
    for (const a of audits) latestByDevice.set(String(a.deviceId), a);
    const groups = new Map<string, any>();
    for (const a of latestByDevice.values()) {
      for (const f of (a.findings || [])) {
        if (postureCatalogFor(f.checkId)) continue;
        const g = groups.get(f.checkId) || { checkId: f.checkId, title: f.title, count: 0, severity: f.severity };
        g.count += 1;
        groups.set(f.checkId, g);
      }
    }
    const top = [...groups.values()].sort((x, y) => y.count - x.count).slice(0, 50);
    return { uncatalogued: top };
  }, async () => ({ uncatalogued: [] }));
  return res.json(result);
}));

// --- 3. Command delivery + result handling (called from other modules) ---

// collectCommands (inventory module): deliver approved posture remediations
// as their configured agent action (signed), mark dispatched.
export async function collectPostureRemediationCommands(deviceId: string): Promise<{ commands: any[]; marked: boolean }> {
  const commands: any[] = [];
  let marked = false;
  if (!(await isDbAvailable())) return { commands, marked };
  try {
    // Dispatch gate: mirror the remediation module's schedule gate
    // (union maintenance_window + freeze for the TARGET device tenant and
    // group). Posture dispatch has no windowId/force ceremony, so a covered
    // group outside its window (or under freeze) simply keeps its approved
    // rows for the next tick. NOTE: the policy type system has no
    // posture-specific type, so this reuses the generic
    // maintenance_window/freeze types best-effort.
    try {
      const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { tenantId: true, group: true } });
      const tenantId = dev?.tenantId ?? null;
      const group = dev?.group ?? 'default';
      const parseCfg = (p: any): any => {
        try { return typeof p.configJson === 'string' ? JSON.parse(p.configJson) : (p.configJson || {}); } catch { return {}; }
      };
      const { policiesScoped } = await import('../../lib/policy.js');
      let enforceWindows = true;
      try {
        const s: any = await prisma.platformSetting.findUnique({ where: { key: 'maintenance_windows' } });
        if (s && String(s.value).toLowerCase() === 'false') enforceWindows = false;
      } catch {}
      if (enforceWindows) {
        const winPols: any[] = await policiesScoped('maintenance_window', tenantId, 'union');
        const { findWindowForDevice } = await import('../policy/window.js');
        const win = findWindowForDevice(group, winPols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseCfg(p) })));
        if (!win.allowed) return { commands, marked };
      }
      const freezePols: any[] = await policiesScoped('freeze', tenantId, 'union');
      const { isFrozen } = await import('../policy/freeze.js');
      const fr = isFrozen(new Date(), freezePols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseCfg(p) })), group);
      if (fr.frozen) return { commands, marked };
    } catch {
      // Gate unreadable: fail closed (rows stay approved for next tick).
      return { commands, marked };
    }
    const rems = await prisma.postureRemediation.findMany({
      where: { deviceId, status: 'approved' },
      take: 3,
    });
    for (const rem of rems) {
      let params: any = {};
      try { params = typeof rem.paramsJson === 'string' ? JSON.parse(rem.paramsJson) : rem.paramsJson; } catch {}
      // AG-001: the remediation is signed as a canonical envelope; `rem.action`
      // is server-owned config, not caller input.
      const envelope = await issuePostureCommand({
        taskId: rem.id,
        deviceId,
        action: String(rem.action),
        params,
      });
      commands.push(envelope);
      await prisma.postureRemediation.update({ where: { id: rem.id }, data: { status: 'dispatched' } });
      await appendAuditSafe({ action: 'posture.remediation_dispatched', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, action: rem.action } });
      marked = true;
    }
  } catch {}
  return { commands, marked };
}

// Fallback result handler: /remediations/:id/result calls this when the id is
// NOT a RemediationTask. The agent posts command results generically, so
// posture commands (audit requests + remediations) land here.
//
// AG-003: posture commands are delivered through the same command store, so
// their results carry the same one-time, device-signed receipt as remediation
// tasks. A posture result that CLAIMS SUCCESS (exit 0, or 3010 = applied with
// reboot required) may only be recorded when the device signed it against a
// delivery this store issued; a refusal changes nothing and is reported as a
// diagnostic, never as a completed/failed posture row.
export interface PostureCommandResultOutcome {
  refused?: { status: number; code: string; error: string };
}

export async function handlePostureCommandResult(id: string, body: any, opts: { deviceIdentity?: boolean } = {}): Promise<boolean | PostureCommandResultOutcome> {
  // BE-067. FIRST ESTABLISH WHAT THE BOOLEAN MEANS, because at this site the
  // substituted value is NOT obviously the dangerous one and assuming either way
  // would have produced the wrong fix.
  //
  // The sole caller is `modules/remediation/routes.ts` in the `POST
  // /remediations/:id/result` fallback arm, and it reads the return as:
  //
  //     refused object -> answer that status/code
  //     `true`        -> 200 { ok: true, kind: 'posture' }
  //     anything else -> fall through to 404 NOT_FOUND
  //
  // So `false` means ONE thing and it is a confident claim: "this id names no
  // posture command". That is a statement about EXISTENCE, not about health —
  // which is why it is the dangerous answer when the store could not be asked
  // and the honest one when the store answered. It is NOT the safe direction
  // here (a false negative would only strand a command); it is the CONFIDENT
  // direction, and a 404 is cacheable.
  //
  // There were THREE arms that produced that confident `false` from an
  // unevaluated question, and only the fourth was legitimate:
  //
  //  1. `if (!(await isDbAvailable())) return false;` — the same conflation
  //     BE-063 removed from `withDb`: false for BOTH "no DATABASE_URL" (demo
  //     mode, where there is no posture store at all and `false` is correct)
  //     and "`SELECT 1` failed" (a CONFIGURED store that could not be asked).
  //  2. `prisma.postureAuditRequest.findUnique` throwing -> the catch below.
  //  3. `prisma.postureRemediation.findUnique` throwing -> the catch below.
  //  4. Both reads RESOLVING with no row. This is the genuine absence and it
  //     must still answer `false` -> 404. That arm is asserted.
  //
  // WHY IT MATTERS TO A DEVICE AND NOT ONLY TO AN OPERATOR. This is the agent's
  // result callback. A device that ran a posture audit or applied a posture
  // remediation posts here and is told 404 "Not found"; the audit request stays
  // `running` forever, the operator sees the dead "Run audit now" the live-E2E
  // note above already had to fix once for a different reason, and the device's
  // next retry is refused the same way. The command was real and its result was
  // dropped — by a store that was never successfully asked whether it existed.
  //
  // THE FIX is `hasConfiguredDatabase()` — a PURE ENV CHECK — for arm 1, and
  // letting the reads' own errors reach the boundary for arms 2 and 3. Note what
  // that costs, measured: `isDbAvailable()` ran an UNCACHED `SELECT 1` on every
  // posture result, so replacing it with the env check REMOVES one database
  // round-trip per result rather than adding one. That is the opposite of the
  // usual cost of this fix and it is why the env check is the right instrument
  // here and `withDb` would have been overkill: this function already owns a
  // `try` whose failure is now honest.
  if (!hasConfiguredDatabase()) return false; // demo mode ONLY: no posture store exists
  const exit = body?.exitCode !== undefined && body?.exitCode !== null ? Number(body.exitCode) : undefined;
  const stdout = typeof body?.stdout === 'string' ? body.stdout : '';
  const proofBody: any = (body?.resultProof && typeof body.resultProof === 'object' && !Array.isArray(body.resultProof)) ? body.resultProof : null;
  const deviceIdentity = opts.deviceIdentity === true;
  const claimsSuccess = exit === 0 || exit === 3010;
  /**
   * The proof gate. Returns a refusal when the result must not be recorded, or
   * `undefined` when it may proceed. A failure claim needs no proof (it fixes
   * nothing); a success claim from a device does, and a proof that is PRESENT is
   * always verified - a forged failure is a forgery too.
   */
  const gate = async (row: { id: string; deviceId: string; action: string }): Promise<PostureCommandResultOutcome | undefined> => {
    if (!deviceIdentity && !proofBody) return undefined;
    if (!proofBody) {
      if (!claimsSuccess) return undefined;
      await appendAuditSafe({ action: 'posture.result_proof_rejected', targetType: 'device', targetId: row.deviceId, afterJson: { commandId: id, code: 'RESULT_PROOF_REQUIRED', exitCode: exit } });
      return { refused: { status: 401, code: 'RESULT_PROOF_REQUIRED', error: 'Posture result claims success without a device-signed proof' } };
    }
    if (typeof proofBody.nonce !== 'string' || !proofBody.nonce) {
      await appendAuditSafe({ action: 'posture.result_proof_rejected', targetType: 'device', targetId: row.deviceId, afterJson: { commandId: id, code: 'RESULT_NONCE_REQUIRED', exitCode: exit } });
      return { refused: { status: 400, code: 'RESULT_NONCE_REQUIRED', error: 'resultProof must name the command nonce it answers' } };
    }
    try {
      const accepted = await acceptCommandResult({
        taskId: id,
        deviceId: row.deviceId,
        action: row.action,
        nonce: proofBody.nonce,
        resultKind: String(proofBody.resultKind || 'execution'),
        simulated: proofBody.simulated === true,
        kernelState: proofBody.kernelState ?? null,
        exitCode: Number(proofBody.exitCode),
        rawExitCode: proofBody.rawExitCode ?? null,
        rebootRequired: proofBody.rebootRequired === true,
        proof: proofBody,
        attestation: 'device',
        resultJson: { exitCode: exit, stdout: stdout.slice(0, 2000) },
      }, {});
      if (accepted.replay) {
        await appendAuditSafe({ action: 'posture.result_replay', targetType: 'device', targetId: row.deviceId, afterJson: { commandId: id, receiptId: accepted.receipt?.id || null, exitCode: exit } });
        return { refused: { status: 409, code: 'RESULT_REPLAY', error: 'This command delivery already carries a result receipt' } };
      }
      return undefined;
    } catch (e: any) {
      const code = String(e?.code || 'COMMAND_RESULT_PROOF_INVALID');
      await appendAuditSafe({ action: 'posture.result_proof_rejected', targetType: 'device', targetId: row.deviceId, afterJson: { commandId: id, code, exitCode: exit, reason: String(e?.message || e).slice(0, 200) } });
      return { refused: { status: Number(e?.status || 401), code, error: String(e?.message || 'result proof rejected') } };
    }
  };
  try {
    const { markAlive } = await import('../../lib/liveness.js');
    const req: any = await prisma.postureAuditRequest.findUnique({ where: { id } });
    if (req) {
      const refused = await gate({ id, deviceId: String(req.deviceId), action: 'posture_audit' });
      if (refused) return refused;
      markAlive(req.deviceId); // command result = liveness proof for the device
      // Real audits push /agents/:id/posture BEFORE this result lands, so
      // req.auditId is already set. exit 0 with NO auditId is the honest-skip
      // path (e.g. Apotrope floor: Win < 21H2) - keep the agent's explanation
      // in `reason` instead of dropping it (live E2E 2026-09-14: skip message
      // discarded -> device page showed a dead "Run audit now" forever).
      const skipMsg = exit === 0 && !req.auditId ? stdout.slice(0, 500) : null;
      await prisma.postureAuditRequest.update({
        where: { id },
        data: { status: exit === 0 ? 'completed' : 'failed', reason: exit === 0 ? skipMsg : stdout.slice(0, 500) },
      });
      return true;
    }
    const rem: any = await prisma.postureRemediation.findUnique({ where: { id } });
    if (rem) {
      const refused = await gate({ id, deviceId: String(rem.deviceId), action: String(rem.action) });
      if (refused) return refused;
      markAlive(rem.deviceId);
      // Operator reject of a dispatched remediation is best-effort
      // pre-collection: once the agent collects the command the result below
      // wins the race, so a reject landing after apply-but-before-result must
      // not orphan the work. Conditional write: only a still-'dispatched'
      // row transitions; anything else is a late duplicate.
      const ok = exit === 0 || exit === 3010;
      const applied = await prisma.postureRemediation.updateMany({
        where: { id, status: 'dispatched' },
        data: { status: ok ? 'verify_pending' : 'failed', resultJson: JSON.stringify({ exitCode: exit, stdout: stdout.slice(0, 1000) }) },
      });
      if (applied.count === 0) {
        await appendAuditSafe({ action: 'posture.result_late_duplicate', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, exitCode: exit, status: rem.status } });
        return true;
      }
      await appendAuditSafe({ action: ok ? 'posture.remediation_applied' : 'posture.remediation_failed', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, exitCode: exit } });
      return true;
    }
    // Arm 4: BOTH reads resolved and neither row exists. The genuine absence,
    // and the only `false` this function is entitled to answer on a configured
    // deployment. Unchanged by this fix.
    return false;
  } catch (e: any) {
    // BE-067. Arms 2 and 3. This catch turned "the store could not be asked
    // whether this command exists" into "this command does not exist", and the
    // caller turns `false` into a 404. Deleting the clause is the whole fix: the
    // throw now reaches the route's error funnel, which classifies a
    // database-unavailable Prisma error as a retryable 503 `DB_UNAVAILABLE` and
    // a deliberate `VmrError` with its own status — neither of which is a
    // confident statement about existence.
    //
    // It is logged on a countable tag rather than dropped, because the whole
    // class is invisible by construction: a 404 for a command that exists looks
    // exactly like a 404 for a command that never did.
    warn('posture command result', e, 200);
    throw e;
  }
}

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

// memory fallback helpers (same contract as the inventory module uses)
async function ensureFallbackSeeded() {
  const m: any = await import('../inventory/routes.js');
  if (typeof m.ensureFallbackSeeded === 'function') await m.ensureFallbackSeeded();
}
const devices: any[] = ((globalThis as any).__vmrDevices ||= []);
