import { Router } from 'express';
import { z } from 'zod';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb } from '../../lib/db.js';
import { signCommand } from '../../lib/pki.js';
import { POSTURE_CATALOG, postureCatalogFor } from '../../lib/posture-catalog.js';
import { hashPayloadShort } from '../../lib/hash.js';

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

const VERIFIED_STATUSES = new Set(['verified', 'rejected']);

// --- 1. Audit requests ---------------------------------------------------

postureRouter.post('/devices/:id/audit-request', async (req, res) => {
  const actor = jwtActor((req as any).user);
  if (!actor) return res.status(401).json({ error: 'Authentication required' });
  const result = await withDb(async () => {
    const dev = await prisma.device.findUnique({ where: { id: req.params.id }, select: { id: true, tenantId: true } });
    if (!dev) return null;
    {
      // Tenant guard (round-3 TN2): audits queue commands onto the host.
      const { currentTenantId } = await import('../../lib/tenant.js');
      const tid = await currentTenantId(req);
      if (tid && String(dev.tenantId) !== String(tid)) return null;
    }
    // One live request per device: requested|running absorbs re-clicks.
    const live = await prisma.postureAuditRequest.findFirst({
      where: { deviceId: req.params.id, status: { in: ['requested', 'running'] } },
    });
    if (live) return { request: live, duplicate: true };
    const request = await prisma.postureAuditRequest.create({
      data: { deviceId: req.params.id, requestedBy: actor },
    });
    await appendAuditSafe({ action: 'posture.audit_requested', targetType: 'device', targetId: req.params.id, afterJson: { requestId: request.id, requestedBy: actor } });
    return { request, duplicate: false };
  }, async () => {
    await ensureFallbackSeeded();
    const d = devices.find((x: any) => x.id === req.params.id);
    if (!d) return null;
    return { request: { id: `mem-${Date.now()}`, status: 'requested' }, duplicate: false };
  });
  if (!result) return res.status(404).json({ error: 'Device not found' });
  return res.json({ ok: true, ...result });
});

// Called by the posture ingestion route: a fresh report proves any running
// request for this device completed.
export async function completeRunningRequests(deviceId: string, auditId: string) {
  if (!(await isDbAvailable())) return;
  try {
    await prisma.postureAuditRequest.updateMany({
      where: { deviceId, status: 'running' },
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
      const params = {};
      const payloadHash = hashPayloadShort(params);
      commands.push({ id: r.id, action: 'posture_audit', params, payloadHash, signature: signCommand(payloadHash) });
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
postureRouter.get('/devices/:id/remediations', async (req, res) => {
  const result = await withDb(async () => {
    return prisma.postureRemediation.findMany({
      where: { deviceId: req.params.id },
      orderBy: { updatedAt: 'desc' },
      take: 200,
    });
  }, async () => []);
  return res.json({ remediations: result || [] });
});

postureRouter.get('/remediations', async (req, res) => {
  const deviceId = typeof req.query.deviceId === 'string' ? req.query.deviceId : undefined;
  const result = await withDb(async () => {
    return prisma.postureRemediation.findMany({
      where: deviceId ? { deviceId } : undefined,
      orderBy: { updatedAt: 'desc' },
      take: 500,
      include: { device: { select: { hostname: true } } },
    });
  }, async () => []);
  return res.json({ remediations: result || [] });
});

// Propose a remediation for a check: the check must currently be failing in
// the device's latest audit and must exist in the platform-reviewed catalog.
postureRouter.post('/devices/:id/remediations', async (req, res) => {
  const actor = jwtActor((req as any).user);
  if (!actor) return res.status(401).json({ error: 'Authentication required' });
  const parsed = createRemediationSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  const checkId = parsed.data.checkId.trim().toUpperCase();
  const entry = postureCatalogFor(checkId);
  if (!entry) {
    return res.status(404).json({ error: `Check ${checkId} is not in the posture remediation catalog - the platform only offers reviewed, idempotent changes`, code: 'NOT_CATALOGUED' });
  }
  const result = await withDb(async () => {
    const dev = await prisma.device.findUnique({ where: { id: req.params.id }, select: { id: true, os: true, tenantId: true } });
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
    const latestAudit = await prisma.postureAudit.findFirst({
      where: { deviceId: req.params.id },
      orderBy: { createdAt: 'desc' },
      include: { findings: { where: { checkId } } },
    });
    if (!latestAudit || !latestAudit.findings.length) {
      return { conflict: `Check ${checkId} is not failing in the latest audit of this device - nothing to remediate` };
    }
    // One active remediation per check per device.
    const active = await prisma.postureRemediation.findFirst({
      where: { deviceId: req.params.id, checkId, status: { in: ['proposed', 'approved', 'dispatched', 'applied', 'verify_pending'] } },
    });
    if (active) return { conflict: `An active posture remediation for ${checkId} already exists (${active.status})`, existing: active };
    const remediation = await prisma.postureRemediation.create({
      data: {
        deviceId: req.params.id,
        checkId,
        title: entry.title,
        action: entry.action,
        paramsJson: JSON.stringify({ script: entry.script }),
        rationale: entry.rationale,
        requestedBy: actor,
      },
    });
    await appendAuditSafe({ action: 'posture.remediation_proposed', targetType: 'device', targetId: req.params.id, afterJson: { remediationId: remediation.id, checkId, requestedBy: actor } });
    return { remediation };
  }, async () => null);
  if (result === null) return res.status(404).json({ error: 'Device not found' });
  if ('conflict' in (result as any)) return res.status(409).json(result);
  return res.json({ ok: true, remediation: (result as any).remediation });
});

// Single approval (config edits, not package mutations) - approved tasks are
// dispatched by collectCommands on the agent's next heartbeat.
postureRouter.post('/remediations/:id/approve', async (req, res) => {
  const actor = jwtActor((req as any).user);
  if (!actor) return res.status(401).json({ error: 'Authentication required' });
  const result = await withDb(async () => {
    const rem: any = await prisma.postureRemediation.findUnique({ where: { id: req.params.id } });
    if (!rem) return null;
    if (rem.status !== 'proposed') return { conflict: `Cannot approve from ${rem.status}` };
    const updated = await prisma.postureRemediation.update({
      where: { id: rem.id },
      data: { status: 'approved', approvedBy: actor },
    });
    await appendAuditSafe({ action: 'posture.remediation_approved', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, approvedBy: actor } });
    return { remediation: updated };
  }, async () => null);
  if (result === null) return res.status(404).json({ error: 'Not found' });
  if ('conflict' in (result as any)) return res.status(409).json(result);
  return res.json({ ok: true, remediation: (result as any).remediation });
});

postureRouter.post('/remediations/:id/reject', async (req, res) => {
  const actor = jwtActor((req as any).user);
  if (!actor) return res.status(401).json({ error: 'Authentication required' });
  const reason = String(req.body?.reason || '').trim();
  if (reason.length < 5) return res.status(400).json({ error: 'reason is required (min 5 chars)' });
  const result = await withDb(async () => {
    const rem: any = await prisma.postureRemediation.findUnique({ where: { id: req.params.id } });
    if (!rem) return null;
    // verify_pending is rejectable: "applied change did not satisfy the
    // audit" is exactly when an operator rejects and re-proposes with a
    // corrected catalog script (live: the first KRNL-5820 script only
    // covered limits.conf - the next audit still flagged the check).
    if (!['proposed', 'approved', 'verify_pending', 'failed'].includes(rem.status)) return { conflict: `Cannot reject from ${rem.status}` };
    const updated = await prisma.postureRemediation.update({
      where: { id: rem.id },
      data: { status: 'rejected', resultJson: JSON.stringify({ rejectReason: reason, rejectedBy: actor }) },
    });
    await appendAuditSafe({ action: 'posture.remediation_rejected', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, reason } });
    return { remediation: updated };
  }, async () => null);
  if (result === null) return res.status(404).json({ error: 'Not found' });
  if ('conflict' in (result as any)) return res.status(409).json(result);
  return res.json({ ok: true, remediation: (result as any).remediation });
});

// Catalog listing for the UI (which findings offer a Remediate button).
postureRouter.get('/catalog', (_req, res) => {
  res.json({
    catalog: POSTURE_CATALOG.map((e) => ({ checkId: e.checkId, title: e.title, os: e.os, action: e.action, verifyHint: e.verifyHint, rationale: e.rationale })),
  });
});

// Fleet-wide posture page feed: the LATEST audit per device, its findings
// flattened with device context + the current remediation state per
// (deviceId, checkId). Dedicated to the /posture page (Findings-page-style).
postureRouter.get('/findings', async (req, res) => {
  const result = await withDb(async () => {
    const audits = await prisma.postureAudit.findMany({
      orderBy: { createdAt: 'desc' },
      take: 300,
      include: { findings: true, device: { select: { hostname: true, postureScore: true, postureGrade: true } } },
    });
    const latestByDevice = new Map<string, any>();
    for (const a of audits) {
      if (!latestByDevice.has(a.deviceId)) latestByDevice.set(a.deviceId, a);
    }
    const deviceIds = [...latestByDevice.keys()];
    const rems = deviceIds.length
      ? await prisma.postureRemediation.findMany({ where: { deviceId: { in: deviceIds } }, orderBy: { updatedAt: 'desc' } })
      : [];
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
      score: a.score,
      grade: a.grade,
      failedCount: a.failedCount,
      warnedCount: a.warnedCount,
      passedCount: a.passedCount,
      lastAuditAt: a.createdAt,
    }));
    // Skipped hosts (field-test round 3): devices with NO audit ever but a
    // completed request carrying an honest skip reason (out-of-scope OS build,
    // e.g. Apotrope floor Win10 21H2). The fleet page lists them explicitly so
    // "no card" is never mistaken for "nothing to see".
    let skippedHosts: any[] = [];
    try {
      const auditedIds = new Set(devices.map((d: any) => d.deviceId));
      const allDevs = await prisma.device.findMany({ select: { id: true, hostname: true } });
      const missing = allDevs.filter((d: any) => !auditedIds.has(d.id));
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
          auditedAt: a.createdAt,
          remediation: rem ? { id: rem.id, status: rem.status, action: rem.action, verifiedAuditId: rem.verifiedAuditId, updatedAt: rem.updatedAt, evidence: evidenceExcerpt(rem) } : null,
          catalogued: !!postureCatalogFor(f.checkId),
        });
      }
    }
    // Severity then checkId for a stable, risk-first table.
    const sevRank: Record<string, number> = { high: 0, medium: 1, low: 2, info: 3 };
    findings.sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9) || a.checkId.localeCompare(b.checkId));
    return { devices, findings, skippedHosts, catalog: POSTURE_CATALOG.map((e) => ({ checkId: e.checkId, title: e.title, os: e.os, verifyHint: e.verifyHint, rationale: e.rationale })) };
  }, async () => ({ devices: [], findings: [], skippedHosts: [], catalog: [] }));
  return res.json(result);
});

// --- 3. Command delivery + result handling (called from other modules) ---

// collectCommands (inventory module): deliver approved posture remediations
// as their configured agent action (signed), mark dispatched.
export async function collectPostureRemediationCommands(deviceId: string): Promise<{ commands: any[]; marked: boolean }> {
  const commands: any[] = [];
  let marked = false;
  if (!(await isDbAvailable())) return { commands, marked };
  try {
    const rems = await prisma.postureRemediation.findMany({
      where: { deviceId, status: 'approved' },
      take: 3,
    });
    for (const rem of rems) {
      let params: any = {};
      try { params = typeof rem.paramsJson === 'string' ? JSON.parse(rem.paramsJson) : rem.paramsJson; } catch {}
      const payloadHash = hashPayloadShort(params);
      commands.push({ id: rem.id, action: rem.action, params, payloadHash, signature: signCommand(payloadHash) });
      await prisma.postureRemediation.update({ where: { id: rem.id }, data: { status: 'dispatched' } });
      marked = true;
    }
  } catch {}
  return { commands, marked };
}

// Fallback result handler: /remediations/:id/result calls this when the id is
// NOT a RemediationTask. The agent posts command results generically, so
// posture commands (audit requests + remediations) land here.
export async function handlePostureCommandResult(id: string, body: any): Promise<boolean> {
  if (!(await isDbAvailable())) return false;
  const exit = body?.exitCode !== undefined && body?.exitCode !== null ? Number(body.exitCode) : undefined;
  const stdout = typeof body?.stdout === 'string' ? body.stdout : '';
  try {
    const { markAlive } = await import('../../lib/liveness.js');
    const req: any = await prisma.postureAuditRequest.findUnique({ where: { id } });
    if (req) {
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
      markAlive(rem.deviceId);
      if (rem.status !== 'dispatched') return true; // late duplicate result
      const ok = exit === 0 || exit === 3010;
      await prisma.postureRemediation.update({
        where: { id },
        data: { status: ok ? 'verify_pending' : 'failed', resultJson: JSON.stringify({ exitCode: exit, stdout: stdout.slice(0, 1000) }) },
      });
      await appendAuditSafe({ action: ok ? 'posture.remediation_applied' : 'posture.remediation_failed', targetType: 'device', targetId: rem.deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, exitCode: exit } });
      return true;
    }
    return false;
  } catch { return false; }
}

// Verification hook: called by the posture ingestion route after a new audit
// lands. A verify_pending remediation whose checkId no longer appears in the
// new findings is VERIFIED (evidence = that audit id). Still-flagged checks
// stay verify_pending - the operator decides (re-apply or reject).
export async function verifyPostureRemediations(deviceId: string, auditId: string, flaggedCheckIds: Set<string>) {
  if (!(await isDbAvailable())) return;
  try {
    const pending = await prisma.postureRemediation.findMany({ where: { deviceId, status: 'verify_pending' } });
    for (const rem of pending) {
      if (!flaggedCheckIds.has(rem.checkId)) {
        await prisma.postureRemediation.update({
          where: { id: rem.id },
          data: { status: 'verified', verifiedAuditId: auditId },
        });
        await appendAuditSafe({ action: 'posture.remediation_verified', targetType: 'device', targetId: deviceId, afterJson: { remediationId: rem.id, checkId: rem.checkId, auditId } });
      }
    }
  } catch {}
}

// memory fallback helpers (same contract as the inventory module uses)
async function ensureFallbackSeeded() {
  const m: any = await import('../inventory/routes.js');
  if (typeof m.ensureFallbackSeeded === 'function') await m.ensureFallbackSeeded();
}
const devices: any[] = ((globalThis as any).__vmrDevices ||= []);
void VERIFIED_STATUSES;
