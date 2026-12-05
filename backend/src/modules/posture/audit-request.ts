// Audit-request lifecycle: the operator door, completion on ingest, and
// command delivery. Extracted from routes.ts; the route stays in routes.ts.
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDurableWrite } from '../../lib/db.js';
import { issuePostureCommand, jwtActor, ensureFallbackSeeded, devices } from './shared.js';

// --- 1. Audit requests ---------------------------------------------------

export async function requestPostureAudit(req: any, res: any): Promise<void> {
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
}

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
