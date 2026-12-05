// Posture shared plumbing: the signed-command producer, actor resolution,
// tenant resolution and the demo-store accessor. Extracted from routes.ts.
import { prisma } from '../../lib/prisma.js';
import { issueCommandEnvelope } from '../../lib/command-store.js';
import { deriveCommandArtifacts, type CommandEnvelopeV1 } from '../../lib/command-envelope.js';
import { serverKeyId } from '../../lib/pki.js';

export async function issuePostureCommand(input: {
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

export async function appendAuditSafe(entry: any) {
  try {
    const { appendAudit } = await import('../audit/routes.js');
    await appendAudit(entry);
  } catch {}
}

export function jwtActor(user: any): string {
  const raw = user?.id || user?.sub || user?.email;
  return typeof raw === 'string' && raw.trim() ? raw.trim() : '';
}

// Tenant resolution for posture reads: currentTenantId() (JWT claim with
// default-tenant fallback) first, then the raw JWT claim resolved against the
// tenant table. Null = unresolvable: callers MUST treat null as an empty set
// (fail closed), never as an unscoped fleet view. The user field is
// req.user.tenantId (see lib/tenant.ts).
export async function scopedTenantId(req: any): Promise<string | null> {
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

// memory fallback helpers (same contract as the inventory module uses)
export async function ensureFallbackSeeded() {
  const m: any = await import('../inventory/routes.js');
  if (typeof m.ensureFallbackSeeded === 'function') await m.ensureFallbackSeeded();
}
export const devices: any[] = ((globalThis as any).__vmrDevices ||= []);
