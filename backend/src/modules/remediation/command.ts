// F-18 stage 3: the remediation command-envelope cluster, extracted from
// routes.ts with the public surface re-exported there. Behaviour unchanged.
import { prisma } from '../../lib/prisma.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { redactDiagnosticStream, type RedactedStream } from '../../lib/diagnostic-redaction.js';
import { deriveCommandArtifacts, type CommandEnvelopeV1 } from '../../lib/command-envelope.js';
import { issueCommandEnvelope } from '../../lib/command-store.js';
import { serverKeyId } from '../../lib/pki.js';

export function hashPayload(params: any): string {
  return hashPayloadShort(params);
}

// --- AG-024 (server half): the ONE derivation for a persisted stream ---------
//
// Every place below that wrote `String(stdout || '').slice(0, 2000)` into a
// `resultJson` now calls this. It exists so the redaction rule has ONE home: the
// four sites were identical, and four identical copies of a security-relevant
// expression is how the "duplicated `resolveTrivyDir`" and "duplicated
// `stop-windows` in a .bat" defects happened here before.
//
// THE ORDER IS LOAD-BEARING AND IS NOT AN ASSERTION ABOUT IT. Redact first, then
// bound. Truncating first would discard whatever sits past the cap, and would hand
// the redactor a prefix - so a credential at byte 1900 of a 2000-byte cap would
// survive as a truncated fragment, and a fragment is exactly the shape a pattern
// does not match. The console half of this row measured that failure directly: a
// sentinel pushed past a 1500-character cap rendered as `token=AKIA-SENT`.
//
// THE REPORTING IS THE POINT, NOT DECORATION. A redaction nobody can observe is a
// hope. `diagnosticRedactionNotice` counts what was scrubbed and what was cut, and
// the two are reported SEPARATELY because they are different facts that used to
// read as one: an operator who sees "truncated" must not conclude "scrubbed", and
// one who sees "scrubbed" must not conclude "nothing was lost".
//
// `where` is the persistence site, so a fleet-wide sweep names which boundary
// leaked rather than reporting one anonymous count for the whole server.
export function redactPersistedStream(input: unknown, where: string, taskId?: string | null): string {
  const out: RedactedStream = redactDiagnosticStream(input);
  const notice = diagnosticRedactionNotice(out, where, taskId);
  if (notice) console.warn(notice);
  return out.text;
}

/** The observable, or `null` when nothing happened. Empty is not "clean" here. */
function diagnosticRedactionNotice(out: RedactedStream, where: string, taskId?: string | null): string | null {
  if (!out.redactions && !out.truncated) return null;
  const parts: string[] = [];
  if (out.redactions) parts.push(`${out.redactions} credential-shaped substring(s) removed`);
  if (out.truncated) parts.push(`truncated to ${out.bytes} bytes AFTER redaction`);
  return `[remediation] ${where}${taskId ? ` task=${taskId}` : ''}: ${parts.join('; ')}`
    + ' - the platform scrubbed this, it is not a device-side guarantee';
}

// --- AG-001: the single remediation producer seam ---------------------------
//
// Every route below (create, dispatch/agent, dispatch/AWX, rollback, retry,
// timeout retry, auto-dispatch) issues its command through this one helper,
// which is `lib/command-store.ts#issueCommandEnvelope`:
//   beginCommandAttempt() -> enrich -> signCommandEnvelope() -> commitSignedEnvelope().
// A producer can no longer hand the agent a short mutable hash, and a retry
// always mints a fresh nonce + attempt instead of reusing a reservation.
export interface TaskCommandInput {
  task: any;
  params: Record<string, unknown>;
  action?: string;
  dryRun?: boolean;
  persistence: 'task-attempt' | 'delivery';
  claimTask?: boolean;
  /** See IssueCommandEnvelopeInput.recordAttempt - bookkeeping stamps pass false. */
  recordAttempt?: boolean;
  now?: Date;
  ttlMs?: number;
}

/**
 * Issue the ONE canonical signed envelope for a remediation task. The artifact
 * array is derived from the ALREADY-enriched params (msuUrl/msiUrl/binaryUrl
 * plus their digests), so the download URL the agent will fetch is inside the
 * signed bytes.
 */
export async function issueTaskCommand(input: TaskCommandInput): Promise<CommandEnvelopeV1> {
  const task = input.task || {};
  const action = String(input.action || task.action || '');
  const params = (input.params && typeof input.params === 'object' ? input.params : {}) as Record<string, unknown>;
  const artifacts = deriveCommandArtifacts(params, { keyId: serverKeyId() });
  const issued = await issueCommandEnvelope({
    persistence: input.persistence,
    taskId: String(task.id),
    deviceId: String(task.deviceId),
    tenantId: task.tenantId === undefined ? null : task.tenantId,
    action,
    dryRun: input.dryRun === undefined ? !!task.dryRun : !!input.dryRun,
    params,
    artifacts,
    claimTask: input.claimTask,
    recordAttempt: input.recordAttempt,
    now: input.now,
    ttlMs: input.ttlMs,
  });
  return issued.envelope;
}

/**
 * The wire shape a device receives is EXACTLY the envelope - no legacy `id`
 * alias, because the agent decoder rejects any field outside the canonical set
 * (that rejection is what makes an unsigned legacy command unusable).
 */
export function commandWireItem(envelope: CommandEnvelopeV1): CommandEnvelopeV1 {
  return envelope;
}

/** Stamp the canonical payloadHash/signature back onto the task row. */
export async function stampTaskSignature(taskId: string, envelope: CommandEnvelopeV1): Promise<void> {
  try {
    await prisma.remediationTask.update({
      where: { id: taskId },
      data: { payloadHash: envelope.payloadHash, signature: envelope.signature } as any,
    });
  } catch { /* the row keeps its previous stamp; the wire envelope is authoritative */ }
}
