// F-18 stage 5: pure/leaf remediation helpers, extracted from routes.ts.
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { parseJsonField } from '../../lib/db.js';
import { diagnoseTaskFailure } from '../../lib/failure-diagnosis.js';
import { approvedPlaybookHint } from './awx-receipt.js';
// Device group — DB first (no hardcoded map as primary)
export async function getDeviceGroup(deviceId: string): Promise<string> {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const d: any = await prisma.device.findUnique({ where: { id: deviceId } });
      if (d?.group) return d.group;
    } catch {}
  }
  return 'default';
}

// --- Precheck disk floor (AG-021) ---------------------------------------------
// The legacy "no disk telemetry" figure. It is a NAMED constant rather than a
// literal at the use site because it is now load-bearing in a comparison: a
// stored `params.freeDiskMb` is admitted only when it is BELOW this, so the
// claim can lower the gate and never raise it. A literal would make that
// comparison a second, unlabelled number.
export const PRECHECK_LEGACY_DEFAULT_FREE_DISK_MB = 2048;

// Body type guard for approve/schedule/result/rollback: listed string fields must be
// strings, listed number fields finite numbers (NaN → 400, fixes spurious 423 from
// Number(NaN) freeDiskMb failing precheck instead), force/flags booleans. Unknown
// extra fields are ignored (approve legitimately carries finding/kev hints).
export function validateBody(body: any, spec: { strings?: string[]; numbers?: string[]; booleans?: string[]; objects?: string[] }): string | null {
  const b = body ?? {};
  if (typeof b !== 'object' || b === null || Array.isArray(b)) return 'body must be a JSON object';
  for (const k of spec.strings || []) {
    if (b[k] !== undefined && typeof b[k] !== 'string') return `${k} must be a string`;
  }
  for (const k of spec.numbers || []) {
    if (b[k] !== undefined && (typeof b[k] !== 'number' || !Number.isFinite(b[k]))) return `${k} must be a finite number`;
  }
  for (const k of spec.booleans || []) {
    if (b[k] !== undefined && typeof b[k] !== 'boolean') return `${k} must be a boolean`;
  }
  for (const k of spec.objects || []) {
    if (b[k] !== undefined && (typeof b[k] !== 'object' || b[k] === null || Array.isArray(b[k]))) return `${k} must be an object`;
  }
  return null;
}

export function serializeTask(t: any) {
  const out: any = {
    ...t,
    paramsJson: parseJsonField(t.paramsJson),
    resultJson: parseJsonField(t.resultJson),
    rollbackJson: parseJsonField(t.rollbackJson),
    createdAt: t.createdAt instanceof Date ? t.createdAt.toISOString() : t.createdAt,
    updatedAt: t.updatedAt instanceof Date ? t.updatedAt.toISOString() : t.updatedAt,
  };
  // Failure diagnosis (lib/failure-diagnosis.ts): WHY it failed + WHAT to do,
  // computed on serialize so every surface (queue, drawer, API) shows the
  // same plain-English explanation. Null for non-failures; cheap regexes on
  // a sliced stdout tail.
  try {
    const d = diagnoseTaskFailure(out);
    if (d) out.diagnosis = d;
  } catch {}
  return out;
}

/**
 * Envelope issuance fails for two very different reasons, and an operator has to
 * be able to tell them apart:
 *
 *   transient  - the database was briefly unavailable or contended; the same
 *                request can be retried and may succeed.
 *   permanent  - the deployment itself is wrong: the database is behind its
 *                migration (the F0 command-security tables do not exist yet),
 *                the server trust material is missing or malformed, or the
 *                envelope is structurally invalid. Retrying can NEVER clear
 *                these; they need an operator to fix the install.
 *
 * A permanent condition reported as a retryable 503 is how the P0 command
 * protocol shipped with a dead dispatch path: the full unit suite was green
 * (vitest migrates its throwaway copy) while every live dispatch failed on a
 * dev database that had never been migrated.
 */
export function isPermanentEnvelopeFailure(err: unknown): boolean {
  if (!err) return false;
  const code = String((err as any)?.code || '');
  const text = `${code} ${String((err as any)?.message || '')}`.toLowerCase();
  // Schema/migration drift: the command-security tables are absent.
  if (/no such table|undefined table|the table .* does not exist|prisma.*p1\d{3}/.test(text)) return true;
  // Trust material absent/malformed/unsupported: pki.ts is fail-closed on these.
  if (/trust_material|command key record|command key fingerprint|not a 32-byte|unsupported command key/.test(text)) return true;
  // Structurally invalid envelope: the input can never be signed.
  if (/command_input_invalid|canonical_envelope|command_envelope_/.test(text)) return true;
  return false;
}

/** The identity every finding promotion must prove it is acting on (P1 Task 6). */
export interface LinkedFindingTarget {
  findingId?: string | null;
  deviceId?: string | null;
}

export async function promoteLinkedFinding(target: LinkedFindingTarget | null | undefined, to: string, from: string[]): Promise<void> {
  const findingId = target?.findingId;
  if (!findingId) return;
  // The device predicate is load-bearing, not decoration. A promotion keyed only
  // by finding id flips whatever row that id names: a task bound to another
  // device's finding would move THAT device's queue (approve/result/verify/
  // rollback/reject/cancel/retry all reach here). A task with no device identity
  // has no provable target either, so it is refused the same way.
  const deviceId = target?.deviceId;
  if (!deviceId) return;
  try {
    await prisma.finding.updateMany({
      where: { id: findingId, deviceId, status: { in: from } },
      data: { status: to } as any,
    });
  } catch { /* finding may have been deleted mid-flight; never fail the task op */ }
}

/**
 * AG-020: the operator-facing text for a refused per-host package dispatch.
 *
 * One derivation for both the advisory read and the transactional claim, so the
 * two cannot drift into telling an operator two different things about the same
 * refusal. The override hint names the ROLES that may do it, not the flag: the
 * 409 used to advertise `ignoreMutex:true` to any caller who could read it.
 */
export function packageMutexBusyMessage(busy: { id: string; action: string }): string {
  return `Another package operation (${busy.action}, task ${busy.id}) is in flight on this host — apt/dpkg/wusa serialize per host. Wait for it to finish; a SuperAdmin or TenantAdmin may override the mutex deliberately.`;
}

// P1 Task 12 (BE-019): `params.playbook` / `extraVars.playbook` are an
// allow-listed HINT, never arbitrary playbook selection. An unlisted value is
// ignored so the derivation falls through to the action's own mapping, and the
// adapter refuses to forward it even if a caller passes it directly.
export function getPlaybookForTask(task: any, extraVars?: any): string {
  const params = task.paramsJson || {};
  // Lazy import: the launch contract is a leaf module, so this stays a
  // same-directory import and the router keeps one playbook derivation.
  const hint = approvedPlaybookHint(params.playbook) || approvedPlaybookHint(extraVars?.playbook);
  if (hint) return hint;
  const action = task.action as string;
  if (action === 'patch_install') {
    // Windows KB path (playbook choice is the same with or without a KB param)
    return 'windows_patch.yml';
  }
  if (action === 'pkg_update') return 'linux_patch.yml';
  // S5: explicit offline branch — offline_pkg_install params always carry pkg,
  // so the params.pkg fallthrough below would silently claim it. Pin the
  // mapping explicitly (native-manager install, same family as pkg_update) so
  // AWX routing never depends on fallthrough.
  if (action === 'offline_pkg_install') return 'linux_patch.yml';
  if (action === 'software_remove') return 'application_update.yml';
  if (['registry_set', 'firewall_rule', 'config_hardening', 'service_disable'].includes(action)) {
    // OS hint: if target pkg suggests linux, use linux_patch else windows
    const hint = String(params.pkg || params.name || '').toLowerCase();
    if (['openssl', 'nginx', 'xz', 'chrome', 'chromium', '7zip'].includes(hint) || hint.includes('ubuntu') || hint.includes('linux')) {
      // app vs pkg: use app update for generic apps
      if (action === 'service_disable' || action === 'registry_set') return 'windows_patch.yml';
      return 'linux_patch.yml';
    }
    return 'windows_patch.yml';
  }
  if (action === 'script_run_sandboxed') return 'application_update.yml';
  // rollback inverse uses same mapping
  if (params.kb) return 'windows_patch.yml';
  if (params.pkg) return 'linux_patch.yml';
  return 'application_update.yml';
}
