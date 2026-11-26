import { Router } from 'express';
import { z } from 'zod';
import crypto from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { findWindowForDevice } from '../policy/window.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import {
  agentDispatchResponse,
  attestationFor,
  dryRunUnavailableResponse,
  DRY_RUN_UNAVAILABLE_STATUS,
  signedDryRunDispatchResponse,
} from '../../lib/remediation-contract.js';
import { withDb, withDbWrite, withDurableWrite, isSqliteUrl, parseJsonField } from '../../lib/db.js';
import { signCommand, isRevoked, serverKeyId } from '../../lib/pki.js';
// AG-024 (server half). `redactDiagnosticText` shipped in 83cdcd3, is bounded, is
// allow-listed, and is pinned against the Go agent in BOTH directions by
// `agent/supervisor/redaction_contract_test.go` - and had ZERO production callers,
// so nothing an agent sent was scrubbed on the way IN. The agent redacts its own
// capture, which is why no agent-side test could see this: the common path looked
// clean and the gap was the shapes the shared vocabulary does not enumerate. The
// four `String(stdout || '').slice(0, 2000)` sites below are the boundary. They
// are replaced by ONE derivation, `redactPersistedStream`, because a second copy
// of a redaction rule is a copy that will drift - and this repository has been
// bitten five times by a restated expression.
import { redactDiagnosticStream, type RedactedStream } from '../../lib/diagnostic-redaction.js';
import { deriveCommandArtifacts, type CommandArtifactV1, type CommandEnvelopeV1 } from '../../lib/command-envelope.js';
import { issueCommandEnvelope, acceptCommandResult, findDeviceResultKey } from '../../lib/command-store.js';
import { verifyResultProof, computePkgPreflightHash } from '../../lib/result-proof.js';
import { mtlsEnforceDeniesDevice } from '../../lib/mtls.js';
import type { FetchImpl } from '../../lib/offline-pkg-sources.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { isVersionLess, compareVersions, dialectForVendor } from '../../lib/version.js';
import { pickSoftwareRow, evaluateAbsenceVerification, isLifecycleDetectorFinding, stdoutAssertsFixedVersion, dialectForAbsenceEvidence, candidateVerdict, candidateTargetVersionFor, CANDIDATE_FACT_TTL_MS, hasAuthenticatedCandidateFact, recordTerminalVerificationFailure, recordTerminalVerificationFailureInTx, type CandidateVerdict } from '../../lib/auto-verify.js';
import { deriveFindingPackage, deriveSoftwareName } from '../../lib/finding-package.js';
import { taskIndexFields, isKernelPinnedPkg } from '../../lib/finding-index.js';
import { diagnoseTaskFailure } from '../../lib/failure-diagnosis.js';
import { policyScoped, policiesScoped, policiesForTenantStrict } from '../../lib/policy.js';
import { FINDING_OPERATOR_CLOSED, FINDING_VERIFIED } from '../../lib/statuses.js';
import {
  createTaskGuarded,
  duplicateTaskRefusal,
  isOpenTaskStatus,
  OPEN_TASK_STATUSES,
  DUPLICATE_OPEN_TASK_CODE,
  type DuplicateRefusal,
} from '../../lib/remediation-dedupe.js';
import { runPrecheck } from './precheck.js';
import { approvedPlaybookHint } from './awx-receipt.js';
import { buildRollbackParams } from './validation.js';
import { evaluateApproval } from './approval.js';
import { resolveServerUrl, resolveBootstrapOrigin, configuredPublicUrl } from '../../lib/net.js';
import { checkIdempotency, storeIdempotency, getIdempotencyKeyFromReq } from '../../lib/idempotency.js';
import { capArray } from '../../lib/cap.js';
import { VmrError, toErrorBody, warn } from '../../lib/errors.js';
import { markAlive } from '../../lib/liveness.js';
import { currentTenantId, resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { asyncHandler } from '../../middleware/async-handler.js';

export const remediationRouter = Router();

// Device group — DB first (no hardcoded map as primary)
async function getDeviceGroup(deviceId: string): Promise<string> {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const d: any = await prisma.device.findUnique({ where: { id: deviceId } });
      if (d?.group) return d.group;
    } catch {}
  }
  return 'default';
}

export type TaskStatus = 'pending_approval'|'scheduled'|'dispatched'|'executing'|'success'|'failed'|'rolled_back'|'verified'|'verify_failed'|'rejected'|'cancelled';

// Command-injection guard: remediation params are interpolated by the agent
// into PowerShell -Command / sh -c. Server-side allow-lists for the params
// that end up in shell command lines (the agent refuses them again, and must,
// but a task that can never execute should not be created or dispatched at all):
//   patch_install.kb / wua_update.kb / rollback.kb → bare KB number, optional
//     kb/KB prefix. The agent's WUA path passes the value to PowerShell through
//     an ENVIRONMENT boundary, but the value still has to reduce to digits
//     before it gets there.
//   pkg / name / targetVersion → package-name characters only
//   script_run_sandboxed.script / config_hardening.script → bounded size, the
//     same 64KB cap the agent enforces before it writes the file to disk.
// Everything else stays permissive this round (agent treats those as data).
export const SAFE_PKG_RE = /^[A-Za-z0-9._+-]+$/;
export const SAFE_KB_RE = /^(kb)?\d+$/i;

/** Actions whose params carry a KB article the agent turns into a wusa/WUA call. */
export const KB_PARAM_ACTIONS: ReadonlySet<string> = new Set(['patch_install', 'wua_update', 'rollback']);

/**
 * The single numeric-KB grammar, shared by every action that names a KB.
 * Returns null when the value is acceptable, or the message to reject with.
 * The rejected value is never echoed: this message is stored as evidence and
 * shown in the console.
 */
export function kbParamError(kb: unknown): string | null {
  if (kb === undefined || kb === null) return null;
  const s = String(kb).trim();
  if (s === '') return null;
  if (!SAFE_KB_RE.test(s)) {
    return 'kb must be a KB number (matches /^kb?\\d+$/i, e.g. "KB5031354" or "5031354")';
  }
  return null;
}

/**
 * Actions whose `script` param is written to disk and executed by the agent.
 * The cap mirrors the agent's own maxScriptBytes, so a task that passes here is
 * a task the device will actually run (and a 1MB body-limit script is refused
 * at the door instead of becoming a guaranteed failure on the host).
 */
export const SCRIPT_PARAM_ACTIONS: ReadonlySet<string> = new Set(['script_run_sandboxed', 'config_hardening']);
export const MAX_SCRIPT_BYTES = 64 * 1024;

export function scriptParamError(script: unknown): string | null {
  if (script === undefined || script === null) return null;
  if (typeof script !== 'string') return 'script must be a string';
  const bytes = Buffer.byteLength(script, 'utf8');
  if (bytes > MAX_SCRIPT_BYTES) {
    return `script must be at most ${MAX_SCRIPT_BYTES} bytes (got ${bytes})`;
  }
  return null;
}

// Detector/vulnerability ids are never installable package names: the live
// E2E caught remediation tasks created with pkg=CVE-… / EOL-… (usually a
// cveId wired into the pkg field by automation). Such tasks can never
// verify and their agent commands are nonsense — refuse at creation.
export const INVALID_PKG_RE = /^(CVE-|EOL-)/i;

const createSchema = z.object({
  deviceId: z.string(),
  findingId: z.string().optional(),
  // Aligned with shared/types.ts and the AGENT'S REAL GATE (commandAllowedActions in
  // command_envelope.go, 23 actions) — NOT with main.go's `allowList`, which is TEST-ONLY and
  // has 21. Reading the wrong map is how this enum drifted in the first place: `reboot` was a
  // member here that no gate contained. Every member below is executable by the agent, and
  // agent/supervisor/action_vocabulary_contract_test.go now pins that in BOTH directions.
  // Includes agent-valid ops that previously bypassed this endpoint
  // (run_scan/precheck/postcheck/rollback/uninstall_agent).
  // posture_audit stays EXCLUDED by design (measurement via PostureAuditRequest, not remediation),
  // and that exclusion is DECLARED in the contract rather than merely tolerated.
  action: z.enum(['patch_install','pkg_update','software_remove','service_disable','registry_set','firewall_rule','config_hardening','script_run_sandboxed','wua_update','pip_update','npm_update','offline_pkg_install','system_reboot','snapshot_create','self_update','run_scan','precheck','postcheck','rollback','uninstall_agent']),
  // NOTE: 'reboot' was here and has been REMOVED (AG-038). It was the one member of this enum
  // that the agent could not execute — the gate has `system_reboot` and never had `reboot` — so
  // a POST carrying action 'reboot' passed validation here, created a task, and dispatched it to
  // a host that would never run it: a task that silently never completes, with no handler
  // anywhere and the literal string appearing in exactly ONE place in the whole repository, this
  // enum. It is now refused at creation with a 400, which is loud and correct.
  //
  // Removing it rather than teaching the agent a second spelling of a reboot, because `system_reboot`
  // already does the work and two names for one action is how the vocabulary drifted at all.
  //
  // `offline_pkg_install` was ALSO absent from shared/types.ts until AG-034: the agent could
  // execute it and the server could accept it, so the type that calls itself the canonical union
  // could not express an action the system really dispatches.
  // NOTE: posture_audit was REMOVED from this enum - posture audits are
  // measurements, not remediations. On-demand audits flow through
  // PostureAuditRequest (posture module) instead of the remediation pipeline.
  params: z.record(z.any()),
  dryRun: z.boolean().optional(),
}).superRefine((val, ctx) => {
  const p = val.params;
  if (!p || typeof p !== 'object' || Array.isArray(p)) return; // z.record already rejects non-objects
  const add = (key: string, msg: string) => ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['params', key], message: msg });
  if (KB_PARAM_ACTIONS.has(val.action)) {
    const kbErr = kbParamError(p.kb);
    if (kbErr) add('kb', kbErr);
  }
  if (SCRIPT_PARAM_ACTIONS.has(val.action)) {
    const scriptErr = scriptParamError(p.script);
    if (scriptErr) add('script', scriptErr);
  }
  if (val.action === 'pkg_update' || val.action === 'software_remove' || val.action === 'pip_update' || val.action === 'npm_update' || val.action === 'offline_pkg_install') {
    for (const key of ['pkg', 'name', 'targetVersion'] as const) {
      if (p[key] !== undefined && !SAFE_PKG_RE.test(String(p[key]))) {
        add(key, `${key} must match ^[A-Za-z0-9._+-]+$`);
      }
    }
    // CVE/EOL detector ids in pkg/name are a wiring bug, not a package.
    for (const key of ['pkg', 'name'] as const) {
      if (p[key] !== undefined && INVALID_PKG_RE.test(String(p[key]).trim())) {
        add(key, `${key} must be a package name, not a vulnerability/detector id (matches /^CVE-/i or /^EOL-/i) [INVALID_PKG]`);
      }
    }
  }
  if (val.action === 'offline_pkg_install') {
    // Fail-closed bundle reference (mirrors self_update binaryUrl/binarySha256):
    // the agent only fetches server-pinned bytes, never an open URL. Kinds are
    // deb|rpm|apk|arch (agent legs for apk/arch; the resolver already emits them).
    if (p.kind !== undefined && p.kind !== 'deb' && p.kind !== 'rpm' && p.kind !== 'apk' && p.kind !== 'arch') {
      add('kind', `kind must be 'deb', 'rpm', 'apk' or 'arch'`);
    }
    if (p.sha256 !== undefined && !/^[0-9a-fA-F]{64}$/.test(String(p.sha256).trim())) {
      add('sha256', 'sha256 must be a 64-char hex sha256');
    }
    // Shape check only (no req here): url must point at this server's bundle
    // path. Same-origin pinning against resolveServerUrl(req) happens in the
    // create route + dispatchTaskCore (offlineBundleParamsError), which see req.
    if (p.url !== undefined) {
      const shapeErr = offlineBundleUrlShapeError(p.url);
      if (shapeErr) add('url', shapeErr);
    }
    // S8: offline bundles require a pinned exact version — the resolver
    // refuses 'latest'/empty, so creation must too (fail at the door, not at
    // the mirror).
    const tv = (p as any).targetVersion;
    if (tv === undefined || String(tv).trim() === '') {
      add('targetVersion', 'targetVersion is required for offline_pkg_install (pinned exact version, never "latest")');
    } else if (String(tv).trim().toLowerCase() === 'latest') {
      add('targetVersion', 'targetVersion must be a pinned exact version, not "latest"');
    }
  }
  if (val.action === 'system_reboot') {
    if (p.delaySeconds !== undefined) {
      const n = Number(p.delaySeconds);
      if (!Number.isFinite(n) || n < 0 || n > 3600) add('delaySeconds', 'delaySeconds must be a number 0..3600');
    }
    if (p.message !== undefined && (typeof p.message !== 'string' || p.message.length > 200 || /[;&|$`"'\n\r]/.test(p.message))) {
      add('message', 'message must be a string <= 200 chars without shell metacharacters');
    }
  }
  if (val.action === 'self_update') {
    // Fleet rollout: the agent requires binaryUrl + binarySha256 (fail-closed
    // download) — reject at create time instead of dispatching a doomed task.
    if (typeof p.binaryUrl !== 'string' || !p.binaryUrl.trim()) add('binaryUrl', 'binaryUrl is required');
    if (typeof p.binarySha256 !== 'string' || !/^[0-9a-fA-F]{64}$/.test(p.binarySha256.trim())) add('binarySha256', 'binarySha256 must be a 64-char hex sha256');
  }
});

function hashPayload(params: any): string {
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
function redactPersistedStream(input: unknown, where: string, taskId?: string | null): string {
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

// --- Precheck disk floor (AG-021) ---------------------------------------------
// The legacy "no disk telemetry" figure. It is a NAMED constant rather than a
// literal at the use site because it is now load-bearing in a comparison: a
// stored `params.freeDiskMb` is admitted only when it is BELOW this, so the
// claim can lower the gate and never raise it. A literal would make that
// comparison a second, unlabelled number.
export const PRECHECK_LEGACY_DEFAULT_FREE_DISK_MB = 2048;

// --- Offline-bundle URL pinning (B5) ----------------------------------------
// offline_pkg_install params must reference a bundle THIS server pinned
// (POST fallback-resolve -> /api/v1/agent/offline-pkg/<64-hex>), never an
// open upstream URL. Upstream allow-listing (isAllowedDownloadUrl) applies to
// the resolver's egress, not here: bundle URLs are same-origin server URLs
// (typically http on the LAN), so the pin is path-shape + same-origin +
// sha256-equality, which is strictly stronger for this field.
export const OFFLINE_BUNDLE_PATH_RE = /^\/api\/v1\/agent\/offline-pkg\/[0-9a-fA-F]{64}$/;

// Shape only (usable inside superRefine, where no req exists).
export function offlineBundleUrlShapeError(url: unknown): string | null {
  const s = String(url ?? '').trim();
  if (!s) return 'url is required (server bundle URL from fallback-resolve)';
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return 'url must be an absolute server bundle URL (/api/v1/agent/offline-pkg/<64-hex>)';
  }
  if (!OFFLINE_BUNDLE_PATH_RE.test(u.pathname)) {
    return 'url must be a server bundle URL (/api/v1/agent/offline-pkg/<64-hex>)';
  }
  return null;
}

// Full pin: shape + same-origin + url-hex == params sha256.
// Round-7 SSRF fix: the expected origin is pinned to the CONFIGURED public
// URL only (VMR_PUBLIC_URL/SERVER_URL). query.serverUrl and the Host header
// are attacker-controlled and must NOT widen the pin — offlineReviewFixes
// previously asserted the ?serverUrl path, which was the bypass. Synthetic
// worker reqs (no configured URL either) still get shape + sha pin.
export function offlineBundleParamsError(params: any, req: any): string | null {
  if (!params || typeof params !== 'object') {
    return 'offline_pkg_install requires bundle params {pkg, kind, sha256, url, targetVersion}';
  }
  const shape = offlineBundleUrlShapeError((params as any).url);
  if (shape) return shape;
  try {
    const configured = configuredPublicUrl();
    if (configured) {
      const u = new URL(String((params as any).url).trim());
      const origin = configured.replace(/\/$/, '').toLowerCase();
      if (u.origin.toLowerCase() !== origin) {
        return `url must be this server's bundle URL (origin ${origin})`;
      }
    }
    // No configured origin: still require an absolute http(s) URL so a
    // relative/garbage href never reaches the agent.
    // eslint-disable-next-line no-new
    new URL(String((params as any).url).trim());
  } catch {
    return 'url must be an absolute server bundle URL';
  }
  const sha = String((params as any).sha256 || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha)) return 'sha256 must be a 64-char hex digest';
  const tail = String((params as any).url).trim().split('?')[0].split('/').pop()?.toLowerCase();
  if (tail !== sha) return 'url bundle id must match params sha256';
  return null;
}

// B4: upstream bundle fetches must never follow redirects off the allowlist
// (bare fetch follows 3xx silently). redirect:'manual' + any 3xx reads as
// failure. Passed explicitly as fetchImpl because defaultFetch in
// lib/offline-pkg-sources.ts is owned by another agent (read-only here).
const noRedirectUpstreamFetch: FetchImpl = async (url: string, init?: Record<string, unknown>) => {
  const merged: Record<string, unknown> = { ...(init || {}) };
  if (!('redirect' in merged)) merged.redirect = 'manual';
  if (!(merged as any).signal) {
    try {
      (merged as any).signal = AbortSignal.timeout(30000);
    } catch {
      /* signal unsupported — fetch proceeds without a timeout */
    }
  }
  const res: any = await (globalThis as any).fetch(url, merged);
  const status = Number(res?.status || 0);
  if (status >= 300 && status < 400) {
    return { ok: false, status, headers: { get: () => null }, arrayBuffer: async () => new Uint8Array() };
  }
  return { ok: !!res?.ok, status, headers: res?.headers, arrayBuffer: () => res.arrayBuffer() };
};

// Normalize action params to the agent's execution contract (see create
// route). Returns a shallow copy; unknown actions pass through untouched.
export function normalizeActionParams(action: string, params: any): any {
  if (!params || typeof params !== 'object') return params;
  const p: any = { ...params };
  // firewall_rule/service port: the agent requires a STRING port (a JSON
  // number silently failed execution with "firewall_rule requires port").
  if (action === 'firewall_rule' && typeof p.port === 'number' && Number.isFinite(p.port)) p.port = String(Math.trunc(p.port));
  // Package targets: accept `pkg` or `name` interchangeably; the agent's
  // software_remove/pip/npm paths read `name`, pkg_update reads `pkg`.
  const pkgActions = ['pkg_update', 'software_remove', 'pip_update', 'npm_update', 'offline_pkg_install'];
  if (pkgActions.includes(action)) {
    if (!p.pkg && typeof p.name === 'string') p.pkg = p.name;
    if (!p.name && typeof p.pkg === 'string') p.name = p.pkg;
  }
  return p;
}

// Body type guard for approve/schedule/result/rollback: listed string fields must be
// strings, listed number fields finite numbers (NaN → 400, fixes spurious 423 from
// Number(NaN) freeDiskMb failing precheck instead), force/flags booleans. Unknown
// extra fields are ignored (approve legitimately carries finding/kev hints).
function validateBody(body: any, spec: { strings?: string[]; numbers?: string[]; booleans?: string[]; objects?: string[] }): string | null {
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

function serializeTask(t: any) {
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

// Advisory finding suggestions for pkg_update-style creates: open findings on
// the same device whose package evidence matches `pkg` (case-insensitive
// equality on software.name/pkg/package). Purely advisory (limit 5) — the
// caller may wire findingId on a follow-up; creation never blocks on it.
export async function suggestFindingIds(deviceId: string, pkg: string, limit = 5): Promise<string[]> {
  const want = String(pkg || '').trim().toLowerCase();
  if (!deviceId || !want) return [];
  try {
    if (await isDbAvailable()) {
      // Narrow at the DB level first: the device may have thousands of open
      // findings, and the match is often low-risk (never in a top-N by score).
      // evidenceJson is a string column on sqlite: contains keeps every row
      // that merely mentions the package; exact name equality below decides.
      const rows: any[] = await prisma.finding.findMany({
        where: { deviceId, status: 'open', evidencePkg: { contains: want } },
        select: { id: true, evidenceJson: true },
        take: 100,
        orderBy: { riskScore: 'desc' },
      });
      const out: string[] = [];
      for (const r of rows) {
        let ev: any = null;
        try { ev = typeof r.evidenceJson === 'string' ? JSON.parse(r.evidenceJson) : r.evidenceJson; } catch { ev = null; }
        // Package identity via the canonical derivation (lib/finding-package):
        // software.name > pkg > package > OS/lifecycle labels >
        // priorEvidence > target. Case-insensitive exact match decides.
        const name = deriveFindingPackage(ev).toLowerCase();
        if (name && name === want) {
          out.push(String(r.id));
          if (out.length >= limit) break;
        }
      }
      return out;
    }
  } catch { /* fall through to memory */ }
  try {
    const { findings: memFindings } = await import('../vuln/routes.js');
    const out: string[] = [];
    for (const f of (memFindings as any[]) || []) {
      if (String((f as any).deviceId) !== String(deviceId)) continue;
      if (String((f as any).status) !== 'open') continue;
      let ev: any = (f as any).evidenceJson;
      try { ev = typeof ev === 'string' ? JSON.parse(ev) : ev; } catch { ev = null; }
      // Canonical package derivation (lib/finding-package), same as the DB arm.
      const name = deriveFindingPackage(ev).toLowerCase();
      if (name && name === want) {
        out.push(String((f as any).id));
        if (out.length >= limit) break;
      }
    }
    return out;
  } catch { return []; }
}

// The memory store, on its own. BE-066 splits it out of `loadTask` so the same
// lookup can be reached from two places that mean DIFFERENT things by it: the
// demo arm (no DATABASE_URL, where it IS the ledger) and the primary arm's
// resolved-null arm (below).
async function loadTaskFromMemory(id: string): Promise<{ task: any; where: 'memory' } | null> {
  const mem: any[] = (remediationRouter as any).memoryTasks || [];
  const t = mem.find(x => x.id === id);
  return t ? { task: t, where: 'memory' } : null;
}

/**
 * Unified task loader: DB primary, memory fallback — ON THE READ BOUNDARY.
 *
 * BE-066. WHAT IT WAS, and why 20 call sites were wrong at once:
 *
 *     if (await isDbAvailable()) {
 *       try { const t = await prisma.remediationTask.findUnique(...); if (t) return {task, where:'db'}; }
 *       catch {}
 *     }
 *     ... memory lookup ... return null
 *
 * THREE different facts collapsed into that one `null`:
 *
 *   (a) no DATABASE_URL (explicit demo mode)  — the memory store IS the ledger;
 *   (b) a CONFIGURED primary cannot be asked  — `isDbAvailable()` false, or the
 *       query threw;
 *   (c) the row genuinely does not exist      — the query RESOLVED with null.
 *
 * (b) and (c) are different answers and both produced 404 `NOT_FOUND` through
 * the caller's own `if (!found) return res.status(404)`. A 404 is a confident,
 * cacheable statement that the task id names nothing, produced by a request
 * that never reached the database — BE-063's class, at twenty sites instead of
 * one, and the reason it needed ONE derivation rather than twenty edits.
 *
 * THE DERIVATION IS `withDb` (lib/db.ts), because it already holds the contract:
 * no DATABASE_URL runs the demo arm; a CONFIGURED primary that is unreachable,
 * or whose query throws, answers 503 DB_UNAVAILABLE with the fallback NEVER
 * consulted; a query that RESOLVES with no row is an answer, not an outage; and
 * a `VmrError` thrown deliberately keeps its own status. `isDbAvailable()` is
 * still called — `withDb` calls it exactly once per invocation, where this
 * function called it once before — so the fix adds ZERO database round-trips.
 *
 * THE MEMORY FALLBACK IS STILL CONSULTED AFTER A RESOLVED `null`, and that is
 * not sentiment. `memoryTasks` is populated ON A CONFIGURED DEPLOYMENT at the
 * rollback inverse below (a `remediationTask.create` that threw) and at
 * `inventory/routes.ts` (the device-uninstall fallback), so a task this process
 * created can exist ONLY there. Dropping the fallback would turn a real task
 * into a permanent 404 — a new defect in the opposite direction, and the reason
 * the primary arm calls the same lookup rather than returning null.
 *
 * WHAT THIS DOES NOT CHANGE: a task that genuinely does not exist still answers
 * 404, a task that genuinely exists still answers 200, and demo mode still
 * serves the in-memory store. Only "the database could not be asked" changes
 * shape.
 */
async function loadTask(id: string): Promise<{ task: any; where: 'db' | 'memory' } | null> {
  return withDb(async () => {
    const t = await prisma.remediationTask.findUnique({ where: { id } });
    if (t) return { task: serializeTask(t), where: 'db' as const };
    return loadTaskFromMemory(id);
  }, () => loadTaskFromMemory(id));
}

// H1 tenant guard (round-7): every per-task route must prove the task belongs
// to the caller's tenant — answers are 404 (never 403: do not disclose
// cross-tenant existence). SuperAdmin bypasses (platform view).
// Device-cert binding (round-8 finding 2): requests authenticated via device
// certificate carry NO JWT user — the gate (main.ts deviceIdentityCheck)
// stamps req.authDeviceId on fingerprint success. When it is present the
// task's deviceId MUST equal it: a device may only touch its OWN tasks, and
// that binding IS the authorization (JWT tenant scoping does not apply — the
// device proves its tenant by holding its enrolled cert). This also fixes
// non-default-tenant agents, whose result posts previously 404'd against the
// JWT default-tenant fallback. Requests with NEITHER user NOR device
// (in-process worker synthetic reqs, which passed their own identity check at
// the gate) pass through as before.
export async function taskTenantAllowed(task: { tenantId?: string; deviceId?: string } | null | undefined, user: any, authDeviceId?: string | null): Promise<boolean> {
  if (!task) return false;
  if (authDeviceId) {
    return !!task.deviceId && String(task.deviceId) === String(authDeviceId);
  }
  if (user?.role === 'SuperAdmin') return true;
  // Fail-open ONLY for userless callers (worker/in-process synthetic reqs
  // carry neither user nor device — pinned by tenant-isolation.test.ts).
  // Unreachable via HTTP: the global gate 401s before any route runs, so all
  // route cores always pass a verified user. Do NOT flip to default-deny
  // without auditing every in-process caller first.
  if (!user) return true;
  const tenantId = await currentTenantId({ user } as any);
  if (!tenantId) return false;
  return String((task as any).tenantId || '') === String(tenantId);
}

// Route-level variant: answers 404 directly (GET /:id, schedule, result,
// rollback, retry, verify).
export async function assertTaskInTenant(task: { tenantId?: string; deviceId?: string } | null, req: any, res: any): Promise<boolean> {
  if (!task) { res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' }); return false; }
  const user = (req as any)?.user ?? req;
  const authDeviceId = (req as any)?.authDeviceId ?? null;
  if (!(await taskTenantAllowed(task, user, authDeviceId))) {
    res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
    return false;
  }
  return true;
}

// Core-level variant for the shared approve/reject/delete cores (which throw
// VmrError instead of answering res directly — covers single + bulk paths).
export async function assertTaskTenantForUser(task: { tenantId?: string } | null, user: any): Promise<void> {
  if (!task) throw new VmrError('NOT_FOUND', 'Not found');
  if (!(await taskTenantAllowed(task, user))) throw new VmrError('NOT_FOUND', 'Not found');
}

async function updateTask(id: string, where: 'db'|'memory', data: any): Promise<any> {
  if (where === 'db') {
    const isSqlite = isSqliteUrl();
    const d: any = { ...data, updatedAt: new Date() };
    for (const k of ['paramsJson','resultJson','rollbackJson']) {
      if (d[k] && typeof d[k] === 'object' && !(d[k] instanceof Date)) d[k] = isSqlite ? JSON.stringify(d[k]) : d[k];
    }
    const t = await prisma.remediationTask.update({ where: { id }, data: d });
    return serializeTask(t);
  }
  const mem: any[] = (remediationRouter as any).memoryTasks || [];
  const t = mem.find(x => x.id === id);
  if (t) Object.assign(t, data, { updatedAt: new Date().toISOString() });
  return t;
}

async function audit(action: string, targetId: string, afterJson?: any, beforeJson?: any) {
  try { const a: any = await import('../audit/routes.js'); await a.appendAudit({ action, targetType: 'remediation', targetId, afterJson, beforeJson }); } catch {}
}
async function dispatch(event: string, data: any) {
  try { const d: any = await import('../integration/dispatcher.js'); await d.dispatch(event, data); } catch {}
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

function errorCodeOf(task: any): string | null {
  try {
    const rj = parseJsonField(task?.resultJson);
    const code = rj?.errorCode;
    return typeof code === 'string' && code ? code : null;
  } catch { return null; }
}

remediationRouter.get('/', asyncHandler(async (req, res) => {
  const status = req.query.status as string | undefined;
  const deviceId = req.query.deviceId as string | undefined;
  // Virtual "in progress" filter: the queue UI merges dispatched+executing
  // into one tab (identical treatment everywhere: mutex, cancellable,
  // active, open states, row actions). Legacy ?status=dispatched /
  // ?status=executing keeps working as exact matches (no link rot).
  // Exact-match filter on resultJson.errorCode (e.g. TOOL_MISSING). Parsed in
  // JS so the match is exact on every provider (sqlite stores resultJson as a
  // string column, postgres as Json) and composes with status/deviceId.
  const errorCode = typeof req.query.errorCode === 'string' && req.query.errorCode.trim()
    ? req.query.errorCode.trim()
    : undefined;
  // --- Pagination (mirrors the findings route): ?limit (default 500, max
  // 1000, min 1) + ?offset (>= 0). `total` is the filtered count BEFORE
  // paging. limit/offset ride along in the envelope (additive).
  const DEFAULT_LIMIT = 500;
  const MAX_LIMIT = 1000;
  const limitRaw = parseInt(String(req.query.limit ?? ''), 10);
  const offsetRaw = parseInt(String(req.query.offset ?? ''), 10);
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), MAX_LIMIT) : DEFAULT_LIMIT;
  const offset = Number.isFinite(offsetRaw) ? Math.max(offsetRaw, 0) : 0;
  // --- Sorting (?sort=created|updated|status|action|device&dir=asc|desc) ---
  // Whitelisted keys only (mirrors the findings route): unknown values fall
  // back to the default newest-first order. Effective sort+dir are echoed in
  // the envelope so clients can render sort state honestly.
  const SORT_KEYS: Record<string, { order: string; defaultDir: 'asc' | 'desc' }> = {
    created: { order: 'createdAt', defaultDir: 'desc' },
    updated: { order: 'updatedAt', defaultDir: 'desc' },
    status: { order: 'status', defaultDir: 'asc' },
    action: { order: 'action', defaultDir: 'asc' },
    device: { order: 'deviceId', defaultDir: 'asc' },
  };
  const sortRaw = String(req.query.sort ?? '').trim();
  const dirRaw = String(req.query.dir ?? '').trim().toLowerCase();
  const sortDef = SORT_KEYS[sortRaw] || null;
  const sortKey = sortDef ? sortRaw : 'created';
  const sortDir: 'asc' | 'desc' = dirRaw === 'asc' || dirRaw === 'desc' ? dirRaw : (sortDef ? sortDef.defaultDir : 'desc');
  const sortOrder = SORT_KEYS[sortKey].order;
  // P1 Task 5: typed scope, resolved BEFORE any query. The old comment admitted
  // the defect — "unresolvable tenant → no filter … (fail-open matches sibling
  // list routes)" — and a sibling that widens is still a leak: the queue is a
  // list of every task on the platform, including another tenant's hosts and
  // remediation payloads.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const data = await withDb(async () => {
    const where: any = {};
    if (scope.kind === 'tenant') where.tenantId = scope.tenantId;
    if (status === 'in_progress') where.status = { in: ['dispatched', 'executing'] };
    else if (status) where.status = status;
    if (deviceId) where.deviceId = deviceId;
    const dbTasks: any[] = await prisma.remediationTask.findMany({ where, orderBy: { [sortOrder]: sortDir } });
    const serialized = dbTasks.map(serializeTask);
    const filtered = errorCode ? serialized.filter((t: any) => errorCodeOf(t) === errorCode) : serialized;
    const total = filtered.length;
    return { tasks: filtered.slice(offset, offset + limit), total, limit, offset, sort: sortKey, dir: sortDir, source: 'db' };
  }, async () => {
    let tasks: any[] = (remediationRouter as any).memoryTasks || [];
    // Same tenant predicate as the DB arm: a degraded store is not a licence to
    // serve the whole platform.
    if (scope.kind === 'tenant') tasks = tasks.filter(t => String((t as any).tenantId || '') === String(scope.tenantId));
    if (status === 'in_progress') tasks = tasks.filter(t => ['dispatched', 'executing'].includes(t.status));
    else if (status) tasks = tasks.filter(t => t.status === status);
    if (deviceId) tasks = tasks.filter(t => t.deviceId === deviceId);
    if (errorCode) tasks = tasks.filter(t => errorCodeOf(t) === errorCode);
    const dirMul = sortDir === 'asc' ? 1 : -1;
    tasks = [...tasks].sort((a, b) => {
      const av: any = (a as any)?.[sortOrder];
      const bv: any = (b as any)?.[sortOrder];
      if (sortOrder === 'createdAt' || sortOrder === 'updatedAt') return (new Date(av).getTime() - new Date(bv).getTime()) * dirMul;
      return String(av ?? '').localeCompare(String(bv ?? '')) * dirMul;
    });
    const total = tasks.length;
    return { tasks: tasks.slice(offset, offset + limit), total, limit, offset, sort: sortKey, dir: sortDir, source: 'fallback' };
  });
  res.json(data);
}));

// --- Tab-badge counts (no rows): GET /remediations/counts returns exact
// per-status totals + overall total. The queue page used to derive badges
// from a 500-row status-less fetch (silently wrong past 500 rows, and a
// fourth heavy fetch on every 10s poll). One aggregated groupBy instead.
// Same request-tenant scoping as the list route. Registered before /:id.
remediationRouter.get('/counts', asyncHandler(async (req, res) => {
  // deviceId filter (was: ignored — the endpoint returned fleet-global
  // counts even when callers passed ?deviceId, unlike the list route).
  const deviceId = typeof req.query.deviceId === 'string' && req.query.deviceId.trim()
    ? req.query.deviceId.trim()
    : undefined;
  // P1 Task 5: a count is still a disclosure — the badges are an existence
  // oracle for another tenant's queue. Typed gate before the groupBy.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const data = await withDb(async () => {
    const where: any = {};
    if (scope.kind === 'tenant') where.tenantId = scope.tenantId;
    if (deviceId) where.deviceId = deviceId;
    // groupBy overloads reject the narrowed tuple on this generated client;
    // any-cast matches the file's warn-by-design any convention for payloads.
    const rows: any[] = await (prisma.remediationTask.groupBy as any)({ by: ['status'], where, _count: { status: true } });
    const counts: Record<string, number> = {};
    let total = 0;
    for (const r of rows) {
      const n = Number((r as any)?._count?.status || 0);
      counts[String((r as any)?.status)] = n;
      total += n;
    }
    return { counts, total, source: 'db' };
  }, async () => {
    let tasks: any[] = (remediationRouter as any).memoryTasks || [];
    if (scope.kind === 'tenant') tasks = tasks.filter((t) => String((t as any)?.tenantId || '') === String(scope.tenantId));
    if (deviceId) tasks = tasks.filter((t) => String((t as any)?.deviceId) === deviceId);
    const counts: Record<string, number> = {};
    for (const t of tasks) counts[String((t as any)?.status)] = (counts[String((t as any)?.status)] || 0) + 1;
    return { counts, total: tasks.length, source: 'fallback' };
  });
  res.json(data);
}));

// --- Auto-remediation circuit breaker (Tier 1 stability) ---
// GET  /remediations/breaker  — health introspection (any authenticated user)
// POST /remediations/breaker/reset — audited manual resume (SuperAdmin+)
remediationRouter.get('/breaker', asyncHandler(async (_req: any, res) => {
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  res.json(getRemediationBreaker().snapshot());
}));

// --- Auto-remediation daily digest (Tier 3) ---
// GET /remediations/digest — last-24h activity rollup for the "one popup, not
// per-event toasts" UX: auto-created, retried, timed out, suppressed, ring
// holds, and the tasks needing operator attention. Works without DB (zeros).
remediationRouter.get('/digest', asyncHandler(async (_req: any, res) => {
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const digest: any = {
    since: since.toISOString(),
    autoCreated: 0, retried: 0, timedOut: 0, suppressed: 0, ringWaiting: 0, errors: 0,
    needsAttention: [] as any[],
    breaker: null as any,
  };
  try {
    if (await isDbAvailable()) {
      const evts = await (prisma as any).auditEvent.findMany({
        where: { action: { in: ['remediation.auto_created', 'remediation.auto_retry', 'remediation.timeout', 'remediation.auto_suppressed_recent', 'remediation.auto_ring_waiting', 'remediation.breaker_blocked', 'remediation.auto_error', 'remediation.needs_attention'] }, createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: 500,
      });
      for (const e of evts) {
        let after: any = null;
        try { after = e.afterJson ? JSON.parse(e.afterJson) : null; } catch { after = null; }
        switch (e.action) {
          case 'remediation.auto_created': digest.autoCreated++; break;
          case 'remediation.auto_retry': digest.retried++; break;
          case 'remediation.timeout': digest.timedOut++; break;
          case 'remediation.auto_suppressed_recent': digest.suppressed++; break;
          case 'remediation.auto_ring_waiting': digest.ringWaiting++; break;
          case 'remediation.breaker_blocked': case 'remediation.auto_error': digest.errors++; break;
          case 'remediation.needs_attention':
            digest.needsAttention.push({
              taskId: e.targetId,
              reason: (after?.reason ? String(after.reason) : after?.retriesExhausted != null ? 'retries exhausted' : 'needs review'),
              at: e.createdAt,
              cve: after?.cve || null,
            });
            break;
        }
      }
      digest.needsAttention = digest.needsAttention.slice(0, 10);
    }
  } catch (e) {
    warn('remediation digest', e, 150);
  }
  try {
    const { getRemediationBreaker } = await import('./breaker-instance.js');
    digest.breaker = getRemediationBreaker().snapshot();
  } catch {}
  res.json(digest);
}));

// --- Auto-remediation dry-run preview (Tier 2) ---
// POST /remediations/preview — Operator+: computes what the auto-remediation
// trigger WOULD create right now (or why each candidate is blocked) without
// touching any device. Read-only; no tasks, no commands, no breaker effects.
remediationRouter.post('/preview', asyncHandler(async (req: any, res) => {
  if (bulkRoleOrder((req as any).user?.role || null) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for preview', code: 'FORBIDDEN' });
  }
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Preview requires DB', code: 'DB_UNAVAILABLE' });
  const { isAutoRemediationEnabled } = await import('../settings/routes.js');
  const globalEnabled = await isAutoRemediationEnabled();
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  const breaker = getRemediationBreaker().snapshot();

  // P1 Task 5: typed scope. The old `callerTenant || '__unresolved__'` sent
  // preview at a predicate that matched nothing, which is fail-closed but
  // indistinguishable from "you have no candidates" — an operator could not
  // tell a mis-scoped request from a quiet fleet.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const callerTenant = scope.kind === 'tenant' ? scope.tenantId : null;
  const pol: any = await policyScoped('auto_remediate', callerTenant);
  const cfg: any = pol ? (typeof pol.configJson === 'string' ? JSON.parse(pol.configJson) : pol.configJson) : {};
  const policy = pol ? { id: pol.id, riskThreshold: cfg.riskThreshold ?? 90, requireApproval: cfg.requireApproval !== false, allowActions: cfg.allowActions || ['pkg_update'] } : null;

  const wouldCreate: any[] = [];
  const blocked: any[] = [];
  // QA F4.2: candidates are tenant-scoped (SuperAdmin sees all - their tenant
  // IS the platform view); previously any write-role Operator previewed (and
  // leaked) the whole platform's fleet. The action gate now mirrors the
  // trigger reroute so kernel-pinned rows are proposed as software_remove
  // purge instead of a doomed pkg_update.
  const isSuper = String((req as any).user?.role || '') === 'SuperAdmin';
  if (globalEnabled && policy && !breaker.tripped && (policy.allowActions.includes('pkg_update') || policy.allowActions.includes('software_remove'))) {
    const findings = await prisma.finding.findMany({
      where: { status: 'open', ...(callerTenant ? { tenantId: callerTenant } : {}) },
      include: { device: { include: { agent: { select: { lastHeartbeat: true } } } }, vulnerability: true },
      take: 500,
      orderBy: { riskScore: 'desc' },
    });
    for (const f of findings) {
      if (Number(f.riskScore) < policy.riskThreshold) continue;
      if (!f.vulnerability?.cveId) continue;
      const dev: any = f.device;
      const hb = dev?.agent?.lastHeartbeat ? Date.now() - new Date(dev.agent.lastHeartbeat).getTime() : Infinity;
      const rawPkg: string = ((): string => { try { const p = typeof f.evidenceJson === 'string' ? JSON.parse(f.evidenceJson) : f.evidenceJson; if (p?.os || p?.lifecycle) return ''; const derived = deriveFindingPackage(p, f.device ? { os: (f.device as any).os, osBuild: (f.device as any).osBuild } : undefined); if (!p?.software?.name && p?.scanner === 'trivy' && String(p?.pkg || '').trim() && String(p?.pkg || '').trim() === String(p?.target || '').trim()) return ''; return derived; } catch { return ''; } })();
      const entryPkg = rawPkg.trim();
      const kernelPinned = !!entryPkg && isKernelPinnedPkg(entryPkg);
      const suggested = kernelPinned && policy.allowActions.includes('software_remove') ? 'software_remove' : 'pkg_update';
      if (!policy.allowActions.includes(suggested)) continue; // same gate the trigger applies
      const open = await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: suggested, status: { in: [...OPEN_TASK_STATUSES] }, OR: [{ targetCve: f.vulnerability.cveId }, ...(entryPkg ? [{ targetPkg: entryPkg }] : [])] },
        select: { id: true },
      });
      const recent = await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: suggested, status: { in: ['failed', 'verified', 'success', 'rolled_back', 'rejected', 'verify_failed', 'cancelled'] }, OR: [{ targetCve: f.vulnerability.cveId }, ...(entryPkg ? [{ targetPkg: entryPkg }] : [])], updatedAt: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) } },
        select: { id: true },
      });
      const entry = { deviceId: f.deviceId, hostname: dev?.hostname || f.deviceId, cve: f.vulnerability.cveId, pkg: entryPkg, risk: Number(f.riskScore), action: suggested, ...(suggested === 'software_remove' ? { purge: true } : {}) };
      // Empty-pkg candidates (EOL detectors and other package-less findings)
      // can never verify a pkg_update — proposing them wasted operator review
      // and once created a nonsense task (live E2E). They NEVER belong in
      // wouldCreate; they belong in blocked with an explicit reason instead.
      // Whitespace-only counts as empty.
      if (!entry.pkg) {
        blocked.push({ ...entry, pkg: '', reason: 'no package evidence — needs operator review' });
        continue;
      }
      if (hb > 15 * 60 * 1000) blocked.push({ ...entry, reason: 'agent offline (stale heartbeat)' });
      else if (open) blocked.push({ ...entry, reason: 'task already queued' });
      else if (recent) blocked.push({ ...entry, reason: 'attempted in the last 24h — needs operator review' });
      else wouldCreate.push(entry);
      if (wouldCreate.length >= 100 && blocked.length >= 100) break;
    }
  }
  res.json({
    globalEnabled,
    breaker: { tripped: breaker.tripped, reason: breaker.reason, detail: breaker.detail },
    policy,
    scanned: true,
    // GAP4 honesty: wouldCreate is backed by machinery - the backlog sweep
    // (worker/auto-dispatch.ts) queues these automatically once enabled, and
    // ongoing discovery fires the trigger inline at ingest. sweepActive mirrors
    // the REAL switch (round-5: it used to claim true while disabled).
    sweepActive: globalEnabled,
    note: globalEnabled ? 'Backlog sweep + ingest-time trigger both active; these tasks will be created and dispatched through the normal gate stack.' : 'Enable auto-remediation in Settings to make this real (backlog sweep starts within a minute of enabling).',
    wouldCreate,
    blocked,
  });
}));

// Bulk findings -> tasks (GAP3, production readiness 2026-09-15): turn a
// multi-selected set of findings into approval-ready tasks in ONE action.
// Action per evidence shape (pip/npm evidence routes to its manager, everything
// else to the OS package manager); OS-level rows are honestly refused with a
// reason (they need the KB remediation flow, not pkg_update). Tasks land at
// pending_approval exactly like the per-finding Remediate button; deduped
// against any open task for the same finding.
remediationRouter.post('/bulk-create', asyncHandler(async (req: any, res) => {
  if (bulkRoleOrder((req as any).user?.role || null) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for bulk remediation', code: 'FORBIDDEN' });
  }
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'DB unavailable', code: 'DB_UNAVAILABLE' });
  // P1 Task 5: refuse BEFORE the first finding read. The old
  // `callerTenant || 't_default'` + `if (callerTenant && ...)` pair meant an
  // unidentifiable caller got a default-tenant stamp AND a skipped tenant
  // guard — i.e. it could queue work against another tenant's findings.
  const scope = await resolveTenantScope(req);
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const callerTenant = scope.tenantId;
  const ids = Array.isArray(req.body?.findingIds) ? (req.body.findingIds as unknown[]).slice(0, 100).map(String) : [];
  if (!ids.length) return res.status(400).json({ error: 'findingIds (non-empty array) required', code: 'VALIDATION' });
  const created: any[] = [];
  const skipped: any[] = [];
  const { firstFixed } = await import('../../lib/finding-package.js');
  const tenantId = callerTenant;
  const isSqlite = isSqliteUrl();
  for (const fid of ids) {
    try {
      const f: any = await prisma.finding.findUnique({ where: { id: fid }, include: { vulnerability: true, device: true } });
      if (!f) { skipped.push({ findingId: fid, reason: 'not found' }); continue; }
      // Tenant guard (QA pass HIGH-1, TN2 class): queueing against another
      // tenant's device must not be possible through the bulk door.
      if (callerTenant && String(f.tenantId) !== String(callerTenant)) { skipped.push({ findingId: fid, reason: 'not in your tenant' }); continue; }
      // ONE status gate for the bulk door, derived from the two classes the
      // server declares: the operator's terminal decisions
      // (`FINDING_OPERATOR_CLOSED`) and the already-proven-fixed class
      // (`FINDING_VERIFIED`). That is exactly the pair
      // `lib/remediation-dedupe.ts`'s `duplicateTaskRefusal` refuses on, so
      // the two doors now agree.
      //
      // What this replaced, and why it mattered: a hand-typed
      // `['open','triaged','in_progress','failed']` allowlist that sat ONE LINE
      // below a `FINDING_OPERATOR_CLOSED` check it fully subsumed (all three
      // operator-closed statuses are absent from that list), so the specific
      // "operator-closed finding" reason could never fire and the specific
      // check was dead code. The allowlist was also WRONG against the rest of
      // the server: it refused `remediation_approved` — the status a finding
      // sits in precisely when it has been approved and still needs the patch —
      // while `POST /remediations` accepted it. The same finding, bulk vs
      // single, produced opposite answers.
      //
      // No status weakens: `in_progress` and `failed` stay eligible (a failed
      // patch is the legitimate re-run `remediation-dedupe.ts` documents, and
      // `in_progress` still meets the open-task check below), and the only
      // behaviour that changes is that `remediation_approved` is no longer
      // refused — which is what "keep bulk behaviour consistent with the single
      // create" means. The refusal keeps naming the operator decision, because
      // the closed check runs first and returns its own text.
      if (FINDING_OPERATOR_CLOSED.includes(String(f.status))) { skipped.push({ findingId: fid, reason: 'operator-closed finding' }); continue; }
      if (FINDING_VERIFIED.includes(String(f.status))) { skipped.push({ findingId: fid, reason: `already ${String(f.status)}` }); continue; }
      let ev: any = {};
      try { ev = typeof f.evidenceJson === 'string' ? JSON.parse(f.evidenceJson || '{}') : (f.evidenceJson || {}); } catch { ev = {}; }
      if (ev?.os || ev?.lifecycle) { skipped.push({ findingId: fid, reason: 'OS-level finding - use the KB remediation flow (findings detail)' }); continue; }
      const pkg = String(ev?.software?.name || ev?.pkg || '').trim();
      if (!pkg) { skipped.push({ findingId: fid, reason: 'no package evidence' }); continue; }
      // Same package-name contract the manual create enforces (QA MEDIUM-10):
      // no shell-hostile strings, no CVE/EOL detector ids, no lockfile targets.
      if (!SAFE_PKG_RE.test(pkg) || INVALID_PKG_RE.test(pkg) || (!ev?.software?.name && pkg === String(ev?.target || '').trim())) {
        skipped.push({ findingId: fid, reason: 'package evidence is not an installable package name' });
        continue;
      }
      const vendor = String(ev?.software?.vendor || '').toLowerCase();
      // Round-6: version-pinned kernel packages get the purge-removal flow
      // (apt cannot upgrade them) - same rule the auto trigger applies.
      const kernelPinned = isKernelPinnedPkg(pkg);
      const action = kernelPinned ? 'software_remove' : vendor === 'pip' ? 'pip_update' : vendor === 'npm' ? 'npm_update' : 'pkg_update';
      // Mirror maybeAutoRemediate allow-check: a kernel-pinned purge queued
      // while the device tenant's auto_remediate policy disallows
      // software_remove is a doomed task — skip with a suppression audit.
      if (kernelPinned) {
        try {
          const pol: any = await policyScoped('auto_remediate', (f as any).tenantId || (f as any).device?.tenantId, 'override');
          if (pol) {
            let cfg: any = {};
            try { cfg = typeof pol.configJson === 'string' ? JSON.parse(pol.configJson) : (pol.configJson || {}); } catch {}
            const allowed: string[] = Array.isArray(cfg.allowActions) ? cfg.allowActions : ['pkg_update'];
            if (!allowed.includes('software_remove')) {
              skipped.push({ findingId: fid, reason: 'policy disallows software_remove for kernel-pinned package' });
              try {
                const a: any = await import('../audit/routes.js');
                await a.appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: f.deviceId, afterJson: { cve: String(f.vulnerability?.cveId || ''), pkg, window: 'kernel-pinned-package', reason: 'bulk-create: policy allowActions lacks software_remove' } });
              } catch {}
              continue;
            }
          }
        } catch { /* policy unreadable: proceed (manual bulk is operator-driven) */ }
      }
      const targetVersion = firstFixed(ev?.fixedVersion || f.vulnerability?.fixedVersion || 'latest');
      const cve = String(f.vulnerability?.cveId || '');
      const params = normalizeActionParams(action, { pkg, targetVersion, ...(kernelPinned ? { purge: true } : {}), ...(cve ? { cve } : {}) });
      // Kernel-pinned fan-out: ONE purge task covers every CVE finding on the
      // superseded package (7,659-row class) - dedup at package level too.
      // Package-scope coalescing (fleet scale): one live task per
      // (device, action, package) — 42 same-package CVE findings must not
      // queue 42 identical installs. A live task whose target already covers
      // this finding's required fix absorbs it; one with a LOWER target is
      // upgraded (params re-signed) so a single install fixes every CVE.
      const openDup: any = await prisma.remediationTask.findFirst({ where: { status: { in: [...OPEN_TASK_STATUSES] }, OR: [{ findingId: fid }, { deviceId: f.deviceId, action, targetPkg: pkg }] }, select: { id: true, findingId: true, paramsJson: true, dryRun: true } });
      if (openDup && (openDup.findingId === fid || kernelPinned)) { skipped.push({ findingId: fid, reason: 'task already queued' }); continue; }
      if (openDup && !kernelPinned) {
        let curTarget = '';
        try {
          const cp: any = typeof openDup.paramsJson === 'string' ? JSON.parse(openDup.paramsJson || '{}') : (openDup.paramsJson || {});
          curTarget = String(cp?.targetVersion || '');
        } catch {}
        const need = String(targetVersion || '');
        if (curTarget && need && curTarget !== 'latest' && need !== 'latest') {
          let cmp = 0;
          try { cmp = compareVersions(need, curTarget, dialectForVendor(vendor)); } catch { cmp = 0; }
          if (cmp <= 0) {
            skipped.push({ findingId: fid, reason: `coalesced into ${openDup.id} (same package, queued target ${curTarget} covers ${need})` });
            continue;
          }
          try {
            const cp: any = typeof openDup.paramsJson === 'string' ? JSON.parse(openDup.paramsJson || '{}') : { ...((openDup.paramsJson as any) || {}) };
            const np = { ...cp, targetVersion: need };
            // AG-001: the raised target is re-signed as a canonical envelope, so
            // a queue-coalesced task never ships the superseded short hash.
            // AG-001: the raised target is re-signed as a canonical envelope, so
            // a queue-coalesced task never ships the superseded short hash. The
            // identity comes from the open task row plus this finding's device -
            // the coalesce query only selected the fields the comparison needed.
            // AG-002: the queued task's OWN dryRun is carried over. Coalescing
            // must not promote a simulated task into a real one.
            const raised = await issueTaskCommand({
              task: { id: openDup.id, deviceId: f.deviceId, tenantId: f.tenantId || tenantId, action, dryRun: !!openDup.dryRun },
              params: np,
              persistence: 'delivery',
              // Bookkeeping stamp only: this envelope never reaches a device, so
              // it must not occupy the (task, device, action) delivery slot.
              recordAttempt: false,
            });
            await prisma.remediationTask.update({
              where: { id: openDup.id },
              data: {
                paramsJson: (isSqlite ? JSON.stringify(np) : np) as any,
                // Round-6: this rewrite of paramsJson must restamp the index
                // columns derived from it. The coalesce query keys on
                // `targetPkg`, so a row whose payload is replaced while
                // targetCve/targetPkg keep describing the OLD payload is a
                // drift this exact sweep now reports (and, before it, nothing
                // did: the `...taskIndexFields(params)` spread 27 lines below
                // belongs to a DIFFERENT statement, the `create` in the
                // fall-through branch, so the file-level name-grep was
                // satisfied by it).
                ...taskIndexFields(np),
                payloadHash: raised.payloadHash,
                signature: raised.signature,
              },
            });
            skipped.push({ findingId: fid, reason: `coalesced into ${openDup.id} (queued target raised to ${need})` });
            continue;
          } catch { /* upgrade failed — fall through and create */ }
        }
      }
      const seedHash = hashPayloadShort(params);
      // BE-013: the queued task and its `remediation.created` event are ONE
      // transaction. The route used to emit a single `remediation.bulk_created`
      // SUMMARY after the loop, inside a swallowed `try {}` — so a failure there
      // left N queued patches (each of which an approver can then approve and a
      // dispatcher will push to a host) with no event naming who queued them. The
      // per-task event is what `POST /remediations` already emits, so bulk and
      // single now record the same claim; the summary below stays as the roll-up.
      //
      // WK-008. THE AUTHORITATIVE DEDUP READ MOVED INSIDE THE CREATING TRANSACTION.
      //
      // The `openDup` read above is a cheap filter, and being outside the
      // transaction it was a TOCTOU: two operators pressing Remediate over the
      // same finding both saw no open task and both created one, so the host got
      // two patch attempts and two conflicting verification outcomes for a single
      // finding. `POST /remediations` (the single-create door) already does not
      // have this hole — it runs `createTaskGuarded`, whose check and insert share
      // one transaction, for exactly this reason.
      //
      // THE PREDICATE IS NARROWER THAN THE READ ABOVE, AND THAT IS THE WHOLE
      // SUBTLETY. The outer read matches a package-scope sibling too, but it does
      // not treat that as a refusal: `:1052` either coalesces this finding into the
      // sibling's task or upgrades the sibling's target, and only falls through to
      // a create when neither applies. Re-reading with the OUTER predicate here
      // would therefore refuse exactly the case the coalescing logic just decided
      // is legitimate. So this re-read matches only what `:1051` treats as an
      // absolute skip: an open task for THIS finding, plus — only for the
      // kernel-pinned fan-out, where the purge is deduped per package — an open
      // task for this package.
      //
      // The result is a discriminated union rather than a bare row, for the reason
      // `createTaskGuarded` uses: "did I create it or was I refused" must not be a
      // question a caller can answer wrongly. And the audit returns null on the
      // refusal arm, so a refused create writes no `remediation.created` event for a
      // task that does not exist.
      const outcome = await withDurableWrite<{ created: any } | { duplicate: any }>(
        async (tx: any) => {
          const stillDup: any = await tx.remediationTask.findFirst({
            where: {
              status: { in: [...OPEN_TASK_STATUSES] },
              OR: kernelPinned
                ? [{ findingId: fid }, { deviceId: f.deviceId, action, targetPkg: pkg }]
                : [{ findingId: fid }],
            },
            select: { id: true, findingId: true },
          });
          if (stillDup) return { duplicate: stillDup };
          return {
            created: await tx.remediationTask.create({
              data: {
                tenantId: f.tenantId || tenantId,
                deviceId: f.deviceId,
                findingId: fid,
                action,
                paramsJson: isSqlite ? JSON.stringify(params) : (params as any),
                ...taskIndexFields(params),
                payloadHash: seedHash,
                signature: signCommand(seedHash),
                status: 'pending_approval',
                dryRun: false,
              } as any,
            }),
          };
        },
        (_tx: any, value: any) => {
          if (!value || !value.created) return null;
          return {
            action: 'remediation.created',
            targetType: 'remediation',
            targetId: value.created.id,
            actorId: (req as any).user?.sub || null,
            afterJson: { action, deviceId: f.deviceId, findingId: fid, signed: true, via: 'bulk-create' },
          };
        },
        async () => { throw new VmrError('DB_UNAVAILABLE', 'Database temporarily unavailable - retry the request'); },
        { op: 'remediation:bulk-create' },
      );
      // The refusal is REPORTED, not silent: a bulk create that quietly drops a
      // finding is indistinguishable from one where the finding was ineligible, and
      // the operator has no way to learn the task already exists.
      if (!outcome || !(outcome as any).created) {
        const dupeId = String((outcome as any)?.duplicate?.id || 'unknown');
        skipped.push({ findingId: fid, reason: `task already queued (${dupeId}) - a concurrent request claimed this finding first` });
        continue;
      }
      const task: any = (outcome as any).created;
      // AG-001: stamp the canonical envelope on the freshly queued task. This one
      // is bookkeeping - it is NOT delivered, so it records no attempt (AG-003).
      try {
        const queued = await issueTaskCommand({ task, params, persistence: 'delivery', recordAttempt: false });
        await stampTaskSignature(task.id, queued);
      } catch { /* the queued row keeps its seed stamp; dispatch re-signs */ }
      created.push({ id: task.id, findingId: fid, action, pkg: String(params.pkg || ''), targetVersion, cve, status: 'pending_approval' });
    } catch (e: any) {
      // A BOUNDARY failure is not a per-finding skip. `withDurableWrite` throws
      // when the task could not be committed WITH its event, and recording that
      // as `{reason: 'Database temporarily unavailable'}` under `skipped` would
      // be a fabricated outcome: the operator reads `created: []` and concludes
      // the finding was ineligible, when in fact the store refused the write. It
      // escapes to the route, which answers a retryable 503.
      if (e instanceof VmrError && (e.code === 'DB_UNAVAILABLE' || e.code === 'CONFLICT')) throw e;
      skipped.push({ findingId: fid, reason: String(e?.message || e).slice(0, 120) });
    }
  }
  // The ROLL-UP, not the claim. Every queued task already committed with its own
  // `remediation.created` event above, so a lost summary cannot hide a patch
  // that exists — and the loss is still counted by `appendAudit` into
  // `auditDegradedState()`, which `GET /audit/verify` exposes. Swallowing is
  // therefore correct HERE and only here: the alternative is a 503 that tells an
  // operator to retry a bulk create whose tasks already exist (the retry would
  // report every one of them as "task already queued", i.e. a false zero).
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'remediation.bulk_created', targetType: 'remediation', targetId: 'bulk', actorId: (req as any).user?.sub || null, afterJson: { created: created.length, skipped: skipped.length, createdIds: created.map((c) => c.id).slice(0, 50) } });
  } catch {}
  res.json({ created, skipped });
}));

remediationRouter.post('/breaker/reset', asyncHandler(async (req: any, res) => {
  // Role gate lives here (instead of requireRole middleware) so the 403
  // carries the taxonomy code. Message text matches requireRole exactly.
  if (!(req as any).user) {
    const eb = toErrorBody(new VmrError('AUTH_REQUIRED', 'Unauthorized'));
    return res.status(eb.status).json(eb.body);
  }
  if ((req as any).user?.role !== 'SuperAdmin') {
    const eb = toErrorBody(new VmrError('FORBIDDEN', 'Forbidden: SuperAdmin required'));
    return res.status(eb.status).json(eb.body);
  }
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  const before = getRemediationBreaker().snapshot();
  const actor = req.user?.email || req.user?.sub || 'operator';
  // BE-013: the record is made BEFORE the interlock is released, and a failure
  // to make it durable REFUSES the reset. There is no transaction to put this in
  // — the breaker is a process-local circuit breaker, not a row — so wrapping the
  // reset in `withDurableWrite` would be a ceremonial transaction holding no
  // state. The honest fail-closed shape is the ordering: "who re-enabled
  // auto-remediation after the breaker tripped, and why" must be answerable from
  // the hash chain before the platform is allowed to act on it again. The
  // residual torn state is the SAFE direction: a crash between the append and the
  // reset leaves the breaker tripped, never a silently re-armed platform.
  const a: any = await import('../audit/routes.js');
  await a.appendAudit({ action: 'remediation.breaker_reset', targetType: 'system', targetId: 'auto-remediation', afterJson: { actor, wasTripped: before.tripped, reason: before.reason, detail: before.detail } });
  getRemediationBreaker().reset();
  res.json({ ok: true, breaker: getRemediationBreaker().snapshot() });
}));

remediationRouter.get('/:id', asyncHandler(async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  if (!(await assertTaskInTenant(found.task, req, res))) return;
  res.json({ task: found.task, source: found.where === 'db' ? 'db' : 'fallback' });
}));

/**
 * The FE-002 refusal for the in-memory (DB-down) store. Same code and same
 * shape as the DB-backed guard, so a caller cannot tell which door stopped
 * it - the client contract is one contract.
 */
function memoryDuplicateRefusal(findingId: string, openMem: any): DuplicateRefusal {
  const existingTask = { id: String(openMem.id), status: String(openMem.status), action: String(openMem.action || '') };
  return {
    status: 409,
    body: {
      error: `A remediation task for this finding is already ${existingTask.status} (${existingTask.id}) - approve or cancel it instead of queueing a second one, or two patch attempts will run against the host.`,
      code: DUPLICATE_OPEN_TASK_CODE,
      details: { findingId, existingTask },
    },
  };
}

remediationRouter.post('/', asyncHandler(async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) {
    const eb = toErrorBody(parsed.error);
    // Machine code for the CVE/EOL-as-pkg wiring bug (automation matches on
    // code, not message text).
    if (eb.body.error.includes('[INVALID_PKG]')) {
      return res.status(400).json({ error: eb.body.error.replace(' [INVALID_PKG]', ''), code: 'INVALID_PKG' });
    }
    return res.status(eb.status).json(eb.body);
  }
  const { deviceId, findingId, action, params: rawParams, dryRun } = parsed.data;
  // Tenant guard (round-3 TN2): a task may only target a device of the
  // caller's tenant - scheduling is a write into that host's command queue.
  // The guard's device row also sources the task's tenant stamp below (W2).
  // deviceInTenant is deliberately claim-strict even for SuperAdmin (TN2
  // lock tests pin that contract) - platform-view needs are served by
  // taskTenantAllowed on per-task routes, not here.
  let targetTenantId: string | null = null;
  {
    const { deviceInTenant } = await import('../../lib/tenant.js');
    if (await isDbAvailable()) {
      const devRow = await deviceInTenant(deviceId, req);
      if (!devRow) return res.status(404).json({ error: 'Device not found', code: 'NOT_FOUND' });
      targetTenantId = String((devRow as any)?.tenantId || '') || null;
    }
  }
  // P1 Task 6: a task may only name a finding that EXISTS and belongs to the
  // SAME device (and a compatible tenant). `findingId` used to be an
  // unconstrained scalar, so `POST /remediations { deviceId: A, findingId: <a
  // finding on B> }` was accepted - and every later lifecycle transition then
  // drove the WRONG device's finding (approve -> remediation_approved, result
  // -> failed/in_progress, verify -> verified_fixed, rollback -> open). A
  // 201 here would be a task whose finding cannot be its finding.
  //
  // A blank/whitespace findingId is normalized to NULL ("this task is not about
  // a finding" - proactive offline work, script runs) instead of being written
  // as ''. The column is now a real foreign key, and '' is neither a finding nor
  // an honest "none".
  const boundFindingId: string | null = String(findingId ?? '').trim() || null;
  if (boundFindingId && (await isDbAvailable())) {
    const bound = await assertFindingBoundToTask({ findingId: boundFindingId, deviceId, targetTenantId });
    if (bound.status !== 201) return res.status(bound.status).json(bound.body);
  }
  // Param contract normalization (live E2E 2026-09-14: numeric `port` and
  // `pkg`-vs-`name` naming mismatches were accepted by the API but rejected
  // by the agent at execution time, surfacing as late failed tasks). The
  // agent reads strings; package actions name the target `pkg` or `name`.
  const params = normalizeActionParams(action, rawParams);
  // B5: offline tasks may only reference a bundle THIS server pinned.
  // Shape was checked in superRefine; pin the origin + sha here where req exists.
  if (action === 'offline_pkg_install') {
    const bundleErr = offlineBundleParamsError(params, req);
    if (bundleErr) return res.status(400).json({ error: bundleErr, code: 'VALIDATION' });
    // WK-012: shape-and-origin is not enough - the BYTES have to still be here.
    // This is the create-time half of the resolver-return / GC-delete /
    // later-create sequence: the reference set the GC reads is built from
    // non-terminal `offline_pkg_install` tasks, so between a fallback-resolve and
    // the operator pressing the button there is nothing holding the bundle and
    // `rmSync` can take it. Creating the task anyway produced a task whose agent
    // fetch 404s mid-install. Refusing here names the remedy instead.
    const mirrored = await mirroredBundleOnDisk(params?.sha256);
    if (mirrored.unreadable) {
      // BE-068: a store that could not be listed is not a store without the
      // bundle. Deliberately BEFORE the `!present` arm and deliberately with no
      // audit row: `remediation.offline_bundle_missing` is a durable statement
      // that the bytes are gone, and they may not be. No remedy is offered
      // because there is nothing for the operator to do but wait and retry.
      return res.status(503).json({
        error: `The offline bundle store could not be read, so whether ${String(params?.sha256 || '').slice(0, 12)}... is still mirrored is unknown. This is a retryable server-side condition, not a missing bundle - retry shortly, and do not re-run fallback-resolve on the strength of this response.`,
        code: 'BUNDLE_STORE_UNREADABLE',
        action,
        sha256: String(params?.sha256 || '').toLowerCase(),
      });
    }
    if (!mirrored.present) {
      await audit('remediation.offline_bundle_missing', String(deviceId), {
        action,
        sha256: String(params?.sha256 || '').toLowerCase(),
        deviceId,
        reason: 'bundle bytes are not in the content-addressed store',
      });
      return res.status(409).json({
        error: `The offline bundle ${String(params?.sha256 || '').slice(0, 12)}... is not in this server's mirror any more, so a task pointing at it would fail on the host with PACKAGE_NOT_MIRRORED. Re-run POST /api/v1/remediations/:id/fallback-resolve to pin the bytes again, then create the task.`,
        code: 'BUNDLE_NOT_MIRRORED',
        action,
        sha256: String(params?.sha256 || '').toLowerCase(),
      });
    }
  }
  // Idempotency guard: key+hash(payload) 24h, 409 duplicate
  const idemKey = getIdempotencyKeyFromReq(req);
  if (idemKey) {
    const chk = await checkIdempotency(idemKey, req.body);
    if (chk.duplicate) {
      return res.status(409).json({ error: 'Duplicate idempotent request', code: 'CONFLICT', idempotencyKey: idemKey, payloadHash: chk.payloadHash, composite: chk.composite });
    }
  }
  // AG-001: the create-time stamp is a placeholder. The task is not
  // dispatchable yet (pending_approval), so it can have no nonce ATTEMPT; the
  // wire envelope is signed at dispatch time and re-signed on every retry.
  // It is still a real Ed25519 signature over the canonical envelope body so
  // the stored row is never a short mutable hash.
  let payloadHash = hashPayload(params);
  let signature = signCommand(payloadHash);
  // KB catalog stamping: a patch_install with a cached .msu gets msuUrl +
  // msuSha256 baked into the signed params, so the agent can download and
  // Artifact URLs are handed to the agent and become part of a signed task
  // payload, so they must be the operator-configured origin. Production never
  // derives them from a request; development keeps LAN discovery for labs.
  const artifactOrigin = (): string => {
    const origin = process.env.NODE_ENV === 'production'
      ? resolveBootstrapOrigin(req).origin
      : (configuredPublicUrl() || resolveServerUrl(req));
    return origin.replace(/\/$/, '');
  };

  // `wusa <file> /quiet /norestart` it (bare `wusa /kb:` cannot INSTALL).
  // Fail closed: the agent REQUIRES msuSha256 on the download path, so a
  // catalog entry without a sha256 is never stamped as msuUrl — the task
  // falls back to the legacy install path and records why.
  if (action === 'patch_install' && params?.kb) {
    try {
      const { loadMsuCatalog } = await import('../agent/routes.js');
      const kbNum = String(params.kb).replace(/^kb/i, '').replace(/\D/g, '');
      const entry = loadMsuCatalog()[kbNum];
      if (entry?.file) {
        if (entry.sha256) {
          params.msuUrl = `${artifactOrigin()}/api/v1/agent/msu/${kbNum}`;
          params.msuSha256 = entry.sha256;
        } else {
          params.msuSkipped = 'catalog entry missing sha256';
        }
      }
    } catch { /* catalog unavailable — legacy fallback path still applies */ }
  }
  // Mirrored-package stamping (v2, mirrors the MSU-stamping contract): a
  // pkg_update whose package matches a staged mirror app gets msiUrl +
  // msiSha256 baked into the signed params, so the agent installs the
  // mirrored bytes with msiexec instead of needing winget/choco at all.
  // Unmatched packages keep the legacy manager path (params untouched).
  if (action === 'pkg_update' && params?.pkg) {
    try {
      const { resolveMirroredPackage } = await import('../agent/routes.js');
      // Async since BE-026: the mirror digest is a STREAMED read of the staged
      // installer, not a synchronous whole-file hash, so a create does not
      // block the event loop behind a 50MB+ staged package. A create that
      // cannot digest the mirror keeps the legacy manager path rather than
      // stamping an unpinned msiSha256.
      const hit = await resolveMirroredPackage(String(params.pkg));
      if (hit?.sha256) {
        params.msiUrl = `${artifactOrigin()}/api/v1/agent/packages/${hit.app}`;
        params.msiSha256 = hit.sha256;
      }
    } catch { /* mirror unavailable — legacy fallback path still applies */ }
  }
  // FE-002 fast path: refuse a second task for a finding that already has
  // one open, or a terminal finding, BEFORE any of the work below (KB/mirror
  // stamping, signing, the insert). The authoritative re-check runs inside
  // the transaction at the insert, so a genuinely simultaneous pair cannot
  // both slip through on the strength of this read.
  if (await isDbAvailable()) {
    const refusal = await duplicateTaskRefusal(prisma, findingId);
    if (refusal) return res.status(refusal.status).json(refusal.body);
  }
  // A refusal, surfaced as a value rather than an exception: this block runs
  // inside `withDbWrite`, which converts ANY throw into a retryable 503. An
  // exception-thrown refusal here would be answered as an outage instead of as
  // the decision it is.
  // A holder, not a bare `let`: the assignment happens inside the withDbWrite
  // callbacks, and control-flow narrowing would otherwise decide the
  // variable is provably still `null` at the read below.
  const outcomeState: { refused: DuplicateRefusal | null } = { refused: null };
  // P1 Task 8: the required mutation boundary. This arm used `withDb`, so a
  // primary outage created the task in the in-memory store and answered 201 —
  // a queued patch the platform would never dispatch and would forget on
  // restart, presented to the operator as queued work.
  const data = await withDbWrite(async () => {
    // W2: stamp the TARGET device's tenant, not the platform default. The
    // old findFirst({name:'default'}) attributed tenant-B tasks to the
    // default tenant (invisible to B, visible to default-tenant operators).
    let tenantId = targetTenantId;
    if (!tenantId) {
      try {
        const { currentTenantId } = await import('../../lib/tenant.js');
        tenantId = await currentTenantId(req);
      } catch {}
    }
    if (!tenantId) tenantId = 't_default';
    const isSqlite = isSqliteUrl();
    // FE-002: the guard and the insert are ONE call, in ONE transaction.
    // Read-then-write outside a transaction is exactly how two tabs both saw
    // "no open task"; and the answer is a discriminated union, so a refusal
    // can never be mistaken for a created task.
    //
    // P1 Task 6 owns `boundFindingId`: the finding already proven to belong to
    // THIS device and tenant. The guard therefore keys on the BOUND id, not the
    // raw request value, so the duplicate check and the referential check are
    // looking at the same finding. Deduplicating the raw value while writing the
    // bound one would compare a string the caller sent against a row the server
    // verified - two different things.
    const outcome = await createTaskGuarded(prisma, boundFindingId, (tx) =>
      tx.remediationTask.create({
        data: {
          tenantId,
          deviceId,
          findingId: boundFindingId,
          action,
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          ...taskIndexFields(params),
          payloadHash,
          signature,
          status: 'pending_approval',
          dryRun: !!dryRun,
        } as any,
      })
    );
    if ('refusal' in outcome) { outcomeState.refused = outcome.refusal; return { task: null, source: 'refused' as const }; }
    const task: any = outcome.created;
    // AG-001: re-sign the canonical envelope AFTER enrichment (msu/msi stamping
    // above) and stamp it back, so the stored row already carries the artifact
    // array the agent will verify. The dispatch-time envelope re-signs with a
    // reserved nonce attempt; this one is the queued intent.
    try {
      const createdEnvelope = await issueTaskCommand({ task, params, persistence: 'delivery', recordAttempt: false });
      await stampTaskSignature(task.id, createdEnvelope);
      payloadHash = createdEnvelope.payloadHash;
      signature = createdEnvelope.signature;
      task.payloadHash = payloadHash;
      task.signature = signature;
    } catch (e) {
      warn('remediation create envelope', e, 200);
    }
    const mapped = serializeTask(task);
    dispatch('remediation.created', { task: mapped });
    audit('remediation.created', mapped.id, { action, deviceId, signed: true });
    if (idemKey) await storeIdempotency(idemKey, req.body, { task: mapped, source: 'db' });
    return { task: mapped, source: 'db' };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL). With a configured primary, withDbWrite
    // never reaches this arm.
    (remediationRouter as any).memoryTasks = (remediationRouter as any).memoryTasks || [];
    // FE-002: the same refusal, against the in-memory store. A DB outage is
    // not a licence to queue a second patch attempt for a finding that
    // already has one open in this process. Recorded as a value, never a
    // response: this branch RETURNS to the route, which sends the answer.
    if (findingId) {
      const openMem = ((remediationRouter as any).memoryTasks as any[]).find(
        (t) => t?.findingId === findingId && isOpenTaskStatus(t?.status),
      );
      if (openMem) {
        outcomeState.refused = memoryDuplicateRefusal(String(findingId), openMem);
        return { task: null, source: 'refused' as const };
      }
    }
    const task = {
      id: 't_' + Math.random().toString(36).slice(2,8),
      tenantId: 't_default',
      deviceId, findingId: boundFindingId, action,
      paramsJson: params,
      payloadHash,
      signature,
      status: 'pending_approval' as TaskStatus,
      dryRun: !!dryRun,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    (remediationRouter as any).memoryTasks.push(task);
    // Cap the fallback store (oldest dropped) — bounded memory during DB outage
    capArray((remediationRouter as any).memoryTasks);
    dispatch('remediation.created', { task });
    audit('remediation.created', task.id, { action, deviceId, signed: true });
    if (idemKey) await storeIdempotency(idemKey, req.body, { task, source: 'fallback' });
    return { task, source: 'fallback' };
  });
  // A refusal wins over everything: nothing was created, so there is no task
  // to serialize, no envelope to stamp and no 201 to answer. Silence here is
  // what made two patch attempts look like one success.
  if (outcomeState.refused) return res.status(outcomeState.refused.status).json(outcomeState.refused.body);
  // Advisory finding suggestions (purely informational, never blocks creation).
  let suggestedFindingIds: string[] = [];
  try {
    const pkgHint = String((params as any)?.pkg || (params as any)?.name || '').trim();
    if (['pkg_update','pip_update','npm_update','software_remove','offline_pkg_install'].includes(String(action)) && pkgHint) {
      suggestedFindingIds = await suggestFindingIds(String(deviceId), pkgHint, 5);
    }
  } catch { suggestedFindingIds = []; }
  res.status(201).json({ ...data, suggestedFindingIds });
}));

export interface CandidateDispatchGate {
  ok: boolean;
  code?: 'CANDIDATE_BELOW_TARGET';
  reason?: string;
  message?: string;
  fixPath?: string;
  candidate?: string;
  installed?: string;
  targetVersion?: string;
  observedAt?: string;
  sourceTaskId?: string;
  verdict?: CandidateVerdict;
}

/**
 * Latest same-device/same-package pkg_update fact, bounded to six hours and
 * accepted only while the device's installed identity still matches the fact.
 * The lookup uses the existing (deviceId, action, targetPkg) index; it never
 * scans paramsJson/resultJson. Unknown or unreadable evidence fails open.
 */
export async function checkCandidateAvailable(task: any, now: Date = new Date()): Promise<CandidateDispatchGate> {
  if (String(task?.action || '') !== 'pkg_update' || !task?.deviceId) return { ok: true };
  const params: any = parseJsonField(task.paramsJson) || {};
  const targetPkg = String(params.pkg || params.name || '').trim();
  let targetVersion = candidateTargetVersionFor(params, null, null);
  if (!targetVersion && task.findingId) {
    try {
      if (await isDbAvailable()) {
        const finding: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
        targetVersion = candidateTargetVersionFor(params, parseJsonField(finding?.evidenceJson), finding?.vulnerability);
      }
    } catch { /* no target means the candidate fact cannot block */ }
  }
  if (!targetPkg || !targetVersion || targetVersion === 'latest') return { ok: true };
  try {
    if (!(await isDbAvailable())) return { ok: true };
    let cursor: string | undefined;
    while (true) {
      const batch: any[] = await prisma.remediationTask.findMany({
        where: {
          deviceId: String(task.deviceId), action: 'pkg_update', targetPkg,
          id: { not: String(task.id) }, resultJson: { not: null },
          status: { in: ['success', 'failed', 'verified', 'verified_fixed', 'rolled_back', 'verify_failed'] },
          updatedAt: { gte: new Date(now.getTime() - CANDIDATE_FACT_TTL_MS) },
        },
        orderBy: { updatedAt: 'desc' },
        take: 100,
        ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
        select: { id: true, resultJson: true, updatedAt: true, dryRun: true },
      });
      if (!batch.length) return { ok: true };
      for (const prior of batch) {
        const result: any = parseJsonField(prior.resultJson) || {};
        if (!result.pkgPreflight || typeof result.pkgPreflight !== 'object' || Array.isArray(result.pkgPreflight)) continue;
        // A newer unauthenticated/no-fact/dry-run result must not mask an older
        // genuine block. Skip it and keep looking within the TTL window.
        if (prior.dryRun === true) continue;
        const receiptAuthenticated = await hasAuthenticatedCandidateFact({ id: prior.id, deviceId: task.deviceId, dryRun: prior.dryRun }, result);
        if (!receiptAuthenticated) continue;
        const software: any = await pickSoftwareRow(String(task.deviceId), targetPkg);
        if (!software || !String(software.version || '').trim()) return { ok: true };
        // Repository repair cannot produce a new pkg_update fact while this gate
        // blocks the update. A completed inventory scan is the operator's refresh
        // signal: once the device has reported inventory after the fact was
        // observed, retire the fact rather than waiting for the six-hour TTL. A
        // heartbeat only proves contact and must not clear repository evidence.
        const latestInventory: any = await prisma.scan.findFirst({
          where: { deviceId: String(task.deviceId), status: 'completed', finishedAt: { not: null } },
          orderBy: { finishedAt: 'desc' },
          select: { finishedAt: true },
        });
        const factObservedMs = Date.parse(String(result.pkgPreflight.observedAt || prior.updatedAt));
        if (latestInventory?.finishedAt && Number.isFinite(factObservedMs) && new Date(latestInventory.finishedAt).getTime() > factObservedMs) {
          return { ok: true, verdict: { blocks: false, reason: 'inventory-newer-than-fact', observedAt: String(result.pkgPreflight.observedAt || prior.updatedAt) } };
        }
        const verdict = candidateVerdict({
          pkgPreflight: result.pkgPreflight,
          targetVersion,
          targetPkg,
          installedVersion: software?.version,
          rebootRequired: Number(result.exitCode) === 3010 || result.rebootRequired === true,
          now,
        });
        if (!verdict.blocks) return { ok: true, verdict };
        const fixPath = `Refresh the host's apt metadata (apt-get update) or configure a repository that offers ${targetVersion} or newer, then run an inventory scan and re-dispatch.`;
        return {
          ok: false, code: 'CANDIDATE_BELOW_TARGET', reason: 'candidate-below-target',
          message: `The host's configured apt candidate ${verdict.candidate} is below the required ${targetVersion}, and that candidate is already installed. Refusing a dispatch that cannot fix the finding.`,
          fixPath,
          candidate: verdict.candidate,
          installed: verdict.installed,
          targetVersion,
          observedAt: verdict.observedAt,
          sourceTaskId: String(prior.id),
          verdict,
        };
      }
      cursor = String(batch[batch.length - 1].id);
    }
  } catch {
    return { ok: true };
  }
}

// F1 pre-approval readiness preview: run the schedule-time gates dry-run so
// approvers see dispatch blockers BEFORE approval (live E2E: two humans
// approved a doomed KB + a manager-less pkg_update that could only fail at
// schedule). Advisory only — NEVER blocks approval (host state, mirror
// contents, and policies may all change before dispatch). Fail-soft: any
// preview error yields nulls, never a 500. Pure-ish helper, exported for tests.
export async function previewDispatchGates(task: any): Promise<{
  kb: { ok: boolean; reason?: string } | null;
  managers: { ok: boolean; reason?: string } | null;
  candidate: { ok: boolean; reason?: string; message?: string; fixPath?: string } | null;
}> {
  const out: {
    kb: { ok: boolean; reason?: string } | null;
    managers: { ok: boolean; reason?: string } | null;
    candidate: { ok: boolean; reason?: string; message?: string; fixPath?: string } | null;
  } = { kb: null, managers: null, candidate: null };
  try {
    const params: any = parseJsonField((task as any)?.paramsJson) || {};
    if ((task as any)?.action === 'patch_install' && params?.kb) {
      try {
        const gate = await checkKbInstallable(task);
        out.kb = gate.ok ? { ok: true } : { ok: false, reason: String((gate as any).reason || (gate as any).message || 'kb gate would block') };
      } catch { out.kb = null; }
    }
    if (['pkg_update', 'pip_update', 'npm_update', 'software_remove', 'offline_pkg_install'].includes(String((task as any)?.action || ''))) {
      try {
        const gate = await checkPkgManagerCapable(task);
        out.managers = gate.ok ? { ok: true } : { ok: false, reason: String((gate as any).message || 'manager gate would block') };
      } catch { out.managers = null; }
    }
    if ((task as any)?.action === 'pkg_update') {
      try {
        const gate = await checkCandidateAvailable(task);
        if (!gate.ok) out.candidate = { ok: false, reason: gate.reason, message: gate.message, fixPath: gate.fixPath };
        else if (gate.verdict) out.candidate = { ok: true, reason: gate.verdict.reason };
      } catch { out.candidate = null; }
    }
  } catch { /* advisory only */ }
  return out;
}

export async function approveTaskById(id: string, user: any, body: any, headers: any = {}) {  // Shared approve core: identical rules for the single route and bulk ops.
  // L1: per-task approve mutex (single-process). The approvals array lives in
  // a JSON column with no portable atomic compare (sqlite TEXT vs pg Json),
  // so the whole read-modify-write-verify below is serialized per task id:
  // concurrent approvers queue here and each sees the previous writer's
  // state, making the union convergent (a verify-only check still loses when
  // two writers fully serialize back-to-back). The merge loop inside heals
  // residual cross-process interleaves; honest 409 covers the rest.
  // No deadlock: the core never re-enters itself, the lock always releases
  // (try/finally), and distinct tasks proceed in parallel. The check-and-set
  // is synchronous (no await between has() and set()), so it is atomic.
  return withApproveLock(id, () => approveTaskByIdInner(id, user, body, headers));
}

const approveLocks = new Map<string, Promise<void>>();
async function withApproveLock<T>(id: string, fn: () => Promise<T>): Promise<T> {
  while (approveLocks.has(id)) {
    try { await approveLocks.get(id); } catch {}
  }
  let release!: () => void;
  const mine = new Promise<void>((res) => { release = res; });
  approveLocks.set(id, mine);
  try {
    return await fn();
  } finally {
    if (approveLocks.get(id) === mine) approveLocks.delete(id);
    release();
  }
}

async function approveTaskByIdInner(id: string, user: any, body: any, headers: any = {}) {
  // Throws VmrError with the same codes the single route returns.
  const req = { params: { id }, body: body ?? {}, headers, user } as any;
  const bodyErr = validateBody(req.body, { strings: ['approverId', 'actorId', 'reason'], numbers: ['riskScore', 'risk'], booleans: ['kev'], objects: ['finding', 'vulnerability', '_finding'] });
  if (bodyErr) throw new VmrError('VALIDATION', bodyErr);
  const found = await loadTask(req.params.id);
  if (!found) throw new VmrError('NOT_FOUND', 'Not found');
  const { task, where } = found;
  await assertTaskTenantForUser(task, user);
  if (task.status !== 'pending_approval') throw new VmrError('CONFLICT', `Cannot approve from ${task.status}`);
  // Actor extraction: the approver is ALWAYS the authenticated JWT identity.
  // Explicit body/header echoes (approverId/actorId/X-Actor-Id/X-User-Id) are
  // accepted only when they match that identity (dashboard compat); anything
  // else is rejected so one session cannot mint approvals as another human and
  // stuff the KEV two-approval quorum. Anonymous callers get 401 — never a
  // generated id (audit traceability). Separation of duties: RemediationTask has
  // no creator/actor column in either prisma schema, so creator!==approver cannot
  // be checked; instead the quorum requires distinct authenticated identities —
  // re-approving as the same actor is an idempotent no-op (duplicate:true) that
  // never advances the quorum. Residual gap: the task creator is not recorded, so
  // a creator CAN supply the first approval; closing that needs a schema-owned
  // createdBy column (no migrations in this change).
  const jwtActorRaw = user?.id || user?.sub || user?.email;
  const jwtActor = typeof jwtActorRaw === 'string' && jwtActorRaw.trim() ? jwtActorRaw.trim() : '';
  if (!jwtActor) throw new VmrError('AUTH_REQUIRED', 'Authentication required to approve');
  const claimedRaw = req.body?.approverId || req.body?.actorId || req.headers['x-actor-id'] || req.headers['x-user-id'];
  const claimed = typeof claimedRaw === 'string' && claimedRaw.trim() ? claimedRaw.trim() : '';
  if (claimed && claimed !== jwtActor) {
    throw new VmrError('CONFLICT', 'approverId must match the authenticated user — a second human must approve with their own credentials');
  }
  const approverId = jwtActor;

  // Resolve requiresTwoApprovals policy: auto_remediate.configJson.kevRequiresTwoApprovals
  // plus criticalAssetsRequireTwoApprovals (secure default ON): tier-4 assets
  // always need two distinct humans, KEV or not.
  let policyConfig: any = { kevRequiresTwoApprovals: false, criticalAssetsRequireTwoApprovals: true, riskThreshold: 90 };
  let findingForCheck: any = null;
  // Try DB load for policy + finding
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      // R6-4: KEV governance reads the TARGET device's tenant policy (override).
      const dv: any = await prisma.device.findUnique({ where: { id: task.deviceId }, select: { tenantId: true } });
      const pols: any[] = await policiesScoped('auto_remediate', dv?.tenantId ?? null);
      // Prefer an explicitly-KEV-governance policy (kevRequiresTwoApprovals), else the first enabled one
      const parsedPols = pols.map((p: any) => ({ ...p, configJson: parseJsonField(p.configJson) }));
      const auto = parsedPols.find((p: any) => p.configJson?.kevRequiresTwoApprovals === true) || parsedPols[0];
      if (auto?.configJson) {
        policyConfig.kevRequiresTwoApprovals = !!auto.configJson.kevRequiresTwoApprovals;
        policyConfig.criticalAssetsRequireTwoApprovals = auto.configJson.criticalAssetsRequireTwoApprovals !== false;
        policyConfig.riskThreshold = auto.configJson.riskThreshold ?? auto.configJson.risk_threshold ?? 90;
        policyConfig.requireApproval = auto.configJson.requireApproval ?? true;
      }
    } catch {}
    try {
      const ks: any = await prisma.platformSetting.findUnique({ where: { key: 'kev_two_approvals' } });
      if (ks) policyConfig.kevRequiresTwoApprovals = ks.value !== 'false';
    } catch {}
    if (task.findingId) {
      try {
        const f: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
        if (f) {
          findingForCheck = { vulnerability: { kev: !!f.vulnerability?.kev }, riskScore: f.riskScore ?? 0 };
          // Wire the host's asset criticality through so the critical-asset
          // two-human gate (approval.ts) can evaluate tier-4 hosts.
          try {
            const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId }, select: { criticality: true } });
            if (dev && typeof dev.criticality === 'number') {
              findingForCheck.assetCriticality = dev.criticality;
              findingForCheck.device = { criticality: dev.criticality };
            }
          } catch {}
        }
      } catch {}
    }
  } else {
    try {
      const pm: any = await import('../policy/routes.js');
      const auto = (pm.policies || []).find((p:any)=> p.type==='auto_remediate' && p.enabled);
      if (auto?.configJson) {
        policyConfig.kevRequiresTwoApprovals = !!auto.configJson.kevRequiresTwoApprovals;
        policyConfig.riskThreshold = auto.configJson.riskThreshold ?? 90;
      }
    } catch {}
  }
  // Fallbacks for test/memory: use body finding hint or task payload hint
  if (!findingForCheck) {
    const hint = req.body.finding || req.body._finding || task.paramsJson?.finding || null;
    if (hint) findingForCheck = hint;
    else if (task.findingId) {
      // No DB finding -> infer from params? If task was created with KEV hint, try to locate in memory findings via prisma fallback? For test, allow override via body.vuln
      findingForCheck = { vulnerability: { kev: !!req.body.kev }, riskScore: req.body.riskScore ?? 0 };
      // If custom header for test
      if (req.body.risk !== undefined) findingForCheck.riskScore = Number(req.body.risk);
    } else {
      // generic fallback: treat as not KEV unless body says so
      findingForCheck = { vulnerability: { kev: !!req.body.kev }, riskScore: req.body.riskScore ?? req.body.risk ?? 0 };
      // also support direct vulnerability field
      if (req.body.vulnerability) findingForCheck = { vulnerability: req.body.vulnerability, riskScore: req.body.riskScore ?? 0 };
    }
    // If still no finding, try unit-test direct inference: use task's resultJson finding simulation via findingId lookup failure -> use default not-Kev
    // For approval.test that calls evaluateApproval pure, we still need route behavior: second approval test will pass via pure function, route not needed.
    // Ensure route doesn't crash when finding missing: default to single approval.
  }
  // L1: optimistic-merge approve (bounded). Two approvers racing the KEV /
  // critical-asset two-human quorum could both read the same approvals array
  // and last-write-wins, silently dropping the first approval so the quorum
  // never reaches 2. Union is convergent: re-read, merge, rewrite, then
  // verify our approval landed; a concurrent approver's overwrite just
  // triggers one more merge pass. After N passes without landing, fail
  // honestly with 409 instead of pretending the quorum advanced. The
  // conditional write additionally refuses to overwrite a task that left
  // pending_approval under us (reject/delete mover wins; re-read throws).
  // Runs AFTER policy/finding resolution above (evaluateApproval needs them).
  const APPROVE_MERGE_ATTEMPTS = 3;
  let evaluated: any = null;
  let existingApprovals: string[] = [];
  let newStatus = 'pending_approval';
  let updated: any = null;
  for (let attempt = 0; attempt < APPROVE_MERGE_ATTEMPTS && !updated; attempt++) {
    const fresh = await loadTask(req.params.id);
    if (!fresh) throw new VmrError('NOT_FOUND', 'Not found');
    if (fresh.task.status !== 'pending_approval') throw new VmrError('CONFLICT', `Cannot approve from ${fresh.task.status}`);
    // Load existing approvals from resultJson.approvals (String guard)
    const freshResult: any = parseJsonField(fresh.task.resultJson) || {};
    let freshApprovals: string[] = Array.isArray(freshResult.approvals) ? [...freshResult.approvals] : [];
    // legacy single approvalId compat
    if (!freshApprovals.length && fresh.task.approvalId) freshApprovals = [String(fresh.task.approvalId)];

    // Idempotent duplicate approver check: if already approved by this actor, return current state.
    // This doubles as quorum protection — the same identity can never count twice toward two approvals.
    if (freshApprovals.includes(approverId)) {
      // still audit for traceability but not duplicate count?
      audit('remediation.approved_duplicate', task.id, { approverId, approvals: freshApprovals }, { status: task.status });
      return ({ task: fresh.task, approvals: freshApprovals, message: 'Already approved by this actor', duplicate: true, gatePreview: await previewDispatchGates(fresh.task) });
    }

    existingApprovals = freshApprovals;
    evaluated = evaluateApproval({ approvals: freshApprovals, status: fresh.task.status, finding: findingForCheck || { vulnerability:{kev:false}, riskScore:0 }, policyConfig, approverId });
    const newResult = { ...freshResult, approvals: evaluated.approvals, lastApprover: approverId, requiresTwo: evaluated.needsTwo };
    newStatus = evaluated.newStatus;
    if (where === 'db' && await isDbAvailable()) {
      try {
        const isSqlite = isSqliteUrl();
        const r = await prisma.remediationTask.updateMany({
          where: { id: task.id, status: 'pending_approval' },
          data: {
            resultJson: (isSqlite ? JSON.stringify(newResult) : newResult) as any,
            status: newStatus,
            approvalId: evaluated.approvals[0] || approverId,
            updatedAt: new Date(),
          },
        });
        if (r.count !== 1) continue; // state moved under us — re-read loop throws CONFLICT honestly
      } catch { continue; }
    } else {
      await updateTask(task.id, where, { resultJson: newResult, status: newStatus, approvalId: evaluated.approvals[0] || approverId });
    }
    // Verify our approval survived (a concurrent approver may have
    // overwritten between our write and now — the next pass re-merges).
    const verify = await loadTask(req.params.id);
    const verifyResult: any = parseJsonField(verify?.task?.resultJson) || {};
    const verifyApprovals: string[] = Array.isArray(verifyResult.approvals) ? verifyResult.approvals : [];
    if (verify && verifyApprovals.includes(approverId)) {
      // Our approval is recorded — take the current row as truth whether it
      // is still pending (quorum open) or already moved on (quorum met).
      updated = verify.task;
      newStatus = String(verify.task.status);
    }
  }
  if (!updated) throw new VmrError('CONFLICT', 'Approval race: could not record approval after retries — refresh and approve again');
  // (finding/policy resolution above feeds the merge loop below.)
  // Approval complete (status moved out of pending_approval) -> finding shows
  // remediation_approved; re-approval of a pending task leaves it untouched.
  if (String(newStatus) === 'scheduled') await promoteLinkedFinding(task, 'remediation_approved', ['open', 'triaged', 'failed']);
  // Audit each approval (hash-chain)
  const actorForAudit = approverId;
  await audit('remediation.approved', task.id, { approverId: actorForAudit, approvals: evaluated.approvals, requiresTwo: evaluated.needsTwo, newStatus }, { status: 'pending_approval', approvals: existingApprovals });
  dispatch('remediation.approved', { task: updated, approverId: actorForAudit, approvals: evaluated.approvals });
  const reasonLabel = (evaluated as any).reason === 'critical-asset' ? 'critical asset' : 'KEV';
  const msg = evaluated.needsTwo && newStatus === 'pending_approval'
    ? `Approved by ${approverId} (1/2) — awaiting second approval for ${reasonLabel}`
    : 'Approved — waits for maintenance window dispatch or immediate';
  return ({ task: updated, approvals: evaluated.approvals, message: msg, requiresTwo: evaluated.needsTwo, reason: (evaluated as any).reason || null, gatePreview: await previewDispatchGates(task) });
}

remediationRouter.post('/:id/approve', asyncHandler(async (req, res) => {
  try {
    res.json(await approveTaskById(req.params.id, (req as any).user, req.body, req.headers));
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
}));

// A scheduled task that was never dispatched (no windowId, no dispatchedAt,
// no result) never left the queue — rejecting/deleting it is safe. Once the
// scheduler has dispatched it (windowId set, dispatchedAt/awxJobId/exitCode
// in resultJson), the agent may already hold the command: reject/delete must
// refuse with 409 so operators use rollback instead of yanking a live task.
// Finding lifecycle granularity (production readiness 2026-09-15): the task
// state machine drives the linked finding's status so operators see
// remediation_approved -> in_progress without opening the task. The `from`
// list makes each transition explicit - operator terminal decisions
// (dismissed / false_positive / risk_accepted) are never in any `from` list.
/**
 * P1 Task 6: the ONE binding check between a remediation task and a finding.
 *
 * A task names exactly two identities - the host it runs on and the finding it
 * remediates - and they must be the SAME identity. The `findingId` column is
 * only a foreign key (the finding must exist); "same device as this task" and
 * "same tenant as that device" are server-side invariants, because no column
 * can express them. Three failures are refused here, all before any insert:
 *
 *  1. the finding does not exist            -> 404 (never a task pointing nowhere)
 *  2. the finding is on ANOTHER device      -> 400 (a real cross-device binding
 *     would make the whole task lifecycle drive a different host's queue)
 *  3. the finding's tenant is not the target device's tenant -> 400. This is a
 *     drifted/legacy row (finding.tenantId disagrees with finding.deviceId's
 *     tenant); accepting it would attribute the remediation to a tenant that
 *     does not own the host.
 *
 * Answering 404 (not 403) for a foreign finding keeps the "do not disclose
 * cross-tenant existence" rule that every other guard in this file keeps.
 * A task with no `findingId` at all is legitimate (proactive/offline work) and
 * is deliberately not checked.
 */
export async function assertFindingBoundToTask(
  input: { findingId: string; deviceId: string; targetTenantId?: string | null },
): Promise<{ status: number; body?: any }> {
  const finding: any = await prisma.finding.findUnique({
    where: { id: input.findingId },
    select: { id: true, deviceId: true, tenantId: true },
  });
  if (!finding) {
    return { status: 404, body: { error: 'Finding not found', code: 'NOT_FOUND' } };
  }
  if (String(finding.deviceId) !== String(input.deviceId)) {
    return {
      status: 400,
      body: {
        error: 'findingId belongs to a different device than deviceId - a task remediates one host and one of its findings',
        code: 'FINDING_DEVICE_MISMATCH',
      },
    };
  }
  const expectedTenant = String(input.targetTenantId || '');
  if (expectedTenant && String(finding.tenantId) !== expectedTenant) {
    return {
      status: 400,
      body: {
        error: 'findingId is not owned by the target device\'s tenant - the finding row and its device disagree',
        code: 'FINDING_TENANT_MISMATCH',
      },
    };
  }
  return { status: 201 };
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

export function wasNeverDispatched(task: any): boolean {
  if (!task) return false;
  if ((task as any).windowId) return false;
  let rj: any = null;
  try {
    const raw = (task as any).resultJson;
    rj = typeof raw === 'string' ? JSON.parse(raw) : raw;
  } catch { rj = null; }
  if (!rj || (typeof rj === 'object' && Object.keys(rj).length === 0)) return true;
  if (typeof rj !== 'object' || rj === null) return true;
  if ((rj as any).dispatchedAt || (rj as any).awxJobId || (rj as any).awxUrl) return false;
  if ((rj as any).exitCode !== undefined || (rj as any).stdout !== undefined) return false;
  if ((rj as any).timeout || (rj as any).receivedAt) return false;
  return true;
}

/**
 * BE-015: the shared task-transition compare-and-set.
 *
 * The eligibility checks in this file are READS. `cancelTaskById` and
 * `dispatchTaskCore` already turn their read into a conditional write; reject
 * and delete did not, and neither did retry. So a dispatcher, an agent result,
 * a timeout sweeper, or a second backend process could move the row between
 * the read and the write and the write would land anyway - rejecting or
 * deleting a task an agent was already holding a command for.
 *
 * What the predicate can name is the whole design. MEASURED 2026-09-28 on the
 * provisioned SQLite database, and this is why the row says "no portable
 * version/updatedAt predicate":
 *
 *   - `status` is a String column and compares EXACTLY. It is the arbiter.
 *   - `updatedAt` equality DOES discriminate (a deliberately wrong value
 *     matches 0 rows, not 1), so it is a real predicate - but Prisma's
 *     `@updatedAt` writes `now()`, and a write issued in the SAME millisecond
 *     as the previous one stores the same integer. A claim whose "new" value
 *     can equal its "old" value does not fail when it should; the first
 *     measurement of exactly that sequence read `1, 1` and a rerun read
 *     `1, 0`. `nextVersionStamp` exists so no claim can ever be a no-op.
 *
 * The claim is `where: { id, status: <the status this request just validated
 * and was about to act on> }`, so ANY writer that moved the row - whatever it
 * moved it to - wins and this one is refused. A count of zero is never treated
 * as success: it re-reads and answers an honest CONFLICT naming where the task
 * actually is.
 */
export function nextVersionStamp(prev: unknown): Date {
  const prevMs = prev instanceof Date ? prev.getTime() : new Date(String(prev ?? '')).getTime();
  const base = Number.isFinite(prevMs) ? prevMs : 0;
  return new Date(Math.max(Date.now(), base + 1));
}

/** BE-015: conditional status transition; returns null when the row moved. */
async function casTaskStatus(
  id: string,
  expectedStatus: string,
  data: Record<string, any>,
): Promise<{ won: boolean; task: any | null }> {
  const isSqlite = isSqliteUrl();
  const r = await prisma.remediationTask.updateMany({
    where: { id, status: expectedStatus },
    data: { ...data, resultJson: (data.resultJson && isSqlite) ? JSON.stringify(data.resultJson) : data.resultJson, updatedAt: new Date() } as any,
  });
  if (r.count !== 1) return { won: false, task: null };
  const t = await prisma.remediationTask.findUnique({ where: { id } });
  return { won: true, task: t ? serializeTask(t) : null };
}

/** BE-015: the honest answer for a transition that lost its race. */
async function casLostRace(id: string, from: string, verb: string): Promise<VmrError> {
  const now = await loadTask(id);
  const st = now ? String((now.task as any)?.status) : 'missing';
  return new VmrError(
    'CONFLICT',
    `Cannot ${verb} from ${st} - the task left ${from} before the change was recorded (a dispatcher, an agent result, or another operator won); re-read the task and decide again`,
  );
}

// Reject a pending remediation task (Operator+ via the global WRITE_ROLES gate).
// Terminal state: a rejected task cannot be approved, scheduled, or re-rejected —
// create a fresh task instead. The reason is mandatory (≥5 chars, mirrors the
// dismissed-finding bar) and lands in resultJson + the hash-chained audit.
// Scheduled tasks are rejectable ONLY when never dispatched (see above).
export async function rejectTaskById(id: string, user: any, body: any) {
  // Shared reject core: identical rules for the single route and bulk ops.
  // Throws VmrError with the same codes the single route returns.
  const req = { params: { id }, body: body ?? {}, headers: {}, user } as any;
  const bodyErr = validateBody(req.body, { strings: ['reason', 'actorId'] });
  if (bodyErr) throw new VmrError('VALIDATION', bodyErr);
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
  if (reason.length < 5) throw new VmrError('VALIDATION', 'reason must be at least 5 characters');
  const found = await loadTask(req.params.id);
  if (!found) throw new VmrError('NOT_FOUND', 'Not found');
  const { task, where } = found;
  await assertTaskTenantForUser(task, user);
  const canReject = task.status === 'pending_approval' || (task.status === 'scheduled' && wasNeverDispatched(task));
  if (!canReject) throw new VmrError('CONFLICT', `Cannot reject from ${task.status}`);
  // Actor is always the authenticated JWT identity (same rule as approve).
  const jwtActorRaw = user?.id || user?.sub || user?.email;
  const jwtActor = typeof jwtActorRaw === 'string' && jwtActorRaw.trim() ? jwtActorRaw.trim() : '';
  if (!jwtActor) throw new VmrError('AUTH_REQUIRED', 'Authentication required to reject');
  const curResult: any = parseJsonField(task.resultJson) || {};
  const newResult = { ...curResult, rejected: true, rejectedBy: jwtActor, rejectedReason: reason, rejectedAt: new Date().toISOString() };
  // BE-015: name the status this request validated. The old unconditional
  // `updateTask(id, 'db', …)` wrote by primary key, so a task the dispatcher
  // had already claimed in the window between the read above and this write was
  // still marked rejected - an operator-visible terminal state for a command
  // the agent was about to run.
  let updated: any = null;
  if (where === 'db' && await isDbAvailable()) {
    const cas = await casTaskStatus(task.id, String(task.status), { status: 'rejected' as TaskStatus, resultJson: newResult });
    if (!cas.won) throw await casLostRace(task.id, String(task.status), 'reject');
    updated = cas.task;
  } else {
    updated = await updateTask(task.id, where, { status: 'rejected' as TaskStatus, resultJson: newResult });
  }
  if (!updated) throw await casLostRace(task.id, String(task.status), 'reject');
  // BE-015: the audit is a `void` helper, so the winning transition is now
  // named in the ledger with the status it actually came FROM. The old
  // `beforeJson` was the read's status, which is only honest if the CAS won —
  // and the CAS did not exist, so it was recorded over a task that had already
  // moved. `rejectedFrom` is the value the predicate named, not a re-read.
  // Rejection before dispatch releases the finding back to the open queue.
  await promoteLinkedFinding(task, 'open', ['remediation_approved']);
  await audit('remediation.rejected', task.id, { rejectedBy: jwtActor, reason }, { status: task.status });
  dispatch('remediation.rejected', { task: updated, rejectedBy: jwtActor, reason });
  return ({ task: updated, message: `Rejected by ${jwtActor} — task is closed; create a new task if needed later` });
}

remediationRouter.post('/:id/reject', asyncHandler(async (req, res) => {
  try {
    res.json(await rejectTaskById(req.params.id, (req as any).user, req.body));
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
}));

// Cancel a live remediation task (Operator+ via the global WRITE_ROLES gate).
// Stops a queued task from ever reaching the agent (the heartbeat pull only
// delivers scheduled/dispatched rows) and suppresses a late agent result.
// HONEST LIMIT (no agent abort primitive): work already executing on the host
// runs to completion — cancel records operator intent, demotes the finding
// back to open (never failed: this was a decision, not a host failure), and
// a late result is kept for forensics but can no longer flip the task.
// Allowed from scheduled/dispatched/executing only, via a conditional write
// so cancel vs agent-result vs timeout-sweeper has exactly one winner.
// pending_approval uses reject; terminal states use rollback/retry/verify.
export async function cancelTaskById(id: string, user: any, body: any) {
  const req = { params: { id }, body: body ?? {}, headers: {}, user } as any;
  // Operator+ (same bar as bulk/fallback-resolve): WRITE_ROLES alone would let
  // an Analyst cancel live remediation through the API even though the console
  // hides the button from them.
  if (bulkRoleOrder((user as any)?.role || null) < 3) {
    throw new VmrError('FORBIDDEN', 'Forbidden: Operator+ required to cancel');
  }
  const bodyErr = validateBody(req.body, { strings: ['reason', 'actorId'] });
  if (bodyErr) throw new VmrError('VALIDATION', bodyErr);
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
  if (reason.length < 5) throw new VmrError('VALIDATION', 'reason must be at least 5 characters');
  const found = await loadTask(req.params.id);
  if (!found) throw new VmrError('NOT_FOUND', 'Not found');
  const { task, where } = found;
  await assertTaskTenantForUser(task, user);
  // Actor is always the authenticated JWT identity (same rule as approve/reject).
  const jwtActorRaw = user?.id || user?.sub || user?.email;
  const jwtActor = typeof jwtActorRaw === 'string' && jwtActorRaw.trim() ? jwtActorRaw.trim() : '';
  if (!jwtActor) throw new VmrError('AUTH_REQUIRED', 'Authentication required to cancel');
  const CANCELLABLE = ['scheduled', 'dispatched', 'executing'];
  const awxMarker = task.awxJobId || (parseJsonField(task.resultJson) || {})?.awxJobId;
  const stamp = { cancelled: true, cancelledBy: jwtActor, cancelledReason: reason, cancelledAt: new Date().toISOString(), ...(awxMarker ? { awxNote: 'server-marked only: AWX-dispatched work is not recalled (no AWX job-cancel call in v1)' } : {}) };
  let updated: any = null;
  if (where === 'db' && await isDbAvailable()) {
    try {
      const curResult: any = parseJsonField(task.resultJson) || {};
      const isSqlite = isSqliteUrl();
      const r = await prisma.remediationTask.updateMany({
        where: { id: task.id, status: { in: CANCELLABLE } },
        data: { status: 'cancelled' as TaskStatus, resultJson: (isSqlite ? JSON.stringify({ ...curResult, ...stamp }) : { ...curResult, ...stamp }) as any, updatedAt: new Date() },
      });
      if (r.count === 1) updated = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then(t => t && serializeTask(t));
    } catch {}
  } else {
    const mem: any[] = (remediationRouter as any).memoryTasks || [];
    const m = mem.find((x: any) => x.id === task.id);
    if (m && CANCELLABLE.includes(String(m.status))) {
      m.status = 'cancelled';
      m.resultJson = { ...(typeof m.resultJson === 'object' && m.resultJson ? m.resultJson : {}), ...stamp };
      m.updatedAt = new Date().toISOString();
      updated = m;
    }
  }
  if (!updated) {
    // Lost the race: re-read for an honest answer (agent result, sweeper, or
    // a prior cancel already moved it).
    const now = await loadTask(req.params.id);
    const st = now ? String((now.task as any)?.status) : 'missing';
    throw new VmrError('CONFLICT', `Cannot cancel from ${st} — task already left the live queue; use rollback/retry/verify instead`);
  }
  // A cancelled stop is operator intent, not host failure: the finding goes
  // back to the open queue (never failed), and the breaker never sees it.
  await promoteLinkedFinding(task, 'open', ['remediation_approved', 'in_progress']);
  await audit('remediation.cancelled', task.id, { cancelledBy: jwtActor, reason, from: task.status }, { status: task.status });
  dispatch('remediation.cancelled', { task: updated, cancelledBy: jwtActor, reason });
  return ({ task: updated, message: `Cancelled by ${jwtActor} — queued work will not start; work already on the host runs out (no remote abort). Create a new task if needed later` });
}

remediationRouter.post('/:id/cancel', asyncHandler(async (req, res) => {
  try {
    res.json(await cancelTaskById(req.params.id, (req as any).user, req.body));
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
}));

// Terminal states a task may be deleted from. Live items (dispatched,
// executing) and success (awaiting verify) must go through the flow, never
// the bin. A scheduled task that was never dispatched (see wasNeverDispatched)
// never left the queue and is deletable; once dispatched it refuses like the
// other live states.
const DELETABLE_TASK_STATUSES = ['pending_approval', 'rejected', 'verified', 'failed', 'rolled_back', 'verify_failed', 'cancelled'];

export async function deleteTaskById(id: string, actor: string, user: any) {
  // Default-deny (round-8 finding 3): the caller identity is REQUIRED — the
  // old optional `user?` silently skipped the tenant guard when absent.
  if (!user) throw new VmrError('AUTH_REQUIRED', 'Authentication required to delete');
  const found = await loadTask(id);
  if (!found) throw new VmrError('NOT_FOUND', 'Not found');
  const { task, where } = found;
  await assertTaskTenantForUser(task, user);
  const deletable = DELETABLE_TASK_STATUSES.includes(task.status) || (task.status === 'scheduled' && wasNeverDispatched(task));
  if (!deletable) {
    throw new VmrError('CONFLICT', `Cannot delete ${task.status} task - only ${DELETABLE_TASK_STATUSES.join(', ')}`);
  }
  if (where === 'db') {
    // BE-015: `delete({ where: { id } })` deletes by PRIMARY KEY, so the
    // `deletable` check above was advisory. A task that left the deletable set
    // between the read and this statement - a scheduler dispatching it, an
    // agent result landing - was destroyed anyway: a dispatched command with a
    // live agent holding it, and no row recording that it was ever queued.
    // `deleteMany` takes the same status predicate the check used, and its
    // count is the arbiter.
    const r = await prisma.remediationTask.deleteMany({ where: { id, status: String(task.status) } });
    if (r.count !== 1) throw await casLostRace(id, String(task.status), 'delete');
  } else {
    const mem: any[] = (remediationRouter as any).memoryTasks || [];
    const i = mem.findIndex((x: any) => x.id === id);
    if (i < 0) throw await casLostRace(id, String(task.status), 'delete');
    mem.splice(i, 1);
  }
  await audit('remediation.deleted', id, { action: task.action, deviceId: task.deviceId, findingId: task.findingId || null, status: task.status, actor });
  return { id, deleted: true };
}

function bulkRoleOrder(role: string | null): number {
  const m: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };
  return role ? (m[role] ?? -1) : -1;
}

/**
 * AG-020: the operator-facing text for a refused per-host package dispatch.
 *
 * One derivation for both the advisory read and the transactional claim, so the
 * two cannot drift into telling an operator two different things about the same
 * refusal. The override hint names the ROLES that may do it, not the flag: the
 * 409 used to advertise `ignoreMutex:true` to any caller who could read it.
 */
function packageMutexBusyMessage(busy: { id: string; action: string }): string {
  return `Another package operation (${busy.action}, task ${busy.id}) is in flight on this host — apt/dpkg/wusa serialize per host. Wait for it to finish; a SuperAdmin or TenantAdmin may override the mutex deliberately.`;
}

// Optimized batch ops: ONE request for up to 100 tasks (single HTTP
// round-trip; per-row indexed loads; serial hash-chained audits).
// Bulk dispatch drives each id through the exact same dispatchTaskCore gate
// stack as the manual button (synthetic req/res shim, same as the
// auto-dispatch worker) — per-item verdicts distinguish dispatched from
// retryable-busy (mutex/window/rate-limit: row stays scheduled) and refused
// (terminal/gate: see code).
const RETRYABLE_DISPATCH_CODES = new Set(['PACKAGE_OP_BUSY', 'WINDOW_BLOCKED', 'BLAST_RADIUS', 'FROZEN', 'DB_UNAVAILABLE']);
async function bulkDispatchOne(id: string, user: any, body: any): Promise<{ status: number; body: any }> {
  const coreBody: any = {};
  if (typeof body?.windowId === 'string') coreBody.windowId = body.windowId;
  if (typeof body?.force === 'boolean') coreBody.force = body.force;
  const req: any = { params: { id }, body: coreBody, headers: {}, user, get: () => undefined, protocol: 'http' };
  const res: any = {
    statusCode: 200,
    body: null as any,
    status(n: number) { this.statusCode = n; return this; },
    json(b: any) { this.body = b; return this; },
    send(b: any) { this.body = b; return this; },
  };
  try {
    await dispatchTaskCore(req, res);
  } catch (e: any) {
    // BE-066: a DELIBERATE refusal keeps its own status and code. The core sits
    // on the read boundary now, so a configured database that could not be asked
    // arrives here as `VmrError('DB_UNAVAILABLE')` — a condition a retry
    // converges — and flattening it into `WORKER_CORE_THREW` answers "the
    // platform has a code bug" instead. 503 is already in
    // `RETRYABLE_DISPATCH_CODES`, so the per-item verdict marks the row busy
    // (it stays scheduled for the next window or tick) instead of failed.
    // Anything that is NOT a deliberate refusal is still a crash, and a crash is
    // still a crash.
    if (e instanceof VmrError) {
      const eb = toErrorBody(e);
      return { status: eb.status, body: eb.body };
    }
    return { status: 500, body: { error: String(e?.message || e).slice(0, 200), code: 'WORKER_CORE_THREW' } };
  }
  return { status: res.statusCode, body: res.body };
}
remediationRouter.post('/bulk', asyncHandler(async (req, res) => {
  const user = (req as any).user;
  const role = user?.role || null;
  if (bulkRoleOrder(role) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for bulk remediation ops', code: 'FORBIDDEN' });
  }
  const actorRaw = user?.id || user?.sub || user?.email;
  const actor = typeof actorRaw === 'string' && actorRaw.trim() ? actorRaw.trim() : '';
  if (!actor) return res.status(401).json({ error: 'Authentication required', code: 'AUTH_REQUIRED' });
  const b: any = req.body ?? {};
  const ids = b.ids;
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 100 || !ids.every((x: any) => typeof x === 'string')) {
    return res.status(400).json({ error: 'ids must be a non-empty array of at most 100 task ids', code: 'VALIDATION' });
  }
  if (!['approve', 'reject', 'delete', 'dispatch'].includes(b.action)) {
    return res.status(400).json({ error: 'action must be one of: approve, reject, delete, dispatch', code: 'VALIDATION' });
  }
  const results: any[] = [];
  for (const id of ids) {
    try {
      if (b.action === 'approve') {
        const r = await approveTaskById(id, user, { reason: b.reason, approverId: b.approverId, actorId: b.actorId, kev: b.kev, riskScore: b.riskScore, risk: b.risk, finding: b.finding, vulnerability: b.vulnerability, _finding: b._finding });
        results.push({ id, ok: true, status: (r as any).task.status });
      } else if (b.action === 'reject') {
        const r = await rejectTaskById(id, user, { reason: b.reason });
        results.push({ id, ok: true, status: (r as any).task.status });
      } else if (b.action === 'dispatch') {
        const r = await bulkDispatchOne(id, user, b);
        if (r.status === 200 && (r.body?.task?.status === 'dispatched' || r.body?.dispatched)) {
          results.push({ id, ok: true, status: 'dispatched' });
        } else {
          const code = String(r.body?.code || (r.status === 429 ? 'RATE_LIMITED' : 'DISPATCH_FAILED'));
          const entry: any = { id, ok: false, error: String(r.body?.error || `dispatch refused (${r.status})`).slice(0, 160), code, status: r.status };
          // Retryable-busy (row stays scheduled — next tick or retry the
          // batch) vs refused (terminal/gate — needs operator action).
          // P1 Task 12: a gate that publishes its own `retryable` verdict wins
          // over this route's guess, so an AWX refusal that says "retrying may
          // succeed" is not filed as one that needs an operator.
          if (r.body?.awx?.retryable === true) entry.busy = true;
          else if (r.status === 429 || RETRYABLE_DISPATCH_CODES.has(code)) entry.busy = true;
          results.push(entry);
        }
      } else {
        await deleteTaskById(id, actor, user);
        results.push({ id, ok: true, deleted: true });
      }
    } catch (e: any) {
      const eb = toErrorBody(e);
      results.push({ id, ok: false, error: eb.body.error, code: eb.body.code });
    }
  }
  const ok = results.filter((r: any) => r.ok).length;
  const busy = results.filter((r: any) => !r.ok && (r as any).busy).length;
  res.json({ results, ok, failed: results.length - ok, busy });
}));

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

// --- Pre-dispatch KB gate (fail fast on doomed patch_install) ---
// A patch_install's only reliable install path is the cached MSU (bare
// `wusa /kb:` cannot INSTALL — see the agent/routes.ts catalog contract).
// This consults the SAME sources the kb-lookup route
// (modules/lifecycle/routes.ts) uses: loadMsuCatalog (the on-disk MSU store)
// + lookupKbsCached/rankKbsForDevice (intel/kb-lookup.js MSRC/NVD mapping).
// A refusal is 409 KB_NOT_CATALOGUED with a human message and leaves the
// task untouched (still pending_approval/scheduled) instead of dispatching a
// doomed task. Deliberately fail-open when intel is unreachable or the CVE
// is unmapped (air-gapped labs, unknown CVEs): a cached MSU is ground truth
// there — only a positive mismatch (cached, but the mapping knows this
// CVE's KBs and this isn't one of them) or a cache miss refuses.
export async function checkKbInstallable(task: any): Promise<{ ok: boolean; kb: string; cve: string | null; catalogued: string[]; bestKb: string | null; reason?: string; message?: string; fixPath?: string; kbLookup?: string | null }> {  const params = parseJsonField(task.paramsJson) || {};
  const kbNum = String(params.kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kbNum) return { ok: true, kb: '', cve: null, catalogued: [], bestKb: null };
  let catalog: Record<string, any> = {};
  try {
    const { loadMsuCatalog } = await import('../agent/routes.js');
    catalog = loadMsuCatalog() || {};
  } catch { catalog = {}; }
  const catalogued = Object.keys(catalog);
  const entryOk = !!catalog[kbNum]?.file;
  let cve: string | null = null;
  let bestKb: string | null = null;
  let knownKbs: string[] = [];
  let intelUnreachable = false;
  if (task.findingId && await isDbAvailable()) {
    try {
      const f: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
      cve = f?.vulnerability?.cveId || null;
      if (cve) {
        try {
          const { lookupKbsCached, rankKbsForDevice } = await import('../intel/kb-lookup.js');
          const kbl = await lookupKbsCached(cve);
          knownKbs = kbl.kbs || [];
          let device: any = null;
          try { device = await prisma.device.findUnique({ where: { id: task.deviceId } }); } catch { device = null; }
          const ranked = rankKbsForDevice(kbl.articles || [], device ? { os: device.os, osVersion: device.osVersion, osBuild: device.osBuild, arch: device.arch } : null);
          bestKb = ranked.bestKb ?? (knownKbs.includes(kbNum) ? kbNum : null);
        } catch {
          intelUnreachable = true;
        }
      }
    } catch { /* finding/device unreadable — the catalog alone judges */ }
  } else if (!task.findingId && entryOk) {
    bestKb = kbNum;
  }
  // Operator guidance shared by both refusal reasons: the concrete next
  // action (cache WHICH MSU, where) + the kb-lookup path for this CVE so the
  // UI can link the mapped-KB list (live E2E: refusals named the problem but
  // not the fix).
  const kbLookup = cve ? `/api/v1/lifecycle/kb-lookup/${cve}` : null;
  const wantKb = bestKb || kbNum;
  const fixPath = `Download the MSU for KB${wantKb} from the Microsoft Update Catalog, drop it in agent/dist/msu/, and add its filename + sha256 to agent/dist/msu-catalog.json — then re-dispatch.`
    + ` Or press [Fetch from Microsoft] in this dialog (SuperAdmin/Operator), or POST /api/v1/lifecycle/kb-fetch/${wantKb}.`
    + (catalogued.length ? ` Already cached: KB${catalogued.join(', KB')}.` : ' Nothing is cached yet.');
  if (!entryOk) {
    return {
      ok: false, kb: kbNum, cve, catalogued, bestKb, reason: 'catalog-miss', fixPath, kbLookup,
      message: `KB ${kbNum} is not catalogued for install${cve ? ` (${cve})` : ''} — no cached MSU on the server. Fix: ${fixPath}`,
    };
  }
  if (!intelUnreachable && knownKbs.length > 0 && !knownKbs.includes(kbNum)) {
    return {
      ok: false, kb: kbNum, cve, catalogued, bestKb, reason: 'kb-not-for-cve', fixPath, kbLookup,
      message: `KB ${kbNum} is not mapped to ${cve} (MSRC expects ${bestKb || knownKbs.slice(0, 5).join(', ')}). Fix: ${fixPath}`,
    };
  }
  return { ok: true, kb: kbNum, cve, catalogued, bestKb, fixPath, kbLookup };
}

// Pre-dispatch package-manager capability gate: the pkg_update/-remove
// mirror of the KB gate. The action needs an installer on the host
// (Windows: any of winget/choco for system packages; pip/npm actions
// need their own interpreters, reported the same way). Facts come from the
// agent's collectors.managers, persisted per-Agent by inventory ingest.
// Unknown (host never reported) means deployable — only a POSITIVE "all
// required managers absent" blocks. Pure logic, exported for tests.
export interface ManagerGateResult {
  ok: boolean;
  needed: string[];
  have: Record<string, boolean>;
  os: string;
  message?: string;
  fixPath?: string;
}

/**
 * AG-027: the ONE server-side manager-capability vocabulary.
 *
 * The row's root cause is that the vocabulary was RESTATED rather than
 * generated, and this table is the generation. Before it, the required set was
 * a literal ternary chain and the operator guidance was a SECOND, hand-written
 * list of the same names in prose - and the two had already drifted, in two
 * measured ways that were live on the platform the moment this was written:
 *
 *   1. The Linux system set is `apt, dpkg, yum, dnf, rpm, zypper, pacman, apk`
 *      and the guidance prose listed seven of the eight. `rpm` was missing: a
 *      host whose only manager is `rpm` was refused and then told to install
 *      something else, by text the gate itself never consulted.
 *   2. The guidance branched on the OS ALONE, so a `pip_update` refused for
 *      having no pip told the operator to "ensure a system package manager
 *      (apt/dpkg, ...)" - a key the gate does not even want - and a
 *      `npm_update` on Windows told them to install winget. Following the
 *      advice changes nothing and the refusal repeats forever.
 *
 * Every operator-visible string below is now BUILT from these rows, so the
 * guidance cannot name a manager the verdict does not accept, and the
 * exclusions carry their reason AS DATA rather than as a comment beside the
 * list that can drift away from it.
 *
 * `platforms` is the set whose agent publishes the key, and it is what the
 * cross-language contract guard checks: every key this gate can REQUIRE must be
 * a key `managerCapabilities()` in `agent/supervisor/collectors.go` actually
 * publishes on that platform. A gate that requires a key the agent never
 * reports refuses every dispatch of the action, fleet-wide, for every host that
 * reports at all - and that is the direction that stranded pip_update before.
 *
 * ONE LINE PER ROW, deliberately: `agent/supervisor/ag-027_test.go` reads this
 * table out of the TypeScript source (a vitest process cannot execute Go, and
 * this is a comparison of two DECLARATIONS, so the Go side reads the server's
 * and the server side reads the agent's). The guard fails LOUDLY if the shape
 * changes, so a reformat is a two-line fix rather than a silent zero-match.
 */
export type ManagerEcosystem = 'system' | 'pip' | 'npm';
export type ManagerPlatform = 'windows' | 'posix';

export interface ManagerCapability {
  /** The key the agent publishes in `Agent.managersJson` (collectors.go). */
  key: string;
  /** Which action ecosystem this key can satisfy. */
  ecosystem: ManagerEcosystem;
  /** Platforms whose agent publishes this key. */
  platforms: readonly ManagerPlatform[];
  /** Operator-facing name, used to BUILD the refusal guidance. */
  label: string;
  /**
   * Present when the agent publishes the key but the gate DELIBERATELY refuses
   * to count it. The value is the reason, as data: a comment beside a list is
   * a second thing that can disagree with the list, and this one already had.
   */
  gateExcluded?: string;
}

export const MANAGER_CAPABILITY_VOCABULARY: readonly ManagerCapability[] = [
  { key: 'winget', ecosystem: 'system', platforms: ['windows'], label: 'winget (App Installer from the Microsoft Store)' },
  { key: 'choco', ecosystem: 'system', platforms: ['windows'], label: 'Chocolatey' },
  { key: 'dism', ecosystem: 'system', platforms: ['windows'], label: 'DISM', gateExcluded: 'services MSU packages only; the agent drives package actions exclusively through winget, and counting dism re-admits the exact Win10-1507 false-success class' },
  { key: 'powershell', ecosystem: 'system', platforms: ['windows'], label: 'Windows PowerShell', gateExcluded: 'a shell, not a package manager: the agent never drives a pkg action through it' },
  { key: 'apt', ecosystem: 'system', platforms: ['posix'], label: 'apt' },
  { key: 'dpkg', ecosystem: 'system', platforms: ['posix'], label: 'dpkg' },
  { key: 'yum', ecosystem: 'system', platforms: ['posix'], label: 'yum' },
  { key: 'dnf', ecosystem: 'system', platforms: ['posix'], label: 'dnf' },
  { key: 'rpm', ecosystem: 'system', platforms: ['posix'], label: 'rpm' },
  { key: 'zypper', ecosystem: 'system', platforms: ['posix'], label: 'zypper' },
  { key: 'pacman', ecosystem: 'system', platforms: ['posix'], label: 'pacman' },
  { key: 'apk', ecosystem: 'system', platforms: ['posix'], label: 'apk' },
  { key: 'pip', ecosystem: 'pip', platforms: ['windows', 'posix'], label: 'pip - a standalone pip, or any python that answers `python -m pip`' },
  { key: 'python', ecosystem: 'pip', platforms: ['windows', 'posix'], label: 'python', gateExcluded: 'an interpreter is not a pip: the agent reports the pip fact from a real `<candidate> -m pip --version` probe, because PATH proves a binary exists and not that the interpreter carries a pip module' },
  { key: 'npm', ecosystem: 'npm', platforms: ['windows', 'posix'], label: 'npm' },
  { key: 'node', ecosystem: 'npm', platforms: ['windows', 'posix'], label: 'Node.js', gateExcluded: 'a JavaScript runtime is not the npm CLI, and the agent drives npm_update through the npm binary' },
];

/** The ecosystem an action belongs to. Everything that is not an ecosystem action drives a system package manager. */
export function managerEcosystemForAction(action: string): ManagerEcosystem {
  if (action === 'pip_update') return 'pip';
  if (action === 'npm_update') return 'npm';
  return 'system';
}

/** The gate-accepted capabilities for an action on a host, in table order. Pure. */
export function managerGateKeys(os: string, action: string): ManagerCapability[] {
  const platform: ManagerPlatform = String(os || '').toLowerCase().includes('win') ? 'windows' : 'posix';
  const ecosystem = managerEcosystemForAction(action);
  return MANAGER_CAPABILITY_VOCABULARY.filter((c) => c.ecosystem === ecosystem && c.platforms.includes(platform) && !c.gateExcluded);
}

/** Why the gate refuses a key the agent DID report, or '' when the key is accepted. */
export function managerGateExclusion(key: string): string {
  return String(MANAGER_CAPABILITY_VOCABULARY.find((c) => c.key === key)?.gateExcluded || '');
}

export function managerGateVerdict(os: string, action: string, have: Record<string, boolean> | null | undefined, reported: boolean): ManagerGateResult {
  // The required set and the guidance are now the SAME rows, so the two cannot
  // disagree. See MANAGER_CAPABILITY_VOCABULARY for the two drifts this closed.
  const keys = managerGateKeys(os, action);
  const needed = keys.map((c) => c.key);
  if (!reported) return { ok: true, needed, have: {}, os };
  const present = needed.filter((m) => have?.[m] === true);
  if (present.length) return { ok: true, needed, have: have || {}, os };
  const haveList = Object.entries(have || {}).filter(([, v]) => v === true).map(([k]) => k);
  // A key the agent REPORTED PRESENT and the gate still refused is the case an
  // operator cannot otherwise explain, so the refusal names it and its reason.
  // The reason is the same `gateExcluded` data the verdict is built from.
  const refused = haveList.map((k) => ({ k, why: managerGateExclusion(k) })).filter((e) => e.why);
  return {
    ok: false,
    needed,
    have: have || {},
    os,
    message: `${action} needs one of [${needed.join(', ')}] on this host, but the agent reported none of them${haveList.length ? ` (reported present: ${haveList.join(', ')})` : ' (nothing reported present)'}. Refusing a dispatch that would fail with command-not-found.${refused.length ? ` Reported but deliberately NOT accepted: ${refused.map((e) => `${e.k} (${e.why})`).join('; ')}.` : ''} Install one of them, and let the agent report it - its facts refresh on the next inventory or task result, so retry the dispatch after that.`,
    // WHY fixPath IS THE SHORT ONE AND message IS THE LONG ONE. The console
    // truncates `fixPath` at 160 characters (frontend/app/remediations/page.tsx,
    // the MANAGER_MISSING / KB_NOT_CATALOGUED branch), so the sentence that must
    // survive intact - the list of managers this gate will accept - goes here
    // and everything else goes in the message, which is not truncated. Putting
    // the retry guidance here instead would have made the console cut the list
    // off mid-way on exactly the Linux host that has eight of them.
    fixPath: `Install one of [${keys.map((c) => c.label).join(' | ')}] and re-dispatch.`,
  };
}

// R1 manager-capability feedback loop: the agent reports fresh manager facts
// in the task-result payload (e.g. after mirror-provisioning choco mid-task).
// Sanitize agent-supplied input (plain object, boolean values, sane keys,
// capped entries) — returns null when nothing usable remains. Pure, exported.
export function sanitizeManagerFacts(raw: unknown): Record<string, boolean> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v !== 'boolean') continue;
    if (!/^[a-z0-9_.-]{1,32}$/.test(k)) continue;
    out[k] = v;
    if (Object.keys(out).length >= 32) break;
  }
  return Object.keys(out).length ? out : null;
}

// Merge fresh agent-reported facts over the stored ones (fresh wins per key,
// unknown old keys preserved). Tolerates sqlite-String / postgres-Json shapes
// and garbage. Pure, exported.
export function mergeManagerFacts(existing: unknown, fresh: Record<string, boolean> | null): Record<string, boolean> {
  let base: Record<string, boolean> = {};
  try {
    const parsed = typeof existing === 'string' ? JSON.parse(existing) : existing;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof v === 'boolean') base[k] = v;
      }
    }
  } catch { /* garbage stored facts — start clean */ }
  if (fresh && typeof fresh === 'object') {
    for (const [k, v] of Object.entries(fresh)) {
      if (typeof v === 'boolean') base[k] = v;
    }
  }
  return base;
}

export async function checkPkgManagerCapable(task: any): Promise<ManagerGateResult> {
  const action = String(task?.action || '');
  const params = parseJsonField(task.paramsJson) || {};
  void params;
  let os = '';
  let managers: Record<string, boolean> | null = null;
  let reported = false;
  if (await isDbAvailable()) {
    try {
      const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
      os = String(dev?.os || '');
      const raw = (dev as any)?.agent?.managersJson;
      if (raw !== undefined && raw !== null) {
        reported = true;
        try { managers = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch { managers = {}; }
      }
    } catch { return { ok: true, needed: [], have: {}, os }; }
  }
  return managerGateVerdict(os, action, managers, reported);
}

/** Actions whose inverse is a version change, and therefore needs an OBSERVED
 *  version to invert to. Everything else (KB install, service, firewall,
 *  registry, config, reboot) is inverted by removing/restoring the thing the
 *  action created, which the action's own params already name. */
const VERSION_INVERSE_ACTIONS: ReadonlySet<string> = new Set(['pkg_update', 'pip_update', 'npm_update']);

/**
 * AG-018: the immutable pre-execution record a rollback inverts from.
 *
 * Read from the device's OWN software inventory (`Software` rows the agent
 * ingested) at dispatch time - i.e. before anything has run on the host. It is
 * the same read the verify path uses to decide a fix landed, so the baseline
 * and the verdict are derived from one source rather than two that can
 * disagree.
 *
 * WHY AN ABSENCE IS A VALUE AND NOT A DEFAULT. A device with no matching row
 * produces `source:'none'`, never an invented version. The inverse derivation
 * (`resolveRollbackBaseline`) refuses on that, which is the whole point: the
 * old fallback filled the hole from the request and produced an inverse that
 * reinstalled the remediation. `observedAt` is when the server READ the row;
 * the `Software` model carries no per-row ingest timestamp, so a stale
 * inventory is indistinguishable here from a fresh one - recorded as a
 * known limit of the baseline rather than claimed to be fresh telemetry.
 */
export async function observedPreExecutionState(
  deviceId: string,
  action: string,
  params: any,
  now: Date = new Date(),
): Promise<{
  source: 'device-inventory' | 'none';
  observedAt: string;
  pkg?: string;
  version?: string;
  vendor?: string;
  present?: boolean;
}> {
  const observedAt = now.toISOString();
  const pkg = String(params?.pkg || params?.name || '').trim();
  if (!pkg || !VERSION_INVERSE_ACTIONS.has(String(action))) return { source: 'none', observedAt };
  if (!(await isDbAvailable())) return { source: 'none', observedAt, pkg };
  try {
    const row = await pickSoftwareRow(deviceId, pkg);
    if (!row) return { source: 'none', observedAt, pkg, present: false };
    return {
      source: 'device-inventory',
      observedAt,
      pkg,
      present: true,
      version: String(row.version || ''),
      ...(row.vendor ? { vendor: String(row.vendor) } : {}),
    };
  } catch {
    return { source: 'none', observedAt, pkg };
  }
}

// Exported as dispatchTaskCore (req/res shape preserved verbatim so the route
// and the auto-dispatch worker share EXACTLY the same gates: KB/manager gates,
// package mutex, precheck with honest source, maintenance-window enforcement,
// freeze, blast-radius, rollback snapshot, AWX/agent delivery, audits). The
// worker calls it with a synthetic req + recording res (see worker/auto-dispatch.ts).
export async function dispatchTaskCore(req: any, res: any): Promise<void> {
  const bodyErr = validateBody(req.body, { strings: ['windowId', 'limit', 'vmr_limit', 'hostname', 'orchestrator'], numbers: ['freeDiskMb'], booleans: ['force', 'connectivity', 'useAwx'], objects: ['extraVars'] });
  if (bodyErr) return res.status(400).json({ error: bodyErr, code: 'VALIDATION' });
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  let { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  // B5: an offline task whose params point anywhere but this server's pinned
  // bundle must never dispatch (fail-closed before any state change). Rows
  // minted before the creation pin (or hand-written) are refused here too.
  if (String(task.action) === 'offline_pkg_install') {
    const bundleErr = offlineBundleParamsError(parseJsonField(task.paramsJson), req);
    if (bundleErr) {
      audit('remediation.bundle_url_rejected', task.id, { reason: bundleErr, deviceId: task.deviceId });
      return res.status(400).json({ error: bundleErr, code: 'VALIDATION' });
    }
  }
  // State guard: terminal tasks can never be re-scheduled (live incident:
  // a failed task was re-dispatched by a stray schedule call, resurrecting
  // it and letting the timeout sweeper overwrite the agent's real result).
  // Retry flows create a NEW task row (auto_retry) — never reuse this one.
  const TERMINAL_TASK_STATUSES = ['success', 'failed', 'verified', 'verified_fixed', 'rolled_back', 'rejected', 'verify_failed', 'cancelled'];
  if (TERMINAL_TASK_STATUSES.includes(String(task.status))) {
    return res.status(409).json({ error: `Cannot schedule from ${task.status} — terminal tasks stay terminal; create a fresh task to retry`, code: 'CONFLICT', status: task.status });
  }
  // Re-dispatch of a dispatched task stays ALLOWED by contract
  // (schedule-terminal-guard.test.ts): the agent dedups by task id, and the
  // rollbackJson snapshot below PRESERVES the first preState, so a double click
  // (or a worker/manual race) is an idempotent re-push, never a baseline
  // re-snapshot. Terminal statuses above stay refused; that is the real guard.
  // --- Pre-dispatch KB gate: refuse doomed patch_install before any state change ---
  if (task.action === 'patch_install' && (parseJsonField(task.paramsJson) || {})?.kb) {
    const gate = await checkKbInstallable(task);
    if (!gate.ok) {
      audit('remediation.kb_gate_blocked', task.id, { kb: gate.kb, cve: gate.cve, reason: gate.reason, catalogued: gate.catalogued, bestKb: gate.bestKb });
      return res.status(409).json({ error: gate.message, code: 'KB_NOT_CATALOGUED', kb: gate.kb, cve: gate.cve, catalogued: gate.catalogued, bestKb: gate.bestKb, fixPath: gate.fixPath, kbLookup: gate.kbLookup });
    }
  }
  // --- Pre-dispatch package-manager capability gate: the Windows mirror of
  // the KB gate. A pkg_update that needs winget/choco/dism on a host that
  // reported none of them would CommandNotFound its way to a false "success"
  // (live E2E: 1507 boxes have no winget). Hosts that never reported
  // capabilities (old agents) are NOT blocked — unknown means deployable.
  if (['pkg_update', 'pip_update', 'npm_update', 'software_remove', 'offline_pkg_install'].includes(task.action)) {
    try {
      const mgrGate = await checkPkgManagerCapable(task);
      if (!mgrGate.ok) {
        audit('remediation.manager_gate_blocked', task.id, { action: task.action, needed: mgrGate.needed, have: mgrGate.have, os: mgrGate.os });
        return res.status(409).json({ error: mgrGate.message, code: 'MANAGER_MISSING', needed: mgrGate.needed, have: mgrGate.have, fixPath: mgrGate.fixPath });
      }
    } catch { /* gate failure must never block a legitimate dispatch */ }
  }
  // --- F-02 candidate gate: a recent, identity-matched apt fact proving the
  // configured candidate is already installed and still below target makes a
  // retry pointless. This is deliberately before `force` is read: force may
  // override windows/mutex policy, never the absence of a fixing package. ---
  if (task.action === 'pkg_update') {
    const candidateGate = await checkCandidateAvailable(task);
    if (!candidateGate.ok) {
      await audit('remediation.dispatch_conflict', task.id, {
        from: task.status, attempted: 'dispatched', reason: 'candidate-below-target',
        deviceId: task.deviceId, sourceTaskId: candidateGate.sourceTaskId,
        candidate: candidateGate.candidate, installed: candidateGate.installed, targetVersion: candidateGate.targetVersion,
      });
      return res.status(409).json({
        error: candidateGate.message, code: candidateGate.code,
        candidate: candidateGate.candidate, installed: candidateGate.installed,
        targetVersion: candidateGate.targetVersion, observedAt: candidateGate.observedAt,
        sourceTaskId: candidateGate.sourceTaskId, fixPath: candidateGate.fixPath,
      });
    }
  }
  // --- Track D: third-party fallback gate (offline_pkg_install) ---
  // The offline bundle is third-party bytes (Track C fallback-resolve), so
  // dispatch requires explicit per-tenant opt-in: the DEVICE tenant's own
  // auto_remediate policy must list 'offline_pkg_install' in allowActions
  // AND set config allowThirdPartyFallback=true (default false). This gate
  // sits in dispatchTaskCore - the single core shared by the manual schedule
  // route AND the auto-dispatch worker - so fallback can NEVER fire from
  // auto-remediation without opt-in. Refusal is 403 FALLBACK_BLOCKED with an
  // audit event; the task row is untouched. Fail-closed throughout: an
  // unreadable policy store reads as deny, never as consent.
  if (task.action === 'offline_pkg_install') {
    try {
      let gateTenant: string | null = null;
      try {
        if (where === 'db' && await isDbAvailable()) {
          const dt: any = await prisma.device.findUnique({ where: { id: task.deviceId }, select: { tenantId: true } });
          gateTenant = dt?.tenantId || (task as any)?.tenantId || null;
        } else {
          gateTenant = (task as any)?.tenantId || null;
        }
      } catch { gateTenant = (task as any)?.tenantId || null; }
      const { checkOfflineFallbackAllowed } = await import('../../lib/policy.js');
      const fbGate = await checkOfflineFallbackAllowed(gateTenant);
      if (!fbGate.allowed) {
        // Awaited (unlike the advisory KB/manager audits): a policy refusal
        // without a trace is a hole — the 403 must never land first.
        await audit('remediation.fallback_blocked', task.id, { action: task.action, reason: fbGate.reason, policyId: (fbGate as any)?.policyId || null });
        return res.status(403).json({ error: `Offline-package fallback is not enabled for this tenant - ${fbGate.reason}. Opt in via the tenant auto_remediate policy (allowActions must include 'offline_pkg_install' and config allowThirdPartyFallback must be true), then re-dispatch.`, code: 'FALLBACK_BLOCKED', reason: fbGate.reason });
      }
    } catch {
      await audit('remediation.fallback_blocked', task.id, { action: task.action, reason: 'gate evaluation failed' });
      return res.status(403).json({ error: `Offline-package fallback is not enabled for this tenant - gate evaluation failed. Opt in via the tenant auto_remediate policy (allowActions must include 'offline_pkg_install' and config allowThirdPartyFallback must be true), then re-dispatch.`, code: 'FALLBACK_BLOCKED', reason: 'gate evaluation failed' });
    }
  }
  // --- Per-host package-operation mutex (live E2E 2026-09-14: two package
  // tasks dispatched together hit "Could not get lock /var/lib/apt/lists/
  // lock" — apt/dpkg/wusa cannot run concurrently on one host). One in-flight
  // package op per device.
  //
  // AG-020, PART 1 — THE FAMILY NOW MATCHES THE AGENT'S EXECUTION LEASE.
  // This list omitted `rollback`, and `agent/supervisor/hostlease.go`
  // (`packageFamilyActions`) includes it. The consequence was not theoretical:
  // an INVERSE (a downgrade, a removal of an offline bundle) could be DISPATCHED
  // while a forward install was in flight, and the only thing that stopped the
  // two package managers from colliding was the agent-side lease wave 2 added.
  // That is exactly the row's "the only thing that stops two package managers
  // colliding is the agent lease". The two lists are now the same family, and
  // `ag-020-server-mutex.test.ts` asserts the server set COVERS the agent's.
  const PKG_MUTEX_ACTIONS = ['pkg_update', 'pip_update', 'npm_update', 'software_remove', 'offline_pkg_install', 'patch_install', 'wua_update', 'rollback'];
  const PKG_MUTEX_INFLIGHT: string[] = ['dispatched', 'executing'];
  // AG-020, PART 2 — `ignoreMutex` IS A BREAK-GLASS OVERRIDE AND IS AUTHORIZED.
  //
  // It used to be a bare `req.body` boolean with no role check and no record:
  // any write role could set it, the 409s merely hinted that it existed, and it
  // rode straight through the rollback/retry clone into a task nobody approved.
  // An override of a per-host safety property is an administrative act, so it
  // is restricted to the two admin roles and BOTH outcomes are audited - the
  // grant names the task, the host, the actor and the role, and the refusal
  // names the role that was asked. A refusal nobody can observe is not a
  // safety property, and neither is a grant.
  const PKG_MUTEX_BREAKGLASS_ROLES = ['SuperAdmin', 'TenantAdmin'];
  const pkgMutexApplies = PKG_MUTEX_ACTIONS.includes(String(task.action));
  let pkgMutexOverridden = false;
  if (pkgMutexApplies && req.body?.ignoreMutex === true) {
    const actorRole = String((req as any).user?.role || '');
    if (!PKG_MUTEX_BREAKGLASS_ROLES.includes(actorRole)) {
      await audit('remediation.package_mutex_override_denied', task.id, {
        action: String(task.action),
        deviceId: task.deviceId,
        role: actorRole || null,
        required: PKG_MUTEX_BREAKGLASS_ROLES,
      });
      return res.status(403).json({
        error: `Overriding the per-host package-operation mutex requires ${PKG_MUTEX_BREAKGLASS_ROLES.join(' or ')} — this dispatch would put two package managers on one host, which is the lock contention that bricks apt/dpkg/wusa. Wait for the in-flight operation to finish, or escalate to a tenant administrator.`,
        code: 'MUTEX_OVERRIDE_FORBIDDEN',
        role: actorRole || null,
      });
    }
    pkgMutexOverridden = true;
    await audit('remediation.package_mutex_overridden', task.id, {
      action: String(task.action),
      deviceId: task.deviceId,
      role: actorRole,
      actor: (req as any).user?.sub || (req as any).user?.email || null,
    });
  }
  if (pkgMutexApplies && !pkgMutexOverridden) {
    try {
      if (where === 'db') {
        const busy: any = await prisma.remediationTask.findFirst({
          where: { deviceId: task.deviceId, id: { not: task.id }, status: { in: PKG_MUTEX_INFLIGHT }, action: { in: PKG_MUTEX_ACTIONS } },
          select: { id: true, action: true },
        });
        if (busy) {
          return res.status(409).json({ error: packageMutexBusyMessage(busy), code: 'PACKAGE_OP_BUSY', busyTaskId: busy.id, busyAction: busy.action, overrideRequires: PKG_MUTEX_BREAKGLASS_ROLES });
        }
      } else {
        const mem: any[] = (remediationRouter as any).memoryTasks || [];
        const busy = mem.find((x: any) => x.deviceId === task.deviceId && x.id !== task.id && PKG_MUTEX_INFLIGHT.includes(String(x.status)) && PKG_MUTEX_ACTIONS.includes(String(x.action)));
        if (busy) {
          return res.status(409).json({ error: packageMutexBusyMessage(busy), code: 'PACKAGE_OP_BUSY', busyTaskId: busy.id, busyAction: busy.action, overrideRequires: PKG_MUTEX_BREAKGLASS_ROLES });
        }
      }
    } catch { /* mutex is advisory: a DB read miss must not block dispatch */ }
  }
  const { windowId, force } = req.body;
  const group = await getDeviceGroup(task.deviceId);
  // R6-4: resolve the task's DEVICE tenant once - window/freeze/orchestrator
  // policy reads below must be scoped to it (previously every read was global).
  let devTenantId: string | null = null;
  try { const dt: any = await prisma.device.findUnique({ where: { id: task.deviceId }, select: { tenantId: true } }); devTenantId = dt?.tenantId || null; } catch {}
  // --- F05 precheck: disk/connectivity/version before dispatch ---
  // freeDiskMb resolution, and the ORDER is the security property:
  //
  //   1. `req.body.freeDiskMb` — a LIVE claim by the caller of THIS request.
  //      Honoured in full, both directions. It is an explicit, present-tense
  //      assertion and the e2e gate (T08) and the AWX suite depend on it.
  //   2. the host's own `diskJson` reading, when it is <30min old.
  //   3. `task.paramsJson.freeDiskMb` — a value FROZEN INTO THE TASK ROW at
  //      create time (`params` is `z.record(z.any())`, so any create caller can
  //      put one there) and never re-measured. This used to rank SECOND, ABOVE
  //      the host's own reading, which meant one number typed once at creation
  //      decided the disk gate for every dispatch of that task forever, and a
  //      stored 999999 beat a host reporting 100MB free. It is now a FLOOR: it
  //      can only ever make the gate MORE conservative (a stored pessimistic
  //      claim is safe to honour), never satisfy it on its own.
  //   4. the legacy 2048MB default.
  //
  // The default is HONEST but COMPATIBLE: every dispatch response carries
  // precheck.source plus an explicit unverified:true flag, and a
  // `precheck_unverified` audit entry is appended — so no caller can mistake any
  // non-measured figure for a host reading — but scheduling is NOT refused.
  // Refusing (409 park) broke the dispatch contract across the e2e gate
  // (T04/T05/T06/T10) and suites whose fixtures legitimately lack disk facts.
  // Unknown disk proceeds flagged; KNOWN insufficient disk (<500MB) still fails
  // closed via runPrecheck → 423 below.
  const minDiskMb = 500;
  let freeDiskMb = 0;  let precheckSource: 'injected' | 'agent-reported' | 'stored-claim' | 'unverified-default' = 'unverified-default';
  // The stored claim, when present, and whether it was used. Reported either
  // way: a stored claim that was IGNORED is exactly the thing nobody could see
  // before, and a silent ignore is the same absence one level down.
  let storedClaimMb: number | null = null;
  let storedClaimUsed = false;
  if (req.body.freeDiskMb !== undefined) { freeDiskMb = Number(req.body.freeDiskMb); precheckSource = 'injected'; }
  else {
    // Step 1: the host's own reading, when it is <30min old. Read BEFORE the
    // stored claim so the measured figure is the baseline the claim is compared
    // against, not the other way round.
    let hostReportedMb: number | null = null;
    if (where === 'db') {
      try {
        const agentRow: any = await prisma.agent.findUnique({ where: { deviceId: task.deviceId } });
        const dj = parseJsonField((agentRow as any)?.diskJson);
        const at = dj?.at ? new Date(dj.at).getTime() : 0;
        if (dj && typeof dj.freeMb === 'number' && Number.isFinite(dj.freeMb) && at > Date.now() - 30 * 60 * 1000) {
          hostReportedMb = dj.freeMb;
        }
      } catch { /* no usable reading — the floor/default path below applies */ }
    }
    // Step 2: the stored claim as a FLOOR against the figure the gate would
    // otherwise use. A host measurement always outranks it; absent one, the
    // baseline is the legacy 2048MB default, and the stored claim may only LOWER
    // that. It can never be the reason a gate passed.
    const rawStored = (task.paramsJson as any)?.freeDiskMb;
    let storedValue: number | null = null;
    if (rawStored !== undefined && rawStored !== null && Number.isFinite(Number(rawStored))) {
      storedValue = Number(rawStored);
      storedClaimMb = storedValue;
    }
    if (hostReportedMb !== null) {
      freeDiskMb = hostReportedMb;
      precheckSource = 'agent-reported';
    } else if (storedValue !== null && storedValue < PRECHECK_LEGACY_DEFAULT_FREE_DISK_MB) {
      freeDiskMb = storedValue;
      precheckSource = 'stored-claim';
      storedClaimUsed = true;
    } else {
      freeDiskMb = PRECHECK_LEGACY_DEFAULT_FREE_DISK_MB;
      precheckSource = 'unverified-default';
    }
  }
  if (precheckSource === 'unverified-default') {
    // No agent-reported reading and no stored floor below it: the legacy 2048MB
    // default stands AND is flagged — the dispatch responses below surface
    // source + unverified:true.
    try {
      const { appendAudit } = await import('../audit/routes.js');
      await appendAudit({ action: 'remediation.precheck_unverified', targetType: 'remediation', targetId: task.id, afterJson: { deviceId: task.deviceId, reason: 'no agent-reported freeDiskMb within 30min — proceeding on legacy 2048MB default, flagged unverified', minDiskMb, proceeded: true } });
    } catch {}
  }
  // A stored claim that could not satisfy the gate is REPORTED, never dropped.
  if (storedClaimMb !== null && !storedClaimUsed) {
    const reason = precheckSource === 'agent-reported'
      ? `stored params.freeDiskMb=${storedClaimMb} ignored: the host reported ${freeDiskMb}MB free, which is the measured figure`
      : `stored params.freeDiskMb=${storedClaimMb} ignored: it is not a measurement and would only have satisfied the gate on a claim nobody took (proceeding on the flagged ${freeDiskMb}MB default)`;
    console.warn(`[remediation] precheck ${task.id}: ${reason}`);
    try {
      const { appendAudit } = await import('../audit/routes.js');
      await appendAudit({ action: 'remediation.precheck_stored_claim_ignored', targetType: 'remediation', targetId: task.id, afterJson: { deviceId: task.deviceId, storedFreeDiskMb: storedClaimMb, effectiveFreeDiskMb: freeDiskMb, source: precheckSource, minDiskMb, reason } });
    } catch {}
  }
  const connectivity = req.body.connectivity !== undefined ? !!req.body.connectivity : (task.paramsJson?.connectivity !== undefined ? !!task.paramsJson.connectivity : true);
  const version = task.paramsJson?.targetVersion || task.paramsJson?.version || '1.0';
  // `unverified` means "no host measurement backed this figure", which is true
  // of an injected claim, a stored claim and the default alike. It is NOT
  // derived from the source being one specific string, so a new source cannot
  // silently inherit "verified". ONE view, used at every response site below, so
  // the answers cannot disagree about where the figure came from.
  const pre = await runPrecheck({ deviceId: task.deviceId, freeDiskMb, connectivity, version }, { minDiskMb });
  const precheckView = { ...pre.checks, source: precheckSource, unverified: precheckSource !== 'agent-reported', storedClaimMb, storedClaimUsed };
  if (!pre.ok) {
    const failed = await updateTask(task.id, where, { status: 'failed', resultJson: { precheck: precheckView, reason: 'precheck.failed', at: new Date().toISOString() } });
    await promoteLinkedFinding(task, 'failed', ['in_progress', 'remediation_approved']);
    await audit('remediation.precheck_failed', task.id, { checks: pre.checks, source: precheckSource, storedClaimMb, storedClaimUsed });
    try { const d: any = await import('../integration/dispatcher.js'); await d.dispatch('remediation.precheck_failed', { task: failed, checks: pre.checks }); } catch {}
    return res.status(423).json({ error: 'Precheck failed', code: 'PRECHECK_FAILED', checks: precheckView, task: failed });
  }
  // Load real policies from DB (window check)
  let policies: any[] = [];
  if (where === 'db') {
    try {
      const dbPols = await policiesScoped('maintenance_window', devTenantId, 'union');
      policies = dbPols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseJsonField(p.configJson) }));
    } catch {
      // Real DB error (not fallback mode): fail closed with 503 instead of
      // treating it as no-policy-allowed (which would dispatch outside a window).
      return res.status(503).json({ error: 'Policy store unavailable — cannot evaluate maintenance window', code: 'DB_UNAVAILABLE' });
    }
  } else {
    try { const pm: any = await import('../policy/routes.js'); policies = (pm.policies || []).filter((p: any) => p.type === 'maintenance_window'); } catch {}
  }
  const win = findWindowForDevice(group, policies);
  const requestedWindow = windowId || 'immediate';
  // Maintenance-window ENFORCEMENT (field-test round 3): the gate previously
  // only applied when the caller VOLUNTARILY named a windowId - every
  // "immediate" schedule bypassed windows entirely, so the policy+blackout
  // engine and the Settings switch were theater ("patches never land
  // mid-business-day" was not true). Enforcement is now default-on (platform
  // setting maintenance_windows, override to 'false' to opt out); force:true
  // remains the explicit break-glass override.
  let enforceWindows = true;
  try {
    const sm: any = await import('../settings/routes.js');
    if (typeof sm.isMaintenanceWindowsEnforced === 'function') enforceWindows = await sm.isMaintenanceWindowsEnforced();
  } catch { /* settings unreadable: fail closed (enforce) */ }
  if (!force && (requestedWindow !== 'immediate' || enforceWindows)) {
    if (!win.allowed) return res.status(423).json({ error: `Outside maintenance window for group ${group}`, code: 'WINDOW_BLOCKED', nextWindow: win.nextWindow, reason: win.reason, task });
  }
  // --- Tier 3: change-freeze gate + window blast-radius cap ---
  if (!force) {
    // Freeze: dispatch refused while a freeze policy covers this group.
    try {
      let freezePols: any[] = [];
      if (where === 'db') {
        freezePols = await policiesScoped('freeze', devTenantId, 'union');
      } else {
        try { const pm: any = await import('../policy/routes.js'); freezePols = (pm.policies || []).filter((p: any) => p.type === 'freeze' && p.enabled); } catch {}
      }
      const { isFrozen } = await import('../policy/freeze.js');
      const fr = isFrozen(new Date(), freezePols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseJsonField(p.configJson) })), group);
      if (fr.frozen) {
        return res.status(423).json({ error: `Change freeze active (${fr.reason}) — dispatch blocked for group ${group}`, code: 'FROZEN', task });
      }
    } catch (freezeErr) {
        warn('remediation freeze', freezeErr, 150);
    }
    // Blast-radius cap: maintenance_window policies may set maxAutoTasks;
    // refuse dispatching beyond that many tasks already handled in this window.
    try {
      const winCfg = (policies.find((p: any) => p.id === (win.windowId || '') )?.configJson) || {};
      const maxAuto = Number(winCfg.maxAutoTasks);
      if (win.allowed && win.windowId && win.windowId !== 'no_window_policy' && Number.isFinite(maxAuto) && maxAuto > 0) {
        // P2: verify_failed consumed the window (a post-window success) but
        // was never counted — the cap fired late and over-dispatched in
        // window. rolled_back is a deliberate operator undo (counts); a
        // rejected/cancelled task never executed (correctly excluded).
        const inWindowCount = await prisma.remediationTask.count({
          where: { windowId: win.windowId, status: { in: ['dispatched', 'executing', 'success', 'verified', 'failed', 'verify_failed', 'rolled_back'] } },
        });
        const { blastRadiusExceeded } = await import('../policy/freeze.js');
        if (blastRadiusExceeded(inWindowCount, maxAuto)) {
          return res.status(429).json({ error: `Maintenance window blast-radius cap reached (${inWindowCount}/${maxAuto}) — remaining tasks wait for the next window`, code: 'BLAST_RADIUS', task });
        }
      }
    } catch (capErr) {
        warn('remediation blast-radius', capErr, 150);
    }
  }
  // AG-018: the pre-snapshot is the OBSERVED pre-execution state, not a copy of
  // the request. `{ ...task.paramsJson }` is a shallow copy of the task's own
  // inputs, and for a `pkg_update` that bag carries `targetVersion` = the
  // version being installed. `buildRollbackParams` then treated that field as
  // the "previous version" and produced `apt install pkg=<what we just
  // installed>` as the inverse of the install - a rollback that reinstalled the
  // remediation and was audited as `remediation.rollback_dispatched`.
  //
  // The requested params are still recorded (a snapshot of intent is worth
  // keeping, and the preHash/verify paths read it), but the version an inverse
  // may target now comes only from `observed`, which is read from the device's
  // OWN software inventory at dispatch - before anything has run. A device with
  // no matching row yields `source:'none'`, and the inverse derivation refuses
  // rather than guessing. Re-dispatch keeps the FIRST snapshot: an already-set
  // `task.rollbackJson` is the earlier observation, and a later inventory row
  // is post-mutation, not pre-execution.
  const rollbackJson = task.rollbackJson || {
    preState: {
      ...task.paramsJson,
      snapshotAt: new Date().toISOString(),
      observed: await observedPreExecutionState(task.deviceId, String(task.action), task.paramsJson || {}),
    },
    note: 'pre-snapshot stored at dispatch',
  };
  // Detect AWX orchestrator policy (F06): if configJson.orchestrator==="awx" trigger AWX else pushCommands
  let orchestratorPolicies: any[] = [];
  let awxPolicy: any = null;
  let useAwx = false;
  // P1 Task 12: an UNREADABLE orchestrator policy is not the same answer as a
  // tenant with no orchestrator policy. The old read swallowed a store error
  // into an empty list, so a policy-store outage silently rerouted an
  // AWX-governed remediation onto the agent path and the operator read
  // `200 dispatched / orchestrator:'agent'` as their policy's decision. It now
  // fails closed with a retryable 503, the same treatment the maintenance-window
  // read above already gets.
  let policyStoreUnavailable = false;
  try {
    if (await isDbAvailable()) {
      // QA F4.1: orchestrator (AWX) routing is PERMISSIVE (override mode) -
      // only the device's own tenant's policies, never another tenant's
      // AWX template/creds (routing a foreign tenant's hosts through an
      // AWX job is a cross-tenant leak, not a safety net).
      const effTenant = devTenantId || (await (await import('../../lib/policy.js')).defaultTenantId());
      if (!effTenant) {
        // Unresolved device tenant: refuse rather than guess 'default'
        // (P1 Task 5 made scope fail closed; `|| 't_default'` is lossy by design).
        policyStoreUnavailable = true;
      } else {
        // Tenant-pinned read through the scoped helper (never a raw global
        // policy.findMany): only the device tenant's own policies route. The
        // STRICT variant so a store error cannot read as "no policy".
        const allPols: any[] = await policiesForTenantStrict(effTenant);
        orchestratorPolicies = allPols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseJsonField(p.configJson) }));
      }
    } else {
      try { const pm: any = await import('../policy/routes.js'); orchestratorPolicies = pm.policies || []; } catch {}
    }
  } catch (e: any) {
    warn('remediation orchestrator policy read', e, 200);
    policyStoreUnavailable = true;
  }
  if (policyStoreUnavailable) {
    return res.status(503).json({
      error: 'Policy store unavailable - the orchestrator policy for this device tenant could not be read, so dispatch refused rather than routed blind',
      code: 'DB_UNAVAILABLE',
      dispatched: false,
      task: task.status,
    });
  }
  try {
    awxPolicy = orchestratorPolicies.find((p: any) => {
      const cfg = p.configJson || {};
      return (typeof cfg.orchestrator === 'string' && cfg.orchestrator.toLowerCase() === 'awx') || cfg.orchestratorEnabled === true;
    });
    if (awxPolicy) useAwx = true;
    // Explicit body override for testing / immediate AWX dispatch
    if (req.body.orchestrator && String(req.body.orchestrator).toLowerCase() === 'awx') useAwx = true;
    if (req.body.useAwx === true) useAwx = true;
    // Also respect policy directly passed param
    if (task.paramsJson?.orchestrator && String(task.paramsJson.orchestrator).toLowerCase() === 'awx') useAwx = true;
  } catch {}
  // Persist the MATCHING policy window as the task's windowId when enforced
  // dispatch rode a real window (field-test round 3: tasks saved windowId
  // 'immediate' even when a policy window authorized them, so the
  // maxAutoTasks blast-radius cap counted zero and never fired).
  const effectiveWindowId = (win.windowId && win.windowId !== 'no_window_policy' && win.allowed) ? win.windowId : requestedWindow;
  // H1 race: unconditional update here let a concurrent cancel lose — the
  // write below would stomp status back to 'dispatched'. CAS on non-terminal
  // only (re-dispatch of dispatched stays allowed; terminal/cancelled do not).
  const DISPATCH_NON_TERMINAL: string[] = [...OPEN_TASK_STATUSES];
  // AG-001: a task still in a dispatchable state goes through the FULL store
  // sequence (reserve a nonce attempt, sign, persist the redacted projection,
  // CAS the claim). A re-dispatch of an already-`dispatched`/`executing` row
  // cannot claim again, so it is re-signed as a delivery envelope with a FRESH
  // nonce - never a replay of the previous signature.
  const CLAIMABLE_TASK_STATUSES = ['pending_approval', 'scheduled'];
  const issuePersistence: 'task-attempt' | 'delivery' =
    where === 'db' && CLAIMABLE_TASK_STATUSES.includes(String(task.status)) ? 'task-attempt' : 'delivery';
  let issuedEnvelope: CommandEnvelopeV1 | null = null;
  if (where === 'db' && issuePersistence === 'task-attempt') {
    try {
      issuedEnvelope = await issueTaskCommand({ task, params: parseJsonField(task.paramsJson) || {}, persistence: 'task-attempt' });
    } catch (e: any) {
      const code = String(e?.code || '');
      if (code === 'COMMAND_TASK_CONFLICT' || code === 'COMMAND_ATTEMPT_ACTIVE') {
        const now = await loadTask(task.id);
        const st = now ? String((now.task as any)?.status) : 'missing';
        audit('remediation.dispatch_conflict', task.id, { from: st, attempted: 'dispatched', reason: code });
        return res.status(409).json({ error: `Cannot dispatch from ${st} — another dispatch already claimed this attempt`, code: 'CONFLICT', status: st });
      }
      warn('remediation dispatch envelope', e, 200);
    }
  }
  let updated: any = null;
  let mutexClaimRefused: { id: string; action: string } | null = null;
  let mutexSerializationLost = false;
  if (where === 'db' && await isDbAvailable()) {
    const isSqlite = isSqliteUrl();
    const rollbackData = rollbackJson && typeof rollbackJson === 'object' && !(rollbackJson instanceof Date)
      ? (isSqlite ? JSON.stringify(rollbackJson) : rollbackJson)
      : rollbackJson;
    const dispatchData = { windowId: effectiveWindowId, status: 'dispatched', rollbackJson: rollbackData, updatedAt: new Date() };
    // AG-020, PART 3 — THE MUTEX IS DECIDED IN THE SAME TRANSACTION AS THE CLAIM.
    //
    // The advisory read above is ~300 lines and a dozen awaited queries away from
    // the write that actually puts this task into `dispatched`, so two operators
    // double-clicking (or the manual Schedule button racing
    // `worker/auto-dispatch.ts`) could both read "nothing busy" and both proceed
    // — which is the row's "best-effort database read". Here the busy read and
    // the status CAS are ONE serializable transaction: on Postgres
    // `Serializable` makes the second transaction fail with a serialization
    // error rather than commit a second in-flight package op, and on SQLite the
    // write lock upgrade fails closed the same way. Both outcomes are the same
    // 409 the advisory read produces, so the operator contract is unchanged.
    //
    // A serialization loss is REPORTED as a busy host, not swallowed: the
    // alternative - catching it and returning the generic "task left the live
    // queue" 409 - would tell an operator their task vanished.
    const findBusyPackageOp = (client: any) => client.remediationTask.findFirst({
      where: { deviceId: task.deviceId, id: { not: task.id }, status: { in: PKG_MUTEX_INFLIGHT }, action: { in: PKG_MUTEX_ACTIONS } },
      select: { id: true, action: true },
    });
    if (pkgMutexApplies && !pkgMutexOverridden) {
      try {
        const outcome: any = await prisma.$transaction(async (tx: any) => {
          const busy = await findBusyPackageOp(tx);
          if (busy) return { busy };
          const r = await tx.remediationTask.updateMany({ where: { id: task.id, status: { in: DISPATCH_NON_TERMINAL } }, data: dispatchData });
          if (r.count !== 1) return { lost: true };
          const row = await tx.remediationTask.findUnique({ where: { id: task.id } });
          return { updated: row ? serializeTask(row) : null };
        }, { isolationLevel: 'Serializable' });
        if (outcome?.busy) mutexClaimRefused = outcome.busy;
        else if (outcome?.lost) updated = null;
        else updated = outcome?.updated ?? null;
      } catch (e: any) {
        // Prisma surfaces a serialization failure as P2034. That means another
        // dispatch on this host committed first, which is precisely the
        // contention the mutex exists to serialize - so it is the busy answer,
        // not an outage.
        if (String((e as any)?.code || '') === 'P2034') {
          mutexSerializationLost = true;
        } else {
          updated = null; // fall through to the conflict re-read
        }
      }
    } else {
      try {
        const r = await prisma.remediationTask.updateMany({
          where: { id: task.id, status: { in: DISPATCH_NON_TERMINAL } },
          data: dispatchData,
        });
        if (r.count === 1) {
          updated = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then(t => t && serializeTask(t));
        }
      } catch { /* fall through to conflict re-read */ }
    }
  } else if (where === 'memory') {
    const mem: any[] = (remediationRouter as any).memoryTasks || [];
    const m = mem.find((x: any) => x.id === task.id);
    if (m && isOpenTaskStatus(m.status)) {
      Object.assign(m, { windowId: effectiveWindowId, status: 'dispatched', rollbackJson, updatedAt: new Date().toISOString() });
      updated = m;
    }
  }
  // AG-020: the authoritative refusal, AFTER the transaction. The row was not
  // moved, the envelope attempt above is unwound by the same path a terminal
  // task takes, and the operator is told which host is busy.
  if (mutexClaimRefused || mutexSerializationLost) {
    const busy = mutexClaimRefused;
    await audit('remediation.package_mutex_claim_refused', task.id, {
      action: String(task.action),
      deviceId: task.deviceId,
      busyTaskId: busy ? busy.id : null,
      busyAction: busy ? busy.action : null,
      serializationLost: mutexSerializationLost,
    });
    return res.status(409).json({
      error: busy
        ? packageMutexBusyMessage(busy)
        : `Another package operation claimed this host concurrently — apt/dpkg/wusa serialize per host, so only one may be in flight. Wait for it to finish, then re-dispatch.`,
      code: 'PACKAGE_OP_BUSY',
      busyTaskId: busy ? busy.id : null,
      busyAction: busy ? busy.action : null,
      overrideRequires: PKG_MUTEX_BREAKGLASS_ROLES,
    });
  }
  if (!updated) {
    const now = await loadTask(task.id);
    const st = now ? String((now.task as any)?.status) : 'missing';
    audit('remediation.dispatch_conflict', task.id, { from: st, attempted: 'dispatched' });
    return res.status(409).json({ error: `Cannot dispatch from ${st} — task left the live queue (cancelled or terminal); create a fresh task to retry`, code: 'CONFLICT', status: st });
  }
  // Redelivery / fallback / memory rows: sign here so the agent still receives a
  // canonical envelope (the row was claimed by the block above, not by the store).
  let envelopeFailure: unknown = null;
  if (!issuedEnvelope) {
    try {
      issuedEnvelope = await issueTaskCommand({ task: { ...task, status: updated.status }, params: parseJsonField(task.paramsJson) || {}, persistence: 'delivery' });
      await stampTaskSignature(task.id, issuedEnvelope);
      updated = { ...(updated || {}), payloadHash: issuedEnvelope.payloadHash, signature: issuedEnvelope.signature };
    } catch (e) {
      envelopeFailure = e;
      warn('remediation dispatch delivery envelope', e, 200);
    }
  }
  if (!issuedEnvelope) {
    // A 503 tells an operator that RETRYING may work. Some envelope failures are
    // permanent and retrying can never clear them — a database behind its
    // migration (CommandNonce/DeviceResultKey tables missing), missing or
    // malformed trust material, or a structurally invalid envelope. Reporting
    // those as "retry shortly" hides a broken deployment behind a transient
    // error, which is exactly how this shipped undetected past a full unit
    // suite. Classify, and fail loudly with the real cause.
    if (isPermanentEnvelopeFailure(envelopeFailure)) {
      const detail = String((envelopeFailure as any)?.message || envelopeFailure).split('\n')[0].slice(0, 200);
      try { await audit('remediation.dispatch_envelope_permanent_failure', task.id, { reason: detail }); } catch {}
      return res.status(500).json({
        error: 'Command envelope could not be issued: the server is not correctly provisioned. This will not clear by retrying.',
        code: 'COMMAND_ENVELOPE_PERMANENT_FAILURE',
        detail,
      });
    }
    return res.status(503).json({ error: 'Command envelope could not be issued — retry shortly', code: 'COMMAND_ENVELOPE_UNAVAILABLE' });
  }
  // AG-002: the ONE dry-run decision for this dispatch, read from the signed
  // envelope. `task.dryRun` and any body/param flag are NOT consulted: the
  // command store proved the envelope's outer signed field equals the task
  // column at commit time, and the envelope is the value that was actually put
  // on the wire.
  const signedDryRun = issuedEnvelope.dryRun === true;
  // Dispatched = work is on the wire -> finding reads in_progress. A signed dry
  // run puts NOTHING in progress, so it must not claim the finding either.
  if (!signedDryRun) {
    await promoteLinkedFinding(task, 'in_progress', ['open', 'triaged', 'remediation_approved', 'failed']);
  }
  // P1 Task 12 (BE-020): `remediation.dispatched` is a CLAIM that work is on
  // the wire. On the AWX path that claim only becomes true once AWX has
  // returned a positive job id, so the event is emitted INSIDE the branch, after
  // the receipt. Emitted up here it is the false audit entry BE-020 describes:
  // a `dispatched` event for a launch that created no job, on a task row left
  // `dispatched` waiting for a result that can never arrive.
  if (!useAwx) audit('remediation.dispatched', task.id, { windowId: effectiveWindowId, group, orchestrator: 'agent', dryRun: signedDryRun, simulated: signedDryRun });

  /**
   * P1 Task 12: release a dispatch that turned out NOT to put anything on the
   * wire. The row was already CAS'd to `dispatched` before the launch, so a
   * refused launch must put it back to `scheduled` (approved, queued, retryable)
   * rather than leave it claiming to be in flight. The compare-and-set is on
   * `status: 'dispatched'`, so a result that arrived in the meantime is never
   * clobbered. `windowId` is deliberately kept: the task is still bound to the
   * window it was scheduled for, and the blast-radius cap counts only
   * dispatched/executing/terminal rows, which a `scheduled` row is not.
   */
  const releaseUnwiredDispatch = async (auditAction: string, detail: Record<string, unknown>): Promise<any> => {
    let reverted: any = updated;
    try {
      if (where === 'db') {
        const back = await prisma.remediationTask.updateMany({
          where: { id: task.id, status: 'dispatched' },
          data: { status: 'scheduled', updatedAt: new Date() },
        });
        if (back.count === 1) {
          reverted = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then((t) => t && serializeTask(t));
        }
      } else if (where === 'memory') {
        const mem: any[] = (remediationRouter as any).memoryTasks || [];
        const m = mem.find((x: any) => x.id === task.id);
        if (m && String(m.status) === 'dispatched') { m.status = 'scheduled'; reverted = m; }
      }
    } catch (e: any) {
      warn('remediation release unwired dispatch', e, 200);
    }
    // The finding was promoted to in_progress on the assumption that work was
    // starting. Nothing started, so it goes back to the state a scheduled task
    // owns (the same target the approve path uses).
    if (!signedDryRun) await promoteLinkedFinding(task, 'remediation_approved', ['in_progress']);
    await audit(auditAction, task.id, { ...detail, releasedTo: String(reverted?.status || 'unknown') });
    return reverted;
  };

  if (useAwx) {
    // AWX bridge: launch job template with limit+extra_vars
    let awxPolicyConfig: any = {};
    let playbook = '';
    let limitHost = task.deviceId;
    try {
      const { triggerAwxJob } = await import('./awx.js');
      // AG-001: the template, the target host, and the launch variables are all
      // SERVER-owned here exactly as on the integration/policy routes. A
      // body-supplied templateId/limit/extraVars is deliberately not read.
      awxPolicyConfig = awxPolicy?.configJson || {};
      const taskParams = parseJsonField(task.paramsJson) || {};
      const policyVars = awxPolicyConfig.extraVars && typeof awxPolicyConfig.extraVars === 'object' && !Array.isArray(awxPolicyConfig.extraVars)
        ? awxPolicyConfig.extraVars
        : {};
      // BE-019: the whole task params bag and the whole policy extraVars bag are
      // merged here, and the ADAPTER projects the result onto the approved
      // variable schema (`awx-receipt.ts`) - so a task param or a policy that
      // carries `vmr_token`, `vmr_api`, `url` or a private key cannot inject it
      // into a privileged template, and the dropped key NAMES are recorded.
      const extraVars = { ...policyVars, ...taskParams, vmr_task_id: task.id, deviceId: task.deviceId, dryRun: signedDryRun };
      playbook = getPlaybookForTask(task, awxPolicyConfig.extraVars);
      // Target host: the task's own device. No body override.
      if (await isDbAvailable()) {
        try {
          const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId } });
          if (dev?.hostname) limitHost = dev.hostname;
        } catch {}
      }
      const templateId = awxPolicyConfig.templateId ?? process.env.AWX_TEMPLATE_ID;
      const awxRes = await triggerAwxJob({ playbook, limit: limitHost, extraVars, templateId, dryRun: signedDryRun });
      // P1 Task 12 (BE-020): the launch state decides the answer, and it is
      // re-derived from the adapter's own fields (2xx + ok + a POSITIVE numeric
      // job id) rather than read off an `ok` flag the route used to ignore.
      const { classifyAwxLaunch, awxRefusalResponse } = await import('./awx-receipt.js');
      const decision = classifyAwxLaunch(awxRes);
      if (decision.outcome === 'simulated') {
        // AG-002: a signed dry run records the local simulation only - no job id
        // (none exists), no dispatched notification, and NO fallback agent
        // command below, because "simulate through AWX" must never become "run
        // it on the agent instead".
        const withSim = await updateTask(task.id, where, {
          resultJson: { simulated: true, dryRun: true, resultKind: 'dry_run', awxJobId: null, awxStub: true, awxUrl: null, playbook, limit: limitHost, dispatchedAt: new Date().toISOString(), awxReceipt: awxRes.receipt, extraVars },
        });
        audit('remediation.dispatched', task.id, { windowId: effectiveWindowId, group, orchestrator: 'awx', dryRun: true, simulated: true });
        audit('remediation.awx_dry_run', task.id, { playbook, limit: limitHost, simulated: true, receipt: awxRes.receipt });
        return res.json(signedDryRunDispatchResponse({
          task: withSim,
          exitCode: 0,
          orchestrator: 'awx',
          extra: { playbook, limit: limitHost, window: win, precheck: precheckView, awx: { ...awxRes, jobId: null } },
        }));
      }
      if (decision.outcome === 'refused') {
        // Nothing is on the wire. Release the row, record the REFUSAL (never a
        // `dispatched` event), and answer with the flat {error, code} envelope
        // plus the `awx` discriminator. The task is left `scheduled`, so the
        // operator can retry it once the orchestrator is fixed.
        const reverted = await releaseUnwiredDispatch('remediation.awx_launch_refused', {
          reason: decision.reason, awxStatus: decision.awxStatus, retryable: decision.retryable,
          requestSent: decision.reason !== 'not-configured', templateId: decision.templateId || null,
          limit: limitHost, jobId: null, droppedVarKeys: decision.droppedKeys,
        });
        const refusal = awxRefusalResponse(decision, {
          task: reverted, taskStatus: String(reverted?.status || 'scheduled'),
          orchestrator: 'awx', playbook, limit: limitHost, windowId: effectiveWindowId,
        });
        return res.status(refusal.status).json(refusal.body);
      }
      // Positive receipt: AWX returned 2xx, ok, and a positive numeric job id.
      audit('remediation.dispatched', task.id, { windowId: effectiveWindowId, group, orchestrator: 'awx', dryRun: false, simulated: false, jobId: decision.jobId });
      // Persist AWX jobId into task resultJson for convergence (same POST /:id/result flow)
      const withAwx = await updateTask(task.id, where, {
        resultJson: { awxJobId: decision.jobIdText, awxStub: false, awxUrl: awxRes.url, playbook, limit: limitHost, dispatchedAt: new Date().toISOString(), awxReceipt: awxRes.receipt, extraVars },
      });
      audit('remediation.awx_dispatched', task.id, { jobId: decision.jobId, jobIdText: decision.jobIdText, playbook, limit: limitHost, stub: false, receipt: awxRes.receipt });
      try { const d: any = await import('../integration/dispatcher.js'); await d.dispatch('remediation.awx_dispatched', { task: withAwx, awx: awxRes }); } catch {}
      return res.json({
        task: withAwx, dispatched: true, simulated: false, orchestrator: 'awx', playbook, limit: limitHost,
        window: win, precheck: precheckView,
        awx: { ...awxRes, jobId: decision.jobId, jobIdText: decision.jobIdText },
        awxLaunch: { outcome: decision.outcome, reason: null, retryable: false, requestSent: true, awxStatus: decision.awxStatus, jobId: decision.jobId, templateId: decision.templateId || null, limit: decision.limit || null, extraVarsHash: decision.extraVarsHash, droppedVarKeys: decision.droppedKeys },
      });
    } catch (e: any) {
      // AG-002: a signed dry run NEVER falls back to an agent command. The
      // fallback exists to keep real work moving when the orchestrator is down;
      // using it for a simulation would launch the very work that was asked to
      // be simulated.
      if (signedDryRun) {
        audit('remediation.awx_dry_run_failed', task.id, { error: String(e).slice(0, 200) });
        return res.status(DRY_RUN_UNAVAILABLE_STATUS).json(dryRunUnavailableResponse());
      }
      // P1 Task 12 step 3.4: the agent fallback runs ONLY when the persisted
      // AWX policy explicitly authorizes it. It used to run unconditionally on a
      // throw, so a policy that routes work through AWX could have it silently
      // executed on the agent instead - the operator's routing decision replaced
      // by the server's.
      const allowAgentFallback = awxPolicyConfig?.allowAgentFallback === true;
      if (!allowAgentFallback) {
        const reverted = await releaseUnwiredDispatch('remediation.awx_launch_refused', {
          reason: 'launch-attempt-threw', awxStatus: null, retryable: true, requestSent: false,
          templateId: awxPolicyConfig?.templateId ?? process.env.AWX_TEMPLATE_ID ?? null,
          limit: limitHost, jobId: null, agentFallbackAuthorized: false, error: String(e?.message || e).slice(0, 200),
        });
        return res.status(502).json({
          error: 'The AWX launch could not be attempted and the policy does not authorize an agent fallback. No job was created and the task was not dispatched.',
          code: 'AWX_LAUNCH_ATTEMPT_FAILED',
          dispatched: false,
          triggered: false,
          task: reverted,
          taskStatus: String(reverted?.status || 'scheduled'),
          orchestrator: 'awx',
          playbook,
          limit: limitHost,
          awx: { outcome: 'refused', reason: 'launch-attempt-threw', retryable: true, requestSent: false, awxStatus: null, jobId: null, agentFallbackAuthorized: false },
        });
      }
      // fallback to agent push (authorized by the persisted policy)
      let fallbackDelivery: { delivered: boolean; outcome: string } | null = null;
      try {
        const { publishCommand } = await import('../../worker/command-bus.js');
        const published = await publishCommand(task.deviceId, [commandWireItem(issuedEnvelope!)]);
        fallbackDelivery = { delivered: published.delivered, outcome: published.outcome };
      } catch {}
      return res.json({ task: updated, dispatched: true, orchestrator: 'agent-fallback', window: win, precheck: precheckView, awxError: String(e).slice(0, 200), ...(fallbackDelivery ? { commandDelivery: fallbackDelivery } : {}) });
    }
  }

  // Agent path (default): realtime push if the agent is long-polling
  // (P2 Task 22: local-first bus; `delivered` is the long-poll hand-off)
  //
  // The delivery verdict is reported in the body instead of being discarded.
  // The task row is already durably `dispatched`, so `delivered:false` means
  // the command is QUEUED and collectCommands re-delivers it on the agent's
  // next heartbeat - a normal state, but one the console previously had no way
  // to see, so `dispatched:true` read as "the agent has it".
  let commandDelivery: { delivered: boolean; outcome: string } | null = null;
  try {
    const { publishCommand } = await import('../../worker/command-bus.js');
    const published = await publishCommand(task.deviceId, [commandWireItem(issuedEnvelope)]);
    commandDelivery = { delivered: published.delivered, outcome: published.outcome };
  } catch {}
  res.json(agentDispatchResponse({
    task: updated,
    signedDryRun,
    orchestrator: 'agent',
    extra: { window: win, precheck: precheckView, ...(commandDelivery ? { commandDelivery } : {}) },
  }));
}

// Thin route wrapper - all logic lives in dispatchTaskCore (shared with the
// auto-dispatch worker; production readiness 2026-09-15 GAP1).
remediationRouter.post('/:id/schedule', asyncHandler(async (req, res) => dispatchTaskCore(req, res)));

/**
 * AG-023: the rollout state AT THE MOMENT a self_update result is posted.
 *
 * A self_update result is a STAGING receipt and can never be a rollout receipt.
 * `agent/supervisor/main.go` calls `reportCommandResult` BEFORE
 * `performStagedSwap` and the result body carries no binary digest at all, so
 * this route holds no evidence about which bytes the host is running. The only
 * evidence that exists anywhere on the platform is the per-heartbeat
 * `agentSha256`, and the ONE place that compares it is
 * `maybeSelfUpdateCommand` (modules/inventory/routes.ts).
 *
 * The state below is therefore derived by the SAME exported `selfUpdateState`
 * the heartbeat and the device read use - one derivation, three surfaces, never
 * a second answer - with two inputs taken from facts this route actually has:
 *
 *   pushedAtMs       the command id is `selfupdate-<deviceId>-<ms>`, and that ms
 *                    is the instant the heartbeat ISSUED the push. It is a fact
 *                    read off the request, not a guess.
 *   lastHeartbeatMs  `nowMs`. The device is TALKING to us right now - this very
 *                    POST is the liveness proof - and `maybeSelfUpdateCommand`
 *                    gives the same reason for not trusting the stored
 *                    `Agent.lastHeartbeat` (which the beat that issued the push
 *                    wrote a fraction of a millisecond earlier, so every push
 *                    would be born looking like a restart).
 *
 * `reportedSha256` is null and is NOT a gap in the wiring: the platform does
 * not persist the agent's reported binary hash, so no surface other than the
 * heartbeat can speak about the running binary. With no hash and no silence the
 * honest answer is `unknown` - and that IS the answer that matters, because a
 * host which has just reported "success" is precisely the host whose rollout is
 * still unproven.
 *
 * Never throws and never claims: a result post must be acknowledged even when
 * the derivation cannot run, and a failed derivation must not degrade into a
 * terminal answer.
 */
async function selfUpdateRolloutAt(deviceId: string, pushedAtMs: number): Promise<{ state: string; observed: boolean; expectedSha256: string | null; binaryFile: string | null; note: string }> {
  const unclaimed = {
    state: 'unknown',
    observed: false,
    expectedSha256: null as string | null,
    binaryFile: null as string | null,
    note: 'the rollout state could not be derived on the result path, so nothing is claimed in either direction',
  };
  try {
    if (!(await isDbAvailable())) return unclaimed;
    // Dynamic import, not a static one: modules/inventory/routes.ts imports
    // THIS module, and `remediationRouter` already reaches inventory the same
    // way a few hundred lines below.
    const inv: any = await import('../inventory/routes.js');
    if (typeof inv?.selfUpdateState !== 'function' || typeof inv?.selfUpdateExpectedSha !== 'function') return unclaimed;
    const device: any = await prisma.device.findUnique({ where: { id: deviceId } });
    if (!device) return unclaimed;
    const nowMs = Date.now();
    return inv.selfUpdateState({
      reportedSha256: null,
      expectedSha256: inv.selfUpdateExpectedSha(device),
      binaryFile: typeof inv.agentBinaryFile === 'function' ? inv.agentBinaryFile(device) : null,
      pushedAtMs: Number.isFinite(pushedAtMs) && pushedAtMs > 0 ? pushedAtMs : 0,
      lastHeartbeatMs: nowMs,
      nowMs,
    });
  } catch {
    return unclaimed;
  }
}

remediationRouter.post('/:id/result', asyncHandler(async (req, res) => {
  const bodyErr = validateBody(req.body, { strings: ['stdout', 'preHash', 'postHash', 'attestationSig', 'nonce', 'kernelState', 'resultKind'], numbers: ['rawExitCode'], booleans: ['simulated', 'rebootRequired'], objects: ['managers', 'resultProof', 'pkgPreflight'] });
  if (bodyErr) return res.status(400).json({ error: bodyErr, code: 'VALIDATION' });
  if (typeof req.body?.exitCode !== 'number' || !Number.isFinite(req.body.exitCode)) return res.status(400).json({ error: 'exitCode must be a finite number', code: 'VALIDATION' });
  // AG-003: provenance is now a DEVICE-SIGNED PROOF over the canonical result
  // bytes, bound to one command nonce. `attestationSig` survives only as a
  // legacy shape check: a well-formed string is not evidence, and this route no
  // longer records one as an attestation of anything.
  const rawSig: unknown = req.body?.attestationSig;
  const sentSig = typeof rawSig === 'string' ? rawSig : '';
  if (sentSig !== '' && !/^ed25519:[A-Za-z0-9_-]+$/.test(sentSig)) {
    return res.status(400).json({ error: 'attestationSig must be empty or match /^ed25519:[A-Za-z0-9_-]+$/', code: 'VALIDATION' });
  }
  // Agent self-update results: not remediation tasks (the gate already
  // identity-checked the device embedded in the id) — record the outcome in
  // the audit chain and acknowledge, without touching remediation tables.
  const selfUpdate = /^selfupdate-(.+)-(\d+)$/.exec(req.params.id);
  if (selfUpdate) {
    const deviceId = selfUpdate[1];
    markAlive(deviceId); // command result = liveness proof for the device
    // AG-023: an exit code is a STAGING receipt, not a rollout receipt, and
    // this route must not turn one into the other.
    //
    // The agent reports the self_update result BEFORE `performStagedSwap` and
    // the payload carries no binary digest, so `exitCode === 0` says the
    // artifact was downloaded, hash-checked and staged - nothing about whether
    // the swapped process is running. The event it used to write
    // (`agent.self_update_succeeded`) was therefore a green an operator could
    // read for a host that never swapped, and the row's rule is explicit:
    // `verified` is the ONLY terminal state and the ONLY one that emits a
    // success event, and that receipt belongs to the heartbeat that OBSERVES
    // the expected `agentSha256`. This route now writes the staging receipt it
    // can actually attest, and the response names the receipt that is still
    // outstanding, so the absence of a green is a stated fact rather than a
    // silence.
    const staged = req.body.exitCode === 0;
    const rollout = await selfUpdateRolloutAt(deviceId, Number(selfUpdate[2]));
    audit(
      staged ? 'agent.self_update_staged' : 'agent.self_update_failed',
      req.params.id,
      {
        deviceId,
        exitCode: req.body.exitCode,
        // What the exit code actually attests, stated as data so a reader of
        // the chain does not have to know the agent's report ordering.
        staged,
        // ...and what it does not attest, in the same record.
        rolloutComplete: false,
        rolloutState: rollout.state,
        rolloutObserved: rollout.observed,
        awaited: 'a heartbeat carrying agentSha256 equal to the expected digest, which is recorded as agent.self_update_verified',
        expectedSha256: rollout.expectedSha256,
        stdout: String(req.body.stdout || '').slice(0, 200),
      },
    );
    // `ok: true` is the PROTOCOL acknowledgement - the result was accepted -
    // and is deliberately kept: the agent treats a non-2xx as "post failed" and
    // retries. The rollout verdict travels beside it, not inside it.
    return res.json({
      ok: true,
      kind: 'self_update',
      staged,
      rolloutComplete: false,
      rolloutState: rollout.state,
      rolloutObserved: rollout.observed,
      expectedSha256: rollout.expectedSha256,
      awaited: 'agent.self_update_verified',
      note: rollout.note,
    });
  }
  const found = await loadTask(req.params.id);
  if (!found) {
    // Posture commands (audit requests + posture remediations) are NOT
    // RemediationTasks - the agent posts their results generically, so
    // resolve them here (posture module owns the lifecycle update).
    try {
      const pm = await import('../posture/routes.js');
      const handled = await pm.handlePostureCommandResult(req.params.id, req.body, {
        deviceIdentity: String((req.headers['x-vmr-cert-fingerprint'] || '')).trim() !== '',
      });
      if (handled && typeof handled === 'object' && (handled as any).refused) {
        const refusal = (handled as any).refused;
        return res.status(refusal.status).json({ error: refusal.error, code: refusal.code });
      }
      if (handled) {
        const rj: any = req.body || {};
        return res.json({ ok: true, kind: 'posture', exitCode: rj.exitCode });
      }
      // BE-067. This `catch {}` was the SAME defect one layer up, and fixing
      // only `handlePostureCommandResult` would have left the 404 standing: the
      // throw would have been swallowed here and the very next line would still
      // have answered `404 NOT_FOUND` for a command that exists. A boundary can
      // be correct while the read underneath it is still silent — this is the
      // caller half of that sentence.
      //
      // A `VmrError` from the posture module is a DELIBERATE answer (a proof
      // rejection, or the 503 `DB_UNAVAILABLE` its now-honest read raises), so
      // it is re-thrown to the flat funnel rather than converted into an
      // existence claim. Anything else is a bug in this module and is logged
      // before it, because a bare `catch {}` here made an entire class of
      // failures indistinguishable from an unknown command id.
    } catch (e: any) {
      if (e instanceof VmrError) throw e;
      warn('posture result dispatch', e, 200);
      throw e;
    }
    // A delivery-only scan envelope uses the Scan row id as its `taskId`
    // (modules/scan/routes.ts). The agent posts a result for every executed
    // action, so every operator-triggered scan used to end with
    // `reported <scanId> -> 404` even though the inventory push had already
    // completed it. Acknowledge the result for the scan's OWN device, and only
    // for a device-authenticated request. The scan's lifecycle stays owned by
    // the inventory push (and the watchdog), so this writes no status: a
    // result that arrives before the inventory is not proof the scan landed.
    const authDeviceId = String((req as any).authDeviceId || '').trim();
    if (authDeviceId) {
      const scan = await withDb(
        () => prisma.scan.findUnique({ where: { id: req.params.id }, select: { id: true, deviceId: true } }),
        async () => null,
      );
      if (scan && String(scan.deviceId) === authDeviceId) {
        markAlive(authDeviceId);
        try {
          const a: any = await import('../audit/routes.js');
          await a.appendAudit({
            action: 'scan.result_acknowledged',
            targetType: 'scan',
            targetId: scan.id,
            afterJson: {
              deviceId: authDeviceId,
              exitCode: req.body.exitCode,
              note: 'delivery-only scan envelope; completion is recorded by the inventory push',
            },
          });
        } catch { /* audit is fail-closed elsewhere; an ack must not 503 on it */ }
        return res.json({ ok: true, kind: 'scan', exitCode: req.body.exitCode });
      }
    }
    return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  }
  const { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  let { exitCode, stdout, preHash, postHash } = req.body;
  // Correct preHash = sha256(JSON(preState)) — not action string (F05 fix)
  const parsedRollback: any = parseJsonField(task.rollbackJson);
  const parsedParams: any = parseJsonField(task.paramsJson);
  const preState = parsedRollback?.preState || parsedParams || {};
  const correctPreHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(preState)).digest('hex');
  const finalPreHash = correctPreHash;
  const finalPostHash = postHash || ('sha256:' + crypto.createHash('sha256').update(stdout ? String(stdout) : JSON.stringify({ exitCode })).digest('hex').slice(0, 32));
  // wusa exit 3010 = installed + reboot required — a SUCCESS for OS patching
  // (auto-rebooting fleet hosts is not the platform's call; operators reboot).
  const rebootRequired = exitCode === 3010;
  const claimsSuccess = exitCode === 0 || rebootRequired;

  // --- AG-003: the device-signed result gate -------------------------------
  //
  // This runs BEFORE every guard, every write and every status transition - and
  // that ordering is the whole point: a refused result must leave task, finding,
  // evidence, breaker and device state exactly as they were, including the
  // `lateResult` forensics a cancelled/terminal task would otherwise absorb
  // straight from an unverified caller.
  //
  //   device identity (cert fingerprint)  -> a fresh, command-bound,
  //                                         device-signed proof is REQUIRED for
  //                                         a success; a failure may be
  //                                         reported unsigned (it fixes nothing)
  //   write-role operator JWT             -> recorded as operator-claimed, never
  //                                         as device evidence (the platform
  //                                         cannot verify what a human typed)
  //
  // Anything that fails here is preserved as a diagnostic audit event and never
  // relabelled as verified evidence.
  const deviceIdentity = String((req.headers['x-vmr-cert-fingerprint'] || '')).trim() !== '';
  const proofBody: any = (req.body?.resultProof && typeof req.body.resultProof === 'object' && !Array.isArray(req.body.resultProof)) ? req.body.resultProof : null;
  const refuse = async (status: number, code: string, message: string, detail: any = {}) => {
    try { await audit('remediation.result_proof_rejected', task.id, { code, deviceId: task.deviceId, action: task.action, exitCode, ...detail }); } catch {}
    return res.status(status).json({ error: message, code, status: task.status, task: serializeTask(task) });
  };
  const purgeParams = (parsedParams as any)?.purge === true || (parsedParams as any)?.kernelPinned === true;
  // AG-030: the kernel-purge rule, checked BEFORE the nonce is consumed. "I
  // purged the kernel family" is only a fact when the device SIGNED that the
  // purged family is not the kernel it is running. It has to precede the store
  // call so a refused purge does not burn the device's one shot at that
  // delivery.
  //
  // Two properties this block now guarantees:
  //
  //  1. The state it reads is the SIGNED one and nothing else. An unsigned
  //     top-level `kernelState` in the body is never consulted - it is a caller
  //     field an attacker can type, and reading it is what let a forged
  //     "not-running" upgrade a claim the device never proved. The store then
  //     verifies the signature over exactly the bytes this check read, so a
  //     proof forged to slip past is refused one line later with no transition.
  //  2. `not-running` is the ONLY state that can back a purge success. `unknown`
  //     is unproven and gets its own stable 422; `running` (the purged family IS
  //     the running one) and a missing or unrecognized state are unverified
  //     claims. Accepting `running` is what let a purge success be recorded as a
  //     fix while contradicting itself.
  const signedKernelState = proofBody && typeof proofBody.kernelState === 'string' ? proofBody.kernelState : '';
  let receipt: any = null;
  let deviceProven = false;
  let resultPkgPreflight = req.body?.pkgPreflight;
  let resultManagers = req.body?.managers;
  if (purgeParams && claimsSuccess) {
    if (signedKernelState === 'unknown') {
      try { await audit('remediation.result_proof_rejected', task.id, { code: 'KERNEL_STATE_UNKNOWN', deviceId: task.deviceId, action: task.action, exitCode, kernelState: 'unknown' }); } catch {}
      return res.status(422).json({ error: 'kernel state is unknown; purge refused', code: 'KERNEL_STATE_UNKNOWN' });
    }
    if (signedKernelState !== 'not-running') {
      return refuse(409, 'KERNEL_STATE_UNVERIFIED', `Refusing a kernel-purge success: the device must sign kernelState:"not-running" to prove the running kernel is not the purged family (got ${signedKernelState || 'nothing signed'})`, { kernelState: signedKernelState || null });
    }
  }
  if (deviceIdentity || proofBody) {
    if (!proofBody) {
      if (claimsSuccess) {
        return refuse(401, 'RESULT_PROOF_REQUIRED', 'Device result claims success without a device-signed proof - the server never signs a result on a caller\'s behalf', { claimsSuccess: true });
      }
    } else {
      const claimedNonce = typeof proofBody.nonce === 'string' ? proofBody.nonce : '';
      const bodyNonce = typeof req.body?.nonce === 'string' ? req.body.nonce : '';
      if (!claimedNonce) {
        return refuse(400, 'RESULT_NONCE_REQUIRED', 'resultProof must name the command nonce it answers');
      }
      if (bodyNonce && bodyNonce !== claimedNonce) {
        return refuse(400, 'RESULT_NONCE_MISMATCH', 'body nonce does not match the signed resultProof nonce');
      }
      const acceptedResultKind = String(proofBody.resultKind || (req.body?.resultKind === 'dry_run' ? 'dry_run' : 'execution'));
      const signedFieldsMismatch =
        (req.body?.resultKind !== undefined && req.body.resultKind !== acceptedResultKind)
        || (req.body?.simulated !== undefined && req.body.simulated !== (proofBody.simulated === true))
        || (req.body?.kernelState !== undefined && String(req.body.kernelState ?? '') !== String(proofBody.kernelState ?? ''))
        || (req.body?.rawExitCode !== undefined && req.body.rawExitCode !== (proofBody.rawExitCode ?? null))
        || (req.body?.rebootRequired !== undefined && req.body.rebootRequired !== (proofBody.rebootRequired === true));
      if (signedFieldsMismatch) {
        return refuse(409, 'COMMAND_RESULT_CONFLICT', 'signed result fields do not match the submitted result');
      }
      const hasPkgPreflight = !!req.body?.pkgPreflight && typeof req.body.pkgPreflight === 'object' && !Array.isArray(req.body.pkgPreflight);
      if (hasPkgPreflight && proofBody.version !== 2) {
        return refuse(400, 'PKG_PREFLIGHT_UNSIGNED', 'Structured pkgPreflight requires a version 2 device-signed result proof');
      }
      const pkgPreflightHash = hasPkgPreflight ? computePkgPreflightHash(req.body.pkgPreflight) : '';
      const receiptResult: any = {
        exitCode, stdout: redactPersistedStream(stdout, 'result.evidence', task.id), preHash: finalPreHash, postHash: finalPostHash,
        ...(hasPkgPreflight ? { pkgPreflight: req.body.pkgPreflight, pkgPreflightHash } : {}),
      };
      if (req.body?.managers && typeof req.body.managers === 'object' && !Array.isArray(req.body.managers)) receiptResult.managers = req.body.managers;
      try {
        const accepted = await acceptCommandResult({
          taskId: String(task.id),
          deviceId: String(task.deviceId),
          tenantId: task.tenantId ?? null,
          action: String(task.action),
          nonce: claimedNonce,
          resultKind: req.body?.resultKind ?? acceptedResultKind,
          simulated: req.body?.simulated ?? (proofBody.simulated === true),
          kernelState: String(req.body?.kernelState ?? proofBody.kernelState ?? '') || null,
          exitCode: Number(exitCode),
          rawExitCode: req.body?.rawExitCode ?? proofBody.rawExitCode ?? null,
          rebootRequired: req.body?.rebootRequired ?? (proofBody.rebootRequired === true),
          pkgPreflightHash,
          preHash: finalPreHash,
          postHash: finalPostHash,
          proof: proofBody,
          attestation: 'device',
          resultJson: receiptResult,
        }, {});
        receipt = accepted.receipt;
        deviceProven = true;
        if (accepted.replay) {
          const storedResult = parseJsonField(receipt?.resultJson);
          const replayTask = accepted.task || task;
          const receiptIdentity = String(receipt?.taskId || '') === String(task.id)
            && String(receipt?.deviceId || '') === String(task.deviceId)
            && String(receipt?.tenantId ?? '') === String(task.tenantId ?? '');
          const currentKey = receiptIdentity ? await findDeviceResultKey({ deviceId: String(task.deviceId) }) : null;
          // F-07/replay: the receipt remembers the public key that authenticated
          // it. A device may rotate before an unapplied receipt is replayed;
          // verifying with only the CURRENT key would strand the real result.
          const replayPublicKey = String(receipt?.resultPublicKeyB64 || '') || String(currentKey?.publicKeyB64 || '');
          const proofAuthenticated = !!replayPublicKey && verifyResultProof(proofBody, {
            taskId: String(task.id), deviceId: String(task.deviceId), tenantId: task.tenantId ?? null,
            action: String(task.action), nonce: claimedNonce,
          }, replayPublicKey);
          const receiptCompletedAt = receipt?.completedAt instanceof Date
            ? receipt.completedAt.toISOString()
            : String(receipt?.completedAt || '');
          const sameResult = receiptIdentity
            && proofAuthenticated
            && !!storedResult
            && isDeepStrictEqual(storedResult, receiptResult)
            && Number(receipt?.exitCode) === Number(exitCode)
            && String(receipt?.signature || '') === String(proofBody.signature || '')
            && Date.parse(receiptCompletedAt) === Date.parse(String(proofBody.completedAt || ''))
            && Number(receipt?.rawExitCode ?? exitCode) === Number(proofBody.rawExitCode ?? exitCode)
            && String(receipt?.action || '') === String(task.action)
            && String(receipt?.resultKind || '') === acceptedResultKind
            && Boolean(receipt?.simulated) === (proofBody.simulated === true)
            && Boolean(receipt?.rebootRequired) === (proofBody.rebootRequired === true)
            && String(receipt?.kernelState || '') === String(proofBody.kernelState || '')
            && String(receipt?.preHash || '') === finalPreHash
            && String(receipt?.postHash || '') === finalPostHash;
          if (sameResult && (OPEN_TASK_STATUSES as readonly string[]).includes(String(replayTask?.status || ''))) {
            // The receipt committed but the preceding state transition did not
            // (for example its durable audit failed). Resume only from the
            // already-authenticated stored payload, never the replay request.
            stdout = String(storedResult.stdout || '');
            resultPkgPreflight = storedResult.pkgPreflight;
            resultManagers = storedResult.managers;
            markAlive(task.deviceId);
            try { await audit('remediation.result_replay', task.id, { deviceId: task.deviceId, receiptId: receipt?.id || null, exitCode, recovered: true }); } catch {}
          } else {
            markAlive(task.deviceId);
            try { await audit('remediation.result_replay', task.id, { deviceId: task.deviceId, receiptId: receipt?.id || null, exitCode, recovered: false }); } catch {}
            return res.status(409).json({ error: 'This command delivery already carries a result receipt', code: 'RESULT_REPLAY', receiptId: receipt?.id || null, status: replayTask?.status || task.status, task: serializeTask(replayTask || task) });
          }
        }
      } catch (e: any) {
        const code = String(e?.code || 'COMMAND_RESULT_PROOF_INVALID');
        const status = Number(e?.status || 401);
        return refuse(status, code, String(e?.message || 'result proof rejected'));
      }
    }
  }
  markAlive(task.deviceId); // a result that got this far is a real device check-in
  // Cancelled tasks never accept late results: work already on the host ran
  // out (no remote abort), but its outcome must not flip operator intent.
  // Keep the agent stdout for forensics, audit the attempt, answer 409.
  if (String((task as any)?.status) === 'cancelled') {
    // Forensics from an UNPROVEN device result are still unproven: only an
    // operator post or a verified receipt may write into the task row.
    if (!deviceIdentity || deviceProven) {
      try {
        const cur: any = parseJsonField((task as any)?.resultJson) || {};
        const late = { exitCode: req.body?.exitCode, stdout: redactPersistedStream(req.body?.stdout, 'result.late_after_cancel', task.id), receivedAt: new Date().toISOString(), attested: deviceProven };
        await updateTask(task.id, where, { resultJson: { ...cur, lateResult: late } });
      } catch {}
    }
    try { await audit('remediation.result_after_cancel', task.id, { exitCode: req.body?.exitCode, attested: deviceProven }); } catch {}
    return res.status(409).json({ error: 'Task was cancelled — late result kept for forensics only, task stays cancelled', code: 'CANCELLED' });
  }
  // M1: every other terminal status is also final. A late/duplicate result
  // (notably failed→success after a timeout sweeper, or success→failed on a
  // re-post) must not resurrect or flip operator-visible state — same
  // forensics-only contract as cancelled. Live statuses (scheduled/
  // dispatched/executing/pending_approval) still accept the agent's result.
  const RESULT_TERMINAL = ['success', 'failed', 'verified', 'verified_fixed', 'rolled_back', 'rejected', 'verify_failed'];
  if (RESULT_TERMINAL.includes(String((task as any)?.status))) {
    if (!deviceIdentity || deviceProven) {
      try {
        const cur: any = parseJsonField((task as any)?.resultJson) || {};
        const late = { exitCode: req.body?.exitCode, stdout: redactPersistedStream(req.body?.stdout, 'result.late_after_terminal', task.id), receivedAt: new Date().toISOString(), attested: deviceProven };
        await updateTask(task.id, where, { resultJson: { ...cur, lateResult: late } });
      } catch {}
    }
    try { await audit('remediation.result_after_terminal', task.id, { exitCode: req.body?.exitCode, status: task.status, attested: deviceProven }); } catch {}
    return res.status(409).json({ error: `Task already ${task.status} — late result kept for forensics only, status stays ${task.status}`, code: 'CONFLICT', status: task.status });
  }
  // Provenance is now honest by construction: a receipt means a verified DEVICE
  // signature exists; an operator post says so; anything else certifies nothing.
  // The old server-signed fallback (signEvidencePair over the hash pair) is gone:
  // the server signing a caller's success is the exact hole AG-003 closes.
  const attestation = attestationFor({ deviceProven, deviceIdentity });
  const finalSig = deviceProven ? String(proofBody?.signature || '') : '';
  const resultJson: any = {
    exitCode, stdout: redactPersistedStream(stdout, 'result.evidence', task.id), preHash: finalPreHash, postHash: finalPostHash, attestationSig: finalSig, attestation,
    receivedAt: new Date().toISOString(),
  };
  if (resultPkgPreflight && typeof resultPkgPreflight === 'object' && !Array.isArray(resultPkgPreflight)) {
    resultJson.pkgPreflight = resultPkgPreflight;
    resultJson.pkgPreflightHash = computePkgPreflightHash(resultPkgPreflight);
  }
  if (receipt) {
    resultJson.resultReceiptId = receipt.id || null;
    resultJson.proofVerifiedAt = receipt.verifiedAt ? new Date(receipt.verifiedAt).toISOString() : null;
    // The VERIFIED device proof travels with the row so downstream consumers -
    // notably the evidence bundle, which has no access to the original request -
    // can prove the result rather than re-assert it. It is present only when a
    // receipt exists, i.e. only when the signature was actually checked.
    resultJson.resultProof = proofBody ?? null;
  }

  // Server-side tool-missing guard (belt-and-braces with the agent wrapper):
  // an exit-0 result whose stdout proves the package manager never ran
  // ("winget not recognized", "command not found", "No such file or
  // directory" for the manager binary, exit 127) is NOT a success — the
  // live E2E caught exactly this recorded as success/exitCode 0. Coerce a
  // reported success to failed with a machine-readable errorCode so queues
  // stop overstating. An already-failed result carrying the same signals
  // (notably exit 127) keeps failed but is still tagged TOOL_MISSING for
  // forensics. Persisted in resultJson and surfaced on the task row.
  let status = (exitCode === 0 || rebootRequired) ? 'success' : 'failed';
  let errorCode: string | null = null;
  {
    const { stdoutIndicatesMissingTool, isToolMissingExit } = await import('../../lib/auto-verify.js');
    const stdoutStr = String(resultJson.stdout || '');
    const toolMissing = stdoutIndicatesMissingTool(stdoutStr) || isToolMissingExit(exitCode);
    if (toolMissing) {
      if (status === 'success') status = 'failed';
      errorCode = 'TOOL_MISSING';
      resultJson.errorCode = errorCode;
      resultJson.errorDetail = 'Result stdout/exit shows the package manager command was not found — nothing was installed. Install winget/choco (Windows) or check PATH, then retry.';
    }
  }
  // F-02: a successful apt update whose post-attempt policy says the installed
  // identity is also the candidate, and that candidate is below the task's
  // target, cannot fix the finding. Park it immediately rather than waiting for
  // a rescan. A 3010 is exempt: the installed change is real and only activation
  // is pending. Missing/old-agent facts fail open.
  let candidateFailure: CandidateVerdict | null = null;
  if (!errorCode && status === 'success' && task.action === 'pkg_update' && !rebootRequired && resultJson.pkgPreflight && deviceProven && receipt && task.dryRun !== true && proofBody?.simulated !== true) {
    const targetPkg = String((parsedParams as any)?.pkg || (parsedParams as any)?.name || '').trim();
    let targetVersion = candidateTargetVersionFor(parsedParams, null, null);
    if (!targetVersion && task.findingId && where === 'db' && await isDbAvailable()) {
      try {
        const findingForTarget: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
        targetVersion = candidateTargetVersionFor(parsedParams, parseJsonField(findingForTarget?.evidenceJson), findingForTarget?.vulnerability);
      } catch { /* no target means the candidate fact cannot block */ }
    }
    const verdict = candidateVerdict({ pkgPreflight: resultJson.pkgPreflight, targetVersion, targetPkg });
    if (verdict.blocks) {
      candidateFailure = verdict;
      status = 'verify_failed';
      errorCode = 'CANDIDATE_BELOW_TARGET';
      const detail = `the host's configured apt candidate ${verdict.candidate} is below the required ${verdict.target}, and that candidate is already installed`;
      resultJson.errorCode = errorCode;
      resultJson.errorDetail = detail;
      resultJson.verification = {
        checkedAt: new Date().toISOString(), taskId: task.id, method: 'candidate-preflight', verified: false,
        installedVersion: verdict.installed, targetVersion: verdict.target, candidateVersion: verdict.candidate,
        candidateVerdict: verdict,
      };
      resultJson.verifyFailed = {
        reason: 'candidate-below-target', detail,
        candidate: verdict.candidate, target: verdict.target, installed: verdict.installed, observedAt: verdict.observedAt,
      };
    }
  }
  // R3 MSU applicability classification: a patch_install whose host proves
  // the update is NOT APPLICABLE (wusa 0x80240017 / DISM Error 50) is
  // classified, not generically failed — the operator stops burning approval
  // cycles on a doomed KB. The linked finding (open/triaged only — allowlist,
  // so in_progress/failed/verified/dismissed rows are never touched) is
  // auto-suppressed with an audit note; reversible by manual triage.
  // Fail-soft throughout: classification and suppression must never break
  // result ingest (the result post is the agent's only ack path).
  if (!errorCode && task.action === 'patch_install') {
    try {
      const { stdoutIndicatesNotApplicable, isNotApplicableExit } = await import('../../lib/auto-verify.js');
      const notApplicable = isNotApplicableExit(exitCode) || stdoutIndicatesNotApplicable(String(stdout || ''));
      if (notApplicable) {
        errorCode = 'NOT_APPLICABLE';
        resultJson.errorCode = errorCode;
        const kb = String((parsedParams as any)?.kb || 'this KB');
        resultJson.errorDetail = `${kb} is not applicable to this host (wusa 0x80240017 / DISM Error 50) — wrong build/edition, already superseded, or servicing stack too old. No change was made; pick a build-accurate KB.`;
        try {
          const fid = (task as any).findingId;
          if (fid && where === 'db' && await isDbAvailable()) {
            const frow: any = await prisma.finding.findUnique({ where: { id: fid } });
            // P1 Task 6: the auto-suppression is a finding STATE change, so it
            // carries the task's target identity like every other promotion. A
            // result from this host proving "KB not applicable" says nothing
            // about a finding on a different host - suppressing that one would
            // hide a live CVE in a fleet the operator never touched.
            if (frow && String(frow.deviceId) === String(task.deviceId) && ['open', 'triaged'].includes(String(frow.status))) {
              const { triageFindingById } = await import('../vuln/routes.js');
              await triageFindingById(fid, {
                role: 'SuperAdmin', actorId: null, status: 'dismissed',
                dismissedReason: `[auto-suppress] ${kb} not applicable to this host build (wusa 0x80240017 / DISM 50) — the CVE↔KB mapping assumed a different build; re-map the CVE or reopen manually.`,
              });
            }
          }
        } catch { /* suppression must never break result ingest */ }
      }
    } catch { /* classification must never break result ingest */ }
  }
  if (rebootRequired) resultJson.rebootRequired = true;
  // registry_set prior-value capture (field-test round 3): the agent echoes
  // the pre-change value (`oldValue=...` / `oldMissing=1`) it read before
  // writing. Fold it into rollbackJson.preState so a later rollback restores
  // what was actually there instead of replaying the intended write.
  if (task.action === 'registry_set' && where === 'db' && await isDbAvailable()) {
    try {
      const sout = String(stdout || '');
      const oldLine = sout.split(/\r?\n/).find((l: string) => l.startsWith('oldValue='));
      const oldMissing = /(^|\n)oldMissing=1(\s|$)/.test(sout);
      if (oldLine || oldMissing) {
        const cur: any = parseJsonField(task.rollbackJson) || {};
        const merged = { ...cur, preState: { ...(cur.preState || {}), ...(oldLine ? { oldValue: oldLine.slice('oldValue='.length) } : {}), ...(oldMissing ? { oldMissing: true } : {}) } };
        resultJson.rollbackCapture = merged.preState;
        await prisma.remediationTask.update({ where: { id: task.id }, data: { rollbackJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any } }).catch(() => {});
      }
    } catch { /* capture is additive; a miss only degrades rollback to best-effort */ }
  }
  // Dependency-conflict surfacing (field-test round 3): `pip install X==new`
  // exits 0 while printing "ERROR: flask 2.0.1 requires ..." lines - the
  // upgrade landed but broke consumers. Flag for review without changing the
  // honest exit-code verdict (verification still judges the real version).
  if (status === 'success' && ['pip_update', 'npm_update'].includes(task.action) && /\bERROR:/.test(String(stdout || ''))) {
    resultJson.needsAttention = 'dependency-conflicts';
  }
  // NIT: offline bundles install via native managers (dpkg/rpm/apk/pacman) —
  // an exit-0 install can still break consumers (dpkg "dependency problems",
  // rpm "Failed dependencies"). Flag for review without changing the honest
  // exit-code verdict, same contract as the pip/npm branch above.
  if (status === 'success' && task.action === 'offline_pkg_install' && /dependency problems|failed dependencies|depends on .*not (going to be|installed)|breaks existing|\bERROR:/i.test(String(stdout || ''))) {
    resultJson.needsAttention = 'dependency-conflicts';
  }
  if (status === 'success' && resultJson.needsAttention) {
    try { await audit('remediation.needs_attention', task.id, { reason: resultJson.needsAttention, deviceId: task.deviceId }); } catch {}
  }
  // P0 race fix: claim the row only while it is still live. The guard reads
  // above (cancelled/terminal branches) race a concurrent cancel (or the
  // timeout sweeper): without CAS the late result below would stomp operator
  // intent back to success/failed. A lost claim re-reads for an honest 409
  // with the late result kept for forensics; the winner's side effects
  // (finding promotion, breaker feed) already ran, so this path returns.
  const RESULT_LIVE: string[] = [...OPEN_TASK_STATUSES];
  let updated: any = null;
  let candidateFailureCommitted = false;
  if (where === 'db' && candidateFailure) {
    const isSqlite = isSqliteUrl();
    const committed = await withDurableWrite(
      async (tx: any) => {
        const claimed = await tx.remediationTask.updateMany({
          where: { id: task.id, status: { in: RESULT_LIVE } },
          data: { resultJson: (isSqlite ? JSON.stringify(resultJson) : resultJson) as any, status, updatedAt: new Date() },
        });
        if (Number(claimed?.count || 0) !== 1) return false;
        await recordTerminalVerificationFailureInTx(tx, task, resultJson, 'candidate-below-target', resultJson.verification || {});
        return true;
      },
      () => null,
      () => false,
      { op: 'remediation candidate result ingest' },
    );
    if (committed) {
      candidateFailureCommitted = true;
      updated = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then(t => t && serializeTask(t));
    }
  } else if (where === 'db' && await isDbAvailable()) {
    try {
      const isSqlite = isSqliteUrl();
      const r = await prisma.remediationTask.updateMany({
        where: { id: task.id, status: { in: RESULT_LIVE } },
        data: { resultJson: (isSqlite ? JSON.stringify(resultJson) : resultJson) as any, status, updatedAt: new Date() },
      });
      if (r.count === 1) updated = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then(t => t && serializeTask(t));
    } catch { /* fall through to conflict re-read */ }
  } else if (where === 'memory') {
    const mem: any[] = (remediationRouter as any).memoryTasks || [];
    const m = mem.find((x: any) => x.id === task.id);
    if (m && isOpenTaskStatus(m.status)) {
      Object.assign(m, { resultJson, status, updatedAt: new Date().toISOString() });
      updated = m;
    }
  }
  if (!updated) {
    const now = await loadTask(task.id);
    const st = now ? String((now.task as any)?.status) : 'missing';
    try {
      if (now) {
        const cur: any = parseJsonField((now.task as any)?.resultJson) || {};
        const late = { exitCode: req.body?.exitCode, stdout: redactPersistedStream(req.body?.stdout, 'result.late_after_lost_race', now.task?.id), receivedAt: new Date().toISOString() };
        await updateTask(task.id, now.where, { resultJson: { ...cur, lateResult: late } });
      }
    } catch {}
    try { await audit(st === 'cancelled' ? 'remediation.result_after_cancel' : 'remediation.result_after_terminal', task.id, { exitCode: req.body?.exitCode, status: st }); } catch {}
    if (st === 'cancelled') return res.status(409).json({ error: 'Task was cancelled — late result kept for forensics only, task stays cancelled', code: 'CANCELLED' });
    return res.status(409).json({ error: `Task already ${st} — late result kept for forensics only, status stays ${st}`, code: 'CONFLICT', status: st });
  }
  // Failed execution surfaces on the finding too (no zombie in_progress):
  // 'failed' is a reopenable state, so the next scan that still sees the vuln
  // brings the finding back to open automatically (production readiness 2026-09-15).
  // NOT_APPLICABLE is excluded by contract: a build-mismatched update was never
  // an attempt on THIS finding - the finding keeps its state so another KB can
  // be picked (see not-applicable.test.ts).
  if (status === 'verify_failed' && errorCode === 'CANDIDATE_BELOW_TARGET') {
    if (!candidateFailureCommitted) await recordTerminalVerificationFailure(task, resultJson, 'candidate-below-target', resultJson.verification || {});
  } else if (status === 'failed' && resultJson.errorCode !== 'NOT_APPLICABLE') {
    await promoteLinkedFinding(task, 'failed', ['in_progress', 'remediation_approved']);
  }
  // R1 manager-capability feedback loop: the agent may carry fresh manager
  // facts in the result (it just mirror-provisioned a manager mid-task).
  // Reconcile them into Agent.managersJson so the NEXT schedule-gate read
  // sees reality — no agent restart needed. Best-effort telemetry: never
  // fails the result post.
  try {
    const freshManagers = sanitizeManagerFacts(resultManagers);
    if (freshManagers && where === 'db' && await isDbAvailable()) {
      const devRow: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
      const agentRow: any = (devRow as any)?.agent;
      if (agentRow) {
        const merged = mergeManagerFacts((agentRow as any).managersJson, freshManagers);
        await prisma.agent.update({ where: { id: agentRow.id }, data: { managersJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any } });
      }
    }
  } catch { /* telemetry reconcile must never break result ingest */ }
  if (status !== 'verify_failed') {
    audit(status === 'success' ? 'remediation.succeeded' : 'remediation.failed', task.id, { exitCode, preHash: finalPreHash, ...(errorCode ? { errorCode } : {}) });
    dispatch(status === 'success' ? 'remediation.succeeded' : 'remediation.failed', { task: updated });
  }
  // Circuit breaker feed: every terminal outcome feeds the auto-rem breaker
  // (successes roll the per-device consecutive counter back; failures/timeouts
  // advance it and count toward the fleet failure-rate window). uninstall_agent
  // is excluded — it is operator-initiated device removal, not auto-remediation.
  if (task.action !== 'uninstall_agent') {
    try {
      const { getRemediationBreaker } = await import('./breaker-instance.js');
      getRemediationBreaker().record(task.deviceId, task.action, status === 'success' ? 'success' : 'failed');
    } catch (bkErr) {
        warn('remediation breaker', bkErr, 150);
    }
  }
  // Auto-verify chain (production readiness 2026-09-15, GAP5): a fresh scan
  // is requested on EVERY success, independent of the auto_verify_remediation
  // toggle - the toggle gates only the automatic verified_fixed flip. Before,
  // turning auto-verify off silently stopped rescans too, so findings/KBs
  // stayed unverifiable without any operator noticing.
  if (status === 'success' && task.action !== 'uninstall_agent') {
    try {
      const scan: any = await prisma.scan.create({ data: { deviceId: task.deviceId, status: 'requested' } as any });
      await audit('remediation.auto_scan_requested', task.id, { deviceId: task.deviceId, ...(scan?.id ? { scanId: scan.id } : {}) });
    } catch {}
  }

  // uninstall_agent confirmed: the agent self-uninstalled — remove the device row now
  // (Prisma cascade drops agent/software/findings/scans/tasks). A failed uninstall
  // leaves the device in place so the operator can retry or force-delete.
  //
  // AG-003: the deletion is gated on a VERIFIED DEVICE PROOF. An unsigned result
  // (or an operator-claimed one) must never be able to remove a device row from
  // the platform: uninstall is irreversible, and a forged "I uninstalled myself"
  // is exactly the claim a receipt exists to rule out. Unverified → audited, kept.
  if (task.action === 'uninstall_agent' && status === 'success' && !deviceProven) {
    try {
      await audit('remediation.uninstall_not_verified', task.id, {
        deviceId: task.deviceId,
        exitCode,
        attestation,
        reason: 'uninstall result carries no verified device proof - the device row was kept',
      });
    } catch {}
    return res.json({ task: updated, uninstallVerified: false });
  }
  if (task.action === 'uninstall_agent' && status === 'success' && deviceProven) {
    try {
      const auditMod: any = await import('../audit/routes.js');
      const auditDevice = (afterJson: any) => auditMod.appendAudit({ action: 'device.deleted', targetType: 'device', targetId: task.deviceId, afterJson }).catch(() => {});
      if (where === 'db' && await isDbAvailable()) {
        const d: any = await prisma.device.findUnique({ where: { id: task.deviceId } });
        const findingsRemoved = d ? await prisma.finding.count({ where: { deviceId: d.id } }) : 0;
        if (d) await prisma.device.delete({ where: { id: d.id } });
        await auditDevice({ hostname: d?.hostname, afterUninstall: true, uninstallTask: task.id, findingsRemoved });
      } else {
        const inv: any = await import('../inventory/routes.js');
        await inv.deleteFallbackDevice(task.deviceId);
        await auditDevice({ afterUninstall: true, uninstallTask: task.id });
      }
    } catch (e) {
      warn('remediation uninstall', e, 200);
    }
  }
  res.json({ task: updated });
}));

remediationRouter.post('/:id/rollback', asyncHandler(async (req, res) => {
  const bodyErr = validateBody(req.body, { strings: ['reason'] });
  if (bodyErr) return res.status(400).json({ error: bodyErr, code: 'VALIDATION' });
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  // verified tasks are also rollbackable: the remediation succeeded and was proven,
  // but a rollback (revert to preState) remains a valid compensating action post-verification
  if (!['success','failed','dispatched','executing','verified','verify_failed'].includes(task.status)) {
    return res.status(409).json({ error: `Cannot rollback from ${task.status}`, code: 'CONFLICT' });
  }
  const parsedRollback: any = parseJsonField(task.rollbackJson);
  const parsedParams: any = parseJsonField(task.paramsJson);
  if (!parsedRollback?.preState) {
    return res.status(422).json({ error: 'No preState snapshot for rollback — cannot invert without baseline', code: 'PRECHECK_FAILED' });
  }
  // Some actions have no meaningful inverse: a reboot already happened, and a
  // snapshot IS the safety net (restoring it is a manual DR decision, not an
  // automated inverse task).
  if (task.action === 'system_reboot' || task.action === 'snapshot_create') {
    return res.status(422).json({ error: `Action ${task.action} has no automated inverse — reboot completed / snapshot retained for manual restore`, code: 'PRECHECK_FAILED' });
  }
  // AG-018: derive the inverse BEFORE anything moves. The old order marked the
  // original `rolled_back`, reopened the finding, audited the compensation and
  // only then asked `buildRollbackParams` what to send - so a task whose
  // baseline turned out to be nothing was left claiming a rollback that was
  // never dispatched. The refusal now happens while the task is still intact,
  // and it is AUDITED (`remediation.rollback_refused`) so a decline is visible
  // rather than a 422 in a terminal nobody reads.
  const inverse = buildRollbackParams({ action: task.action, paramsJson: parsedParams, rollbackJson: parsedRollback });
  if (!inverse.derivable) {
    // AG-017: "no baseline" and "this family has no compensating operation at
    // all" are DIFFERENT answers and the operator is told which one they got.
    // Both used to answer `ROLLBACK_NO_BASELINE`, which sent a `registry_set`
    // operator off to collect an inventory reading that would never help: the
    // inverse does not exist because no inverse is defined for the family.
    const noTypedInverse = inverse.compensation.reason === 'no-typed-inverse';
    await audit('remediation.rollback_refused', task.id, {
      action: task.action,
      reason: noTypedInverse ? 'no-typed-inverse' : 'no-inverse-baseline',
      compensation: inverse.compensation,
      baseline: inverse.baseline,
      detail: inverse.description,
    });
    return res.status(422).json({
      error: inverse.description,
      code: noTypedInverse ? 'ROLLBACK_UNSUPPORTED_ACTION' : 'ROLLBACK_NO_BASELINE',
      action: task.action,
      // The typed compensation, so a client can tell the families apart without
      // parsing prose. `kind:'none'` is the whole point of AG-017: it is a
      // value, not a missing field.
      compensation: inverse.compensation,
      // The provenance of the (missing) baseline is part of the answer: an
      // operator reading "no observed pre-execution version" can go and collect
      // one, while `preState-equals-target` tells them the snapshot they are
      // holding is just the request restated.
      baseline: inverse.baseline,
      // A family with no inverse never becomes one, so say what the operator CAN
      // do instead rather than leaving them to re-read the same refusal.
      ...(noTypedInverse ? { remedy: 'Restore from the retained pre-execution snapshot by hand, or re-apply the change as a new task after review. This platform will not derive an inverse for this action family.' } : {}),
    });
  }
  const pre = parsedRollback.preState;
  const rollbackJson = {
    ...parsedRollback,
    reason: req.body.reason || 'operator rollback',
    at: new Date().toISOString(),
    revertedTo: pre,
    compensatingAction: task.action === 'pkg_update' ? `downgrade ${pre.pkg || parsedParams.pkg} to previous version` : task.action === 'registry_set' ? 'registry_restore' : 'restore_snapshot',
  };
  // Mark original as rolled_back — P0 race fix: conditional claim on the same
  // allow-list the guard checked above. Cancel covers dispatched/executing too,
  // so a concurrent cancel winning between the guard read and this write must
  // NOT be resurrected to rolled_back with a fresh inverse task dispatched.
  // P2: verify_failed is rollbackable (retry allows it — a success-but-
  // unverifiable task had a retry door but no rollback door).
  const ROLLBACK_FROM = ['success','failed','dispatched','executing','verified','verify_failed'];
  let updated: any = null;
  if (where === 'db' && await isDbAvailable()) {
    try {
      const isSqlite = isSqliteUrl();
      const r = await prisma.remediationTask.updateMany({
        where: { id: task.id, status: { in: ROLLBACK_FROM } },
        data: { status: 'rolled_back', rollbackJson: (isSqlite ? JSON.stringify(rollbackJson) : rollbackJson) as any, updatedAt: new Date() },
      });
      if (r.count === 1) updated = await prisma.remediationTask.findUnique({ where: { id: task.id } }).then(t => t && serializeTask(t));
    } catch { /* fall through to conflict re-read */ }
  } else if (where === 'memory') {
    const mem: any[] = (remediationRouter as any).memoryTasks || [];
    const m = mem.find((x: any) => x.id === task.id);
    if (m && ROLLBACK_FROM.includes(String(m.status))) {
      Object.assign(m, { status: 'rolled_back', rollbackJson, updatedAt: new Date().toISOString() });
      updated = m;
    }
  }
  if (!updated) {
    const now = await loadTask(task.id);
    const st = now ? String((now.task as any)?.status) : 'missing';
    audit('remediation.rollback_conflict', task.id, { from: st });
    return res.status(409).json({ error: `Cannot rollback from ${st} — task left the rollbackable set (cancelled or terminal); refresh and retry`, code: 'CONFLICT', status: st });
  }
  // A rollback returns the finding to open (verified/working states) - the fix
  // was reverted, so the vulnerability is live again (production readiness
  // 2026-09-15: before this, rollback left verified_fixed findings looking fixed).
  await promoteLinkedFinding(task, 'open', [...FINDING_VERIFIED, 'in_progress', 'remediation_approved', 'failed']);
  audit('remediation.rolled_back', task.id, { reason: rollbackJson.reason });
  // --- Create the inverse compensating task (real wusa/yum/snap) ---
  // (`inverse` was derived and proven derivable ABOVE, before anything moved.)
  const newParams = inverse.params;
  const payloadHash = hashPayload(newParams);
  const signature = signCommand(payloadHash);
  let rollbackTask: any;
  // AG-001: the inverse is issued through the SAME producer seam and carries
  // its OWN fresh nonce - the original task's signature is never copied onto
  // the compensating task. The envelope is now issued by `dispatchTaskCore`
  // below, which is the ONE producer for a dispatched task (AG-001); signing it
  // here as well would mint a second nonce attempt for one task.
  // AG-002: the inverse INHERITS the source task's signed dry-run value. A
  // rollback of a simulated task must simulate too; hardcoding false here was a
  // way to turn "show me what undoing this would do" into "undo it".
  const inverseDryRun = !!task.dryRun;
  // AG-017: the inverse is created SCHEDULED, not `dispatched`.
  //
  // The row used to be inserted with `status:'dispatched'` and its command
  // published by hand, which is what let a compensating action run while
  // skipping every gate that exists precisely because a duplicate or mistimed
  // package operation bricks a host: the per-host package mutex (apt/dpkg/wusa
  // serialize), the KB and package-manager capability gates, the disk precheck,
  // the maintenance window, the change freeze, the window blast-radius cap and
  // the orchestrator policy. The original task is ALREADY terminal by this
  // point, so nothing downstream would ever have caught the bypass.
  //
  // Creating it `scheduled` and then driving it through `dispatchTaskCore` is
  // the same path the manual Schedule button and the auto-dispatch worker take,
  // so an inverse is refused exactly when a normal remediation would be - and
  // the refusal is reported instead of being logged as a dispatched undo.
  const INVERSE_CREATED_STATUS = 'scheduled';
  if (where === 'db') {
    try {
      const isSqlite = isSqliteUrl();
      const tenantId = (task as any).tenantId || 't_default';
      const created: any = await prisma.remediationTask.create({
        data: {
          tenantId,
          deviceId: task.deviceId,
          // Same normalization as the retry clone: a blank id is "no finding".
          findingId: String(task.findingId ?? '').trim() || null,
          action: inverse.action as any,
          paramsJson: (isSqlite ? JSON.stringify(newParams) : newParams) as any,
          ...taskIndexFields(newParams),
          payloadHash,
          signature,
          status: INVERSE_CREATED_STATUS,
          dryRun: inverseDryRun,
          rollbackJson: (isSqlite ? JSON.stringify({ preState: pre, inverseFrom: task.id, command: inverse.command, baseline: inverse.baseline }) : { preState: pre, inverseFrom: task.id, command: inverse.command, baseline: inverse.baseline }) as any,
        } as any,
      });
      rollbackTask = serializeTask(created);
    } catch (e) {
      // fallback to memory if DB create fails
      (remediationRouter as any).memoryTasks = (remediationRouter as any).memoryTasks || [];
      rollbackTask = {
        id: 't_' + Math.random().toString(36).slice(2, 8),
        tenantId: (task as any).tenantId || 't_default',
        deviceId: task.deviceId,
        findingId: task.findingId,
        action: inverse.action,
        paramsJson: newParams,
        payloadHash,
        signature,
        status: INVERSE_CREATED_STATUS,
        dryRun: inverseDryRun,
        rollbackJson: { preState: pre, inverseFrom: task.id, command: inverse.command, baseline: inverse.baseline },
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      (remediationRouter as any).memoryTasks.push(rollbackTask);
      // Cap the fallback store (oldest dropped) — bounded memory during DB outage
      capArray((remediationRouter as any).memoryTasks);
    }
  } else {
    (remediationRouter as any).memoryTasks = (remediationRouter as any).memoryTasks || [];
    rollbackTask = {
      id: 't_' + Math.random().toString(36).slice(2, 8),
      tenantId: (task as any).tenantId || 't_default',
      deviceId: task.deviceId,
      findingId: task.findingId,
      action: inverse.action,
      paramsJson: newParams,
      payloadHash,
      signature,
      status: INVERSE_CREATED_STATUS,
      dryRun: inverseDryRun,
      rollbackJson: { preState: pre, inverseFrom: task.id, command: inverse.command, baseline: inverse.baseline },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    (remediationRouter as any).memoryTasks.push(rollbackTask);
    // Cap the fallback store (oldest dropped) — bounded memory during DB outage
    capArray((remediationRouter as any).memoryTasks);
  }
  // AG-017: the inverse is DURABLY created above; only now is it dispatched,
  // through the shared gate stack. `bulkDispatchOne` drives the same synthetic
  // req/res shim for the same reason, and the operator's own `force` /
  // `windowId` ride through, so an undo outside a window stays an explicit
  // decision by a human rather than a silent one by the server.
  //
  // AG-020: `ignoreMutex` rides through too, and this used to be the hole the
  // row names - the flag reached a CLONED task with no authorization of its own,
  // because the only check was `req.body?.ignoreMutex !== true` in the core. It
  // is now authorized in `dispatchTaskCore` against the ROLES on `user`, which
  // is the same `user` the operator's own request carried, so an Operator
  // cannot buy a mutex override by rolling back a task and an admin's override
  // is still their own decision - audited on the CLONE, naming the clone.
  const inverseReq: any = {
    params: { id: rollbackTask.id },
    body: {
      ...(typeof req.body?.force === 'boolean' ? { force: req.body.force } : {}),
      ...(typeof req.body?.windowId === 'string' ? { windowId: req.body.windowId } : {}),
      ...(req.body?.ignoreMutex === true ? { ignoreMutex: true } : {}),
    },
    headers: req.headers || {},
    user: (req as any).user,
    authDeviceId: (req as any).authDeviceId ?? null,
    get: () => undefined,
    protocol: 'http',
  };
  const inverseRes: any = {
    statusCode: 200,
    body: null as any,
    status(n: number) { this.statusCode = n; return this; },
    json(b: any) { this.body = b; return this; },
    send(b: any) { this.body = b; return this; },
  };
  let inverseThrew: unknown = null;
  // BE-066: the core sits on the read boundary, so a configured database that
  // could not be asked reaches this catch as a DELIBERATE 503 refusal. The
  // pre-existing `inverseDispatched || inverseThrew ? null : ...` below reads a
  // throw as "not a refusal", so a database outage would have been recorded in
  // the hash chain as `remediation.rollback_dispatched` — an undo published to
  // the wire that never left the server. A boundary refusal is therefore lifted
  // out of the crash path and reported as the refusal it is.
  let inverseBoundaryRefusal: { status: number; code: string; error: string } | null = null;
  try {
    await dispatchTaskCore(inverseReq, inverseRes);
  } catch (e) {
    inverseThrew = e;
    warn('remediation rollback dispatch', e, 200);
    const eb = toErrorBody(e);
    if (eb.status >= 500 || eb.status === 429) {
      inverseBoundaryRefusal = { status: eb.status, code: eb.body.code, error: String(eb.body.error).slice(0, 300) };
    }
  }
  const inverseDispatched = String((inverseRes.body as any)?.task?.status || '') === 'dispatched';
  // A refused gate is REPORTED, not swallowed. The row stays `scheduled` (the
  // auto-dispatch worker and the next window pick it up) and the operator is
  // told which gate said no, instead of reading a `rollback_dispatched` audit
  // for an undo that never left the server.
  const inverseRefusal = inverseBoundaryRefusal
    || (inverseDispatched || inverseThrew ? null : {
      status: Number(inverseRes.statusCode) || 409,
      code: String((inverseRes.body as any)?.code || 'ROLLBACK_DISPATCH_REFUSED'),
      error: String(
        (inverseRes.body as any)?.error
        || (inverseThrew ? String((inverseThrew as any)?.message || inverseThrew) : 'inverse was queued but not dispatched')
      ).slice(0, 300),
    });
  if (inverseRefusal) {
    audit('remediation.rollback_deferred', rollbackTask.id, {
      from: task.id,
      command: inverse.command,
      code: inverseRefusal.code,
      status: String((inverseRes.body as any)?.task?.status || INVERSE_CREATED_STATUS),
    });
  } else {
    audit('remediation.rollback_dispatched', rollbackTask.id, { from: task.id, command: inverse.command, delivery: (inverseRes.body as any)?.commandDelivery?.outcome || 'queued' });
  }
  dispatch(inverseDispatched ? 'remediation.rollback_dispatched' : 'remediation.rollback_deferred', { task: (inverseRes.body as any)?.task || rollbackTask, from: task.id });
  // The inverse is live work on the same finding only once it is really on the
  // wire. A deferred or simulated inverse is not, and promoting the finding to
  // `in_progress` for it would put the queue in a state nothing is working on.
  if (inverseDispatched && !inverseDryRun) {
    await promoteLinkedFinding(task, 'in_progress', ['open', 'remediation_approved']);
  }
  res.json({
    task: updated,
    rollbackTask: (inverseRes.body as any)?.task || rollbackTask,
    inverse,
    // AG-017: WHICH compensating operation was published. `inverse` already
    // carries it, but a top-level `compensation` is what a client can branch on
    // without reaching into a derivation blob - and it is the field the frontend
    // would need to say "this undo is a downgrade, not a restore".
    compensation: inverse.compensation,
    dispatched: inverseDispatched,
    ...(inverseDispatched ? {} : { deferred: inverseRefusal }),
  });
}));

// F3 task-level retry: a terminal `failed` task with a retryable outcome
// (TOOL_MISSING, generic failures, precheck failures) is cloned into a fresh
// pending_approval task — terminal rows stay terminal (the schedule guard
// forbids reuse). NOT_APPLICABLE is excluded: re-dispatching a
// build-mismatched KB is doomed; pick a build-accurate KB instead.
remediationRouter.post('/:id/retry', asyncHandler(async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  if (!['failed', 'verify_failed'].includes(String(task.status))) {
    return res.status(409).json({ error: `Only failed or verification-inconclusive tasks can be retried (status is ${task.status}) — create a fresh task instead`, code: 'CONFLICT', status: task.status });
  }
  const prevResult: any = parseJsonField((task as any).resultJson) || {};
  if (String(prevResult.errorCode || '') === 'NOT_APPLICABLE') {
    return res.status(409).json({ error: 'This task failed as NOT_APPLICABLE (update not applicable to the host build) — retrying the same KB is doomed; pick a build-accurate KB instead', code: 'NOT_APPLICABLE' });
  }
  const params: any = parseJsonField((task as any).paramsJson) || {};
  const payloadHash = hashPayloadShort(params);
  const signature = signCommand(payloadHash);
  // AG-002: a retry INHERITS the failed attempt's signed dry-run value. A
  // simulation that silently became real on retry is the exact failure mode
  // this closes.
  const retryDryRun = !!task.dryRun;
  if (where === 'db' && await isDbAvailable()) {
    const isSqlite = isSqliteUrl();
    // BE-015: the retry CLAIM, then the clone. The claim is a compare-and-set
    // naming BOTH the status validated above and the row version read above.
    // The old path created the clone with no claim at all, so two operators (or
    // one operator double-clicking) each cloned the same failure and both
    // clones sat in the approval queue — two patch attempts from one failure,
    // which is the exact duplicate the create-side dedupe exists to prevent.
    //
    // `updatedAt` is the version half and it is load-bearing, not decoration:
    // MEASURED, a deliberately wrong value matches zero rows while the value
    // read from the row matches one, so it discriminates on both providers.
    // What it cannot be is left to `Date.now()` — Prisma's `@updatedAt` can
    // store the SAME millisecond as the value it is replacing, and a claim
    // whose "new" version can equal its "old" one does not fail when it should
    // (the first measurement of exactly that sequence read `1, 1`). Hence
    // `nextVersionStamp`, which is strictly monotonic in the previous value.
    //
    // WHY THIS IS NOT WRITTEN AS AN INTERACTIVE TRANSACTION, which was the
    // first attempt and which the suite caught. `async-handler.test.ts` pins
    // that a `remediationTask.create` throw reaches the global funnel, and it
    // injects that throw on the MODULE-LEVEL client. Inside `$transaction` the
    // calls go through a different delegate, so the funnel contract became
    // unobservable — and an unobservable funnel contract is the same defect one
    // level down. The claim does not need the transaction to be the arbiter: it
    // is a single conditional statement, and only the writer that matched the
    // version read above goes on to create anything.
    //
    // HONEST RESIDUAL, stated rather than hidden: the claim and the insert are
    // two statements, so a create that fails AFTER a won claim leaves the
    // failure claimed with no clone. It converges — a later retry re-reads the
    // bumped `updatedAt` and claims again — and the open-task rule below is
    // re-evaluated on that pass. What the claim buys is the thing the row
    // names: two concurrent retries of one failure cannot both create.
    const claim = await prisma.remediationTask.updateMany({
      where: { id: task.id, status: String(task.status), updatedAt: (task as any).updatedAt } as any,
      data: { updatedAt: nextVersionStamp((task as any).updatedAt) },
    });
    if (claim.count !== 1) {
      // Refuse HONESTLY and say which refusal it is: the failure was already
      // claimed (a concurrent retry won), or it stopped being retryable. The
      // old path answered 201 for both, because it never asked.
      const now = await loadTask(task.id);
      const st = now ? String((now.task as any)?.status) : 'missing';
      return res.status(409).json({
        error: `Cannot retry from ${st} - this failure was already claimed by another retry, or it is no longer retryable. The queue below is authoritative; do not retry blindly.`,
        code: 'CONFLICT',
        status: st,
        retryOf: task.id,
      });
    }
    // The open-task rule, now on the module client: a clone must not become a
    // second patch attempt for a finding that is already queued. The create
    // path's rule is `lib/remediation-dedupe`, and retry used to bypass it
    // entirely. A refusal is answered in the create path's own shape, and it is
    // a deliberate VmrError-equivalent rather than a swallowed fallback.
    const retryRefusal = await duplicateTaskRefusal(prisma, String((task as any).findingId ?? '').trim() || null);
    if (retryRefusal) {
      try { await audit('remediation.retry_refused', task.id, { findingId: (task as any).findingId || null, code: retryRefusal.body.code }); } catch {}
      return res.status(retryRefusal.status).json({ ...retryRefusal.body, retryOf: task.id });
    }
    const clone: any = await prisma.remediationTask.create({
      data: {
        tenantId: (task as any).tenantId,
        deviceId: (task as any).deviceId,
        // P1 Task 6: normalize a legacy blank id to NULL. The column is a real
        // foreign key now, so copying a '' through would be a constraint
        // violation on a clone of an already-terminal row.
        findingId: String((task as any).findingId ?? '').trim() || null,
        action: (task as any).action,
        paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
        ...taskIndexFields(params),
        payloadHash,
        signature,
        status: 'pending_approval',
        dryRun: retryDryRun,
      } as any,
    });
    const mapped = serializeTask(clone);
    // AG-001: a retry is a NEW task with its own canonical envelope (and its own
    // nonce at dispatch). The failed attempt's signature is never carried over.
    try {
      // Bookkeeping stamp on a still-pending clone: it is not delivered, so it
      // records no attempt (AG-003) - the clone's dispatch mints the real one.
      const retryEnvelope = await issueTaskCommand({ task: clone, params, persistence: 'delivery', recordAttempt: false, dryRun: retryDryRun });
      await stampTaskSignature(clone.id, retryEnvelope);
      mapped.payloadHash = retryEnvelope.payloadHash;
      mapped.signature = retryEnvelope.signature;
    } catch (e) {
      warn('remediation retry envelope', e, 200);
    }
    dispatch('remediation.created', { task: mapped });
    audit('remediation.retry', mapped.id, { retryOf: task.id, action: mapped.action, deviceId: mapped.deviceId });
    return res.status(201).json({ task: mapped, retryOf: task.id });
  }
  (remediationRouter as any).memoryTasks = (remediationRouter as any).memoryTasks || [];
  const mem = {
    id: 't_' + Math.random().toString(36).slice(2, 8),
    tenantId: (task as any).tenantId || 't_default',
    deviceId: (task as any).deviceId,
    findingId: (task as any).findingId,
    action: (task as any).action,
    paramsJson: params,
    payloadHash,
    signature,
    status: 'pending_approval',
    dryRun: retryDryRun,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  (remediationRouter as any).memoryTasks.push(mem);
  capArray((remediationRouter as any).memoryTasks);
  audit('remediation.retry', mem.id, { retryOf: task.id, action: mem.action, deviceId: mem.deviceId });
  return res.status(201).json({ task: mem, retryOf: task.id });
}));

// Verification: re-correlate the device's software against the fixed CVE — real check, not stub (F08)
// Uses semantic version compare via version.ts isVersionLess, handles fixedVersion, and software-removed case
remediationRouter.post('/:id/verify', asyncHandler(async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  if (task.status !== 'success') return res.status(409).json({ error: `Cannot verify from ${task.status}, need success`, code: 'CONFLICT' });
  // A finding-less task has nothing to re-correlate. `precheck`, `run_scan`,
  // `posture_audit` and every other finding-less action used to fall through to
  // a `no-finding` verdict of `verified: false` - and the tail then flipped a
  // command that had exited 0 to `failed` and told the operator "The command
  // exited with code 0 and no recognized error pattern." A refusal BEFORE any
  // write is the honest answer: the task's own result already recorded what
  // happened, and verification is not a thing that can be done to it.
  //
  // The two exceptions read device truth the agent reported (agent version,
  // attested package version), so they verify without a finding.
  //
  // MIRRORED, deliberately: the console's half is
  // `frontend/lib/remediation-verify.ts` (`canVerifyTask`). THIS list is
  // authoritative - the UI mirror only decides whether to render a button, and
  // drift there can only offer a button this route refuses. Any action NOT
  // listed here reaches the throw below instead of being silently treated as
  // verifiable, so adding an action cannot quietly create a false verdict.
  const FINDINGLESS_VERIFIABLE = new Set(['self_update', 'offline_pkg_install']);
  if (!task.findingId && !FINDINGLESS_VERIFIABLE.has(String(task.action))) {
    return res.status(409).json({
      error: `This ${String(task.action)} task has no linked finding - there is nothing to re-correlate. Its recorded result already states the outcome.`,
      code: 'NO_FINDING',
    });
  }

  let verified = false;
  let evidence: any = { checkedAt: new Date().toISOString(), taskId: task.id, method: 're-correlation' };
  let findingRecord: any = null;

  // P1 Task 8: verification flips a task AND a finding to a terminal state, so
  // it is a write on the fail-closed boundary. The old `withDb` let a primary
  // outage answer 200 with an in-memory "verified" task the database still calls
  // `success`-pending — an operator closing the loop on a remediation the
  // platform has no record of having verified.
  const data = await withDbWrite(async () => {
    if (task.action === 'self_update') {
      // Self-update has no finding to re-correlate: verify via agent
      // device-truth instead of failing with no-finding. A rollout is proven
      // when the agent reported exit 0 AND the device's current agent version
      // carries the rolled-out build hash (params.binarySha256, first 12 hex
      // chars — the same suffix agents report in their version string).
      const rj = parseJsonField(task.resultJson) || {};
      const exit = Number(rj.exitCode);
      const params = parseJsonField(task.paramsJson) || {};
      const expectedSha = String(params.binarySha256 || '').toLowerCase();
      evidence.method = 'agent-version+exit-code';
      evidence.exitCode = exit;
      let agentVersion: string | null = null;
      try {
        const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
        agentVersion = (dev as any)?.agent?.version || null;
      } catch {}
      evidence.agentVersion = agentVersion;
      const sha12 = expectedSha.slice(0, 12);
      evidence.expectedSha12 = sha12 || null;
      const versionMatch = !!agentVersion && !!sha12 && String(agentVersion).includes(sha12);
      evidence.versionMatch = versionMatch;
      verified = exit === 0 && versionMatch;
      return { verified, finding: null };
    }
    if (!task.findingId) {
      // offline_pkg_install tasks are usually finding-less (proactive installs
      // of repo-absent packages): verify via agent device-truth like
      // self_update instead of failing with no-finding. The agent appends a
      // "Name:"/"Version:" attestation to stdout; exit 0 plus attested
      // version >= params targetVersion (dialect-aware) verifies.
      if (task.action === 'offline_pkg_install') {
        const rj = parseJsonField(task.resultJson) || {};
        const exit = Number(rj.exitCode);
        const params = parseJsonField(task.paramsJson) || {};
        const target = String(params.targetVersion || '');
        const kind = String(params.kind || '');
        const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
        evidence.method = 'agent-attestation+exit-code';
        evidence.exitCode = exit;
        const vm = stdout.match(/^Version:\s*(.+)$/m);
        const attested = vm ? vm[1].trim() : null;
        evidence.attestedVersion = attested;
        evidence.targetVersion = target || null;
        const dialect = kind === 'rpm' ? 'rpm' : kind === 'deb' ? 'debian' : dialectForVendor(kind);
        const ok = exit === 0 && !!attested && !!target && target !== 'latest' && !isVersionLess(attested, target, dialect);
        evidence.compare = attested && target && target !== 'latest' ? compareVersions(attested, target, dialect) : null;
        verified = ok;
        return { verified, finding: null };
      }
      // Unreachable while the pre-write guard above lists every verifiable
      // finding-less action. THROW rather than return a `verified: false`
      // verdict: a verdict reaches the tail, and the tail flips a successful
      // command to `failed`. A new action added without being classified here
      // must fail loudly, not silently mislabel a working host.
      throw new VmrError('CONFLICT', `No verification path for finding-less action ${String(task.action)}`);
    }
    const finding: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
    if (!finding) { evidence.method = 'finding-missing'; return { verified: false, finding: null }; }
    // P1 Task 6: the finding must be the task's own device's finding. Everything
    // below re-correlates the TASK's host software against the finding's fixed
    // version, so a finding from another device would "verify" this host's
    // package against a CVE that host's finding is not even about - and the
    // verified_fixed flip below would move another host's queue. Fail closed
    // and say so, rather than deriving a verdict across identities.
    if (String(finding.deviceId) !== String(task.deviceId)) {
      evidence.method = 'finding-device-mismatch';
      evidence.findingDeviceId = String(finding.deviceId);
      evidence.taskDeviceId = String(task.deviceId);
      evidence.note = 'The linked finding belongs to a different device than this task targets - no verdict can be derived across identities.';
      return { verified: false, finding: null };
    }
    findingRecord = finding;
    evidence.cve = finding.vulnerability.cveId;
    const parsedParams = parseJsonField(task.paramsJson) || {};
    // KB patch_install verification: OS KB tasks have no Software row to
    // re-correlate. The wusa exit code alone is the INSTALLER'S claim — a
    // superseded / not-applicable package exits 0 while installing nothing,
    // which produced false "Verified" states in the field. Two-layer rule:
    //   1. agent device-truth postcheck (kbPresent=true in result stdout,
    //      added by the agent's Get-HotFix probe) — required;
    //   2. exit 0/3010 on top of that.
    // A 3010 (reboot required) verifies with rebootRequired=true: the KB is
    // registered in the QFE database, only the servicing restart is pending.
    if ((task.action === 'patch_install' || task.action === 'wua_update') && parsedParams.kb) {
      const rj = parseJsonField(task.resultJson) || {};
      const exit = Number(rj.exitCode);
      const kb = String(parsedParams.kb);
      evidence.method = 'wusa-exit-code+kb-present';
      evidence.exitCode = exit;
      evidence.kb = kb;
      // Agent postcheck appends "kbPresent=true (Get-HotFix <kb>)" to stdout.
      const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
      const m = stdout.match(/kbPresent=(true|false)/i);
      const kbPresent = m ? m[1].toLowerCase() === 'true' : null;
      evidence.kbPresent = kbPresent;
      if (kbPresent === false) {
        // Installer claimed success but the KB is not on the machine — never Verified.
        return { verified: false, finding: findingRecord };
      }
      if ((exit === 0 || exit === 3010) && kbPresent === true) {
        verified = true;
        evidence.rebootRequired = exit === 3010;
      } else if (kbPresent === null && (exit === 0 || exit === 3010)) {
        // kbPresent unknown (older agent without the probe): fall back to the
        // exit code, but mark the evidence honestly so audits can tell.
        evidence.kbPresentUnknown = true;
        verified = true;
        evidence.rebootRequired = exit === 3010;
      }
      // Finding flip coherence: the finding only flips to verified_fixed when
      // the installed KB actually targets this CVE (MSRC lookup). An unrelated
      // lightweight KB proving the deployment path must NOT "fix" an unrelated
      // CVE — that would recreate the reporting mismatch this check exists for.
      if (verified) {
        // BE-067. The substituted value was `null`, and the answer is: OMIT the
        // key and name the gap explicitly. The three candidate answers were
        // refuse, omit, or report-unverifiable, and they are not equally good:
        //
        //  * REFUSING is wrong. The KB install itself was already proven by the
        //    agent's device-truth probe above (`kbPresent=true` + exit 0/3010);
        //    the MSRC catalogue lookup only decides whether the LINKED FINDING
        //    may be flipped. Refusing the whole verification would discard a
        //    remediation the host genuinely performed because an unrelated
        //    catalogue was unreachable — a second substituted value, in the
        //    pessimistic direction.
        //  * `null` IS the defect. `kbCveMatch: null` publishes a FIELD in a
        //    verification evidence bundle whose entire purpose is to be a claim
        //    about what was checked. The key is present, so any consumer asking
        //    "was the KB→CVE coherence check performed?" reads yes; the value
        //    says nothing about why it has no answer. It is the same shape as
        //    every site this campaign has closed: an absence rendered as a fact.
        //  * OMITTING is the precedent. `observedPreExecutionState` at line 2610
        //    already does exactly this — a resolved-but-absent row sets
        //    `present: false`, an unreadable one OMITS the key — and it is the
        //    discipline to copy, because it is what makes "checked, and the
        //    answer is no" distinguishable from "not checked".
        //
        // Omitting alone would make the gap invisible, and an invisible gap is
        // not a safe answer either, so both halves are done: the key is omitted
        // (so no consumer can read its presence as "the check ran") AND an
        // explicit marker names it, so the condition is countable rather than
        // something an auditor has to notice is missing.
        //
        // THE VERDICT IS UNCHANGED, and that is the part that matters most.
        // `evidence.kbCveMatch === true` is false for an absent key exactly as
        // it is false for `null`, so a lookup that could not be performed still
        // refuses to flip the finding — this fails CLOSED and did before. Only
        // the published shape changes. A lookup that RUNS and reports the KB
        // does not target the CVE still publishes `kbCveMatch: false`
        // unchanged; that arm is the query resolving, and it is pinned.
        try {
          const { lookupKbsCached } = await import('../intel/kb-lookup.js');
          const kbl = await lookupKbsCached(finding.vulnerability.cveId);
          evidence.kbCveMatch = kbl.kbs.includes(kb);
        } catch (e: any) {
          warn('remediation kb-cve coherence lookup', e, 200);
          evidence.kbCveMatchUnavailable = true;
          evidence.note = `The KB-to-CVE coherence check could not be performed for ${finding.vulnerability.cveId} (${String(e?.message || e).slice(0, 160)}), so the linked finding was NOT flipped to verified_fixed. Unrelated to the installed KB, which the agent's device-truth probe did verify.`;
        }
        if (evidence.kbCveMatch === true) {
      // Operator terminal decisions stay: never flip dismissed/false_positive/
      // risk_accepted rows to verified_fixed from a task verification. P1 Task 6
      // also pins deviceId: the flip is this TASK's target host, by the same
      // identity the create route validated, not just "a row with this id".
          const flip = await prisma.finding.updateMany({ where: { id: finding.id, deviceId: task.deviceId, status: { notIn: [...FINDING_OPERATOR_CLOSED] } }, data: { status: 'verified_fixed' } } as any);
          // Response mirrors reality (QA LOW-17): an operator-closed row stays
          // closed and the payload says so - no ghost verified_fixed display.
          findingRecord = flip && flip.count ? { ...finding, status: 'verified_fixed' } : { ...finding, verifiedFixedSkipped: 'operator-closed' };
        }
      }
      return { verified, finding: findingRecord };
    }
    // The finding's OWN evidence wins over the Vulnerability row. That row
    // holds ONE fixedVersion per CVE, so on a multi-distro catalog it is
    // whatever the last writer saw - the campaign verified a genuinely patched
    // host against an unrelated upstream version and reported the fix as
    // failed. `evidenceJson.fixed` (trivy) and `evidenceJson.fixedVersion`
    // (correlation) describe THIS host's package.
    const evidenceJson = parseJsonField(finding.evidenceJson) || {};
    const targetVersion = candidateTargetVersionFor(parsedParams, evidenceJson, finding.vulnerability);
    const pkgName: string = parsedParams.pkg || parsedParams.name || '';
    // Check current software version on device — semantic compare, EXACT name
    // match. A `contains` query here matched lxqt-sudo for a sudo task and
    // "proved" a genuine fix had failed; see lib/auto-verify.ts.
    let sw: any = null;
    if (pkgName) {
      sw = await pickSoftwareRow(task.deviceId, pkgName);
    } else {
      // No pkg hint — try to infer from finding evidence (canonical derivation
      // incl. priorEvidence of resolved rows; lib/finding-package).
      const evJson = parseJsonField(finding.evidenceJson) || {};
      const evName = deriveFindingPackage(evJson);
      if (evName) sw = await pickSoftwareRow(task.deviceId, evName);
    }
    const evidenceSoftwareName: string | null = deriveSoftwareName(evidenceJson) || null;
    const resultForCandidate: any = parseJsonField(task.resultJson) || {};
    if (task.action === 'pkg_update' && task.dryRun !== true && resultForCandidate.pkgPreflight && typeof resultForCandidate.pkgPreflight === 'object' && !Array.isArray(resultForCandidate.pkgPreflight)) {
      const candidateFactProven = await hasAuthenticatedCandidateFact(task, resultForCandidate).catch(() => false);
      if (candidateFactProven) {
        const verdict = candidateVerdict({
          pkgPreflight: resultForCandidate.pkgPreflight,
          targetVersion,
          targetPkg: pkgName || String(deriveSoftwareName(evidenceJson) || ''),
          installedVersion: sw?.version,
          rebootRequired: Number(resultForCandidate.exitCode) === 3010 || resultForCandidate.rebootRequired === true,
        });
        evidence.candidateVerdict = verdict;
        if (verdict.blocks) {
          evidence.method = 'candidate-preflight';
          evidence.installedVersion = verdict.installed;
          evidence.targetVersion = verdict.target;
          evidence.candidateVersion = verdict.candidate;
          return { verified: false, finding: findingRecord };
        }
      }
    }

    if (!sw) {
      // Software not found → verified_fixed only if evidenceJson.software.name removed (F08 spec)
      // Hardened: absence alone never verifies (live E2E false-Verified).
      // Shared verdict with auto-verify — see evaluateAbsenceVerification in
      // lib/auto-verify.ts. The second lookup keeps the old evidence-name
      // semantics: a still-present evidence package disproves absence.
      const rj = parseJsonField(task.resultJson) || {};
      const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
      const exit = rj.exitCode !== undefined && rj.exitCode !== null ? Number(rj.exitCode) : undefined;
      let evidenceStillPresent = false;
      if (evidenceSoftwareName && pkgName && evidenceSoftwareName.toLowerCase() !== pkgName.toLowerCase()) {
        const evSw = await pickSoftwareRow(task.deviceId, evidenceSoftwareName);
        evidenceStillPresent = !!evSw;
      }
      const absence = evaluateAbsenceVerification({
        taskAction: task.action,
        lifecycleDetector: isLifecycleDetectorFinding({ vulnerability: finding.vulnerability, evidenceJson: finding.evidenceJson }),
        targetVersion,
        stdout,
        exitCode: exit,
        evidenceStillPresent,
        versionDialect: dialectForAbsenceEvidence(task.action, evidenceJson),
      });
      verified = absence.verified;
      evidence.absenceReason = absence.reason;
      evidence.stdoutAssertsFix = stdoutAssertsFixedVersion(stdout, targetVersion, dialectForAbsenceEvidence(task.action, evidenceJson));
      // Method label is action-aware: "software-removed" only describes
      // software_remove tasks; for updates the absence case is a
      // package-absence check (the shared "software-removed" label on
      // install-task verifies confused operators — live E2E).
      evidence.method = task.action === 'software_remove' ? 'software-removed' : 'package-absence';
      evidence.evidenceSoftwareName = evidenceSoftwareName;
      evidence.searchedPkg = pkgName;
      evidence.softwareMissing = true;
    } else if (targetVersion && targetVersion !== 'latest') {
      // Real semantic compare: installed >= fixed  <=>  !isVersionLess(installed, fixed)
      // dialect from the software row's vendor (pip/npm rows are not dpkg versions).
      const cmp = isVersionLess(sw.version, targetVersion, dialectForVendor(sw.vendor));
      verified = !cmp;
      // Also verify via compareVersions for logging
      evidence.installedVersion = sw.version;
      evidence.targetVersion = targetVersion;
      evidence.compare = compareVersions(sw.version, targetVersion, dialectForVendor(sw.vendor));
      evidence.method = 'version-compare';
      evidence.semantic = true;
    } else {
      // Fall back: last inventory postHash differs from preHash (agent attested change)
      verified = task.resultJson?.preHash !== task.resultJson?.postHash;
      evidence.method = 'agent-attestation';
    }
    if (verified) {
      const flip = await prisma.finding.updateMany({ where: { id: finding.id, deviceId: task.deviceId, status: { notIn: [...FINDING_OPERATOR_CLOSED] } }, data: { status: 'verified_fixed' } } as any);
      findingRecord = flip && flip.count ? { ...finding, status: 'verified_fixed' } : { ...finding, verifiedFixedSkipped: 'operator-closed' };
    }
    return { verified, finding: findingRecord };
  }, async () => {
    // memory fallback: try semantic if possible, else agent attestation
    // Attempt to use version compare if targetVersion available and we can infer software version from memory
    try {
      const parsedParams = parseJsonField((task as any).paramsJson) || task.paramsJson || {};
      const targetVersion = parsedParams.targetVersion;
      // Try to find finding in memory fallback
      const { findings: memFindings } = await import('../vuln/routes.js');
      const memFinding: any = memFindings.find((f: any) => f.id === task.findingId);
      if (memFinding) {
        findingRecord = memFinding;
        evidence.cve = memFinding.vulnerability?.cveId;
        const evidenceJson = memFinding.evidenceJson || {};
        const evidenceSoftwareName = evidenceJson.software?.name || evidenceJson.pkg || null;
        const pkgName = parsedParams.pkg || parsedParams.name || '';
        // In memory we don't have software DB, so fallback to hash but also handle removal case
        // If software would be considered removed, we need evidence check
        // For now, if evidenceSoftwareName exists and task indicates software_remove, consider verified
        if (task.action === 'software_remove' && evidenceSoftwareName) {
          verified = true;
          evidence.method = 'software-removed';
          return { verified, finding: memFinding };
        }
        if (targetVersion && targetVersion !== 'latest') {
          // No software version available in memory, fallback to hash
          verified = (task as any).resultJson?.preHash !== (task as any).resultJson?.postHash;
          evidence.method = 'agent-attestation';
          evidence.fallbackReason = 'no-software-in-memory';
          return { verified, finding: memFinding };
        }
      }
    } catch {}
    verified = (task as any).resultJson?.preHash !== (task as any).resultJson?.postHash;
    evidence.method = 'agent-attestation';
    return { verified, finding: findingRecord };
  });

  verified = (data as any).verified;
  findingRecord = (data as any).finding || null;
  // Stale-inventory guard (field-test round 3, jinja2 case): a NOT-verified
  // verdict computed from SOFTWARE INVENTORY before any completed rescan
  // landed after task completion proves nothing - success already requested
  // that rescan. Keep the task `success` (ingest auto-verify confirms when
  // fresh rows land) instead of flipping it to a permanent `failed` that
  // contradicts the finding's later verified_fixed transition. Live-state
  // methods (agent version, wusa kbPresent, attestation hashes) read
  // non-inventory truth and still decide immediately.
  const STALE_GATED_METHODS = new Set(['version-compare', 'software-removed', 'package-absence', 're-correlation']);
  let verifyStale = false;
  if (!verified && STALE_GATED_METHODS.has(String(evidence.method)) && where === 'db' && String(task.status) === 'success' && await isDbAvailable()) {
    try {
      const completedAfter: any = await prisma.scan.findFirst({
        where: { deviceId: task.deviceId, status: 'completed', finishedAt: { gt: new Date(task.updatedAt) } },
        select: { id: true },
      });
      if (!completedAfter) {
        verifyStale = true;
        evidence.stale = true;
        evidence.note = 'No completed rescan after task completion yet - verdict inconclusive; auto-verify confirms when fresh inventory lands.';
      }
    } catch {}
  }
  const finalStatus = verified ? 'verified' : verifyStale ? 'success' : 'failed';
  const updated = await updateTask(task.id, where, { status: finalStatus, resultJson: { ...(parseJsonField(task.resultJson) || task.resultJson || {}), verification: evidence, verified } });
  // A DEFINITIVE failed verification demotes the linked finding out of
  // in_progress/remediation_approved -> failed (reopenable) - round-5 A1:
  // without this, verify-failed tasks left findings promoted with no live
  // task, permanently invisible to the rescan-reopen path.
  if (!verified && !verifyStale) await promoteLinkedFinding(task, 'failed', ['in_progress', 'remediation_approved']);

  // Evidence bundle — store pre.json/post.json/diff.json with preHash/postHash/changed/verified + S3 put (F08)
  try {
    const ev: any = await import('../report/evidence.js');
    const preState = parseJsonField(task.rollbackJson)?.preState || parseJsonField(task.paramsJson) || {};
    const preJson = { preHash: (parseJsonField(task.resultJson) || task.resultJson || {})?.preHash || (task as any).resultJson?.preHash, snapshot: preState, finding: findingRecord ? { cve: findingRecord.vulnerability?.cveId || evidence.cve, status: findingRecord.status } : null };
    const postJson = { stdout: (parseJsonField(task.resultJson) || task.resultJson || {})?.stdout || (task as any).resultJson?.stdout, postHash: (parseJsonField(task.resultJson) || task.resultJson || {})?.postHash || (task as any).resultJson?.postHash, verification: evidence, verified };
    const preHash = (parseJsonField(task.resultJson) || task.resultJson || {})?.preHash || (task as any).resultJson?.preHash || 'sha256:unknown';
    const postHash = (parseJsonField(task.resultJson) || task.resultJson || {})?.postHash || (task as any).resultJson?.postHash || 'sha256:unknown';
    const resultJson = (parseJsonField(task.resultJson) || task.resultJson || {}) as Record<string, any>;
    const attestationSig = resultJson?.attestationSig || (task as any).resultJson?.attestationSig;
    // AG-003: the evidence row's proof is the DEVICE-SIGNED result proof from
    // the receipt-backed result, carried on resultJson. `attestationSig` is
    // passed only as untrusted forensic input - it can no longer make the row
    // verified, and neither can the server's own hash-pair marker.
    const resultProof = resultJson?.resultProof ?? (task as any).resultJson?.resultProof ?? null;
    const changed = JSON.stringify(preJson) !== JSON.stringify(postJson) || preHash !== postHash;
    await ev.storeEvidence({
      deviceId: task.deviceId,
      findingId: task.findingId || 'unknown',
      taskId: task.id,
      // The action is stated by the ROW, not read from the proof: it is the
      // other half of the comparison that proves the proof belongs to this work.
      action: String(task.action || ''),
      preJson,
      postJson,
      preHash,
      postHash,
      verified,
      changed,
      attestationSig,
      resultProof,
      createdAt: new Date().toISOString(),
    });
    if (findingRecord && verified) {
      // Also ensure finding status reflected in evidence diff (hash valid)
      evidence.hashValid = true;
    }
  } catch (e) {
    warn('verify evidence', e, 120);
  }
  audit(verified ? 'remediation.verified' : verifyStale ? 'remediation.verify_stale' : 'remediation.verify_failed', task.id, evidence);
  // ComplianceReport persistence on each verify (Task 8 F11 §22) + nightly cron in report/routes.ts
  try {
    const { persistComplianceSnapshot } = await import('../report/routes.js');
    // P1 Task 14 made this scope-AWARE, and the default stayed ROLLUP_SCOPE for
    // the scheduled platform-wide run. Calling it with no scope from a verify
    // therefore fanned out ONE report per tenant on EVERY remediation verify:
    // harmless at N=1 on single-tenant on-prem, but 50 tenants x 5 rollup
    // queries per verify on a real install. A verify belongs to exactly one
    // tenant - the task's own - so say so.
    const snapshotScope = { kind: 'tenant' as const, tenantId: task.tenantId, reason: 'remediation verify' };
    // Persist 30d snapshot on every verify (best-effort, no await blocking response if DB down)
    persistComplianceSnapshot('30d', snapshotScope).catch(()=>{});
    if (verified) persistComplianceSnapshot('7d', snapshotScope).catch(()=>{});
  } catch {}
  // BE-029: the response's finding status is the COMMITTED one. It used to be
  // reconstructed as `verified ? 'verified_fixed' : findingRecord.status` from
  // the local verdict boolean, which asserted a transition that the guarded
  // update had just declined to make: `findingRecord.verifiedFixedSkipped` was
  // set (honestly) one line above and then overwritten by the projection, so a
  // `dismissed` / `false_positive` / `risk_accepted` row answered the console,
  // the API and every evidence consumer as `verified_fixed` while the database
  // still said `dismissed`. A guarded count of zero is a DECISION, so it has to
  // reach the caller.
  //
  // The rule is "report the row", not "report the verdict": the flip is the
  // only thing that may produce `verified_fixed` here, and a no-flip path
  // (an unrelated KB, `kbCveMatch !== true`) leaves the finding at whatever it
  // actually is rather than asserting a status nobody wrote.
  const verifiedFixedCommitted = !!(findingRecord as any) && !(findingRecord as any).verifiedFixedSkipped;
  const updatedFinding = findingRecord
    ? { ...findingRecord, status: (verified && verifiedFixedCommitted) ? 'verified_fixed' : String((findingRecord as any).status ?? '') }
    : null;
  res.json({ task: updated, verified, stale: verifyStale || undefined, evidence, finding: updatedFinding });
}));

// --- Track C: server-side offline-package fallback (APPENDED — existing blocks untouched) ---
// Contract with Track B: the agent implements `offline_pkg_install` consuming
// params { pkg, kind, sha256, url, targetVersion }. This track produces those
// params: POST fallback-resolve pins an upstream bundle into content-addressed
// FS storage and returns the agent params with an absolute bundle url; GET
// serves the pinned bytes under device-identity auth. No new DB columns —
// bundles live on FS (backend/data/offline-pkg/<sha256>/), audit rows reuse
// the existing appendAudit chain (sqlite duality handled there).
export const offlinePkgRouter = Router();

const OFFLINE_PKG_SHA_RE = /^[0-9a-fA-F]{64}$/;
const OFFLINE_PKG_WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator'];
const OFFLINE_PKG_EXT: Record<string, string> = { deb: 'deb', rpm: 'rpm', apk: 'apk', arch: 'pkg.tar.zst' };

// backend/src/modules/remediation/routes.ts -> 3x up = backend/ -> data/offline-pkg.
// BE-068: the SAME override worker/offline-bundle-gc.ts already reads
// (`VMR_OFFLINE_PKG_DIR`), whose own comment at line 123 says its default
// "mirrors remediation/routes.ts offlinePkgBaseDir". It mirrored the DEFAULT and
// not the override, so the writer side could be pointed at a scratch store while
// this reader could not - and the arm that needed proving here is precisely the
// one that cannot be reached without redirecting this path. One derivation, one
// override, one answer to "where are the bundles". Unset in every deployment
// manifest in this repository, so production behaviour is unchanged.
async function offlinePkgBaseDir(): Promise<string> {
  const pathMod: any = await import('node:path');
  const override = String(process.env.VMR_OFFLINE_PKG_DIR || '').trim();
  if (override) return pathMod.resolve(override);
  const urlMod: any = await import('node:url');
  const here = urlMod.fileURLToPath((import.meta as any).url);
  return pathMod.resolve(pathMod.dirname(here), '..', '..', '..', 'data', 'offline-pkg');
}

/**
 * WK-012: is the pinned bundle actually still ON DISK?
 *
 * `POST /:id/fallback-resolve` returns `offline_pkg_install` params and
 * explicitly creates NO task; the operator reviews them and later
 * `POST /remediations` creates the task that points at the bytes. Between those
 * two calls `worker/offline-bundle-gc.ts` can read its reference set - built
 * from non-terminal `offline_pkg_install` tasks, so a bundle nothing points at
 * yet is invisible to it - and `rmSync` the directory. The task is then created
 * against a sha whose bytes are gone, and the agent's fetch 404s
 * (`PACKAGE_NOT_MIRRORED`) at the moment it tries to install.
 *
 * This is the half of that race the remediation module can close by itself: a
 * task may only be created for a bundle this server can still serve. The OTHER
 * half - the durable reservation - is `reserveResolvedOfflineBundle` below, which
 * makes the RESOLVE create the task instead of leaving the window to the operator.
 */
export async function mirroredBundleOnDisk(sha256: unknown): Promise<{ present: boolean; unreadable?: true; sizeBytes?: number; file?: string }> {
  const sha = String(sha256 || '').trim().toLowerCase();
  if (!OFFLINE_PKG_SHA_RE.test(sha)) return { present: false };
  const fsMod: any = await import('node:fs');
  const pathMod: any = await import('node:path');
  let baseDir = '';
  // BE-068. THE WORST MEMBER OF THE FAMILY, and the only one that writes a
  // durable record of the wrong answer. This used to answer `{ present: false }`
  // for a store it could not LIST, and the caller turns that into a 409
  // `BUNDLE_NOT_MIRRORED` whose body says "is not in this server's mirror ANY
  // MORE" and whose remedy is "re-run fallback-resolve to pin the bytes again".
  // On an unreadable store every clause of that is false, and it is written to
  // the audit chain by `remediation.offline_bundle_missing` - so an operator who
  // acts on it re-downloads a bundle that was never gone. A THIRD answer is
  // needed, and the two must stay distinguishable exactly as
  // `lib/offline-bundle-gc.ts`'s `referencedBundleShas` does: `null` for a store
  // that could not be read, so the sweeper deletes nothing, and the difference
  // from "the store is empty" is never left to the caller's imagination.
  //
  // THE BASE DIRECTORY IS PROBED SEPARATELY, and that is the whole subtlety.
  // `readdirSync(<base>/<sha>)` throws ENOENT for a bundle that is genuinely not
  // there - which is the common case, not an outage - so treating that throw as
  // "unreadable" would convert every legitimate BUNDLE_NOT_MIRRORED into a 503
  // telling the operator to retry and NOT to re-run fallback-resolve, which is
  // the opposite of the remedy they need. A base that does not exist at all is an
  // EMPTY store (a first boot), and a base that exists but cannot be listed is an
  // unreadable one. Only the second is an outage.
  try {
    baseDir = await offlinePkgBaseDir();
    if (fsMod.existsSync(baseDir)) fsMod.readdirSync(baseDir);
  } catch (e) {
    console.warn(`[remediation] offline bundle store UNREADABLE at ${baseDir || '(base dir unresolved)'}: ${String((e as any)?.message || e).slice(0, 200)}`);
    return { present: false, unreadable: true };
  }
  try {
    const dir = pathMod.join(baseDir, sha);
    const names: string[] = fsMod.readdirSync(dir);
    const bin = names.find((n) => /^package\./.test(n));
    if (!bin) return { present: false };
    const full = pathMod.join(dir, bin);
    const st = fsMod.statSync(full);
    // A zero-byte artifact is not a bundle: it would be served and installed.
    if (!st.isFile() || !(st.size > 0)) return { present: false };
    return { present: true, sizeBytes: st.size, file: full };
  } catch (e) {
    // ENOENT here is the honest absent answer: this sha has no directory. Every
    // other code is a store that could not be read under a path that exists.
    if ((e as any)?.code === 'ENOENT') return { present: false };
    console.warn(`[remediation] offline bundle dir UNREADABLE for sha=${sha.slice(0, 12)} under ${baseDir}: ${String((e as any)?.message || e).slice(0, 200)}`);
    return { present: false, unreadable: true };
  }
}

/**
 * WK-012: THE RESOLVE CREATES THE TASK, so the sha is named by a row from the
 * moment the operator receives the params.
 *
 * THE WINDOW THIS CLOSES. `worker/offline-bundle-gc.ts` builds its reference set
 * from TASKS (`referencedBundleShas`), so an operator who has resolved a bundle
 * and has not yet pressed a button is indistinguishable from one who never will:
 *
 *   resolver returns params and creates no task -> operator think-time (UNBOUNDED)
 *   -> POST /remediations creates the task
 *
 * BOTH decision records agree the OUTPUT is what decides this.
 * `docs/decisions/2026-09-29-wk008-auto-remediate-claim-release-point.md` states
 * the discriminator - a claim closes a row when the operation's own output has its
 * creation instant INSIDE the claimed window - and records that `WK-012`'s output
 * was a bundle DIRECTORY, which is not something a row can hold.
 * `docs/decisions/2026-09-29-wk012-no-output-inside-the-window.md` narrows that to
 * a mismatch of MEDIA: the claim is read from a DATABASE ROW and the resolver's
 * output was on the FILESYSTEM, so "the output exists" and "the claim holds" were
 * two different facts about two different stores. Making the resolver write a
 * `RemediationTask` puts the output back in the store the claim is read from, which
 * flips the answer to YES and needs no migration. This is the operator's decision;
 * this is its implementation.
 *
 * --------------------------------------------------------------------------------
 * Q1. WHAT STATE THE TASK IS CREATED IN, AND WHY IT IS ONE THE SWEEPER READS.
 *
 * `pending_approval`. It is a member of `OPEN_TASK_STATUSES`
 * (`lib/remediation-contract.ts`, re-exported by `lib/remediation-dedupe.ts`),
 * which is the same set `offline-bundle-gc.ts` reads through
 * `NON_TERMINAL_OFFLINE_TASK_STATUSES`. A task in a state the reference set does
 * not read protects NOTHING, and that is this row's own failure mode one level
 * down - so the state is chosen against the sweeper's predicate, not against what
 * reads prettiest in a queue. It is also exactly what `POST /remediations`
 * produces today, so the approval gate is unchanged: the task exists before a human
 * approves it in both shapes. `scheduled`/`dispatched` would be resolvable by an
 * accidental approve, which is a worse outcome than the race this closes.
 *
 * --------------------------------------------------------------------------------
 * Q2. WHAT HAPPENS WHEN THE OPERATOR DECLINES, AND WHY THE COST IS VISIBLE.
 *
 * The decided cost is "an operator who resolves to look and then declines leaves a
 * task to cancel". That is only honest if the task can be FOUND and can be CLOSED,
 * so all three halves are wired:
 *
 *   reported  - the resolve response carries `reservation` (id, status, `reused`, and
 *               the exact door to decline through). A field on a response, not a
 *               sentence in a log line nobody reads.
 *   audited   - `remediation.created` for the task, and `remediation.fallback_resolved`
 *               naming `reservationTaskId`, so the queue and the trail agree about
 *               what now exists.
 *   releasable- `POST /api/v1/remediations/:id/reject` accepts `pending_approval` and
 *               writes `rejected` (`rejectTaskById`), and `rejected` is in NEITHER
 *               open set - so declining RELEASES the bundle for the next sweep
 *               instead of pinning it forever. There is deliberately NO delete door
 *               named in the response: `deleteTaskById` is reachable only through the
 *               bulk route, so naming it would be pointing an operator at a door
 *               that is not on the wall.
 *
 * A reservation nobody can observe is not a safety property, and a reservation
 * nobody can release is a leak. The task's own lifecycle answers both, which is
 * also why no lease and no releaser is needed anywhere.
 *
 * --------------------------------------------------------------------------------
 * Q3. WHY AN EXISTING TASK IS RE-USED, AND WHY THE PREDICATE IS NOT A SECOND LIST.
 *
 * Re-use is decided by `(deviceId, action=offline_pkg_install, sha256, OPEN_TASK_STATUSES)`,
 * read INSIDE the transaction that would otherwise create it - so a second resolve,
 * or a resolve after the operator already queued the task by hand, mints nothing and
 * reports the task that is already holding the bytes.
 *
 * The status vocabulary is `OPEN_TASK_STATUSES` IMPORTED from
 * `lib/remediation-dedupe.ts`, never restated. A restated list is the defect this
 * repository has shipped repeatedly: the sweeper would then read a set this writer
 * does not write into, and the reservation would hold nothing.
 *
 * The predicate is deliberately NOT the finding-scoped one, and `createTaskGuarded`
 * is called with a null finding id on purpose. A reservation is a statement about
 * BYTES, not a remediation of a finding: `duplicateTaskRefusal` refuses a closed or
 * verified finding, and refuses a finding that has ANY open task - including a
 * `pkg_update` that names no sha at all. Either refusal would leave the bundle
 * unpinned, which is the defect rather than a fix for it, and reporting the refused
 * task as "the reservation" would name a task that does not hold these bytes.
 * `createTaskGuarded` still earns its place: it is the ONE wrapper for "check and
 * insert in a single transaction", and its discriminated union is what makes "did I
 * create one, or did I re-use one" un-mis-answerable at the type level.
 *
 * `taskIndexFields` stamps `targetCve`/`targetPkg` exactly as `POST /remediations`
 * does, so the denormalization invariant holds at this writer too.
 */
export type OfflineBundleReservation = {
  /** The task naming these bytes, or null in demo mode - see the demo note below. */
  task: any | null;
  taskId: string | null;
  status: string | null;
  /** True when an OPEN task already named this sha, so nothing new was minted. */
  reused: boolean;
  /** The doors this task can be declined through, named exactly. */
  decline: string | null;
};

/**
 * The one derivation of "is some OPEN offline task already holding these bytes?".
 *
 * `paramsJson` is a `String` on sqlite and native `Json` on postgres, so the sha is
 * compared in JS on rows the (indexed) device/action/status filter already narrowed.
 * There is deliberately NO `take`: a capped read that silently drops the row holding
 * the reference is the exact truncation defect `referencedBundleShas` was rewritten
 * to remove, and a duplicate reservation is cheaper than an unpinned bundle.
 */
async function findOpenBundleReservation(db: any, deviceId: string, sha: string): Promise<{ id: string; status: string } | null> {
  const rows: any[] = await db.remediationTask.findMany({
    where: { deviceId, action: 'offline_pkg_install', status: { in: [...OPEN_TASK_STATUSES] } },
    select: { id: true, status: true, paramsJson: true },
    orderBy: { createdAt: 'asc' },
  });
  for (const r of rows) {
    let p: any = null;
    try { p = typeof (r as any).paramsJson === 'string' ? JSON.parse((r as any).paramsJson) : (r as any).paramsJson; } catch { p = null; }
    if (String(p?.sha256 || '').trim().toLowerCase() === sha) {
      return { id: String((r as any).id), status: String((r as any).status || '') };
    }
  }
  return null;
}

/**
 * Create (or re-use) the `offline_pkg_install` task that pins `sha` for this device.
 *
 * DEMO MODE CREATES NOTHING, deliberately. With no `DATABASE_URL` there is no
 * database for `referencedBundleShas()` to read, and it answers `null` for an
 * unavailable one, so the sweeper deletes nothing and there is no race to protect.
 * An in-memory "reservation" here would be a claim nothing can see, and the response
 * says so with `taskId: null` rather than implying a task exists.
 */
export async function reserveResolvedOfflineBundle(input: {
  sourceTask: any;
  params: any;
}): Promise<OfflineBundleReservation> {
  const source = input.sourceTask as any;
  const deviceId = String(source?.deviceId || '');
  const tenantId = String(source?.tenantId || '') || 't_default';
  const sha = String((input.params as any)?.sha256 || '').trim().toLowerCase();
  const findingId = String(source?.findingId ?? '').trim() || null;
  const none: OfflineBundleReservation = { task: null, taskId: null, status: null, reused: false, decline: null };

  // An un-shapeable sha cannot be pinned by name, so there is nothing honest to
  // create. The route has already refused such params (`offlineBundleParamsError`
  // requires 64 hex), so this is a guard, not a new refusal.
  if (!OFFLINE_PKG_SHA_RE.test(sha)) return none;

  const isSqlite = isSqliteUrl();
  const params = input.params;
  let payloadHash = hashPayload(params);
  let signature = signCommand(payloadHash);

  const out = await withDbWrite(async () => {
    // `null` finding id: see Q3 above. The check-and-insert transaction is what
    // this call is here for, and the reuse decision is made inside it.
    const outcome = await createTaskGuarded(prisma, null, async (tx: any) => {
      const existing = await findOpenBundleReservation(tx, deviceId, sha);
      if (existing) return { reused: true as const, row: existing };
      const row: any = await tx.remediationTask.create({
        data: {
          tenantId,
          deviceId,
          findingId,
          action: 'offline_pkg_install',
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          ...taskIndexFields(params),
          payloadHash,
          signature,
          status: 'pending_approval',
          dryRun: false,
        } as any,
      });
      return { reused: false as const, row };
    });
    if ('refusal' in outcome) return { reserved: null, reused: false };
    const { reused, row } = outcome.created as { reused: boolean; row: any };
    // Re-read the committed row ONCE and use it for both the envelope and the
    // response, so the signed envelope and the serialized task are the same row
    // rather than two reads that can disagree under a concurrent transition.
    let fresh: any = row;
    try { fresh = (await prisma.remediationTask.findUnique({ where: { id: String(row.id) } })) ?? row; } catch { fresh = row; }
    if (!reused) {
      // AG-001, the same contract the create route uses: the queued intent is
      // signed at create time and re-signed with a reserved nonce at dispatch. A
      // failed re-sign must not lose the row that is now holding the bytes, so it
      // is warned rather than thrown.
      try {
        const envelope = await issueTaskCommand({ task: fresh, params, persistence: 'delivery', recordAttempt: false });
        await stampTaskSignature(String(fresh.id), envelope);
        payloadHash = envelope.payloadHash;
        signature = envelope.signature;
      } catch (e) {
        warn('fallback-resolve reservation envelope', e, 200);
      }
    }
    const mapped = serializeTask(fresh);
    if (!reused) dispatch('remediation.created', { task: mapped });
    return { reserved: mapped, reused };
  }, () => ({ reserved: null, reused: false }));

  const reserved: any = out?.reserved ?? null;
  if (!reserved || !reserved.id) {
    return { task: null, taskId: null, status: null, reused: false, decline: null };
  }
  const id = String(reserved.id);
  return {
    task: reserved,
    taskId: id,
    status: String(reserved.status || 'pending_approval'),
    reused: !!out.reused,
    decline: `POST /api/v1/remediations/${id}/reject (reason >= 5 chars) - moves it to rejected, which releases this bundle for the next sweep`,
  };
}

// A failed task qualifies for fallback only when its result proves a
// locate/version failure: the manager ran but the package/version was not
// found (apt "Unable to locate package", yum "No match", exit 127,
// TOOL_MISSING coercion, …). Generic failures stay on the retry path.
export function isLocateVersionFailure(resultJson: unknown): boolean {
  let rj: any = null;
  try {
    rj = typeof resultJson === 'string' ? JSON.parse(resultJson as string) : resultJson;
  } catch {
    rj = null;
  }
  if (!rj || typeof rj !== 'object') return false;
  const code = String((rj as any).errorCode || '');
  if (code === 'TOOL_MISSING') return true;
  if (code === 'PACKAGE_NOT_MIRRORED' || code === 'UPSTREAM_UNAVAILABLE') return true;
  const stdout = String((rj as any).stdout || '');
  const detail = String((rj as any).errorDetail || '');
  const blob = `${stdout}\n${detail}`;
  if (/(unable to locate package|package .* not found|no such package|no match for|failed to find|version .* not found|could not find .* version|command not found|not installed|404)/i.test(blob)) {
    return true;
  }
  const exit = Number((rj as any).exitCode);
  if (Number.isFinite(exit) && (exit === 127 || exit === 100) && blob.trim().length > 0) return true;
  return false;
}

// Device-identity gate for bundle downloads (mirrors main.ts deviceIdentityCheck
// semantics without importing main.ts — remediation/routes.ts is imported BY
// main.ts, so a static import would be circular): fingerprint pin wins, then
// write-role-JWT fallback; read-only JWTs get 403, anonymous gets 401, and an
// unreachable DB fails closed to 503 (cert state lives in the DB).
async function checkOfflinePkgDownloadAuth(req: any, res: any): Promise<{ ok: true; via: 'fingerprint' | 'jwt' } | null> {
  const { isDbAvailable: dbOkFn, prisma: prismaClient } = await import('../../lib/prisma.js');
  if (!(await dbOkFn())) {
    res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
    return null;
  }
  const fp = String(req.headers?.['x-vmr-cert-fingerprint'] || '').trim();
  if (fp) {
    try {
      const hit: any = await (prismaClient as any).device.findFirst({
        where: { certFingerprint: fp },
        select: { id: true, certFingerprint: true, tenantId: true, os: true, osVersion: true, osBuild: true, arch: true, agent: { select: { certExpiry: true } } },
      });
      if (hit?.id) {
        // S3 parity with main.ts deviceIdentityCheck (which cannot be imported
        // here — main.ts imports this module, so a static import would cycle):
        // expired certs, revoked certs, and mTLS-enforced tenants presenting
        // only a fingerprint are all denied, same codes as the main gate.
        const expiry = hit.agent?.certExpiry ? new Date(hit.agent.certExpiry) : null;
        if (expiry && Number.isFinite(expiry.getTime()) && expiry.getTime() < Date.now()) {
          res.status(401).json({ error: 'Device certificate expired', code: 'AUTH_REQUIRED' });
          return null;
        }
        try {
          const storedFp = hit.certFingerprint ? String(hit.certFingerprint) : '';
          if ((storedFp && isRevoked(storedFp)) || isRevoked(hit.id)) {
            res.status(401).json({ error: 'Device certificate revoked', code: 'AUTH_REQUIRED' });
            return null;
          }
        } catch {
          /* revocation-list read failure: fall through to the pin check below */
        }
        try {
          if (mtlsEnforceDeniesDevice({ os: hit.os, osVersion: hit.osVersion, osBuild: hit.osBuild, arch: hit.arch }, hit.tenantId, 'fingerprint')) {
            res.status(401).json({ error: 'mTLS client certificate required', code: 'AUTH_REQUIRED' });
            return null;
          }
        } catch {
          res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
          return null;
        }
        try {
          (req as any).authDeviceId = hit.id;
        } catch {}
        try {
          (req as any).authMethod = 'fingerprint';
        } catch {}
        return { ok: true, via: 'fingerprint' };
      }
    } catch {
      res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
      return null;
    }
  }
  const h = String(req.headers?.authorization || '');
  if (h.startsWith('Bearer ')) {
    try {
      const { getJwtSecret } = await import('../../lib/vault.js');
      const jwtMod: any = await import('jsonwebtoken');
      const jwtLib: any = jwtMod.default ?? jwtMod;
      const decoded: any = jwtLib.verify(h.slice(7), getJwtSecret(), { algorithms: ['HS256'] });
      const role = String(decoded?.role || '');
      if (!OFFLINE_PKG_WRITE_ROLES.includes(role)) {
        res.status(403).json({ error: 'Insufficient role for agent endpoints', code: 'FORBIDDEN' });
        return null;
      }
      const { isTokenRevoked: revokedFn } = await import('../auth/routes.js');
      if (await revokedFn(h.slice(7))) {
        res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'AUTH_REQUIRED' });
        return null;
      }
      try {
        (req as any).authMethod = 'jwt';
      } catch {}
      return { ok: true, via: 'jwt' };
    } catch {
      // fall through to 401 below
    }
  }
  if (fp) {
    res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'AUTH_REQUIRED' });
    return null;
  }
  res.status(401).json({ error: 'Authentication required', code: 'AUTH_REQUIRED' });
  return null;
}

// POST /remediations/:id/fallback-resolve — Operator+: pin a failed
// locate/version task's package into a content-addressed bundle and return
// offline_pkg_install params.
//
// WK-012: it CREATES the task, in `pending_approval`, and reports it as
// `reservation` / `reservationTaskId`. It used to create NO task and return
// params for an operator to press a button for, which left the sha named by
// nothing while the operator thought - unbounded - and the GC's reference set
// is built from tasks, so the bytes could be collected in that gap. The task IS
// the reservation. See `reserveResolvedOfflineBundle` for the state, the decline
// path and the re-use rule.
remediationRouter.post('/:id/fallback-resolve', asyncHandler(async (req: any, res) => {
  const user = (req as any).user;
  if (!user) {
    const eb = toErrorBody(new VmrError('AUTH_REQUIRED', 'Unauthorized'));
    return res.status(eb.status).json(eb.body);
  }
  if (bulkRoleOrder(user?.role || null) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for fallback resolve', code: 'FORBIDDEN' });
  }
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  if (String(task.status) !== 'failed') {
    return res.status(409).json({ error: `Only failed tasks can be fallback-resolved (status is ${task.status}) — create a fresh task instead`, code: 'CONFLICT', status: task.status });
  }
  if (!isLocateVersionFailure((task as any).resultJson)) {
    return res.status(409).json({ error: 'Task failure does not show a locate/version failure (expected "Unable to locate package" / version-not-found stdout or TOOL_MISSING) — use retry instead', code: 'CONFLICT' });
  }
  const params: any = parseJsonField((task as any).paramsJson) || {};
  const pkg = String(params.pkg || params.name || '').trim();
  const targetVersion = String(params.targetVersion || params.version || '').trim();
  if (!pkg) return res.status(400).json({ error: 'task has no package (params.pkg/name) to resolve', code: 'VALIDATION' });
  if (!targetVersion || targetVersion === 'latest') {
    return res.status(409).json({ error: 'task has no pinned targetVersion — offline bundles require an exact upstream version', code: 'PACKAGE_NOT_MIRRORED' });
  }
  let device: any = null;
  try {
    if (await isDbAvailable()) {
      device = await prisma.device.findUnique({ where: { id: task.deviceId } });
    }
  } catch {
    device = null;
  }
  if (!device) return res.status(503).json({ error: 'Device unavailable — cannot determine distro for fallback resolve', code: 'DB_UNAVAILABLE' });
  const lib: any = await import('../../lib/offline-pkg-sources.js');
  const distroToken = lib.deviceDistroFromOs((device as any).os, (device as any).osVersion);
  if (!distroToken) {
    return res.status(404).json({ error: `unsupported distro "${String((device as any).os || '')} ${String((device as any).osVersion || '')}".trim() || 'unknown'} — no offline mirror configured`, code: 'PACKAGE_NOT_MIRRORED' });
  }
  let resolved: any;
  try {
    resolved = await lib.resolveOfflinePkg({
      pkg,
      targetVersion,
      distro: distroToken,
      arch: String((device as any).arch || 'x64'),
      release: String((device as any).osVersion || ''),
    }, { fetchImpl: noRedirectUpstreamFetch });
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
  if (!resolved || resolved.ok !== true) {
    const code = String(resolved?.code || 'UPSTREAM_UNAVAILABLE');
    const status = code === 'PACKAGE_NOT_MIRRORED' ? 404 : 502;
    return res.status(status).json({ error: String(resolved?.reason || 'upstream unavailable'), code, reason: resolved?.reason, distro: distroToken });
  }
  if (!lib.isAllowedDownloadUrl(resolved.url)) {
    return res.status(502).json({ error: 'resolver returned a non-allow-listed host — refusing (pkgs.org is discovery only)', code: 'UPSTREAM_UNAVAILABLE' });
  }
  // Content-addressed store: backend/data/offline-pkg/<sha256>/ (+meta.json).
  // Download once — a second resolve for the same bytes reuses the dir.
  const fsMod: any = await import('node:fs');
  const pathMod: any = await import('node:path');
  const baseDir = await offlinePkgBaseDir();
  const sha = String(resolved.sha256).toLowerCase();
  const dir = pathMod.join(baseDir, sha);
  const ext = OFFLINE_PKG_EXT[String(resolved.kind)] || 'bin';
  const fileName = `package.${ext}`;
  const filePath = pathMod.join(dir, fileName);
  const metaPath = pathMod.join(dir, 'meta.json');
  try {
    const alreadyMeta: string | null = (() => {
      try {
        return fsMod.existsSync(filePath) && fsMod.existsSync(metaPath) ? fsMod.readFileSync(metaPath, 'utf8') : null;
      } catch {
        return null;
      }
    })();
    if (!alreadyMeta) {
      const maxBytes = Number(lib.OFFLINE_PKG_MAX_BYTES || 512 * 1024 * 1024);
      // B4+S9: never follow redirects off the allowlist (redirect:'manual' +
      // 3xx refusal + final-URL re-validation), bounded by a 30s timeout.
      const dl: Response = await (globalThis as any).fetch(resolved.url, { redirect: 'manual', signal: AbortSignal.timeout(30000) });
      if (!dl || !(dl as any).ok) {
        return res.status(502).json({ error: `upstream fetch failed for ${pkg} ${targetVersion} (${(dl as any)?.status || 'network-error'})`, code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin });
      }
      const dlStatus = Number((dl as any)?.status || 0);
      if (dlStatus >= 300 && dlStatus < 400) {
        return res.status(502).json({ error: `upstream redirect refused for ${pkg} ${targetVersion} (${dlStatus}) — mirrors must serve bytes directly`, code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin });
      }
      const finalUrl = String((dl as any)?.url || resolved.url);
      if (!lib.isAllowedDownloadUrl(finalUrl)) {
        return res.status(502).json({ error: 'upstream final URL is not allow-listed — refusing (pkgs.org is discovery only)', code: 'UPSTREAM_UNAVAILABLE' });
      }
      const lenRaw = (dl as any).headers?.get?.('content-length');
      const len = lenRaw != null ? Number(lenRaw) : NaN;
      if (Number.isFinite(len) && len > maxBytes) {
        return res.status(502).json({ error: `upstream bundle is ${len} bytes (cap ${maxBytes})`, code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin });
      }
      // BE-026 (the third named site): STAGE THE BUNDLE AS A STREAM.
      //
      // The shape that was here read the whole upstream artifact into this
      // process before anything was written - `await res.arrayBuffer()` then
      // `createHash().update(bytes)` then `writeFileSync(tmp, bytes)` - so a
      // single fallback-resolve held the ENTIRE package in memory. The cap
      // above is `OFFLINE_PKG_MAX_BYTES`, 512 MiB by default, and a real
      // offline mirror serves a whole distro .deb/.rpm/.msi; the identical
      // shape was already removed from the agent manifests in wave 3 and this
      // is the last copy of it.
      //
      // The digest is now produced in the SAME pass as the write, from the
      // chunks on their way to disk, so the artifact is never resident. That
      // also makes the cap real rather than after-the-fact: the old code could
      // only compare `bytes.length` once 512 MiB was already allocated, so an
      // upstream that lied about (or omitted) content-length got its whole body
      // buffered before the refusal. The meter aborts the stream the moment
      // the cap is crossed, and says how far it got - a bound silently reached
      // is the same defect one level down.
      const { default: cryptoMod } = await import('node:crypto');
      const { Readable, Transform } = await import('node:stream');
      const { pipeline } = await import('node:stream/promises');
      fsMod.mkdirSync(dir, { recursive: true });
      const tmp = `${filePath}.tmp-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      const dropTmp = () => {
        try { fsMod.rmSync(tmp, { force: true }); } catch { /* nothing staged */ }
        // The directory was created by THIS call, moments ago, and a failed
        // stage leaves it empty. `rmdirSync` refuses a non-empty directory, so
        // this can only ever remove the husk this call made - it is not a
        // delete of a bundle some other resolve owns. An empty husk is inert
        // (`mirroredBundleOnDisk` needs a `package.*`), but it is a
        // content-addressed directory that claims a sha exists, and the next
        // resolve's `existsSync(metaPath)` would find nothing and simply
        // restage. Removing it keeps "a sha directory exists" meaning "a
        // bundle is there".
        try { fsMod.rmdirSync(dir); } catch { /* not empty, or already gone */ }
      };
      const hash = cryptoMod.createHash('sha256');
      let written = 0;
      const meter = new Transform({
        transform(chunk: any, _enc: string, cb: (e?: Error | null, c?: any) => void) {
          written += chunk.length;
          if (written > maxBytes) {
            cb(new Error(`upstream bundle exceeds the ${maxBytes}-byte cap (read ${written} bytes before aborting)`));
            return;
          }
          hash.update(chunk);
          cb(null, chunk);
        },
      });
      let actual = '';
      try {
        const body = (dl as any).body;
        if (!body || typeof body.getReader !== 'function') throw new Error('upstream response carried no readable body stream');
        await pipeline(Readable.fromWeb(body), meter, fsMod.createWriteStream(tmp));
        if (!written) {
          dropTmp();
          return res.status(502).json({ error: 'upstream bundle empty or exceeds size cap', code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin });
        }
        actual = hash.digest('hex');
      } catch (e: any) {
        // Every refusal leaves NO staged bytes behind: an aborted or failed
        // stream must not leave a half-written .tmp that the next resolve
        // would treat as a complete mirror.
        dropTmp();
        return res.status(502).json({ error: String((e as any)?.message || 'bundle download failed').slice(0, 200), code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin, bytesRead: written, cap: maxBytes });
      }
      if (actual.toLowerCase() !== sha) {
        dropTmp();
        return res.status(502).json({ error: 'upstream bundle hash mismatch — mirror changed mid-resolve', code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin, bytesRead: written });
      }
      fsMod.renameSync(tmp, filePath);
      fsMod.writeFileSync(
        metaPath,
        JSON.stringify({ pkg, targetVersion, distro: distroToken, arch: resolved.arch, kind: resolved.kind, origin: resolved.origin, upstreamUrl: resolved.url, sha256: sha, size: written, storedAt: new Date().toISOString() }),
      );
    }
  } catch (e: any) {
    const eb = toErrorBody(e);
    if (eb.status >= 500) return res.status(502).json({ error: String((e as any)?.message || 'bundle download failed').slice(0, 200), code: 'UPSTREAM_UNAVAILABLE' });
    return res.status(eb.status).json(eb.body);
  }
  const bundleUrl = `${resolveServerUrl(req).replace(/\/$/, '')}/api/v1/agent/offline-pkg/${sha}`;
  const agentParams = { pkg, kind: resolved.kind, sha256: sha, url: bundleUrl, targetVersion };
  // WK-012: the RESERVE. Until this call the sha was named by nothing anywhere, and
  // `worker/offline-bundle-gc.ts` reads its reference set from tasks, so the bytes
  // could be collected during exactly the unbounded think-time between this response
  // and the operator's `POST /remediations`. Creating the task HERE makes the row the
  // reservation: no lease, no releaser, no duration, and no migration. See
  // `reserveResolvedOfflineBundle` for the three questions it answers.
  //
  // It THROWS rather than degrading: a resolve that cannot record a reservation must
  // not answer 200 with params and an implied safety property it does not have.
  // `withDbWrite` turns a failing primary into a retryable 503 DB_UNAVAILABLE, and a
  // demo-mode resolve (no DATABASE_URL, so no sweeper can delete anything) reports
  // `taskId: null` explicitly rather than pretending.
  const reservation = await reserveResolvedOfflineBundle({ sourceTask: task, params: agentParams });
  await audit('remediation.fallback_resolved', task.id, {
    url: bundleUrl, sha, origin: resolved.origin, pkg, targetVersion, kind: resolved.kind, deviceId: task.deviceId,
    // The two facts a reader of the trail needs and which used to be unfalsifiable:
    // WHICH task now holds these bytes, and whether this call created it or re-used
    // one that already did.
    reservationTaskId: reservation.taskId,
    reservationReused: reservation.reused,
  });
  return res.json({
    taskId: task.id,
    params: agentParams,
    bundle: { sha256: sha, size: resolved.size, origin: resolved.origin, url: bundleUrl, upstreamUrl: resolved.url },
    // WK-012: the DECIDED COST, made visible. `reservationTaskId` is the task that
    // pins these bytes; `reused` says whether this call minted it; `decline` names
    // the exact door for an operator who resolves to look and then decides against
    // it. Without this the cost is a task nobody knows about, which sits in the
    // queue forever and pins a bundle forever.
    reservationTaskId: reservation.taskId,
    reservation: {
      taskId: reservation.taskId,
      status: reservation.status,
      action: 'offline_pkg_install',
      deviceId: task.deviceId,
      reused: reservation.reused,
      decline: reservation.decline,
      note: reservation.taskId
        ? 'This task pins the bundle against worker/offline-bundle-gc until it reaches a terminal state. Approve it to install, or decline it through `decline` to release the bundle.'
        : 'No task was created (no DATABASE_URL), so there is no sweeper reading a reference set and nothing to pin.',
    },
  });
}));

// GET /api/v1/agent/offline-pkg/:sha256 — stream a pinned bundle (mounted in
// main.ts at /api/v1/agent/offline-pkg). Device-identity auth: enrolled
// fingerprint pin or write-role JWT; read-only JWTs get 403.
offlinePkgRouter.get('/:sha256', asyncHandler(async (req: any, res) => {
  const gate = await checkOfflinePkgDownloadAuth(req, res);
  if (!gate) return;
  const sha = String(req.params.sha256 || '').toLowerCase();
  if (!OFFLINE_PKG_SHA_RE.test(sha)) {
    return res.status(400).json({ error: 'sha256 must be a 64-char hex digest', code: 'VALIDATION' });
  }
  const pathMod: any = await import('node:path');
  const fsMod: any = await import('node:fs');
  const baseDir = await offlinePkgBaseDir();
  const dir = pathMod.join(baseDir, sha);
  const resolvedBase = pathMod.resolve(baseDir);
  const resolvedDir = pathMod.resolve(dir);
  if (resolvedDir !== pathMod.join(resolvedBase, sha)) {
    return res.status(400).json({ error: 'invalid bundle id', code: 'VALIDATION' });
  }
  let meta: any = null;
  try {
    meta = JSON.parse(fsMod.readFileSync(pathMod.join(resolvedDir, 'meta.json'), 'utf8'));
  } catch {
    meta = null;
  }
  const ext = OFFLINE_PKG_EXT[String(meta?.kind)] || 'bin';
  const filePath = pathMod.join(resolvedDir, `package.${ext}`);
  const legacyPath = pathMod.join(resolvedDir, 'package.bin');
  let servePath: string | null = null;
  try {
    if (fsMod.existsSync(filePath)) servePath = filePath;
    else if (fsMod.existsSync(legacyPath)) servePath = legacyPath;
  } catch {
    servePath = null;
  }
  if (!servePath) {
    return res.status(404).json({ error: `offline bundle not mirrored: ${sha}`, code: 'PACKAGE_NOT_MIRRORED', hint: 'resolve it first: POST /api/v1/remediations/:id/fallback-resolve' });
  }
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Package-SHA256', sha);
  res.setHeader('Content-Disposition', `attachment; filename="${sha}.${ext}"`);
  return res.sendFile(servePath);
}));
