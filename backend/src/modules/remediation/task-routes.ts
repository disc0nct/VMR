// F-18 stage 9: the remediation task lifecycle (create, approve, reject,
// cancel, delete, bulk and schedule), extracted from routes.ts. URLs, route
// order, gates, payloads and transaction boundaries are unchanged.
import { Router } from 'express';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDbWrite, isSqliteUrl } from '../../lib/db.js';
import { VmrError, toErrorBody, warn } from '../../lib/errors.js';
import { capArray } from '../../lib/cap.js';
import { parseJsonField } from '../../lib/db.js';
import { taskIndexFields } from '../../lib/finding-index.js';
import { signCommand } from '../../lib/pki.js';
import { policiesScoped } from '../../lib/policy.js';
import { configuredPublicUrl, resolveBootstrapOrigin, resolveServerUrl } from '../../lib/net.js';
import { checkIdempotency, getIdempotencyKeyFromReq, storeIdempotency } from '../../lib/idempotency.js';
import { isOpenTaskStatus } from '../../lib/remediation-contract.js';
import {
  type DuplicateRefusal,
  createTaskGuarded,
  duplicateTaskRefusal,
} from '../../lib/remediation-dedupe.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { evaluateApproval } from './approval.js';
import { checkCandidateAvailable } from './candidate.js';
import { hashPayload, issueTaskCommand, stampTaskSignature } from './command.js';
import { dispatchTaskCore } from './dispatch.js';
import { offlineBundleParamsError } from './offline-contract.js';
import { checkKbInstallable, checkPkgManagerCapable } from './package-gates.js';
import { mirroredBundleOnDisk } from './agent-offline-routes.js';
import {
  assertTaskTenantForUser,
  audit,
  dispatch,
  loadTask,
  updateTask,
} from './task-store.js';
import { promoteLinkedFinding, serializeTask, validateBody } from './task-support.js';
import { bulkRoleOrder, createSchema, normalizeActionParams, suggestFindingIds, memoryDuplicateRefusal, type TaskStatus } from './task-helpers.js';
import { taskMemory } from './task-memory.js';

export const taskRouter = Router();
taskRouter.post('/', asyncHandler(async (req, res) => {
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
    // FE-002: the same refusal, against the in-memory store. A DB outage is
    // not a licence to queue a second patch attempt for a finding that
    // already has one open in this process. Recorded as a value, never a
    // response: this branch RETURNS to the route, which sends the answer.
    if (findingId) {
      const openMem = taskMemory.tasks.find(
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
    taskMemory.tasks.push(task);
    // Cap the fallback store (oldest dropped) — bounded memory during DB outage
    capArray(taskMemory.tasks);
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

taskRouter.post('/:id/approve', asyncHandler(async (req, res) => {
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
 * BE-015: conditional status transition; returns null when the row moved.
 * The measured predicate rationale (why `updatedAt` is not a usable predicate,
 * and why `nextVersionStamp` exists) is on `nextVersionStamp` in
 * `task-helpers.ts`.
 */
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

taskRouter.post('/:id/reject', asyncHandler(async (req, res) => {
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
    const mem: any[] = taskMemory.tasks;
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

taskRouter.post('/:id/cancel', asyncHandler(async (req, res) => {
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
    const mem: any[] = taskMemory.tasks;
    const i = mem.findIndex((x: any) => x.id === id);
    if (i < 0) throw await casLostRace(id, String(task.status), 'delete');
    mem.splice(i, 1);
  }
  await audit('remediation.deleted', id, { action: task.action, deviceId: task.deviceId, findingId: task.findingId || null, status: task.status, actor });
  return { id, deleted: true };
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
taskRouter.post('/bulk', asyncHandler(async (req, res) => {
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




// Thin route wrapper - all logic lives in dispatchTaskCore (shared with the
// auto-dispatch worker; production readiness 2026-09-15 GAP1).
taskRouter.post('/:id/schedule', asyncHandler(async (req, res) => dispatchTaskCore(req, res)));

// F-18 stage 8: result/verify/rollback/retry/fallback-resolve. Mounted after
