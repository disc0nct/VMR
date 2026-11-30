// F-18 stage 5: the remediation dispatch orchestration, extracted from
// routes.ts. The gate order, status codes, audits and delivery contract are
// unchanged; the route and the auto-dispatch worker share this one core.
import { type CommandEnvelopeV1 } from '../../lib/command-envelope.js';
import { isSqliteUrl } from '../../lib/db.js';
import { parseJsonField } from '../../lib/db.js';
import { warn } from '../../lib/errors.js';
import { policiesForTenantStrict, policiesScoped } from '../../lib/policy.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import {
  agentDispatchResponse,
  dryRunUnavailableResponse,
  DRY_RUN_UNAVAILABLE_STATUS,
  signedDryRunDispatchResponse,
} from '../../lib/remediation-contract.js';
import { isOpenTaskStatus, OPEN_TASK_STATUSES } from '../../lib/remediation-dedupe.js';
import { findWindowForDevice } from '../policy/window.js';
import { checkCandidateAvailable } from './candidate.js';
import { issueTaskCommand, commandWireItem, stampTaskSignature } from './command.js';
import { runPrecheck } from './precheck.js';
import {
  validateBody,
  serializeTask,
  getDeviceGroup,
  getPlaybookForTask,
  promoteLinkedFinding,
  packageMutexBusyMessage,
  isPermanentEnvelopeFailure,
  PRECHECK_LEGACY_DEFAULT_FREE_DISK_MB,
} from './task-support.js';
import { loadTask, assertTaskInTenant, updateTask, audit, dispatch } from './task-store.js';
import {
  checkKbInstallable,
  checkPkgManagerCapable,
  observedPreExecutionState,
} from './package-gates.js';
import { offlineBundleParamsError } from './offline-contract.js';
import { taskMemory } from './task-memory.js';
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
        const mem: any[] = taskMemory.tasks;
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
    const mem: any[] = taskMemory.tasks;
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
        const mem: any[] = taskMemory.tasks;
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
