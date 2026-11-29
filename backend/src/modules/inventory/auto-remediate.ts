// F-18 stage 6: the auto-remediation trigger and its claim accounting,
// extracted from inventory/routes.ts. The gate stack is unchanged.
import crypto from 'node:crypto';
import { isSqliteUrl } from '../../lib/db.js';
import { isKernelPinnedPkg, taskIndexFields } from '../../lib/finding-index.js';
import { OFFLINE_AFTER_MS } from '../../lib/liveness.js';
import { runInTransaction, type RunContext } from '../../lib/operation-run.js';
import { signCommand } from '../../lib/pki.js';
import { policiesScoped, policyScoped } from '../../lib/policy.js';
import { prisma } from '../../lib/prisma.js';
import { FINDING_AUTOMATION_MUTABLE } from '../../lib/statuses.js';
import { firstFixed as firstFixedLib } from '../../lib/finding-package.js';
// ── Shared auto-remediation trigger (GAP2, production readiness 2026-09-15) ──
// Extracted verbatim from the alias-correlation new-finding branch so the
// TRIVY discovery path (and future paths) get the SAME gate stack: global
// toggle, circuit breaker, device-online, policy existence + risk threshold +
// allow-list, open-task dedup, 24h verify-loop suppression, change freeze,
// canary rings, empty-package guard. With requireApproval=false the queued
// task now also promotes the finding to remediation_approved (mirrors the
// manual approve route, S2) so the operator sees it as spoken-for; the
// auto-dispatch worker delivers it through the real window/mutex gates.
export interface AutoRemediateContext {
  device: any;
  agentHeartbeat?: Date | null;
  tenantId: string;
  createdFindingId: string;
  cveId: string;
  pkgRaw: unknown;
  targetVersionRaw?: unknown;
  risk: number;
  /** Evidence software vendor ('pip'/'npm'/...) when known: routes the task to
   * the manager that can actually fix it (apt cannot upgrade a pip package). */
  vendorRaw?: unknown;
  /** Origin of the finding. Correlation-only matches require analyst
   * confirmation before remediation; scanner-confirmed trivy findings keep
   * the automatic path. Omitted for legacy/direct callers. */
  source?: 'correlation' | 'trivy';
  /** Sweep-scoped policy memo (tenantId -> policy row or null). One map per
   * sweep/ingest shares a SINGLE policy read across thousands of findings
   * instead of re-querying per finding. Lifetime is ONE operation by
   * construction (fresh map per sweepBacklogAutoRem tick / processInventoryJob
   * call) — never global, so no cross-test staleness and no stale-policy
   * window beyond the in-flight operation. Omit for a fresh read. */
  policyCache?: Map<string, any | null>;
}

/** First catalogued fix only — local binding + re-export from lib/finding-package (single source). */
const firstFixed = firstFixedLib;
export { firstFixedLib as firstFixed };

// ── WK-008: the auto-remediation create is claimed, and the claim is self-releasing ──
//
// WHY A CLAIM AND NOT THE FILED UNIQUE CONSTRAINT. `RemediationTask` carries an
// `@id` and four `@@index`es and no unique key in either schema, and the filed
// recommendation is not free even once migrations are allowed: `targetCve` and
// `targetPkg` are NULLABLE and both SQLite and PostgreSQL treat NULLs as
// distinct inside a unique index, so `@@unique([deviceId, action, targetCve])`
// would not bind a row whose `targetCve` is null - and the invariant that is
// actually wanted is conditional on status ("only while the task is open"),
// which needs a partial index Prisma does not model declaratively.
// `OperationRun.id` is a CALLER-DERIVED `@id`, so a plain insert IS the atomic
// claim and `onConcurrentDuplicate: 'refuse'` is the default. Same primitive
// `WK-010` closed on, and the fifth time in two weeks a caller-derived primary
// key replaced a "requires a Prisma migration" verdict.
//
// WHY IT IS SELF-RELEASING, WHICH IS THE WHOLE ANSWER. The output of this
// operation is the `RemediationTask`, and it is created INSIDE the claimed
// window, so the next caller re-claims the same id, re-runs the same re-check
// on its own transaction, finds the task, and converges on its id. Nothing has
// to release the claim afterwards and no durable state is pinned. That is
// exactly what `WK-012`'s bundle reservation lacks: its output is a directory
// created by a route no worker holds a window over, so a claim there would have
// to span operator think-time and nothing in this repository can release it.
// The discriminator is one sentence - a claim closes the row when the
// operation's own output is created inside the claimed window.
//
// THE KEY CARRIES NO TIME COMPONENT, and that is the OPPOSITE of `WK-010`'s
// cron-anchored id, on purpose. A device legitimately needs a NEW task for the
// same CVE once the previous one reached a terminal state and the 24h
// verify-loop window below elapsed; a time bucket would refuse that second,
// legitimate remediation forever. `Finding @@unique([deviceId,
// vulnerabilityId])` is what makes (deviceId, cveId) determine the finding,
// which is what lets one cve-keyed id cover all three OR arms of the dedup
// predicate - so IF THAT UNIQUE KEY EVER CHANGES, THIS KEY MUST CHANGE WITH IT.
//
// IT DEPENDS ON RE-CLAIMING A COMPLETED RUN, AND HERE IS HOW THAT INTERACTS
// WITH THE 2026-09-29 PROVENANCE FIX IN `lib/operation-run.ts`. That fix
// refuses a caller which LOST THE PRIMARY KEY on the run-row create, whatever
// the row says since, so a concurrent duplicate cannot take over a run the
// winner already finished. The two rules are not in tension because they are
// separated by WHETHER THE CREATE LOST THE KEY: a caller that finds the row
// already present re-claims it (that is the sequential convergence path, and it
// converges on a re-check that finds the winner's task), while a caller that
// collided on the insert is refused. Both leave exactly one task.
//
// WHAT IT DOES NOT REACH, AND MUST NOT BE DESCRIBED AS IF IT DID. The claim is
// OPT-IN PER WRITER. `modules/remediation/routes.ts` creates tasks too and takes
// no claim, so "one open task per (finding, action)" is a rule about the AUTO
// path and is NOT a platform invariant. A unique constraint is the thing that
// would make it one, and that is still blocked on the campaign-wide migration
// ban. The residual is named in the ledger row rather than papered over.

/** The caller-derived claim key for one (device, cve, action) auto-remediation. */
export function autoRemediateRunId(deviceId: string, cveId: string, action: string): string {
  return `auto_remediate:${deviceId}:${cveId}:${action}`;
}

/**
 * Attempts that deferred because another owner's claim was LIVE.
 *
 * A refusal nobody can observe is not a safety property, so the deferral is
 * counted as well as audited. `worker/auto-dispatch.ts` reads the delta around
 * its own loop and reports it on `SweepOutcome.claimContended` and in the
 * one-line tick summary, so contention is a number an operator can watch rather
 * than a queue that mysteriously does not grow.
 */
let autoRemediateClaimContentions = 0;
export function autoRemediateClaimStats(): { contended: number } {
  return { contended: autoRemediateClaimContentions };
}
export function resetAutoRemediateClaimStats(): void { autoRemediateClaimContentions = 0; }

/**
 * WK-008 — the test-only seam between the last gate and the create.
 *
 * It exists so the interleaving this row is about can be produced
 * DETERMINISTICALLY instead of hoped for: a test parks both concurrent callers
 * here, so both have provably finished every read that could authorise a second
 * insert before either reaches the create. Same pattern and same justification
 * as `setReconcileHookForTests` / `__setAutoDispatchPreWriteHookForTests` in
 * `worker/auto-dispatch.ts` (WK-006). It sits OUTSIDE the claim deliberately: a
 * barrier held inside the claim's own transaction would sit on the single
 * SQLite write connection while the other caller tried to claim. Nothing in
 * production calls it.
 */
let autoRemediateBarrierForTests: (() => Promise<void> | void) | null = null;
export function setAutoRemediateBarrierForTests(fn: (() => Promise<void> | void) | null): void {
  autoRemediateBarrierForTests = fn;
}

export async function maybeAutoRemediate(ctx: AutoRemediateContext): Promise<void> {
  const { device: updated, tenantId, cveId, risk } = ctx;
  const _cid = ctx.createdFindingId;
  try {
    const { isAutoRemediationEnabled } = await import('../settings/routes.js');
    const { getRemediationBreaker } = await import('../remediation/breaker-instance.js');
    const { openTaskStatuses } = await import('../remediation/breaker.js');
    const globalEnabled = await isAutoRemediationEnabled();
    if (!globalEnabled) return;
    // Open-status guard (wave 2): ingest now DEFERS auto-remediation until its
    // resolution passes have run, and the backlog sweep re-reads findings that
    // another worker may have closed a moment earlier. A finding that is no
    // longer open has nothing to remediate - queueing it creates a task for a
    // vulnerability the platform has already recorded as fixed (the live
    // campaign saw an auto pkg_update queued for a finding this same request
    // closed). Operator-closed and settled rows are skipped SILENTLY: the
    // resolution pass already audited its own verdict, and a second "suppressed"
    // audit for a row that is simply done is noise.
    if (_cid) {
      const cur: any = await prisma.finding
        .findUnique({ where: { id: String(_cid) }, select: { status: true } })
        .catch(() => null);
      if (cur && !FINDING_AUTOMATION_MUTABLE.includes(String(cur.status))) return;
    }
    // Circuit breaker: stop creating tasks when tasks are failing abnormally
    const breaker = getRemediationBreaker();
    const bk = breaker.canAutoCreate();
    if (!bk.allowed) {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'remediation.breaker_blocked', targetType: 'device', targetId: updated.id, afterJson: { reason: bk.state.reason, detail: bk.state.detail } });
      } catch {}
      return;
    }
    // Device-health gate: only create auto tasks for devices with a fresh agent heartbeat
    if (!isAgentOnline(ctx.agentHeartbeat) && !(await isAgentOnlineById(updated.id))) {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'remediation.auto_skipped_offline', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, risk } });
      } catch {}
      return;
    }
    // R6-4: per-tenant scoping - only THIS device's tenant may auto-remediate it.
    // Sweep-scoped memo: thousands of findings share one policy read per
    // tenant per operation (see policyCache on AutoRemediateContext).
    const cacheKey = String((updated as any).tenantId || '');
    let pol: any = null;
    let polCached = false;
    if (ctx.policyCache && cacheKey) {
      if (ctx.policyCache.has(cacheKey)) { pol = ctx.policyCache.get(cacheKey); polCached = true; }
    }
    if (!polCached) {
      pol = await policyScoped('auto_remediate', (updated as any).tenantId);
      if (ctx.policyCache && cacheKey) ctx.policyCache.set(cacheKey, pol ?? null);
    }
    if (!pol) return;
    const cfg: any = typeof pol.configJson === 'string' ? JSON.parse(pol.configJson) : pol.configJson;
    const threshold = cfg.riskThreshold ?? 90;
    const allowActions: string[] = cfg.allowActions || ['pkg_update'];
    // Route to the manager that can ACTUALLY fix the evidence package: apt
    // cannot upgrade a pip/npm-installed package (production demo catch 2026-09-15).
    const vendor = String(ctx.vendorRaw ?? '').trim().toLowerCase();
    let action = vendor === 'pip' ? 'pip_update' : vendor === 'npm' ? 'npm_update' : 'pkg_update';
    // QA F1.1: the allowActions gate moved BELOW the kernel reroute - an
    // allowActions:['software_remove'] policy must be able to REACH the
    // reroute (previously pkg_update failed the gate first and the purge
    // path was dead code under its own most-likely config).
    if (risk < threshold) return;
    const requireApproval = cfg.requireApproval !== false;
    // Empty-pkg guard (runs BEFORE the queue gates): package-less findings
    // (lockfile-only trivy rows, whitespace names) must never auto-create a
    // pkg_update - unverifiable nonsense tasks. Suppressed WITH an audit so
    // the operator sees why the finding stays manual.
    const autoPkg = String(ctx.pkgRaw ?? '').trim();
    if (!autoPkg) {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: '', risk, window: 'no-package-evidence', reason: 'no package evidence — needs operator review' } });
      } catch {}
      return;
    }
    // Weak/alias matches are a detection hypothesis, not proof that this
    // package fixes the CVE. The UI already labels them "confirm before
    // remediating"; the automatic path must honour the same rule. Key on the
    // finding's SOURCE, not evidence.matchedAlias (every correlation row sets
    // that flag, so it cannot discriminate weak from strong evidence).
    if (ctx.source === 'correlation') {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: autoPkg, risk, window: 'weak-match', reason: 'alias-correlation finding requires analyst confirmation before remediation' } });
      } catch {}
      return;
    }
    // Package-name contract (QA MEDIUM-10): identical to manual create — shell
    // unsafe strings, CVE/EOL ids, and lockfile-target identities never spawn
    // tasks (they would fail at the host and pollute the breaker).
    try {
      const { SAFE_PKG_RE, INVALID_PKG_RE } = await import('../remediation/routes.js');
      if (!SAFE_PKG_RE.test(autoPkg) || INVALID_PKG_RE.test(autoPkg)) {
        try {
          const { appendAudit } = await import('../audit/routes.js');
          await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: autoPkg, risk, window: 'invalid-package-name', reason: 'evidence package name fails the create-time contract — needs operator review' } });
        } catch {}
        return;
      }
    } catch { /* regex module unavailable: fall through to creation (agent-side safeShellToken still guards) */ }
    // Kernel-pinned packages (round-6): apt cannot upgrade a version-pinned
    // package - the honest remediation is REMOVING the superseded one (purge).
    // Reroute when the policy allows software_remove; otherwise suppress with
    // an audit instead of queueing a doomed pkg_update.
    const kernelPinned = isKernelPinnedPkg(autoPkg);
    if (kernelPinned) {
      if (allowActions.includes('software_remove')) {
        action = 'software_remove';
      } else {
        // QA F1.3 throttle: the fan-out class means thousands of findings hit
        // this branch per sweep - audit once per device+package per 24h.
        let already = false;
        try {
          const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
          const prior: any[] = await prisma.auditEvent.findMany({
            where: { action: 'remediation.auto_suppressed_recent', targetId: updated.id, createdAt: { gte: since } },
            select: { afterJson: true }, take: 100, orderBy: { createdAt: 'desc' },
          } as any);
          already = prior.some((a: any) => {
            try { const j = typeof a.afterJson === 'string' ? JSON.parse(a.afterJson) : a.afterJson; return j?.window === 'kernel-pinned-package' && String(j?.pkg || '') === autoPkg; } catch { return false; }
          });
        } catch {}
        if (!already) {
          try {
            const { appendAudit } = await import('../audit/routes.js');
            await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: autoPkg, risk, window: 'kernel-pinned-package', reason: 'superseded kernel package needs purge-removal; policy allowActions lacks software_remove' } });
          } catch {}
        }
        return;
      }
    }
    if (!allowActions.includes(action)) {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: autoPkg, risk, window: 'allow-actions', reason: `policy allowActions [${allowActions.join(',')}] disallows ${action} — needs operator review` } });
      } catch {}
      return;
    }
    // Dedup: skip if an open task already exists for this device+CVE+action.
    //
    // ONE derivation, used TWICE: the cheap read here and the AUTHORITATIVE
    // re-check inside the claim further down. Two copies of this predicate are
    // two answers for one question, and only the in-transaction copy is the read
    // the claim depends on - the read here is a filter that keeps the claim off
    // the hot path, not the gate.
    const openTaskForThisFinding = () => ({
      deviceId: updated.id,
      action,
      status: { in: openTaskStatuses() },
      OR: [
        { targetCve: cveId },
        { findingId: _cid },
        // One purge task per superseded PACKAGE fixes every CVE finding on
        // it (4,074-row fan-out class) - package dedup for kernel-pinned.
        ...(kernelPinned ? [{ targetPkg: autoPkg }] : []),
      ],
    });
    const dup = await prisma.remediationTask.findFirst({ where: openTaskForThisFinding() as any });
    if (dup) return; // already queued — keep silent (audit exists from creation)
    // Verify-loop guard: terminal state for the same device+CVE+action in 24h
    // means the fix didn't stick; an operator must look (manual is unlimited).
    // 'cancelled' is included (L2): a cancel is operator intent, and without
    // it the next ingest immediately re-queues the task just cancelled.
    if (await prisma.remediationTask.findFirst({
      where: {
        deviceId: updated.id,
        action,
        status: { in: ['failed', 'verified', 'success', 'rolled_back', 'rejected', 'verify_failed', 'cancelled'] },
        // Pkg-keyed as well as CVE-keyed (round-5 E2): apt/pip failures are
        // per-PACKAGE ("already newest version" repeats for every CVE of the
        // package) - suppressing only by CVE let 9 doomed tasks pile up.
        OR: [{ targetCve: cveId }, { targetPkg: autoPkg }],
        updatedAt: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) },
      },
    })) {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: ctx.pkgRaw, risk, window: '24h' } });
      } catch {}
      return;
    }
    // Change freeze (Tier 3): auto tasks are not created while frozen.
    if ((await (async () => {
      const { isFrozen } = await import('../policy/freeze.js');
      // R6-4: freezes are restrictive - own-tenant + default platform freeze both hold.
      const freezePols = await policiesScoped('freeze', (updated as any).tenantId, 'union');
      return isFrozen(new Date(), freezePols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: typeof p.configJson === 'string' ? JSON.parse(p.configJson) : p.configJson })), String(updated.group || 'default')).frozen;
    })()) === true) {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'remediation.auto_frozen', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: ctx.pkgRaw, risk, note: 'change freeze active — finding stays open, task will be created after the freeze lifts' } });
      } catch {}
      return;
    }
    // Canary rings: ring N waits for a ring N-1 success on the same CVE.
    {
      const { rolloutGate } = await import('../policy/rings.js');
      const rolloutGroups: string[] = Array.isArray(cfg.rolloutGroups) ? cfg.rolloutGroups : [];
      if (rolloutGroups.length) {
        const gate = await rolloutGate(String(updated.group || 'default'), rolloutGroups, async (prevGroup) => {
          const ok = await prisma.remediationTask.findFirst({
            where: {
              status: { in: ['success', 'verified'] },
              targetCve: cveId,
              device: { group: prevGroup },
            },
            select: { id: true },
          });
          return !!ok;
        });
        if (!gate.allowed) {
          try {
            const { appendAudit } = await import('../audit/routes.js');
            await appendAudit({ action: 'remediation.auto_ring_waiting', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: ctx.pkgRaw, risk, stage: gate.stage, reason: gate.reason } });
          } catch {}
          return;
        }
      }
    }
    // WK-008 test seam — see setAutoRemediateBarrierForTests. It sits after the
    // last gate and immediately before the create decision, so a test that
    // parks both concurrent callers here has them provably past every read that
    // could authorise a second insert.
    if (autoRemediateBarrierForTests) await autoRemediateBarrierForTests();
    const targetVersion = firstFixed(ctx.targetVersionRaw);
    const params: any = { pkg: autoPkg, targetVersion, cve: cveId, ...(kernelPinned ? { purge: true } : {}) };
    const payloadHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex').slice(0, 16);
    const isSqlite = isSqliteUrl();
    // ── THE CLAIM. Held across the authoritative re-check AND the create, both
    // on `ctx.tx`, so the read the claim depends on is the same transaction that
    // inserts. A re-check through the module client would leave the window wide
    // open and the claim would authorise two creates — which is the defect, not
    // a fix for it. The policy gates above (freeze, canary rings, allow-actions,
    // the kernel-pin reroute) stay OUTSIDE on purpose: a work function issuing
    // its own writes through the module client cannot be wrapped (see
    // runInTransaction's own doc), and none of them writes anything.
    const claimRunId = autoRemediateRunId(updated.id, cveId, action);
    let createdTaskId = '';
    try {
      const run = await runInTransaction(
        {
          runId: claimRunId,
          kind: 'auto_remediate',
          targetId: updated.id,
          tenantId,
          // Only a `running` row with a LIVE lease is refused, so a crashed
          // attempt is taken over instead of pinning the finding forever. The
          // window being covered is one SELECT and one INSERT, so a minute is
          // three orders of magnitude of headroom on the module default.
          leaseMs: 60_000,
          onConcurrentDuplicate: 'refuse',
        },
        async (runCtx: RunContext) => {
          const stillQueued = await runCtx.tx.remediationTask.findFirst({ where: openTaskForThisFinding() as any, select: { id: true } });
          if (stillQueued) return { taskId: null as string | null };
          const row: any = await runCtx.tx.remediationTask.create({
            data: {
              tenantId,
              deviceId: updated.id,
              findingId: _cid,
              action,
              paramsJson: isSqlite ? JSON.stringify(params) : params,
              ...taskIndexFields(params),
              payloadHash,
              signature: signCommand(payloadHash),
              status: requireApproval ? 'pending_approval' : 'scheduled',
              dryRun: false,
            } as any,
          });
          return { taskId: String(row.id) };
        },
        { timeoutMs: 30000, op: 'auto-remediate' },
      );
      createdTaskId = String((run.value as { taskId: string | null } | null)?.taskId || '');
    } catch (claimErr: any) {
      // A DEFERRAL, NOT A RESULT, AND NOT A SILENT ONE. `claimRun` THROWS
      // `OPERATION_RUN_BUSY`, and a caller that read that as "already queued"
      // would turn a race into a LOST REMEDIATION: the holder may be about to
      // roll back and leave no task, and nothing would ever report the gap. So
      // it is counted and audited by name, and the finding is simply left
      // re-evaluable — the next sweep pass or the next ingest re-runs this
      // function, the claim is claimable again, and the re-check either finds
      // the winner's task or creates it.
      if (String(claimErr?.code || '') !== 'OPERATION_RUN_BUSY') throw claimErr;
      autoRemediateClaimContentions += 1;
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'remediation.auto_claim_contended', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: autoPkg, risk, action, findingId: _cid, runId: claimRunId, detail: String(claimErr?.message || '').slice(0, 200) } });
      } catch {}
      console.log(`[auto-rem] claim ${claimRunId} is held by another owner - deferring this evaluation, the finding stays re-evaluable (contended=${autoRemediateClaimContentions})`);
      return;
    }
    // The CONVERGING path: this attempt re-claimed a finished run, re-ran the
    // same re-check and found the winner's task. Emitting `auto_created` again
    // would put two audit rows on one task, and the finding promotion below is
    // naturally re-runnable — so the whole post-create block is skipped.
    if (!createdTaskId) return;
    try {
      const { appendAudit } = await import('../audit/routes.js');
      await appendAudit({ action: 'remediation.auto_created', targetType: 'device', targetId: updated.id, afterJson: { cve: cveId, pkg: autoPkg, risk, policyId: pol.id, requireApproval, action } });
    } catch {}
    if (!requireApproval) {
      // Mirrors POST /:id/approve's promotion (S2): the queue already owns it.
      await prisma.finding.updateMany({
        where: { id: _cid, status: { in: ['open', 'triaged', 'failed'] } },
        data: { status: 'remediation_approved' } as any,
      }).catch(() => {});
    }
  } catch (autoRemErr) {
    // Never swallow silently again: log + audit. The task pipeline
    // (create/sign/dispatch) must stay observable when it breaks.
    console.warn('[auto-rem] trigger failed:', String(autoRemErr).slice(0, 200));
    try {
      const { appendAudit } = await import('../audit/routes.js');
      await appendAudit({ action: 'remediation.auto_error', targetType: 'device', targetId: updated.id, afterJson: { error: String(autoRemErr).slice(0, 300) } });
    } catch {}
  }
}

// Online = real-time liveness (fresh beat within 90s; DB lastHeartbeat
// fallback when the registry is cold). Same threshold as GET /devices.
export function isAgentOnline(lastHeartbeat: any): boolean {
  const t = lastHeartbeat ? new Date(lastHeartbeat).getTime() : NaN;
  return Number.isFinite(t) && Date.now() - t < OFFLINE_AFTER_MS;
}

// Heartbeat check by id — used by the auto-remediation trigger when the
// surrounding query did not include the agent relation.
export async function isAgentOnlineById(deviceId: string): Promise<boolean> {
  try {
    const a = await prisma.agent.findUnique({ where: { deviceId }, select: { lastHeartbeat: true } });
    return isAgentOnline(a?.lastHeartbeat);
  } catch {
    return false; // if we cannot see the agent, treat as not online (fail-closed)
  }
}
