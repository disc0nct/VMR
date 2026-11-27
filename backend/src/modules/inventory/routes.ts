import { Router } from 'express';
import { z } from 'zod';
import crypto from 'node:crypto';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { computeRiskScore, computeSlaDue } from '../../lib/risk.js';
import { deriveHostId } from '../../lib/host-id.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDbWrite, withDurableWrite, isSqliteUrl, hasConfiguredDatabase } from '../../lib/db.js';
import { runRecorded, runInTransaction, type RunContext } from '../../lib/operation-run.js';
import { matchesVuln, buildAliasIndex, candidateVulns, compareVersions, dialectForVendor } from '../../lib/version.js';
import { epssToExploitScore } from '../intel/epss.js';
import { derivePostureCounts, effectivePostureTime, normalizePostureFindings } from '../../lib/posture-report.js';
// EPSS -> exploitMaturity (0-10 scale): null/unknown stays undefined so
// scoring falls back to the KEV/hasExploit defaults (no regression).
const epssMaturity = (v: any): number | undefined =>
  (v && typeof v.epss === 'number' ? epssToExploitScore(v.epss) : undefined);
import { storeEvidence } from '../report/evidence.js';
import { FINDING_AUTOMATION_MUTABLE } from '../../lib/statuses.js';
import { signCommand, serverPublicKeyB64, serverKeyId, revokeDeviceCert } from '../../lib/pki.js';
import { signCommandEnvelope, deriveCommandArtifacts, type CommandEnvelopeV1 } from '../../lib/command-envelope.js';
import { issueCommandEnvelope } from '../../lib/command-store.js';
import { warn, VmrError } from '../../lib/errors.js';
import { agentServerOrigins, configuredPublicUrl, resolveServerUrl } from '../../lib/net.js';
import { capArray } from '../../lib/cap.js';
import { evaluateProvisionStreak, parseProvisionBlock, provisionHealthOf } from '../../lib/provision-health.js';
// AG-022: the ONE derivation of "this task's outcome is still uncertain". It
// lives in modules/agent/ because the device-facing attempt record is that
// module's subject, and it is shared rather than restated because the heartbeat
// that delivers commands and the sweeper that times them out must not disagree
// about whether an attempt is still in flight.
import { openAttemptLeases, describeLease, type UnresolvedAttemptReport } from '../agent/attempt-lease.js';

// Advertised server addresses for agent failover (the same pinned seam as
// /agent/server-urls - AG-007). The agent MERGES this list into its rotation
// pool, so it is an origin decision the server makes on the agent's behalf:
// it must be the operator-configured origin, never a mix of that origin with
// plaintext LAN addresses discovered on this host.
function lanServerUrls(): string[] {
  try {
    return agentServerOrigins();
  } catch {
    return [];
  }
}
import { waitForCommands, pushCommands } from '../../lib/realtime.js';
// Real-time liveness registry (instant online/offline) — see lib/liveness.ts.
import { markAlive, markOfflineNow, isLive, startLivenessSweeper, OFFLINE_AFTER_MS } from '../../lib/liveness.js';

// Liveness sweeper: flips Agent.status active<->offline every 15s based on
// the real-time registry (and starts once at import — routes load in prod
// before the first request). Skipped under vitest via NODE_ENV=test.
if (process.env.NODE_ENV !== 'test') startLivenessSweeper();
// Canonical activation predicate (shared lib) — lifecycle/routes.ts re-exports it.
import { exceptionActiveState } from '../lifecycle/routes.js';
import { deriveFindingPackage, firstFixed as firstFixedLib } from '../../lib/finding-package.js';
// AG-025: the self-update flavor router is the ONE canonical derivation in
// lib/agent-binary.ts, and the bootstrap-artifact directory is the ONE resolver
// in lib/agent-mirror.ts. This module used to carry its own copy of both (see
// agentBinaryFile / distBinarySha below).
import { agentBinaryFile as canonicalAgentBinaryFile } from '../../lib/agent-binary.js';
import { agentBinaryDir } from '../../lib/agent-mirror.js';
import { findingIndexFields, taskIndexFields, isKernelPinnedPkg } from '../../lib/finding-index.js';
import { policyScoped, policiesScoped } from '../../lib/policy.js';
import { findingRiskFor } from '../../lib/finding-risk.js';
import { postureGradeFor } from '../../lib/posture-grade.js';
import { asyncHandler } from '../../middleware/async-handler.js';

// Finding states a fresh ingest may REOPEN onto the same row when the
// vulnerability is seen again. Dismissed stays dismissed (operator decision);
// open-ish states are already tracked and skipped. Shared by the trivy
// discovery block and the alias-correlation block below.
export const FINDING_REOPENABLE_STATUSES: ReadonlySet<string> = new Set(['verified_fixed', 'failed']);

/**
 * BE-017: the CAS predicate for a scanner-driven reopen.
 *
 * The SELECTION rule above and the WRITE rule below used to be the same list
 * applied at two different moments: the caller read a row, decided it was
 * reopenable, and `reopenCorrelationFinding` then wrote `status:'open'` by id
 * alone. An operator who dismissed / false-positived / risk-accepted the finding
 * inside that window had the decision erased by the next inventory, with no
 * audit and no refusal - the finding reappeared in the open queue and became
 * eligible for remediation and SLA work again.
 *
 * This is the ONE list the write is allowed to fire on, and it is deliberately
 * NOT a superset: an operator-closed status is not "a row we no longer want to
 * reopen", it is a row this function must never touch. A future caller that
 * widens `FINDING_REOPENABLE_STATUSES` therefore has to widen THIS list in the
 * same commit, in the same file, where the write is.
 */
export const FINDING_REOPENABLE_CAS: readonly string[] = [...FINDING_REOPENABLE_STATUSES];

// Statuses an automatic scanner/correlation resolution may close. Kept in one
// place because the read pool, count and compare-and-set must agree.
const FINDING_AUTO_RESOLVE_STATUSES: readonly string[] = ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed', 'mitigated'];

async function reopenFindingInTx(
  tx: any,
  finding: any,
  data: Record<string, any>,
  audit: { action: string; targetType: string; targetId: string; afterJson: any },
): Promise<boolean> {
  const current: any = await tx.finding.findUnique({
    where: { id: finding.id },
    select: { status: true, tenantId: true, deviceId: true },
  });
  if (!current || !FINDING_REOPENABLE_STATUSES.has(String(current.status))) return false;
  const tenantId = String(current.tenantId || finding.tenantId || '');
  const deviceId = String(current.deviceId || finding.deviceId || '');
  const updated = await tx.finding.updateMany({
    where: {
      id: finding.id,
      ...(deviceId ? { deviceId } : {}),
      ...(tenantId ? { tenantId } : {}),
      status: { in: [...FINDING_REOPENABLE_CAS] },
    },
    data,
  });
  if (Number(updated?.count || 0) !== 1) return false;
  const auditMod: any = await import('../audit/routes.js');
  await auditMod.appendAuditDurable(tx, {
    ...audit,
    actorId: null,
    tenantId,
    beforeJson: { status: String(current.status) },
  });
  return true;
}

/** A scanner-driven reopen and its required audit are one commit or neither is. */
async function reopenFindingDurable(
  finding: any,
  data: Record<string, any>,
  audit: { action: string; targetType: string; targetId: string; afterJson: any },
): Promise<boolean> {
  return withDurableWrite(
    (tx: any) => reopenFindingInTx(tx, finding, data, audit),
    () => null,
    () => false,
    { op: 'inventory automatic reopen' },
  );
}

type AutomaticResolution = {
  finding: any;
  data: Record<string, any>;
  audit: { action: string; targetType: string; targetId: string; actorId: null; tenantId: string; beforeJson: any; afterJson: any };
  evidence: any;
};

/**
 * Resolve one chunk and append every winner's required audit in the SAME
 * transaction. A failed audit insert rolls back the whole chunk; earlier
 * chunks remain committed, which bounds the blast radius without reverting to
 * one transaction per finding on large scans.
 */
async function resolveFindingChunkDurable(items: AutomaticResolution[]): Promise<AutomaticResolution[]> {
  if (!items.length) return [];
  const auditMod: any = await import('../audit/routes.js');
  const winners: AutomaticResolution[] = await prisma.$transaction(async (tx: any) => {
    const won: AutomaticResolution[] = [];
    const audits: any[] = [];
    for (const item of items) {
      const result = await tx.finding.updateMany({
        where: { id: item.finding.id, status: { in: [...FINDING_AUTO_RESOLVE_STATUSES] } },
        data: item.data,
      });
      if (Number(result?.count || 0) !== 1) continue;
      won.push(item);
      audits.push(item.audit);
    }
    await auditMod.appendAuditBatchDurable(tx, audits);
    return won;
  }, { timeout: 30000 });
  // Evidence files are derivative artifacts, not the audit ledger. They remain
  // best-effort and are written only after the state+audit commit succeeds.
  for (const item of winners) storeEvidence(item.evidence).catch(() => null);
  return winners;
}

// Reopen a previously resolved correlation finding whose package STILL
// version-matches the vulnerability (regression after a verify). Reuses the
// same row (the @@unique(deviceId, vulnerabilityId) guarantee), refreshes
// risk/SLA/evidence, and stamps reopenedAt. Returns true when it reopened.
export async function reopenCorrelationFinding(existing: any, vuln: any, software: any, device: any): Promise<boolean> {
  if (!existing || !FINDING_REOPENABLE_STATUSES.has(String(existing.status))) return false;
  try {
    const { riskScore: risk, slaDue } = findingRiskFor(vuln, device);
    const evidence: any = {
      software,
      matchedAlias: true,
      cpe: (software as any)?.cpe || `${(software as any)?.name} ${(software as any)?.version}`,
      fixedVersion: vuln.fixedVersion,
      reopenedAt: new Date().toISOString(),
    };
    const reopened = await reopenFindingDurable(
      existing,
      {
        status: 'open',
        riskScore: risk,
        slaDue,
        lastSeen: new Date(),
        evidenceJson: (isSqliteUrl() ? JSON.stringify(evidence) : evidence) as any,
        ...findingIndexFields(evidence),
      } as any,
      {
        action: 'finding.reopened',
        targetType: 'finding',
        targetId: String(existing.id),
        afterJson: { status: 'open', reason: 'regression: package still matches the vulnerable range', method: 'version-compare', cve: vuln?.cveId ?? null, deviceId: device?.id ?? existing.deviceId ?? null, pkg: (software as any)?.name ?? null, installed: (software as any)?.version ?? null, riskScore: risk, slaDue },
      },
    );
    if (!reopened) {
      // Lost the race, and the reason is observable rather than silent: the row
      // moved out from under the reopen, which in practice means an operator
      // closed it. Silently returning false would make "an operator decision
      // was respected" indistinguishable from "there was nothing to reopen".
      warn('inventory reopen declined', `finding ${existing.id} is no longer reopenable (status moved after the read); operator decision preserved`, 200);
    }
    return reopened;
  } catch (e) {
    // The state+audit transaction rolled back. Report it: a silent false would
    // make "the audit could not be written, so nothing changed" indistinguishable
    // from "the finding was already closed".
    console.warn('[inventory] reopen rolled back', String(e).slice(0, 200));
    return false;
  }
}

export const inventoryRouter = Router();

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

// True when a trivy-reported CVE belongs to a REAL package on this device
// (not a bare lockfile target): the candidate list feeding the auto trigger.
const trivyRealPkg = (tv: any): string => String(tv?.pkg ?? '').trim();

const DAY_MS = 86400000;

// Pip/npm case-insensitive normalization: PEP 503 / npm both treat names
// case-insensitively (`Django` == `django`). The agent may report `Django`
// from one interpreter and `django` from another in the same payload, and
// historic rows carry the original casing. Normalizing pip/npm names to
// lowercase at ingest reconciles `Django 2.2` + `django 4.2.30` to one row
// (newest version wins). Non-ecosystem software keeps its original case.
export function isEcosystemRow(vendor: unknown): boolean {
  const v = String(vendor || '').trim().toLowerCase();
  return v === 'pip' || v === 'npm';
}

export function normalizeEcosystemName(name: string, vendor: unknown): string {
  const raw = String(name || '');
  return isEcosystemRow(vendor) ? raw.trim().toLowerCase() : raw;
}

// One-shot reconciliation for existing duplicate rows: case-insensitive
// grouping per device+ecosystem (vendor lower + name lower) for pip/npm rows;
// keep the row with the highest version (compareVersions), delete the rest.
// Returns { groups, removed }. Safe to run repeatedly (idempotent).
export async function reconcileDuplicateSoftware(): Promise<{ groups: number; removed: number }> {
  const out = { groups: 0, removed: 0 };
  if (!(await isDbAvailable())) return out;
  try {
    const rows: any[] = await prisma.software.findMany({ select: { id: true, deviceId: true, name: true, version: true, vendor: true } });
    const byKey = new Map<string, any[]>();
    for (const r of rows) {
      if (!isEcosystemRow((r as any).vendor)) continue;
      const key = `${r.deviceId}\u0000${String((r as any).vendor || '').toLowerCase()}\u0000${String(r.name || '').toLowerCase()}`;
      const arr = byKey.get(key);
      if (arr) arr.push(r);
      else byKey.set(key, [r]);
    }
    for (const [, group] of byKey) {
      if (group.length < 2) continue;
      // Keep the highest version; ties keep the first row. Dialect-routed:
      // the group shares one vendor, and pip/npm rows misorder under dpkg.
      let keep = group[0];
      for (const cand of group.slice(1)) {
        try {
          if (compareVersions(String(cand.version || '0'), String(keep.version || '0'), dialectForVendor((keep as any).vendor)) > 0) keep = cand;
        } catch { /* keep current on compare failure */ }
      }
      const dropIds = group.filter((r: any) => r.id !== keep.id).map((r: any) => r.id);
      if (!dropIds.length) continue;
      // Normalize the keeper's name to lowercase so future ingests match exactly.
      try {
        const lowerName = String(keep.name || '').toLowerCase();
        if (keep.name !== lowerName) {
          await prisma.software.update({ where: { id: keep.id }, data: { name: lowerName } }).catch(() => {});
        }
      } catch {}
      await prisma.software.deleteMany({ where: { id: { in: dropIds } } }).catch(() => {});
      out.groups++;
      out.removed += dropIds.length;
    }
  } catch { /* reconciliation must never throw */ }
  return out;
}

// Boot-time sweep (skipped under vitest): existing fleets may already carry
// `Django` + `django` rows from before normalization. One fire-and-forget pass
// at import heals them; the exported function above remains the one-shot path
// for ops/scripts.
if (process.env.NODE_ENV !== 'test') {
  void (async () => {
    try { await reconcileDuplicateSoftware(); } catch {}
  })();
}

// SOAR-ready lifecycle shape on every device payload: {state, daysSinceEol,
// osBuild, exception}. exception is the ACTIVE exception (unexpired + quorum)
// or null — expired/pending rows stay history, never surfaced as active.
function deviceLifecyclePayload(d: any, excRow: any | null): any {
  const now = Date.now();
  let exception: any = null;
  if (excRow && exceptionActiveState(excRow, now).active) {
    exception = {
      state: excRow.state,
      expiresAt: new Date(excRow.expiresAt).toISOString(),
      daysLeft: Math.max(0, Math.ceil((new Date(excRow.expiresAt).getTime() - now) / DAY_MS)),
    };
  }
  return {
    state: d.lifecycleState ?? 'unknown',
    daysSinceEol: d.daysSinceEol ?? null,
    osBuild: d.osBuild ?? null,
    exception,
  };
}

// Fallback (DB-down) shape: no lifecycle/exception data exists in memory, but
// the object contract is unconditional — `unknown` is the truthful member of
// the 6-state vocabulary for "no lifecycle data", so consumers never null-guard.
function fallbackLifecyclePayload(d: any): any {
  return { state: 'unknown', daysSinceEol: null, osBuild: d?.osBuild ?? null, exception: null };
}

// Pending-reboot derivation: the LATEST task result for the device decides.
// A latest result with exitCode 3010 / rebootRequired=true means the agent
// installed something that still needs a restart; any newer non-reboot
// result (or no result at all) clears it — absent reboot evidence the flag
// is false. Shape: { flag, since, source }.
function emptyPendingReboot(): { flag: boolean; since: string | null; source: any } {
  return { flag: false, since: null, source: null };
}

// Merge task-derived 3010 reboot evidence with the agent-collector signal
// (Device.pendingRebootJson). Either source being positive sets the flag;
// `since` = earliest positive timestamp; both sources ride along in `source`
// so the UI can show WHY. `reason` is a flat human string (UI convenience).
// Pure + exported for unit tests.
export function mergeReboot(taskDerived: { flag: boolean; since: string | null; source: any } | undefined, agentJson: any): { flag: boolean; since: string | null; source: any; reason: string | null } {
  let agent: any = null;
  try {
    agent = typeof agentJson === 'string' ? JSON.parse(agentJson) : agentJson;
  } catch { agent = null; }
  const agentFlag = !!(agent && agent.flag === true);
  const taskFlag = !!(taskDerived && taskDerived.flag === true);
  if (!agentFlag && !taskFlag) return { flag: false, since: null, source: null, reason: null };
  const sincandidates = [taskDerived?.since, agent?.since].filter((s: any): s is string => typeof s === 'string' && !Number.isNaN(new Date(s).getTime()));
  const since = sincandidates.length ? sincandidates.sort((a: string, b: string) => new Date(a).getTime() - new Date(b).getTime())[0] : null;
  const agentReasons: string[] = agentFlag ? (Array.isArray(agent?.reasons) ? agent.reasons.map(String) : []) : [];
  const reason = taskFlag
    ? 'a remediation result reported exit code 3010 / reboot required'
    : agentReasons.join('; ') || 'the agent reported OS reboot-pending signals';
  return {
    flag: true,
    since,
    source: {
      taskDerived: taskFlag ? (taskDerived!.source ?? true) : null,
      agentCollector: agentFlag ? { reasons: agentReasons, since: agent?.since || null } : null,
    },
    reason,
  };
}

// ── Ports/services snapshots (latest-only retention) ─────────────────────
// The agent reports listening ports + running services every cycle
// (collectors.ports/services, plus the osquery enrichment collectors). The
// backend accepts them in the ingest schema but historically dropped them.
// They are now persisted as the LATEST snapshot on the Device row
// (portsJson/servicesJson): each ingest overwrites, nothing historical is
// kept, and a cycle that omits the collectors leaves the previous snapshot
// untouched (partial reporters must not wipe a good snapshot). Snapshots are
// entry-capped so a pathological host cannot bloat the row. Pure + exported
// for unit tests.
export const MAX_PORTS_SNAPSHOT = 500;
export const MAX_SERVICES_SNAPSHOT = 500;

export function pickPortsSnapshot(collectors: any): any[] | null {
  const cands = [collectors?.ports, collectors?.osquery?.ports];
  for (const c of cands) {
    if (Array.isArray(c)) return c.slice(0, MAX_PORTS_SNAPSHOT);
  }
  return null;
}

export function pickServicesSnapshot(collectors: any): any[] | null {
  const cands = [collectors?.services, collectors?.osquery?.services];
  for (const c of cands) {
    if (Array.isArray(c)) return c.slice(0, MAX_SERVICES_SNAPSHOT);
  }
  return null;
}

// Parse a stored snapshot back to an array (sqlite keeps a JSON string,
// postgres a Json value). Never throws — unparseable/missing → [].
export function parseSnapshotJson(raw: unknown): any[] {
  try {
    if (raw === null || raw === undefined) return [];
    const v = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return Array.isArray(v) ? v : [];
  } catch { return []; }
}

function pendingRebootFromTasks(newestFirst: any[]): { flag: boolean; since: string | null; source: any } {
  const withResult = (newestFirst || [])
    .map((t: any) => {
      let rj: any = {};
      try { rj = typeof t.resultJson === 'string' ? JSON.parse(t.resultJson) : (t.resultJson || {}); } catch { rj = {}; }
      return { t, rj };
    })
    .filter((x: any) => x.rj && (x.rj.exitCode !== undefined || x.rj.rebootRequired !== undefined));
  if (!withResult.length) return emptyPendingReboot();
  const latest = withResult[0];
  const exit = Number(latest.rj.exitCode);
  if (!(exit === 3010 || latest.rj.rebootRequired === true)) return emptyPendingReboot();
  const updatedAt = latest.t.updatedAt instanceof Date ? latest.t.updatedAt.toISOString() : latest.t.updatedAt;
  return {
    flag: true,
    since: updatedAt || null,
    source: { taskId: latest.t.id, action: latest.t.action, exitCode: Number.isFinite(exit) ? exit : null },
  };
}

// ── Hotfix-coverage plausibility heuristic (live E2E finding) ─────────────
// A Windows host carrying many OS-build findings while reporting only a
// couple of KB rows means the collector is missing cumulatives (1507 RTM
// showed 1174 vulns vs 2 helper KBs; Win7 SP1 showed zero OS KBs). Rather
// than blocking ingest, the device payloads surface a structured warning the
// UI/ops can act on (fix the collector, don't trust "patched" appearance).
// Pure + exported for unit tests.
export interface HotfixCoverage {
  kbCount: number;
  openOsFindingCount: number | null; // null when not computed (list path)
  implausible: boolean;
  reason: string | null;
}

// Heuristic thresholds: any real Windows install has SOME QFE rows; a host
// with open OS findings (KB/CPE evidence) but fewer than 3 KBs is almost
// certainly under-collecting. Pure + exported for unit tests.
export function evaluateHotfixCoverage(
  os: string | null | undefined,
  kbCount: number,
  openOsFindingCount: number | null
): HotfixCoverage {
  const isWindows = String(os || '').toLowerCase().includes('win');
  if (!isWindows) return { kbCount, openOsFindingCount, implausible: false, reason: null };
  if (kbCount >= 3) return { kbCount, openOsFindingCount, implausible: false, reason: null };
  // < 3 KB rows on a Windows host: suspicious only when there is evidence of
  // OS-level exposure. List path passes null (finding counts not loaded);
  // device detail passes the real count.
  const osFindings = openOsFindingCount ?? 0;
  if (osFindings >= 20) {
    return {
      kbCount,
      openOsFindingCount,
      implausible: true,
      reason: `Only ${kbCount} KB hotfix${kbCount === 1 ? '' : 'es'} reported against ${osFindings} open OS findings — hotfix inventory is likely incomplete (collector may be missing cumulative updates).`,
    };
  }
  // No finding counts available (list path): still flag a total absence of
  // KB rows on a Windows host — no real install has zero QFE history.
  if (openOsFindingCount === null && kbCount === 0) {
    return {
      kbCount,
      openOsFindingCount,
      implausible: true,
      reason: 'Windows host reports zero KB hotfix rows — hotfix inventory is likely incomplete (collector may be missing cumulative updates).',
    };
  }
  return { kbCount, openOsFindingCount, implausible: false, reason: null };
}

// Batched hotfix-coverage computation for the device list. KB rows hide in
// names like "Update for Windows 10 (KB4480730)" — SQLite `contains` is
// case-insensitive LIKE but has no regex, so load the WINDOWS devices'
// software names and count with a real regex in JS. Linux devices are
// skipped (heuristic is Windows-only).
export async function hotfixCoverageForDevices(deviceIds: string[], osByDevice: Map<string, string>): Promise<Map<string, HotfixCoverage>> {
  const map = new Map<string, HotfixCoverage>();
  const winIds = deviceIds.filter((id) => String(osByDevice.get(id) || '').toLowerCase().includes('win'));
  for (const id of deviceIds) {
    if (!winIds.includes(id)) map.set(id, evaluateHotfixCoverage(osByDevice.get(id) || null, 0, null));
  }
  if (!winIds.length || !(await isDbAvailable())) return map;
  try {
    const nameRows: any[] = await prisma.software.findMany({
      where: { deviceId: { in: winIds } },
      select: { deviceId: true, name: true },
    });
    const kbByDevice = new Map<string, number>();
    for (const row of nameRows) {
      if (/\bKB\d{6,8}\b/i.test(String(row.name || ''))) {
        kbByDevice.set(row.deviceId, (kbByDevice.get(row.deviceId) || 0) + 1);
      }
    }
    const findingRows: any[] = await prisma.finding.groupBy({
      by: ['deviceId'],
      where: { deviceId: { in: winIds }, status: 'open', OR: [
        { vulnerability: { fixedVersion: { startsWith: 'KB' } } },
        { evidenceKind: { in: ['windows-os', 'correlation'] } },
      ] },
      _count: { id: true },
    }).catch(() => [] as any[]);
    const findingsByDevice = new Map<string, number>();
    for (const row of findingRows) findingsByDevice.set(row.deviceId, row._count?.id || 0);
    for (const id of winIds) {
      const os = osByDevice.get(id) || null;
      map.set(id, evaluateHotfixCoverage(os, kbByDevice.get(id) || 0, findingsByDevice.get(id) ?? null));
    }
  } catch { /* keep the per-device defaults computed above */ }
  return map;
}

async function pendingRebootForDevices(deviceIds: string[]): Promise<Map<string, { flag: boolean; since: string | null; source: any }>> {
  const map = new Map<string, { flag: boolean; since: string | null; source: any }>();
  for (const id of deviceIds) map.set(id, emptyPendingReboot());
  if (!deviceIds.length) return map;
  if (await isDbAvailable()) {
    try {
      const rows: any[] = await prisma.remediationTask.findMany({
        where: { deviceId: { in: deviceIds } },
        select: { id: true, deviceId: true, action: true, updatedAt: true, resultJson: true },
        orderBy: { updatedAt: 'desc' },
      });
      const byDevice = new Map<string, any[]>();
      for (const r of rows) {
        if (!byDevice.has(r.deviceId)) byDevice.set(r.deviceId, []);
        byDevice.get(r.deviceId)!.push(r);
      }
      for (const [id, tasks] of byDevice) map.set(id, pendingRebootFromTasks(tasks));
      return map;
    } catch { /* fall through to the memory store */ }
  }
  try {
    const remMod: any = await import('../remediation/routes.js');
    const mem: any[] = (remMod.remediationRouter as any)?.memoryTasks || [];
    const byDevice = new Map<string, any[]>();
    for (const t of mem) {
      if (!deviceIds.includes(t.deviceId)) continue;
      if (!byDevice.has(t.deviceId)) byDevice.set(t.deviceId, []);
      byDevice.get(t.deviceId)!.push(t);
    }
    for (const [id, tasks] of byDevice) {
      tasks.sort((a: any, b: any) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
      map.set(id, pendingRebootFromTasks(tasks));
    }
  } catch {}
  return map;
}

// Remove a device from the in-memory fallback store (used when the DB is down
// and by the remediation result hook after a confirmed agent uninstall).
export async function deleteFallbackDevice(deviceId: string): Promise<{ deleted: boolean; softwareRemoved: number }> {
  const idx = devices.findIndex(d => d.id === deviceId);
  if (idx < 0) return { deleted: false, softwareRemoved: 0 };
  devices.splice(idx, 1);
  const swBefore = softwareDb.length;
  for (let i = softwareDb.length - 1; i >= 0; i--) {
    if (softwareDb[i].deviceId === deviceId) softwareDb.splice(i, 1);
  }
  try {
    const remMod: any = await import('../remediation/routes.js');
    const tasks: any[] = (remMod.remediationRouter as any)?.memoryTasks || [];
    for (let i = tasks.length - 1; i >= 0; i--) {
      if (tasks[i].deviceId === deviceId) tasks.splice(i, 1);
    }
  } catch {}
  return { deleted: true, softwareRemoved: swBefore - softwareDb.length };
}

// Fallback in-memory stores ONLY when DB is not available (Windows without `prisma migrate`)
// Real data is in Prisma (sqlite file:./dev.db or postgres). This fallback is empty after startup and populated only if DB unreachable.
const devices: any[] = [];
const softwareDb: any[] = [];
let fallbackSeeded = false;
async function ensureFallbackSeeded() {
  if (fallbackSeeded || await isDbAvailable()) return;
  if (devices.length) return;
  fallbackSeeded = true;
  // Minimal fallback for demo without DB (should not happen after `npm run seed` with sqlite)
  devices.push(
    { id: 'dev_001', tenantId: 't_default', hostname: 'WKS-012', os: 'Windows', osVersion: '10.0.19045', arch: 'x64', criticality: 4, lastSeen: new Date().toISOString(), group: 'workstations', ip: '10.0.1.12' },
    { id: 'dev_002', tenantId: 't_default', hostname: 'SRV-DB01', os: 'Windows', osVersion: 'Server 2019', arch: 'x64', criticality: 4, lastSeen: new Date().toISOString(), group: 'servers', ip: '10.0.1.20' },
    { id: 'dev_003', tenantId: 't_default', hostname: 'ubuntu-web01', os: 'Linux', osVersion: 'Ubuntu 22.04', arch: 'x64', criticality: 3, lastSeen: new Date().toISOString(), group: 'servers', ip: '10.0.1.31' },
  );
  softwareDb.push(
    { deviceId: 'dev_001', name: 'Chrome', version: '120.0.0.0', vendor: 'Google', cpe: 'cpe:2.3:a:google:chrome:120.0.0.0:*:*:*:*:*:*:*' },
    { deviceId: 'dev_003', name: 'openssl', version: '3.0.2', vendor: 'OpenSSL', cpe: 'cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*' },
  );
}

inventoryRouter.get('/', asyncHandler(async (req, res) => {
  const group = req.query.group as string | undefined;
  const data = await withDb(async () => {
    const where: any = {};
    const qRaw = String(req.query.q ?? '').trim();
    // Devices list search (live E2E: only findings had `q` — operators type
    // a hostname into the one search box they can see). Matches hostname,
    // group, or os (case-insensitive on sqlite LIKE).
    if (qRaw) where.OR = [{ hostname: { contains: qRaw } }, { group: { contains: qRaw } }, { os: { contains: qRaw } }];
    // Request-tenant scoping (was: hardcoded {name:'default'} — tenant-B read
    // tenant-A hosts). Unresolvable tenant sees nothing (fail closed).
    const { currentTenantId: ctid } = await import('../../lib/tenant.js');
    const listTid = await ctid(req);
    if (listTid) where.tenantId = listTid;
    else where.tenantId = { in: [] };
    if (group) where.group = group;
    const devs = await prisma.device.findMany({ where, orderBy: { lastSeen: 'desc' }, include: { agent: true } });
    // Lifecycle payloads: one batched query for all active exceptions (no N+1).
    const tenantIdForLifecycle = listTid;
    const excRows: any[] = await prisma.eolException.findMany({ where: tenantIdForLifecycle ? { tenantId: tenantIdForLifecycle } : { tenantId: { in: [] } } });
    const excByDevice = new Map(excRows.map((e: any) => [e.deviceId, e]));
    // Pending-reboot flags: one batched task query for all listed devices.
    const rebootByDevice = await pendingRebootForDevices(devs.map((d: any) => d.id));
    // Hotfix-coverage plausibility (Windows hosts): batched KB-row + finding counts.
    const hotfixByDevice = await hotfixCoverageForDevices(devs.map((d: any) => d.id), new Map(devs.map((d: any) => [d.id, d.os])));
    // Compute online/offline: real-time liveness registry (fresh beat within
    // 90s = online), falling back to the DB lastHeartbeat when the registry
    // is cold (backend restart). Sweeper keeps Agent.status in sync.
    const now = Date.now();
    const devicesWithStatus = devs.map((d: any) => {
      const hb = d.agent?.lastHeartbeat ? new Date(d.agent.lastHeartbeat).getTime() : 0;
      const ageMs = hb ? now - hb : Infinity;
      const isOnline = isLive(d.id, d.agent?.lastHeartbeat, now);
      return {
        ...d,
        hostId: d.hostId || deriveHostId(d.hostname, d.id),
        ip: d.agent?.ipAddress,
        online: isOnline,
        lastHeartbeat: d.agent?.lastHeartbeat?.toISOString() || null,
        heartbeatAgeSeconds: hb ? Math.round(ageMs / 1000) : null,
        lifecycle: deviceLifecyclePayload(d, excByDevice.get(d.id) || null),
        pendingReboot: mergeReboot(rebootByDevice.get(d.id), d.pendingRebootJson),
        hotfixCoverage: hotfixByDevice.get(d.id) || null,
        provisionHealth: provisionHealthOf(d.agent),
      };
    });
    const onlineCount = devicesWithStatus.filter((d: any) => d.online).length;
    return { devices: devicesWithStatus, total: devs.length, online: onlineCount, offline: devs.length - onlineCount, source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const filtered = group ? devices.filter(d => d.group === group) : devices;
    const withLifecycle = filtered.map((d: any) => ({ ...d, hostId: d.hostId || deriveHostId(d.hostname, d.id), lifecycle: fallbackLifecyclePayload(d) }));
    return { devices: withLifecycle, total: filtered.length, source: 'fallback' };
  });
  res.json(data);
}));

inventoryRouter.get('/:id', asyncHandler(async (req, res) => {
  // Tenant guard (round-3 TN2): console device reads are tenant-scoped;
  // foreign-tenant ids answer 404 like unknown ones. Memory mode skips it.
  {
    const { deviceInTenant } = await import('../../lib/tenant.js');
    const scoped = await deviceInTenant(req.params.id, req);
    if (scoped === null && (await isDbAvailable())) return res.status(404).json({ error: 'Device not found', code: 'NOT_FOUND' });
  }
  const data = await withDb(async () => {
    const d: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: true, software: true } });
    if (!d) return null;
    const sw = await prisma.software.findMany({ where: { deviceId: d.id } });
    const exc: any = await prisma.eolException.findUnique({ where: { deviceId: d.id } });
    // Same online rule as the list endpoint (real-time liveness: fresh beat
    // within 90s; DB lastHeartbeat fallback). The detail payload previously
    // omitted `online` entirely, so the device page derived status from the
    // (hourly) inventory lastSeen and disagreed with the devices list
    // (green dot vs "Offline" label).
    const hb = d.agent?.lastHeartbeat ? new Date(d.agent.lastHeartbeat).getTime() : 0;
    const hbAgeMs = hb ? Date.now() - hb : Infinity;
    const isOnline = isLive(d.id, d.agent?.lastHeartbeat);
    const rebootTaskDerived = await pendingRebootForDevices([d.id]);
    const hotfix = await hotfixCoverageForDevices([d.id], new Map([[d.id, d.os]]));
    // Scanner-says-patched context (live E2E lesson): a package can be
    // installed with NO open findings because the host's trivy run reported
    // it clean (Ubuntu backports) — without that context an analyst may
    // re-flag it manually. Count resolved-finding evidence per package name.
    //
    // BE-067. The `.catch(() => [])` this carried is the SAME defect BE-065
    // closed at five sites, and it survived that row for a reason worth naming:
    // BE-065's census walked `TryStatement` -> `catchClause`, and a promise
    // `.catch()` is not a try statement. The instrument could not see the shape,
    // so the shape was left. Re-running a census widened to
    // `CallExpression(.catch)` over production `modules/**` finds exactly three
    // of them, all in this file, and this is the one whose substitute is a
    // published answer.
    //
    // It mattered because it sits INSIDE the `withDb` primary arm (BE-063)
    // established two waves ago: the boundary would have answered a retryable
    // 503 `DB_UNAVAILABLE` and never consulted the demo arm, but this catch
    // consumed the error first, so the boundary never saw it. What the device
    // page then rendered was `scannerPatchedNames: []` — "this host has no
    // scanner-patched packages" — for a store that could not be asked, which is
    // the context an analyst reads BEFORE re-flagging a backported package by
    // hand. The silent answer does not merely omit context; it asserts that
    // there is none.
    //
    // Deleting the clause is the whole fix, and it adds NO round-trip: the read
    // was already being issued on this path and `withDb` already ran its
    // `isDbAvailable()` probe. A device with genuinely ZERO resolved findings
    // still answers 200 with `scannerPatchedNames: []` — that arm is the query
    // RESOLVING with no rows, not the query failing, and it is pinned.
    const resolvedRows = await prisma.finding.findMany({
      where: { deviceId: d.id, status: { in: ['verified_fixed', 'verified', 'dismissed', 'false_positive'] } },
      select: { evidenceJson: true },
      take: 2000,
    });
    const patchedNames = new Set<string>();
    for (const row of resolvedRows) {
      let ev: any = row.evidenceJson;
      try { ev = typeof ev === 'string' ? JSON.parse(ev) : ev; } catch { continue; }
      const n = String(ev?.software?.name || ev?.pkg || ev?.package || '').toLowerCase();
      if (n) patchedNames.add(n);
    }
    return { device: { ...d, hostId: d.hostId || deriveHostId(d.hostname, d.id), ip: d.agent?.ipAddress, online: isOnline, lastHeartbeat: d.agent?.lastHeartbeat?.toISOString() || null, heartbeatAgeSeconds: hb ? Math.round(hbAgeMs / 1000) : null, lifecycle: deviceLifecyclePayload(d, exc), pendingReboot: mergeReboot(rebootTaskDerived.get(d.id), d.pendingRebootJson), hotfixCoverage: hotfix.get(d.id) || null, ports: parseSnapshotJson((d as any).portsJson), services: parseSnapshotJson((d as any).servicesJson), provisionHealth: provisionHealthOf(d.agent), selfUpdate: selfUpdateStatusFor(d) }, software: sw, scannerPatchedNames: [...patchedNames], source: 'db' };
  }, async () => {
    await ensureFallbackSeeded();
    const d = devices.find(x => x.id === req.params.id);
    if (!d) return null;
    const sw = softwareDb.filter(s => s.deviceId === d.id);
    return { device: { ...d, hostId: d.hostId || deriveHostId(d.hostname, d.id), lifecycle: fallbackLifecyclePayload(d), ports: [], services: [] }, software: sw, scannerPatchedNames: [], source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Device not found', code: 'NOT_FOUND' });
  res.json(data);
}));

const inventorySchema = z.object({
  hostname: z.string().optional(),
  os: z.string(),
  osVersion: z.string(),
  osBuild: z.string().max(128).optional(),
  arch: z.string().optional(),
  criticality: z.number().min(1).max(4).optional(),
  ipAddress: z.string().nullable().optional(),
  // Build-stamped agent version (ldflags) — persisted to Agent.version so the
  // fleet view tracks self-updates. Optional: old agents omit it.
  agentVersion: z.string().max(32).optional(),
  collectors: z.object({
    software: z.array(z.object({ name: z.string(), version: z.string(), vendor: z.string().optional(), cpe: z.string().optional(), arch: z.string().max(32).optional() })).optional(),
    ports: z.array(z.record(z.any())).optional(),
    services: z.array(z.record(z.any())).optional(),
    // Optional enrichment collectors (gracefully skipped when absent)
    // kev is nullable: some agents/replays emit kev:null (no KEV info) — that
    // is a valid "unknown", not a schema violation (400s killed a real ingest).
    trivy: z.array(z.object({
      cve: z.string(), pkg: z.string().optional(), installed: z.string().optional(), fixed: z.string().optional(),
      cvss: z.number().nullable().optional(), severity: z.string().optional(), title: z.string().optional(), target: z.string().optional(),
      kev: z.boolean().nullable().optional(), // agent-side CISA KEV cache flag (offline catalog)
      description: z.string().optional(), // full trivy Description (NVD text); title is the one-line summary
    })).optional(),
    // Package-manager capability facts (agent-reported install tooling):
    // { winget: true, choco: false, dism: true, apt: true, ... }. Stored on
    // the Agent row; pkg_update create/schedule consults it so a Windows
    // host with no winget/choco gets a KB-gate-style refusal instead of a
    // doomed task that "succeeds" with CommandNotFound stdout (live E2E).
    // Partial maps merge with stored facts (agents report incrementally).
    managers: z.record(z.boolean()).optional(),
    osquery: z.object({
      software: z.array(z.record(z.any())).optional(),
      ports: z.array(z.record(z.any())).optional(),
      services: z.array(z.record(z.any())).optional(),
    }).passthrough().optional(),
    // Agent OS-level pending-reboot signal (Windows CBS/WUAU keys, Linux
    // /var/run/reboot-required). Shape from agent pendingRebootResult():
    // { pending: boolean, reasons: string[], details: object }.
    pendingReboot: z.object({
      pending: z.boolean(),
      reasons: z.array(z.string()).optional(),
      details: z.record(z.any()).optional(),
    }).passthrough().optional(),
  }).optional(),
});

/**
 * P1 Task 13: the idempotent run id for one inventory ingest.
 *
 * Keyed on the device AND a digest of the payload, so:
 *   - a retry of the SAME payload (the case an agent's exponential backoff
 *     produces, and the case a crashed worker's replay produces) continues the
 *     same run instead of starting a second one;
 *   - a genuinely NEW inventory cycle is a new run, because it is new work.
 *
 * The digest is over the body, not over the collector counts, because two cycles
 * with the same package list are still two cycles and the second must not be
 * refused as "already in flight".
 */
export function inventoryIngestRunId(deviceId: string, body: unknown): string {
  let digest: string;
  try {
    digest = crypto.createHash('sha256').update(JSON.stringify(body ?? null)).digest('hex').slice(0, 16);
  } catch {
    digest = 'unhashable';
  }
  return `inventory_ingest:${deviceId}:${digest}`;
}

// Extracted ingest core: the full inventory pipeline (software upsert,
// alias-correlation, trivy ingest, resolvers, audits, auto-rem triggers) for
// one device. Returns exactly what POST /:id/inventory returned inline
// (null = unknown device, mapped to 404 by the route). Shared by the sync
// request path below and the async ingest worker (worker/ingest-queue.js).
// Pure extraction: no ingest semantics changed.
//
// P1 Task 13: the whole pipeline is now the body of a RESUMABLE RUN. What that
// buys, precisely, given that the pipeline deliberately is NOT one interactive
// transaction (its own header says so: it fans out to Trivy ingest, auto-verify
// and auto-remediation, and a real agent scan is 80-330s, so holding one
// transaction open for that long on SQLite is not an option):
//
//   - DETECTABLE. The measured defect was that an interrupted ingest left the
//     device with `lastSeen` already advanced to the crash instant - so the
//     fleet view showed a healthy, just-checked-in host whose findings were never
//     written - and NO database record that an ingest had started. Now there is
//     one row, keyed by device+payload, and a reader can see `running`,
//     `failed` or `succeeded`.
//   - RESUMABLE. The retry of the same payload takes the same row and increments
//     `attempt`, so the population that needs a resume is a visible number
//     instead of an inference from a filesystem journal that exists only for
//     the async path.
//   - NOT INDISTINGUISHABLE FROM DONE. A crash leaves `running` with a lease,
//     which `abandonExpiredRuns` turns into `abandoned`; neither state is
//     `succeeded`, and `runIsComplete` says so.
//
// It is NOT made atomic, and claiming otherwise would be the same lie in a new
// costume: the individual steps were already idempotent upserts before this
// change, and a retry converges because of that, not because of the run.
export async function processInventoryJob(deviceId: string, body: any): Promise<any> {
  // `allowMemoryRun` because the in-memory demo arm below is a documented,
  // separately-tested feature: `GET /devices` in demo mode answers
  // `source: 'fallback'` and `modules/lifecycle/summary.test.ts` drives it. The
  // run module's answer for that arm carries `durable: false` and writes no run
  // row, so nothing about it can be read as a recorded, resumable operation.
  // `onConcurrentDuplicate: 'allow'` because a duplicate ingest of the SAME
  // payload for the SAME device is not a conflict - it is the same operation,
  // and its steps are idempotent upserts. Refusing it would break the case
  // src/modules/inventory/dedup.test.ts exists to protect: five IDENTICAL
  // inventory POSTs fired concurrently, every one of which must be accepted,
  // because that is the race that duplicated findings before the unique index.
  // See `RunSpec.onConcurrentDuplicate` for the two rules that make it safe.
  const outcome = await runRecorded(
    {
      runId: inventoryIngestRunId(deviceId, body),
      kind: 'inventory_ingest',
      targetId: deviceId,
      allowMemoryRun: true,
      onConcurrentDuplicate: 'allow',
      leaseMs: 15 * 60_000,
    },
    (ctx) => ingestPipeline(ctx, deviceId, body),
    { timeoutMs: 600_000, op: 'inventory-ingest' },
  );
  return outcome.value;
}

/** The pipeline body, unchanged except that its outcome is a run's outcome. */
async function ingestPipeline(ctx: RunContext, deviceId: string, body: any): Promise<any> {
  // Local aliases keep the extracted body verbatim: it historically read
  // req.params.id / parsed.data from the route closure.
  const req = { params: { id: deviceId } } as any;
  const parsed = { data: body } as any;
  // P1 Task 8: the ingest pipeline is a mutation, so it goes through the
  // fail-closed write boundary. It answered 200 `accepted` from the in-memory
  // device store on a primary outage, so an agent's inventory was silently
  // dropped while the console showed a successful post - the device then kept a
  // stale package list and no finding ever appeared. (The whole pipeline is also
  // too long to be one interactive transaction: it fans out to Trivy ingest,
  // auto-verify and auto-remediation, which are their own units of work. P1
  // Task 11/19 own the durable ingest receipt; what is fixed HERE is that a
  // failed ingest is never reported as a successful one.)
  const result = await withDbWrite(async () => {
    // One policy-memo per inventory POST: every auto-remediate trigger below
    // shares it (thousands of findings, one policy read per tenant).
    const autoPolicyCache = new Map<string, any | null>();
    const dev: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: { select: { lastHeartbeat: true } } } });
    if (!dev) return null;
    const updated = await prisma.device.update({
      where: { id: req.params.id },
      data: {
        lastSeen: new Date(),
        ...(parsed.data.hostname ? { hostname: parsed.data.hostname } : {}),
        ...(parsed.data.os ? { os: parsed.data.os } : {}),
        ...(parsed.data.osVersion ? { osVersion: parsed.data.osVersion } : {}),
        ...(parsed.data.osBuild ? { osBuild: parsed.data.osBuild } : {}),
        ...(parsed.data.arch ? { arch: parsed.data.arch } : {}),
        ...(parsed.data.criticality ? { criticality: parsed.data.criticality } : {}),
      },
    });
    // Vulns still version-matched by current software (correlation truth) —
    // filled by the correlation block, read by the version-compare resolver
    // that runs after the trivy block.
    const matchedVulnIds = new Set<string>();
    // Multi-feed validation: CVEs the scanner reported THIS payload. The
    // correlation block consults this before creating alias-only findings —
    // a scanner-confirmed CVE cannot be a version-parse false positive, and a
    // CVE trivy (with its Ubuntu-aware data) explicitly does NOT report is
    // suppressed as a likely FP unless no fixedVersion is known.
    const trivyReportedCves = new Set<string>(
      ((parsed.data.collectors as any)?.trivy || [])
        .filter((t: any) => t?.cve && /^CVE-/i.test(String(t.cve)))
        .map((t: any) => String(t.cve).toUpperCase())
    );
    // Package-manager capability facts: merged into the Agent row so the
    // pkg_update gate can refuse doomed Windows tasks (no winget/choco) the
    // way the KB gate refuses uncached MSUs. Partial maps merge with stored
    // facts (agents report incrementally); explicit false clears a stale true.
    try {
      const incoming = (parsed.data.collectors as any)?.managers;
      if (incoming && typeof incoming === 'object' && !Array.isArray(incoming)) {
        const stored: Record<string, boolean> = {};
        try {
          const dev = await prisma.device.findUnique({ where: { id: updated.id }, include: { agent: true } });
          const prev = (dev as any)?.agent?.managersJson;
          Object.assign(stored, typeof prev === 'string' ? JSON.parse(prev) : (prev || {}));
        } catch {}
        for (const [k, v] of Object.entries(incoming)) {
          if (typeof v === 'boolean' && /^[A-Za-z0-9._-]{1,32}$/.test(k)) stored[k] = v;
        }
        await prisma.agent.upsert({
          where: { deviceId: updated.id },
          update: { managersJson: (isSqliteUrl() ? JSON.stringify(stored) : stored) as any },
          create: { deviceId: updated.id, version: '0.1.0', status: 'active', managersJson: (isSqliteUrl() ? JSON.stringify(stored) : stored) as any },
        });
      }
    } catch (e) {
      console.warn('[inventory] managers merge failed', String(e).slice(0, 150));
    }
    // Agent-collector pending-reboot signal: persisted on the Device so the
    // UI can distinguish OS-level "reboot pending" (collector keys) from
    // task-derived 3010 evidence. Absent collector -> null (no signal this
    // cycle; the task-derived path still applies).
    const agentReboot = (parsed.data.collectors as any)?.pendingReboot;
    const rebootPersist = (() => {
      if (!agentReboot || typeof agentReboot !== 'object') return {};
      const flag = agentReboot.pending === true;
      const reasons = Array.isArray(agentReboot.reasons) ? agentReboot.reasons.map(String).slice(0, 10) : [];
      const since = typeof agentReboot.since === 'string' ? agentReboot.since : new Date().toISOString();
      const value = isSqliteUrl() ? JSON.stringify({ flag, since, source: 'agent-collector', reasons }) : { flag, since, source: 'agent-collector', reasons };
      return { pendingRebootJson: value as any };
    })();
    await prisma.device.update({ where: { id: updated.id }, data: rebootPersist }).catch(() => {});
    // Ports/services latest-snapshot persistence (see helpers above). Only
    // cycles that actually carry the collectors overwrite the snapshot.
    try {
      const collectorsBag = (parsed.data.collectors as any) || {};
      const portsSnap = pickPortsSnapshot(collectorsBag);
      const servicesSnap = pickServicesSnapshot(collectorsBag);
      const netPersist: any = {};
      if (portsSnap) netPersist.portsJson = isSqliteUrl() ? JSON.stringify(portsSnap) : portsSnap;
      if (servicesSnap) netPersist.servicesJson = isSqliteUrl() ? JSON.stringify(servicesSnap) : servicesSnap;
      if (Object.keys(netPersist).length) {
        await prisma.device.update({ where: { id: updated.id }, data: netPersist }).catch(() => {});
      }
    } catch (e) {
      console.warn('[inventory] ports/services snapshot failed', String(e).slice(0, 150));
    }
    // Packages whose installed version changed this cycle — fed to the
    // single-pass batch verifier before autoVerifySuccessTasks below.
    const changedPkgs: Array<{ name: string; version: string; vendor?: string }> = [];
    // Ingest ordering (wave 2): discovery and this POST's resolution passes used
    // to race. A finding created moments ago was queued for remediation BEFORE
    // the version-compare / scanner-absence pass could close it as already
    // fixed, so a host that was already patched still got a task. Contexts are
    // collected here (handler scope: the resolution passes below live outside
    // the software block) and flushed once, after both passes.
    const deferredAutoRemediate: any[] = [];
    if (parsed.data.collectors?.software) {
      for (const s of parsed.data.collectors.software) {
        const arch = typeof (s as any).arch === 'string' && (s as any).arch.trim() ? String((s as any).arch).slice(0, 32) : undefined;
        // Pip/npm normalization: lowercase the name so `Django` and `django`
        // reconcile to one row. Non-ecosystem software keeps original case.
        const normName = normalizeEcosystemName(String((s as any).name || ''), (s as any).vendor);
        const eco = isEcosystemRow((s as any).vendor);
        let existing: any = null;
        if (eco) {
          // Case-insensitive lookup for ecosystem rows (heals historic mixed-case rows).
          const candidates: any[] = await prisma.software.findMany({ where: { deviceId: updated.id } });
          const want = normName.toLowerCase();
          const matches = candidates.filter((c: any) => String(c.name || '').toLowerCase() === want);
          if (matches.length) {
            // Multiple historic duplicates in one device: keep newest, drop rest now.
            let keep = matches[0];
            for (const cand of matches.slice(1)) {
              try {
                if (compareVersions(String(cand.version || '0'), String(keep.version || '0'), dialectForVendor((s as any).vendor)) > 0) keep = cand;
              } catch {}
            }
            const drop = matches.filter((m: any) => m.id !== keep.id);
            if (drop.length) await prisma.software.deleteMany({ where: { id: { in: drop.map((d: any) => d.id) } } }).catch(() => {});
            existing = keep;
            // Heal the keeper's casing when it predates normalization.
            if (String(existing.name) !== normName) {
              await prisma.software.update({ where: { id: existing.id }, data: { name: normName } }).catch(() => {});
              existing = { ...existing, name: normName };
            }
          } else {
            existing = await prisma.software.findFirst({ where: { deviceId: updated.id, name: normName } });
          }
        } else {
          existing = await prisma.software.findFirst({ where: { deviceId: updated.id, name: (s as any).name } });
        }
        if (existing) {
          // Newest-version wins: never downgrade an ecosystem row with a stale
          // report from another interpreter in the same payload.
          let nextVersion = (s as any).version;
          if (eco) {
            try {
              if (compareVersions(String((s as any).version || '0'), String(existing.version || '0'), dialectForVendor((s as any).vendor)) < 0) {
                nextVersion = existing.version;
              }
            } catch {}
          }
          // Batch-verify feed: a real version change re-evaluates every
          // active finding for this package in one pass (see the hook before
          // autoVerifySuccessTasks below).
          if (String(nextVersion ?? '') !== String((existing as any).version ?? '')) {
            changedPkgs.push({ name: String((existing as any).name || (s as any).name || ''), version: String(nextVersion ?? ''), vendor: (s as any).vendor });
          }
          await prisma.software.update({ where: { id: existing.id }, data: { ...(eco ? { name: normName } : {}), version: nextVersion, vendor: (s as any).vendor, cpe: (s as any).cpe, ...(arch !== undefined ? { arch } : {}) } });
        } else {
          await prisma.software.create({ data: { deviceId: updated.id, name: eco ? normName : (s as any).name, version: (s as any).version, vendor: (s as any).vendor, cpe: (s as any).cpe, ...(arch !== undefined ? { arch } : {}) } });
        }
      }
      // Absence reconciliation (R8): a package present in storage but absent
      // from this cycle's list is uninstalled — prune it so stale rows can't
      // survive full rescans forever. Scoped per vendor: additive/partial
      // reporters (pip/npm enrichment is fail-soft) only reconcile their own
      // scope and can never wipe another scope's rows. An empty/absent list
      // carries no information and never prunes.
      try {
        const incoming = parsed.data.collectors.software;
        if (Array.isArray(incoming) && incoming.length > 0) {
          const scopeOf = (vendor: any) => String(vendor ?? '').toLowerCase();
          const keyOf = (name: any, vendor: any) => {
            const n = String(name || '');
            return isEcosystemRow(vendor) ? n.toLowerCase() : n;
          };
          const presentScopes = new Set<string>();
          const presentKeys = new Set<string>();
          for (const s of incoming) {
            const scope = scopeOf((s as any).vendor);
            const key = keyOf((s as any).name, (s as any).vendor);
            if (!key) continue;
            presentScopes.add(scope);
            presentKeys.add(JSON.stringify([scope, key]));
          }
          if (presentScopes.size > 0) {
            const stored: any[] = await prisma.software.findMany({ where: { deviceId: updated.id }, select: { id: true, name: true, vendor: true } });
            const staleIds = stored
              .filter((row: any) => presentScopes.has(scopeOf(row.vendor)) && !presentKeys.has(JSON.stringify([scopeOf(row.vendor), keyOf(row.name, row.vendor)])))
              .map((row: any) => row.id);
            if (staleIds.length > 0) {
              await prisma.software.deleteMany({ where: { id: { in: staleIds } } });
              await appendAuditSafe({ action: 'inventory.software_pruned', targetType: 'device', targetId: updated.id, afterJson: { pruned: staleIds.length, scopes: [...presentScopes] } });
            }
          }
        }
      } catch (e) {
        console.warn('[inventory] software prune failed', String(e).slice(0, 150));
      }
      // Auto-correlation: data-driven (aliases + semantic version compare) — no hardcoded rules
      try {
        const vulns: any[] = await prisma.vulnerability.findMany();
        // O(1)-per-package candidate lookup — scanning all 4k+ vulns per package
        // re-tokenized millions of strings and timed out agent inventory POSTs.
        const aliasIndex = buildAliasIndex(vulns);
        // W1: findings belong to the DEVICE's tenant (lifecycle-sync.ts:81
        // already fixed this exact bug class). The old findFirst default
        // stamped tenant-B findings as default-tenant rows.
        const tenantId = updated.tenantId;
        const isSqlite = isSqliteUrl();
        for (const s of parsed.data.collectors.software) {
          for (const v of candidateVulns(aliasIndex, String(s.name || ''))) {
            if (!matchesVuln(v, s)) continue;
            matchedVulnIds.add(v.id);
            // ── Multi-feed validation (vendor-specific patch check) ──
            // When the host itself ran trivy this cycle, its distro-aware
            // verdict (Ubuntu OVAL / Debian DSA fixed-in data) wins over the
            // upstream fixedVersion stored on the vuln row: a CVE trivy does
            // NOT report for this host is a backported fix or not-affected
            // verdict — creating an alias-only finding there produced the
            // proven FP class (python3-urllib3 1.25.8-2ubuntu0.4 vs upstream
            // 1.26.17). Correlation-only recall is preserved on hosts where
            // trivy is absent.
            if (trivyReportedCves.size > 0 && !trivyReportedCves.has(v.cveId) && v.fixedVersion) continue;
            const existingFinding = await prisma.finding.findFirst({ where: { deviceId: updated.id, vulnerabilityId: v.id } });
            if (existingFinding) {
              // Regression after a verify: the package still version-matches,
              // so the resolved row reopens to open (same row, no duplicate).
              // Dismissed stays dismissed — see FINDING_REOPENABLE_STATUSES.
              await reopenCorrelationFinding(existingFinding, v, s, updated);
            }
            if (!existingFinding) {
              const { riskScore: risk, slaDue } = findingRiskFor(v, updated);
              const evidence: any = { software: s, matchedAlias: true, cpe: s.cpe || `${s.name} ${s.version}`, fixedVersion: v.fixedVersion };
              // Unique index race guard: a parallel inventory POST may insert
              // the same (device, vulnerability) between our findFirst and
              // create. P2002 = duplicate → treat as already-known, skip.
              const createdFinding: any = await prisma.finding.create({
                data: {
                  tenantId,
                  deviceId: updated.id,
                  vulnerabilityId: v.id,
                  status: 'open',
                  riskScore: risk,
                  evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence,
                  ...findingIndexFields(evidence),
                  slaDue,
                } as any,
              }).catch((createErr: any) => {
                if (createErr?.code === 'P2002') return null; // lost the race — the other POST created it
                throw createErr;
              });
              if (!createdFinding) continue; // lost the insert race — nothing new to audit or auto-remediate
              try {
                const { appendAudit } = await import('../audit/routes.js');
                await appendAudit({ action: 'finding.discovered', targetType: 'finding', targetId: createdFinding.id, afterJson: { cve: v.cveId, host: updated.hostname, software: `${s.name} ${s.version}`, risk } });
              } catch {}
              // Auto-remediation (shared trigger - GAP2 extraction): all gates
              // moved verbatim into maybeAutoRemediate above. DEFERRED so the
              // resolution passes below can close an already-fixed finding
              // before it is queued (see deferredAutoRemediate).
              deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: createdFinding.id, cveId: v.cveId, pkgRaw: s.name, targetVersionRaw: v.fixedVersion, risk, vendorRaw: (s as any).vendor, policyCache: autoPolicyCache });
            }
          }
        }
      } catch (e) {
        console.warn('[inventory] correlation failed', String(e).slice(0, 150));
      }
    }
    // Trivy scanner results: batch-ingest ALL CVEs (auto-upsert Vulnerability) + findings
    const trivy = (parsed.data.collectors as any)?.trivy;
    // Hoisted for the correlation resolver below (runs after the trivy block):
    // trivySeen = unique CVEs this scan reported; openTrivyCount = the device's
    // open trivy-sourced finding count before resolution (small-scan guard).
    const trivySeen: Map<string, any> = new Map();
    let openTrivyCount = 0;
    if (Array.isArray(trivy) && trivy.length) {
      try {
        // W1: same device-tenant stamp as the correlation branch above.
        const tenantId = updated.tenantId;
        const isSqlite = isSqliteUrl();

        // 1. Normalize: dedupe by CVE, validate
        const trivyMap = trivySeen;
        for (const tv of trivy) {
          if (!tv?.cve || !/^CVE-/i.test(String(tv.cve))) continue;
          const cveId = String(tv.cve).toUpperCase();
          // Keep the entry with the highest CVSS per CVE. The finding row is
          // unique per (device, CVE), so a second package hit by the SAME CVE
          // would silently lose its name — accumulate the extra package names
          // (alsoPkgs) onto the kept entry instead of dropping them.
          const existing = trivyMap.get(cveId);
          if (!existing) {
            trivyMap.set(cveId, tv);
          } else if (typeof tv.cvss === 'number' && tv.cvss > (existing.cvss || 0)) {
            const extra = [String(existing.pkg ?? '').trim(), ...((existing as any).alsoPkgs || [])].filter(Boolean);
            (tv as any).alsoPkgs = Array.from(new Set([...extra, ...(String(tv.pkg ?? '').trim() ? [] : [])]));
            trivyMap.set(cveId, tv);
          } else {
            const nm = String(tv.pkg ?? '').trim();
            if (nm && nm !== String(existing.pkg ?? '').trim()) {
              (existing as any).alsoPkgs = Array.from(new Set([...((existing as any).alsoPkgs || []), nm]));
            }
          }
        }
        const trivyList = [...trivyMap.values()];
        if (process.env.LOG_LEVEL === 'debug') console.log(`[trivy] ${trivyList.length} unique CVEs from agent (raw: ${trivy.length})`);

        // 2. Batch-upsert Vulnerabilities (get existing ones first)
        const cveIds = trivyList.map((tv: any) => String(tv.cve).toUpperCase());
        const existingVulns = await prisma.vulnerability.findMany({ where: { cveId: { in: cveIds } } });
        const existingVulnMap = new Map(existingVulns.map((v: any) => [v.cveId, v]));

        // Upsert in chunks of 500 (Prisma has no bulk upsert, but this is much faster than per-item)
        const CHUNK = 500;
        const vulnIdMap = new Map<string, string>(); // cveId -> vuln.id
        for (let i = 0; i < trivyList.length; i += CHUNK) {
          const chunk = trivyList.slice(i, i + CHUNK);
          // Separate into creates and updates
          const toCreate: any[] = [];
          const toUpdate: any[] = [];
          for (const tv of chunk) {
            const cveId = String(tv.cve).toUpperCase();
            const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
            const existingVuln = existingVulnMap.get(cveId);
            if (existingVuln) {
              // Preserve aliases + existing KEV intel, add pkg
              const aliasSet = new Set(String(existingVuln.aliases || '').split(',').map((s: string) => s.trim()).filter(Boolean));
              if (tv.pkg) aliasSet.add(String(tv.pkg).toLowerCase());
              for (const ap of (tv as any).alsoPkgs || []) if (ap) aliasSet.add(String(ap).toLowerCase());
              aliasSet.add('trivy');
              const aliases = [...aliasSet].join(',');
              // KEV is upgrade-only: intel DB or agent-side KEV cache can flag it, never unflag
              const kevUpgraded = existingVuln.kev === true || tv.kev === true;
              // Description is upgrade-only too: the full trivy Description (NVD text,
              // up to 2000 chars like the intel importer) wins over the one-line title.
              // Never downgrade a fuller text with a shorter one.
              const incomingFull = tv.description ? String(tv.description).slice(0, 2000) : '';
              const incomingTitle = tv.title ? String(tv.title).slice(0, 500) : '';
              const stored = String((existingVuln as any).description || '');
              const description = incomingFull && incomingFull.length > stored.length ? incomingFull
                : (!stored && incomingTitle ? incomingTitle : undefined);
              toUpdate.push(prisma.vulnerability.update({
                where: { cveId },
                data: { cvss: cvss ?? undefined, kev: kevUpgraded, description, fixedVersion: tv.fixed ? String(tv.fixed) : undefined, aliases },
              }));
              vulnIdMap.set(cveId, existingVuln.id);
            } else {
              // New CVE: honor agent-side KEV cache flag (agent merges CISA KEV offline bundle)
              const fullDesc = tv.description ? String(tv.description).slice(0, 2000) : '';
              const aliasNames = Array.from(new Set([tv.pkg, ...((tv as any).alsoPkgs || [])].filter(Boolean).map((p: string) => String(p).toLowerCase())));
              toCreate.push(prisma.vulnerability.create({
                data: { cveId, cvss, kev: tv.kev === true, description: fullDesc || (tv.title ? String(tv.title).slice(0, 500) : `Trivy: ${tv.pkg}`), fixedVersion: tv.fixed ? String(tv.fixed) : undefined, aliases: aliasNames.length ? `${aliasNames.join(',')},trivy` : 'trivy' },
              }).then((v: any) => { vulnIdMap.set(cveId, v.id); return v; }).catch(() => null));
            }
          }
          await Promise.all([...toUpdate, ...toCreate]);
        }
        // KEV just flipped false->true on some rows (agent CISA cache): recompute
        // risk/SLA on their OPEN findings cluster-wide, like the intel importer
        // does — otherwise old findings keep pre-KEV scores forever.
        try {
          const flippedIds = [...vulnIdMap.entries()]
            .filter(([cve]) => { const ex = existingVulnMap.get(cve); return ex && ex.kev !== true && trivyMap.get(cve)?.kev === true; })
            .map(([, id]) => id);
          if (flippedIds.length) {
            const openF = await prisma.finding.findMany({ where: { vulnerabilityId: { in: flippedIds }, status: 'open' }, include: { vulnerability: true, device: true } as any });
            for (const f of openF as any[]) {
              const { riskScore: risk, slaDue } = findingRiskFor({ ...(f.vulnerability || {}), kev: true }, f.device);
              await prisma.finding.update({ where: { id: f.id }, data: { riskScore: risk, slaDue } }).catch(() => {});
            }
            if (process.env.LOG_LEVEL === 'debug') console.log(`[trivy] KEV flip recomputed ${openF.length} open findings`);
          }
        } catch (e) {
          console.warn('[inventory] KEV flip recompute failed', String(e).slice(0, 150));
        }

        // 3. Batch-create findings: get existing finding keys for this device, skip already-known
        const existingFindings = await prisma.finding.findMany({
          where: { deviceId: updated.id },
          select: { id: true, vulnerabilityId: true, status: true, evidenceJson: true },
        });
        const existingFindingSet = new Set(existingFindings.map((f: any) => f.vulnerabilityId));
        // Rediscovered CVEs on rows previously resolved (verified_fixed /
        // failed) REOPEN the same row — the vulnerability is back. Open-ish
        // statuses (open/triaged/approved/in_progress) are already tracked and
        // skipped; dismissed stays dismissed (operator decision).
        // (Set lives in FINDING_REOPENABLE_STATUSES — shared with the
        // alias-correlation reopen above.)
        const vulnIdToFinding = new Map(existingFindings.map((f: any) => [f.vulnerabilityId, f]));

        // Package identity for trivy rows (production readiness 2026-09-15):
        // fs-mode lockfile records can arrive with a BLANK PkgName; the row must
        // not render package-less. Fallback ladder: reported pkg -> prior
        // evidence identity of the same finding (reopen merge, no clobber) ->
        // scan target file (lockfiles carry real identity) -> ''.
        const targetLabel = (t: any) => { const s = String(t ?? '').trim(); return s && !['/', '.', '\\'].includes(s) ? s : ''; };
        const trivyPkgFor = (tv: any, priorIdentity: string) => String(tv.pkg ?? '').trim() || priorIdentity || targetLabel(tv.target);

        const newFindings: any[] = [];
        const autoCandidates: Array<{ vulnerabilityId: string; cveId: string; pkg: string; targetVersion: string | null; risk: number }> = [];
        for (const tv of trivyList) {
          const cveId = String(tv.cve).toUpperCase();
          const vulnId = vulnIdMap.get(cveId);
          if (!vulnId) continue;
          if (existingFindingSet.has(vulnId)) {
            // Reopen resolved rows when the scanner sees the vuln again
            const prior = vulnIdToFinding.get(vulnId);
            if (prior && FINDING_REOPENABLE_STATUSES.has(prior.status)) {
              const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
              const vulnRow = existingVulnMap.get(cveId);
              const isKev = vulnRow?.kev === true || tv.kev === true;
              const { riskScore: risk, slaDue } = findingRiskFor({ ...(vulnRow || {}), cvss, kev: isKev }, updated);
              let priorIdentity = '';
              try { priorIdentity = deriveFindingPackage(prior.evidenceJson); } catch { /* malformed prior evidence: no identity to carry */ }
              const mergedPkg = trivyPkgFor(tv, priorIdentity);
              const evidence: any = { scanner: 'trivy', pkg: mergedPkg, installed: tv.installed, fixed: tv.fixed, severity: tv.severity, target: tv.target, ...(((tv as any).alsoPkgs || []).length ? { alsoPkgs: (tv as any).alsoPkgs } : {}), reopenedAt: new Date().toISOString() };
              if (priorIdentity && mergedPkg && mergedPkg !== String(tv.pkg ?? '').trim()) evidence.priorPackage = priorIdentity;
              const reopened = await reopenFindingDurable(
                prior,
                { status: 'open', riskScore: risk, slaDue, lastSeen: new Date(), evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, ...findingIndexFields(evidence) } as any,
                {
                  action: 'finding.reopened',
                  targetType: 'finding',
                  targetId: String(prior.id),
                  afterJson: {
                    status: 'open', reason: 'regression: scanner reported the vulnerability again', method: 'scanner-rediscovered',
                    cve: cveId, deviceId: updated.id, pkg: mergedPkg || null, installed: tv.installed ?? null,
                    riskScore: risk, slaDue,
                  },
                },
              );
              // Regression after a fix: the same trigger stack may re-queue the
              // patch (its own dup/24h guards decide). GAP2 coverage for reopen.
              // A failed audit rolled the reopen back, so a settled row must not
              // enter the auto-remediation candidate list.
              if (reopened) autoCandidates.push({ vulnerabilityId: vulnId, cveId, pkg: trivyRealPkg(tv), targetVersion: tv.fixed ? String(tv.fixed) : null, risk });
            }
            continue;
          }
          const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
          // KEV status: intel DB (seeded/imported) wins, else agent-side flag from its offline KEV cache
          const vulnRow = existingVulnMap.get(cveId);
          const isKev = vulnRow?.kev === true || tv.kev === true;
          const { riskScore: risk, slaDue } = findingRiskFor({ ...(vulnRow || {}), cvss, kev: isKev }, updated);
          const evidence: any = { scanner: 'trivy', pkg: trivyPkgFor(tv, ''), installed: tv.installed, fixed: tv.fixed, severity: tv.severity, target: tv.target, ...(((tv as any).alsoPkgs || []).length ? { alsoPkgs: (tv as any).alsoPkgs } : {}) };
          newFindings.push({
            tenantId, deviceId: updated.id, vulnerabilityId: vulnId, status: 'open', riskScore: risk,
            evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, slaDue, ...findingIndexFields(evidence),
          });
          autoCandidates.push({ vulnerabilityId: vulnId, cveId, pkg: trivyRealPkg(tv), targetVersion: tv.fixed ? String(tv.fixed) : null, risk });
        }

        // createMany is atomic and much faster than individual creates.
        // Unique-index race guard: a parallel inventory POST (failover retry,
        // drain + live overlap) may insert overlapping findings between our
        // existingFindings read and this createMany — the whole batch would
        // fail on P2002. On P2002, fall back to per-row creates that skip
        // duplicates individually so the rest of the batch still lands.
        if (newFindings.length) {
          try {
            await (prisma.finding as any).createMany({ data: newFindings });
          } catch (batchErr: any) {
            if (batchErr?.code !== 'P2002') throw batchErr;
            for (const nf of newFindings) {
              await (prisma.finding as any).create({ data: nf }).catch((rowErr: any) => {
                if (rowErr?.code !== 'P2002') throw rowErr; // skip only dup rows
              });
            }
          }
          if (process.env.LOG_LEVEL === 'debug') console.log(`[trivy] created ${newFindings.length} new findings for ${updated.hostname} (${existingFindingSet.size} already known, ${trivyList.length} total CVEs)`);

          // Single audit entry for the batch (not per-finding — 16K audit entries is wasteful)
          try {
            const a: any = await import('../audit/routes.js');
            await a.appendAudit({ action: 'finding.batch_discovered', targetType: 'device', targetId: updated.id, afterJson: { scanner: 'trivy', host: updated.hostname, newFindings: newFindings.length, totalCves: trivyList.length } });
          } catch {}
        }

        // GAP2 (production readiness 2026-09-15): trivy discovery/reopen feeds
        // the SAME auto-remediation trigger as alias-correlation. Cheap when
        // the feature is off (one settings read), real package names only
        // (lockfile-target identities cannot be patched by pkg_update).
        if (autoCandidates.length) {
          try {
            const sm: any = await import('../settings/routes.js');
            if (await sm.isAutoRemediationEnabled()) {
              for (const cand of autoCandidates) {
                const frow: any = await prisma.finding.findFirst({ where: { deviceId: updated.id, vulnerabilityId: cand.vulnerabilityId }, select: { id: true } });
                if (!frow) continue;
                if (!cand.pkg) {
                  // Empty identity: let the trigger itself file the
                  // no-package-evidence suppression audit (operator visibility).
                  deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: frow.id, cveId: cand.cveId, pkgRaw: '', targetVersionRaw: cand.targetVersion, risk: cand.risk, policyCache: autoPolicyCache });
                  continue;
                }
                // E3 (round-5): trivy lockfile/ecosystem hits (node_modules,
                // Go module deps) are NOT host packages - only queue when the
                // package exists in this device's real inventory.
                let swRow: any = null;
                try {
                  swRow = await prisma.software.findFirst({ where: { OR: [{ deviceId: updated.id, name: cand.pkg }, { deviceId: updated.id, name: cand.pkg.toLowerCase() }] }, select: { vendor: true, name: true } });
                } catch {}
                if (!swRow) {
                  try {
                    const { appendAudit } = await import('../audit/routes.js');
                    await appendAudit({ action: 'remediation.auto_suppressed_recent', targetType: 'device', targetId: updated.id, afterJson: { cve: cand.cveId, pkg: cand.pkg, risk: cand.risk, window: 'not-a-host-package', reason: 'lockfile/ecosystem finding - no matching installed Software row; host manager cannot patch it' } });
                  } catch {}
                  continue;
                }
                deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: frow.id, cveId: cand.cveId, pkgRaw: cand.pkg, targetVersionRaw: cand.targetVersion, risk: cand.risk, vendorRaw: swRow.vendor, policyCache: autoPolicyCache });
              }
            }
          } catch (e) {
            console.warn('[auto-rem] trivy-path trigger failed', String(e).slice(0, 160));
          }
        }

        // ── Scanner-absence resolution ─────────────────────────────────────
        // A trivy scan that no longer reports a CVE IS the verification that
        // the vulnerability is gone (package upgraded/removed — semantic
        // version compare already gates discovery, so absence = fixed).
        // Resolve this device's OPEN trivy-sourced findings whose CVE did not
        // appear in this scan. State transitions reuse the row: verified_fixed
        // is terminal-unless-rescan sees it again (discovery reopens).
        // Never auto-resolve dismissed findings (operator decision stands).
        // Safety: skip on an anomalously small scan (partial trivy output).
        // "Small" is relative: fewer seen CVEs than 10% of the device's open
        // trivy findings, UNLESS the device's whole trivy finding population
        // is small anyway (< 50) — then even a tiny scan is authoritative.
        // Pool discipline: JS-side filtering + chunked writes (P2024 guard).
        try {
          const seenCveIds = [...trivyMap.keys()];
          const seenSet = new Set(seenCveIds);
          openTrivyCount = await prisma.finding.count({
            where: { deviceId: updated.id, status: { in: [...FINDING_AUTO_RESOLVE_STATUSES] }, evidenceKind: 'trivy' },
          }).catch(() => 0);
          const smallScan = seenCveIds.length < Math.max(10, openTrivyCount * 0.1) && openTrivyCount >= 50;
          if (seenCveIds.length > 0 && !smallScan) {
            // Paged (no 6000-row truncation): walk all open trivy findings.
            const openTrivyFindings: any[] = [];
            {
              let skip = 0;
              for (;;) {
                const page: any[] = await prisma.finding.findMany({
                  where: {
                    deviceId: updated.id,
                    status: { in: [...FINDING_AUTO_RESOLVE_STATUSES] },
                    evidenceKind: 'trivy',
                  },
                  select: { id: true, status: true, evidenceJson: true, vulnerability: { select: { cveId: true } } },
                  take: 1000,
                  skip,
                  orderBy: { id: 'asc' },
                });
                openTrivyFindings.push(...page);
                if (page.length < 1000) break;
                skip += page.length;
              }
            }
            // Only rows whose CVE did NOT appear in this scan
            const toResolve = openTrivyFindings.filter((f: any) => !seenSet.has(f.vulnerability.cveId));
            if (toResolve.length) {
              const now = new Date();
              // Per-finding closure audits commit with their CAS winner. Chunks
              // keep the high-N path batched while bounding a failed audit to at
              // most ten finding transitions.
              let resolvedCount = 0;
              for (let i = 0; i < toResolve.length; i += 10) {
                const chunk: AutomaticResolution[] = toResolve.slice(i, i + 10).map((f: any) => {
                  const prior = typeof f.evidenceJson === 'string' ? (() => { try { return JSON.parse(f.evidenceJson); } catch { return f.evidenceJson; } })() : f.evidenceJson;
                  const res = { scanner: 'trivy', verified: true, method: 'scanner-absent', verifiedAt: now.toISOString(), priorEvidence: prior };
                  return {
                    finding: f,
                    data: { status: 'verified_fixed', lastSeen: now, evidenceJson: (isSqlite ? JSON.stringify(res) : res) as any, ...findingIndexFields(res) },
                    audit: {
                      action: 'finding.auto_resolved', targetType: 'finding', targetId: f.id, actorId: null, tenantId: updated.tenantId,
                      beforeJson: { status: String(f.status ?? 'open') },
                      afterJson: { status: 'verified_fixed', reason: 'scanner-absent', scanner: 'trivy', cve: f.vulnerability?.cveId ?? null, deviceId: updated.id },
                    },
                    evidence: {
                      deviceId: updated.id, findingId: f.id,
                      preJson: prior || { cve: f.vulnerability?.cveId }, postJson: { verified: true, method: 'scanner-absent', scanCves: seenSet.size },
                      preHash: 'sha256:flagged', postHash: 'sha256:absent-' + String(f.id).slice(-8),
                      verified: true, // requests verification; only a device proof can grant it
                      createdAt: now.toISOString(),
                    },
                  };
                });
                const winners = await resolveFindingChunkDurable(chunk);
                resolvedCount += winners.length;
              }
              try {
                const a: any = await import('../audit/routes.js');
                await a.appendAudit({ action: 'finding.batch_verified', targetType: 'device', targetId: updated.id, afterJson: { scanner: 'trivy', host: updated.hostname, method: 'scanner-absent', resolved: resolvedCount, sample: toResolve.slice(0, 10).map((f: any) => f.vulnerability.cveId) } });
              } catch {}
            }
          }
        } catch (e) {
          console.warn('[inventory] scanner-absence resolution failed', String(e).slice(0, 200));
        }
      } catch (e) {
        console.warn('[inventory] trivy ingest failed', String(e).slice(0, 300));
      }
    }
    // ── Version-compare resolution (alias-correlation findings) ────────
    // Open correlation findings resolve when EITHER:
    //  (a) no installed software version-matches the vulnerability anymore
    //      (upgraded past fixed / package removed), OR
    //  (b) trivy ran this cycle and did NOT report the CVE at all — on a
    //      distro host trivy's Ubuntu-aware data is authoritative, so an
    //      absent CVE means backported fixes the upstream version-compare
    //      can't see (e.g. python3-urllib3 1.25.8-2ubuntu0.4 vs upstream
    //      fixed 1.26.17 — apt backport, actually patched).
    // Lives OUTSIDE the if(trivy) wrapper (live purge E2E 2026-09-15: nested
    // inside it, a post-remediation inventory WITHOUT a trivy section skipped
    // this resolver entirely and 4,073 purged-package findings stayed open
    // forever). trivySeen/openTrivyCount were already hoisted for exactly
    // this. Same pool discipline (JS filter + chunked writes) and
    // inventory-collapse guard as the trivy-side resolver.
    try {
          const swRows = parsed.data.collectors?.software || [];
          const storedSw = await prisma.software.count({ where: { deviceId: updated.id } });
          const isSqlite2 = isSqliteUrl();
          const trivyRan = trivySeen.size > 0 && (trivySeen.size >= Math.max(10, openTrivyCount * 0.1) || openTrivyCount < 50);
          if (swRows.length > 0 && (storedSw === 0 || swRows.length >= storedSw * 0.5)) {
            // Paged (no 6000-row truncation): walk all open correlation findings.
            const openCorr: any[] = [];
            {
              let skip = 0;
              for (;;) {
                const page: any[] = await prisma.finding.findMany({
                  where: {
                    deviceId: updated.id,
                    status: { in: [...FINDING_AUTO_RESOLVE_STATUSES] },
                    evidenceKind: 'correlation',
                  },
                  select: { id: true, status: true, evidenceJson: true, vulnerabilityId: true, vulnerability: { select: { cveId: true } } },
                  take: 1000,
                  skip,
                  orderBy: { id: 'asc' },
                });
                openCorr.push(...page);
                if (page.length < 1000) break;
                skip += page.length;
              }
            }
            const toResolve = openCorr.filter((f: any) => {
              if (trivyRan && !trivySeen.has(f.vulnerability.cveId)) return true; // trivy: not vulnerable
              return !matchedVulnIds.has(f.vulnerabilityId); // upstream compare: no longer matches
            });
            if (toResolve.length) {
              const now = new Date();
            // Same per-chunk transaction boundary as scanner-absence: each
            // winning compare-and-set and its audit commit together.
            let resolvedCount = 0;
            for (let i = 0; i < toResolve.length; i += 10) {
              const chunk: AutomaticResolution[] = toResolve.slice(i, i + 10).map((f: any) => {
                const prior = typeof f.evidenceJson === 'string' ? (() => { try { return JSON.parse(f.evidenceJson); } catch { return null; } })() : f.evidenceJson;
                const method = trivyRan && !trivySeen.has(f.vulnerability.cveId) ? 'scanner-absent' : (prior?.software ? 'version-gone' : 'scanner-absent');
                const res = { matchedAlias: true, verified: true, method, verifiedAt: now.toISOString(), priorEvidence: prior };
                return {
                  finding: f,
                  data: { status: 'verified_fixed', lastSeen: now, evidenceJson: (isSqlite2 ? JSON.stringify(res) : res) as any, ...findingIndexFields(res) },
                  audit: {
                    action: 'finding.auto_resolved', targetType: 'finding', targetId: f.id, actorId: null, tenantId: updated.tenantId,
                    beforeJson: { status: String(f.status ?? 'open') },
                    afterJson: { status: 'verified_fixed', reason: method, scanner: 'alias-correlation', cve: f.vulnerability?.cveId ?? null, deviceId: updated.id },
                  },
                  evidence: {
                    deviceId: updated.id, findingId: f.id,
                    preJson: prior?.software || { cve: f.vulnerability?.cveId }, postJson: { verified: true, method, reportedByTrivy: trivySeen.has(f.vulnerability.cveId) },
                    preHash: 'sha256:flagged', postHash: 'sha256:resolved-' + String(f.id).slice(-8),
                    verified: true, // requests verification; only a device proof can grant it
                    createdAt: now.toISOString(),
                  },
                };
              });
              const winners = await resolveFindingChunkDurable(chunk);
              resolvedCount += winners.length;
            }
              try {
                const a: any = await import('../audit/routes.js');
                await a.appendAudit({ action: 'finding.batch_verified', targetType: 'device', targetId: updated.id, afterJson: { scanner: 'alias-correlation', host: updated.hostname, method: 'version-compare', resolved: resolvedCount } });
              } catch {}
            }
          }
      } catch (e) {
        console.warn('[inventory] correlation resolution failed', String(e).slice(0, 200));
      }
    // ── Deferred auto-remediation flush ────────────────────────────────
    // Runs LAST, after both resolution passes above. A finding this POST
    // created can already be closed by the time we get here (the host is
    // patched; trivy's distro data no longer reports the CVE). Queueing it
    // before that verdict existed created a remediation task for a
    // vulnerability the same request had just marked verified_fixed - the
    // live campaign saw an auto pkg_update queued for a finding that was
    // already closed. maybeAutoRemediate re-reads the finding status (see its
    // open-status guard), so a resolved row is skipped rather than queued.
    // Each context is independent: one failure must not drop the rest.
    for (const ctx of deferredAutoRemediate) {
      try {
        await maybeAutoRemediate(ctx);
      } catch (e) {
        console.warn('[auto-rem] deferred trigger failed', String(e).slice(0, 160));
      }
    }
    // osquery enrichment: batch-merge software into inventory
    const oq = (parsed.data.collectors as any)?.osquery;
    if (oq && Array.isArray(oq.software)) {
      try {
        // Get existing software names for this device in one query
        const existingSw = await prisma.software.findMany({
          where: { deviceId: updated.id },
          select: { id: true, name: true, version: true },
        });
        const existingSwMap = new Map(existingSw.map((s: any) => [s.name.toLowerCase(), s]));

        const toCreate: any[] = [];
        const toUpdate: any[] = [];
        // Version changes are only fed to the batch verifier AFTER the batch
        // below commits — verifying against a write that later fails would
        // flip findings on stale rows.
        const pendingOqChanges: Array<{ name: string; version: string; vendor?: string }> = [];
        for (const s of oq.software) {
          if (!s?.name) continue;
          // Normalize pip/npm names to lowercase here too (same contract as
          // the primary collectors.software path above).
          const oqNorm = normalizeEcosystemName(String(s.name), (s as any).vendor);
          const key = oqNorm.toLowerCase();
          const existing = existingSwMap.get(key) || existingSwMap.get(String(s.name).toLowerCase());
          if (existing) {
            if (s.version && existing.version !== String(s.version)) {
              // Newest-version wins so a stale reporter never downgrades the row.
              let next = String(s.version);
              try {
                if (compareVersions(String(s.version || '0'), String(existing.version || '0'), dialectForVendor((s as any).vendor)) < 0) next = String(existing.version);
              } catch {}
              if (next !== String(existing.version ?? '')) {
                pendingOqChanges.push({ name: String((existing as any).name || s.name || ''), version: next, vendor: (s as any).vendor });
              }
              toUpdate.push(prisma.software.update({ where: { id: existing.id }, data: { ...(isEcosystemRow((s as any).vendor) ? { name: oqNorm.slice(0, 200) } : {}), version: next } }));
            } else if (isEcosystemRow((s as any).vendor) && String(existing.name) !== oqNorm) {
              toUpdate.push(prisma.software.update({ where: { id: existing.id }, data: { name: oqNorm.slice(0, 200) } }));
            }
          } else {
            const createName = isEcosystemRow((s as any).vendor) ? oqNorm.slice(0, 200) : String(s.name).slice(0, 200);
            toCreate.push({ deviceId: updated.id, name: createName, version: String(s.version || '0'), vendor: s.vendor ? String(s.vendor).slice(0, 100) : 'osquery' });
          }
        }
        // Batch
        await Promise.all(toUpdate);
        changedPkgs.push(...pendingOqChanges);
        if (toCreate.length) await (prisma.software as any).createMany({ data: toCreate });
      } catch (e) {
        console.warn('[inventory] osquery merge failed', String(e).slice(0, 150));
      }
    }
    // Agent version: persist whatever the agent reports so the fleet view
    // tracks self-updates (heartbeat carries it too; inventory is the
    // authoritative write because it accompanies the binary swap).
    const agentVersion: string | null = (() => {
      const v = (parsed.data as any)?.agentVersion;
      return typeof v === 'string' && v.trim() ? v.trim().slice(0, 32) : null;
    })();
    // Reported IP: persist only a non-empty value. Agents that report
    // nothing (or "") must never blank a good stored IP back to unknown -
    // that wiped every fleet IP to NULL in the field.
    const reportedIp: string | null = (() => {
      const v = (parsed.data as any)?.ipAddress;
      return typeof v === 'string' && v.trim() ? v.trim().slice(0, 64) : null;
    })();
    await prisma.agent.upsert({
      where: { deviceId: updated.id },
      update: { ...(reportedIp ? { ipAddress: reportedIp } : {}), lastHeartbeat: new Date(), status: 'active', ...(agentVersion ? { version: agentVersion } : {}) },
      create: { deviceId: updated.id, version: agentVersion || '0.1.0', status: 'active', ...(reportedIp ? { ipAddress: reportedIp } : {}) },
    });
    // Lifecycle sync FIRST (round-5 G1): osBuild is persisted above; classify
    // the OS and let an EOL verdict + windows-os catalog create their findings
    // BEFORE the Scan rows are stamped completed - so no finding's lastSeen is
    // newer than the scan that produced it (forensic ordering invariant).
    // Wrapped so a lifecycle failure can never fail the inventory ingest.
    try {
      const { refreshDeviceLifecycle } = await import('../../lib/lifecycle-sync.js');
      await refreshDeviceLifecycle(updated.id);
    } catch (e) {
      console.warn('[inventory] lifecycle sync failed', String(e).slice(0, 150));
    }
    try {
      const { evaluateWindowsOs } = await import('../../lib/lifecycle-sync.js');
      await evaluateWindowsOs(updated.id);
    } catch (e) {
      console.warn('[inventory] windows-os evaluate failed:', String(e).slice(0, 200));
    }
    // Mark any requested/running scans for this device as completed (real scan cycle)
    //
    // WK-011. This completion is a CONDITIONAL state transition, never a write by
    // primary key. The read above and the write below are two statements, and
    // `worker/scan-watchdog.ts` owns the SAME column: it fails any requested/
    // running scan older than SCAN_BUDGET_MS with its own
    // `updateMany({ where: { id, status: { in: ['requested','running'] } } })`.
    // The old `prisma.scan.update({ where: { id } })` named no status, so it
    // would happily take a row the watchdog had just failed and stamp it
    // `completed` - and then write a `scan.completed` audit event saying so. The
    // audit trail held BOTH `scan.failed` and `scan.completed` for one scan, and
    // the terminal state depended on which of two writers ran last.
    //
    // The claim is the WHERE clause, the write is `updateMany`, and BOTH the
    // completion audit and the count move ONLY when the claim was won
    // (`count === 1`). A lost race is not an error - the watchdog's `failed` is
    // the truth and it already audited that - so it is counted and LOGGED, which
    // is what makes "this ingest arrived after the budget expired" something an
    // operator can see instead of something the audit chain has to be
    // cross-referenced to discover.
    try {
      const openScans = await prisma.scan.findMany({ where: { deviceId: updated.id, status: { in: ['requested', 'running'] } } });
      let scanRaced = 0;
      for (const sc of openScans) {
        const reportHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(parsed.data.collectors?.software || [])).digest('hex').slice(0, 16);
        // Conditional claim: no status predicate, no count check, and a
        // `scan.completed` audit for a row someone else already failed.
        const claimed = await prisma.scan.updateMany({
          where: { id: sc.id, status: { in: ['requested', 'running'] } },
          data: { status: 'completed', finishedAt: new Date(), reportHash },
        }).catch(() => ({ count: 0 }));
        if (claimed.count !== 1) { scanRaced++; continue; }
        // Scan lifecycle auditability (field-test round 3: scans had ZERO audit
        // events and startedAt was rewritten at delivery, so scan timing was
        // not forensically reconstructable).
        await appendAuditSafe({ action: 'scan.completed', targetType: 'scan', targetId: sc.id, afterJson: { deviceId: updated.id, requestedAt: sc.startedAt, reportHash } });
      }
      if (scanRaced > 0) {
        console.warn(`[inventory] scan watchdog won ${scanRaced} completion claim(s) for device ${updated.id} - a late ingest did not overwrite scan.failed`);
      }
    } catch {}
    // Record the ingest itself as a completed scan row: the agent inventory
    // cycle IS how most hosts are scanned, but nothing wrote Scan rows for
    // it — GET /scans?deviceId= showed zero scans for fully-ingested hosts
    // (live E2E: "first scan complete" was unobservable via /scans). One row
    // per ingest, capped by retention below.
    try {
      await prisma.scan.create({
        data: { deviceId: updated.id, status: 'completed', startedAt: new Date(), finishedAt: new Date(), reportHash: 'sha256:' + crypto.createHash('sha256').update(JSON.stringify({ sw: (parsed.data.collectors?.software || []).length, pkg: (parsed.data.collectors as any)?.pendingReboot ? 1 : 0 })).digest('hex').slice(0, 16) },
      });
      // Retention: keep the last 20 scan rows per device so daily ingests don't
      // grow the table unboundedly.
      const stale: any[] = await prisma.scan.findMany({ where: { deviceId: updated.id }, select: { id: true }, orderBy: { startedAt: 'desc' }, skip: 20 });
      if (stale.length) await prisma.scan.deleteMany({ where: { id: { in: stale.map((s: any) => s.id) } } });
    } catch {}
    // Batch package verification (single-pass per changed package): evaluate
    // the fresh installed version against EVERY active finding for that
    // package and flip satisfied rows atomically — before the per-task
    // auto-verify below, so proven rows never burn worker verification
    // attempts and higher-threshold CVEs stay open without extra tasks.
    try {
      const { verifyPackageFindings } = await import('../../lib/auto-verify.js');
      const seenPkgs = new Set<string>();
      for (const c of changedPkgs) {
        const key = String(c.name || '').toLowerCase();
        if (!key || seenPkgs.has(key)) continue;
        seenPkgs.add(key);
        await verifyPackageFindings(updated.id, String(c.name), String(c.version), (c as any).vendor);
      }
    } catch (e) {
      console.warn('[inventory] batch package-verify failed', String(e).slice(0, 150));
    }
    // Auto-verify: fresh inventory is exactly what verification needs. Any task
    // sitting in `success` for this device is re-checked with manual-Verify
    // semantics (honored by the auto_verify_remediation toggle, default ON).
    try {
      const { autoVerifySuccessTasks } = await import('../../lib/auto-verify.js');
      await autoVerifySuccessTasks(updated.id);
    } catch (e) {
      console.warn('[inventory] auto-verify failed', String(e).slice(0, 150));
    }
    // Hotfix-coverage plausibility: warn (audit + device payload flag) when a
    // Windows host with many OS findings reports suspiciously few KB rows —
    // the collector is likely missing cumulative updates (live E2E finding).
    try {
      const cov = await hotfixCoverageForDevices([updated.id], new Map([[updated.id, updated.os]]));
      const c = cov.get(updated.id);
      if (c?.implausible) {
        await auditDevice('device.hotfix_coverage_warning', updated.id, {
          hostname: updated.hostname, kbCount: c.kbCount, openOsFindingCount: c.openOsFindingCount, reason: c.reason,
        });
      }
    } catch {}
    return { accepted: true, device: updated, source: 'db' };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL). With a configured primary this arm is
    // unreachable: withDbWrite turns the outage into a 503 the agent retries.
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === req.params.id);
    if (!dev) return null;
    Object.assign(dev, { lastSeen: new Date().toISOString(), ...parsed.data });
    if (parsed.data.collectors?.software) {
      for (const s of parsed.data.collectors.software) {
        const existing = softwareDb.findIndex(x => x.deviceId === dev.id && x.name === s.name);
        if (existing >= 0) softwareDb[existing] = { deviceId: dev.id, ...s };
        else softwareDb.push({ deviceId: dev.id, ...s });
      }
    }
    return { accepted: true, device: dev, source: 'memory' };
  });
  // P1 Task 13: the run's checkpoint. A null outcome is an UNKNOWN DEVICE, not a
  // completed ingest, so it is published as such rather than left to look like a
  // pipeline that ran and found nothing to do - the ingest queue treats null as
  // a failure for exactly this reason (see worker/ingest-queue.ts).
  if (result == null) {
    await ctx.checkpoint('device-unknown');
    return null;
  }
  await ctx.checkpoint('ingest-applied', {
    software: (parsed.data.collectors?.software || []).length,
    trivy: ((parsed.data.collectors as any)?.trivy || []).length,
  });
  return result;
}

inventoryRouter.post('/:id/inventory', asyncHandler(async (req, res) => {
  const parsed = inventorySchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  // Sync path (tests + opt-in VMR_SYNC_INGEST=1): run the full ingest inline.
  const syncIngest = process.env.VMR_SYNC_INGEST === '1' || process.env.NODE_ENV === 'test';
  if (syncIngest) {
    const result = await processInventoryJob(req.params.id, parsed.data);
    if (!result) return res.status(404).json({ error: 'Device not found' });
    // P2: liveness only for KNOWN devices — the old top-of-handler markAlive
    // grew the registry on every unknown id (unauthenticated memory growth).
    markAlive(req.params.id);
    return res.json(result);
  }
  // Async path: one cheap indexed existence check (404 preserved), then
  // enqueue and ack fast. No ingest work happens in the request path.
  const exists = await withDb(async () => {
    const dev = await prisma.device.findUnique({ where: { id: req.params.id }, select: { id: true } });
    return !!dev;
  }, async () => {
    await ensureFallbackSeeded();
    return devices.some((d: any) => d.id === req.params.id);
  });
  if (!exists) return res.status(404).json({ error: 'Device not found' });
  markAlive(req.params.id); // existence-confirmed contact = liveness proof
  // Dynamic import: ingest-queue.js dynamically imports this module back to
  // run jobs, so a static import here would be a module cycle.
  const { enqueueIngestJob } = await import('../../worker/ingest-queue.js');
  const jobId = await enqueueIngestJob(req.params.id, parsed.data);
  return res.status(202).json({ accepted: true, jobId });
}));

// Ingest job status (E2E + console visibility into the async queue): the
// 202 ack carries jobId, but nothing exposed whether it drained. Returns
// status/attempts/lastError — NEVER the payload body (up to ~23MB).
// Completed jobs have their payload file removed, so terminal states answer
// from the journal (which the file-based lookup alone would 404).
// Tenant-scoped via the job's device (foreign devices read as 404).
inventoryRouter.get('/ingest/:jobId', asyncHandler(async (req, res) => {
  const { getIngestJob, readJournalEntries } = await import('../../worker/ingest-queue.js');
  const id = String(req.params.jobId || '');
  const job: any = getIngestJob(id);
  if (!job) {
    try {
      const entries: any[] = readJournalEntries(id);
      const last = entries.length ? entries[entries.length - 1] : null;
      if (last && (last.event === 'done' || last.event === 'dead')) {
        const first = entries[0] || {};
        const jDeviceId = last.deviceId || first.deviceId || null;
        // Same tenant scope as the live path (job ids are unguessable, but
        // a foreign tenant must not probe another tenant's job history).
        if (jDeviceId && (await isDbAvailable())) {
          const { deviceInTenant } = await import('../../lib/tenant.js');
          const dev = await deviceInTenant(jDeviceId, req).catch(() => null);
          if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
        }
        return res.json({ job: {
          jobId: id,
          deviceId: jDeviceId,
          status: last.event,
          attempts: typeof last.attempts === 'number' ? last.attempts : undefined,
          lastError: last.error || null,
        } });
      }
    } catch {}
    return res.status(404).json({ error: 'Unknown ingest job', code: 'NOT_FOUND' });
  }
  if (await isDbAvailable()) {
    const { deviceInTenant } = await import('../../lib/tenant.js');
    const dev = await deviceInTenant(job.deviceId, req).catch(() => null);
    if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  }
  const { body, ...meta } = job;
  return res.json({ job: meta });
}));

// --- Posture audit ingestion (Lynis on Linux/macOS, Apotrope on Windows) ---
// The agent provisions the auditor from the server mirror, runs it READ-ONLY
// and pushes the machine-readable report here. We ingest scores + findings;
// the tools' own remediation commands are never executed.
const postureSchema = z.object({
  tool: z.enum(['lynis', 'apotrope']),
  toolVersion: z.string().max(64),
  score: z.number().int().min(0).max(100),
  grade: z.string().max(2).optional(),
  passed: z.number().int().min(0).default(0),
  failed: z.number().int().min(0).default(0),
  warned: z.number().int().min(0).default(0),
  hostname: z.string().max(128).optional(),
  osName: z.string().max(128).optional(),
  auditedAt: z.string().max(64).optional(),
  findings: z.array(z.object({
    checkId: z.string().min(1).max(128),
    title: z.string().max(512).default(''),
    severity: z.enum(['high', 'medium', 'low', 'info']).default('medium'),
    status: z.enum(['fail', 'warn']).default('warn'),
    cisId: z.string().max(64).optional(),
    detail: z.string().max(2000).optional(),
    suggestion: z.string().max(2000).optional(),
  })).max(500),
});

/**
 * Posture ingestion gate: platformSetting posture_auto_audit (default ON).
 *
 * BE-067. THIS CONTROL FAILED OPEN, WHICH IS WORSE THAN EVERY OTHER SITE IN THE
 * CLASS, AND THE REASON IS STRUCTURAL RATHER THAN INCIDENTAL.
 *
 * WHAT IT WAS:
 *
 *     if (!(await isDbAvailable())) return true;   // memory fallback
 *     try {
 *       const s = await prisma.platformSetting.findUnique({ key: 'posture_auto_audit' });
 *       return s ? s.value !== 'false' : true;
 *     } catch { return true; }
 *
 * Both unreachable arms answered `true` — "posture auditing is ENABLED" — and
 * the caller at `POST /:id/posture` uses that answer to DECIDE WHETHER TO STORE
 * THE REPORT. Every other defect this campaign has closed fails closed or fails
 * silently; this one fails OPEN, so a control the operator switched off keeps
 * being enforced-on-the-operator's-behalf... inverted: it keeps being enforced
 * when the operator has DISABLED it.
 *
 * WHAT THE CONTROL ACTUALLY GATES, and why that is not a hint field. With the
 * gate open, the route goes on to write a `PostureAudit` row, its findings, a
 * denormalised device `postureScore`/`postureGrade`/`postureAt` snapshot, and a
 * `posture.audit_ingested` audit event — and then it runs
 * `verifyPostureRemediations`, whose rule is that a `checkId` ABSENT from the
 * new findings is VERIFIED. So the gated action is not "a row is stored": it is
 * "an operator's pending posture remediation is marked REMEDIATED". A control
 * that fails open lets THAT proceed, and the evidence it was derived from is a
 * report the operator asked the platform not to accept.
 *
 * WHY `isDbAvailable()` WAS ITSELF PART OF THE DEFECT. It answers false for
 * both "no DATABASE_URL" (explicit demo mode — nothing to gate with, so `true`
 * is right) and "`SELECT 1` failed" (a CONFIGURED primary that cannot be asked
 * — where `true` asserts an operator decision nobody made). That is the same
 * conflation BE-063 removed from `withDb`, reached here through a guard instead
 * of a boundary.
 *
 * THE FIX, and why it is `withDb` rather than a narrower change. The gate needs
 * THREE answers and the old code had two:
 *
 *   - the setting is `false`            -> refuse the report (409 POSTURE_DISABLED)
 *   - no setting row / value is not
 *     `false` / NO DATABASE_URL         -> accept it (the genuinely-absent case,
 *                                          which must NOT change: demo mode has
 *                                          no platformSetting table at all)
 *   - a CONFIGURED store cannot be asked -> a THIRD answer, which is neither
 *                                          `true` nor `false`
 *
 * The third is `withDb`'s own contract: no DATABASE_URL runs the fallback (the
 * demo arm, `true`); a configured primary that is unreachable, or whose query
 * throws, raises `VmrError('DB_UNAVAILABLE')` and the fallback is NEVER
 * consulted. That throw reaches the caller inside `asyncHandler`, so the flat
 * funnel answers `503 { error, code: 'DB_UNAVAILABLE' }` and the report is
 * REFUSED rather than stored — retryable, and it never claims an operator
 * decision was made. `isDbAvailable()` is still called, exactly once, inside
 * `withDb`, where the old code called it once itself: ZERO added round-trips on
 * this path (measured and pinned by a case in be067.test.ts).
 *
 * WHAT IS DELIBERATELY UNCHANGED. A platform with no `posture_auto_audit` row
 * still accepts reports (default ON, unchanged). A platform that set the value
 * to `'false'` still answers 409 `POSTURE_DISABLED` (unchanged). Demo mode still
 * accepts reports (unchanged). Only "the setting could not be read on a
 * configured deployment" changes shape.
 */
export async function postureAutoAuditEnabled(): Promise<boolean> {
  return withDb(async () => {
    const s = await prisma.platformSetting.findUnique({ where: { key: 'posture_auto_audit' } });
    return s ? s.value !== 'false' : true;
  }, () => true); // demo arm ONLY (no DATABASE_URL): nothing to gate with
}

inventoryRouter.post('/:id/posture', asyncHandler(async (req, res) => {
  const parsed = postureSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  // Tenant guard runs BEFORE markAlive (mirrors GET /:id/posture):
  // cross-tenant callers get 404 without disclosing existence and must not
  // refresh liveness for a device outside their tenant. A guard failure is
  // a 500, a foreign device a 404.
  {
    let scoped: any = null;
    try {
      const { deviceInTenant } = await import('../../lib/tenant.js');
      scoped = await deviceInTenant(req.params.id, req);
    } catch {
      return res.status(500).json({ error: 'Tenant check failed' });
    }
    if (scoped === null && (await isDbAvailable())) return res.status(404).json({ error: 'Device not found' });
  }
  markAlive(req.params.id); // scoped agent contact = liveness proof
  if (!(await postureAutoAuditEnabled())) {
    return res.status(409).json({ error: 'Posture auditing is disabled on the platform (posture_auto_audit=false) - report dropped', code: 'POSTURE_DISABLED' });
  }
  const data = parsed.data;
  // The agent's counts are CLAIMS. The one canonical finding set is the merged
  // per-check set, and every stored/used count is derived from it. `auditedAt`
  // is the audit instant (createdAt is only the delivery time).
  const normalizedFindings = normalizePostureFindings(data.findings);
  const postureCounts = derivePostureCounts(normalizedFindings);
  const auditedAt = data.auditedAt ? new Date(data.auditedAt) : null;
  const effectiveAt = auditedAt ?? new Date();
  // Stale-report gate: an auditedAt older than 48h is dropped with NO writes.
  // Fresh/parseable continues; absent continues (older agents omit the field —
  // the push itself is liveness). Unparseable-when-present and future-dated
  // reports (>5min clock skew, mirroring the heartbeat future bound) are
  // dropped: neither is an honest fresh audit.
  if (data.auditedAt !== undefined) {
    const at = Date.parse(data.auditedAt);
    if (!Number.isFinite(at)) {
      return res.status(409).json({ error: 'Posture report auditedAt is not a parseable timestamp - report dropped', code: 'INVALID_REPORT' });
    }
    if (at - Date.now() > 5 * 60 * 1000) {
      return res.status(409).json({ error: 'Posture report auditedAt is in the future - report dropped', code: 'FUTURE_REPORT' });
    }
    if (Date.now() - at > 48 * 3600 * 1000) {
      try {
        const { appendAudit } = await import('../audit/routes.js');
        await appendAudit({ action: 'posture.audit_stale_dropped', targetType: 'device', targetId: req.params.id, afterJson: { auditedAt: data.auditedAt } });
      } catch {}
      return res.status(409).json({ error: 'Posture report is stale (auditedAt older than 48h) - report dropped', code: 'STALE_REPORT' });
    }
  }
  // Server-side grade: the client grade is untrusted input, always re-derived
  // from the numeric score; the server value feeds the audit row, the device
  // snapshot, and the audit log.
  const grade = postureGradeFor(data.score);
  // P1 Task 8: a posture report is a write, so it uses the fail-closed
  // boundary. The old memory fallback answered `{ok:true, stored:N,
  // auditId:null}` — a 200 claiming a stored audit for a report that was kept
  // only in this process, so a later sweep and a stale-rejection gate both
  // reasoned about a row the platform does not have.
  // BE-021: the posture ingest is ONE commit, and this is the smallest honest
  // boundary for it.
  //
  // WHY IT MATTERS HERE SPECIFICALLY, and it is an ABSENCE rather than a
  // partial row. The workflow hook below treats a `checkId` that is ABSENT from
  // the new findings as VERIFIED — "the check is no longer failing". A truncated
  // finding set is indistinguishable from a clean one to that rule. So if the
  // `postureFinding.createMany` were to fail after the `postureAudit` row was
  // already committed, the platform would hold a posture audit with no
  // findings, and the next thing that read it would conclude that every check
  // the agent had been failing has been remediated. The three writes — the audit
  // row, its findings, and the denormalised device snapshot — now commit or roll
  // back together, and the `posture.audit_ingested` event rides in the SAME
  // transaction instead of a `try {} catch {}` that could be dropped while the
  // rows stood.
  //
  // WHAT IS DELIBERATELY OUTSIDE, and why. `completeRunningRequests` and
  // `verifyPostureRemediations` issue their own writes through the module-level
  // client. On SQLite the transaction below holds the single write connection, so
  // a hook that wrote inside it would queue behind the transaction that is
  // waiting for it — a deadlock, not a slow path. They are therefore run AFTER
  // the commit, and only ever against a committed audit id, which is also the
  // only order in which "a checkId absent from the new findings" is a statement
  // about a complete report. (Same constraint, measured and documented, as
  // `runRecorded` in lib/operation-run.ts.)
  if (hasConfiguredDatabase()) {
    // One contract for a store failure, and it is the repository's, not this
    // route's: 503 `DB_UNAVAILABLE` with a message that says retrying is the
    // right next action. `runInTransaction` raises `OPERATION_RUN_FAILED` for a
    // rolled-back run, which is a true statement but a DIFFERENT client contract,
    // and this product has one answer for "the configured primary failed" — see
    // `lib/db.ts` `withDurableWrite`, which every other write boundary uses. So
    // the refusal is translated here. The run row is NOT lost by the
    // translation: it is written outside the rolled-back transaction precisely so
    // the failed attempt stays lookable, which is the difference between this
    // and a store outage that leaves no trace.
    let run: Awaited<ReturnType<typeof runInTransaction<{ stored: number; auditId: string } | null>>>;
    try {
      run = await runInTransaction(
      {
        // Keyed on the device and the report's own instant, so a genuine
        // re-report is a new run and a retried delivery of the SAME report
        // continues it instead of writing a second audit row.
        runId: `posture_ingest:${req.params.id}:${String(data.auditedAt ?? 'unknown')}`,
        kind: 'posture_ingest',
        targetId: req.params.id,
      },
      async (ctx) => {
        const dev = await ctx.tx.device.findUnique({ where: { id: req.params.id }, select: { id: true, tenantId: true } });
        if (!dev) return null;
        const audit = await ctx.tx.postureAudit.create({
          data: {
            deviceId: req.params.id,
            tool: data.tool,
            toolVersion: data.toolVersion,
            score: data.score,
            grade,
            passedCount: data.passed,
            failedCount: postureCounts.failed,
            warnedCount: postureCounts.warned,
            osName: data.osName ?? null,
            auditedAt,
          },
        });
        if (normalizedFindings.length) {
          await ctx.tx.postureFinding.createMany({
            data: normalizedFindings.map((f) => ({
              auditId: audit.id,
              deviceId: req.params.id,
              tool: data.tool,
              checkId: f.checkId,
              title: f.title,
              severity: f.severity,
              status: f.status,
              cisId: f.cisId ?? null,
              detail: f.detail ?? null,
              suggestion: f.suggestion ?? null,
            })),
          });
        }
        // Denormalized snapshot for devices list/detail views. Inside the
        // transaction on purpose, and MONOTONIC on the audit instant via a
        // CONDITIONAL update: a concurrent report with an older audit instant
        // must not overwrite a fresher snapshot on PostgreSQL READ COMMITTED.
        await ctx.tx.device.updateMany({
          where: {
            id: req.params.id,
            OR: [{ postureAt: null }, { postureAt: { lte: effectiveAt } }],
          },
          data: { postureScore: data.score, postureGrade: grade, postureAt: effectiveAt },
        });
        await ctx.checkpoint('posture-report-written', { auditId: audit.id, findings: normalizedFindings.length });
        const { appendAuditDurable } = await import('../audit/routes.js');
        await appendAuditDurable(ctx.tx, {
          action: 'posture.audit_ingested',
          targetType: 'device',
          targetId: req.params.id,
          tenantId: dev.tenantId ?? null,
          afterJson: {
            tool: data.tool,
            version: data.toolVersion,
            score: data.score,
            grade,
            findings: normalizedFindings.length,
            auditId: audit.id,
            auditedAt: auditedAt?.toISOString() ?? null,
            reported: { failed: data.failed, warned: data.warned },
            derived: postureCounts,
          },
        });
        return { stored: normalizedFindings.length, auditId: audit.id as string };
      },
      { timeoutMs: 30000, op: 'posture-ingest' },
      );
    } catch (runErr: any) {
      const code = String(runErr?.code || '');
      if (code === 'OPERATION_RUN_FAILED' || code === 'OPERATION_RUN_REQUIRES_DATABASE') {
        throw new VmrError('DB_UNAVAILABLE', 'The posture report could not be stored: the database is temporarily unavailable. Nothing was written and retrying is safe.');
      }
      if (code === 'OPERATION_RUN_BUSY') {
        throw new VmrError('CONFLICT', 'This exact posture report is already being processed; wait for it to finish before retrying.');
      }
      throw runErr;
    }
    if (run!.value === null) return res.status(404).json({ error: 'Device not found' });
    const auditId = run.value.auditId;
    // After the commit, against a committed audit id. Failures here are logged,
    // never silently swallowed: the report IS stored, so a hook that could not
    // run is an operational gap an operator has to be able to see.
    try {
      const pm = await import('../posture/routes.js');
      await pm.completeRunningRequests(req.params.id, auditId);
      await pm.verifyPostureRemediations(
        req.params.id,
        auditId,
        new Set(normalizedFindings.map((f) => f.checkId)),
        {
          tool: data.tool,
          failed: postureCounts.failed,
          warned: postureCounts.warned,
          findingCount: normalizedFindings.length,
          passed: data.passed,
          auditedAt: auditedAt?.toISOString() ?? null,
        },
      );
    } catch (hookErr) {
      warn('posture ingest workflow hooks', hookErr, 200);
    }
    // The run identity is on the response, so "the report landed" is a fact a
    // caller can look up rather than a claim.
    return res.json({ ok: true, stored: run!.value.stored, auditId, run: { runId: run!.runId, state: run!.state, attempt: run!.attempt, resumed: run!.resumed, transactional: run!.transactional, durable: run!.durable } });
  }
  // Demo mode ONLY (no DATABASE_URL) — there is no transaction to share a fate
  // with, and `runInTransaction` deliberately refuses rather than pretending.
  const result = await withDbWrite<{ stored: number; auditId: string | null } | null>(async () => {
    const dev = await prisma.device.findUnique({ where: { id: req.params.id }, select: { id: true, postureAt: true } });
    if (!dev) return null;
    const audit = await prisma.postureAudit.create({
      data: {
        deviceId: req.params.id,
        tool: data.tool,
        toolVersion: data.toolVersion,
        score: data.score,
        grade,
        passedCount: data.passed,
        failedCount: postureCounts.failed,
        warnedCount: postureCounts.warned,
        osName: data.osName ?? null,
        auditedAt,
      },
    });
    if (normalizedFindings.length) {
      await prisma.postureFinding.createMany({
        data: normalizedFindings.map((f) => ({
          auditId: audit.id,
          deviceId: req.params.id,
          tool: data.tool,
          checkId: f.checkId,
          title: f.title,
          severity: f.severity,
          status: f.status,
          cisId: f.cisId ?? null,
          detail: f.detail ?? null,
          suggestion: f.suggestion ?? null,
        })),
      });
    }
    // Denormalized snapshot for devices list/detail views, monotonic on the
    // audit instant (a delayed older report must not regress the host).
    if (!dev.postureAt || effectiveAt.getTime() >= dev.postureAt.getTime()) {
      await prisma.device.update({
        where: { id: req.params.id },
        data: { postureScore: data.score, postureGrade: grade, postureAt: effectiveAt },
      });
    }
    // Posture workflow hooks: a fresh report (a) completes any running
    // on-demand audit request for this device, (b) re-evaluates verify_pending
    // posture remediations - a checkId absent from the new findings is
    // VERIFIED (evidence = this audit id).
    try {
      const pm = await import('../posture/routes.js');
      await pm.completeRunningRequests(req.params.id, audit.id);
      await pm.verifyPostureRemediations(
        req.params.id,
        audit.id,
        new Set(normalizedFindings.map((f) => f.checkId)),
        {
          tool: data.tool,
          failed: postureCounts.failed,
          warned: postureCounts.warned,
          findingCount: normalizedFindings.length,
          passed: data.passed,
          auditedAt: auditedAt?.toISOString() ?? null,
        },
      );
    } catch {}
    try {
      const { appendAudit } = await import('../audit/routes.js');
      await appendAudit({
        action: 'posture.audit_ingested',
        targetType: 'device',
        targetId: req.params.id,
        afterJson: {
          tool: data.tool,
          version: data.toolVersion,
          score: data.score,
          grade,
          findings: normalizedFindings.length,
          auditedAt: auditedAt?.toISOString() ?? null,
          reported: { failed: data.failed, warned: data.warned },
          derived: postureCounts,
        },
      });
    } catch {}
    return { stored: normalizedFindings.length, auditId: audit.id };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL).
    await ensureFallbackSeeded();
    const d = devices.find((x: any) => x.id === req.params.id);
    if (!d) return null;
    const current = d.postureAt ? Date.parse(d.postureAt) : NaN;
    if (!Number.isFinite(current) || effectiveAt.getTime() >= current) {
      d.postureScore = data.score;
      d.postureGrade = grade;
      d.postureAt = effectiveAt.toISOString();
    }
    return { stored: normalizedFindings.length, auditId: null as string | null };
  });
  if (result === null) return res.status(404).json({ error: 'Device not found' });
  return res.json({ ok: true, ...result });
}));

// GET latest posture audit for a device (device-detail Posture card).
// Mounted at both /devices/:id/posture (UI, JWT-authenticated) and
// /agents/:id/posture (agent-scope). Latest audit only - findings belong to
// their audit and full history is retained per audit.
inventoryRouter.get('/:id/posture', asyncHandler(async (req, res) => {
  {
    let scoped: any = null;
    try {
      const { deviceInTenant } = await import('../../lib/tenant.js');
      scoped = await deviceInTenant(req.params.id, req);
    } catch {
      return res.status(500).json({ error: 'Tenant check failed' });
    }
    if (scoped === null && (await isDbAvailable())) return res.status(404).json({ error: 'No posture audit for this device' });
  }
  const result = await withDb<any | null>(async () => {
    // Heartbeat-reported auditor facts ride along with the latest audit so
    // the device card can show which tool build last ran on the host.
    let pTool: string | null = null;
    let pToolVer: string | null = null;
    try {
      const d: any = await prisma.device.findUnique({ where: { id: req.params.id }, select: { postureTool: true, postureToolVersion: true } });
      if (d && typeof d.postureTool === 'string' && d.postureTool) pTool = d.postureTool;
      if (d && typeof d.postureToolVersion === 'string' && d.postureToolVersion) pToolVer = d.postureToolVersion;
    } catch {}
    // Latest by the AUDIT instant, not the delivery instant. A queued report
    // can be ingested after a fresher one; legacy rows have no auditedAt and
    // fall back to createdAt. Two indexed lookups avoid a cross-dialect NULL
    // ordering (PostgreSQL and SQLite disagree about NULLS FIRST/LAST).
    const [latestByAudit, latestLegacy] = await Promise.all([
      prisma.postureAudit.findFirst({
        where: { deviceId: req.params.id, auditedAt: { not: null } },
        orderBy: [{ auditedAt: 'desc' }, { createdAt: 'desc' }],
        select: { id: true, auditedAt: true, createdAt: true },
      }),
      prisma.postureAudit.findFirst({
        where: { deviceId: req.params.id, auditedAt: null },
        orderBy: { createdAt: 'desc' },
        select: { id: true, auditedAt: true, createdAt: true },
      }),
    ]);
    const newest = !latestByAudit
      ? latestLegacy
      : !latestLegacy
        ? latestByAudit
        : (effectivePostureTime(latestByAudit) >= effectivePostureTime(latestLegacy) ? latestByAudit : latestLegacy);
    if (newest) {
      const a: any = await prisma.postureAudit.findUnique({
        where: { id: newest.id },
        include: { findings: { orderBy: [{ status: 'asc' }, { checkId: 'asc' }] } },
      });
      if (a) return { ...a, postureTool: pTool ?? a.tool ?? null, postureToolVersion: pToolVer ?? a.toolVersion ?? null };
    }
    // No audit row: surface the honest SKIP reason from the latest completed
    // request (out-of-scope OS build etc.) so the UI never dead-ends on
    // "no audit - run one now" for a host that can never produce one.
    const skip = await prisma.postureAuditRequest.findFirst({
      where: { deviceId: req.params.id, status: 'completed', reason: { not: null } },
      orderBy: { updatedAt: 'desc' },
    });
    if (skip) return { skipped: true, reason: skip.reason, requestedAt: skip.createdAt, updatedAt: skip.updatedAt, postureTool: pTool, postureToolVersion: pToolVer };
    return null;
  }, async () => {
    await ensureFallbackSeeded();
    const d = devices.find((x: any) => x.id === req.params.id);
    if (!d || d.postureScore === undefined || d.postureScore === null) return null;
    return { tool: 'unknown', score: d.postureScore, grade: d.postureGrade, createdAt: d.postureAt, findings: [], postureTool: (d as any).postureTool ?? null, postureToolVersion: (d as any).postureToolVersion ?? null };
  });
  if (!result) return res.status(404).json({ error: 'No posture audit for this device' });
  return res.json(result);
}));

// Build agent commands: dispatched remediations + requested scans
// + agent self-update when the reporting binary hash differs from the dist
// artifact the server would serve. The self_update command carries an
// absolute download URL + the dist artifact sha256 (the agent fail-closes
// without a hash). Cooldown per device prevents an update-restart loop from
// hammering a device that fails to update (4h).
const SELF_UPDATE_COOLDOWN_MS = 4 * 3600 * 1000;
const lastSelfUpdateAt = new Map<string, number>();
/**
 * AG-023: which (device, expected digest) pairs have already been recorded as
 * `verified`, so the post-restart liveness evidence is written ONCE rather than
 * on every heartbeat for the rest of the process's life. Process-local like
 * `lastSelfUpdateAt` above, and for the same reason - a duplicate audit row per
 * beat is noise, and a MISSING one is the defect.
 */
const selfUpdateVerifiedFor = new Set<string>();

/**
 * The digest this platform WOULD serve a host, or null when it has no artifact
 * for it. `distBinarySha` is cached for 60s and `agentBinaryFile` is a pure
 * derivation, so this is safe to call from the device read.
 */
export function selfUpdateExpectedSha(device: any): string | null {
  const file = agentBinaryFile(device);
  if (!file) return null;
  return distBinarySha(file);
}

/**
 * AG-023: the rollout state for a device READ, from liveness alone.
 *
 * `reportedSha256` is null because the platform does not persist the agent's
 * reported binary hash, so this read can only speak about whether a push is
 * outstanding and whether the device has been heard from since. That is not a
 * smaller claim than it looks: it is the one claim a device read CAN make, and
 * it is the claim that makes `restart_pending` visible at all.
 */
export function selfUpdateStatusFor(device: any, nowMs: number = Date.now()): SelfUpdateStatus {
  return selfUpdateState({
    reportedSha256: null,
    expectedSha256: selfUpdateExpectedSha(device),
    binaryFile: agentBinaryFile(device),
    pushedAtMs: lastSelfUpdateAt.get(String(device?.id || '')) || 0,
    lastHeartbeatMs: device?.agent?.lastHeartbeat ? new Date(device.agent.lastHeartbeat).getTime() : null,
    nowMs,
  });
}
const distShaCache = new Map<string, { sha: string | null; at: number }>();
function distBinarySha(binaryFile: string): string | null {
  const hit = distShaCache.get(binaryFile);
  if (hit && Date.now() - hit.at < 60_000) return hit.sha;
  let sha: string | null = null;
  try {
    // AG-025: the SAME directory `/agent/download/:file` streams
    // (`agentBinaryDir()`, see modules/agent/routes.ts). This used to re-derive
    // the path as `../../../../agent/dist` from this file, which is a SECOND
    // answer to "where are the bootstrap binaries": identical in production by
    // luck, divergent under the `VMR_P0_PROBE_ROOT` seam - and a divergent
    // answer here is worse than a wrong flavor, because the digest this
    // function returns is PINNED INTO the signed self_update command. The agent
    // fail-closes on a hash that does not match the bytes it downloads, so the
    // two answers could only ever disagree into a bricked self-update.
    const p = path.join(agentBinaryDir(), binaryFile);
    if (fs.existsSync(p)) sha = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
  } catch {}
  distShaCache.set(binaryFile, { sha, at: Date.now() });
  return sha;
}

/** Byte length of the dist artifact, pinned into the signed artifact record. 0 = not pinned. */
function distBinarySize(binaryFile: string): number {
  try {
    // AG-025: same resolver as distBinarySha and `/agent/download/:file` - one
    // answer to "where are the bootstrap binaries", never a restated path.
    const st = fs.statSync(path.join(agentBinaryDir(), binaryFile));
    return Number.isSafeInteger(st.size) && st.size >= 0 ? st.size : 0;
  } catch {
    return 0;
  }
}

/**
 * Origin the self-update download URL is built from. The agent pins this
 * origin's manifest/key at install time, so a request-controlled Host must
 * never become the download origin (Task 1 already made bootstrap
 * configured-origin-only; this applies the same rule to the command).
 */
function selfUpdateArtifactOrigin(): string {
  const configured = configuredPublicUrl();
  if (configured) return configured;
  if (process.env.NODE_ENV === 'production') {
    throw Object.assign(new Error('self_update artifact origin is not configured'), { status: 503, code: 'BOOTSTRAP_ORIGIN_UNCONFIGURED' });
  }
  return resolveServerUrl({ protocol: 'http', get: () => undefined, query: {} } as any);
}
/**
 * Which dist binary a host may be given, for SELF-UPDATE only.
 *
 * AG-025: the DECISION lives in exactly one place - `lib/agent-binary.ts` -
 * because the two copies that used to exist disagreed about the hosts that
 * matter most. This module's copy matched builds with a 4-5 digit regex and
 * explicitly EXCLUDED `server 2012` from its legacy name fallback, so a
 * Server 2012 or Windows 8.1 host that reported no numeric osBuild was pushed
 * the MODERN (Go 1.25) binary, which does not run there - the same class of
 * brick as the round-5 `osBuild === '7601'` incident, with the fix documented
 * in one file and not applied in the other. `lib/mtls.ts` already read the
 * canonical function, so the same host could also be exempt from a TLS policy
 * here and not there.
 *
 * What stays here is a REFUSAL, not a second opinion: a device whose os is
 * neither Windows nor Linux gets `null` (no self-update is issued for a
 * platform with no artifact), which is the canonical function's own
 * fail-closed direction and not a competing derivation.
 */
export function agentBinaryFile(device: any): string | null {
  const os = String(device?.os || '').toLowerCase();
  if (!os.includes('windows') && !os.includes('linux')) return null;
  return canonicalAgentBinaryFile(device);
}
/**
 * AG-001: the self-update command builder.
 *
 * Self-update is the one producer that hands an agent a URL to download and
 * execute, so the URL, its size, and its digest are all inside the signed
 * artifact array. A bare `params.binaryUrl` would be precisely the unsigned
 * download path this task closes: a producer able to rewrite the URL after
 * signing would still hand the agent a command the signature "verifies".
 */
export function buildSelfUpdateCommand(input: {
  deviceId: string;
  binaryFile: string;
  url: string;
  sizeBytes: number;
  sha256: string;
  keyId: string;
  /**
   * AG-002: the OUTER SIGNED dry-run field, not a params key. Self-update is
   * always issued as a real command by the only caller (`maybeSelfUpdateCommand`
   * below, after the device reported a genuinely different binary hash), so this
   * defaults to false - but it is an explicit signed field rather than a
   * hardcoded literal buried in the body, so a future simulate path cannot
   * smuggle the decision through a param.
   */
  dryRun?: boolean;
  now?: Date;
  expiresAt?: Date;
}): CommandEnvelopeV1 {
  const deviceId = String(input?.deviceId || '').trim();
  const url = String(input?.url || '').trim();
  const sha256 = String(input?.sha256 || '').trim().toLowerCase();
  const keyId = String(input?.keyId || '').trim();
  const sizeBytes = Number(input?.sizeBytes);
  if (!deviceId) throw new Error('self_update: deviceId is required');
  if (!/^https?:\/\//i.test(url)) throw new Error('self_update: url must be an absolute http(s) artifact URL');
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error('self_update: sha256 must be a lowercase SHA-256 hex digest');
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(keyId)) throw new Error('self_update: keyId is required');
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 0) throw new Error('self_update: sizeBytes must be a non-negative integer');
  const now = input.now instanceof Date ? input.now : new Date();
  const expiresAt = input.expiresAt instanceof Date ? input.expiresAt : new Date(now.getTime() + 15 * 60 * 1000);
  return signCommandEnvelope({
    version: 1,
    taskId: `selfupdate-${deviceId}-${now.getTime()}`,
    deviceId,
    tenantId: null,
    action: 'self_update',
    params: { binaryUrl: url, binarySha256: sha256, binaryFile: String(input?.binaryFile || '') },
    // AG-002: the signed field, and NOTHING in params may override it.
    dryRun: input.dryRun === true,
    nonce: randomBytes(32).toString('base64url'),
    issuedAt: now.toISOString(),
    expiresAt: expiresAt.toISOString(),
    artifacts: [{ kind: 'agent-binary', url, sizeBytes, sha256, keyId }],
  });
}

/**
 * AG-023: the SELF-UPDATE ROLLOUT STATE, derived from the one fact the agent
 * already reports every heartbeat.
 *
 * The row's root cause is that "staging, installation, restart, and post-restart
 * liveness are separate operations, but the protocol uses the staging result as
 * the terminal rollout receipt". On this side that was literally true: the only
 * two things the platform ever recorded were `agent.self_update_pushed` (bytes
 * went out) and, on the result route, a success derived from an exit code. The
 * agent's per-heartbeat `agentSha256` - the ONLY evidence that the swapped
 * process is actually running the expected bytes - was compared and then
 * DISCARDED. A device that downloaded, failed the swap, and kept running the
 * old binary was indistinguishable, on this platform, from one that had
 * finished.
 *
 * So the states below are the receipt the row asks for, and each one is derived
 * from a fact rather than from a step that did not happen:
 *
 *   unknown          the agent reported no binary hash (a pre-AG-001 build).
 *                    Nothing is claimed in either direction.
 *   staged           the device reports a hash that is not the artifact this
 *                    platform would serve, and no push is outstanding. This is
 *                    the state a self_update command is issued from.
 *   installing       a push is outstanding and the device is still in contact
 *                    on the OLD hash. The bytes are out; the swap has not been
 *                    observed.
 *   restart_pending  a push is outstanding and the device has NOT been heard
 *                    from since it was handed the command. `performStagedSwap`
 *                    exits the process and the service restarts, so the silence
 *                    after a push is the swap/restart in progress - the one
 *                    state that is only ever visible between heartbeats, which
 *                    is why `selfUpdateState` is also carried on the device
 *                    read below and not only on the heartbeat.
 *   verified         the device's next heartbeat reports EXACTLY the expected
 *                    digest. This is the ONLY terminal state, and the only one
 *                    that emits a success event.
 *
 * What is NOT here, and why it matters: nothing in this module may mark a
 * rollout complete. The states are a receipt, and the receipt is refused until
 * the hash is observed.
 */
export type SelfUpdateState = 'unknown' | 'staged' | 'installing' | 'restart_pending' | 'verified';

/**
 * How long a device may be silent after being handed a self_update before the
 * silence reads as a restart rather than as a beat it has not sent yet.
 *
 * Both clauses are load-bearing. "Silent since the push" alone is wrong by
 * construction: the heartbeat that ISSUES the push writes `Agent.lastHeartbeat`
 * a fraction of a millisecond before the push is recorded, so every push would
 * be born looking like a restart. Three heartbeat cadences (the agent long-polls
 * with a 25s ceiling) is the smallest bound that is not a coincidence.
 */
export const SELF_UPDATE_RESTART_SILENCE_MS = 90 * 1000;

function restartSilenceIs(input: {
  pushedAtMs: number;
  lastHeartbeatMs: number | null;
  nowMs: number;
}): boolean {
  if (!input.pushedAtMs) return false;
  if (input.lastHeartbeatMs === null) return true; // never heard from: the device is gone, not swapping
  if (input.lastHeartbeatMs > input.pushedAtMs) return false; // heard from AFTER the push
  return (input.nowMs - input.lastHeartbeatMs) > SELF_UPDATE_RESTART_SILENCE_MS;
}

export interface SelfUpdateStatus {
  state: SelfUpdateState;
  expectedSha256: string | null;
  reportedSha256: string | null;
  binaryFile: string | null;
  /** When the outstanding push went out, if one is outstanding. */
  pushedAt: string | null;
  /** How much of the re-push bound is left. 0 when nothing is being withheld. */
  cooldownRemainingMs: number;
  /** True only for `verified`: the expected hash was OBSERVED on a heartbeat. */
  observed: boolean;
  note: string;
}

/**
 * The rollout state for a device, at any instant, from facts already in hand.
 *
 * Split out from the push decision so the device READ can report the same
 * derivation the heartbeat uses. Two answers to "is this rollout finished?"
 * would be exactly the defect: an operator watching the device list and an
 * operator watching the heartbeat would see different states for one host.
 */
export function selfUpdateState(input: {
  reportedSha256: string | null;
  expectedSha256: string | null;
  binaryFile: string | null;
  pushedAtMs: number;
  lastHeartbeatMs: number | null;
  nowMs: number;
}): SelfUpdateStatus {
  const base = {
    expectedSha256: input.expectedSha256,
    reportedSha256: input.reportedSha256,
    binaryFile: input.binaryFile,
    pushedAt: input.pushedAtMs ? new Date(input.pushedAtMs).toISOString() : null,
    observed: false as boolean,
  };
  if (!input.reportedSha256) {
    // restart_pending is the ONE state that does not need a reported hash: an
    // outstanding push plus no contact since it was issued is a fact on its own,
    // and it is the only moment a staged swap is observable at all (the agent
    // leaves the process, so the silence IS the signal).
    if (input.pushedAtMs && restartSilenceIs(input)) {
      return { ...base, state: 'restart_pending', cooldownRemainingMs: Math.max(0, SELF_UPDATE_COOLDOWN_MS - (input.nowMs - input.pushedAtMs)), observed: false, note: 'a self_update is outstanding and the device has not been heard from since it was handed the command: the swap/restart is in progress and the rollout is NOT complete' };
    }
    return { ...base, state: 'unknown', cooldownRemainingMs: 0, note: 'agent reported no agentSha256; this build predates the hash contract, so nothing is claimed in either direction' };
  }
  if (input.expectedSha256 && input.reportedSha256.toLowerCase() === input.expectedSha256.toLowerCase()) {
    return { ...base, state: 'verified', cooldownRemainingMs: 0, observed: true, note: 'the running binary hash equals the artifact this platform would serve - the post-restart liveness step was OBSERVED' };
  }
  if (!input.expectedSha256) {
    return { ...base, state: 'staged', cooldownRemainingMs: 0, note: 'the artifact for this host is not built, so no rollout is in progress and none is claimed' };
  }
  if (!input.pushedAtMs) {
    return { ...base, state: 'staged', cooldownRemainingMs: 0, note: 'the running binary hash differs from the artifact and no self_update is outstanding' };
  }
  const remaining = Math.max(0, SELF_UPDATE_COOLDOWN_MS - (input.nowMs - input.pushedAtMs));
  return { ...base, state: 'installing', cooldownRemainingMs: remaining, observed: false, note: 'a self_update is outstanding and the device is still reporting the previous binary hash: the swap has not been observed' };
}

async function maybeSelfUpdateCommand(device: any, reportedSha: string | null): Promise<{ command: any | null; status: SelfUpdateStatus }> {
  const deviceId = String(device?.id || '');
  const nowMs = Date.now();
  // The device is TALKING to us right now, so liveness is `nowMs` and never the
  // stale `Agent.lastHeartbeat` this request read at the top - using that would
  // make the very beat that issues the push look like the silence that follows
  // it. `restart_pending` is therefore not derivable from inside a heartbeat,
  // which is why the same function is also called on the device read below,
  // where the stored heartbeat IS the liveness fact.
  const lastBeat = nowMs;
  const derive = (expected: string | null, file: string | null) => selfUpdateState({
    reportedSha256: reportedSha,
    expectedSha256: expected,
    binaryFile: file,
    pushedAtMs: lastSelfUpdateAt.get(deviceId) || 0,
    lastHeartbeatMs: lastBeat,
    nowMs,
  });
  if (!reportedSha) return { command: null, status: derive(null, null) }; // old agent: no hash reported -> nothing to do
  const binaryFile = agentBinaryFile(device);
  if (!binaryFile) return { command: null, status: derive(null, null) };
  const distSha = distBinarySha(binaryFile);
  if (!distSha) return { command: null, status: derive(null, binaryFile) }; // artifact not built -> never push updates
  const before = derive(distSha, binaryFile);
  if (before.state === 'verified') {
    // AG-023: the post-restart liveness step, recorded ONCE per (device,
    // expected digest) per process. Before this, the fact that a host finished
    // its rollout was written down NOWHERE: the push was recorded, the exit
    // code was recorded, and the hash that actually proves the new process is
    // running was compared and thrown away.
    if (!selfUpdateVerifiedFor.has(`${deviceId}:${distSha}`)) {
      selfUpdateVerifiedFor.add(`${deviceId}:${distSha}`);
      await appendAuditSafe({
        action: 'agent.self_update_verified',
        targetType: 'device',
        targetId: deviceId,
        afterJson: { binaryFile, wantSha: distSha.slice(0, 12), reportedSha: String(reportedSha).slice(0, 12), observedAt: new Date(nowMs).toISOString() },
      });
    }
    return { command: null, status: before };
  }
  const last = lastSelfUpdateAt.get(deviceId) || 0;
  // The bound is REPORTED, not absorbed: `cooldownRemainingMs` above says how
  // long the platform is deliberately not re-pushing, so a device that has been
  // stuck on the old binary is visible as a withheld retry rather than as a
  // device nobody is updating.
  if (nowMs - last < SELF_UPDATE_COOLDOWN_MS) return { command: null, status: before };
  lastSelfUpdateAt.set(deviceId, nowMs);
  const cmd: CommandEnvelopeV1 = buildSelfUpdateCommand({
    deviceId: String(device.id),
    binaryFile,
    url: `${selfUpdateArtifactOrigin()}/api/v1/agent/download/${binaryFile}`,
    sizeBytes: distBinarySize(binaryFile),
    sha256: distSha,
    keyId: serverKeyId(),
  });
  await appendAuditSafe({
    action: 'agent.self_update_pushed',
    targetType: 'device',
    targetId: device.id,
    afterJson: { binaryFile, wantSha: distSha.slice(0, 12), reportedSha: String(reportedSha).slice(0, 12) },
  });
  // Re-derived AFTER the push, so the returned state is the state the push
  // created rather than the state it was decided from: `staged` became
  // `installing` by the act of issuing the command, and an operator reading the
  // heartbeat must see that rather than a stale `staged`.
  return { command: cmd, status: derive(distSha, binaryFile) };
}

// appendAuditSafe: audit writes must never break the heartbeat path.
async function appendAuditSafe(entry: any) {
  try {
    const { appendAudit } = await import('../audit/routes.js');
    await appendAudit(entry);
  } catch {}
}

/**
 * How many ISSUABLE commands one heartbeat may deliver. A cap on what a device can hold, not on
 * how many rows the server is willing to look at - see `collectCommands`.
 */
const COMMAND_DELIVERY_WINDOW = 5;

/**
 * How many `dispatched` rows the server examines while trying to fill that window.
 *
 * It must exceed COMMAND_DELIVERY_WINDOW, because a row that cannot be signed must not consume a
 * delivery slot. It is also a bound, and a bound that is silently hit is the same defect as an
 * unbounded scan wearing a cap: rows past it would be unexamined and unreported, which is exactly
 * the "later work waits" shape AG-015 describes. So the cap being reached is itself reported
 * (`unissuableTruncated`), and every unissuable row found is reported even when the cap is not hit,
 * so "no commands were issued" is never indistinguishable from "there was no work".
 */
const COMMAND_SCAN_CAP = 25;

async function collectCommands(deviceId: string): Promise<{
  commands: any[];
  scanMarked: boolean;
  /** Rows that could not be signed, bounded, so a caller sees WHAT is stuck and not only how much. */
  unissuable: Array<{ taskId: string; action: string; reason: string }>;
  /** True when the scan cap was reached, so rows beyond it are known-unexamined, not presumed-fine. */
  unissuableTruncated: boolean;
  /**
   * AG-022. Rows that were NOT re-delivered because a durable attempt for them
   * is still open (see `modules/agent/attempt-lease.ts`), bounded like
   * `unissuable`.
   *
   * WHY IT IS ON THE WIRE. A heartbeat that delivered nothing because the queue
   * was empty and a heartbeat that delivered nothing because the platform is
   * deliberately NOT re-issuing four in-flight commands are the same 200 with
   * the same empty `commands` array. That is the most expensive pair of states
   * to tell apart from the outside, and it is precisely the one AG-022 is
   * about: an operator looking at a device that has been "busy" for twenty
   * minutes must be able to see that the platform is holding four leases
   * rather than that the device is being ignored.
   */
  suppressed: UnresolvedAttemptReport[];
}> {
  // FIFO, and the orderBy is not decoration. The delivery window bounds ISSUABLE commands rather
  // than rows examined, because `take: 5` over raw rows is a starvation bug: a row that cannot be
  // signed - unparseable params, a non-finite number, a signing-key failure, a write that lost a
  // race - consumed one of the five slots on every beat and never left `dispatched`. Five such rows
  // meant the device received NOTHING while a healthy sixth task waited forever. That is AG-015's
  // "an invalid/unsupported task remains at the front of a command batch while later work waits" in
  // its sharpest form, and ordering does NOT fix it: oldest-first only makes the starvation
  // deterministic and oldest.
  //
  // So the window is filled with what CAN be issued, and every row that cannot be is named,
  // counted, logged, audited and returned. Refusing to hand out an unsigned command was always
  // right and is unchanged.
  //
  // `createdAt: 'asc'` is the oldest-work-first rule. `id` is the tie-break so that rows created
  // in the same millisecond have a total order - without it, "oldest first" is still ambiguous
  // within a tick and two rows can swap places between beats.
  const candidates = await prisma.remediationTask.findMany({
    where: { deviceId, status: 'dispatched' },
    orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    take: COMMAND_SCAN_CAP,
  });
  // AG-001: the persisted projection is deliberately non-dispatchable (F0), so
  // a heartbeat re-delivery RE-SIGNS the command with a fresh single-use nonce
  // rather than replaying the stored signature. Same body, same task id, new
  // nonce: the agent's in-flight dedup still collapses the duplicate.
  const commands: any[] = [];
  const unissuable: Array<{ taskId: string; action: string; reason: string }> = [];
  // AG-022: the durable leases for exactly the rows this beat is about to hand
  // out. ONE batched query before the loop, never a query per row - and never a
  // probe that could fail closed into "no lease", because an unreadable lease
  // table must not become a green light to re-issue work.
  const suppressedByTask = new Map<string, UnresolvedAttemptReport>();
  const suppressed: UnresolvedAttemptReport[] = [];
  let leaseTableReadable = true;
  try {
    const leases = await openAttemptLeases(candidates.map((t: any) => String(t.id)));
    for (const [taskId, lease] of leases) {
      const report = describeLease({ ...lease, deviceId });
      suppressedByTask.set(taskId, report);
      suppressed.push(report);
    }
  } catch (e) {
    // Fail TOWARD safety and say so: if the attempt journal cannot be read we
    // cannot claim an outcome is resolved, so no row is re-issued this beat.
    // The alternative - treating an unreadable journal as "no open attempt" -
    // is the defect one level down, and it fails open on the exact input that
    // matters.
    leaseTableReadable = false;
    console.warn(`[inventory] command attempt journal unreadable for ${deviceId}: no dispatched task will be re-issued this beat (${String((e as any)?.message || e).slice(0, 160)})`);
  }
  let deviceTenantId: string | null = null;
  try {
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { tenantId: true } });
    deviceTenantId = dev?.tenantId ? String(dev.tenantId) : null;
  } catch { /* device unreadable: the envelope still binds the device id */ }
  for (const t of candidates) {
    // The window is a cap on DELIVERED commands, so stop signing once it is full and leave the
    // remainder for the next beat. Breaking here rather than after the loop is what makes the
    // cap a cap: without it the over-fetch would be a 25-command delivery.
    if (commands.length >= COMMAND_DELIVERY_WINDOW) break;
    // AG-022: do not re-issue a task whose previous attempt is still open. This
    // is the server half of the row; before it, EVERY `dispatched` row was
    // re-signed on EVERY beat, and the only thing that stopped a rebooted agent
    // from re-running a reboot/uninstall/package removal was the agent's own
    // in-memory `seenSet`, which dies with the process.
    //
    // A suppressed row does NOT consume a delivery slot - the whole point of
    // this change is that a held lease must not starve the work behind it, which
    // is the same defect COMMAND_DELIVERY_WINDOW exists to prevent.
    const held = leaseTableReadable ? suppressedByTask.get(String(t.id)) : undefined;
    if (held) {
      console.warn(
        `[inventory] task ${String(t.id)} (${String(t.action)}) not re-delivered: attempt ${held.attempt} is still open until ${held.expiresAt}`,
      );
      await appendAuditSafe({
        action: 'remediation.attempt_lease_held',
        targetType: 'remediation_task',
        targetId: String(t.id),
        deviceId,
        afterJson: { action: String(t.action), attempt: held.attempt, attemptState: held.state, leaseExpiresAt: held.expiresAt, issuedAt: held.issuedAt },
      });
      continue;
    }
    if (!leaseTableReadable) {
      // Bounded, and REPORTED: a beat that withheld work because it could not
      // read the journal must say so, for the same reason `unissuable` exists.
      if (suppressed.length < COMMAND_DELIVERY_WINDOW) {
        suppressed.push({ taskId: String(t.id), deviceId, action: String(t.action), attempt: 0, state: 'unknown', issuedAt: new Date().toISOString(), expiresAt: new Date().toISOString(), reason: 'attempt_journal_unreadable' });
      }
      console.warn(
        `[inventory] task ${String(t.id)} (${String(t.action)}) not re-delivered: the durable attempt journal could not be read, so no outcome can be shown to be resolved`,
      );
      continue;
    }
    const params = (() => { try { return typeof t.paramsJson === 'string' ? JSON.parse(t.paramsJson) : (t.paramsJson || {}); } catch { return t.paramsJson || {}; } })();
    try {
      const issued = await issueCommandEnvelope({
        persistence: 'delivery',
        taskId: String(t.id),
        deviceId,
        tenantId: t.tenantId ? String(t.tenantId) : deviceTenantId,
        action: String(t.action),
        // AG-002: a heartbeat re-delivery re-signs the SAME task, so the signed
        // dry-run field is carried from the row rather than defaulted. A
        // re-delivery must never upgrade a simulation into real work.
        dryRun: !!t.dryRun,
        params,
        artifacts: deriveCommandArtifacts(params, { keyId: serverKeyId() }),
      });
      commands.push(issued.envelope);
    } catch (e) {
      // Never hand out an unsigned command: an unissuable row is skipped, never
      // downgraded to the legacy short-hash shape. That part was always right.
      //
      // What was missing is that the refusal was INVISIBLE - a bare `catch {}` with a comment, no
      // log, no audit, no count. A task that can never be signed then sat in the queue in silence
      // forever, and a failure that hit EVERY row (a signing-key problem, a locked database) turned
      // the whole heartbeat into a 200 carrying an empty command list: byte-identical to a device
      // with no work, which is the most expensive kind of absence to debug. So the decline is now
      // stated four ways - counted, named, logged, audited - because a refusal nobody can observe is
      // not a safety property, it is a hope.
      const reason = String((e as any)?.message || e).slice(0, 200);
      if (unissuable.length < COMMAND_DELIVERY_WINDOW) {
        unissuable.push({ taskId: String(t.id), action: String(t.action), reason });
      }
      console.warn(
        `[inventory] task ${String(t.id)} (${String(t.action)}) could not be signed and was not delivered: ${reason}`,
      );
      // appendAuditSafe, NOT appendAudit: this is bookkeeping about a row that already failed, and
      // letting the audit write fail the heartbeat would convert a stuck task into an outage and
      // hide the original problem behind a 503.
      await appendAuditSafe({
        action: 'remediation.dispatch_unissuable',
        targetType: 'remediation_task',
        targetId: String(t.id),
        deviceId,
        afterJson: { action: String(t.action), reason, window: COMMAND_DELIVERY_WINDOW },
      });
    }
  }
  let scanMarked = false;
  // Only 'requested' scans are delivered; 'running' means the agent is already
  // scanning (a full trivy pass takes minutes — re-delivering every 30s was a
  // duplicate-command storm). 'running' older than 30min = agent died mid-scan,
  // re-arm it once.
  const staleBefore = new Date(Date.now() - 30 * 60 * 1000);
  const scanReqs = await prisma.scan.findMany({
    where: { deviceId, OR: [{ status: 'requested' }, { status: 'running', startedAt: { lt: staleBefore } }] },
    // Same window argument as the task query above, with the same tie-break. The FIFO key is
    // `startedAt`, NOT `createdAt`: the Scan model has no createdAt column, and asking Prisma
    // to order by one is a RUNTIME error - `Unknown argument 'createdAt'` - which withDbWrite
    // converts into a 503 DB_UNAVAILABLE. So a device with queued scans had a failing heartbeat
    // whose real cause appeared nowhere in the response. `startedAt` is the correct key anyway
    // (it defaults to now(), and the route deliberately does not rewrite it on delivery), and
    // (deviceId, startedAt) is already an index on this model.
    orderBy: [{ startedAt: 'asc' }, { id: 'asc' }],
    take: 3,
  });
    for (const sc of scanReqs) {
      // AG-001: run_scan is signed like every other action - no unsigned scan
      // exception. The old hardcoded 'ed25519:scan' placeholder and the
      // sha256:<16hex> short hash are both gone.
      const params = { full: true };
      try {
        const issued = await issueCommandEnvelope({
          persistence: 'delivery',
          taskId: String(sc.id),
          deviceId,
          tenantId: deviceTenantId,
          action: 'run_scan',
          // AG-002: explicit signed field. A scan is always issued as real work;
          // the value is stated rather than inherited so the dry-run invariant is
          // visible at every producer.
          dryRun: false,
          params,
        });
        commands.push(issued.envelope);
      } catch { /* unissuable scan row stays queued for the next beat */ }
      // Do NOT rewrite startedAt here (field-test round 3): overwriting it at
      // delivery destroyed the request timestamp and made started/finished
      // identical. The row keeps its request time; delivery is audited instead.
      const reArm = sc.status === 'running';
      if (!reArm) await prisma.scan.update({ where: { id: sc.id }, data: { status: 'running' } });
      await appendAuditSafe({ action: 'scan.delivered', targetType: 'scan', targetId: sc.id, afterJson: { deviceId, requestedAt: sc.startedAt, reArm } });
      scanMarked = true;
    }
    // Posture workflow commands (Scan pattern): on-demand audit requests +
    // approved posture remediations. Deliberately NOT RemediationTasks -
    // posture is its own lifecycle (posture module owns it).
    try {
      const pm = await import('../posture/routes.js');
      const auditReqs = await pm.collectPostureCommands(deviceId);
      commands.push(...auditReqs.commands);
      const remCmds = await pm.collectPostureRemediationCommands(deviceId);
      commands.push(...remCmds.commands);
    } catch {}
    return {
      commands,
      scanMarked,
      unissuable,
      // AG-022: bounded to the delivery window, and returned even when a lease
      // is held for a row that was never examined (the cap case) so that "no
      // commands because nothing to do" and "no commands because four
      // executions are unresolved" are different answers.
      suppressed,
      // Reaching the cap with the window still unfilled means rows beyond it exist and were NOT
      // looked at. That is a fact about the queue, so it is returned rather than left to be
      // inferred: a caller that sees `unissuableTruncated` knows an empty command list is bounded
      // by the scan and not by the work available.
      unissuableTruncated: candidates.length >= COMMAND_SCAN_CAP && commands.length < COMMAND_DELIVERY_WINDOW,
    };
}

inventoryRouter.post('/:id/heartbeat', asyncHandler(async (req, res) => {
  // Socket-drop hook: the long-poll heartbeat keeps a TCP connection open up
  // to 25s. If it closes BEFORE the server responds, the agent crashed or
  // lost connectivity — flip to offline instantly (sub-second), no waiting
  // for the 90s silence window. `closed` is only set on abnormal termination.
  let closed = false;
  const onClose = () => { closed = true; markOfflineNow(req.params.id); };
  req.on('close', onClose);
    try {
      // P1 Task 8: a heartbeat is a write (lastSeen, posture facts, disk, agent
      // version) so it uses the fail-closed boundary. The memory arm answered
      // 200 with a `commands: []` collected from the in-memory store, so a
      // database outage read as "this host has nothing to do" rather than "this
      // platform cannot tell you what to do".
      const result = await withDbWrite(async () => {
      const dev: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: true } });
      if (!dev) return null;
      // P2: liveness only for KNOWN devices (registry is capped + swept, and
      // unknown ids must not populate it) — the old top-of-handler markAlive
      // ran before this existence check.
      markAlive(req.params.id);
    // Posture tool facts (heartbeat): the agent reports which auditor build
    // it last ran (postureTool/postureToolVersion) plus when
    // (postureLastAuditAt). Tool/version persist on every report; postureAt
    // only advances on a valid recent timestamp NEWER than the stored value
    // - heartbeat must never regress the ingest-stamped postureAt.
    let posturePatch: Record<string, unknown> = {};
    try {
      const pTool = String((req.body as any)?.postureTool || '').trim().slice(0, 64);
      const pToolVer = String((req.body as any)?.postureToolVersion || '').trim().slice(0, 64);
      const patch: Record<string, unknown> = {};
      if (pTool) patch.postureTool = pTool;
      if (pToolVer) patch.postureToolVersion = pToolVer;
      const rawAuditAt = (req.body as any)?.postureLastAuditAt;
      if (typeof rawAuditAt === 'string' && rawAuditAt.trim()) {
        const t = Date.parse(rawAuditAt.trim());
        const nowMs = Date.now();
        if (Number.isFinite(t) && t <= nowMs + 5 * 60 * 1000 && nowMs - t <= 48 * 3600 * 1000) {
          const stored = dev.postureAt ? new Date(dev.postureAt).getTime() : NaN;
          if (!Number.isFinite(stored) || t > stored) patch.postureAt = new Date(t);
        }
      }
      posturePatch = patch;
    } catch {}
    await prisma.device.update({ where: { id: req.params.id }, data: { lastSeen: new Date(), ...posturePatch } });
    // Agent version tracking: the agent stamps its build version (ldflags or
    // sha-derived) into the heartbeat; the DB keeps it current so the fleet
    // list reflects self-updates instead of the enroll-time default forever.
    const reportedVersion = String(req.body?.agentVersion || req.headers['x-vmr-agent-version'] || '').trim().slice(0, 32);
    // Disk telemetry (field-test round 3): agent reports free MB of its
    // system volume; server stamps the arrival time (trust boundary) and the
    // schedule precheck prefers this over the optimistic default. Written with
    // the same stringified-JSON convention as managersJson.
    let diskJsonPatch: Record<string, unknown> = {};
    const diskMb = Number((req.body as any)?.disk?.freeMb ?? (req.body as any)?.diskFreeMb);
    if (Number.isFinite(diskMb) && diskMb >= 0) {
      diskJsonPatch = { diskJson: (isSqliteUrl() ? JSON.stringify({ freeMb: Math.round(diskMb), at: new Date().toISOString() }) : { freeMb: Math.round(diskMb), at: new Date().toISOString() }) as any };
    }
    if (dev.agent) {
      await prisma.agent.update({
        where: { id: dev.agent.id },
        // Sweep racing the response can have flipped status to offline while
        // the request ran; always restore active — the beat IS liveness proof.
        data: { lastHeartbeat: new Date(), status: 'active', ...diskJsonPatch, ...(reportedVersion && reportedVersion !== dev.agent.version ? { version: reportedVersion } : {}) },
      });
    } else {
      // Heartbeat from a device with no Agent row (e.g. created via dashboard) — upsert one
      // so online/offline (computed from Agent.lastHeartbeat) reflects reality.
      await prisma.agent.create({ data: { deviceId: dev.id, version: reportedVersion || '0.1.0', status: 'active', ipAddress: req.ip || null } });
    }
    // Provision-failure alerting (v1): the agent reports each manager-provision
    // outcome in `provision: {kind, ok, error?}`. Keep a per-device+kind
    // consecutive-failure streak on Agent; fire manager.provision_failed once
    // at the threshold, manager.provision_recovered on the next success.
    // Malformed blocks are ignored (heartbeat stays 200). DB path only.
    try {
      const prov = parseProvisionBlock((req.body as any)?.provision);
      if (prov) {
        // dev.agent is current for streak fields (the beat update above only
        // touches lastHeartbeat/status/version); re-fetch only for dashboard-
        // created devices whose Agent row was just upserted.
        const fresh: any = dev.agent ?? await prisma.agent.findUnique({ where: { deviceId: req.params.id } });
        if (fresh) {
          const prev = { count: fresh.provisionFailCount || 0, kind: fresh.lastProvisionFailKind || null };
          const next = evaluateProvisionStreak(prev, prov);
          if (next.count !== prev.count || (next.kind || null) !== (prev.kind || null)) {
            await prisma.agent.update({ where: { id: fresh.id }, data: {
              provisionFailCount: next.count,
              lastProvisionFailKind: next.count > 0 ? next.kind : null,
              lastProvisionFailureAt: next.count > 0 ? new Date() : null,
            } });
          }
          const base = { deviceId: dev.id, hostname: dev.hostname, kind: next.kind || prov.kind, consecutiveFailures: next.count, at: new Date().toISOString() };
          if (next.fireFailed) {
            const payload = { ...base, lastError: prov.error };
            try { const m: any = await import('../audit/routes.js'); if (m.appendAudit) await m.appendAudit({ action: 'manager.provision_failed', targetType: 'device', targetId: dev.id, afterJson: payload }); } catch {}
            try { const d: any = await import('../integration/dispatcher.js'); if (d.dispatch) await d.dispatch('manager.provision_failed', payload); } catch {}
          } else if (next.fireRecovered) {
            try { const m: any = await import('../audit/routes.js'); if (m.appendAudit) await m.appendAudit({ action: 'manager.provision_recovered', targetType: 'device', targetId: dev.id, afterJson: base }); } catch {}
            try { const d: any = await import('../integration/dispatcher.js'); if (d.dispatch) await d.dispatch('manager.provision_recovered', base); } catch {}
          }
        }
      }
    } catch (e) { console.warn('[inventory] provision streak update failed', String((e as any)?.message || e).slice(0, 150)); }
    let { commands, unissuable, unissuableTruncated, suppressed } = await collectCommands(req.params.id);
    // Agent self-update: if the agent reports a binary sha256 that differs
    // from the dist artifact for its OS/arch, push a signed self_update
    // command (cooldown-guarded). Runs inside the DB path only.
    const reportedSha = String(req.body?.agentSha256 || '').trim() || null;
    const su = await maybeSelfUpdateCommand(dev, reportedSha);
    const suCmd = su.command;
    if (suCmd) {
      commands = [...commands, suCmd];
    }
    // Long-poll: agent passes ?wait=<ms> - hold until a command is pushed (sub-second dispatch) or timeout
    const waitMs = parseInt(req.query.wait as string, 10) || 0;
    if (waitMs > 0 && commands.length === 0) {
      const pushed = await waitForCommands(req.params.id, Math.min(waitMs, 25000));
      if (pushed) commands = pushed;
      // Re-check once after the timeout. The skips are re-collected rather than kept from the first
      // call, because this is a SECOND look at the queue and the second look is the one the
      // response describes - carrying the first call's skips would report a queue state that has
      // already been re-examined.
      else ({ commands, unissuable, unissuableTruncated, suppressed } = await collectCommands(req.params.id));
    }
    // The skips travel WITH the response, not just into the server log. A heartbeat that delivers
    // nothing because nothing could be signed and one that delivers nothing because there was no
    // work are the same 200 with the same empty `commands` array; this field is what tells them
    // apart, from the wire rather than from whoever happens to be reading the log. The agent
    // ignores unknown response fields, so adding it costs the fleet nothing.
    //
    // AG-022: `suppressed` is the third member of that family - the rows the
    // platform is deliberately NOT re-issuing because a durable attempt for them
    // is still open. It is the same 200 and the same empty `commands` array, and
    // it is the state an operator most needs to be able to see.
    return { status: 'ok', commands, serverTime: new Date().toISOString(), source: 'db', longPoll: waitMs > 0, serverUrls: lanServerUrls(), serverPublicKey: serverPublicKeyB64(), unissuable, unissuableTruncated, suppressed, selfUpdate: su.status };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL).
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === req.params.id);
    if (!dev) return null;
    markAlive(req.params.id); // fallback known-device contact = liveness proof
    dev.lastSeen = new Date().toISOString();
    try {
      const pTool = String((req.body as any)?.postureTool || '').trim().slice(0, 64);
      const pToolVer = String((req.body as any)?.postureToolVersion || '').trim().slice(0, 64);
      if (pTool) (dev as any).postureTool = pTool;
      if (pToolVer) (dev as any).postureToolVersion = pToolVer;
      const rawAuditAt = (req.body as any)?.postureLastAuditAt;
      if (typeof rawAuditAt === 'string' && rawAuditAt.trim()) {
        const t = Date.parse(rawAuditAt.trim());
        const nowMs = Date.now();
        if (Number.isFinite(t) && t <= nowMs + 5 * 60 * 1000 && nowMs - t <= 48 * 3600 * 1000) {
          const stored = (dev as any).postureAt ? new Date((dev as any).postureAt).getTime() : NaN;
          if (!Number.isFinite(stored) || t > stored) (dev as any).postureAt = new Date(t).toISOString();
        }
      }
    } catch {}
    const commands: any[] = [];
    // DB-unavailable fallback: AG-001 removed the legacy
    // `{id, action, params, payloadHash, signature}` command shape entirely -
    // the agent's decoder now rejects anything that is not a canonical signed
    // CommandEnvelopeV1. Emitting that shape here would hand the agent a command
    // it is built to refuse, so the fallback ships NO commands at all: a
    // degraded database must not become a way to deliver unsigned work. The
    // task simply stays `dispatched` and is re-signed on the next healthy
    // heartbeat, which is the only path that can produce a real envelope.
    try {
      const remMod: any = await import('../remediation/routes.js');
      const tasks: any[] = (remMod as any).memoryTasks || [];
      const pending = tasks.filter((t: any) => t.deviceId === req.params.id && t.status === 'dispatched').slice(0, 5);
      if (pending.length > 0) {
        warn('agent heartbeat DB-unavailable command withholding', new Error(`${pending.length} dispatched task(s) withheld until a signed envelope can be issued`), 200);
      }
    } catch {}
    return { status: 'ok', commands, serverTime: new Date().toISOString(), source: 'fallback', serverUrls: lanServerUrls(), serverPublicKey: serverPublicKeyB64() };
  });
  req.removeListener('close', onClose);
  if (!result) return res.status(404).json({ error: 'Device not found' });
  // Normal completion: if the socket dropped mid-handler the offline hook
  // already fired; do not let the final write resurrect a dead connection.
  if (closed) return;
  res.json(result);
  } catch (e: any) {
    req.removeListener('close', onClose);
    throw e;
  }
}));

const createDeviceSchema = z.object({
  hostname: z.string().optional(),
  os: z.string().optional(),
  osVersion: z.string().optional(),
  arch: z.string().optional(),
  criticality: z.number().min(1).max(4).optional(),
  group: z.string().optional(),
  ipAddress: z.string().optional(),
  // P1 Task 6: an explicit target tenant is an AUTHORIZED SUPERADMIN decision
  // only. It is read from the body (not a query/header) so the create request
  // states the identity it is creating the device in, and a non-platform caller
  // naming another tenant is refused rather than silently overridden.
  tenantId: z.string().min(1).max(128).optional(),
});

/**
 * The one target-tenant decision for POST /devices (P1 Task 6).
 *
 * Returns either the tenant id the new device must carry, or a refusal to
 * answer. The rule is deliberately narrow:
 *
 *  - An unresolvable caller scope is UNRESOLVED, and unresolved never means
 *    "put it in the default tenant". Before this, the route hardcoded
 *    `findFirst({name:'default'})` with a `'t_default'` fallback, so a tenant-B
 *    operator creating a host produced a device row invisible to B and visible
 *    to default-tenant operators.
 *  - Naming a target tenant requires an explicit PLATFORM scope (SuperAdmin via
 *    allowPlatform), never merely "not unresolved" - a TenantAdmin must not be
 *    able to place a host in another tenant by putting an id in the body.
 *  - The named tenant must resolve. An unknown id is 404, not a silent default.
 */
type CreateDeviceTenantDecision =
  | { kind: 'ok'; tenantId: string }
  | { kind: 'refused'; status: number; body: any; scope?: any };

async function resolveCreateDeviceTenant(
  req: any,
  requested: string | undefined,
): Promise<CreateDeviceTenantDecision> {
  const named = String(requested || '').trim();
  // Demo mode: with no DATABASE_URL there is no tenant table at all (see
  // withDbWrite), so there is no identity to resolve and none to name. The
  // fallback store keeps its historical literal stamp; a named target is
  // refused rather than silently ignored, because ignoring it would let a
  // caller believe a host landed somewhere it did not.
  if (!process.env.DATABASE_URL) {
    if (named) return { kind: 'refused', status: 400, body: { error: 'tenantId cannot be honoured with no configured database (demo mode)', code: 'VALIDATION' } };
    return { kind: 'ok', tenantId: 't_default' };
  }
  const { resolveTenantScope } = await import('../../lib/tenant.js');
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') {
    return { kind: 'refused', status: 503, body: null, scope };
  }
  if (!named) {
    if (scope.kind !== 'tenant') {
      // A platform-scoped SuperAdmin with no target named has no honest answer:
      // the default tenant is not "the" tenant. 400 says exactly that.
      return {
        kind: 'refused',
        status: 400,
        body: { error: 'tenantId is required when the request has no resolvable tenant of its own', code: 'VALIDATION' },
      };
    }
    return { kind: 'ok', tenantId: scope.tenantId };
  }
  if (scope.kind !== 'platform') {
    return {
      kind: 'refused',
      status: 403,
      body: { error: 'Only a SuperAdmin platform request may create a device in a named tenant', code: 'FORBIDDEN' },
    };
  }
  const target: any = await prisma.tenant.findFirst({ where: { OR: [{ id: named }, { name: named }] }, select: { id: true } });
  if (!target) return { kind: 'refused', status: 404, body: { error: 'Target tenant not found', code: 'NOT_FOUND' } };
  return { kind: 'ok', tenantId: String(target.id) };
}

inventoryRouter.post('/', asyncHandler(async (req, res) => {
  const parsed = createDeviceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  // P1 Task 6: the caller's scope is resolved BEFORE any write, and a
  // non-platform caller with an unresolved scope is refused instead of having
  // its host filed under the platform default tenant.
  const target = await resolveCreateDeviceTenant(req, parsed.data.tenantId);
  if (target.kind === 'refused') {
    if (target.body) return res.status(target.status).json(target.body);
    const { unresolvedScopeResponse } = await import('../../lib/tenant.js');
    return unresolvedScopeResponse((target as any).scope, res);
  }
  const tenantId = target.tenantId;
  const deviceData = {
    tenantId,
    hostname: parsed.data.hostname || `host-${Math.random().toString(36).slice(2,6)}`,
    os: parsed.data.os || 'Windows',
    osVersion: parsed.data.osVersion || '10.0',
    arch: parsed.data.arch || 'x64',
    criticality: parsed.data.criticality || 2,
    group: parsed.data.group || 'default',
    // certFingerprint stays null until real X.509 enrollment (POST /auth/enroll).
    // A fabricated fingerprint would make the mTLS middleware permanently reject
    // agent heartbeats for this device (fail-closed check requires a matching header).
  };
  const data = await withDbWrite(async () => {
    // P1 Task 6: the device, its optional Agent row, and the `device.created`
    // audit are ONE transaction. Before, a failed audit left a host that existed
    // with no record of who put it in the fleet, and a partially-written device
    // (row committed, agent lost) looked enrolled-but-absent forever. An audit
    // failure now rolls the whole identity back instead of half-committing it.
    return prisma.$transaction(async (tx: any) => {
      const dev = await tx.device.create({ data: deviceData });
      const hostId = deriveHostId(dev.hostname, dev.id);
      await tx.device.update({ where: { id: dev.id }, data: { hostId } });
      dev.hostId = hostId;
      if (parsed.data.ipAddress) {
        await tx.agent.create({ data: { deviceId: dev.id, version: '0.1.0', status: 'active', ipAddress: parsed.data.ipAddress } });
      }
      const { appendAuditDurable } = await import('../audit/routes.js');
      await appendAuditDurable(tx, {
        action: 'device.created',
        targetType: 'device',
        targetId: dev.id,
        // Convention shared with device.enrolled: no tenantId, so the chain row
        // is stamped like every other writer; the REAL device tenant is carried
        // as forensics in afterJson and on the device row itself.
        afterJson: {
          hostname: dev.hostname, hostId, os: dev.os, osVersion: dev.osVersion, arch: dev.arch,
          criticality: dev.criticality, group: dev.group, deviceTenant: tenantId,
          ...(parsed.data.ipAddress ? { ipAddress: parsed.data.ipAddress } : {}),
          via: 'api', credential: 'jwt',
        },
      });
      return { device: dev, source: 'db' };
    }, { timeout: 15000 });
  }, async () => {
    const id = 'dev_' + Math.random().toString(36).slice(2, 8);
    // Fallback store picks only known fields - never ...req.body
    const dev: any = {
      id,
      // The DB-unavailable fallback must attribute the host to the SAME tenant
      // the database path would have. Hardcoding 't_default' here is the same
      // mis-attribution the primary path just fixed, in the degraded branch.
      tenantId,
      lastSeen: new Date().toISOString(),
      hostname: parsed.data.hostname || `host-${id.slice(4, 8)}`,
      hostId: deriveHostId(parsed.data.hostname || `host-${id.slice(4, 8)}`, id),
      os: parsed.data.os || 'Windows',
      osVersion: parsed.data.osVersion || '10.0',
      arch: parsed.data.arch || 'x64',
      criticality: parsed.data.criticality || 2,
      group: parsed.data.group || 'default',
    };
    if (parsed.data.ipAddress) dev.ipAddress = parsed.data.ipAddress;
    devices.push(dev);
    // Cap the fallback store (oldest dropped) - bounded memory during DB outage
    capArray(devices);
    await auditDevice('device.created', dev.id, { ...dev, deviceTenant: tenantId });
    return { device: dev, source: 'fallback' };
  });
  res.status(201).json(data);
}));

// PUT /devices/:id — rename/group/criticality update (zod-validated, audited via device.updated).
const updateDeviceSchema = z.object({
  hostname: z.string().min(1).max(256).optional(),
  os: z.string().min(1).max(128).optional(),
  osVersion: z.string().min(1).max(128).optional(),
  arch: z.string().min(1).max(32).optional(),
  group: z.string().min(1).max(128).optional(),
  criticality: z.number().int().min(1).max(4).optional(),
}).strict();

inventoryRouter.put('/:id', asyncHandler(async (req, res) => {
  const parsed = updateDeviceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  if (Object.keys(parsed.data).length === 0) return res.status(400).json({ error: 'no updatable fields provided (hostname, os, osVersion, arch, group, criticality)' });
  const result = await withDurableWrite<any>(async (tx: any) => {
    const dev: any = await tx.device.findUnique({ where: { id: req.params.id } });
    if (!dev) return null;
    {
      const { currentTenantId } = await import('../../lib/tenant.js');
      const tid = await currentTenantId(req);
      if (tid && String(dev.tenantId) !== String(tid)) return null; // tenant guard (TN2)
    }
    const before = { hostname: dev.hostname, os: dev.os, osVersion: dev.osVersion, arch: dev.arch, group: dev.group, criticality: dev.criticality };
    const updated = await tx.device.update({ where: { id: req.params.id }, data: { ...parsed.data, lastSeen: new Date() } });
    return { device: updated, source: 'db', before, after: parsed.data };
  }, (_tx: any, value: any) => {
    // P1 Task 8: the rename/regroup and its `device.updated` event are one
    // transaction. A device that exists under a new identity with no record of
    // who renamed it is the same unbacked claim the POST /devices path was fixed
    // for in Task 6.
    if (!value?.device) return null;
    return { action: 'device.updated', targetType: 'device', targetId: value.device.id, beforeJson: value.before, afterJson: value.after };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL).
    await ensureFallbackSeeded();
    const dev = devices.find((d: any) => d.id === req.params.id);
    if (!dev) return null;
    const before = { hostname: dev.hostname, os: dev.os, osVersion: dev.osVersion, arch: dev.arch, group: dev.group, criticality: dev.criticality };
    Object.assign(dev, parsed.data, { lastSeen: new Date().toISOString() });
    await auditDevice('device.updated', dev.id, { before, after: parsed.data });
    return { device: dev, source: 'memory' };
  }, { op: 'inventory:update-device' });
  if (!result) return res.status(404).json({ error: 'Device not found' });
  res.json(result);
}));

// Online = real-time liveness (fresh beat within 90s; DB lastHeartbeat
// fallback when the registry is cold). Same threshold as GET /devices.
function isAgentOnline(lastHeartbeat: any): boolean {
  const t = lastHeartbeat ? new Date(lastHeartbeat).getTime() : NaN;
  return Number.isFinite(t) && Date.now() - t < OFFLINE_AFTER_MS;
}

// Heartbeat check by id — used by the auto-remediation trigger when the
// surrounding query did not include the agent relation.
async function isAgentOnlineById(deviceId: string): Promise<boolean> {
  try {
    const a = await prisma.agent.findUnique({ where: { deviceId }, select: { lastHeartbeat: true } });
    return isAgentOnline(a?.lastHeartbeat);
  } catch {
    return false; // if we cannot see the agent, treat as not online (fail-closed)
  }
}

async function auditDevice(action: string, targetId: string, afterJson?: any) {
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action, targetType: 'device', targetId, afterJson });
  } catch {}
}

// DELETE /devices/:id — remove a device.
// - Agent ONLINE (heartbeat < 5 min): dispatches a signed `uninstall_agent` command
//   (instant via long-poll push + persisted as a dispatched task). The device row is
//   removed when the agent reports uninstall success (see POST /remediations/:id/result).
//   Returns 202 { status: 'uninstall_pending' }.
// - Agent OFFLINE or never enrolled: deletes the device immediately — Prisma cascade
//   removes agent/software/findings/scans/tasks. Returns 200 { status: 'deleted' }.
// - ?force=true: delete immediately even when the agent looks online (dead agent that
//   never confirms; a returning agent re-enrolls as a new device).
// Auth: main.ts write-chain (JWT + SuperAdmin/Analyst/Operator).
inventoryRouter.delete('/:id', asyncHandler(async (req, res) => {
  const deviceId = req.params.id;
  const force = req.query.force === 'true';
  const actor = (req as any).user?.email || (req as any).user?.sub || 'operator';
  // withDbWrite throws (never falls back). This local catch maps that throw to a
  // typed response; the async boundary registered below is the backstop for
  // anything a future edit leaves uncaught here.
  let data: { http: number; body: any } | null;
  try {
    data = await withDbWrite(async (): Promise<{ http: number; body: any } | null> => {
    const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, include: { agent: true } });
    if (!dev) return null;
    {
      const { currentTenantId } = await import('../../lib/tenant.js');
      const tid = await currentTenantId(req);
      if (tid && String(dev.tenantId) !== String(tid)) return { http: 404, body: { error: 'Device not found', code: 'NOT_FOUND' } }; // tenant guard (TN2)
    }
    const findingsRemoved = await prisma.finding.count({ where: { deviceId } });
    const online = isAgentOnline(dev.agent?.lastHeartbeat);
    if (!force && online) {
      // AG-001: the uninstall command goes out through the ONE canonical
      // producer (issueCommandEnvelope -> command-store), exactly like every
      // other command. The removed legacy shape `{id, action, params,
      // payloadHash, signature}` with a 16-hex short hash is REFUSED by the Go
      // agent's decoder ("unsupported field \"id\""), so emitting it made the
      // whole feature dead: the route answered 202 uninstall_pending, the
      // agent silently dropped the command, and no device was ever removed.
      //
      // `persistence: 'task-attempt'` is what makes the removal REACHABLE: it
      // reserves a single-use nonce, records a ready attempt row, and CASes
      // the task to `dispatched`. Without that recorded nonce the device's
      // result is refused by acceptCommandResult (COMMAND_RESULT_UNKNOWN_NONCE)
      // and the deviceProven-gated cascade in the result route can never run.
      const params = { reason: `device ${dev.hostname} deleted by ${actor}` };
      const task: any = await prisma.remediationTask.create({
        data: {
          tenantId: dev.tenantId,
          deviceId,
          action: 'uninstall_agent',
          paramsJson: (isSqliteUrl() ? JSON.stringify(params) : params) as any,
          // Every writer stamps the index columns (AGENTS.md round-6). This one
          // did not, which the file-level tripwire could not see because
          // `taskIndexFields` appears elsewhere in this file. For today's params
          // — a `reason` string, no cve and no pkg — the derived values are both
          // null, so this spread changes no row; it makes the invariant hold, so
          // a future edit that puts a CVE in these params cannot skip the stamp.
          ...taskIndexFields(params),
          // Provisionally populated; the canonical envelope's own hash/signature
          // overwrite both below. They are required NOT NULL by the row.
          payloadHash: 'pending',
          signature: 'pending',
          status: 'pending_approval',
        } as any,
      });
      let issued: Awaited<ReturnType<typeof issueCommandEnvelope>>;
      try {
        issued = await issueCommandEnvelope({
          persistence: 'task-attempt',
          taskId: String(task.id),
          deviceId,
          tenantId: dev.tenantId ? String(dev.tenantId) : null,
          action: 'uninstall_agent',
          dryRun: false,
          params,
          artifacts: [],
        });
      } catch (e: any) {
        // No envelope, no promise: never leave a task claiming to be dispatched
        // that no agent can ever be handed. Roll the row back and say so.
        try { await prisma.remediationTask.delete({ where: { id: task.id } }); } catch {}
        await auditDevice('device.uninstall_dispatch_failed', deviceId, { hostname: dev.hostname, taskId: task.id, actor, error: String((e as any)?.message || e).slice(0, 200) });
        return { http: 503, body: { error: 'Could not issue a signed uninstall command; the device was NOT removed - retry the request', code: 'UNINSTALL_DISPATCH_FAILED', deviceId } };
      }
      // Stamp the real canonical hash/signature onto the row the audit trail,
      // the console, and the result route read.
      await prisma.remediationTask.update({
        where: { id: task.id },
        data: { payloadHash: issued.envelope.payloadHash, signature: issued.envelope.signature } as any,
      });
      pushCommands(deviceId, [issued.envelope]);
      await auditDevice('device.uninstall_dispatched', deviceId, { hostname: dev.hostname, taskId: task.id, actor, findingsPending: findingsRemoved });
      return { http: 202, body: { status: 'uninstall_pending', deviceId, hostname: dev.hostname, taskId: task.id, findingsPending: findingsRemoved, source: 'db' } };
    }
    await prisma.device.delete({ where: { id: deviceId } }); // cascades agent/software/findings/scans/tasks
    // Revoke the device certificate so a returning agent with the old identity
    // cannot re-authenticate (fingerprint + serial land on the CRL).
    // A revocation that cannot be durably written is a revocation that did not
    // happen: the row is already gone, so a returning agent holding the old
    // certificate would keep authenticating for the CRL_TTL window. Report it
    // instead of swallowing it - the delete itself still stands, and the
    // operator is told the certificate is still live.
    const revocationErrors: string[] = [];
    for (const serial of [dev.certFingerprint, dev.agent?.certSerial].filter((s): s is string => !!s)) {
      try { revokeDeviceCert(serial); } catch (e: any) { revocationErrors.push(String((e as any)?.message || e).slice(0, 120)); }
    }
    await auditDevice('device.deleted', deviceId, { hostname: dev.hostname, actor, forced: force, wasOnline: online, findingsRemoved, revocationErrors });
    if (revocationErrors.length > 0) {
      return {
        http: 200,
        body: {
          status: 'deleted', deviceId, hostname: dev.hostname, forced: force, findingsRemoved, source: 'db',
          // The row is gone, but the certificate was NOT durably revoked: an
          // agent presenting it must be treated as compromised.
          certificateRevoked: false,
          revocationError: 'the device certificate revocation could not be written durably; treat that certificate as still valid until the CRL is repaired',
        },
      };
    }
    return { http: 200, body: { status: 'deleted', deviceId, hostname: dev.hostname, forced: force, findingsRemoved, source: 'db', certificateRevoked: true } };
  }, async (): Promise<{ http: number; body: any } | null> => {
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === deviceId);
    if (!dev) return null;
    const online = isAgentOnline(dev.lastHeartbeat);
    if (!force && online) {
      try {
        const remMod: any = await import('../remediation/routes.js');
        (remMod.remediationRouter as any).memoryTasks = (remMod.remediationRouter as any).memoryTasks || [];
        const params = { reason: `device ${dev.hostname} deleted by ${actor}` };
        // AG-001: the fallback cannot record a command-store attempt (the store
        // is the database), but it CAN still mint a genuinely signed canonical
        // envelope - the legacy `{id, ...}` short-hash shape it used to push is
        // refused outright by the agent's decoder, so a degraded database used
        // to turn an operator's delete into a silently dropped command. A real
        // envelope at least reaches the agent.
        //
        // What the fallback CANNOT do is prove the device's answer: without the
        // recorded nonce row `acceptCommandResult` refuses the result
        // (COMMAND_RESULT_UNKNOWN_NONCE) and the deviceProven-gated cascade is
        // unreachable, so the row is removed on the next healthy pass or an
        // explicit force delete, never on an unproven claim. The response says
        // exactly that instead of implying a verified removal is in flight.
        const envelope = signCommandEnvelope({
          version: 1 as const,
          taskId: 't_' + Math.random().toString(36).slice(2, 10),
          deviceId,
          tenantId: 't_default',
          action: 'uninstall_agent',
          params,
          dryRun: false,
          nonce: crypto.randomBytes(32).toString('base64url'),
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          artifacts: [],
        });
        const task = { id: envelope.taskId, tenantId: 't_default', deviceId, action: 'uninstall_agent', paramsJson: params, payloadHash: envelope.payloadHash, signature: envelope.signature, status: 'dispatched', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
        (remMod.remediationRouter as any).memoryTasks.push(task);
        // Cap the shared fallback store (oldest dropped) — bounded memory during DB outage
        capArray((remMod.remediationRouter as any).memoryTasks);
        pushCommands(deviceId, [envelope]);
        await auditDevice('device.uninstall_dispatched', deviceId, { hostname: dev.hostname, taskId: task.id, actor, verifiedRemoval: false, reason: 'database-unavailable' });
        return { http: 202, body: { status: 'uninstall_pending', deviceId, hostname: dev.hostname, taskId: task.id, source: 'fallback', removalProof: 'unavailable-while-database-is-down' } };
      } catch {}
    }
    const r = await deleteFallbackDevice(deviceId);
    if (!r.deleted) return null;
    await auditDevice('device.deleted', deviceId, { hostname: dev.hostname, actor, forced: force });
    return { http: 200, body: { status: 'deleted', deviceId, hostname: dev.hostname, forced: force, source: 'fallback' } };
    });
  } catch (e: any) {
    // withDbWrite's only throw is DB_UNAVAILABLE (transient outage): 503 so
    // callers retry. Anything unexpected is 500. Nothing escapes as an
    // unhandled rejection and nothing falls back to a memory-store 404.
    if (e?.code === 'DB_UNAVAILABLE') return res.status(503).json({ error: String(e?.message || 'Database temporarily unavailable - retry the request'), code: 'DB_UNAVAILABLE' });
    return res.status(500).json({ error: 'Internal error', code: 'INTERNAL' });
  }
  if (!data) return res.status(404).json({ error: 'Device not found' });
  res.status(data.http).json(data.body);
}));
