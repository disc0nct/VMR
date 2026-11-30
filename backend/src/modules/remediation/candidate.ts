// F-18 stage 4: the candidate-availability dispatch gate, extracted from
// routes.ts with the public surface re-exported there. Behaviour unchanged.
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { parseJsonField } from '../../lib/db.js';
import {
  candidateTargetVersionFor,
  CANDIDATE_FACT_TTL_MS,
  hasAuthenticatedCandidateFact,
  pickSoftwareRow,
  candidateVerdict,
  type CandidateVerdict,
} from '../../lib/auto-verify.js';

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
