// Inventory-driven finding reopen and automatic resolution. Extracted from
// ingest.ts; the CAS predicates, chunk transaction boundary and evidence
// handoff are unchanged.
import { isSqliteUrl, withDurableWrite } from '../../lib/db.js';
import { warn } from '../../lib/errors.js';
import { findingIndexFields } from '../../lib/finding-index.js';
import { findingRiskFor, nextSlaDue } from '../../lib/finding-risk.js';
import { prisma } from '../../lib/prisma.js';
import { storeEvidence } from '../report/evidence.js';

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
export const FINDING_AUTO_RESOLVE_STATUSES: readonly string[] = ['open', 'triaged', 'remediation_approved', 'in_progress', 'failed', 'mitigated'];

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
export async function reopenFindingDurable(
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

export type AutomaticResolution = {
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
export async function resolveFindingChunkDurable(items: AutomaticResolution[]): Promise<AutomaticResolution[]> {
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
    const { riskScore: risk, slaDue: computedDue } = findingRiskFor(vuln, device);
    const slaDue = nextSlaDue(existing.slaDue, computedDue);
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
