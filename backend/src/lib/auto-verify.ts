/**
 * Shared remediation verification core + auto-verify hook.
 *
 * verifyTaskForDevice(driver): the semantic check from POST /:id/verify,
 * callable from the ingest path so a success task can be verified the moment
 * fresh inventory arrives (toggle: platformSetting auto_verify_remediation).
 */
import { prisma, isDbAvailable } from './prisma.js';
import { isSqliteUrl } from './db.js';
import { isVersionLess, compareVersions } from './version.js';

function parseJsonField(v: any): any {
  if (v == null) return null;
  if (typeof v === 'object') return v;
  if (typeof v === 'string') { try { return JSON.parse(v); } catch { return null; } }
  return null;
}

export interface VerifyOutcome {
  verified: boolean;
  method: string;
  evidence: Record<string, any>;
  findingStatus?: string;
}

/**
 * Exact-name software lookup shared by manual Verify and auto-verify.
 * Case-insensitive equality first; same-family prefixes (pkg-, pkg:) next.
 * A package that merely *contains* the string (lxqt-sudo vs sudo, sudoku)
 * must never satisfy a fix for another package.
 */
export async function pickSoftwareRow(deviceId: string, pkgName: string): Promise<any | null> {
  const want = String(pkgName || '').trim();
  if (!want) return null;
  const lower = want.toLowerCase();
  const rows: any[] = await prisma.software.findMany({ where: { deviceId } });
  return rows.find((r: any) => String(r?.name || '').toLowerCase() === lower)
    || rows.find((r: any) => {
      const n = String(r?.name || '').toLowerCase();
      return n.startsWith(lower + '-') || n.startsWith(lower + ':');
    }) || null;
}

/**
 * Semantic verification of a success task against CURRENT software inventory.
 * Exact-name-first matching: `contains` previously matched lxqt-sudo when
 * verifying sudo and produced false "not fixed" verdicts.
 */
export async function verifyTaskSemantics(task: any): Promise<VerifyOutcome> {
  const evidence: Record<string, any> = { checkedAt: new Date().toISOString(), taskId: task.id, method: 're-correlation' };
  let verified = false;
  if (!(await isDbAvailable())) return { verified, method: evidence.method, evidence };

  const finding: any = task.findingId
    ? await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } })
    : null;
  if (!finding) { evidence.method = 'no-finding'; return { verified, method: evidence.method, evidence }; }
  evidence.cve = finding.vulnerability?.cveId;

  const parsedParams = parseJsonField(task.paramsJson) || {};
  const targetVersion = parsedParams.targetVersion || finding.vulnerability?.fixedVersion;
  const pkgName: string = parsedParams.pkg || parsedParams.name || '';
  const evJson = parseJsonField(finding.evidenceJson) || {};
  const evName: string = evJson.software?.name || evJson.pkg || evJson.package || '';

  // Exact name match first; only fall back to contains when exact misses.
  let sw: any = null;
  const wanted = pkgName || evName;
  if (wanted) {
    sw = await pickSoftwareRow(task.deviceId, wanted);
  }
  const evidenceSoftwareName: string | null = evJson.software?.name || evJson.pkg || evJson.softwareName || null;

  if (!sw) {
    if (evidenceSoftwareName) {
      if (evidenceSoftwareName.toLowerCase() === wanted.toLowerCase() || !wanted) {
        verified = true;
      } else {
        const evSw = await pickSoftwareRow(task.deviceId, evidenceSoftwareName);
        verified = !evSw;
      }
    } else if (wanted) {
      verified = true;
    }
    evidence.method = 'software-removed';
    evidence.evidenceSoftwareName = evidenceSoftwareName;
    evidence.searchedPkg = wanted;
    evidence.softwareMissing = true;
  } else if (targetVersion && targetVersion !== 'latest') {
    verified = !isVersionLess(sw.version, targetVersion);
    evidence.installedVersion = sw.version;
    evidence.targetVersion = targetVersion;
    evidence.compare = compareVersions(sw.version, targetVersion);
    evidence.method = 'version-compare';
    evidence.semantic = true;
  } else {
    verified = task.resultJson?.preHash !== task.resultJson?.postHash;
    evidence.method = 'agent-attestation';
  }
  return { verified, method: evidence.method, evidence, findingStatus: verified ? 'verified_fixed' : finding.status };
}

/**
 * Auto-verify hook: called from inventory ingest AFTER the Software table is
 * updated. Verifies success tasks for this device against the fresh rows and,
 * on success, flips task -> verified and finding -> verified_fixed. Failure to
 * verify is silent here (task keeps success; operator can verify manually).
 */
export async function autoVerifySuccessTasks(deviceId: string): Promise<number> {
  if (!(await isDbAvailable())) return 0;
  let enabled = false;
  try {
    const s = await prisma.platformSetting.findUnique({ where: { key: 'auto_verify_remediation' } });
    enabled = s ? s.value !== 'false' : true; // default ON
  } catch { return 0; }
  if (!enabled) return 0;

  const tasks = await prisma.remediationTask.findMany({
    where: { deviceId, status: 'success', findingId: { not: null } },
    take: 25,
    orderBy: { updatedAt: 'desc' },
  });
  let count = 0;
  for (const t of tasks) {
    try {
      const outcome = await verifyTaskSemantics(t);
      if (!outcome.verified) continue;
      const parsed = parseJsonField(t.resultJson) || {};
      const merged = { ...parsed, verification: outcome.evidence, verified: true };
      await prisma.remediationTask.update({
        where: { id: t.id },
        data: { status: 'verified', resultJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any },
      });
      if (t.findingId) {
        await prisma.finding.updateMany({ where: { id: t.findingId, status: { not: 'verified_fixed' } }, data: { status: 'verified_fixed' } });
      }
      try {
        const a: any = await import('../modules/audit/routes.js');
        await a.appendAudit({ action: 'remediation.auto_verified', targetType: 'remediation', targetId: t.id, afterJson: { cve: outcome.evidence.cve, method: outcome.evidence.method } });
      } catch {}
      count++;
    } catch { /* never fail ingest over verification */ }
  }
  return count;
}
