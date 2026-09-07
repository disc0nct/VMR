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
  let findingStatus: string | undefined = undefined;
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

  // KB patch_install tasks MUST take the device-evidence path below â€” the
  // software-absence logic further down is what produced false "Verified"
  // states: the task pkg for an OS finding is the CVE id, no Software row
  // ever matches it, and "absence" then verified a patch that never landed.
  if ((task.action === 'patch_install' || task.action === 'wua_update') && parsedParams.kb) {
    const rj = parseJsonField(task.resultJson) || {};
    const exit = Number(rj.exitCode);
    const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
    const m = stdout.match(/kbPresent=(true|false)/i);
    const kbPresent = m ? m[1].toLowerCase() === 'true' : null;
    evidence.method = 'wusa-exit-code+kb-present';
    evidence.exitCode = exit;
    evidence.kb = String(parsedParams.kb);
    evidence.kbPresent = kbPresent;
    // Auto-verify is strict: no device probe evidence -> not verified. The
    // operator can still use POST /:id/verify (which has a documented
    // exit-code fallback for legacy agents).
    verified = kbPresent === true && (exit === 0 || exit === 3010);
    if (verified && exit === 3010) evidence.rebootRequired = true;
    // Finding flip coherence: only when the installed KB targets this CVE.
    // Without a match the finding keeps its current status (open here).
    if (verified) {
      try {
        const { lookupKbsCached } = await import('../modules/intel/kb-lookup.js');
        const kbl = await lookupKbsCached(finding.vulnerability.cveId);
        evidence.kbCveMatch = kbl.kbs.includes(String(parsedParams.kb));
      } catch { evidence.kbCveMatch = null; }
      if (evidence.kbCveMatch === true) findingStatus = 'verified_fixed';
      else findingStatus = finding.status;
    } else {
      findingStatus = finding.status;
    }
    return { verified, method: evidence.method, evidence, findingStatus };
  }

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
  return { verified, method: evidence.method, evidence, findingStatus: findingStatus ?? (verified ? 'verified_fixed' : finding.status) };
}

/**
 * Auto-verify hook: called from inventory ingest AFTER the Software table is
 * updated. Verifies success tasks for this device against the fresh rows and,
 * on success, flips task -> verified and finding -> verified_fixed.
 *
 * Verify-loop guard (Tier 2): when a success task repeatedly fails to
 * verify across scans, metadata in resultJson tracks the attempts — after
 * MAX_AUTO_VERIFY_ATTEMPTS the task is parked as `verify_failed` (audited,
 * surfaced to operators) instead of being re-checked on every scan forever.
 */
export const MAX_AUTO_VERIFY_ATTEMPTS = 2;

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
      const parsed = parseJsonField(t.resultJson) || {};
      // Loop guard: past the attempt cap, park the task for manual review.
      const attempts = Number(parsed.verificationAttempts || 0);
      if (attempts >= MAX_AUTO_VERIFY_ATTEMPTS) {
        const merged = { ...parsed, verifyInconclusive: true, parkedAt: new Date().toISOString() };
        await prisma.remediationTask.update({
          where: { id: t.id },
          data: { status: 'failed', resultJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any },
        });
        try {
          const a: any = await import('../modules/audit/routes.js');
          await a.appendAudit({ action: 'remediation.needs_attention', targetType: 'remediation', targetId: t.id, afterJson: { reason: 'verify_inconclusive', attempts, cve: parsed?.verification?.cve } });
        } catch {}
        continue;
      }
      const outcome = await verifyTaskSemantics(t);
      if (!outcome.verified) {
        // count the failed verification attempt on the task metadata
        const bumped = { ...parsed, verificationAttempts: attempts + 1, lastVerifyCheck: outcome.evidence };
        await prisma.remediationTask.update({
          where: { id: t.id },
          data: { resultJson: (isSqliteUrl() ? JSON.stringify(bumped) : bumped) as any },
        });
        continue;
      }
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
