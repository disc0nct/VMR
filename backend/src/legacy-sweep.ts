import { prisma, isDbAvailable } from './lib/prisma.js';
import { isSqliteUrl } from './lib/db.js';

// Dialect-safe JSON write: RemediationTask.resultJson is String on sqlite but
// native Json on postgres — an unguarded JSON.stringify double-encodes on pg
// (stores a JSON string inside the Json column; readers then see a string).
const jsonFor = (v: any): any => (isSqliteUrl() ? JSON.stringify(v) : v) as any;

/**
 * Legacy queue hygiene (one-time sweep, runs at boot): pre-hardening fleets
 * carry remediation tasks that could never execute or were verified under
 * the old broken rules. Quarantine — never delete — so the audit trail
 * survives:
 *   1. scheduled/ pending_approval pkg_update-style tasks whose pkg/name is a
 *      vulnerability/detector id (^CVE- / ^EOL-) — the INVALID_PKG creation
 *      gate now refuses these, but rows created before the fix linger
 *      forever in `scheduled` (delivery only takes `dispatched`, so they are
 *      dead weight; live E2E found one on the Win7 box).
 *   2. `verified` patch/pkg tasks whose verification was absence-only or
 *      tool-missing (the false-Verified class: `method: software-removed` +
 *      `softwareMissing: true`, or command-not-found stdout) — the verify
 *      hardening blocks new ones but didn't rewrite history. Flipped to
 *      `verify_failed` with a quarantine note in resultJson.
 * Idempotent: re-running finds nothing. audited per task.
 */
export async function sweepLegacyTasks(): Promise<{ invalidPkgQuarantined: number; falseVerifiedFlipped: number }> {
  const out = { invalidPkgQuarantined: 0, falseVerifiedFlipped: 0 };
  if (!(await isDbAvailable())) return out;
  const INVALID_PKG_RE = /^(CVE-|EOL-)/i;

  // --- 1. Stuck invalid-pkg tasks (never deliverable) ---
  try {
    const stuck = await prisma.remediationTask.findMany({
      where: { status: { in: ['scheduled', 'pending_approval'] }, action: { in: ['pkg_update', 'software_remove', 'pip_update', 'npm_update', 'offline_pkg_install'] } },
      select: { id: true, paramsJson: true, status: true },
      take: 500,
    });
    for (const t of stuck) {
      let params: any = {};
      try { params = typeof t.paramsJson === 'string' ? JSON.parse(t.paramsJson) : (t.paramsJson || {}); } catch { continue; }
      const pkg = String(params.pkg || params.name || '');
      if (!pkg || !INVALID_PKG_RE.test(pkg.trim())) continue;
      const rj = { quarantined: true, quarantineReason: `legacy invalid pkg "${pkg}" — never deliverable (INVALID_PKG rule)`, sweptAt: new Date().toISOString() };
      await prisma.remediationTask.update({
        where: { id: t.id },
        data: { status: 'rejected', resultJson: jsonFor(rj) } as any,
      }).catch(() => {});
      out.invalidPkgQuarantined++;
      try {
        const { appendAudit } = await import('./modules/audit/routes.js');
        await appendAudit({ action: 'remediation.legacy_swept', targetType: 'remediation', targetId: t.id, afterJson: { class: 'invalid-pkg', pkg } });
      } catch {}
    }
  } catch { /* sweep must never block boot */ }

  // --- 2. False-verified tasks (verified under the old absence rules) ---
  try {
    const verified = await prisma.remediationTask.findMany({
      where: { status: 'verified', action: { in: ['pkg_update', 'software_remove', 'pip_update', 'npm_update', 'offline_pkg_install'] } },
      select: { id: true, resultJson: true },
      take: 500,
    });
    for (const t of verified) {
      let rj: any = {};
      try { rj = typeof t.resultJson === 'string' ? JSON.parse(t.resultJson) : (t.resultJson || {}); } catch { continue; }
      const v = rj.verification || rj.lastVerifyCheck || {};
      const absenceOnly = v.method === 'software-removed' && v.softwareMissing === true;
      const toolMissing = typeof rj.stdout === 'string' && /commandnotfound|not recognized/i.test(rj.stdout.replace(/[\s_-]+/g, ''));
      if (!absenceOnly && !toolMissing) continue;
      const note = { quarantined: true, quarantineReason: absenceOnly
        ? 'legacy false-verified: absence-only verification (pre-hardening); new rules require positive evidence'
        : 'legacy false-verified: command-not-found stdout (pre-hardening)' , sweptAt: new Date().toISOString() };
      const merged = { ...rj, verification: { ...(rj.verification || {}), revoked: true }, ...note };
      await prisma.remediationTask.update({
        where: { id: t.id },
        data: { status: 'verify_failed', resultJson: jsonFor(merged) } as any,
      }).catch(() => {});
      out.falseVerifiedFlipped++;
      try {
        const { appendAudit } = await import('./modules/audit/routes.js');
        await appendAudit({ action: 'remediation.legacy_swept', targetType: 'remediation', targetId: t.id, afterJson: { class: 'false-verified', method: v.method || null } });
      } catch {}
    }
  } catch { /* sweep must never block boot */ }
  return out;
}
