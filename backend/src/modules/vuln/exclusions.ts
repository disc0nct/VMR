// Exclusion-policy derivation: the one place that decides which CVEs the
// platform must not report. Extracted from routes.ts (F-18/backend-splits).
import { withDb, parseJsonField } from '../../lib/db.js';

/**
 * Pull CVEs out of an exclusion policy's config, in every spelling this schema has
 * accumulated: a `cves` array, a single `cve`, a `cveId`, or the config itself
 * stored as a bare array.
 *
 * ONE derivation, because this was written out twice - once per arm - and a
 * security-relevant extractor that exists in two copies is one that will
 * eventually disagree about what an exclusion is. That is the same rule the
 * repository already applies to package identity (`lib/finding-package.ts`),
 * risk (`lib/finding-risk.ts`) and policy reads (`lib/policy.ts`).
 */
function addExclusionsTo(set: Set<string>, cfg: any): void {
  if (!cfg) return;
  if (Array.isArray(cfg)) {
    for (const c of cfg) set.add(String(c).toUpperCase());
    return;
  }
  if (Array.isArray(cfg.cves)) for (const c of cfg.cves) set.add(String(c).toUpperCase());
  if (cfg.cve) set.add(String(cfg.cve).toUpperCase());
  if (cfg.cveId) set.add(String(cfg.cveId).toUpperCase());
}

/**
 * The exclusion set for a tenant: which CVEs the platform must NOT report.
 *
 * THIS USED TO HAND-ROLL `withDb`, and got the decision wrong in the one way that
 * matters. It asked `isDbAvailable()` - which answers false for BOTH "no
 * DATABASE_URL" and "`SELECT 1` failed" - and then ran a bare `catch {}` that fell
 * through to the module-level memory array. So on a CONFIGURED deployment whose
 * policy read failed, it answered an exclusion set built from memory, with no
 * error and nothing logged.
 *
 * The consequence is the INVERSE of the fabricated-zeros BE-063 just closed, and
 * it is arguably the worse of the two. An empty or partial exclusion set does not
 * under-report; it OVER-reports: every CVE an operator deliberately suppressed
 * comes back as an open finding, and the console shows a fleet with fresh
 * vulnerabilities that policy says do not exist. A fabricated zero hides a
 * problem; a fabricated empty exclusion set INVENTS one.
 *
 * The memory arm is now the demo arm, which is the only thing it ever was, and the
 * decision lives in the one place that owns it (`lib/db.ts` `withDb`) instead of
 * being restated here.
 */
export async function getExcludedCves(tenantId?: string | null): Promise<Set<string>> {
  return withDb(
    async () => {
      const set = new Set<string>();
      // R6-4: exclusions are restrictive - own tenant + default platform rows.
      const { policiesScoped } = await import('../../lib/policy.js');
      const pols: any[] = await policiesScoped('exclusion', tenantId ?? null, 'union');
      for (const p of pols) addExclusionsTo(set, parseJsonField(p.configJson));
      return set;
    },
    async () => {
      // DEMO MODE ONLY - no DATABASE_URL. On a configured deployment this arm is
      // never reached, because `withDb` refuses rather than falling back.
      const set = new Set<string>();
      const mod: any = await import('../policy/routes.js');
      const pols: any[] = mod.policies || [];
      for (const p of pols) {
        if (p.type !== 'exclusion' || !p.enabled) continue;
        addExclusionsTo(set, p.configJson);
      }
      return set;
    },
  );
}
