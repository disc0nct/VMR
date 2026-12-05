// Vulnerability catalog read and the data-driven correlation preview.
// Extracted from routes.ts; both route registrations stay there.
import { findingRiskFor } from '../../lib/finding-risk.js';
import { prisma } from '../../lib/prisma.js';
import { withDb } from '../../lib/db.js';
import { buildAliasIndex, candidateVulns, matchesVuln } from '../../lib/version.js';
import { vulns } from './stores.js';

export async function listVulnerabilityCatalog(req: any, res: any): Promise<void> {
  // Design note (round-8 finding 9, reviewer-confirmed CORRECT): the
  // vulnerability CATALOG is tenant-global by design — CVE rows carry no
  // tenant column (one CVE is the same CVE for every tenant). FINDINGS are
  // tenant-scoped (Finding.tenantId, guarded on every read/write). Do not
  // "fix" this endpoint by adding tenant filtering to the catalog.
  const data = await withDb(async () => {
    const dbVulns = await prisma.vulnerability.findMany({ orderBy: { cvss: 'desc' } });
    return { vulnerabilities: dbVulns, source: 'db' };
  }, async () => {
    return { vulnerabilities: vulns, source: 'fallback' };
  });
  res.json(data);
}

// Correlation endpoint: data-driven matcher (lib/version.js) over ALL vulns —
// alias token match + semantic version < fixedVersion. No hardcoded CVE rules.
const MAX_CORRELATE_ENTRIES = 2000;
const MAX_CORRELATE_STR = 512;
export async function correlateSoftware(req: any, res: any): Promise<void> {
  const { software } = req.body as { software: Array<{ name: string; version: string; cpe?: string }> };
  if (!Array.isArray(software)) return res.status(400).json({ error: 'software array required' });
  if (software.length > MAX_CORRELATE_ENTRIES) return res.status(413).json({ error: `software array too large (max ${MAX_CORRELATE_ENTRIES})` });
  // Per-entry guard: name/version must be strings within size bounds. Entries missing them are skipped;
  // 400 only when the whole array is unusable (no valid entries to correlate).
  const valid = (software as any[]).filter((s) => s && typeof s === 'object'
    && typeof s.name === 'string' && s.name.length > 0 && s.name.length <= MAX_CORRELATE_STR
    && typeof s.version === 'string' && s.version.length <= MAX_CORRELATE_STR
    && (s.cpe === undefined || (typeof s.cpe === 'string' && s.cpe.length <= MAX_CORRELATE_STR * 2)));
  if (software.length > 0 && valid.length === 0) return res.status(400).json({ error: 'no usable software entries (name and version strings required)' });
  const correlate = (vulnList: any[]) => {
    const index = buildAliasIndex(vulnList);
    const matches: any[] = [];
    for (const s of valid) {
      for (const v of candidateVulns(index, s.name)) {
        if (!matchesVuln(v, s)) continue;
        // Canonical risk (includes EPSS exploit-maturity term) with a neutral
        // preview device (criticality 3, no EOL uplift) — never the raw
        // computeRiskScore which drops EPSS and drifts from stored rows.
        const { riskScore } = findingRiskFor(v, { criticality: 3 });
        matches.push({ software: s, vulnerability: v, riskScore });
      }
    }
    return matches;
  };
  const result = await withDb(async () => {
    const dbVulns: any[] = await prisma.vulnerability.findMany();
    return { matches: correlate(dbVulns), source: 'db' };
  }, async () => {
    return { matches: correlate(vulns), source: 'fallback' };
  });
  res.json(result);
}
