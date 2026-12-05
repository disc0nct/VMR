// Alias/version correlation against the current software list, and the
// version-compare resolution pass that closes findings the package list no
// longer supports. Extracted from ingest.ts; both passes keep the same order.
import { isSqliteUrl } from '../../lib/db.js';
import { findingIndexFields } from '../../lib/finding-index.js';
import { findingRiskFor } from '../../lib/finding-risk.js';
import { prisma } from '../../lib/prisma.js';
import { buildAliasIndex, candidateVulns, matchesVuln } from '../../lib/version.js';
import { reopenCorrelationFinding, resolveFindingChunkDurable, FINDING_AUTO_RESOLVE_STATUSES, type AutomaticResolution } from './ingest-reopen.js';
import type { IngestState } from './ingest-state.js';

export async function applyAliasCorrelation(state: IngestState): Promise<void> {
  const parsed = { data: state.data } as any;
  const updated = state.updated;
  const dev = state.dev;
  const autoPolicyCache = state.autoPolicyCache;
  const matchedVulnIds = state.matchedVulnIds;
  const trivyReportedCves = state.trivyReportedCves;
  const deferredAutoRemediate = state.deferredAutoRemediate;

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
              deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: createdFinding.id, cveId: v.cveId, pkgRaw: s.name, targetVersionRaw: v.fixedVersion, risk, vendorRaw: (s as any).vendor, source: 'correlation', policyCache: autoPolicyCache });
            }
          }
        }
      } catch (e) {
        console.warn('[inventory] correlation failed', String(e).slice(0, 150));
      }
}

export async function resolveCorrelationFindings(state: IngestState): Promise<void> {
  const parsed = { data: state.data } as any;
  const updated = state.updated;
  const trivySeen = state.trivySeen;
  const openTrivyCount = state.openTrivyCount;
  const matchedVulnIds = state.matchedVulnIds;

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
}
