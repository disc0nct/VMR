// Trivy scanner ingest: CVE normalization, vulnerability upsert, finding
// creation/reopen/corroboration, auto-remediation candidates and the
// scanner-absence resolver. One stage, because these steps share the scan's
// seen-CVE map and must keep their order.
import { isSqliteUrl } from '../../lib/db.js';
import { findingIndexFields } from '../../lib/finding-index.js';
import { deriveFindingPackage } from '../../lib/finding-package.js';
import { findingRiskFor, nextSlaDue } from '../../lib/finding-risk.js';
import { FINDING_AUTOMATION_MUTABLE } from '../../lib/statuses.js';
import { prisma } from '../../lib/prisma.js';
import { reopenFindingDurable, resolveFindingChunkDurable, FINDING_AUTO_RESOLVE_STATUSES, FINDING_REOPENABLE_STATUSES, type AutomaticResolution } from './ingest-reopen.js';
import type { IngestState } from './ingest-state.js';

const trivyRealPkg = (tv: any): string => String(tv?.pkg ?? '').trim();

export async function applyTrivyIngest(state: IngestState): Promise<void> {
  const parsed = { data: state.data } as any;
  const updated = state.updated;
  const dev = state.dev;
  const autoPolicyCache = state.autoPolicyCache;
  const deferredAutoRemediate = state.deferredAutoRemediate;
  const trivySeen = state.trivySeen;
  let openTrivyCount = 0;

    // Trivy scanner results: batch-ingest ALL CVEs (auto-upsert Vulnerability) + findings
    const trivy = (parsed.data.collectors as any)?.trivy;
    // Hoisted for the correlation resolver below (runs after the trivy block):
    // trivySeen = unique CVEs this scan reported; openTrivyCount = the device's
    // open trivy-sourced finding count before resolution (small-scan guard).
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
        // Per-row upsert failures (SQLite busy under the 500-way chunk fan-out)
        // must degrade to "that row keeps stale catalog metadata", never to
        // "the whole trivy ingest aborted". The update arm previously sat
        // bare in Promise.all, so ONE rejected row threw out of the chunk
        // loop into the stage catch — a live 3,131-CVE scan then produced
        // zero catalog updates AND zero findings, silently, until the next
        // scan cycle. Creates already had the per-row catch; updates now do
        // too, and failures are counted into one warn line.
        let upsertFailures = 0;
        const upsertFailureCodes = new Map<string, number>();
        let firstUpsertError = '';
        const noteUpsertFailure = (e: any) => {
          upsertFailures++;
          const code = String(e?.code || 'unknown');
          upsertFailureCodes.set(code, (upsertFailureCodes.get(code) || 0) + 1);
          if (!firstUpsertError) firstUpsertError = String(e?.message || e).slice(0, 200);
          return null;
        };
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
              try {
                toUpdate.push(prisma.vulnerability.update({
                  where: { cveId },
                  data: { cvss: cvss ?? undefined, kev: kevUpgraded, description, fixedVersion: tv.fixed ? String(tv.fixed) : undefined, aliases },
                }).catch(noteUpsertFailure));
              } catch (e: any) { noteUpsertFailure(e); }
              vulnIdMap.set(cveId, existingVuln.id);
            } else {
              // New CVE: honor agent-side KEV cache flag (agent merges CISA KEV offline bundle)
              const fullDesc = tv.description ? String(tv.description).slice(0, 2000) : '';
              const aliasNames = Array.from(new Set([tv.pkg, ...((tv as any).alsoPkgs || [])].filter(Boolean).map((p: string) => String(p).toLowerCase())));
              toCreate.push(prisma.vulnerability.create({
                data: { cveId, cvss, kev: tv.kev === true, description: fullDesc || (tv.title ? String(tv.title).slice(0, 500) : `Trivy: ${tv.pkg}`), fixedVersion: tv.fixed ? String(tv.fixed) : undefined, aliases: aliasNames.length ? `${aliasNames.join(',')},trivy` : 'trivy' },
              }).then((v: any) => { vulnIdMap.set(cveId, v.id); return v; }).catch((e: any) => { noteUpsertFailure(e); return null; }));
            }
          }
          await Promise.all([...toUpdate, ...toCreate]);
        }
        if (upsertFailures) {
          const byCode = [...upsertFailureCodes.entries()].map(([c, n]) => `${c}x${n}`).join(', ');
          console.warn(`[trivy] ${upsertFailures} vulnerability upsert(s) failed (${byCode}; first: ${firstUpsertError}) - update failures keep stale catalog metadata and still create findings; create failures skip their CVE`);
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
              const { riskScore: risk, slaDue: computedDue } = findingRiskFor({ ...(f.vulnerability || {}), kev: true }, f.device);
              const slaDue = nextSlaDue(f.slaDue, computedDue);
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
          select: { id: true, vulnerabilityId: true, status: true, evidenceKind: true, evidenceJson: true, slaDue: true },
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
              const { riskScore: risk, slaDue: computedDue } = findingRiskFor({ ...(vulnRow || {}), cvss, kev: isKev }, updated);
              const slaDue = nextSlaDue(prior.slaDue, computedDue);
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
            // Scanner corroboration upgrades an open correlation hypothesis to
            // trivy evidence. CAS on the source + mutable status so an operator
            // decision or a concurrent promotion is never overwritten.
            if (prior && prior.evidenceKind === 'correlation' && FINDING_AUTOMATION_MUTABLE.includes(String(prior.status))) {
              const cvss = typeof tv.cvss === 'number' ? tv.cvss : null;
              const vulnRow = existingVulnMap.get(cveId);
              const isKev = vulnRow?.kev === true || tv.kev === true;
              const { riskScore: risk, slaDue: computedDue } = findingRiskFor({ ...(vulnRow || {}), cvss, kev: isKev }, updated);
              const slaDue = nextSlaDue(prior.slaDue, computedDue);
              let priorIdentity = '';
              try { priorIdentity = deriveFindingPackage(prior.evidenceJson); } catch { /* malformed prior evidence: no identity to carry */ }
              const mergedPkg = trivyPkgFor(tv, priorIdentity);
              const evidence: any = { scanner: 'trivy', pkg: mergedPkg, installed: tv.installed, fixed: tv.fixed, severity: tv.severity, target: tv.target, ...(((tv as any).alsoPkgs || []).length ? { alsoPkgs: (tv as any).alsoPkgs } : {}), corroboratedAt: new Date().toISOString() };
              if (priorIdentity && mergedPkg && mergedPkg !== String(tv.pkg ?? '').trim()) evidence.priorPackage = priorIdentity;
              const promoted = await prisma.finding.updateMany({
                where: { id: prior.id, status: { in: [...FINDING_AUTOMATION_MUTABLE] }, evidenceKind: 'correlation' },
                data: { riskScore: risk, slaDue, lastSeen: new Date(), evidenceJson: isSqlite ? JSON.stringify(evidence) : evidence, ...findingIndexFields(evidence) } as any,
              });
              if (promoted.count === 1) {
                try {
                  const { appendAudit } = await import('../audit/routes.js');
                  await appendAudit({ action: 'finding.scanner_corroborated', targetType: 'finding', targetId: String(prior.id), afterJson: { cve: cveId, deviceId: updated.id, from: 'correlation', to: 'trivy', pkg: mergedPkg || null } });
                } catch {}
                autoCandidates.push({ vulnerabilityId: vulnId, cveId, pkg: trivyRealPkg(tv), targetVersion: tv.fixed ? String(tv.fixed) : null, risk });
              }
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
                  deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: frow.id, cveId: cand.cveId, pkgRaw: '', targetVersionRaw: cand.targetVersion, risk: cand.risk, source: 'trivy', policyCache: autoPolicyCache });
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
                deferredAutoRemediate.push({ device: updated, agentHeartbeat: dev?.agent?.lastHeartbeat ?? null, tenantId, createdFindingId: frow.id, cveId: cand.cveId, pkgRaw: cand.pkg, targetVersionRaw: cand.targetVersion, risk: cand.risk, vendorRaw: swRow.vendor, source: 'trivy', policyCache: autoPolicyCache });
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

  state.openTrivyCount = openTrivyCount;
}
