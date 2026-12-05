// Software inventory: ecosystem normalization, newest-version merge, absence
// pruning, and the additive osquery enrichment pass.
import { prisma } from '../../lib/prisma.js';
import { compareVersions, dialectForVendor } from '../../lib/version.js';
import { appendAuditSafe } from './ingest-audit.js';
import { isEcosystemRow, normalizeEcosystemName } from './ingest-snapshots.js';
import type { IngestState } from './ingest-state.js';

export async function applySoftwareInventory(state: IngestState): Promise<void> {
  const parsed = { data: state.data } as any;
  const updated = state.updated;
  const changedPkgs = state.changedPkgs;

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
    }
}

export async function applyOsqueryEnrichment(state: IngestState): Promise<void> {
  const parsed = { data: state.data } as any;
  const updated = state.updated;
  const changedPkgs = state.changedPkgs;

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
}
