// Ingest finalization: agent identity, lifecycle timing, scan rows, package
// verification, auto-verify and the hotfix-coverage warning. The order is the
// forensic ordering invariant the pre-split pipeline documented.
import crypto from 'node:crypto';
import { prisma } from '../../lib/prisma.js';
import { appendAuditSafe, auditDevice } from './ingest-audit.js';
import { hotfixCoverageForDevices } from './ingest-snapshots.js';
import type { IngestState } from './ingest-state.js';

export async function finalizeDeviceIngest(state: IngestState): Promise<any> {
  const parsed = { data: state.data } as any;
  const updated = state.updated;
  const changedPkgs = state.changedPkgs;

    // Agent version: persist whatever the agent reports so the fleet view
    // tracks self-updates (heartbeat carries it too; inventory is the
    // authoritative write because it accompanies the binary swap).
    const agentVersion: string | null = (() => {
      const v = (parsed.data as any)?.agentVersion;
      return typeof v === 'string' && v.trim() ? v.trim().slice(0, 32) : null;
    })();
    // Reported IP: persist only a non-empty value. Agents that report
    // nothing (or "") must never blank a good stored IP back to unknown -
    // that wiped every fleet IP to NULL in the field.
    const reportedIp: string | null = (() => {
      const v = (parsed.data as any)?.ipAddress;
      return typeof v === 'string' && v.trim() ? v.trim().slice(0, 64) : null;
    })();
    await prisma.agent.upsert({
      where: { deviceId: updated.id },
      update: { ...(reportedIp ? { ipAddress: reportedIp } : {}), lastHeartbeat: new Date(), status: 'active', ...(agentVersion ? { version: agentVersion } : {}) },
      create: { deviceId: updated.id, version: agentVersion || '0.1.0', status: 'active', ...(reportedIp ? { ipAddress: reportedIp } : {}) },
    });
    // Lifecycle sync FIRST (round-5 G1): osBuild is persisted above; classify
    // the OS and let an EOL verdict + windows-os catalog create their findings
    // BEFORE the Scan rows are stamped completed - so no finding's lastSeen is
    // newer than the scan that produced it (forensic ordering invariant).
    // Wrapped so a lifecycle failure can never fail the inventory ingest.
    try {
      const { refreshDeviceLifecycle } = await import('../../lib/lifecycle-sync.js');
      await refreshDeviceLifecycle(updated.id);
    } catch (e) {
      console.warn('[inventory] lifecycle sync failed', String(e).slice(0, 150));
    }
    try {
      const { evaluateWindowsOs } = await import('../../lib/lifecycle-sync.js');
      await evaluateWindowsOs(updated.id);
    } catch (e) {
      console.warn('[inventory] windows-os evaluate failed:', String(e).slice(0, 200));
    }
    // Mark any requested/running scans for this device as completed (real scan cycle)
    //
    // WK-011. This completion is a CONDITIONAL state transition, never a write by
    // primary key. The read above and the write below are two statements, and
    // `worker/scan-watchdog.ts` owns the SAME column: it fails any requested/
    // running scan older than SCAN_BUDGET_MS with its own
    // `updateMany({ where: { id, status: { in: ['requested','running'] } } })`.
    // The old `prisma.scan.update({ where: { id } })` named no status, so it
    // would happily take a row the watchdog had just failed and stamp it
    // `completed` - and then write a `scan.completed` audit event saying so. The
    // audit trail held BOTH `scan.failed` and `scan.completed` for one scan, and
    // the terminal state depended on which of two writers ran last.
    //
    // The claim is the WHERE clause, the write is `updateMany`, and BOTH the
    // completion audit and the count move ONLY when the claim was won
    // (`count === 1`). A lost race is not an error - the watchdog's `failed` is
    // the truth and it already audited that - so it is counted and LOGGED, which
    // is what makes "this ingest arrived after the budget expired" something an
    // operator can see instead of something the audit chain has to be
    // cross-referenced to discover.
    try {
      const openScans = await prisma.scan.findMany({ where: { deviceId: updated.id, status: { in: ['requested', 'running'] } } });
      let scanRaced = 0;
      for (const sc of openScans) {
        const reportHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(parsed.data.collectors?.software || [])).digest('hex').slice(0, 16);
        // Conditional claim: no status predicate, no count check, and a
        // `scan.completed` audit for a row someone else already failed.
        const claimed = await prisma.scan.updateMany({
          where: { id: sc.id, status: { in: ['requested', 'running'] } },
          data: { status: 'completed', finishedAt: new Date(), reportHash },
        }).catch(() => ({ count: 0 }));
        if (claimed.count !== 1) { scanRaced++; continue; }
        // Scan lifecycle auditability (field-test round 3: scans had ZERO audit
        // events and startedAt was rewritten at delivery, so scan timing was
        // not forensically reconstructable).
        await appendAuditSafe({ action: 'scan.completed', targetType: 'scan', targetId: sc.id, afterJson: { deviceId: updated.id, requestedAt: sc.startedAt, reportHash } });
      }
      if (scanRaced > 0) {
        console.warn(`[inventory] scan watchdog won ${scanRaced} completion claim(s) for device ${updated.id} - a late ingest did not overwrite scan.failed`);
      }
    } catch {}
    // Record the ingest itself as a completed scan row: the agent inventory
    // cycle IS how most hosts are scanned, but nothing wrote Scan rows for
    // it — GET /scans?deviceId= showed zero scans for fully-ingested hosts
    // (live E2E: "first scan complete" was unobservable via /scans). One row
    // per ingest, capped by retention below.
    try {
      await prisma.scan.create({
        data: { deviceId: updated.id, status: 'completed', startedAt: new Date(), finishedAt: new Date(), reportHash: 'sha256:' + crypto.createHash('sha256').update(JSON.stringify({ sw: (parsed.data.collectors?.software || []).length, pkg: (parsed.data.collectors as any)?.pendingReboot ? 1 : 0 })).digest('hex').slice(0, 16) },
      });
      // Retention: keep the last 20 scan rows per device so daily ingests don't
      // grow the table unboundedly.
      const stale: any[] = await prisma.scan.findMany({ where: { deviceId: updated.id }, select: { id: true }, orderBy: { startedAt: 'desc' }, skip: 20 });
      if (stale.length) await prisma.scan.deleteMany({ where: { id: { in: stale.map((s: any) => s.id) } } });
    } catch {}
    // Batch package verification (single-pass per changed package): evaluate
    // the fresh installed version against EVERY active finding for that
    // package and flip satisfied rows atomically — before the per-task
    // auto-verify below, so proven rows never burn worker verification
    // attempts and higher-threshold CVEs stay open without extra tasks.
    try {
      const { verifyPackageFindings } = await import('../../lib/auto-verify.js');
      const seenPkgs = new Set<string>();
      for (const c of changedPkgs) {
        const key = String(c.name || '').toLowerCase();
        if (!key || seenPkgs.has(key)) continue;
        seenPkgs.add(key);
        await verifyPackageFindings(updated.id, String(c.name), String(c.version), (c as any).vendor);
      }
    } catch (e) {
      console.warn('[inventory] batch package-verify failed', String(e).slice(0, 150));
    }
    // Auto-verify: fresh inventory is exactly what verification needs. Any task
    // sitting in `success` for this device is re-checked with manual-Verify
    // semantics (honored by the auto_verify_remediation toggle, default ON).
    try {
      const { autoVerifySuccessTasks } = await import('../../lib/auto-verify.js');
      await autoVerifySuccessTasks(updated.id);
    } catch (e) {
      console.warn('[inventory] auto-verify failed', String(e).slice(0, 150));
    }
    // Hotfix-coverage plausibility: warn (audit + device payload flag) when a
    // Windows host with many OS findings reports suspiciously few KB rows —
    // the collector is likely missing cumulative updates (live E2E finding).
    try {
      const cov = await hotfixCoverageForDevices([updated.id], new Map([[updated.id, updated.os]]));
      const c = cov.get(updated.id);
      if (c?.implausible) {
        await auditDevice('device.hotfix_coverage_warning', updated.id, {
          hostname: updated.hostname, kbCount: c.kbCount, openOsFindingCount: c.openOsFindingCount, reason: c.reason,
        });
      }
    } catch {}
  return { accepted: true, device: updated, source: 'db' };
}
