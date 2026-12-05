// F-18 stage 6: the inventory ingest pipeline and its run/reopen helpers,
// extracted from inventory/routes.ts. The 25 MB body path, run lease,
// correlation and auto-remediation hand-off are unchanged.
//
// backend-splits: this file is now the orchestrator. Each stage owns one
// responsibility and receives the same IngestState the pre-split closure
// captured; the stage ORDER and the single withDbWrite boundary are unchanged.
import crypto from 'node:crypto';
import { withDbWrite } from '../../lib/db.js';
import { runRecorded, type RunContext } from '../../lib/operation-run.js';
import { prisma } from '../../lib/prisma.js';
import { maybeAutoRemediate } from './auto-remediate.js';
import { devices, softwareDb, ensureFallbackSeeded } from './fallback-store.js';
import { applyDeviceCollectors } from './ingest-device.js';
import { applySoftwareInventory, applyOsqueryEnrichment } from './ingest-software.js';
import { applyAliasCorrelation, resolveCorrelationFindings } from './ingest-correlation.js';
import { applyTrivyIngest } from './ingest-trivy.js';
import { finalizeDeviceIngest } from './ingest-finalize.js';
import type { IngestState } from './ingest-state.js';

/**
 * P1 Task 13: the idempotent run id for one inventory ingest.
 *
 * Keyed on the device AND a digest of the payload, so:
 *   - a retry of the SAME payload (the case an agent's exponential backoff
 *     produces, and the case a crashed worker's replay produces) continues the
 *     same run instead of starting a second one;
 *   - a genuinely NEW inventory cycle is a new run, because it is new work.
 *
 * The digest is over the body, not over the collector counts, because two cycles
 * with the same package list are still two cycles and the second must not be
 * refused as "already in flight".
 */
export function inventoryIngestRunId(deviceId: string, body: unknown): string {
  let digest: string;
  try {
    digest = crypto.createHash('sha256').update(JSON.stringify(body ?? null)).digest('hex').slice(0, 16);
  } catch {
    digest = 'unhashable';
  }
  return `inventory_ingest:${deviceId}:${digest}`;
}

// Extracted ingest core: the full inventory pipeline (software upsert,
// alias-correlation, trivy ingest, resolvers, audits, auto-rem triggers) for
// one device. Returns exactly what POST /:id/inventory returned inline
// (null = unknown device, mapped to 404 by the route). Shared by the sync
// request path below and the async ingest worker (worker/ingest-queue.js).
// Pure extraction: no ingest semantics changed.
//
// P1 Task 13: the whole pipeline is now the body of a RESUMABLE RUN. What that
// buys, precisely, given that the pipeline deliberately is NOT one interactive
// transaction (its own header says so: it fans out to Trivy ingest, auto-verify
// and auto-remediation, and a real agent scan is 80-330s, so holding one
// transaction open for that long on SQLite is not an option):
//
//   - DETECTABLE. The measured defect was that an interrupted ingest left the
//     device with `lastSeen` already advanced to the crash instant - so the
//     fleet view showed a healthy, just-checked-in host whose findings were never
//     written - and NO database record that an ingest had started. Now there is
//     one row, keyed by device+payload, and a reader can see `running`,
//     `failed` or `succeeded`.
//   - RESUMABLE. The retry of the same payload takes the same row and increments
//     `attempt`, so the population that needs a resume is a visible number
//     instead of an inference from a filesystem journal that exists only for
//     the async path.
//   - NOT INDISTINGUISHABLE FROM DONE. A crash leaves `running` with a lease,
//     which `abandonExpiredRuns` turns into `abandoned`; neither state is
//     `succeeded`, and `runIsComplete` says so.
//
// It is NOT made atomic, and claiming otherwise would be the same lie in a new
// costume: the individual steps were already idempotent upserts before this
// change, and a retry converges because of that, not because of the run.
export async function processInventoryJob(deviceId: string, body: any): Promise<any> {
  // `allowMemoryRun` because the in-memory demo arm below is a documented,
  // separately-tested feature: `GET /devices` in demo mode answers
  // `source: 'fallback'` and `modules/lifecycle/summary.test.ts` drives it. The
  // run module's answer for that arm carries `durable: false` and writes no run
  // row, so nothing about it can be read as a recorded, resumable operation.
  // `onConcurrentDuplicate: 'allow'` because a duplicate ingest of the SAME
  // payload for the SAME device is not a conflict - it is the same operation,
  // and its steps are idempotent upserts. Refusing it would break the case
  // src/modules/inventory/dedup.test.ts exists to protect: five IDENTICAL
  // inventory POSTs fired concurrently, every one of which must be accepted,
  // because that is the race that duplicated findings before the unique index.
  // See `RunSpec.onConcurrentDuplicate` for the two rules that make it safe.
  const outcome = await runRecorded(
    {
      runId: inventoryIngestRunId(deviceId, body),
      kind: 'inventory_ingest',
      targetId: deviceId,
      allowMemoryRun: true,
      onConcurrentDuplicate: 'allow',
      leaseMs: 15 * 60_000,
    },
    (ctx) => ingestPipeline(ctx, deviceId, body),
    { timeoutMs: 600_000, op: 'inventory-ingest' },
  );
  return outcome.value;
}

/** The pipeline body: one write boundary, stages in their historical order. */
async function ingestPipeline(ctx: RunContext, deviceId: string, body: any): Promise<any> {
  // Local aliases keep the extracted body verbatim: it historically read
  // req.params.id / parsed.data from the route closure.
  const req = { params: { id: deviceId } } as any;
  const parsed = { data: body } as any;
  // P1 Task 8: the ingest pipeline is a mutation, so it goes through the
  // fail-closed write boundary. It answered 200 `accepted` from the in-memory
  // device store on a primary outage, so an agent's inventory was silently
  // dropped while the console showed a successful post - the device then kept a
  // stale package list and no finding ever appeared. (The whole pipeline is also
  // too long to be one interactive transaction: it fans out to Trivy ingest,
  // auto-verify and auto-remediation, which are their own units of work. P1
  // Task 11/19 own the durable ingest receipt; what is fixed HERE is that a
  // failed ingest is never reported as a successful one.)
  const result = await withDbWrite(async () => {
    // One policy-memo per inventory POST: every auto-remediate trigger below
    // shares it (thousands of findings, one policy read per tenant).
    const autoPolicyCache = new Map<string, any | null>();
    const dev: any = await prisma.device.findUnique({ where: { id: req.params.id }, include: { agent: { select: { lastHeartbeat: true } } } });
    if (!dev) return null;
    const updated = await prisma.device.update({
      where: { id: req.params.id },
      data: {
        lastSeen: new Date(),
        ...(parsed.data.hostname ? { hostname: parsed.data.hostname } : {}),
        ...(parsed.data.os ? { os: parsed.data.os } : {}),
        ...(parsed.data.osVersion ? { osVersion: parsed.data.osVersion } : {}),
        ...(parsed.data.osBuild ? { osBuild: parsed.data.osBuild } : {}),
        ...(parsed.data.arch ? { arch: parsed.data.arch } : {}),
        ...(parsed.data.criticality ? { criticality: parsed.data.criticality } : {}),
      },
    });
    // Multi-feed validation: CVEs the scanner reported THIS payload. The
    // correlation block consults this before creating alias-only findings —
    // a scanner-confirmed CVE cannot be a version-parse false positive, and a
    // CVE trivy (with its Ubuntu-aware data) explicitly does NOT report is
    // suppressed as a likely FP unless no fixedVersion is known.
    const state: IngestState = {
      data: parsed.data,
      updated,
      dev,
      autoPolicyCache,
      matchedVulnIds: new Set<string>(),
      trivyReportedCves: new Set<string>(
        ((parsed.data.collectors as any)?.trivy || [])
          .filter((t: any) => t?.cve && /^CVE-/i.test(String(t.cve)))
          .map((t: any) => String(t.cve).toUpperCase())
      ),
      changedPkgs: [],
      deferredAutoRemediate: [],
      trivySeen: new Map<string, any>(),
      openTrivyCount: 0,
    };
    // Package-manager facts, pending-reboot signal and ports/services snapshots.
    await applyDeviceCollectors(state);
    // Software upsert + absence reconciliation, then alias correlation. The
    // correlation block has always lived inside the software-present branch.
    if (parsed.data.collectors?.software) {
      await applySoftwareInventory(state);
      await applyAliasCorrelation(state);
    }
    // Trivy scanner results: batch-ingest ALL CVEs (auto-upsert Vulnerability) + findings.
    await applyTrivyIngest(state);
    // Version-compare resolution runs for EVERY inventory (trivy optional).
    await resolveCorrelationFindings(state);
    // Deferred auto-remediation flush runs LAST, after both resolution passes.
    for (const remCtx of state.deferredAutoRemediate) {
      try {
        await maybeAutoRemediate(remCtx);
      } catch (e) {
        console.warn('[auto-rem] deferred trigger failed', String(e).slice(0, 160));
      }
    }
    // osquery enrichment: batch-merge software into inventory.
    await applyOsqueryEnrichment(state);
    // Agent identity, lifecycle sync, scan rows, verification and hotfix warning.
    return finalizeDeviceIngest(state);
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL). With a configured primary this arm is
    // unreachable: withDbWrite turns the outage into a 503 the agent retries.
    await ensureFallbackSeeded();
    const dev = devices.find(d => d.id === req.params.id);
    if (!dev) return null;
    Object.assign(dev, { lastSeen: new Date().toISOString(), ...parsed.data });
    if (parsed.data.collectors?.software) {
      for (const s of parsed.data.collectors.software) {
        const existing = softwareDb.findIndex(x => x.deviceId === dev.id && x.name === s.name);
        if (existing >= 0) softwareDb[existing] = { deviceId: dev.id, ...s };
        else softwareDb.push({ deviceId: dev.id, ...s });
      }
    }
    return { accepted: true, device: dev, source: 'memory' };
  });
  // P1 Task 13: the run's checkpoint. A null outcome is an UNKNOWN DEVICE, not a
  // completed ingest, so it is published as such rather than left to look like a
  // pipeline that ran and found nothing to do - the ingest queue treats null as
  // a failure for exactly this reason (see worker/ingest-queue.ts).
  if (result == null) {
    await ctx.checkpoint('device-unknown');
    return null;
  }
  await ctx.checkpoint('ingest-applied', {
    software: (parsed.data.collectors?.software || []).length,
    trivy: ((parsed.data.collectors as any)?.trivy || []).length,
  });
  return result;
}

// Compatibility surface: these names were exported by this file before the
// split and are imported from inventory/routes.ts and the inventory tests.
export {
  FINDING_REOPENABLE_STATUSES,
  FINDING_REOPENABLE_CAS,
  reopenCorrelationFinding,
} from './ingest-reopen.js';
export {
  DAY_MS,
  isEcosystemRow,
  normalizeEcosystemName,
  MAX_PORTS_SNAPSHOT,
  MAX_SERVICES_SNAPSHOT,
  pickPortsSnapshot,
  pickServicesSnapshot,
  evaluateHotfixCoverage,
  hotfixCoverageForDevices,
} from './ingest-snapshots.js';
export type { HotfixCoverage } from './ingest-snapshots.js';
export { appendAuditSafe, auditDevice } from './ingest-audit.js';
