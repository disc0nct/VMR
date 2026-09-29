// scan_freq policy scheduler (GAP8, production readiness 2026-09-15).
//
// Policies of type scan_freq ({ group, cron, timezone, criticality? }) are now
// REAL: every tick we compute the most recent cron occurrence and request a
// scan for each in-scope device whose LAST completed scan is older than that
// occurrence (or never scanned). One in-flight (requested/running) scan per
// device caps the queue; the agent delivers its own inventory via heartbeat
// pickup of 'requested' scans (collectCommands), and scan-watchdog already
// guards the stuck ones.
//
// criticality (optional): minimum device criticality in scope (seeded
// 'Critical daily' = 4 => only tier-4 hosts get that cadence). group '*' or
// omitted = all groups.
import { prisma, isDbAvailable } from '../lib/prisma.js';
// WK-010: the one-inflight invariant is CLAIMED through the existing resumable-run store rather
// than enforced by a new partial unique index. `OperationRun.id` is the `@id` and is
// caller-derived, so the insert IS the atomic boundary - which is the migration the row asked for,
// already in the schema. See `lib/operation-run.ts` and the comment at the claim site.
import { runInTransaction } from '../lib/operation-run.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

const DAY = 86400000;
const WD_MAP: Record<string, number> = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };

/**
 * Most recent occurrence (as UTC epoch) of a daily/weekly "m h * * dow"
 * cron at or before `now`, honoring the policy timezone. A '*' in the
 * minute/hour field normalizes to 0 => "daily at 00:00 tz" semantics -
 * deliberately NOT every-minute: a scan_freq must never drive an infinite
 * scan loop against a live fleet. Closed-form per-day search (<=50 Intl
 * evaluations), never the minute-stepping brute force from window.ts.
 */
export function prevCronOccurrence(cron: string, timezone: string, now: Date): Date | null {
  const parts = String(cron || '').trim().split(/\s+/);
  if (parts.length !== 5) return null;
  const [mS, hS, domS, monS, dS] = parts;
  if (domS !== '*' || monS !== '*') return null; // only daily/weekly shapes
  const minute = mS === '*' ? 0 : parseInt(mS, 10);
  const hour = hS === '*' ? 0 : parseInt(hS, 10);
  // dow: '*', single, comma list ('1,3,5'), range ('1-5'), 7=Sunday.
  let dowSet: Set<number> | null = null;
  if (dS !== '*') {
    dowSet = new Set<number>();
    for (const tok of String(dS).split(',')) {
      const rng = tok.split('-');
      if (rng.length === 2) {
        let a = parseInt(rng[0], 10); let b = parseInt(rng[1], 10);
        if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
        if (a === 7) a = 0; if (b === 7) b = 0;
        for (let d = a; d <= b; d++) if (d >= 0 && d <= 6) dowSet.add(d);
        if (!dowSet.size) return null;
      } else {
        const single = parseInt(tok, 10);
        if (!Number.isFinite(single) || single < 0 || single > 7) return null;
        dowSet.add(single === 7 ? 0 : single);
      }
    }
  }
  if (!Number.isFinite(minute) || minute < 0 || minute > 59) return null;
  if (!Number.isFinite(hour) || hour < 0 || hour > 23) return null;
  const tz = timezone || 'UTC';
  let fmt: Intl.DateTimeFormat;
  try {
    fmt = new Intl.DateTimeFormat('en-US', { timeZone: tz, weekday: 'short', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
  } catch { fmt = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', weekday: 'short', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false }); }
  const zoned = (d: Date) => { const m: Record<string, string> = {}; for (const p of fmt.formatToParts(d)) m[p.type] = p.value; return m; };
  for (let back = 0; back < 50; back++) {
    const probe = zoned(new Date(now.getTime() - back * DAY));
    const y = parseInt(probe.year, 10), mo = parseInt(probe.month, 10), dnum = parseInt(probe.day, 10);
    if (!Number.isFinite(y) || !Number.isFinite(mo) || !Number.isFinite(dnum)) continue;
    if (dowSet && !dowSet.has(WD_MAP[probe.weekday] ?? -1)) continue;
    // wall-clock occurrence for this local date, expressed as UTC epoch:
    // Date.UTC(y,mo,d,h,m) is the naive guess; correct once by the tz offset
    // observed at that instant (single-pass; DST edges shift <=1h, acceptable
    // for a scan window).
    const naive = Date.UTC(y, mo - 1, dnum, hour, minute);
    const wall = zoned(new Date(naive));
    const wH = parseInt(wall.hour === '24' ? '0' : wall.hour, 10);
    const wallMs = Date.UTC(parseInt(wall.year, 10), parseInt(wall.month, 10) - 1, parseInt(wall.day, 10), wH, parseInt(wall.minute, 10));
    const offset = wallMs - naive; // tz shift (negative east of UTC)
    const occ = new Date(naive - offset);
    if (occ.getTime() <= now.getTime()) return occ;
  }
  return null;
}

export interface ScanSchedOutcome {
  policies: number;
  requested: number;
  skippedInflight: number;
  /**
   * WK-010: how many hosts this tick did NOT dispatch for because ANOTHER scheduler holds the
   * one-inflight claim for that host and tick. Counted and audited, because the row's own second
   * half is that a duplicate the cleanup resolves was invisible: an operator could not tell a
   * normal tick from one that briefly created and deleted a row an agent had already collected.
   * A refusal is a different fact from "nothing was needed" and deserves its own number.
   */
  claimRefused: number;
  /**
   * How many dispatches could not CLAIM at all (the run store was unreadable, or the claim
   * threw). This is a health signal, not a skip: the host is eligible and nothing was dispatched,
   * so a fleet-wide non-zero value is a worker that has stopped scheduling without saying so.
   */
  claimFailed: number;
  scopeNote?: string;
}

/**
 * How long a scheduler holds the one-inflight claim before the row is considered abandoned.
 *
 * A claim with no lease is a claim that outlives its owner: a scheduler killed mid-tick would
 * block that host's next tick forever. A lease too long is the opposite failure - the host waits
 * out a dead owner before anyone retries. 2 minutes is longer than the create-plus-audit work
 * inside the claim by orders of magnitude and short enough that a crashed scheduler costs one
 * tick, not a scan window.
 */
const SCAN_DISPATCH_LEASE_MS = 120_000;

/**
 * WK-036: the START of the cadence window `now` falls in, for a platform-default cadence of
 * `hours`. This is the ONLY value the default path may put in a claim's run id, and the reason
 * it cannot be the eligibility anchor is the whole row.
 *
 * The eligibility anchor of the platform-default path is `now - hours * 3600000`, which is a
 * ROLLING wall-clock value: two schedulers running a millisecond apart compute two different
 * anchors. A claim whose id carried that value would mint a fresh id on every call, collide with
 * nothing, and refuse nothing - a fix in appearance with a green suite behind it, because a claim
 * that never refuses cannot fail.
 *
 * Flooring the instant to the cadence is the same bucketing the per-policy path gets for free:
 * its anchor is `prevCronOccurrence(cron, tz, now)`, which is already quantised, so every tick in
 * a day shares one anchor and therefore one run id. Here the quantisation has to be explicit, and
 * it is a function of the CADENCE - a 24h cadence yields one id per UTC day, a 1h cadence one per
 * hour - so the id changes exactly as often as the cadence the operator configured, and never
 * pins a host to a single scan for ever (a per-device id with no time component is the failure
 * the `WK-010` decision record rejects: "a device is scanned once ever").
 *
 * Exported and pinned by `wk036_default_cadence_claim.test.ts`, because a bucket derived from the
 * current instant satisfies no property this function promises.
 */
export function cadenceBucketStart(now: Date, hours: number): number {
  const span = Math.max(0.25, Number(hours) || 0) * 3600000;
  return Math.floor(now.getTime() / span) * span;
}

// L3: overlap guard. The tick fires every 5 min but a large-fleet sweep
// (per-device count + last-scan read + create + audit) can run longer —
// without this, two overlapping ticks both observe inflight==0 and insert
// duplicate `requested` rows per device (same pattern as task-timeouts and
// auto-dispatch re-entrant-tick guards).
let schedRunning = false;

export async function scheduleScansByPolicy(now: Date = new Date()): Promise<ScanSchedOutcome> {
  const out: ScanSchedOutcome = { policies: 0, requested: 0, skippedInflight: 0, claimRefused: 0, claimFailed: 0, scopeNote: 'scan_freq policies are per-tenant (override); platform-default scan_frequency_hours covers `default` tenant only' };
  if (shuttingDown) return out; // P2 Task 24: no new scan cycles after shutdown begins
  if (schedRunning) return out; // overlapping tick: the in-flight sweep owns the queue
  schedRunning = true;
  try {
    return await scheduleScansByPolicyInner(now, out);
  } finally {
    schedRunning = false;
  }
}

async function scheduleScansByPolicyInner(now: Date, out: ScanSchedOutcome): Promise<ScanSchedOutcome> {
  const policyCovered = new Set<string>();
  if (!(await isDbAvailable())) return out;
  let pols: any[] = [];
  try {
    // FULL per-tenant feed (never a raw global policy.findMany here — see
    // lib/policy.ts policiesByTenant; lock-tested). Every enabled scan_freq
    // policy sweeps: a tenant with two crons (daily-critical + weekly-full)
    // gets both cadences. Each policy only pulls its OWN tenant's devices
    // (where-clause below), so the global-shaped feed cannot leak across
    // tenants; policyCovered dedups devices swept twice.
    const { policiesByTenant } = await import('../lib/policy.js');
    for (const [, plist] of await policiesByTenant('scan_freq')) pols.push(...plist);
  } catch { return out; }
  for (const p of pols) {
    out.policies++;
    let cfg: any = {};
    try { cfg = typeof p.configJson === 'string' ? JSON.parse(p.configJson) : (p.configJson || {}); } catch { continue; }
    if (!cfg?.cron) continue;
    const anchor = prevCronOccurrence(String(cfg.cron), String(cfg.timezone || 'UTC'), now);
    if (!anchor) continue; // unsupported/malformed cron shape (not daily/weekly) - skipped
    const minCrit = Number.isFinite(Number(cfg.criticality)) && Number(cfg.criticality) > 0 ? Number(cfg.criticality) : 1;
    const group = String(cfg.group || '*');
    let devices: any[] = [];
    try {
      // Paged (no 500-row drop): keyset walk id-asc (`id > lastId`, no
      // skip/take offsets for concurrent enrolls to shift). The walk covers
      // every in-scope device, so order is irrelevant to coverage.
      const where: any = { ...(group === '*' ? {} : { group }), criticality: { gte: minCrit }, ...(p.tenantId ? { tenantId: String(p.tenantId) } : {}) };
      let lastId = '';
      for (;;) {
        const page: any[] = await prisma.device.findMany({
          // R6-4: a tenant's scan policy must only pull that tenant's devices.
          where: { ...where, ...(lastId ? { id: { gt: lastId } } : {}) },
          select: { id: true, hostname: true, group: true },
          orderBy: { id: 'asc' },
          take: 500,
        });
        if (!page.length) break;
        devices.push(...page);
        lastId = page[page.length - 1].id;
        if (page.length < 500) break;
      }
    } catch { continue; }
    for (const d of devices) policyCovered.add(d.id);
    for (const d of devices) {
      try {
        const inflight = await prisma.scan.count({ where: { deviceId: d.id, status: { in: ['requested', 'running'] } } });
        if (inflight > 0) { out.skippedInflight++; continue; }
        const last: any = await prisma.scan.findFirst({ where: { deviceId: d.id, status: 'completed' }, orderBy: { finishedAt: 'desc' }, select: { finishedAt: true } });
        if (last?.finishedAt && new Date(last.finishedAt).getTime() >= anchor.getTime()) continue; // already scanned since this tick

        // ---- WK-010: the ONE-INFLIGHT INVARIANT, claimed rather than cleaned up ----
        //
        // Everything below this point used to be a non-atomic
        // `count` -> `create` -> `findFirst oldest` -> `delete loser`, and the comment above it
        // admitted the count is non-atomic. An agent heartbeat can collect a newly created
        // `requested` row BEFORE the oldest-row check runs, so the "loser" row was already in
        // someone's hands; the delete then removed a scan an agent was about to run, and the
        // duplicate was never counted or audited, so an operator could not tell a normal tick
        // from one that briefly created and deleted a row that had been collected.
        //
        // THE ROW SAID THIS NEEDS A MIGRATION, and it does not. It asked for "a durable unique
        // marker" and assumed the only such marker would be a new partial unique index on `Scan`.
        // One already exists: `OperationRun.id` is the `@id` and is CALLER-DERIVED
        // (`<kind>:<targetId>:<content-hash>` - see `lib/operation-run.ts`), so a plain insert IS
        // the atomic claim, and `onConflict: 'refuse'` is already the DEFAULT for that model. The
        // lease (`owner` + `leaseExpiresAt`) is what keeps a scheduler that died mid-tick from
        // blocking its own device forever, which is the whole reason a naive "insert and give up"
        // claim would have been a different defect.
        //
        // The bucket is the anchor, not the wall clock: a second scheduler running the SAME tick
        // computes the same run id and is refused, while the next tick is a different id and is
        // free. Using `now` here would let a second scheduler a millisecond later claim a
        // different slot and create the duplicate the row is about.
        const runId = `scan_dispatch:${d.id}:${anchor.getTime()}`;
        let scan: any = null;
        let refused = false;
        try {
          const run = await runInTransaction(
            {
              runId,
              kind: 'scan_dispatch',
              targetId: d.id,
              tenantId: p.tenantId ? String(p.tenantId) : null,
              contentHash: `anchor:${anchor.getTime()}`,
              leaseMs: SCAN_DISPATCH_LEASE_MS,
              onConcurrentDuplicate: 'refuse',
            },
            async (ctx: any) => {
              // The re-check is INSIDE the claim, which is the point: the count above is a fast
              // path, and this is the authoritative one. Two schedulers can both pass the count
              // and only one can win the row.
              const stillInflight = await ctx.tx.scan.count({ where: { deviceId: d.id, status: { in: ['requested', 'running'] } } });
              if (stillInflight > 0) return null;
              return ctx.tx.scan.create({ data: { deviceId: d.id, policyId: p.id, status: 'requested' } as any });
            },
            { op: 'scan-dispatch' },
          );
          scan = run.value;
        } catch (e: any) {
          // A refused duplicate THROWS `OPERATION_RUN_BUSY` - it is not a result field, which is
          // why the first version of this code asked for `run.refused` and did not compile. That
          // is a different fact from a claim that failed, and the two are counted apart: "another
          // scheduler owns this host and tick" is a healthy contention outcome, while "the run
          // store was unreadable" means this worker has stopped scheduling without saying so.
          if (String(e?.code || '') === 'OPERATION_RUN_BUSY') refused = true;
          else {
            out.claimFailed++;
            try {
              const { appendAudit } = await import('../modules/audit/routes.js');
              await appendAudit({
                action: 'scan.dispatch_claim_failed', targetType: 'device', targetId: d.id,
                afterJson: { runId, policyId: p.id, anchor: anchor.toISOString(), reason: String(e?.code || e?.message || e).slice(0, 200) },
              } as any);
            } catch { /* the audit is the observable, not the guard */ }
            continue;
          }
        }
        if (refused || !scan) {
          // The REPORTING half the row also named. A refusal is a fact an operator can act on -
          // "another scheduler is already dispatching for this host" is different from "nothing
          // was needed" - and a bound reached silently is this campaign's recurring defect.
          out.claimRefused++;
          try {
            const { appendAudit } = await import('../modules/audit/routes.js');
            await appendAudit({
              action: 'scan.dispatch_claim_refused', targetType: 'device', targetId: d.id,
              afterJson: { runId, policyId: p.id, anchor: anchor.toISOString(), reason: 'another scheduler holds the one-inflight claim for this host and tick' },
            } as any);
          } catch { /* the audit is the observable, not the guard */ }
          continue;
        }
        // The old cleanup is GONE, and leaving it would have been a NEW defect rather than a
        // harmless leftover. It read "oldest requested row wins; a loser deletes its own row" -
        // and after the claim, MY row IS legitimately the only one, so the check could only fire
        // against a row created between my count and my claim... which the claim's own inner
        // re-check already refuses. Worse, its `prisma.scan.delete` is unconditional on the
        // branch: had it ever matched, it would have deleted a scan an agent had already
        // collected, which is the exact failure this row was filed for. A superseded guard kept
        // "just in case" is how a fix gets half-undone by a later edit.
        out.requested++;
        try {
          const { appendAudit } = await import('../modules/audit/routes.js');
          await appendAudit({ action: 'scan.scheduled', targetType: 'scan', targetId: scan?.id || d.id, afterJson: { deviceId: d.id, host: d.hostname, policyId: p.id, policy: p.name, cron: cfg.cron, anchor: anchor.toISOString() } });
        } catch {}
      } catch { /* per-device failure must not stop the sweep */ }
    }
  }
  // Platform-level default cadence (Settings > Scan behavior): scan_frequency_hours
  // covers devices NO scan_freq policy matched (default_scan_group scopes it).
  // This makes those two settings keys REAL instead of stored theater.
  try {
    const s: any = await prisma.platformSetting.findUnique({ where: { key: 'scan_frequency_hours' } });
    const hours = Number(s?.value || 0);
    if (Number.isFinite(hours) && hours >= 1) {
      const gs: any = await prisma.platformSetting.findUnique({ where: { key: 'default_scan_group' } });
      const g = String(gs?.value || '*').trim() || '*';
      const anchor = new Date(now.getTime() - hours * 3600000);
      // Platform settings are global (no tenant column), so the platform
      // default must NOT sweep foreign tenants' hosts: it covers the
      // `default` tenant only. Non-default tenants get scans exclusively via
      // their own scan_freq policies (per-policy path above, R6-4 scoped).
      // No default tenant row → fail closed (scan nothing) rather than fan
      // out across every tenant on the platform.
      const dflt: any = await prisma.tenant.findFirst({ where: { name: 'default' }, select: { id: true } }).catch(() => null);
      if (!dflt?.id) return out;
      // Paged (no 500-row drop): same id-asc keyset walk as the per-policy
      // path above.
      const devs: any[] = [];
      {
        const where: any = { tenantId: dflt.id, ...(g === '*' || g.toLowerCase() === 'all' ? {} : { group: g }) };
        let lastId = '';
        for (;;) {
          const page: any[] = await prisma.device.findMany({
            where: { ...where, ...(lastId ? { id: { gt: lastId } } : {}) },
            select: { id: true, hostname: true },
            orderBy: { id: 'asc' },
            take: 500,
          });
          if (!page.length) break;
          devs.push(...page);
          lastId = page[page.length - 1].id;
          if (page.length < 500) break;
        }
      }
      for (const d of devs) {
        if (policyCovered.has(d.id)) continue;
        try {
          const inflight = await prisma.scan.count({ where: { deviceId: d.id, status: { in: ['requested', 'running'] } } });
          if (inflight > 0) { out.skippedInflight++; continue; }
          const last: any = await prisma.scan.findFirst({ where: { deviceId: d.id, status: 'completed' }, orderBy: { finishedAt: 'desc' }, select: { finishedAt: true } });
          if (last?.finishedAt && new Date(last.finishedAt).getTime() >= anchor.getTime()) continue;

          // ---- WK-036: the SAME claim the per-policy path takes, and the same reporting half ----
          //
          // This path used to be `count` -> `create` -> `findFirst oldest` -> `delete loser`, under
          // a comment that named itself a copy of the guard above. It is a TOCTOU: two ticks can
          // each pass the count, each create, and each delete the other, and an agent heartbeat can
          // collect the "loser" row BEFORE the delete - so the delete removed a scan that was
          // already in someone's hands. The duplicate was then folded into `skippedInflight`, so a
          // brief double-dispatch was indistinguishable from a tick that had nothing to do.
          //
          // The fix is the per-policy path's fix, applied here, and the ORDER of the two
          // corrections matters: the id is BUCKETED FIRST (`cadenceBucketStart`), because this
          // path's `anchor` above is a rolling `now - hours*3600000` and copying the recipe
          // against it would mint a new id per call and guard nothing. `claimRefused` and
          // `claimFailed` are counted SEPARATELY and audited separately, because "another
          // scheduler owns this host and this cadence window" and "this worker has stopped
          // scheduling" are different facts, and folding them is how a refusal becomes a skip.
          const bucketStart = cadenceBucketStart(now, hours);
          const runId = `scan_dispatch_default:${d.id}:${bucketStart}`;
          let scan: any = null;
          let refused = false;
          try {
            const run = await runInTransaction(
              {
                runId,
                kind: 'scan_dispatch',
                targetId: d.id,
                tenantId: dflt.id,
                contentHash: `cadence-bucket:${bucketStart}`,
                leaseMs: SCAN_DISPATCH_LEASE_MS,
                onConcurrentDuplicate: 'refuse',
              },
              async (ctx: any) => {
                // The re-check is INSIDE the claim, which is the point: the count above is a fast
                // path and this is the authoritative one, on the transaction SQLite serialises.
                const stillInflight = await ctx.tx.scan.count({ where: { deviceId: d.id, status: { in: ['requested', 'running'] } } });
                if (stillInflight > 0) return null;
                return ctx.tx.scan.create({ data: { deviceId: d.id, status: 'requested' } as any });
              },
              { op: 'scan-dispatch-platform-default' },
            );
            scan = run.value;
          } catch (e: any) {
            // A refused duplicate THROWS `OPERATION_RUN_BUSY`; it is not a result field. Kept apart
            // from a claim that could not be TAKEN, which is a health signal rather than contention.
            if (String(e?.code || '') === 'OPERATION_RUN_BUSY') refused = true;
            else {
              out.claimFailed++;
              try {
                const { appendAudit } = await import('../modules/audit/routes.js');
                await appendAudit({
                  action: 'scan.dispatch_claim_failed', targetType: 'device', targetId: d.id,
                  afterJson: { runId, source: 'platform-default-cadence', hours, bucketStart: new Date(bucketStart).toISOString(), reason: String(e?.code || e?.message || e).slice(0, 200) },
                } as any);
              } catch { /* the audit is the observable, not the guard */ }
              continue;
            }
          }
          if (refused || !scan) {
            // A refusal is a fact an operator can act on, so it is REPORTED and AUDITED rather
            // than folded into `skippedInflight`, which is what this path used to do with a
            // duplicate it had already created and then deleted.
            out.claimRefused++;
            try {
              const { appendAudit } = await import('../modules/audit/routes.js');
              await appendAudit({
                action: 'scan.dispatch_claim_refused', targetType: 'device', targetId: d.id,
                afterJson: { runId, source: 'platform-default-cadence', hours, bucketStart: new Date(bucketStart).toISOString(), reason: 'another scheduler holds the one-inflight claim for this host and cadence window' },
              } as any);
            } catch { /* the audit is the observable, not the guard */ }
            continue;
          }
          // The oldest-wins cleanup is GONE, for the same reason it was removed above: after the
          // claim this row IS legitimately the only one, and the old `prisma.scan.delete` was
          // unconditional on its branch, so a match would have deleted a scan an agent had already
          // collected - the exact failure the row was filed for. A superseded guard kept "just in
          // case" is how a fix gets half-undone by a later edit.
          out.requested++;
          try {
            const { appendAudit } = await import('../modules/audit/routes.js');
            await appendAudit({ action: 'scan.scheduled', targetType: 'scan', targetId: d.id, afterJson: { deviceId: d.id, host: d.hostname, reason: 'platform-default-cadence', hours, runId } });
          } catch {}
        } catch { /* per-device failure is bounded */ }
      }
    }
  } catch { /* settings unreadable: policy-only behavior */ }
  return out;
}

// Self-scheduling (same test-guarded pattern as task-timeouts / auto-dispatch).
//
// P2 Task 24: armed through the worker registry so `shutdownWorkers()` clears
// it. The latch matters more than the timer here: this worker's output is
// `requested`, a count of scan rows it CREATED. Creating a `requested` row and
// then having the process exit leaves an agent holding a scan cycle that no one
// will ever collect — the exact half-done outcome the sweep was supposed to
// avoid, and `scan-watchdog` only fails it 30 minutes later.
// P2 Task 24: latched by the registry's stop hook, never cleared. This worker's
// output is `requested`, a count of scan rows it CREATED. Creating a
// `requested` row and then having the process exit leaves an agent holding a
// scan cycle no one will ever collect — the half-done outcome the sweep was
// supposed to avoid, and `scan-watchdog` only fails it 30 minutes later.
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function scanSchedulerShuttingDown(): boolean { return shuttingDown; }

if (process.env.NODE_ENV !== 'test') {
  const run = () => scheduleScansByPolicy().catch((e) => console.warn('[scan-scheduler] sweep failed', String(e).slice(0, 200)));
  registerWorker({
    name: 'scan-scheduler',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('scan-scheduler', run, { firstDelayMs: 60 * 1000, intervalMs: 5 * 60 * 1000 }),
  });
}
