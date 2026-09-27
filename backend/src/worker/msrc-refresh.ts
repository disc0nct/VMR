/**
 * Round-6: MSRC CVE->KB mapping worker.
 *
 * Persists CVE->fix-KB rows into the Patch table (os 'windows', pkg = the
 * catalog CPE family, fixedVersion 'KB<digits>', source 'msrc') by querying
 * the Security Update Guide (kb-lookup.lookupKbsCached). evaluateWindowsOs
 * consults those rows against the agent-reported installed-KB inventory and
 * auto-closes '*'-rule findings the host already has fixed as false_positive.
 *
 * Paced (never a fleet-wide flood against MSRC) and negative-cached: CVEs the
 * guide has no articles for get a 'msrc-none' marker row so we stop refetching
 * them. Batch + env gate: MSRC_DISABLED=1 to stop egress entirely;
 * MSRC_REFRESH_BATCH to size a run (default 20 CVEs / 10-minute tick).
 *
 * ---------------------------------------------------------------------------
 * P2 Task 20: the claim, the mapping identity, and the terminal quarantine.
 *
 * WHAT WAS ACTUALLY WRONG, MEASURED (2026-09-26, this file, against a real
 * provisioned test database; the numbers are in the task report):
 *
 *   1. Two CONCURRENT workers on one CVE each ran the external lookup and each
 *      INSERTED the same Patch row: 2 rows, 2 lookups. The duplicate guard was
 *      a `findFirst` immediately before a `create`, and NO DATABASE CONSTRAINT
 *      refused the second insert - a bare second `patch.create` with the same
 *      values was accepted. So the table grows by one duplicate per racing
 *      worker per cycle, for ever, and the `catch` around the create was
 *      written for a unique-index violation that does not exist.
 *   2. A POISON row (the lookup always throws) was re-queried on every cycle:
 *      4 cycles, 4 lookups, `pending` never clearing, no attempt counter, no
 *      backoff, and no record anywhere an operator could find.
 *   3. A CVE id the SUG parser rejects was `continue`d IN SILENCE while still
 *      consuming a slot of the bounded run. With limit 1 the malformed row took
 *      the whole budget: `pending: 2, checked: 0, lookups: []` - the valid CVE
 *      behind it got nothing, and neither row left a trace.
 *
 * The claim was also process-local: `let running` is a module boolean, so a
 * second backend process had no way to see that the first was already looking
 * this CVE up.
 *
 * THE FIX, in three parts.
 *   - A durable claim per CVE (MsrcClaim.cveId UNIQUE) carrying owner, lease,
 *     attempts and backoff, so ownership is a fact a second process can read.
 *   - A unique mapping identity stamped on every row this worker publishes
 *     (Patch.msrcMappingKey), so a duplicate publication is refused BY THE
 *     DATABASE and not by a read that can be raced. This is the belt to the
 *     claim's braces: if a lease expires under a slow lookup and a second
 *     worker takes over, both derive the SAME identity and the second
 *     publication is a no-op rather than a duplicate row.
 *   - Malformed ids are QUARANTINED terminally with a persisted reason, and
 *     quarantining does not consume the run's lookup budget, so one bad row can
 *     no longer starve the valid rows behind it.
 *
 * NOT WEAKENED: the mapping derivation itself (msrcFamilyForProduct, the
 * ^\d{5,8}$ KB guard, and the 'msrc'/'msrc-none' sources evaluateWindowsOs
 * reads) is the Round-6 logic, moved into a function and not altered. This task
 * changes who may run the lookup and what the database will accept - never which
 * mappings count as valid.
 */
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import { prisma, isDbAvailable } from '../lib/prisma.js';
import { lookupKbsCached } from '../modules/intel/kb-lookup.js';
import { msrcFamilyForProduct } from '../lib/msrc-kb.js';
import { isSqliteUrl, stringifyJsonField } from '../lib/db.js';
import { registerWorker, scheduleWorkerTick } from './worker-registry.js';

const PACE_MS = 260; // stay well under anonymous SUG rate limits

/** Process-local overlap guard. NOT mutual exclusion - that is MsrcClaim. */
let running = false;

/* -------------------------------------------------------------------------- */
/* The vocabulary                                                             */
/* -------------------------------------------------------------------------- */

export const MSRC_CLAIM_STATES = ['pending', 'running', 'checked', 'quarantined'] as const;
export type MsrcClaimState = (typeof MSRC_CLAIM_STATES)[number];

/** The Patch sources this worker owns. Nothing else writes these. */
export const MSRC_SOURCES = ['msrc', 'msrc-none'] as const;

/** The negative-cache marker row: one per CVE the guide has no articles for. */
const NONE_PKG = '-';
const NONE_FIXED_VERSION = 'none';

/**
 * The quarantine key namespace for a star patch whose vulnerability carries no
 * usable CVE id at all. A real CVE id always starts with `CVE-`, so this can
 * never collide with one, and it is stable, so the row is still findable.
 */
const UNIDENTIFIED_PREFIX = 'no-cve-id:';

/**
 * THE STRICT SUG ID PARSER, and the one place the format guard lives.
 *
 * The width (4..7 digits) is the Round-6 SUG contract and is deliberately NOT
 * widened here: widening it would change WHICH CVEs are looked up, which is a
 * Round-6 decision and not this task's. What this task changes is that a
 * rejection is no longer invisible - it becomes a durable quarantine with a
 * persisted reason. (Found while building this: an 8-digit suffix is rejected by
 * the guard, and used to disappear without a trace.)
 */
const CVE_PATTERN = /^CVE-\d{4}-\d{4,7}$/;

/** The canonical CVE id, or null when this worker must not ask MSRC about it. */
export function parseMsrcCveId(raw: unknown): string | null {
  const text = typeof raw === 'string' ? raw.trim() : '';
  return CVE_PATTERN.test(text) ? text : null;
}

/** Why a CVE can never be looked up. Persisted on the claim, so it is findable. */
export function msrcQuarantineReason(raw: unknown): string {
  const text = typeof raw === 'string' ? raw.trim() : '';
  if (!text) return 'NO_CVE_ID';
  return `MALFORMED_CVE_ID:${text.slice(0, 64)}`;
}

/**
 * THE NATURAL KEY OF A MAPPING ROW - what goes in `Patch.msrcMappingKey`.
 *
 * WHAT MAKES TWO ROWS "THE SAME MAPPING": the same vulnerability, from the same
 * source, naming the same product family, fixing it with the same KB. That is
 * the entire semantic content of an msrc Patch row - the sentence "this CVE is
 * fixed by this KB for this family" - so the key is those four fields and not
 * one more.
 *
 * WHY IT IS NOT TOO WIDE (a key that is too wide silently fails to dedup):
 *   - `pkg` is in it. MSRC answers one CVE with articles for MANY product
 *     families - a Windows 7 row and a Windows Server 2008 R2 row for the same
 *     KB. Without the family the key merges two different facts and LOSES one,
 *     which is what the existing msrc-refresh test guards by seeding
 *     '4500327'/Windows 7 and 'KB4500327'/Server 2008.
 *   - `fixedVersion` is in it. One family's fix is a SET of KBs; without it the
 *     key keeps only the first and silently discards the rest.
 *   - `source` is in it, so a real mapping and the negative 'msrc-none' marker
 *     can never be the same row even though both name one CVE.
 *
 * WHY IT IS NOT TOO NARROW (a key that is too narrow silently merges distinct
 * facts, and here it would DROP them):
 *   - `vulnerabilityId` is in it. Two DIFFERENT CVEs are routinely fixed by the
 *     same KB for the same family. A key of (source, pkg, fixedVersion) alone
 *     would refuse the second CVE's row and lose a real mapping - silently,
 *     because a refused insert looks exactly like a duplicate.
 *   - The claim table is keyed by `cveId` while this key is built from
 *     `vulnerabilityId`, and that asymmetry is deliberate rather than
 *     accidental. The CLAIM is the unit of external WORK and is keyed by the
 *     CVE-scoped identity the SUG is queried with, so it survives a re-import
 *     that mints a new cuid. The MAPPING is a Patch row and is row-scoped by
 *     construction, because that is what Patch rows are. Together they are
 *     airtight: `Vulnerability.cveId` is already @unique, so at most one claim
 *     exists per CVE, and at most one Patch row exists per
 *     (vulnerability, source, family, KB).
 *   - It is NULL on every other producer's rows, which is what makes it safe to
 *     add: NULLs are distinct in a unique index on both providers, so the nvd /
 *     rhsa / sync-windows-cves writers and the direct fixture seeding in
 *     src/lib/msrc-oracle.test.ts are entirely unconstrained and this migration
 *     cannot fail on a database that already holds msrc duplicates.
 */
export function msrcMappingKey(vulnerabilityId: string, source: string, pkg: string, fixedVersion: string): string {
  return `${vulnerabilityId}|${source}|${pkg}|${fixedVersion}`;
}

/* -------------------------------------------------------------------------- */
/* Lease and backoff                                                          */
/* -------------------------------------------------------------------------- */

/**
 * How long one lookup's claim is honoured. It is NOT a cap on how long a lookup
 * may take: it is a statement about the OWNER ("this process is still working on
 * it"), and a lease that expires means the owner stopped renewing - it died, was
 * killed, or the machine went away. Stealing from a live owner would be worse
 * than duplicating the work, so the lease is generous (a paced SUG lookup is
 * sub-second) and the DUPLICATE PUBLICATION is made harmless by the unique
 * mapping identity rather than by trying to prevent it.
 */
export const MSRC_CLAIM_LEASE_MS = 120_000;

/** First backoff after a failure, doubling, capped at six hours. */
export const MSRC_BACKOFF_BASE_MS = 60_000;
export const MSRC_BACKOFF_MAX_MS = 6 * 60 * 60 * 1000;

/** `attempts` is the count of PRIOR failures, so the first retry waits BASE. */
export function msrcBackoffMs(attempts: number): number {
  const n = Math.max(1, Math.floor(Number(attempts) || 1));
  return Math.min(MSRC_BACKOFF_MAX_MS, MSRC_BACKOFF_BASE_MS * 2 ** (n - 1));
}

/**
 * ONE identity per PROCESS, not per cycle: a lease taken by an earlier cycle of
 * the same process is still that process's to renew, and two processes must
 * never share an owner string.
 */
export const MSRC_WORKER_OWNER = `${os.hostname() || 'host'}:${process.pid}:${randomUUID().slice(0, 8)}`;

/* -------------------------------------------------------------------------- */
/* Claim primitives - the seams this task introduces                          */
/* -------------------------------------------------------------------------- */

export interface MsrcClaimRef {
  cveId: string;
  vulnerabilityId?: string | null;
}

export interface MsrcClaimSnapshot {
  id: string;
  cveId: string;
  state: MsrcClaimState | string;
  owner: string | null;
  leaseExpiresAt: Date | null;
  attempts: number;
  nextAttemptAt: Date | null;
  reason: string | null;
}

/** A claim is claimable when idle, when previously CHECKED, or when its lease expired. */
const CLAIMABLE_STATES: string[] = ['pending', 'checked'];

function asSnapshot(row: any): MsrcClaimSnapshot {
  return {
    id: String(row.id),
    cveId: String(row.cveId),
    state: String(row.state),
    owner: row.owner == null ? null : String(row.owner),
    leaseExpiresAt: row.leaseExpiresAt ?? null,
    attempts: Number(row.attempts ?? 0),
    nextAttemptAt: row.nextAttemptAt ?? null,
    reason: row.reason == null ? null : String(row.reason),
  };
}

/**
 * Claim the CVE for `owner` until `now + ttlMs`.
 *
 * THE ATOMIC PART IS THE `updateMany`, not the read that precedes it: the WHERE
 * carries the same predicate as the state change, so the compare and the swap
 * are one statement and exactly one caller can ever move a claim out of a
 * claimable state. A read-then-write - the shape the ingest queue's
 * process-local Set had - is precisely the bug this replaces.
 *
 * A `running` claim is claimable only once its lease has EXPIRED, and a
 * `quarantined` claim is never claimable, which is what makes the quarantine
 * terminal rather than advisory. A `checked` claim IS claimable on purpose: a
 * mapping row deleted out from under it must be re-derived rather than silently
 * never looked up again.
 */
export async function claimMsrcRow(
  claim: MsrcClaimRef,
  owner: string,
  now: number,
  ttlMs: number,
): Promise<{ acquired: boolean; claim: MsrcClaimSnapshot | null }> {
  const at = new Date(now);
  const updated = await prisma.msrcClaim.updateMany({
    where: {
      cveId: claim.cveId,
      OR: [
        { state: { in: CLAIMABLE_STATES } },
        { state: 'running', leaseExpiresAt: { lte: at } },
      ],
    },
    data: { state: 'running', owner, leaseExpiresAt: new Date(now + Math.max(1, ttlMs)) },
  });
  const row = await prisma.msrcClaim.findUnique({ where: { cveId: claim.cveId } });
  if (Number(updated?.count ?? 0) !== 1) return { acquired: false, claim: row ? asSnapshot(row) : null };
  return { acquired: true, claim: row ? asSnapshot(row) : null };
}

/**
 * Ensure a claim row exists. `create` is attempted FIRST and a losing racer
 * simply reads the winner's row, so two workers cannot each believe they
 * created the claim, and no existing state is ever reset here.
 */
export async function ensureMsrcClaim(claim: MsrcClaimRef, now: number): Promise<MsrcClaimSnapshot | null> {
  try {
    const created = await prisma.msrcClaim.create({
      data: {
        cveId: claim.cveId,
        vulnerabilityId: claim.vulnerabilityId ?? null,
        state: 'pending',
        createdAt: new Date(now),
        updatedAt: new Date(now),
      },
    });
    return asSnapshot(created);
  } catch {
    const existing = await prisma.msrcClaim.findUnique({ where: { cveId: claim.cveId } });
    if (!existing) return null;
    // Keep the pointer fresh if the claim was made against an older
    // vulnerability row. Best effort: a stale pointer costs nothing.
    if (claim.vulnerabilityId && existing.vulnerabilityId !== claim.vulnerabilityId) {
      await prisma.msrcClaim
        .update({ where: { cveId: claim.cveId }, data: { vulnerabilityId: claim.vulnerabilityId } })
        .catch(() => undefined);
    }
    return asSnapshot(existing);
  }
}

/**
 * Terminal quarantine for a CVE that can never be looked up. The reason is
 * PERSISTED, so "which CVEs did this worker give up on, and why" is a query
 * rather than an inference from the absence of Patch rows.
 */
export async function quarantineMsrcClaim(claim: MsrcClaimRef, reason: string, now: number): Promise<void> {
  await ensureMsrcClaim(claim, now);
  await prisma.msrcClaim
    .update({
      where: { cveId: claim.cveId },
      data: {
        state: 'quarantined',
        owner: null,
        leaseExpiresAt: null,
        nextAttemptAt: null,
        reason: reason.slice(0, 300),
        updatedAt: new Date(now),
      },
    })
    .catch(() => undefined);
}

/** Terminal success. Written only AFTER the mapping rows have been committed. */
export async function completeMsrcClaim(claim: MsrcClaimRef, mappings: MsrcMapping[], now: number): Promise<void> {
  await prisma.msrcClaim
    .update({
      where: { cveId: claim.cveId },
      data: {
        state: 'checked',
        owner: null,
        leaseExpiresAt: null,
        nextAttemptAt: null,
        reason: null,
        mappingsJson: stringifyJsonField(mappings, isSqliteUrl()),
        checkedAt: new Date(now),
        updatedAt: new Date(now),
      },
    })
    .catch(() => undefined);
}

/**
 * A failed attempt. The count goes up, a backoff is scheduled, the reason is
 * kept, and the claim returns to `pending` so any worker can take it once the
 * backoff has passed.
 *
 * Nothing here is terminal - a transient SUG outage must not permanently lose a
 * CVE - but the attempt count and the backoff are what make a poison row stop
 * consuming an egress slot every cycle and become visible to an operator.
 */
export async function failMsrcClaim(claim: MsrcClaimRef, reason: string, now: number): Promise<number> {
  const current = await prisma.msrcClaim.findUnique({ where: { cveId: claim.cveId } });
  const attempts = Number(current?.attempts ?? 0) + 1;
  await prisma.msrcClaim
    .update({
      where: { cveId: claim.cveId },
      data: {
        state: 'pending',
        owner: null,
        leaseExpiresAt: null,
        attempts,
        nextAttemptAt: new Date(now + msrcBackoffMs(attempts)),
        reason: reason.slice(0, 300),
        updatedAt: new Date(now),
      },
    })
    .catch(() => undefined);
  return attempts;
}

/* -------------------------------------------------------------------------- */
/* The mapping publication                                                     */
/* -------------------------------------------------------------------------- */

export interface MsrcMapping {
  pkg: string;
  kb: string;
}

/**
 * The Round-6 derivation, unchanged: the catalog CPE family plus the KB digits,
 * with malformed KBs and unrecognised products dropped. Extracted so the claim
 * can record what it published without duplicating the logic - NOT so it can
 * differ from it. Output is sorted so the mapping recorded on the claim is
 * deterministic; the SET is unchanged.
 */
export function msrcMappingsFromArticles(articles: unknown): MsrcMapping[] {
  const rows = new Map<string, MsrcMapping>();
  for (const a of (Array.isArray(articles) ? articles : []) as any[]) {
    const kb = String(a?.kb || '').replace(/^KB/i, '');
    if (!/^\d{5,8}$/.test(kb)) continue;
    const fam = msrcFamilyForProduct(String(a?.product || ''));
    if (!fam) continue;
    rows.set(`${fam}|${kb}`, { pkg: fam, kb: `KB${kb}` });
  }
  return [...rows.values()].sort((a, b) => (a.pkg === b.pkg ? a.kb.localeCompare(b.kb) : a.pkg.localeCompare(b.pkg)));
}

export type MsrcPublishOutcome = 'inserted' | 'duplicate' | 'failed';

/**
 * Publish one mapping row, keyed by the identity the worker actually derived.
 *
 * The UNIQUE `msrcMappingKey` is what makes a repeated publication benign, so
 * the duplicate is detected BY THE DATABASE and reported as such, rather than
 * being pre-empted by a read that another worker can interleave with.
 *
 * `duplicate` and `failed` are kept apart deliberately. A unique-index
 * violation means the row is already there and the outcome is correct; any
 * OTHER error means the write did not happen, and reporting that as a duplicate
 * would be a dedup that silently drops a row it should have kept.
 */
export async function publishMsrcMapping(input: {
  vulnerabilityId: string;
  source: 'msrc' | 'msrc-none';
  pkg: string;
  fixedVersion: string;
}): Promise<MsrcPublishOutcome> {
  const key = msrcMappingKey(input.vulnerabilityId, input.source, input.pkg, input.fixedVersion);
  try {
    await prisma.patch.create({
      data: {
        vulnerabilityId: input.vulnerabilityId,
        os: 'windows',
        pkg: input.pkg,
        fixedVersion: input.fixedVersion,
        source: input.source,
        msrcMappingKey: key,
      },
    });
    return 'inserted';
  } catch {
    try {
      const existing = await prisma.patch.findFirst({ where: { msrcMappingKey: key } });
      return existing ? 'duplicate' : 'failed';
    } catch {
      return 'failed';
    }
  }
}

/* -------------------------------------------------------------------------- */
/* The run                                                                     */
/* -------------------------------------------------------------------------- */

export interface MsrcRefreshStats {
  checked: number;
  kbRows: number;
  noneRows: number;
  failed: number;
  pending: number;
  /** Terminal, persisted, never retried. */
  quarantined: number;
  /** Candidates whose claim another owner is holding under a live lease. */
  held: number;
  /** Candidates skipped because a backoff has not elapsed. */
  backedOff: number;
}

export async function refreshMsrcKbMap(opts?: { limit?: number; only?: string[] }): Promise<MsrcRefreshStats> {
  const out: MsrcRefreshStats = { checked: 0, kbRows: 0, noneRows: 0, failed: 0, pending: 0, quarantined: 0, held: 0, backedOff: 0 };
  if (shuttingDown) return out; // P2 Task 24: no new claim rows once shutdown begins
  if (!(await isDbAvailable())) return out;
  const limit = Math.max(1, Math.min(200, Number(opts?.limit ?? process.env.MSRC_REFRESH_BATCH ?? 20) || 20));
  // Pending = windows '*' rules whose CVE has neither an msrc row nor a none marker.
  // Paged (no 10k silent truncation): keyset walk over the distinct star
  // vulnerabilityIds (`vulnerabilityId > last`, no skip/take offsets for
  // concurrent patch inserts to shift).
  const starPatches: any[] = [];
  {
    let last = '';
    for (;;) {
      const page: any[] = await prisma.patch.findMany({ where: { os: 'windows', fixedVersion: '*', ...(last ? { vulnerabilityId: { gt: last } } : {}) }, select: { vulnerabilityId: true }, take: 2000, distinct: ['vulnerabilityId'], orderBy: { vulnerabilityId: 'asc' } } as any);
      if (!page.length) break;
      starPatches.push(...page);
      last = String(page[page.length - 1]?.vulnerabilityId || '');
      if (!last) break; // empty id would re-walk the same page forever
      if (page.length < 2000) break;
    }
  }
  const starIds = [...new Set(starPatches.map((s) => String(s?.vulnerabilityId || '')).filter(Boolean))];
  // Already-mapped computed with an IN over the star set - a full findMany with
  // a take-cap silently DROPS mapped rows once the KB table outgrows it (live
  // drain 2026-09-15: 22.3k msrc rows > 20k take => 820 CVEs re-checked forever).
  //
  // This set stays the authority on "already published", deliberately not the
  // claim's `checked` state: it reads the mapping rows themselves, so a row
  // deleted out from under a checked claim makes the CVE a candidate again
  // instead of a CVE that is never looked up again.
  let have = new Set<string>();
  for (let i = 0; i < starIds.length; i += 900) {
    const chunk = starIds.slice(i, i + 900);
    const mapped: any[] = await prisma.patch.findMany({ where: { source: { in: [...MSRC_SOURCES] }, vulnerabilityId: { in: chunk } }, select: { vulnerabilityId: true }, distinct: ['vulnerabilityId'] } as any);
    for (const m of mapped) have.add(String(m.vulnerabilityId));
  }
  const onlySet = opts?.only?.length ? new Set(opts.only) : null;
  const candidates = starIds.filter((vid) => !have.has(vid) && (!onlySet || onlySet.has(vid)));
  out.pending = candidates.length;

  // The lookup budget is spent ONLY by claims this run actually took. A
  // quarantined, held or backed-off candidate must not starve a valid one behind
  // it - measured pre-fix: a malformed id consumed the whole limit-1 run and the
  // valid CVE behind it was never looked up.
  let claimed = 0;
  // Candidates LOOKED AT per cycle are bounded separately, so a large set of
  // backed-off poison rows cannot turn one cycle into an unbounded number of
  // claim reads. `out.pending` above still reports the true candidate count.
  const scanCap = Math.max(limit * 20, 500);
  let scanned = 0;

  for (const vid of candidates) {
    if (claimed >= limit || scanned >= scanCap) break;
    scanned++;
    const startedAt = Date.now();
    const vuln: any = await prisma.vulnerability.findUnique({ where: { id: vid }, select: { cveId: true } });
    const cveId = parseMsrcCveId(vuln?.cveId);
    if (!cveId) {
      // Terminal, persisted, and FREE - it does not consume the lookup budget.
      // A cveId the SUG contract rejects is a data defect no retry can fix, so
      // re-reading it every cycle is pure loss, and the row used to vanish
      // without a trace while taking a slot with it.
      await quarantineMsrcClaim(
        { cveId: String(vuln?.cveId ?? '').trim() || `${UNIDENTIFIED_PREFIX}${vid}`, vulnerabilityId: vid },
        msrcQuarantineReason(vuln?.cveId),
        startedAt,
      );
      out.quarantined++;
      continue;
    }
    const ref: MsrcClaimRef = { cveId, vulnerabilityId: vid };
    const existing = await ensureMsrcClaim(ref, startedAt);
    if (!existing) continue;
    if (existing.state === 'quarantined') { out.quarantined++; continue; }
    if (existing.nextAttemptAt && existing.nextAttemptAt.getTime() > startedAt) { out.backedOff++; continue; }

    const lease = await claimMsrcRow(ref, MSRC_WORKER_OWNER, startedAt, MSRC_CLAIM_LEASE_MS);
    if (!lease.acquired) { out.held++; continue; }

    claimed++;
    out.checked++;
    try {
      const res = await lookupKbsCached(cveId);
      const rows = msrcMappingsFromArticles(res?.articles);
      if (rows.length) {
        for (const r of rows) {
          const outcome = await publishMsrcMapping({ vulnerabilityId: vid, source: 'msrc', pkg: r.pkg, fixedVersion: r.kb });
          if (outcome === 'inserted') out.kbRows++;
          else if (outcome === 'failed') throw new Error(`msrc mapping write failed for ${cveId} ${r.pkg} ${r.kb}`);
        }
      } else {
        const outcome = await publishMsrcMapping({ vulnerabilityId: vid, source: 'msrc-none', pkg: NONE_PKG, fixedVersion: NONE_FIXED_VERSION });
        if (outcome === 'inserted') out.noneRows++;
        else if (outcome === 'failed') throw new Error(`msrc negative-cache write failed for ${cveId}`);
      }
      // The terminal state is written only AFTER the rows are committed, so a
      // `checked` claim can never be a claim whose mapping does not exist.
      await completeMsrcClaim(ref, rows, Date.now());
    } catch (e: any) {
      out.failed++;
      await failMsrcClaim(ref, e?.message || 'msrc lookup failed', Date.now());
    }
    await new Promise((r) => setTimeout(r, PACE_MS));
  }
  // A run that only quarantined is still an auditable event: it changed durable
  // state (terminal claim rows) and an operator needs to see that.
  if (out.checked || out.quarantined) {
    try {
      const { appendAudit } = await import('../modules/audit/routes.js');
      await appendAudit({ action: 'msrc.map_refresh', targetType: 'system', targetId: 'msrc', afterJson: { ...out } });
    } catch {}
  }
  return out;
}

let scheduled = false;
export function startMsrcRefresh() {
  if (scheduled) return;
  scheduled = true;
  if (process.env.NODE_ENV === 'test') return; // QA F2.4: never egress/write from test workers
  if (process.env.MSRC_DISABLED === '1') return;
  const tick = async () => {
    if (running || shuttingDown) return;
    running = true;
    try { await refreshMsrcKbMap(); } catch {} finally { running = false; }
  };
  // First pass shortly after boot (let ingest/health settle), then a slow drip.
  // P2 Task 24: armed through the worker registry. This tick writes claim rows
  // (`completeMsrcClaim` / `failMsrcClaim`) after per-CVE egress, so a run cut
  // short by the drain window would leave a `checked` claim with no mapping
  // behind it — which `msrc-claim.test.ts` already treats as the one state that
  // must never exist.
  registerWorker({
    name: 'msrc-refresh',
    stop: () => { shuttingDown = true; },
    timers: scheduleWorkerTick('msrc-refresh', () => { void tick(); }, {
      firstDelayMs: 90_000,
      intervalMs: 10 * 60_000,
      unref: true,
    }),
  });
}

/** P2 Task 24. Latched by the registry's stop hook; never cleared. */
let shuttingDown = false;
/** Test-only reader; production has no way to clear the latch. */
export function msrcRefreshShuttingDown(): boolean { return shuttingDown; }

startMsrcRefresh();
