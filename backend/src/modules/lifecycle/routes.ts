import { Router } from 'express';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDurableWrite, parseJsonField } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { appendAudit } from '../audit/routes.js';
import { resolveTenantScope, unresolvedScopeResponse, type TenantScope } from '../../lib/tenant.js';
import { resolveIdentity, evaluateWindowsOs, DETECTOR_ALIAS } from '../../lib/lifecycle-sync.js';
import { lookupKbsCached } from '../intel/kb-lookup.js';
import multer from 'multer';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { getFetchStatus, ingestMsu, MsuUploadRejected, type FetchJobSnapshot } from '../../lib/msu-fetch.js';
import { getMsuJob, latestMsuJobForKb, isMsuJobActive, submitMsuFetchJob } from '../../lib/msu-job.js';
import { isDirectMsuFileUrl } from '../../lib/msu-egress.js';
// Side-effect: weekly endoflife.date refresh cron (module-level timers, skipped in test)
import '../../worker/lifecycle-feed.js';

export const lifecycleRouter = Router();

// GET / — JSON index of the available lifecycle subpaths (the root was a
// bare 404; consoles and SOAR clients discover the surface from here).
// Same Analyst+ read gate as the sibling endpoints.
lifecycleRouter.get(
  '/',
  asyncHandler(authRequired),
  requireRole('SuperAdmin', 'TenantAdmin', 'Operator', 'Analyst'),
  asyncHandler(async (_req, res) => {
    res.json({
      service: 'lifecycle',
      routes: [
        { path: 'summary', method: 'GET', description: 'Fleet lifecycle rollup (EOL share, KEV-on-EOL, exception coverage)' },
        { path: 'releases', method: 'GET', description: 'LifecycleRelease catalog (?product=)' },
        { path: 'horizons', method: 'GET', description: 'Approaching-EOL devices ordered by urgency (?within=90|180|365)' },
        { path: 'kb-lookup/:cveId', method: 'GET', description: 'Windows update KB articles for a CVE (?deviceId= ranks for the host)' },
        { path: 'feed', method: 'GET', description: 'endoflife.date sync freshness' },
        { path: 'exceptions', method: 'GET', description: 'EOL exceptions (?deviceId=)' },
        { path: 'exceptions', method: 'POST', description: 'Create a per-device EOL exception (Operator+)' },
        { path: 'exceptions/:id/approve', method: 'POST', description: 'Second-human quorum approval (Operator+)' },
        { path: 'evaluate/:deviceId', method: 'POST', description: 'Manual Windows-OS lifecycle evaluation (Operator+)' },
        { path: 'kb-fetch/:kb', method: 'POST', description: 'Accept an MSU fetch (Operator+; 202 + durable jobId, the transfer runs in the background)' },
        { path: 'kb-fetch/job/:jobId', method: 'GET', description: 'Poll an accepted MSU fetch job by its durable id (Operator+)' },
        { path: 'kb-fetch/:kb', method: 'GET', description: 'Poll MSU fetch status by KB (Operator+)' },
        { path: 'msu-upload', method: 'POST', description: "Air-gap MSU upload, field 'msu' + optional 'kb' (Operator+, 2 GB cap)" },
      ],
    });
  })
);

// LifecycleRelease catalog (seeded from prisma/lifecycle-snapshot.json via
// `npm run seed:lifecycle`). Analyst+ read — Auditor/Viewer are excluded.
lifecycleRouter.get(
  '/releases',
  asyncHandler(authRequired),
  requireRole('SuperAdmin', 'TenantAdmin', 'Operator', 'Analyst'),
  asyncHandler(async (req, res) => {
    const product = (req.query.product as string | undefined)?.trim() || undefined;
    const releases = await withDb(
      () =>
        prisma.lifecycleRelease.findMany({
          where: product ? { product } : undefined,
          orderBy: [{ product: 'asc' }, { cycle: 'asc' }],
        }),
      () => []
    );
    res.json({ releases });
  })
);

// --- Fleet rollup + replacement horizons (SOAR-ready, Analyst+ read) ---

const READ_ROLES = ['SuperAdmin', 'TenantAdmin', 'Operator', 'Analyst'] as const;
const LIFECYCLE_STATES = ['supported', 'approaching_eol', 'eol_grace', 'eol', 'extended_support', 'unknown'] as const;
const HORIZON_WINDOWS = [90, 180, 365];

// fleetPctEol/meanDaysPastEol: percent/mean rounded to 1 decimal;
// exceptionCoverage: 0-1 fraction rounded to 3 decimals (documented shapes).
function round1(n: number): number {
  return Math.round(n * 10) / 10;
}
function round3(n: number): number {
  return Math.round(n * 1000) / 1000;
}

// GET /feed — weekly endoflife.date sync freshness (Analyst+ read).
// Null-safe for the EOL page: 503 when the DB is down (page renders nothing).
lifecycleRouter.get(
  '/feed',
  asyncHandler(authRequired),
  requireRole(...READ_ROLES),
  asyncHandler(async (_req, res) => {
    if (!(await isDbAvailable())) return res.status(503).json({ error: 'Lifecycle feed requires DB' });
    try {
      const { getFeedStatus } = await import('../../worker/lifecycle-feed.js');
      res.json(await getFeedStatus());
    } catch {
      res.status(503).json({ error: 'Lifecycle feed unavailable' });
    }
  })
);

// GET /summary — fleet lifecycle rollup. Each section is a single query
// (devices, findings count, exceptions — no N+1 per device). controlCoverage
// stays literally null: compensating-control mapping is a follow-up, and the
// house honesty rule forbids faking a zero there.
lifecycleRouter.get(
  '/summary',
  asyncHandler(authRequired),
  requireRole(...READ_ROLES),
  asyncHandler(async (req, res) => {
    // P1 Task 5: gate the rollup BEFORE the first query — the tenant predicate
    // below is mandatory unless the scope is an explicit platform view.
    const allowed = await requireScope(req, res);
    if (!allowed) return;
    const { tenantId } = allowed;
    const summary = await withDb(async () => {
      const deviceWhere: any = {};
      if (tenantId) deviceWhere.tenantId = tenantId;
      const devices: any[] = await prisma.device.findMany({
        where: deviceWhere,
        select: { id: true, lifecycleState: true, daysSinceEol: true },
      });
      const eolDevices = devices.filter((d: any) => d.lifecycleState === 'eol');
      const fleetPctEol = devices.length ? round1((eolDevices.length / devices.length) * 100) : 0;
      const eolDays = eolDevices
        .map((d: any) => d.daysSinceEol)
        .filter((n: any) => typeof n === 'number' && Number.isFinite(n));
      const meanDaysPastEol = eolDays.length ? round1(eolDays.reduce((a: number, b: number) => a + b, 0) / eolDays.length) : 0;

      // OPEN KEV findings on eol devices. Detector findings (EOL-* / lifecycle-detector)
      // are lifecycle verdicts, not vulnerabilities, and must not count. The detector
      // exclusion runs in JS (vuln/routes.ts GET / join style): a SQL `NOT` over a list
      // hits three-valued logic on NULL aliases (LIKE on NULL → NULL → row dropped).
      const kevFindings: any[] = await prisma.finding.findMany({
        where: { status: 'open', device: { lifecycleState: 'eol' }, ...(tenantId ? { tenantId } : {}) },
        include: { vulnerability: { select: { kev: true, cveId: true, aliases: true } } },
      });
      const kevOnEol = kevFindings.filter((f: any) =>
        f.vulnerability?.kev === true &&
        !String(f.vulnerability.cveId || '').startsWith('EOL-') &&
        !String(f.vulnerability.aliases || '').includes(DETECTOR_ALIAS)
      ).length;

      let exceptionCoverage = 0;
      if (eolDevices.length) {
        const excRows: any[] = await prisma.eolException.findMany({
          where: { deviceId: { in: eolDevices.map((d: any) => d.id) } },
        });
        const covered = excRows.filter((row: any) => exceptionActiveState(row).active).length;
        exceptionCoverage = round3(covered / eolDevices.length);
      }

      const byState: Record<string, number> = {};
      for (const s of LIFECYCLE_STATES) byState[s] = 0;
      for (const d of devices) if (d.lifecycleState in byState) byState[d.lifecycleState]++;

      return {
        fleetPctEol,
        meanDaysPastEol,
        kevOnEol,
        exceptionCoverage,
        controlCoverage: null, // compensating-control mapping: follow-up
        byState,
        generatedAt: new Date().toISOString(),
      };
    }, () => ({
      fleetPctEol: 0,
      meanDaysPastEol: 0,
      kevOnEol: 0,
      exceptionCoverage: 0,
      controlCoverage: null, // compensating-control mapping: follow-up
      byState: { supported: 0, approaching_eol: 0, eol_grace: 0, eol: 0, extended_support: 0, unknown: 0 },
      generatedAt: new Date().toISOString(),
    }));
    res.json(summary);
  })
);

// GET /horizons?within=90|180|365 — approaching_eol devices ordered by urgency.
// Purely lifecycle-based: no exception filtering. Device does not store cycle,
// so identity (and eolDate) come from the shared resolveIdentity + release rows.
lifecycleRouter.get(
  '/horizons',
  asyncHandler(authRequired),
  requireRole(...READ_ROLES),
  asyncHandler(async (req, res) => {
    const raw = req.query.within === undefined ? '90' : String(req.query.within);
    const within = Number(raw);
    if (!HORIZON_WINDOWS.includes(within)) {
      return res.status(400).json({ error: `within must be one of: ${HORIZON_WINDOWS.join(', ')}` });
    }
    // P1 Task 5: same typed gate as /summary — the horizon list is a device
    // roster, so a missing predicate is a roster disclosure.
    const allowed = await requireScope(req, res);
    if (!allowed) return;
    const { tenantId } = allowed;
    const horizons = await withDb(async () => {
      const deviceWhere: any = { lifecycleState: 'approaching_eol' };
      if (tenantId) deviceWhere.tenantId = tenantId;
      const devices: any[] = await prisma.device.findMany({ where: deviceWhere });
      if (!devices.length) return [] as any[];
      const releases: any[] = await prisma.lifecycleRelease.findMany();
      const now = Date.now();
      const rows: any[] = [];
      for (const d of devices) {
        const identity = resolveIdentity(d, releases);
        const release = identity
          ? releases.find((r: any) => r.product === identity.product && r.cycle === identity.cycle)
          : null;
        if (!release?.eolDate) continue;
        const eolMs = new Date(release.eolDate).getTime();
        if (Number.isNaN(eolMs)) continue;
        const daysLeft = Math.max(0, Math.ceil((eolMs - now) / DAY_MS));
        if (daysLeft > within) continue;
        rows.push({
          deviceId: d.id,
          hostname: d.hostname,
          os: d.os,
          osVersion: d.osVersion,
          cycle: identity!.cycle,
          eolDate: new Date(eolMs).toISOString().slice(0, 10),
          daysLeft,
        });
      }
      rows.sort((a: any, b: any) => a.daysLeft - b.daysLeft);
      return rows;
    }, () => [] as any[]);
    res.json(horizons);
  })
);

// --- KB lookup for OS findings (auto-remediation support) ---
// Given a CVE id, return the Windows update KB article number(s) Microsoft
// published for it — extracted live from NVD (support.microsoft.com/help/<kb>
// reference URLs + description mentions), 6h-cached. Powers the auto-filled
// "Remediate KB" flow so operators never type KB numbers by hand.
lifecycleRouter.get(
  '/kb-lookup/:cveId',
  asyncHandler(authRequired),
  requireRole('SuperAdmin', 'TenantAdmin', 'Operator', 'Analyst'),
  asyncHandler(async (req, res) => {
    const cveId = String(req.params.cveId || '');
    const result = await lookupKbsCached(cveId);
    // Optional ?deviceId= — rank KBs against the device's OS/arch so the
    // operator's platform sorts first (MSRC returns one row per affected
    // product; an unranked list buries the relevant KB among Vista/Server
    // 2008/x86 variants). Cached lookups are annotated per request.
    let device: any = null;
    const deviceId = String(req.query.deviceId || '').trim();
    if (deviceId && await isDbAvailable()) {
      try {
        device = await prisma.device.findUnique({
          where: { id: deviceId },
          select: { os: true, osVersion: true, osBuild: true, arch: true },
        });
      } catch {}
    }
    const { rankKbsForDevice } = await import('../intel/kb-lookup.js');
    const { ranked, bestKb } = rankKbsForDevice(result.articles, device);
    // Intersect with what the operator has actually cached as installable.
    let catalogued: string[] = [];
    let msuSize: ((kb: string) => { sizeBytes: number | null }) | null = null;
    try {
      const agentRoutes = await import('../agent/routes.js');
      const cat = agentRoutes.loadMsuCatalog();
      catalogued = Object.keys(cat);
      // Real KB dry-run data: the cached .msu bytes on disk. Articles for
      // catalogued KBs carry sizeBytes (null stays null for unknown KBs —
      // the UI shows "size unknown", never an invented number).
      msuSize = agentRoutes.msuSizeForKb;
    } catch {}
    const articles = msuSize
      ? ranked.map((a: any) => ({ ...a, ...(a.kb ? msuSize!(a.kb) : {}) }))
      : ranked;
    res.json({ ...result, articles, bestKb, catalogued });
  })
);

// --- EOL exceptions (per-device, expiring, two-person quorum) ---

const EXCEPTION_STATES = ['accepted-risk', 'compensated', 'scheduled-replacement'];
const MAX_EXCEPTION_DAYS = 180;
const DAY_MS = 86400000;
const WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Operator'] as const;

// Tenant scoping uses `resolveTenantScope` (JWT claim, default-tenant fallback,
// typed fail-closed result) — the same helper as the vuln/remediation/posture
// routes. A previous revision resolved {name:'default'} unconditionally, which
// served tenant-B operators the default tenant's rollup and 404'd their own
// devices; the next one read the nullable id as "no predicate", which served
// the WHOLE FLEET to a caller whose tenant could not be identified. An
// unresolvable scope is answered at the route, before any query.
async function requestScope(req: any): Promise<TenantScope> {
  return resolveTenantScope(req, { allowPlatform: true });
}

/** The single controlled answer for an unresolved scope, or the tenant id. */
async function requireScope(req: any, res: any): Promise<{ tenantId: string | null } | null> {
  const scope = await requestScope(req);
  if (scope.kind === 'unresolved') {
    unresolvedScopeResponse(scope, res);
    return null;
  }
  return { tenantId: scope.kind === 'tenant' ? scope.tenantId : null };
}

// Prisma unique-violation guard for the concurrent-create race (P2002).
function isUniqueViolation(e: any): boolean {
  return !!e && (e.code === 'P2002' || String(e?.message || '').includes('Unique constraint'));
}

/**
 * BE-016: the raw approvals text exactly as the DATABASE holds it, which is the
 * only value a compare-and-set predicate may be built from.
 *
 * The merge is a JSON read-modify-write, and a JSON read-modify-write with no
 * predicate is a lost update: two approvers both read `[creator]`, both push
 * themselves, both write by primary key, and the second write discards the
 * first vote. A quorum that loses a vote is a quorum that stays pending after
 * two valid approvals, and an accepted-risk row nobody can re-approve quickly
 * (the self-approval guard then refuses the same identity forever).
 *
 * There is no `updatedAt` on EolException to CAS on and this lane may not add a
 * column, so the predicate is the VALUE ITSELF: the exact text the merge was
 * computed from. Two merges computed from the same text produce the same
 * result, so re-running one is free, and a merge computed from text the
 * database has since replaced cannot be applied. Equality on a scalar String
 * column is portable across sqlite and postgres - unlike a `contains`, which
 * compiles to JSONB containment on postgres and silently matches nothing.
 */
function rawApprovalsJson(row: any): string {
  const raw = row?.approvalsJson;
  return typeof raw === 'string' ? raw : JSON.stringify(raw ?? []);
}

function approvalList(row: any): ApprovalEntry[] {
  const parsed = parseJsonField(row?.approvalsJson);
  return Array.isArray(parsed) ? (parsed as ApprovalEntry[]) : [];
}

/**
 * How many times a losing approver re-reads and re-merges before it refuses.
 * Bounded, and the exhaustion is REPORTED (`STATE_RACE`), never silent: an
 * approver that gave up must say so, because "your vote was not recorded" and
 * "your vote was recorded" are the two answers an operator acts on.
 */
export const EOL_APPROVAL_CAS_ATTEMPTS = 3;

interface ApprovalEntry {
  sub: string;
  role: string;
  at: string;
}

// Shared activation predicate moved to lib/eol-exception.ts (also consumed by
// inventory/routes.ts and worker/slaChecker.ts); re-exported here for
// compatibility with existing imports.
import { exceptionActiveState } from '../../lib/eol-exception.js';
export { exceptionActiveState };

// Derived lifecycle view: accepted-risk activates ONLY on a second distinct-identity
// approval; compensated/scheduled-replacement activate on create. Expired rows stay
// as history (active:false) — never deleted here.
function exceptionView(row: any) {
  const approvals: ApprovalEntry[] = Array.isArray(parseJsonField(row.approvalsJson))
    ? (parseJsonField(row.approvalsJson) as ApprovalEntry[])
    : [];
  const now = Date.now();
  const { expired, quorumMet } = exceptionActiveState(row, now);
  const daysLeft = Math.max(0, Math.ceil((new Date(row.expiresAt).getTime() - now) / DAY_MS));
  return {
    ...row,
    approvalsJson: undefined,
    approvals,
    active: !expired && quorumMet,
    expired,
    daysLeft,
  };
}

lifecycleRouter.post(
  '/exceptions',
  asyncHandler(authRequired),
  requireRole(...WRITE_ROLES),
  asyncHandler(async (req, res) => {
    const user = (req as any).user;
    const deviceId = String(req.body?.deviceId ?? '').trim();
    const state = String(req.body?.state ?? '').trim();
    const reason = String(req.body?.reason ?? '').trim();
    const owner = String(req.body?.owner ?? '').trim();
    const expiresAt = req.body?.expiresAt ? new Date(req.body.expiresAt) : null;
    const now = Date.now();

    const errors: string[] = [];
    if (!deviceId) errors.push('deviceId is required');
    if (!EXCEPTION_STATES.includes(state)) {
      errors.push(`state must be one of: ${EXCEPTION_STATES.join(', ')}`);
    }
    if (reason.length < 20) errors.push('reason must be at least 20 characters');
    if (reason.length > 500) errors.push('reason must be at most 500 characters');
    if (!owner) errors.push('owner is required');
    if (owner.length > 200) errors.push('owner must be at most 200 characters');
    if (!expiresAt || Number.isNaN(expiresAt.getTime())) {
      errors.push('expiresAt must be a valid ISO date');
    } else if (expiresAt.getTime() <= now) {
      errors.push('expiresAt must be in the future');
    } else if (expiresAt.getTime() > now + MAX_EXCEPTION_DAYS * DAY_MS) {
      errors.push(`expiresAt must be at most ${MAX_EXCEPTION_DAYS} days from now`);
    }
    if (errors.length) return res.status(400).json({ error: errors.join('; ') });

    // P1 Task 5: the old `(await requestTenantId(req)) || 't_default'` turned an
    // unidentifiable caller into a DEFAULT-TENANT writer, so an unknown claim
    // could file an EOL exception against a default-tenant device. Typed gate
    // first, then the real tenant.
    const allowed = await requireScope(req, res);
    if (!allowed) return;
    const tenantId = allowed.tenantId;
    if (!tenantId) return res.status(404).json({ error: `Device not found: ${deviceId}` });

    const device = await withDb(() => prisma.device.findUnique({ where: { id: deviceId } }), () => null);
    if (!device) return res.status(404).json({ error: `Device not found: ${deviceId}` });
    if ((device as any).tenantId !== tenantId) return res.status(404).json({ error: `Device not found: ${deviceId}` }); // no existence leak

    // deviceId is @unique: one exception per device. An expired row is replaced
    // (its history lives in the audit log); an unexpired one conflicts.
    const existing = await prisma.eolException.findUnique({ where: { deviceId } });
    if (existing) {
      if (new Date(existing.expiresAt).getTime() > now) {
        return res.status(409).json({ error: 'Device already has an active exception' });
      }
    }

    // Creator auto-recorded as the first approval (sub/role/at)
    const approvals: ApprovalEntry[] = [{ sub: user.id, role: user.role, at: new Date(now).toISOString() }];
    // BE-013: the REPLACEMENT of the expired row, the new row, and the
    // `lifecycle.exception_created` event are ONE transaction. This is the
    // accept-risk family - the row that says "this device is past end of life and
    // somebody signed for it" - and the previous shape deleted the old row,
    // created the new one, and only then appended the audit, unwrapped. A failure
    // there left an unbacked risk acceptance AND a gap where neither row existed.
    // The read above stays OUTSIDE the transaction on purpose: it is a decision
    // input, and `async-handler.test.ts` pins the generic-500 contract for a
    // failed `eolException.findUnique`. The read-modify-write race between two
    // concurrent creators is BE-016's subject, not this one.
    const created = await withDurableWrite<any>(
      async (tx: any) => {
        if (existing) await tx.eolException.delete({ where: { id: existing.id } });
        try {
          return await tx.eolException.create({
            data: {
              tenantId,
              deviceId,
              state,
              reason,
              owner,
              expiresAt: expiresAt!,
              approvalsJson: JSON.stringify(approvals),
              createdBy: user.id,
            },
          });
        } catch (e) {
          // F2: the existing-check -> delete -> create sequence is not atomic; the
          // loser of a concurrent create hits the @unique violation here -> 409,
          // never 500. Inside the boundary the raw Prisma error would be reported
          // as an outage, so the violation is re-stated as the typed refusal it
          // is: `withDurableWrite` passes a VmrError through with its own status,
          // which is exactly the escape hatch a deliberate refusal needs.
          if (isUniqueViolation(e)) throw new VmrError('CONFLICT', 'Device already has an active exception');
          throw e;
        }
      },
      (_tx: any, row: any) => ({
        action: 'lifecycle.exception_created',
        targetType: 'eol_exception',
        targetId: row.id,
        actorId: user.id,
        afterJson: { deviceId, state, owner, expiresAt: row.expiresAt, active: exceptionView(row).active },
      }),
      // No DATABASE_URL: the create below could never have reached a database,
      // so the honest answer is the typed retryable refusal, not a 500 and not an
      // invented exception.
      async () => { throw new VmrError('DB_UNAVAILABLE', 'End-of-life exceptions require a database - retry the request'); },
      { op: 'lifecycle:create-exception' },
    );
    const view = exceptionView(created);
    // Sole-writer contract: only the ingest detector writes Device lifecycle fields.
    res.status(201).json({ exception: view });
  })
);

lifecycleRouter.post(
  '/exceptions/:id/approve',
  asyncHandler(authRequired),
  requireRole(...WRITE_ROLES),
  asyncHandler(async (req, res) => {
    const user = (req as any).user;
    // P1 Task 5: typed gate before the row read — an approval is a write, and
    // the `|| 't_default'` fallback turned an unknown claim into a
    // default-tenant approver (i.e. someone approving risk they cannot see).
    const allowed = await requireScope(req, res);
    if (!allowed) return;
    const row = await prisma.eolException.findUnique({ where: { id: req.params.id } });
    if (!row) return res.status(404).json({ error: 'Exception not found' });
    // Tenant scoping: a foreign exception is indistinguishable from a missing one
    // (no existence leak, mirrors sibling single-item 404 behavior).
    if (!allowed.tenantId || (row as any).tenantId !== allowed.tenantId) return res.status(404).json({ error: 'Exception not found' });
    const now = Date.now();
    if (new Date(row.expiresAt).getTime() <= now) {
      return res.status(409).json({ error: 'exception_expired' });
    }

    // BE-016: the quorum append is a COMPARE-AND-SET on the approvals text the
    // merge was computed from, with a bounded re-read/re-merge. The previous
    // shape merged from ONE read and wrote by primary key, so two operators
    // approving at the same moment kept only one vote - and a quorum that
    // loses a vote is a quorum that stays pending after two valid approvals,
    // on the one control that records who signed for a host being past end of
    // life. Nobody can re-vote afterwards either: the self-approval guard then
    // refuses the identity whose vote was discarded.
    //
    // The read stays OUTSIDE the transaction on purpose: it is the quorum
    // decision input, and `async-handler.test.ts` pins the generic-500
    // contract for a failed `eolException.findUnique`. The value predicate
    // below, not the transaction, is what makes the merge safe.
    let base: any = row;
    let casLost = 0;
    for (let attempt = 0; attempt < EOL_APPROVAL_CAS_ATTEMPTS; attempt++) {
      if (new Date(base.expiresAt).getTime() <= Date.now()) {
        return res.status(409).json({ error: 'exception_expired' });
      }
      const current: ApprovalEntry[] = approvalList(base);
      // Two-person quorum: the same identity (including the auto-recorded
      // creator) can never approve twice.
      if (current.some((a) => a.sub === user.id)) {
        return res.status(403).json({ error: 'quorum_self_approval' });
      }
      const approvals: ApprovalEntry[] = [...current, { sub: user.id, role: user.role, at: new Date().toISOString() }];
      const expected = rawApprovalsJson(base);
      // BE-013: the approval write and the `lifecycle.exception_approved`
      // event are ONE transaction. This is a two-person quorum on an
      // accepted-risk decision, and the event is the only durable record of
      // WHICH identity cast the deciding vote - the previous shape wrote the
      // array and then appended the audit, so a live exception could carry an
      // approval no one could attribute.
      const written: any = await withDurableWrite<any>(
        (tx: any) => tx.eolException.updateMany({
          where: { id: base.id, approvalsJson: expected },
          data: { approvalsJson: JSON.stringify(approvals) },
        }),
        (_tx: any, result: any) => {
          // A lost race is not an approval: it must not leave an
          // `*.approved` event behind for a vote that was never recorded.
          if (!result || Number(result.count) !== 1) return null;
          const merged: any = { ...base, approvalsJson: JSON.stringify(approvals) };
          return {
            action: 'lifecycle.exception_approved',
            targetType: 'eol_exception',
            targetId: base.id,
            actorId: user.id,
            afterJson: { approvals, active: exceptionActiveState(merged, Date.now()).active },
          };
        },
        async () => { throw new VmrError('DB_UNAVAILABLE', 'End-of-life exceptions require a database - retry the request'); },
        { op: 'lifecycle:approve-exception' },
      );
      if (Number(written?.count) === 1) {
        // The COMMITTED row, not the array this process merged: a rival
        // approval that landed with ours is part of the state this response
        // describes, and reporting our own array would hide it.
        const committed: any = await prisma.eolException.findUnique({ where: { id: base.id } });
        return res.json({ exception: exceptionView(committed ?? base) });
      }
      // Lost. Re-read the CURRENT text and merge AGAIN, so the rival's vote is
      // preserved rather than overwritten - the outcome the row calls for.
      casLost++;
      const fresh: any = await prisma.eolException.findUnique({ where: { id: row.id } });
      if (!fresh) return res.status(404).json({ error: 'Exception not found' });
      if ((fresh as any).tenantId !== allowed.tenantId) return res.status(404).json({ error: 'Exception not found' });
      base = fresh;
    }
    // Exhausted. SAY SO: a refusal nobody can observe is not a safety property,
    // and a silently dropped accepted-risk vote is the defect this row is
    // about.
    return res.status(409).json({
      error: 'Another approval is being committed right now - reload the exception and approve again',
      code: 'STATE_RACE',
      attempts: EOL_APPROVAL_CAS_ATTEMPTS,
      casLost,
    });
  })
);

lifecycleRouter.get(
  '/exceptions',
  asyncHandler(authRequired),
  requireRole('SuperAdmin', 'TenantAdmin', 'Operator', 'Analyst'),
  asyncHandler(async (req, res) => {
    const deviceId = (req.query.deviceId as string | undefined)?.trim();
    // P1 Task 5: typed gate — the old `if (tenantId) where.tenantId = tenantId`
    // served every tenant's exception roster to an unidentifiable caller.
    const allowed = await requireScope(req, res);
    if (!allowed) return;
    const where: any = {};
    if (allowed.tenantId) where.tenantId = allowed.tenantId; // vuln/routes.ts:85 pattern
    if (deviceId) where.deviceId = deviceId;
    const rows = await withDb(
      () =>
        prisma.eolException.findMany({
          where,
          orderBy: [{ createdAt: 'desc' }],
        }),
      () => []
    );
    res.json({ exceptions: rows.map(exceptionView) });
  })
);

// POST /evaluate/:deviceId — manual trigger for ingest-time Windows OS
// evaluation (Operator+). Tenant-scoped: a foreign device is
// indistinguishable from a missing one (no existence leak, mirrors the
// exception single-item 404 behavior above).
lifecycleRouter.post(
  '/evaluate/:deviceId',
  asyncHandler(authRequired),
  requireRole(...WRITE_ROLES),
  asyncHandler(async (req, res) => {
    // P1 Task 5: typed gate, same `|| 't_default'` hole as the other
    // exception writes — evaluateWindowsOs is a MUTATION on the device row.
    const allowed = await requireScope(req, res);
    if (!allowed) return;
    const tenantId = allowed.tenantId;
    const device = await withDb(() => prisma.device.findUnique({ where: { id: req.params.deviceId } }), () => null);
    if (!device || !tenantId) return res.status(404).json({ error: `Device not found: ${req.params.deviceId}` });
    if ((device as any).tenantId !== tenantId) return res.status(404).json({ error: `Device not found: ${req.params.deviceId}` }); // no existence leak
    const r = await evaluateWindowsOs(req.params.deviceId);
    res.json(r);
  })
);

// --- MSU auto-fetch + air-gap upload (Operator+) ---
// Disk-streamed everywhere: downloads stream to .part files, uploads land
// via multer diskStorage — a 1.5 GB MSU must never sit in a Node buffer.

// 2 GB hard cap for air-gap MSU uploads (multer aborts → 413). Exported so
// the integration suite pins the contract value alongside the live 413 test.
export const MSU_UPLOAD_LIMIT_BYTES = 2_000_000_000;

const msuUpload = multer({
  storage: multer.diskStorage({
    // os.tmpdir: portable (/tmp on prod Alpine, %TEMP% on Windows dev —
    // a hardcoded /tmp would land on the drive root under Windows).
    destination: (_req, _file, cb) => { const d = path.join(os.tmpdir(), 'vmr-msu-upload'); fs.mkdirSync(d, { recursive: true }); cb(null, d); },
    filename: (_req, file, cb) => cb(null, `${Date.now()}-${String(file.originalname).split(/[\\/]/).pop()!.replace(/[^a-zA-Z0-9._-]/g, '_')}.part`),
  }),
  limits: { fileSize: MSU_UPLOAD_LIMIT_BYTES },
});

// POST /kb-fetch/:kb — start (202) or attach to running job (200). Operator+.
// Round-6: on-demand MSRC CVE->KB mapping batch (drains the '*' backfill faster
// than the 10-minute drip; capped so one call can't hammer the SUG API).
lifecycleRouter.post('/msrc/refresh', asyncHandler(authRequired), requireRole(...WRITE_ROLES), asyncHandler(async (req, res) => {
  // BE-030: a refresh that never looked at the database must not answer
  // `ok: true`. `refreshMsrcKbMap` returns an all-zero stats object when
  // `isDbAvailable()` is false - "I could not look", which the previous
  // `res.json({ ok: true, ...stats })` rendered as "the refresh ran and found
  // nothing". Those are opposite facts and only one of them is safe to act on:
  // the caller records a successful MSRC refresh while no CVE-to-KB row was
  // written, and the '*'-rule findings that closure exists to resolve keep
  // being classified against stale mappings.
  //
  // The gate is HERE, at the door, rather than inside the worker: the worker's
  // untyped all-zero contract is not this lane's file to change, and the route
  // owns the response it sends.
  //
  // `ok: true` is emitted only after a database-backed run completed its
  // bounded work. A genuinely empty outcome (nothing pending) still answers
  // `ok: true` - that one is a real answer about the database.
  if (!(await isDbAvailable())) {
    return res.status(503).json({
      ok: false,
      error: 'The MSRC CVE-to-KB refresh did not run: the database is unavailable',
      code: 'DB_UNAVAILABLE',
    });
  }
  try {
    // Server-side clamp (the "capped" comment is enforced here, not trusted
    // from the client): 1..100 per call so one request cannot hammer the SUG API.
    const rawLimit = req.body?.limit != null ? Number(req.body.limit) : undefined;
    const limit = rawLimit === undefined ? undefined : (Number.isFinite(rawLimit) ? Math.min(Math.max(Math.floor(rawLimit), 1), 100) : undefined);
    const { refreshMsrcKbMap } = await import('../../worker/msrc-refresh.js');
    const stats = await refreshMsrcKbMap({ limit });
    res.json({ ok: true, ...stats });
  } catch (e: any) {
    // BE-025: the full exception (SUG URLs, SQL text, filesystem paths, Prisma
    // internals) is logged SERVER-side; the client gets the one normalized body
    // the global funnel would have produced. The previous
    // `res.status(500).json({ error: e?.message })` handed an authenticated
    // operator whatever the upstream adapter happened to say, which for a
    // network failure is a hostname and a port.
    console.warn('[lifecycle/msrc-refresh] failed', String(e?.stack || e).slice(0, 600));
    throw new VmrError('INTERNAL', 'The MSRC CVE-to-KB refresh failed');
  }
}));
lifecycleRouter.post('/kb-fetch/:kb', asyncHandler(authRequired), requireRole(...WRITE_ROLES), asyncHandler(async (req, res) => {
  const user = (req as any).user;
  const kb = String(req.params.kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kb) return res.status(400).json({ error: 'KB number required' });
  const { downloadUrl, cveId } = req.body ?? {};
  if (downloadUrl && !isDirectMsuFileUrl(String(downloadUrl))) {
    return res.status(400).json({ error: 'paste the direct .msu file link from the catalog download dialog (https .msu on a Microsoft CDN host) — catalog search-page links are not downloadable files' });
  }
  // Attach to a live job rather than queueing a second transfer of the same
  // KB. The durable record is consulted first (that is where every submitted
  // job lives now); getFetchStatus is the fallback for a caller that drove
  // startFetchJob directly (CLI, integration suite).
  const live = latestMsuJobForKb(kb);
  if (live && isMsuJobActive(live)) return res.status(200).json({ accepted: false, ...live });
  const direct = getFetchStatus(kb);
  if (direct.status === 'downloading' || direct.status === 'verifying') return res.status(200).json(direct);
  await appendAudit({ action: 'lifecycle.msu_fetch_started', targetType: 'msu', targetId: kb, actorId: user.id, afterJson: { cveId: cveId ?? null, downloadUrl: downloadUrl ?? null } });
  // P2 Task 4 (BE-034): ACCEPT, do not await. The handler used to await the
  // whole download+verify+catalog pipeline before answering 202, so a slow MSU
  // occupied a request handler for the whole transfer (measured: 20,012 ms of
  // handler for a 3,000 ms download) and the body it finally returned was the
  // terminal state with no job identity. submitMsuFetchJob writes a durable
  // `queued` record, returns the accepted snapshot, and the transfer runs
  // detached — so a client disconnect, a proxy timeout or a restart of this
  // process no longer loses the work. The completion audit rides the JOB's
  // settle hook, not the request, and captures only the actor id (never req).
  const accepted = submitMsuFetchJob({
    kb,
    cveId: cveId ? String(cveId) : null,
    downloadUrl: downloadUrl ? String(downloadUrl) : null,
    tenantId: user.tenantId ?? null,
    actorId: user.id,
    onSettled: (job) => {
      void appendAudit({
        action: job.status === 'ready' ? 'lifecycle.msu_fetch_ready' : 'lifecycle.msu_fetch_failed',
        targetType: 'msu', targetId: kb, actorId: user.id,
        afterJson: { jobId: job.jobId, file: job.file, sha256: job.sha256, error: job.error, errorCode: job.errorCode },
      }).catch(() => {});
    },
  });
  // The pollable durable snapshot IS the record — one shape, so what a poller
  // reads at `queued` is byte-for-byte the shape it reads at `ready`.
  res.status(202).json({ accepted: true, ...accepted });
}));

// GET /kb-fetch/job/:jobId — poll the durable job by its accepted identity.
// Registered before the :kb poll so the two-segment path can never be read as
// a KB, and answers 404 for an id the store does not hold.
lifecycleRouter.get('/kb-fetch/job/:jobId', asyncHandler(authRequired), requireRole(...WRITE_ROLES), asyncHandler(async (req, res) => {
  const job = getMsuJob(String(req.params.jobId || ''));
  if (!job) return res.status(404).json({ error: 'No such MSU fetch job', jobId: String(req.params.jobId || '') });
  res.json(job);
}));

// GET /kb-fetch/:kb — poll. Same role gate (don't leak fetch state to viewers).
// Precedence matters and is deliberate:
//   1. an ACTIVE durable job (queued/downloading/verifying) — the queue is the
//      truth while work is outstanding;
//   2. otherwise the CATALOG — a KB catalogued by a later upload, or by a
//      direct startFetchJob caller, reads `ready` even if an earlier job for it
//      failed, so a stale `error` record can never mask a completed install;
//   3. otherwise the newest job's terminal state, if it failed;
//   4. otherwise idle (getFetchStatus' own answer).
lifecycleRouter.get('/kb-fetch/:kb', asyncHandler(authRequired), requireRole(...WRITE_ROLES), asyncHandler(async (req, res) => {
  const kb = String(req.params.kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kb) return res.json(getFetchStatus(kb));
  const job = latestMsuJobForKb(kb);
  if (job && isMsuJobActive(job)) return res.json(job);
  const live: FetchJobSnapshot = getFetchStatus(kb);
  if (live.status === 'ready') return res.json({ ...live, ...(job ? { jobId: job.jobId } : {}) });
  if (live.status === 'downloading' || live.status === 'verifying') return res.json(live);
  if (job) return res.json(job);
  res.json(live);
}));

// POST /msu-upload — air-gap path. Field 'msu', optional text field 'kb'.
lifecycleRouter.post('/msu-upload', asyncHandler(authRequired), requireRole(...WRITE_ROLES), (req, res) => {
  msuUpload.single('msu')(req, res, async (err: any) => {
    const user = (req as any).user;
    if (err?.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'MSU exceeds the 2 GB upload cap' });
    if (err) return res.status(400).json({ error: String(err.message || err).slice(0, 300) });
    const f = (req as any).file;
    if (!f) return res.status(400).json({ error: "field 'msu' required" });
    let kb = '';
    let out: any;
    try {
      kb = String((req as any).body?.kb || f.originalname || '').replace(/^kb/i, '').replace(/\D/g, '');
      if (!kb) { fs.unlinkSync(f.path); return res.status(400).json({ error: 'KB number required (kb field or filename)' }); }
      const sha256 = await new Promise<string>((resolve, reject) => {
        const h = crypto.createHash('sha256');
        fs.createReadStream(f.path).on('data', (c) => h.update(c as Buffer)).on('end', () => resolve(h.digest('hex'))).on('error', reject);
      });
      out = await ingestMsu({ kb, tmpFile: f.path, sha256, filename: String(f.originalname || '') });
    } catch (e: any) {
      try { fs.unlinkSync(f.path); } catch { /* already moved/indexed or gone */ }
      // BE-025: a TYPE decides the status, not a substring of the message.
      // `if (/verif/i.test(msg))` classified an unknown exception by its text,
      // so an `fs.renameSync` failure whose path contained "verif" was answered
      // 422 "signature check failed", and anything else was answered 400 with
      // 500 characters of whatever `execFile`/Prisma/`fs` said — an absolute
      // path, a SQL fragment, a CA bundle location. `MsuUploadRejected` is the
      // one class that means "these bytes are not acceptable" and it carries a
      // bounded message; anything else is the server's fault, is logged, and is
      // answered with a stable message plus a trace.
      if (e instanceof MsuUploadRejected) return res.status(422).json({ error: e.message.slice(0, 200), code: 'VALIDATION' });
      const trace = crypto.randomBytes(4).toString('hex');
      console.warn(`[lifecycle/msu-upload] trace=${trace} ${String(e?.stack || e).slice(0, 600)}`);
      return res.status(500).json({ error: 'The MSU could not be ingested: an internal error occurred while storing or indexing it.', code: 'INTERNAL', trace });
    }
    // BE-013: OUTSIDE the mapper above, on purpose. Inside it, a durable-append
    // failure was reported as 400/422 "…could not be made durable", which reads
    // as a bad upload rather than a retryable outage — and the bytes ARE ingested
    // at that point, so the operator would re-upload 1.5 GB for a record that
    // could not be written. Now a `VmrError` from the boundary reaches the
    // global funnel with its own 503 DB_UNAVAILABLE. The upload itself is
    // idempotent per (kb, sha256), so the retry converges.
    await appendAudit({ action: 'lifecycle.msu_uploaded', targetType: 'msu', targetId: kb, actorId: user.id, afterJson: out });
    res.status(201).json({ kb, ...out });
  });
});
