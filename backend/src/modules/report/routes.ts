import { Router } from 'express';
import crypto from 'node:crypto';
import { deviceInTenant, resolveTenantScope, unresolvedScopeResponse, type TenantScope } from '../../lib/tenant.js';
import { requireRole } from '../../middleware/auth.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { hasConfiguredDatabase, withDurableWrite } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { getEvidenceDiff, getEvidenceBundle, storeEvidence, safeEvidenceSegment } from './evidence.js';
import { generateCompliancePdfStub } from './pdf.js';
import {
  DEFAULT_REPORT_PERIOD,
  parseReportPeriod,
  periodWindow,
  type PeriodWindow,
  type ReportPeriod,
} from './period-contract.js';
import { computeSummaryData } from './summary.js';
import { readIntegrationConfig } from '../../lib/integration-credentials.js';
import { isEmailAddress, sendSmtpMail, smtpConfigFrom } from '../../lib/smtp.js';
import {
  isReportCadence,
  nextRunForSchedule,
  parseRecipients,
  renderScheduledReport,
  REPORT_SCHEDULE_DEFAULTS,
} from './schedule.js';
import { asyncHandler } from '../../middleware/async-handler.js';
export const reportRouter = Router();

/**
 * H4 evidence ownership: a finding's evidence may only be read/written by the
 * tenant that owns the finding's device (fail closed: unknown findings,
 * device/finding mismatches, and foreign devices all read as 404 — never
 * disclose cross-tenant existence). SuperAdmin bypasses (platform view).
 *
 * P1 Task 5 — the answer is a TYPED result with THREE states, and the third one
 * used to be missing:
 *
 *   ok          - this caller owns (findingId, deviceId)
 *   not-owned   - the finding exists but is not the caller's (or does not exist)
 *   unavailable - ownership could NOT BE READ
 *
 * `unavailable` previously came back as a FABRICATED owner —
 * `{ id: findingId, deviceId, fallback: true }`, built entirely from the
 * caller's own request body. With the database unreachable, "I could not check"
 * was rendered as "yes, you own it": the write then planted evidence under
 * another tenant's host and the read served whatever was on disk for that
 * pair. The platform must never invent an owner, and on this path it must not
 * touch the evidence tree at all.
 */
type EvidenceOwnership =
  | { status: 'ok'; finding: any }
  | { status: 'not-owned' }
  | { status: 'unavailable'; reason: string };

async function findingInTenant(findingId: string, deviceId: string, req: any): Promise<EvidenceOwnership> {
  if (!(await isDbAvailable())) {
    return { status: 'unavailable', reason: 'tenant store unavailable: ownership cannot be read' };
  }
  let finding: any = null;
  try {
    finding = await prisma.finding.findUnique({ where: { id: findingId }, select: { id: true, deviceId: true, tenantId: true } });
  } catch {
    return { status: 'unavailable', reason: 'finding lookup failed: ownership cannot be read' };
  }
  if (!finding) return { status: 'not-owned' };
  if (String(finding.deviceId) !== String(deviceId)) return { status: 'not-owned' };
  if ((req as any)?.user?.role === 'SuperAdmin') return { status: 'ok', finding };
  // `deviceInTenant` THROWS a retryable 503 when the device read itself fails
  // with a configured database (it used to answer `null`, which is a 404 - "a
  // device that does not exist" - for a database that could not be reached).
  // That is the same three-state answer this function already has, so the
  // throw is translated rather than allowed to escape: an unreadable store is
  // `unavailable`, and `answerOwnership` turns that into a 503 carrying the
  // reason, not a 404 that blames the resource.
  let dev: any;
  try {
    dev = await deviceInTenant(finding.deviceId, req);
  } catch {
    return { status: 'unavailable', reason: 'device ownership lookup failed: the device store could not be read' };
  }
  if (!dev) {
    // deviceInTenant answers null both for "not yours" and for "your tenant is
    // unresolvable"; the typed request scope is what tells the two apart, and
    // only the first is a 404.
    const scope = await resolveTenantScope(req);
    if (scope.kind === 'unresolved') return { status: 'unavailable', reason: scope.reason };
    return { status: 'not-owned' };
  }
  return { status: 'ok', finding };
}

/** Answer an ownership result: 503 for unreadable, 404 for not-yours. */
function answerOwnership(ownership: EvidenceOwnership, res: any): boolean {
  if (ownership.status === 'ok') return true;
  if (ownership.status === 'unavailable') {
    res.status(503).json({ error: 'Evidence ownership could not be established', code: 'EVIDENCE_OWNERSHIP_UNAVAILABLE', reason: ownership.reason });
    return false;
  }
  res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  return false;
}

// ── Helpers ───────────────────────────────────────────────────────────────

/**
 * The `reason` a 503 body may carry, and the ONE thing it may never carry.
 *
 * Every refusal in this module used to build `reason: String(e).slice(0, 200)`,
 * which puts the raw driver text in the HTTP response: with a Prisma failure
 * that is the host, the port or the driver's own sentence, which is exactly
 * what `lib/errors.ts` keeps server-side for the funnel ("the driver's own text
 * never reaches the client"). A `reason` exists so an operator can tell a bad
 * tenant claim from a broken tenant table, and neither needs the driver text to
 * do that - so the rule here is the same rule the funnel uses: a message WE
 * wrote is safe to return, anything else is not.
 *
 * The raw text is not lost. It is already on the `console.warn` line each of
 * these handlers emits, which is where a stack belongs.
 */
function reportReason(e: unknown, fallback: string): string {
  if (e instanceof VmrError) return e.message;
  return fallback;
}

/**
 * P2 Task 14 / FE-022 — ONE period resolution for every report door.
 *
 * The route used to coerce: `period === '7d' ? 7 : period === '90d' ? 90 : 30`,
 * so `?period=all` was answered with 30-day numbers, `?period=banana` was
 * answered with 30-day numbers, and `POST /compliance/persist {"period":
 * "banana"}` PERSISTED the string "banana" next to 30-day metrics. The window
 * is built once, at the door, and that same object is what the metrics, the
 * response and the persisted row are labelled with — so a period label and the
 * numbers under it cannot come from different places.
 *
 * The full contract (legal periods, boundaries, stock vs flow, zero vs
 * unknown) is `docs/decisions/2026-09-25-report-period-contract.md`.
 */
type ResolvedPeriod = { ok: true; period: ReportPeriod; window: PeriodWindow } | { ok: false; error: string; accepted: readonly string[] };

function resolveReportPeriod(raw: unknown): ResolvedPeriod {
  const parsed = parseReportPeriod(raw);
  if (!parsed.ok) return { ok: false, error: parsed.error, accepted: parsed.accepted };
  return { ok: true, period: parsed.period, window: periodWindow(parsed.period) };
}

/** 400 for a period the contract does not define, naming the ones it does. */
function invalidPeriodResponse(rejection: { error: string; accepted: readonly string[] }, res: any) {
  return res.status(400).json({ error: rejection.error, code: 'INVALID_PERIOD', accepted: rejection.accepted });
}



/**
 * P1 Task 14 — ONE report per tenant, always attributed.
 *
 * The old helper lost the tenant three separate times in six lines:
 *
 *   1. it computed the metrics with NO tenant predicate at all
 *      (`SNAPSHOTTER_SCOPE`, a platform-wide rollup), so the numbers were the
 *      platform's,
 *   2. it then wrote those platform numbers under whichever tenant happened to
 *      be named `default`, with a hardcoded `'t_default'` string literal as the
 *      fallback — the exact "synthesize the default tenant for unresolved
 *      scope" shape P1 Task 5 removed everywhere else, and
 *   3. it was reachable from `POST /compliance/persist` with no request scope
 *      whatsoever, so ANY authenticated write role could append a snapshot that
 *      no tenant's history was entitled to.
 *
 * A row is now written only for a tenant id the scope resolver produced, and
 * the metrics inside it are computed with that SAME tenant predicate — the
 * number and the label can no longer disagree. There is deliberately no
 * `default` fallback: an unresolved scope writes nothing.
 *
 * With no scope argument (the nightly cron, and the remediation-verify hook
 * that has no request context) the run is an explicit platform rollup that
 * fans out into one report PER TENANT — never a single merged row pretending to
 * belong to one of them.
 */
export type ComplianceSnapshotOutcome =
  | { status: 'created'; reports: any[]; tenantsSkipped: number }
  | { status: 'unresolved'; reason: string }
  | { status: 'unavailable'; reason: string };

/** A resolved tenant, and only a resolved tenant, may carry a persisted row. */
type TenantSnapshotTarget = { kind: 'tenant'; tenantId: string; reason: string };

/** The scope a scheduled/background run acts under: an explicit whole-platform
 *  fan-out, which is fanned out — never merged into one row. */
const ROLLUP_SCOPE: TenantScope = { kind: 'platform', tenantId: null, reason: 'scheduled compliance snapshot (no request scope)' };

/**
 * A platform fan-out walks every tenant and runs a five-query rollup for each,
 * so it is bounded. Exceeding the bound is REPORTED (`tenantsSkipped`), never
 * silent — the whole point of this change is that nothing is quietly dropped or
 * quietly merged.
 */
const SNAPSHOT_MAX_TENANTS = 200;

export async function persistComplianceSnapshot(
  period: ReportPeriod = DEFAULT_REPORT_PERIOD,
  scope: TenantScope = ROLLUP_SCOPE,
): Promise<ComplianceSnapshotOutcome> {
  let db: typeof import('../../lib/prisma.js');
  try {
    db = await import('../../lib/prisma.js');
  } catch (e) {
    return { status: 'unavailable', reason: `database module unavailable: ${String(e).slice(0, 120)}` };
  }
  if (!(await db.isDbAvailable())) return { status: 'unavailable', reason: 'database unavailable' };
  // Fail closed BEFORE any query: an unidentified tenant gets no row, and in
  // particular no row wearing another tenant's name.
  if (scope.kind === 'unresolved') return { status: 'unresolved', reason: scope.reason };

  let targets: TenantSnapshotTarget[];
  let tenantsSkipped = 0;
  if (scope.kind === 'tenant') {
    targets = [scope];
  } else {
    let rows: Array<{ id: string }> = [];
    try {
      rows = await db.prisma.tenant.findMany({ select: { id: true }, orderBy: { id: 'asc' } });
    } catch (e) {
      return { status: 'unavailable', reason: `tenant list could not be read: ${String(e).slice(0, 120)}` };
    }
    if (!rows.length) {
      // A "default" fallback here would put a platform rollup on a tenant that
      // does not exist. Refuse instead: no owner, no row.
      return { status: 'unavailable', reason: 'no tenants are configured, so a compliance snapshot has no owner' };
    }
    const capped = rows.slice(0, SNAPSHOT_MAX_TENANTS);
    tenantsSkipped = rows.length - capped.length;
    if (tenantsSkipped) console.warn(`[report persistComplianceSnapshot] tenant fan-out capped at ${SNAPSHOT_MAX_TENANTS}; ${tenantsSkipped} tenant(s) not snapshotted`);
    targets = capped.map((t) => ({ kind: 'tenant', tenantId: String(t.id), reason: `compliance snapshot rollup for tenant ${t.id}` }));
  }

  const reports: any[] = [];
  const failures: string[] = [];
  // One window for the whole fan-out, so every row in this run describes the
  // same instant — a per-tenant `Date.now()` would give each row its own
  // boundaries and the history would no longer be comparable row to row.
  const window = periodWindow(period);
  for (const target of targets) {
    try {
      // Computed WITH the same tenant predicate the row is stamped with.
      const { metrics } = await computeSummaryData(window, undefined, target);
      reports.push(await db.prisma.complianceReport.create({
        data: {
          tenantId: target.tenantId,
          period,
          cisScore: metrics.compliance.cisScore,
          slaCompliance: metrics.compliance.slaCompliance,
          totalDevices: metrics.devices.total,
          totalFindings: metrics.findings.fleet?.total ?? metrics.findings.total,
          // The period's own fix count. This was `fixed7d` — a hardcoded
          // 7-day number written under a 30d or 90d label, so a 30-day row and
          // a 7-day row of one fleet could hold the same figure.
          fixedCount: metrics.findings.fixedInWindow ?? metrics.findings.criticalFixed ?? 0,
          generatedAt: new Date(window.to),
        } as any,
      }));
    } catch (e) {
      failures.push(`${target.tenantId}: ${String(e).slice(0, 120)}`);
    }
  }
  if (!reports.length) {
    const reason = failures[0] || 'no compliance snapshot could be written';
    console.warn('[report persistComplianceSnapshot] no snapshot written', failures.join('; ').slice(0, 300));
    return { status: 'unavailable', reason };
  }
  if (failures.length) console.warn('[report persistComplianceSnapshot] partial', failures.join('; ').slice(0, 300));
  return { status: 'created', reports, tenantsSkipped };
}

// Nightly cron — runs every 24h, also on startup after 60s (skip in test).
// No scope argument: each run is a whole-platform fan-out, one report per
// tenant, rather than a single unattributed row (P1 Task 14).
if (process.env.NODE_ENV !== 'test') {
  const intervalMs = 24 * 60 * 60 * 1000;
  setTimeout(() => {
    persistComplianceSnapshot('30d').catch(()=>{});
  }, 60*1000);
  setInterval(() => {
    persistComplianceSnapshot('30d').catch(()=>{});
    persistComplianceSnapshot('7d').catch(()=>{});
    persistComplianceSnapshot('90d').catch(()=>{});
  }, intervalMs);
}

reportRouter.get('/summary', asyncHandler(async (req, res) => {
  // P2 Task 14: the period is resolved, not coerced, and it is resolved BEFORE
  // anything is computed so a refused period never costs a query.
  const requested = resolveReportPeriod(req.query.period);
  if (!requested.ok) return invalidPeriodResponse(requested, res);
  const { period, window } = requested;
  // P1 Task 5: typed scope, resolved before the aggregate. A caller whose
  // tenant cannot be identified used to receive the platform's KPIs.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  try {
    const { metrics, source } = await computeSummaryData(window, req.query.limit, scope);
    // Burndown for frontend RiskBurndown
    return res.json({
      riskScore: metrics.riskScore,
      trend: metrics.trend,
      burndown: metrics.burndown,
      devices: metrics.devices,
      findings: metrics.findings,
      remediation: metrics.remediation,
      compliance: metrics.compliance,
      distribution: metrics.distribution,
      osSeverityMatrix: metrics.osSeverityMatrix,
      // Back-compat top-level aliases also for simple clients
      slaCompliance: metrics.slaCompliance,
      cisScore: metrics.cisScore,
      mttrHours: metrics.mttrHours,
      source,
      period,
      // The server's own statement of what it computed: period, length, both
      // boundary instants, the bound rule, the timezone, and the label the
      // console prints. `generatedAt` IS `window.to`, so a caller can prove the
      // window ends where the response says it does.
      window,
      generatedAt: window.to,
    });
  } catch (e) {
    // P2 Task 14: this used to answer 200 with `slaCompliance: 100`,
    // `conformite: 50` and every count 0 — a fabricated clean fleet, carrying
    // the selected period on its face, for a computation that had failed. A
    // failed aggregation is UNKNOWN; it is answered as such.
    console.warn('[report/summary] failed', String(e).slice(0,120));
    res.status(503).json({
      error: 'The report summary could not be computed',
      code: 'REPORT_COMPUTATION_UNAVAILABLE',
      reason: reportReason(e, 'the data this summary is computed from could not be read'),
      period,
      window,
    });
  }
}));

/* ------------------------------------------------------------------ *
 * F-16: scheduled report email.
 *
 * A schedule is per tenant (a platform-wide schedule would email one tenant's
 * numbers under another tenant's name). SMTP credentials live in the encrypted
 * integration registry (`smtp`); without them the API answers 409 and the
 * worker declines, so nothing is ever recorded as "sent" over a stub.
 * ------------------------------------------------------------------ */
async function scheduleTenantId(req: any, res: any): Promise<string | null> {
  const scope = await resolveTenantScope(req);
  if (scope.kind === 'unresolved') {
    unresolvedScopeResponse(scope, res);
    return null;
  }
  if (scope.kind !== 'tenant') {
    res.status(400).json({
      error: 'A report schedule belongs to one tenant; a platform-wide schedule is not supported',
      code: 'TENANT_REQUIRED',
    });
    return null;
  }
  return scope.tenantId;
}

async function reportSmtp() {
  try {
    return smtpConfigFrom(await readIntegrationConfig('smtp'));
  } catch {
    return null;
  }
}

function scheduleView(row: any, smtpConfigured: boolean) {
  const base = row
    ? {
      enabled: !!row.enabled,
      cadence: row.cadence,
      hourUtc: row.hourUtc,
      weekday: row.weekday,
      period: row.period,
      recipients: parseRecipients(row.recipients),
      lastRunAt: row.lastRunAt,
      lastStatus: row.lastStatus,
      lastError: row.lastError,
      updatedAt: row.updatedAt,
    }
    : { ...REPORT_SCHEDULE_DEFAULTS, lastRunAt: null, lastStatus: null, lastError: null, updatedAt: null };
  const nextRunAt = row && row.enabled
    ? nextRunForSchedule({ cadence: row.cadence, hourUtc: row.hourUtc, weekday: row.weekday, lastRunAt: row.lastRunAt, createdAt: row.createdAt }).toISOString()
    : null;
  return { ...base, nextRunAt, smtpConfigured, timezone: 'UTC' };
}

reportRouter.get('/schedule', asyncHandler(async (req, res) => {
  const tenantId = await scheduleTenantId(req, res);
  if (!tenantId) return;
  if (!hasConfiguredDatabase()) return res.status(503).json({ error: 'A report schedule requires DB', code: 'DB_UNAVAILABLE' });
  const [row, smtp] = await Promise.all([
    prisma.reportSchedule.findUnique({ where: { tenantId } }).catch(() => null),
    reportSmtp(),
  ]);
  return res.json(scheduleView(row, !!smtp));
}));

reportRouter.put('/schedule', requireRole('SuperAdmin', 'TenantAdmin'), asyncHandler(async (req, res) => {
  const tenantId = await scheduleTenantId(req, res);
  if (!tenantId) return;
  if (!hasConfiguredDatabase()) return res.status(503).json({ error: 'A report schedule requires DB', code: 'DB_UNAVAILABLE' });

  const current = await prisma.reportSchedule.findUnique({ where: { tenantId } }).catch(() => null);
  const body = req.body ?? {};
  const merged = {
    enabled: body.enabled === undefined ? !!current?.enabled : body.enabled,
    cadence: body.cadence === undefined ? (current?.cadence ?? REPORT_SCHEDULE_DEFAULTS.cadence) : body.cadence,
    hourUtc: body.hourUtc === undefined ? (current?.hourUtc ?? REPORT_SCHEDULE_DEFAULTS.hourUtc) : body.hourUtc,
    weekday: body.weekday === undefined ? (current?.weekday ?? REPORT_SCHEDULE_DEFAULTS.weekday) : body.weekday,
    period: body.period === undefined ? (current?.period ?? REPORT_SCHEDULE_DEFAULTS.period) : body.period,
    recipients: parseRecipients(body.recipients === undefined ? (current?.recipients ?? '') : body.recipients),
  };

  if (typeof merged.enabled !== 'boolean') return res.status(400).json({ error: 'enabled must be a boolean', code: 'VALIDATION' });
  if (!isReportCadence(merged.cadence)) {
    return res.status(400).json({ error: 'cadence must be daily or weekly', code: 'VALIDATION' });
  }
  const hour = Number(merged.hourUtc);
  if (!Number.isInteger(hour) || hour < 0 || hour > 23) {
    return res.status(400).json({ error: 'hourUtc must be an integer 0-23', code: 'VALIDATION' });
  }
  const weekday = Number(merged.weekday);
  if (!Number.isInteger(weekday) || weekday < 0 || weekday > 6) {
    return res.status(400).json({ error: 'weekday must be an integer 0-6 (0 = Sunday)', code: 'VALIDATION' });
  }
  const parsedPeriod = parseReportPeriod(merged.period);
  if (!parsedPeriod.ok) return invalidPeriodResponse(parsedPeriod, res);
  const invalid = merged.recipients.filter((address) => !isEmailAddress(address));
  if (invalid.length) {
    return res.status(400).json({ error: `invalid recipient address: ${invalid[0]}`, code: 'VALIDATION' });
  }
  if (merged.enabled && !merged.recipients.length) {
    return res.status(400).json({ error: 'an enabled schedule requires at least one recipient', code: 'VALIDATION' });
  }

  const now = new Date();
  const enabling = merged.enabled && !current?.enabled;
  const row = await withDurableWrite<any>(
    (tx) => tx.reportSchedule.upsert({
      where: { tenantId },
      create: {
        tenantId,
        enabled: merged.enabled,
        cadence: merged.cadence,
        hourUtc: hour,
        weekday,
        period: parsedPeriod.period,
        recipients: merged.recipients.join(','),
        lastRunAt: enabling ? now : null,
      },
      update: {
        enabled: merged.enabled,
        cadence: merged.cadence,
        hourUtc: hour,
        weekday,
        period: parsedPeriod.period,
        recipients: merged.recipients.join(','),
        ...(enabling ? { lastRunAt: now } : {}),
      },
    }),
    (_tx, value) => ({
      action: 'report.schedule_updated',
      targetType: 'report_schedule',
      targetId: value.id,
      tenantId,
      actorId: (req as any).user?.sub || null,
      afterJson: {
        enabled: merged.enabled,
        cadence: merged.cadence,
        hourUtc: hour,
        weekday,
        period: parsedPeriod.period,
        recipients: merged.recipients.length,
      },
    }),
    () => { throw new VmrError('DB_UNAVAILABLE', 'A report schedule requires a configured database'); },
  );
  const smtp = await reportSmtp();
  return res.json(scheduleView(row, !!smtp));
}));

reportRouter.post('/schedule/test', requireRole('SuperAdmin', 'TenantAdmin'), asyncHandler(async (req, res) => {
  const tenantId = await scheduleTenantId(req, res);
  if (!tenantId) return;
  const smtp = await reportSmtp();
  if (!smtp) return res.status(409).json({ error: 'SMTP is not configured', code: 'SMTP_NOT_CONFIGURED' });
  const row = await prisma.reportSchedule.findUnique({ where: { tenantId } }).catch(() => null);
  const requested = req.body?.to === undefined ? row?.recipients : req.body.to;
  const recipients = parseRecipients(requested ?? '');
  const invalid = recipients.filter((address) => !isEmailAddress(address));
  if (!recipients.length) return res.status(400).json({ error: 'at least one recipient is required', code: 'VALIDATION' });
  if (invalid.length) return res.status(400).json({ error: `invalid recipient address: ${invalid[0]}`, code: 'VALIDATION' });

  const delivery = await sendSmtpMail(smtp, {
    to: recipients,
    subject: '[VMR] SMTP test',
    text: `This is a VMR SMTP test for tenant ${tenantId} at ${new Date().toISOString()}.\nNo report data is attached.`,
    html: `<p>This is a VMR SMTP test for tenant <strong>${tenantId}</strong> at ${new Date().toISOString()}.</p><p>No report data is attached.</p>`,
  });
  try {
    const { appendAudit } = await import('../audit/routes.js');
    await appendAudit({
      action: 'report.schedule_test',
      targetType: 'report_schedule',
      targetId: tenantId,
      tenantId,
      actorId: (req as any).user?.sub || null,
      afterJson: { delivered: delivery.ok, code: delivery.code, recipients: recipients.length },
    });
  } catch { /* delivery already happened; an audit failure must not rewrite it */ }
  if (!delivery.ok) return res.status(502).json({ ok: false, delivered: false, code: delivery.code, detail: delivery.detail });
  return res.json({ ok: true, delivered: true, recipients: recipients.length });
}));

reportRouter.post('/schedule/run', requireRole('SuperAdmin', 'TenantAdmin'), asyncHandler(async (req, res) => {
  const tenantId = await scheduleTenantId(req, res);
  if (!tenantId) return;
  const smtp = await reportSmtp();
  if (!smtp) return res.status(409).json({ error: 'SMTP is not configured', code: 'SMTP_NOT_CONFIGURED' });
  const row = await prisma.reportSchedule.findUnique({ where: { tenantId } }).catch(() => null);
  if (!row) return res.status(404).json({ error: 'No report schedule is configured', code: 'NOT_FOUND' });
  const recipients = parseRecipients(row.recipients);
  if (!recipients.length) return res.status(400).json({ error: 'the schedule has no recipients', code: 'VALIDATION' });
  const parsedPeriod = parseReportPeriod(row.period);
  if (!parsedPeriod.ok) return res.status(400).json({ error: `stored period is invalid: ${parsedPeriod.error}`, code: 'VALIDATION' });
  const window = periodWindow(parsedPeriod.period);

  let rendered: { subject: string; text: string; html: string };
  try {
    const { metrics } = await computeSummaryData(window, undefined, { kind: 'tenant', tenantId, reason: 'manual report run' });
    const tenant = await prisma.tenant.findUnique({ where: { id: tenantId }, select: { name: true } });
    rendered = renderScheduledReport({
      tenantName: tenant?.name || tenantId,
      window,
      generatedAt: new Date().toISOString(),
      metrics,
    });
  } catch {
    return res.status(503).json({ error: 'The report summary could not be computed', code: 'REPORT_COMPUTATION_UNAVAILABLE', period: parsedPeriod.period, window });
  }

  const now = new Date();
  const delivery = await sendSmtpMail(smtp, { to: recipients, subject: rendered.subject, text: rendered.text, html: rendered.html });
  const status = delivery.ok ? 'delivered' : 'failed';
  let recorded = true;
  try {
    await withDurableWrite<any>(
      (tx) => tx.reportSchedule.update({
        where: { id: row.id },
        data: { lastRunAt: now, lastStatus: status, lastError: delivery.ok ? null : `${delivery.code}${delivery.detail ? `: ${delivery.detail}` : ''}` },
      }),
      () => ({
        action: delivery.ok ? 'report.scheduled_sent' : 'report.scheduled_failed',
        targetType: 'report_schedule',
        targetId: row.id,
        tenantId,
        actorId: (req as any).user?.sub || null,
        afterJson: { period: parsedPeriod.period, status, error: delivery.detail ?? null, manual: true, recipients: recipients.length },
      }),
      () => { throw new VmrError('DB_UNAVAILABLE', 'The manual report run could not be recorded'); },
    );
  } catch {
    recorded = false;
  }

  if (!delivery.ok) return res.status(502).json({ ok: false, delivered: false, recorded, code: delivery.code, detail: delivery.detail, period: parsedPeriod.period, window });
  return res.json({ ok: true, delivered: true, recorded, period: parsedPeriod.period, window, recipients: recipients.length });
}));

reportRouter.get('/compliance', asyncHandler(async (req, res) => {
  // P2 Task 14: resolved, not coerced (see /summary).
  const requested = resolveReportPeriod(req.query.period);
  if (!requested.ok) return invalidPeriodResponse(requested, res);
  const { period, window } = requested;
  // P1 Task 5: same typed gate as /summary.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  try {
    const { isDbAvailable, prisma } = await import('../../lib/prisma.js');
    const { parseJsonField } = await import('../../lib/db.js');
    const dbOk = await isDbAvailable();
    const { metrics, source } = await computeSummaryData(window, req.query.limit, scope);
    let reports: any[] = [];
    let reportsWithHash: any[] = [];
    if (dbOk) {
      // P1 Task 14: the report HISTORY is tenant data. This read had no
      // `where` at all, so any authenticated caller in any tenant was handed
      // the last 20 `ComplianceReport` rows of the WHOLE platform — each one a
      // CIS score, an SLA compliance percentage and device/finding counts for
      // a fleet that was not theirs. `platform` is the only scope with no
      // predicate, and it is an explicit SuperAdmin decision.
      const reportWhere: any = scope.kind === 'tenant' ? { tenantId: scope.tenantId } : {};
      const dbReports: any[] = await prisma.complianceReport.findMany({ where: reportWhere, orderBy: { generatedAt: 'desc' }, take: 20 });
      reports = dbReports.map((r: any) => ({
        ...r,
        generatedAt: r.generatedAt instanceof Date ? r.generatedAt.toISOString() : r.generatedAt,
        hash: crypto.createHash('sha256').update(JSON.stringify({ id: r.id, tenantId: r.tenantId, period: r.period, cisScore: r.cisScore, slaCompliance: r.slaCompliance, totalDevices: r.totalDevices, totalFindings: r.totalFindings, fixedCount: r.fixedCount, generatedAt: r.generatedAt })).digest('hex').slice(0,16),
      }));
      reportsWithHash = reports;
      // The `try {} catch {}` this replaces was the worst instance of the class
      // in the module. A failed history read left `reportsWithHash` empty, so
      // the `if (!reportsWithHash.length)` leg below SYNTHESIZED a single
      // `live-` row and answered 200 with it: a tenant that has twenty
      // persisted compliance snapshots was shown a fabricated live one, with
      // no field anywhere saying the history could not be read. The failure
      // now reaches this route's own 503 handler. A tenant that genuinely has
      // no history still gets the synthesized live row - that case never threw.
    }
    // If no persisted reports yet, synthesize current as one entry for UI table
    // (not persisted). It is LABELLED with the scope it was computed under: an
    // unlabelled live row in a tenant's history reads as that tenant's own
    // compliance data, which for a platform scope it is not.
    if (!reportsWithHash.length) {
      const synth = {
        id: 'live-' + period,
        period,
        // P2 Task 14: this row stands in for a persisted snapshot, so it
        // carries the window it was computed over. A period chip with no
        // window is the FE-022 label: it claims a period the numbers were not
        // projected onto.
        window,
        tenantId: scope.kind === 'tenant' ? scope.tenantId : null,
        scope: scope.kind === 'tenant' ? 'tenant' : 'platform',
        cisScore: metrics.compliance.cisScore,
        slaCompliance: metrics.compliance.slaCompliance,
        totalDevices: metrics.devices.total,
        totalFindings: metrics.findings.total,
        fixedCount: metrics.findings.fixedInWindow,
        generatedAt: window.to,
        hash: crypto.createHash('sha256').update(JSON.stringify(metrics)).digest('hex').slice(0,16),
        live: true,
      };
      reportsWithHash = [synth];
    }
    return res.json({
      period,
      window,
      generatedAt: window.to,
      cis: { score: metrics.compliance.cisScore, benchmarks: [{ id: 'CIS-Win10-L1', passed: Math.round(52* metrics.compliance.cisScore/100), total: 52 }, { id: 'CIS-Ubuntu-L1', passed: Math.round(45* metrics.compliance.cisScore/100), total: 45 }] },
      sla: { compliance: metrics.compliance.slaCompliance, overdue: metrics.findings.overdue, onTrack: metrics.findings.total - metrics.findings.overdue, nonConformes: metrics.compliance.nonConformes },
      devices: metrics.devices.total,
      findings: metrics.findings.total,
      // The period's own fix count, not the hardcoded 7-day one.
      fixed: metrics.findings.fixedInWindow,
      reports: reportsWithHash,
      distribution: metrics.distribution,
      burndown: metrics.burndown,
      evidenceBundleUrl: '/api/v1/reports/evidence/bundle.zip',
      source,
    });
  } catch (e) {
    // P2 Task 14: a failed aggregation is UNKNOWN. This used to answer 200
    // with `sla.compliance: 100` and zero reports, captioned with the selected
    // period — a fabricated clean compliance record for a computation that had
    // failed, and indistinguishable from a tenant that really has no history.
    console.warn('[report/compliance] failed', String(e).slice(0,120));
    res.status(503).json({
      error: 'The compliance report could not be computed',
      code: 'REPORT_COMPUTATION_UNAVAILABLE',
      reason: reportReason(e, 'the data this compliance report is computed from could not be read'),
      period,
      window,
    });
  }
}));

// Fleet CSV export: tenant-scoped + write-role gated. Previously this dumped
// every tenant's CVE+hostname+risk rows to any authenticated role (Viewer
// included, anonymous under VMR_PUBLIC_READ). Now: Operator+ tier only
// (repo "Operator+" = global WRITE_ROLES), rows filtered to the caller's
// tenant like computeSummaryData. P1 Task 5: a file export is exactly the
// artifact where an unidentifiable caller used to walk away with the whole
// platform — and note the memory fallback this comment used to claim was gone
// was still REACHABLE, behind a `catch {}` that swallowed a failed primary.
// It is gone now, and `evidence.test.ts` fails if it comes back.
reportRouter.get('/export/csv', requireRole('SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator'), asyncHandler(async (req, res) => {
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  // The artifact is whole-population, so it is NAMED all-time on the wire as
  // well as in the console (`allTimeArtifacts` in
  // docs/decisions/2026-09-25-report-period-contract.md). `findings.csv` said
  // nothing about the scope it was in, which is what left a reader guessing.
  res.setHeader('Content-Disposition', 'attachment; filename="vmr-findings-all.csv"');
  // Package uses the canonical derivation (single source of truth) so the
  // export never shows a blank where the UI shows an identity (round-4).
  const { deriveFindingPackage } = await import('../../lib/finding-package.js');
  const cell = (v: unknown) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  const header = 'id,cve,package,risk,status,device,hostname\n';
  // `f.device` / `f.vulnerability` are optional on a Prisma `include`: a device
  // or CVE row deleted between the finding and this read leaves them null, and
  // the old `f.device.hostname` THREW on that — inside the catch that used to
  // answer a header-only file, so a dangling FK read as a fleet with no
  // findings at all.
  const render = (findings: any[]) => header + findings
    .map((f: any) => `${f.id},${f.vulnerability?.cveId ?? ''},${cell(deriveFindingPackage(f.evidenceJson))},${f.riskScore},${f.status},${f.deviceId},${cell(f.device?.hostname || '')}`)
    .join('\n');
  // BE-026. The export was an UNBOUNDED read: one `findMany` with no `take`,
  // every row of the caller's tenant with two relations included, all of it
  // materialised as one JS array and then one JS string, and the string went
  // into `res.send()`. On a real fleet that is the request that takes the
  // process down, and it is an ABSENCE twice over: no cap anyone reports
  // reaching, and no statement in the file that the file is not everything.
  //
  // The cap is keyedset-paged (no `skip`, which shifts under concurrent
  // inserts — the same reason `worker/slaChecker` and the offline-bundle GC
  // walk by id), the walk STOPS as soon as the byte budget is reached rather
  // than after the fact, and — the part that matters — reaching the cap is
  // REPORTED three ways, so "this file is not the whole fleet" is a fact in
  // the artifact rather than something an operator has to notice by comparing
  // row counts:
  //   - an `X-VMR-Export-Truncated: true` response header,
  //   - a `X-VMR-Export-Rows` / `X-VMR-Export-Limit` pair on every response,
  //   - and a final CSV COMMENT line carrying the same numbers, which is the
  //     one that survives being emailed, opened in a spreadsheet and re-saved.
  const EXPORT_MAX_ROWS = Number(process.env.VMR_EXPORT_MAX_ROWS || 50_000);
  const EXPORT_MAX_BYTES = Number(process.env.VMR_EXPORT_MAX_BYTES || 64 * 1024 * 1024);
  // A failed export is UNKNOWN. Both fallbacks below used to be reachable
  // after a CONFIGURED database had already failed, which is the same defect
  // the EOL page's KEV tonnage had one door over: a file whose contents did not
  // come from the source, with nothing in the file to suggest it.
  //   - the memory arm answered with `vulnMod.findings`, a DIFFERENT and
  //     unscoped dataset, so a dropped primary handed the operator the demo
  //     array's rows under their own tenant's filename (P1 Task 8 closed this
  //     class at `withDbWrite`; the export door had been left behind).
  //   - the terminal arm answered a HEADER-ONLY csv, which opens in every tool
  //     as a fleet with zero findings.
  // The memory arm is now reachable ONLY in the honest demo case (no
  // DATABASE_URL at all), exactly as `withDbWrite` treats it.
  const fail = (e: unknown) => {
    console.warn('[report/export-csv] failed', String(e).slice(0, 120));
    // Correct the media type: this response is JSON, and a `.csv` attachment
    // carrying a JSON error body is how an error page gets saved as data.
    res.setHeader('Content-Type', 'application/json');
    res.removeHeader('Content-Disposition');
    return res.status(503).json({
      error: 'The findings CSV could not be produced',
      code: 'FINDINGS_EXPORT_UNAVAILABLE',
      reason: reportReason(e, 'the findings this export would contain could not be read'),
    });
  };
  const { isDbAvailable, prisma } = await import('../../lib/prisma.js');
  try {
    if (await isDbAvailable()) {
      const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
      const tWhere: any = tenantId ? { tenantId } : {};
      // Paged under a shared byte/row budget. `header.length` seeds the budget
      // so the cap is on the WHOLE file, not on the data rows only.
      const parts: string[] = [];
      let bytes = header.length;
      let rows = 0;
      let truncated = false;
      let lastId = '';
      for (;;) {
        const page: any[] = await prisma.finding.findMany({
          where: { ...tWhere, ...(lastId ? { id: { gt: lastId } } : {}) },
          include: { vulnerability: true, device: true },
          orderBy: { id: 'asc' },
          take: 1000,
        });
        if (!page.length) break;
        for (const f of page) {
          const line = `${f.id},${f.vulnerability?.cveId ?? ''},${cell(deriveFindingPackage(f.evidenceJson))},${f.riskScore},${f.status},${f.deviceId},${cell(f.device?.hostname || '')}`;
          // Stop BEFORE writing the row that would cross either budget, so the
          // cap is a real bound and not a post-hoc truncation of a string that
          // was already built.
          if (rows >= EXPORT_MAX_ROWS || bytes + line.length + 1 > EXPORT_MAX_BYTES) { truncated = true; break; }
          parts.push(line);
          bytes += line.length + 1;
          rows++;
          lastId = String(f.id);
        }
        if (truncated) break;
        if (page.length < 1000) break;
      }
      if (truncated) {
        const note = `# TRUNCATED: this export stopped at ${rows} row(s) / the server's export budget and is NOT the whole fleet; narrow the scope or raise VMR_EXPORT_MAX_ROWS/VMR_EXPORT_MAX_BYTES`;
        parts.push(note);
        console.warn(`[report/export-csv] TRUNCATED at ${rows} rows (row cap ${EXPORT_MAX_ROWS}, byte cap ${EXPORT_MAX_BYTES}) for scope ${tenantId || 'platform'}`);
        res.setHeader('X-VMR-Export-Truncated', 'true');
      }
      res.setHeader('X-VMR-Export-Rows', String(rows));
      res.setHeader('X-VMR-Export-Limit', String(EXPORT_MAX_ROWS));
      res.setHeader('Content-Type', 'text/csv');
      return res.send(header + parts.join('\n') + '\n');
    }
    // Demo mode: no DATABASE_URL was configured, so the in-memory fleet IS the
    // source. Reachable only from that branch above.
    const vulnMod: any = await import('../vuln/routes.js');
    const memory: any[] = Array.isArray(vulnMod.findings) ? vulnMod.findings : [];
    res.setHeader('X-VMR-Export-Rows', String(memory.length));
    res.setHeader('X-VMR-Export-Limit', String(EXPORT_MAX_ROWS));
    res.setHeader('Content-Type', 'text/csv');
    return res.send(render(memory));
  } catch (e) {
    return fail(e);
  }
}));

reportRouter.get('/trends', asyncHandler(async (req, res) => {
  // P2 Task 14: resolved, not coerced (see /summary).
  const requested = resolveReportPeriod(req.query.period);
  if (!requested.ok) return invalidPeriodResponse(requested, res);
  const { period, window } = requested;
  // P1 Task 5: same typed gate as /summary.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  try {
    const { metrics, source } = await computeSummaryData(window, req.query.limit, scope);
    const burndown = metrics.burndown;
    const weeks = burndown.map(b => b.week);
    const risk = burndown.map(b => b.riskAvg);
    const findingsTrend = burndown.map(b => b.open + b.closed);
    const remediated = burndown.map(b => b.closed);
    return res.json({
      weeks,
      risk,
      findings: findingsTrend,
      remediated,
      burndown,
      period,
      window,
      source,
      empty: metrics.findings.total === 0,
    });
  } catch (e) {
    // P2 Task 14: unknown, not `empty: true` for a computation that failed.
    console.warn('[report/trends] failed', String(e).slice(0,120));
    res.status(503).json({
      error: 'The trend series could not be computed',
      code: 'REPORT_COMPUTATION_UNAVAILABLE',
      reason: String(e).slice(0, 200),
      period,
      window,
    });
  }
}));

reportRouter.get('/evidence/:deviceId/:findingId/diff', asyncHandler(async (req, res) => {
  const { deviceId, findingId } = req.params;
  // Path-traversal guard: reject non-safe segments with 400 (fixes arbitrary
  // file read outside the evidence root via ../..-style ids).
  try {
    safeEvidenceSegment(deviceId);
    safeEvidenceSegment(findingId);
  } catch {
    return res.status(400).json({ error: 'deviceId and findingId must match [A-Za-z0-9._-] and contain no ".."' });
  }
  // H4: cross-tenant evidence reads answer 404 (same rule as the write path);
  // an unreadable owner answers 503 and serves nothing.
  if (!answerOwnership(await findingInTenant(findingId, deviceId, req), res)) return;
  const diff = await getEvidenceDiff(deviceId, findingId);
  // 200 + null, not 404: "nothing recorded yet" is a normal state for findings
  // that were never remediated, and the console fills with 404 noise otherwise.
  if (!diff) return res.json({ evidence: null, reason: 'no-evidence-yet' });
  res.json({ evidence: diff });
}));

const EVIDENCE_JSON_CAP = 1024 * 1024; // 1MB JSON length cap for pre/post evidence

reportRouter.post('/evidence', asyncHandler(async (req, res) => {
  const { deviceId, findingId, taskId, action, preJson, postJson, preHash, postHash, attestationSig, resultProof } = req.body ?? {};
  if (!deviceId || !findingId || !preJson || !postJson) return res.status(400).json({ error: 'deviceId, findingId, preJson, postJson required' });
  if (typeof deviceId !== 'string' || !deviceId.trim() || typeof findingId !== 'string' || !findingId.trim()) {
    return res.status(400).json({ error: 'deviceId and findingId must be non-empty strings' });
  }
  // Path-traversal guard: reject non-safe segments with 400 (fixes arbitrary
  // file WRITE outside the evidence root via ../..-style ids).
  try {
    safeEvidenceSegment(deviceId);
    safeEvidenceSegment(findingId);
  } catch {
    return res.status(400).json({ error: 'deviceId and findingId must match [A-Za-z0-9._-] and contain no ".."' });
  }
  if (typeof taskId !== 'undefined' && (typeof taskId !== 'string' || !taskId.trim())) {
    return res.status(400).json({ error: 'taskId must be a non-empty string when provided' });
  }
  // The action the evidence claims. It is compared against the device proof's
  // action, so it must be present whenever a proof is offered.
  if (action !== undefined && (typeof action !== 'string' || !action.trim() || action.length > 64)) {
    return res.status(400).json({ error: 'action must be a non-empty string of at most 64 characters when provided' });
  }
  if (resultProof !== undefined && resultProof !== null && !String(action || '').trim()) {
    return res.status(400).json({ error: 'action is required when a resultProof is supplied: it is what the proof is checked against' });
  }
  // AG-003: `attestationSig` is accepted as untrusted forensic input only - it is
  // never a verification input. It is length-capped so the field cannot become
  // an unbounded blob in the evidence file, and a caller string can no longer
  // mark a row verified (report/evidence.ts requires a real device result
  // proof). `resultProof` is the P0 device-signed proof, which IS load-bearing.
  for (const [label, v] of [['preHash', preHash], ['postHash', postHash]] as const) {
    if (v !== undefined && (typeof v !== 'string' || !v.trim())) return res.status(400).json({ error: `${label} must be a non-empty string when provided` });
  }
  if (attestationSig !== undefined && (typeof attestationSig !== 'string' || !attestationSig.trim())) {
    return res.status(400).json({ error: 'attestationSig must be a non-empty string when provided' });
  }
  if (attestationSig !== undefined && String(attestationSig).length > 512) {
    return res.status(400).json({ error: 'attestationSig must be at most 512 characters' });
  }
  if (resultProof !== undefined && (typeof resultProof !== 'object' || resultProof === null || Array.isArray(resultProof))) {
    return res.status(400).json({ error: 'resultProof must be an object when provided' });
  }
  let preLen = 0, postLen = 0;
  try { preLen = JSON.stringify(preJson).length; postLen = JSON.stringify(postJson).length; } catch {
    return res.status(400).json({ error: 'preJson/postJson must be JSON-serializable' });
  }
  if (preLen > EVIDENCE_JSON_CAP || postLen > EVIDENCE_JSON_CAP) {
    return res.status(413).json({ error: `preJson/postJson exceed ${EVIDENCE_JSON_CAP} bytes JSON cap` });
  }
  // H4: verify the finding belongs to a device in the caller's tenant
  // BEFORE writing (a forged deviceId/findingId pair must not plant
  // evidence under another tenant's host), and never write at all when that
  // ownership cannot be established (P1 Task 5).
  if (!answerOwnership(await findingInTenant(findingId, deviceId, req), res)) return;
  // `verified` is deliberately NOT taken from the request body. A caller cannot
  // assert its own verification; only a device-signed result proof (checked in
  // storeEvidence) can produce a verified row, and only if the caller marked the
  // record as intending verification.
  const result = await storeEvidence({
    deviceId, findingId, taskId, action, preJson, postJson,
    preHash: preHash || 'sha256:pre', postHash: postHash || 'sha256:post',
    attestationSig, resultProof, createdAt: new Date().toISOString(),
  });
  // P1 Task 5: `storeEvidence` answers an explicit unavailable result when the
  // command store — the authority on who issued the nonce the proof names —
  // cannot be read. It has written NOTHING at that point, and a 201 would claim
  // otherwise.
  if ((result as any).stored !== true) {
    return res.status(503).json({
      error: 'Evidence provenance could not be established',
      code: (result as any).code,
      reason: (result as any).reason,
    });
  }
  res.status(201).json({ evidence: result });
}));

reportRouter.get('/evidence/bundle.zip', asyncHandler(async (req, res, next) => {
  // P1 Task 5: typed scope first. `deviceInTenant` already answers 404 for an
  // unresolvable tenant, but the no-deviceId branch reaches the whole evidence
  // tree, so the gate has to be explicit about which callers may ever get there.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  try {
    const deviceId = req.query.deviceId as string | undefined;
    // H4: unscoped bundles dump every tenant's evidence — non-SuperAdmin
    // callers must name a device they own; a foreign/unknown device is 404.
    if (!deviceId) {
      if ((req as any)?.user?.role !== 'SuperAdmin') {
        return res.status(400).json({ error: 'deviceId query is required', code: 'VALIDATION' });
      }
    } else {
      try { safeEvidenceSegment(deviceId); } catch {
        return res.status(400).json({ error: 'deviceId must match [A-Za-z0-9._-] and contain no ".."' });
      }
      if ((req as any)?.user?.role !== 'SuperAdmin') {
        if (!(await deviceInTenant(deviceId, req))) {
          return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
        }
      }
    }
    const bundle = await getEvidenceBundle(deviceId);
    // Provide hash header for verify inline
    const hash = crypto.createHash('sha256').update(bundle.zip).digest('hex');
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="vmr-evidence-${deviceId || 'all'}.zip"`);
    res.setHeader('X-Bundle-SHA256', hash);
    res.setHeader('X-Content-SHA256', hash);
    // P1 Task 14: truncation is REPORTED, not silent. `filtered.slice(0, 500)`
    // used to drop everything past the cap with nothing in the response saying
    // so — a half-populated bundle was byte-for-byte indistinguishable from a
    // complete one, including to the SHA-256 header the console presents inline
    // as the bundle's integrity proof. A caller who needs the rest now knows
    // there is a rest, and which cap took it.
    res.setHeader('X-Evidence-Files', String(bundle.included));
    res.setHeader('X-Evidence-Matched-Files', String(bundle.matched));
    res.setHeader('X-Evidence-Truncated', bundle.truncated ? 'true' : 'false');
    if (bundle.truncated) res.setHeader('X-Evidence-Truncation-Reason', String(bundle.truncationReason));
    res.send(bundle.zip);
  } catch (e) { next(e); }
}));

// Persist a compliance snapshot. Tenant-keyed (P1 Task 14): the row is written
// for a RESOLVED tenant and its metrics are computed with that same predicate.
reportRouter.post('/compliance/persist', asyncHandler(async (req, res) => {
  // P2 Task 14: the period is validated BEFORE the row exists. This used to
  // persist whatever the caller spelled — `{"period":"banana"}` wrote a
  // compliance row labelled "banana" holding 30-day metrics, and that row then
  // sat in the tenant's own history table.
  const requested = resolveReportPeriod(req.body?.period ?? req.query.period);
  if (!requested.ok) return invalidPeriodResponse(requested, res);
  const { period } = requested;
  // Resolved BEFORE anything is computed or stored. `allowPlatform` keeps the
  // SuperAdmin explicit all-tenant view — which fans out into one report per
  // tenant rather than merging every fleet into one row that belongs to
  // whichever tenant happens to be named 'default'. A caller whose tenant
  // cannot be identified writes NOTHING and is told so.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const outcome = await persistComplianceSnapshot(period, scope);
  if (outcome.status === 'unresolved') {
    return res.status(503).json({ error: 'Tenant scope could not be resolved for this request', code: 'TENANT_SCOPE_UNRESOLVED', reason: outcome.reason });
  }
  if (outcome.status === 'unavailable') {
    return res.status(503).json({ error: 'Compliance snapshot could not be persisted', code: 'COMPLIANCE_SNAPSHOT_UNAVAILABLE', reason: outcome.reason });
  }
  const reports = outcome.reports.map((report: any) => ({
    ...report,
    generatedAt: report.generatedAt instanceof Date ? report.generatedAt.toISOString() : report.generatedAt,
    hash: crypto.createHash('sha256').update(JSON.stringify(report)).digest('hex').slice(0, 16),
  }));
  return res.status(201).json({
    // `report` stays for the single-tenant case; `reports` is the whole truth
    // when a platform caller asked for the fan-out.
    report: reports[0],
    reports,
    count: reports.length,
    tenantsSkipped: outcome.tenantsSkipped,
    hash: crypto.createHash('sha256').update(JSON.stringify(reports)).digest('hex').slice(0, 16),
  });
}));

// Compliance PDF export — same data source as the UI compliance page
// (computeSummaryData), enriched sections: severity/status breakdown, KEV
// table, remediation pipeline, burndown, audit sample, attestation.
reportRouter.get('/compliance/pdf', asyncHandler(async (req, res) => {
  // P2 Task 14: resolved, not coerced (see /summary). The document is stamped
  // with this period on its cover, so an unvalidated one would print a period
  // the metrics inside it were never projected onto.
  const requested = resolveReportPeriod(req.query.period);
  if (!requested.ok) return invalidPeriodResponse(requested, res);
  const { period, window } = requested;
  // P1 Task 5: same typed gate — the PDF carries the KEV table, hostnames and
  // an audit sample, so it is the richest export in the module.
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  try {
    const { isDbAvailable, prisma } = await import('../../lib/prisma.js');
    const { parseJsonField } = await import('../../lib/db.js');
    const dbOk = await isDbAvailable();
    const { metrics, source, findings: allFindings } = await computeSummaryData(window, req.query.limit, scope);
    const findings: any[] = (allFindings as any[]) || [];

    // severity bands + status counts + KEV rows come from the same findings
    // slice the UI shows, so PDF and dashboard can never disagree.

    const severity = { critical: 0, high: 0, medium: 0, low: 0 };
    const statuses: Record<string, number> = {};
    const kevRows: { cve: string; host: string; risk: number; slaDue: string }[] = [];
    for (const f of findings) {
      const risk = Number(f.riskScore ?? 0);
      if (risk >= 90) severity.critical++;
      else if (risk >= 70) severity.high++;
      else if (risk >= 40) severity.medium++;
      else severity.low++;
      statuses[f.status] = (statuses[f.status] || 0) + 1;
      if (f.vulnerability?.kev) {
        kevRows.push({
          cve: f.vulnerability.cveId,
          host: f.device?.hostname || String(f.deviceId || '').slice(-8),
          risk,
          slaDue: f.slaDue ? new Date(f.slaDue).toISOString().slice(0, 10) : '-',
        });
      }
    }
    kevRows.sort((a, b) => b.risk - a.risk);

    // top findings enriched with device hostnames for the table
    const topFindings = findings
      .slice()
      .sort((a: any, b: any) => (b.riskScore ?? 0) - (a.riskScore ?? 0))
      .slice(0, 25);

    // audit sample (hash-chained events, most recent first) — tenant-scoped
    // via auditScope (P2 fix): the old unscoped take-8 leaked cross-tenant
    // action/target metadata into any caller's PDF.
    //
    // The `catch {}` this replaces answered a PDF with an EMPTY audit table for
    // a store that could not be read, and an empty table on an attestation
    // document is not a neutral omission - it reads as "no actions were
    // recorded", which is a claim about the tenant's history, not about the
    // database (wave 15). A configured database that cannot answer the sample
    // read now refuses the document with a 503. A tenant that genuinely has no
    // audit events still gets a PDF with an empty table: that case returns
    // zero rows and never threw.
    let auditSample: any[] = [];
    if (dbOk) {
      try {
        const { auditScope } = await import('../audit/routes.js');
        // Named distinctly from the report's own `scope`: this is the AUDIT
        // predicate, and shadowing the report scope inside this block is how a
        // PDF ends up stamped 'default' while carrying a tenant's metrics.
        const auditWhere = await auditScope(req);
        const rows: any[] = await prisma.auditEvent.findMany({ where: auditWhere.where, orderBy: { createdAt: 'desc' }, take: 8 });
        auditSample = rows.map((a: any) => ({
          createdAt: a.createdAt instanceof Date ? a.createdAt.toISOString() : a.createdAt,
          action: a.action,
          targetType: a.targetType,
          targetId: a.targetId,
          hashChain: a.hashChain,
        }));
      } catch (e) {
        console.warn('[report/compliance/pdf] audit sample unreadable', String(e).slice(0, 140));
        res.setHeader('Content-Type', 'application/json');
        return res.status(503).json({
          error: 'The compliance PDF could not be produced: its audit sample could not be read',
          code: 'REPORT_AUDIT_SAMPLE_UNAVAILABLE',
          period,
          window,
        });
      }
    }

    const input = {
      period,
      // P1 Task 14: the PDF said 'default' whatever the metrics actually were,
      // so a tenant-B export was a signed-looking document that named tenant A
      // on its face. It now carries the scope the numbers were computed under.
      tenantId: scope.kind === 'tenant' ? scope.tenantId : 'platform (all tenants)',
      cisScore: metrics.compliance.cisScore,
      slaCompliance: metrics.compliance.slaCompliance,
      totalDevices: metrics.devices.total,
      totalFindings: metrics.findings.total,
      // The period's own fix count, matching the period printed on the cover.
      fixedCount: metrics.findings.fixedInWindow,
      generatedAt: window.to,
      findings: topFindings,
      auditSample,
      mttrHours: metrics.remediation.mttrHours,
      burndown: metrics.burndown,
      playbookSuccessRate: metrics.remediation.playbookSuccessRate,
      autoRate: metrics.remediation.autoRate,
      validationRate: metrics.remediation.validationRate,
      severity,
      statuses,
      kev: kevRows,
      overdue: metrics.findings.overdue,
      remediation: {
        pendingApproval: metrics.remediation.pendingApproval,
        scheduled: metrics.remediation.scheduled,
        dispatched: metrics.remediation.dispatched,
        success: metrics.remediation.success,
        failed: metrics.remediation.failed,
        total: metrics.remediation.total,
      },
      reportHash: crypto.createHash('sha256').update(JSON.stringify({ period, metrics: { findings: metrics.findings.total, devices: metrics.devices.total, severity, statuses }, generatedAt: new Date().toISOString().slice(0, 13) })).digest('hex'),
    };
    const pdf = await generateCompliancePdfStub(input as any);
    res.json({ pdf: pdf.pdfBase64, hash: pdf.hash, filename: pdf.filename });
  } catch (e) {
    console.warn('[report/compliance/pdf] failed', String(e).slice(0, 140));
    res.status(500).json({ error: 'PDF generation failed' });
  }
}));
