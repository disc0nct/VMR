import { Router } from 'express';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDbWrite, withDurableWrite } from '../../lib/db.js';
import { signCommand } from '../../lib/pki.js';
import { capArray } from '../../lib/cap.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { currentTenantId, resolveTenantScope, unresolvedScopeResponse } from '../../lib/tenant.js';
import { asyncHandler } from '../../middleware/async-handler.js';
export const scanRouter = Router();

// Fallback when DB not available — real data in Prisma
let scans: any[] = [
  { id: 's_001', deviceId: 'dev_001', status: 'completed', startedAt: new Date(Date.now()-3600000).toISOString(), finishedAt: new Date().toISOString(), reportHash: 'sha256:aaa' },
  { id: 's_002', deviceId: 'dev_003', status: 'running', startedAt: new Date().toISOString(), reportHash: null },
];

scanRouter.get('/', asyncHandler(async (req, res) => {
  const deviceId = req.query.deviceId as string | undefined;
  // --- Pagination (mirrors the remediations route): ?limit (default 500, max
  // 1000, min 1) + ?offset (>= 0). `total` is the filtered count BEFORE
  // paging. limit/offset ride along in the envelope (additive).
  const DEFAULT_LIMIT = 500;
  const MAX_LIMIT = 1000;
  const limitRaw = parseInt(String(req.query.limit ?? ''), 10);
  const offsetRaw = parseInt(String(req.query.offset ?? ''), 10);
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), MAX_LIMIT) : DEFAULT_LIMIT;
  const offset = Number.isFinite(offsetRaw) ? Math.max(offsetRaw, 0) : 0;
  // P1 Task 5: typed scope, resolved BEFORE the query. Unresolvable was already
  // fail-closed here (empty in-page predicate); the gate makes the answer
  // honest — an empty page reads as "you have no scans", which is a different
  // claim from "I cannot tell which tenant you are".
  const scope = await resolveTenantScope(req, { allowPlatform: true });
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const tenantId = scope.kind === 'tenant' ? scope.tenantId : null;
  const data = await withDb(async () => {
    // Tenant scoping via the scan's device (Scan has no tenantId column):
    // without this any authenticated Viewer could enumerate every tenant's
    // scans. An explicit foreign ?deviceId simply yields an empty page.
    const where: any = {};
    if (deviceId) where.deviceId = deviceId;
    if (tenantId) where.device = { tenantId };
    else where.device = { tenantId: { in: [] } };
    const [total, dbScans]: [number, any[]] = await Promise.all([
      prisma.scan.count({ where }),
      prisma.scan.findMany({ where, orderBy: { startedAt: 'desc' }, take: limit, skip: offset }),
    ]);
    const mapped = dbScans.map((s: any) => ({ ...s, startedAt: s.startedAt.toISOString(), finishedAt: s.finishedAt?.toISOString(), reportHash: s.reportHash }));
    return { scans: mapped, total, limit, offset, source: 'db' };
  }, async () => {
    if (!tenantId) return { scans: [], total: 0, limit, offset, source: 'fallback' };
    const filtered = deviceId ? scans.filter(s => s.deviceId === deviceId) : [...scans];
    // Stable newest-first order mirrors the DB path so consecutive pages stitch.
    filtered.sort((a: any, b: any) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime());
    const total = filtered.length;
    return { scans: filtered.slice(offset, offset + limit), total, limit, offset, source: 'fallback' };
  });
  res.json(data);
}));

scanRouter.post('/trigger', asyncHandler(async (req, res) => {
  const { deviceId, deviceIds, full, confirmAll } = req.body ?? {};
  if (deviceId !== undefined && (typeof deviceId !== 'string' || !deviceId.trim())) {
    return res.status(400).json({ error: 'deviceId must be a non-empty string', code: 'VALIDATION' });
  }
  if (deviceIds !== undefined && (!Array.isArray(deviceIds) || deviceIds.length === 0 || deviceIds.length > 500 || !deviceIds.every((d: any) => typeof d === 'string' && !!d.trim()))) {
    return res.status(400).json({ error: 'deviceIds must be a non-empty array of non-empty strings (max 500)', code: 'VALIDATION' });
  }
  if (confirmAll !== undefined && typeof confirmAll !== 'boolean') {
    return res.status(400).json({ error: 'confirmAll must be a boolean', code: 'VALIDATION' });
  }
  // Fleet-wide trigger ONLY on explicit { confirmAll: true } — an empty body ({})
  // or { confirmAll: false } never triggers a fleet scan (400 below).
  let targets: string[];
  let fleet = false;
  if (confirmAll === true) {
    fleet = true;
    const ids = await withDb(async () => {
      const agents: any[] = await prisma.agent.findMany({ where: { status: 'active' }, select: { deviceId: true } });
      return agents.map((a: any) => a.deviceId);
    }, async () => {
      const seen = new Set<string>();
      for (const s of scans) if (s.deviceId) seen.add(s.deviceId);
      return [...seen];
    });
    if (ids.length === 0) return res.status(404).json({ error: 'No devices with active agents found' });
    targets = ids;
  } else {
    targets = deviceIds || (deviceId ? [deviceId] : []);
    if (targets.length === 0) return res.status(400).json({ error: 'deviceId or deviceIds required (or confirmAll:true for a fleet-wide scan)', code: 'VALIDATION' });
  }
  // P1 Task 5: typed scope, refused BEFORE the first device read. The old guard
  // was `if (!dev || (tid && String(dev.tenantId) !== String(tid)))`, so an
  // unresolvable `tid` made the ownership term FALSE for every device: a scan
  // could be triggered on any host on the platform, and the run_scan envelope
  // was issued with that host's tenant.
  const scope = await resolveTenantScope(req);
  if (scope.kind === 'unresolved') return unresolvedScopeResponse(scope, res);
  const tid = scope.tenantId;
  const data = await withDbWrite(async () => {
    // DB mode only: every target must exist AND belong to the caller's tenant
    // (round-3 TN2), otherwise 404 (the demo-mode memory arm keeps old behavior).
    const missing: string[] = [];
    for (const did of targets) {
      const dev: any = await prisma.device.findUnique({ where: { id: did }, select: { id: true, tenantId: true } });
      if (!dev || String(dev.tenantId) !== String(tid)) missing.push(did);
    }
    if (missing.length) return { missing } as any;
    const created: any[] = [];
    const targetTenants = new Map<string, string | null>();
    for (const did of targets) {
      const dev: any = await prisma.device.findUnique({ where: { id: did }, select: { tenantId: true } });
      targetTenants.set(did, dev?.tenantId ? String(dev.tenantId) : null);
      // BE-013: the scan row and its `scan.requested` event are ONE transaction.
      // A scan row the scheduler and the console can both see, with no record of
      // who asked for it, is an unbacked claim: the previous shape was a
      // `try { appendAudit } catch {}` immediately after the create. The event's
      // actorId is resolved BEFORE the transaction so a dynamic import cannot sit
      // inside it.
      const requestedBy = (req as any).user?.id ?? null;
      const scan: any = await withDurableWrite<any>(
        (tx: any) => tx.scan.create({
          data: { deviceId: did, status: 'requested', startedAt: new Date(), reportHash: null },
        }),
        (_tx: any, row: any) => ({
          action: 'scan.requested',
          targetType: 'scan',
          targetId: row.id,
          actorId: requestedBy,
          afterJson: { deviceId: did, full: !!full },
        }),
        async () => { throw new (await import('../../lib/errors.js')).VmrError('DB_UNAVAILABLE', 'Database temporarily unavailable - retry the request'); },
        { op: 'scan:trigger' },
      );
      created.push({ ...scan, startedAt: scan.startedAt.toISOString(), finishedAt: null, note: 'Agent will run scan on next heartbeat (60s) and mark completed' });
      // Targeted rescan: push run_scan so agent re-collects collectInventory then doInventory posting full payload (server correlates and returns diff)
      // (P2 Task 22: publishCommand is local-first with an additive NATS fan-out;
      // `delivered` is the long-poll hand-off, never the transport's opinion.)
      try {
        const { publishCommand } = await import('../../worker/command-bus.js');
        // AG-001: run_scan is a signed mutating command like every other - there
        // is no unsigned scan exception. A Scan row has no task to claim, so
        // this is a delivery envelope with a fresh single-use nonce.
        const { issueCommandEnvelope } = await import('../../lib/command-store.js');
        const issued = await issueCommandEnvelope({
          persistence: 'delivery',
          taskId: scan.id,
          deviceId: did,
          tenantId: targetTenants.get(did) ?? null,
          action: 'run_scan',
          // AG-002: the outer SIGNED dry-run field. A scan trigger is always
          // real work, so the value is stated explicitly rather than left to a
          // default - every producer states it, and a `dryRun` key in params is
          // never consulted.
          dryRun: false,
          params: { full: !!full },
        });
        const published = await publishCommand(did, [issued.envelope]);
        // Delivered via long-poll: mark running NOW, else the next heartbeat's
        // collectCommands re-delivers the same scan (duplicate command storm).
        //
        // P2 Task 22: this gate is only sound because `delivered` now means a
        // local long-poll waiter actually took the command. It used to be
        // satisfiable by a NATS buffer write, and the consequences here are
        // durable, not cosmetic: `running` suppresses the `requested`
        // re-delivery in collectCommands for 30 minutes, and `scan.delivered`
        // is a hashed audit row. So a false positive here does not merely log a
        // wrong word - it suppresses the recovery path that would have run the
        // scan, for half an hour, with the audit trail asserting it was sent.
        if (published.delivered) {
          await prisma.scan.update({ where: { id: scan.id }, data: { status: 'running' } });
          try {
            const a: any = await import('../audit/routes.js');
            await a.appendAudit({ action: 'scan.delivered', targetType: 'scan', targetId: scan.id, afterJson: { deviceId: did, realtime: true } });
          } catch {}
        }
      } catch {}
    }
    return { scans: created, source: 'db', fleet, message: `${created.length} scan(s) requested — agent executes on next heartbeat (collectInventory→doInventory)` };
  }, async () => {
    // Demo mode ONLY (no DATABASE_URL). With a configured primary, a throw here
    // is a 503 DB_UNAVAILABLE from withDbWrite and the memory arm is never
    // reached: a 201 that names scan rows the platform cannot see, and that
    // never delivers a command, is a lie about work in progress.
    const created: any[] = [];
    for (const did of targets) {
      // AG-001: the DB-less fallback still signs a canonical envelope; the row
      // keeps only a digest of it because there is no store to persist against.
      const scanId = 's_' + Math.random().toString(36).slice(2,6);
      let payloadHash = hashPayloadShort({ action: 'run_scan', deviceId: did, full: !!full });
      let signature = signCommand(payloadHash);
      try {
        const { issueCommandEnvelope } = await import('../../lib/command-store.js');
        const issued = await issueCommandEnvelope({
          persistence: 'delivery',
          taskId: scanId,
          deviceId: did,
          tenantId: null,
          action: 'run_scan',
          // AG-002: same explicit signed field as the DB path above.
          dryRun: false,
          params: { full: !!full },
        });
        payloadHash = issued.envelope.payloadHash;
        signature = issued.envelope.signature;
      } catch { /* fallback row keeps its seed stamp */ }
      created.push({ id: scanId, deviceId: did, status: 'running', startedAt: new Date().toISOString(), full: !!full, payloadHash, signature, finishedAt: null as any, reportHash: null as any });
    }
    scans.push(...created);
    // Cap the fallback store (oldest dropped) — bounded memory during DB outage
    capArray(scans);
    created.forEach((c: any) => { c.status = 'completed'; c.finishedAt = new Date(Date.now()+2000).toISOString(); c.reportHash = hashPayloadShort({ deviceId: c.deviceId, full: c.full }); });
    return { scans: created, source: 'memory', fleet, message: `Triggered ${created.length} scan(s). Agents will report on next heartbeat.` };
  });
  if ((data as any)?.missing) return res.status(404).json({ error: 'Unknown device(s)', missing: (data as any).missing });
  res.status(201).json(data);
}));

scanRouter.get('/:id', asyncHandler(async (req, res) => {
  const { currentTenantId } = await import('../../lib/tenant.js');
  const tenantId = await currentTenantId(req);
  // Fail closed when the tenant is unresolvable: the memory rows predate
  // tenant stamping and cannot be attributed safely.
  if (!tenantId) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const data = await withDb(async () => {
    const s: any = await prisma.scan.findUnique({ where: { id: req.params.id }, include: { device: { select: { tenantId: true } } } });
    if (!s) return null;
    // No existence leak: a scan on a foreign tenant's host reads as missing.
    if (String((s as any).device?.tenantId || '') !== String(tenantId)) return null;
    const { device: _drop, ...scan } = s as any;
    return { scan: { ...scan, startedAt: s.startedAt.toISOString(), finishedAt: s.finishedAt?.toISOString() }, source: 'db' };
  }, async () => {
    const s = scans.find(x => x.id === req.params.id);
    if (!s) return null;
    return { scan: s, source: 'fallback' };
  });
  if (!data) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  res.json(data);
}));
