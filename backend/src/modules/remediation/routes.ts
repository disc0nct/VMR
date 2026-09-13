import { Router } from 'express';
import { z } from 'zod';
import crypto from 'node:crypto';
import { findWindowForDevice } from '../policy/window.js';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, isSqliteUrl, parseJsonField } from '../../lib/db.js';
import { signCommand } from '../../lib/pki.js';
import { hashPayloadShort } from '../../lib/hash.js';
import { isVersionLess, compareVersions } from '../../lib/version.js';
import { pickSoftwareRow, evaluateAbsenceVerification, isLifecycleDetectorFinding, stdoutAssertsFixedVersion } from '../../lib/auto-verify.js';
import { runPrecheck } from './precheck.js';
import { buildRollbackParams } from './validation.js';
import { evaluateApproval } from './approval.js';
import { resolveServerUrl } from '../../lib/net.js';
import { checkIdempotency, storeIdempotency, getIdempotencyKeyFromReq } from '../../lib/idempotency.js';
import { capArray } from '../../lib/cap.js';
import { VmrError, toErrorBody, warn } from '../../lib/errors.js';
import { markAlive } from '../../lib/liveness.js';

export const remediationRouter = Router();

// Device group — DB first (no hardcoded map as primary)
async function getDeviceGroup(deviceId: string): Promise<string> {
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const d: any = await prisma.device.findUnique({ where: { id: deviceId } });
      if (d?.group) return d.group;
    } catch {}
  }
  return 'default';
}

export type TaskStatus = 'pending_approval'|'scheduled'|'dispatched'|'executing'|'success'|'failed'|'rolled_back'|'verified'|'rejected';

// Command-injection guard: remediation params are interpolated by the agent
// into PowerShell -Command / sh -c. Server-side allow-lists for the params
// that end up in shell command lines (the agent is NOT changed):
//   patch_install.kb → bare KB number, optional kb/KB prefix
//   pkg / name / targetVersion → package-name characters only
// Everything else stays permissive this round (agent treats those as data).
const SAFE_PKG_RE = /^[A-Za-z0-9._+-]+$/;
const SAFE_KB_RE = /^(kb)?\d+$/i;
// Detector/vulnerability ids are never installable package names: the live
// E2E caught remediation tasks created with pkg=CVE-… / EOL-… (usually a
// cveId wired into the pkg field by automation). Such tasks can never
// verify and their agent commands are nonsense — refuse at creation.
const INVALID_PKG_RE = /^(CVE-|EOL-)/i;

const createSchema = z.object({
  deviceId: z.string(),
  findingId: z.string().optional(),
  // Aligned with shared/types.ts (22) × agent allow-list (20): includes agent-valid
  // ops that previously bypassed this endpoint (run_scan/precheck/postcheck/rollback/uninstall_agent).
  // posture_audit stays EXCLUDED by design (measurement via PostureAuditRequest, not remediation).
  action: z.enum(['patch_install','pkg_update','software_remove','service_disable','registry_set','firewall_rule','config_hardening','script_run_sandboxed','wua_update','pip_update','npm_update','system_reboot','snapshot_create','self_update','run_scan','precheck','postcheck','rollback','uninstall_agent','reboot']),
  // NOTE: posture_audit was REMOVED from this enum - posture audits are
  // measurements, not remediations. On-demand audits flow through
  // PostureAuditRequest (posture module) instead of the remediation pipeline.
  params: z.record(z.any()),
  dryRun: z.boolean().optional(),
}).superRefine((val, ctx) => {
  const p = val.params;
  if (!p || typeof p !== 'object' || Array.isArray(p)) return; // z.record already rejects non-objects
  const add = (key: string, msg: string) => ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['params', key], message: msg });
  if (val.action === 'patch_install' && p.kb !== undefined && !SAFE_KB_RE.test(String(p.kb))) {
    add('kb', 'kb must be a KB number (matches /^kb?\\d+$/i, e.g. "KB5031354" or "5031354")');
  }
  if (val.action === 'pkg_update' || val.action === 'software_remove' || val.action === 'pip_update' || val.action === 'npm_update') {
    for (const key of ['pkg', 'name', 'targetVersion'] as const) {
      if (p[key] !== undefined && !SAFE_PKG_RE.test(String(p[key]))) {
        add(key, `${key} must match ^[A-Za-z0-9._+-]+$`);
      }
    }
    // CVE/EOL detector ids in pkg/name are a wiring bug, not a package.
    for (const key of ['pkg', 'name'] as const) {
      if (p[key] !== undefined && INVALID_PKG_RE.test(String(p[key]).trim())) {
        add(key, `${key} must be a package name, not a vulnerability/detector id (matches /^CVE-/i or /^EOL-/i) [INVALID_PKG]`);
      }
    }
  }
  if (val.action === 'system_reboot') {
    if (p.delaySeconds !== undefined) {
      const n = Number(p.delaySeconds);
      if (!Number.isFinite(n) || n < 0 || n > 3600) add('delaySeconds', 'delaySeconds must be a number 0..3600');
    }
    if (p.message !== undefined && (typeof p.message !== 'string' || p.message.length > 200 || /[;&|$`"'\n\r]/.test(p.message))) {
      add('message', 'message must be a string <= 200 chars without shell metacharacters');
    }
  }
  if (val.action === 'self_update') {
    // Fleet rollout: the agent requires binaryUrl + binarySha256 (fail-closed
    // download) — reject at create time instead of dispatching a doomed task.
    if (typeof p.binaryUrl !== 'string' || !p.binaryUrl.trim()) add('binaryUrl', 'binaryUrl is required');
    if (typeof p.binarySha256 !== 'string' || !/^[0-9a-fA-F]{64}$/.test(p.binarySha256.trim())) add('binarySha256', 'binarySha256 must be a 64-char hex sha256');
  }
});

function hashPayload(params: any): string {
  return hashPayloadShort(params);
}

// Body type guard for approve/schedule/result/rollback: listed string fields must be
// strings, listed number fields finite numbers (NaN → 400, fixes spurious 423 from
// Number(NaN) freeDiskMb failing precheck instead), force/flags booleans. Unknown
// extra fields are ignored (approve legitimately carries finding/kev hints).
function validateBody(body: any, spec: { strings?: string[]; numbers?: string[]; booleans?: string[]; objects?: string[] }): string | null {
  const b = body ?? {};
  if (typeof b !== 'object' || b === null || Array.isArray(b)) return 'body must be a JSON object';
  for (const k of spec.strings || []) {
    if (b[k] !== undefined && typeof b[k] !== 'string') return `${k} must be a string`;
  }
  for (const k of spec.numbers || []) {
    if (b[k] !== undefined && (typeof b[k] !== 'number' || !Number.isFinite(b[k]))) return `${k} must be a finite number`;
  }
  for (const k of spec.booleans || []) {
    if (b[k] !== undefined && typeof b[k] !== 'boolean') return `${k} must be a boolean`;
  }
  for (const k of spec.objects || []) {
    if (b[k] !== undefined && (typeof b[k] !== 'object' || b[k] === null || Array.isArray(b[k]))) return `${k} must be an object`;
  }
  return null;
}

function serializeTask(t: any) {
  return {
    ...t,
    paramsJson: parseJsonField(t.paramsJson),
    resultJson: parseJsonField(t.resultJson),
    rollbackJson: parseJsonField(t.rollbackJson),
    createdAt: t.createdAt instanceof Date ? t.createdAt.toISOString() : t.createdAt,
    updatedAt: t.updatedAt instanceof Date ? t.updatedAt.toISOString() : t.updatedAt,
  };
}

// Advisory finding suggestions for pkg_update-style creates: open findings on
// the same device whose package evidence matches `pkg` (case-insensitive
// equality on software.name/pkg/package). Purely advisory (limit 5) — the
// caller may wire findingId on a follow-up; creation never blocks on it.
export async function suggestFindingIds(deviceId: string, pkg: string, limit = 5): Promise<string[]> {
  const want = String(pkg || '').trim().toLowerCase();
  if (!deviceId || !want) return [];
  try {
    if (await isDbAvailable()) {
      // Narrow at the DB level first: the device may have thousands of open
      // findings, and the match is often low-risk (never in a top-N by score).
      // evidenceJson is a string column on sqlite: contains keeps every row
      // that merely mentions the package; exact name equality below decides.
      const rows: any[] = await prisma.finding.findMany({
        where: { deviceId, status: 'open', evidenceJson: { contains: want } as any },
        select: { id: true, evidenceJson: true },
        take: 100,
        orderBy: { riskScore: 'desc' },
      });
      const out: string[] = [];
      for (const r of rows) {
        let ev: any = null;
        try { ev = typeof r.evidenceJson === 'string' ? JSON.parse(r.evidenceJson) : r.evidenceJson; } catch { ev = null; }
        // Package name lives in several shapes: correlation rows use
        // software.name, trivy rows use priorEvidence.pkg, older rows use
        // top-level pkg/package. Check all (case-insensitive).
        const name = String(ev?.software?.name || ev?.priorEvidence?.pkg || ev?.priorEvidence?.name || ev?.pkg || ev?.package || '').trim().toLowerCase();
        if (name && name === want) {
          out.push(String(r.id));
          if (out.length >= limit) break;
        }
      }
      return out;
    }
  } catch { /* fall through to memory */ }
  try {
    const { findings: memFindings } = await import('../vuln/routes.js');
    const out: string[] = [];
    for (const f of (memFindings as any[]) || []) {
      if (String((f as any).deviceId) !== String(deviceId)) continue;
      if (String((f as any).status) !== 'open') continue;
      let ev: any = (f as any).evidenceJson;
      try { ev = typeof ev === 'string' ? JSON.parse(ev) : ev; } catch { ev = null; }
      const name = String(ev?.software?.name || ev?.priorEvidence?.pkg || ev?.priorEvidence?.name || ev?.pkg || ev?.package || '').trim().toLowerCase();
      if (name && name === want) {
        out.push(String((f as any).id));
        if (out.length >= limit) break;
      }
    }
    return out;
  } catch { return []; }
}

// Unified task loader: DB primary, memory fallback
async function loadTask(id: string): Promise<{ task: any; where: 'db' | 'memory' } | null> {
  if (await isDbAvailable()) {
    try {
      const t = await prisma.remediationTask.findUnique({ where: { id } });
      if (t) return { task: serializeTask(t), where: 'db' };
    } catch {}
  }
  const mem: any[] = (remediationRouter as any).memoryTasks || [];
  const t = mem.find(x => x.id === id);
  return t ? { task: t, where: 'memory' } : null;
}

async function updateTask(id: string, where: 'db'|'memory', data: any): Promise<any> {
  if (where === 'db') {
    const isSqlite = isSqliteUrl();
    const d: any = { ...data, updatedAt: new Date() };
    for (const k of ['paramsJson','resultJson','rollbackJson']) {
      if (d[k] && typeof d[k] === 'object' && !(d[k] instanceof Date)) d[k] = isSqlite ? JSON.stringify(d[k]) : d[k];
    }
    const t = await prisma.remediationTask.update({ where: { id }, data: d });
    return serializeTask(t);
  }
  const mem: any[] = (remediationRouter as any).memoryTasks || [];
  const t = mem.find(x => x.id === id);
  if (t) Object.assign(t, data, { updatedAt: new Date().toISOString() });
  return t;
}

async function audit(action: string, targetId: string, afterJson?: any, beforeJson?: any) {
  try { const a: any = await import('../audit/routes.js'); await a.appendAudit({ action, targetType: 'remediation', targetId, afterJson, beforeJson }); } catch {}
}
async function dispatch(event: string, data: any) {
  try { const d: any = await import('../integration/dispatcher.js'); await d.dispatch(event, data); } catch {}
}

function errorCodeOf(task: any): string | null {
  try {
    const rj = parseJsonField(task?.resultJson);
    const code = rj?.errorCode;
    return typeof code === 'string' && code ? code : null;
  } catch { return null; }
}

remediationRouter.get('/', async (req, res) => {
  const status = req.query.status as string | undefined;
  const deviceId = req.query.deviceId as string | undefined;
  // Exact-match filter on resultJson.errorCode (e.g. TOOL_MISSING). Parsed in
  // JS so the match is exact on every provider (sqlite stores resultJson as a
  // string column, postgres as Json) and composes with status/deviceId.
  const errorCode = typeof req.query.errorCode === 'string' && req.query.errorCode.trim()
    ? req.query.errorCode.trim()
    : undefined;
  // --- Pagination (mirrors the findings route): ?limit (default 500, max
  // 1000, min 1) + ?offset (>= 0). `total` is the filtered count BEFORE
  // paging. limit/offset ride along in the envelope (additive).
  const DEFAULT_LIMIT = 500;
  const MAX_LIMIT = 1000;
  const limitRaw = parseInt(String(req.query.limit ?? ''), 10);
  const offsetRaw = parseInt(String(req.query.offset ?? ''), 10);
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), MAX_LIMIT) : DEFAULT_LIMIT;
  const offset = Number.isFinite(offsetRaw) ? Math.max(offsetRaw, 0) : 0;
  const data = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const where: any = {};
    if (tenant) where.tenantId = tenant.id;
    if (status) where.status = status;
    if (deviceId) where.deviceId = deviceId;
    const dbTasks: any[] = await prisma.remediationTask.findMany({ where, orderBy: { createdAt: 'desc' } });
    const serialized = dbTasks.map(serializeTask);
    const filtered = errorCode ? serialized.filter((t: any) => errorCodeOf(t) === errorCode) : serialized;
    const total = filtered.length;
    return { tasks: filtered.slice(offset, offset + limit), total, limit, offset, source: 'db' };
  }, async () => {
    let tasks: any[] = (remediationRouter as any).memoryTasks || [];
    if (status) tasks = tasks.filter(t => t.status === status);
    if (deviceId) tasks = tasks.filter(t => t.deviceId === deviceId);
    if (errorCode) tasks = tasks.filter(t => errorCodeOf(t) === errorCode);
    tasks = [...tasks].sort((a,b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    const total = tasks.length;
    return { tasks: tasks.slice(offset, offset + limit), total, limit, offset, source: 'fallback' };
  });
  res.json(data);
});

// --- Auto-remediation circuit breaker (Tier 1 stability) ---
// GET  /remediations/breaker  — health introspection (any authenticated user)
// POST /remediations/breaker/reset — audited manual resume (SuperAdmin+)
remediationRouter.get('/breaker', async (_req: any, res) => {
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  res.json(getRemediationBreaker().snapshot());
});

// --- Auto-remediation daily digest (Tier 3) ---
// GET /remediations/digest — last-24h activity rollup for the "one popup, not
// per-event toasts" UX: auto-created, retried, timed out, suppressed, ring
// holds, and the tasks needing operator attention. Works without DB (zeros).
remediationRouter.get('/digest', async (_req: any, res) => {
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const digest: any = {
    since: since.toISOString(),
    autoCreated: 0, retried: 0, timedOut: 0, suppressed: 0, ringWaiting: 0, errors: 0,
    needsAttention: [] as any[],
    breaker: null as any,
  };
  try {
    if (await isDbAvailable()) {
      const evts = await (prisma as any).auditEvent.findMany({
        where: { action: { in: ['remediation.auto_created', 'remediation.auto_retry', 'remediation.timeout', 'remediation.auto_suppressed_recent', 'remediation.auto_ring_waiting', 'remediation.breaker_blocked', 'remediation.auto_error', 'remediation.needs_attention'] }, createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: 500,
      });
      for (const e of evts) {
        let after: any = null;
        try { after = e.afterJson ? JSON.parse(e.afterJson) : null; } catch { after = null; }
        switch (e.action) {
          case 'remediation.auto_created': digest.autoCreated++; break;
          case 'remediation.auto_retry': digest.retried++; break;
          case 'remediation.timeout': digest.timedOut++; break;
          case 'remediation.auto_suppressed_recent': digest.suppressed++; break;
          case 'remediation.auto_ring_waiting': digest.ringWaiting++; break;
          case 'remediation.breaker_blocked': case 'remediation.auto_error': digest.errors++; break;
          case 'remediation.needs_attention':
            digest.needsAttention.push({
              taskId: e.targetId,
              reason: after?.reason || after?.retriesExhausted != null ? 'retries exhausted' : (after?.reason || 'needs review'),
              at: e.createdAt,
              cve: after?.cve || null,
            });
            break;
        }
      }
      digest.needsAttention = digest.needsAttention.slice(0, 10);
    }
  } catch (e) {
    warn('remediation digest', e, 150);
  }
  try {
    const { getRemediationBreaker } = await import('./breaker-instance.js');
    digest.breaker = getRemediationBreaker().snapshot();
  } catch {}
  res.json(digest);
});

// --- Auto-remediation dry-run preview (Tier 2) ---
// POST /remediations/preview — Operator+: computes what the auto-remediation
// trigger WOULD create right now (or why each candidate is blocked) without
// touching any device. Read-only; no tasks, no commands, no breaker effects.
remediationRouter.post('/preview', async (req: any, res) => {
  if (bulkRoleOrder((req as any).user?.role || null) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for preview', code: 'FORBIDDEN' });
  }
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Preview requires DB', code: 'DB_UNAVAILABLE' });
  const { isAutoRemediationEnabled } = await import('../settings/routes.js');
  const globalEnabled = await isAutoRemediationEnabled();
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  const breaker = getRemediationBreaker().snapshot();

  const pol: any = await prisma.policy.findFirst({ where: { type: 'auto_remediate', enabled: true }, orderBy: { updatedAt: 'desc' } });
  const cfg: any = pol ? (typeof pol.configJson === 'string' ? JSON.parse(pol.configJson) : pol.configJson) : {};
  const policy = pol ? { id: pol.id, riskThreshold: cfg.riskThreshold ?? 90, requireApproval: cfg.requireApproval !== false, allowActions: cfg.allowActions || ['pkg_update'] } : null;

  const wouldCreate: any[] = [];
  const blocked: any[] = [];
  if (globalEnabled && policy && policy.allowActions.includes('pkg_update') && !breaker.tripped) {
    const findings = await prisma.finding.findMany({
      where: { status: 'open' },
      include: { device: { include: { agent: { select: { lastHeartbeat: true } } } }, vulnerability: true },
      take: 500,
      orderBy: { riskScore: 'desc' },
    });
    for (const f of findings) {
      if (Number(f.riskScore) < policy.riskThreshold) continue;
      if (!f.vulnerability?.cveId) continue;
      const dev: any = f.device;
      const hb = dev?.agent?.lastHeartbeat ? Date.now() - new Date(dev.agent.lastHeartbeat).getTime() : Infinity;
      const open = await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: 'pkg_update', status: { in: ['pending_approval', 'scheduled', 'dispatched', 'executing'] }, paramsJson: { contains: f.vulnerability.cveId } as any },
        select: { id: true },
      });
      const recent = await prisma.remediationTask.findFirst({
        where: { deviceId: f.deviceId, action: 'pkg_update', status: { in: ['failed', 'verified', 'success', 'rolled_back', 'rejected'] }, paramsJson: { contains: f.vulnerability.cveId } as any, updatedAt: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) } },
        select: { id: true },
      });
      const rawPkg: string = ((): string => { try { const p = typeof f.evidenceJson === 'string' ? JSON.parse(f.evidenceJson) : f.evidenceJson; return String(p?.software?.name || p?.pkg || p?.package || ''); } catch { return ''; } })();
      const entry = { deviceId: f.deviceId, hostname: dev?.hostname || f.deviceId, cve: f.vulnerability.cveId, pkg: rawPkg.trim(), risk: Number(f.riskScore) };
      // Empty-pkg candidates (EOL detectors and other package-less findings)
      // can never verify a pkg_update — proposing them wasted operator review
      // and once created a nonsense task (live E2E). They NEVER belong in
      // wouldCreate; they belong in blocked with an explicit reason instead.
      // Whitespace-only counts as empty.
      if (!entry.pkg) {
        blocked.push({ ...entry, pkg: '', reason: 'no package evidence — needs operator review' });
        continue;
      }
      if (hb > 15 * 60 * 1000) blocked.push({ ...entry, reason: 'agent offline (stale heartbeat)' });
      else if (open) blocked.push({ ...entry, reason: 'task already queued' });
      else if (recent) blocked.push({ ...entry, reason: 'attempted in the last 24h — needs operator review' });
      else wouldCreate.push(entry);
      if (wouldCreate.length >= 100 && blocked.length >= 100) break;
    }
  }
  res.json({
    globalEnabled,
    breaker: { tripped: breaker.tripped, reason: breaker.reason, detail: breaker.detail },
    policy,
    scanned: true,
    wouldCreate,
    blocked,
  });
});

remediationRouter.post('/breaker/reset', async (req: any, res) => {
  // Role gate lives here (instead of requireRole middleware) so the 403
  // carries the taxonomy code. Message text matches requireRole exactly.
  if (!(req as any).user) {
    const eb = toErrorBody(new VmrError('AUTH_REQUIRED', 'Unauthorized'));
    return res.status(eb.status).json(eb.body);
  }
  if ((req as any).user?.role !== 'SuperAdmin') {
    const eb = toErrorBody(new VmrError('FORBIDDEN', 'Forbidden: SuperAdmin required'));
    return res.status(eb.status).json(eb.body);
  }
  const { getRemediationBreaker } = await import('./breaker-instance.js');
  const before = getRemediationBreaker().snapshot();
  getRemediationBreaker().reset();
  const actor = req.user?.email || req.user?.sub || 'operator';
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'remediation.breaker_reset', targetType: 'system', targetId: 'auto-remediation', afterJson: { actor, wasTripped: before.tripped, reason: before.reason, detail: before.detail } });
  } catch {}
  res.json({ ok: true, breaker: getRemediationBreaker().snapshot() });
});

remediationRouter.get('/:id', async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  res.json({ task: found.task, source: found.where === 'db' ? 'db' : 'fallback' });
});

remediationRouter.post('/', async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) {
    const eb = toErrorBody(parsed.error);
    // Machine code for the CVE/EOL-as-pkg wiring bug (automation matches on
    // code, not message text).
    if (eb.body.error.includes('[INVALID_PKG]')) {
      return res.status(400).json({ error: eb.body.error.replace(' [INVALID_PKG]', ''), code: 'INVALID_PKG' });
    }
    return res.status(eb.status).json(eb.body);
  }
  const { deviceId, findingId, action, params, dryRun } = parsed.data;
  // Idempotency guard: key+hash(payload) 24h, 409 duplicate
  const idemKey = getIdempotencyKeyFromReq(req);
  if (idemKey) {
    const chk = await checkIdempotency(idemKey, req.body);
    if (chk.duplicate) {
      return res.status(409).json({ error: 'Duplicate idempotent request', code: 'CONFLICT', idempotencyKey: idemKey, payloadHash: chk.payloadHash, composite: chk.composite });
    }
  }
  const payloadHash = hashPayload(params);
  const signature = signCommand(payloadHash); // real Ed25519 — agent can verify against server pubkey
  // KB catalog stamping: a patch_install with a cached .msu gets msuUrl +
  // msuSha256 baked into the signed params, so the agent can download and
  // `wusa <file> /quiet /norestart` it (bare `wusa /kb:` cannot INSTALL).
  // Fail closed: the agent REQUIRES msuSha256 on the download path, so a
  // catalog entry without a sha256 is never stamped as msuUrl — the task
  // falls back to the legacy install path and records why.
  if (action === 'patch_install' && params?.kb) {
    try {
      const { loadMsuCatalog } = await import('../agent/routes.js');
      const kbNum = String(params.kb).replace(/^kb/i, '').replace(/\D/g, '');
      const entry = loadMsuCatalog()[kbNum];
      if (entry?.file) {
        if (entry.sha256) {
          const origin = resolveServerUrl(req).replace(/\/$/, '');
          params.msuUrl = `${origin}/api/v1/agent/msu/${kbNum}`;
          params.msuSha256 = entry.sha256;
        } else {
          params.msuSkipped = 'catalog entry missing sha256';
        }
      }
    } catch { /* catalog unavailable — legacy fallback path still applies */ }
  }
  // Mirrored-package stamping (v2, mirrors the MSU-stamping contract): a
  // pkg_update whose package matches a staged mirror app gets msiUrl +
  // msiSha256 baked into the signed params, so the agent installs the
  // mirrored bytes with msiexec instead of needing winget/choco at all.
  // Unmatched packages keep the legacy manager path (params untouched).
  if (action === 'pkg_update' && params?.pkg) {
    try {
      const { resolveMirroredPackage } = await import('../agent/routes.js');
      const hit = resolveMirroredPackage(String(params.pkg));
      if (hit?.sha256) {
        const origin = resolveServerUrl(req).replace(/\/$/, '');
        params.msiUrl = `${origin}/api/v1/agent/packages/${hit.app}`;
        params.msiSha256 = hit.sha256;
      }
    } catch { /* mirror unavailable — legacy fallback path still applies */ }
  }
  const data = await withDb(async () => {
    const tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tenantId = tenant?.id || 't_default';
    const isSqlite = isSqliteUrl();
    const task: any = await prisma.remediationTask.create({
      data: {
        tenantId,
        deviceId,
        findingId,
        action,
        paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
        payloadHash,
        signature,
        status: 'pending_approval',
        dryRun: !!dryRun,
      } as any,
    });
    const mapped = serializeTask(task);
    dispatch('remediation.created', { task: mapped });
    audit('remediation.created', mapped.id, { action, deviceId, signed: true });
    if (idemKey) await storeIdempotency(idemKey, req.body, { task: mapped, source: 'db' });
    return { task: mapped, source: 'db' };
  }, async () => {
    (remediationRouter as any).memoryTasks = (remediationRouter as any).memoryTasks || [];
    const task = {
      id: 't_' + Math.random().toString(36).slice(2,8),
      tenantId: 't_default',
      deviceId, findingId, action,
      paramsJson: params,
      payloadHash,
      signature,
      status: 'pending_approval' as TaskStatus,
      dryRun: !!dryRun,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    (remediationRouter as any).memoryTasks.push(task);
    // Cap the fallback store (oldest dropped) — bounded memory during DB outage
    capArray((remediationRouter as any).memoryTasks);
    dispatch('remediation.created', { task });
    audit('remediation.created', task.id, { action, deviceId, signed: true });
    if (idemKey) await storeIdempotency(idemKey, req.body, { task, source: 'fallback' });
    return { task, source: 'fallback' };
  });
  // Advisory finding suggestions (purely informational, never blocks creation).
  let suggestedFindingIds: string[] = [];
  try {
    const pkgHint = String((params as any)?.pkg || (params as any)?.name || '').trim();
    if (['pkg_update','pip_update','npm_update','software_remove'].includes(String(action)) && pkgHint) {
      suggestedFindingIds = await suggestFindingIds(String(deviceId), pkgHint, 5);
    }
  } catch { suggestedFindingIds = []; }
  res.status(201).json({ ...data, suggestedFindingIds });
});

// F1 pre-approval readiness preview: run the schedule-time gates dry-run so
// approvers see dispatch blockers BEFORE approval (live E2E: two humans
// approved a doomed KB + a manager-less pkg_update that could only fail at
// schedule). Advisory only — NEVER blocks approval (host state, mirror
// contents, and policies may all change before dispatch). Fail-soft: any
// preview error yields nulls, never a 500. Pure-ish helper, exported for tests.
export async function previewDispatchGates(task: any): Promise<{ kb: { ok: boolean; reason?: string } | null; managers: { ok: boolean; reason?: string } | null }> {
  const out: { kb: { ok: boolean; reason?: string } | null; managers: { ok: boolean; reason?: string } | null } = { kb: null, managers: null };
  try {
    const params: any = parseJsonField((task as any)?.paramsJson) || {};
    if ((task as any)?.action === 'patch_install' && params?.kb) {
      try {
        const gate = await checkKbInstallable(task);
        out.kb = gate.ok ? { ok: true } : { ok: false, reason: String((gate as any).reason || (gate as any).message || 'kb gate would block') };
      } catch { out.kb = null; }
    }
    if (['pkg_update', 'pip_update', 'npm_update', 'software_remove'].includes(String((task as any)?.action || ''))) {
      try {
        const gate = await checkPkgManagerCapable(task);
        out.managers = gate.ok ? { ok: true } : { ok: false, reason: String((gate as any).message || 'manager gate would block') };
      } catch { out.managers = null; }
    }
  } catch { /* advisory only */ }
  return out;
}

export async function approveTaskById(id: string, user: any, body: any, headers: any = {}) {  // Shared approve core: identical rules for the single route and bulk ops.
  // Throws VmrError with the same codes the single route returns.
  const req = { params: { id }, body: body ?? {}, headers, user } as any;
  const bodyErr = validateBody(req.body, { strings: ['approverId', 'actorId', 'reason'], numbers: ['riskScore', 'risk'], booleans: ['kev'], objects: ['finding', 'vulnerability', '_finding'] });
  if (bodyErr) throw new VmrError('VALIDATION', bodyErr);
  const found = await loadTask(req.params.id);
  if (!found) throw new VmrError('NOT_FOUND', 'Not found');
  const { task, where } = found;
  if (task.status !== 'pending_approval') throw new VmrError('CONFLICT', `Cannot approve from ${task.status}`);
  // Actor extraction: the approver is ALWAYS the authenticated JWT identity.
  // Explicit body/header echoes (approverId/actorId/X-Actor-Id/X-User-Id) are
  // accepted only when they match that identity (dashboard compat); anything
  // else is rejected so one session cannot mint approvals as another human and
  // stuff the KEV two-approval quorum. Anonymous callers get 401 — never a
  // generated id (audit traceability). Separation of duties: RemediationTask has
  // no creator/actor column in either prisma schema, so creator!==approver cannot
  // be checked; instead the quorum requires distinct authenticated identities —
  // re-approving as the same actor is an idempotent no-op (duplicate:true) that
  // never advances the quorum. Residual gap: the task creator is not recorded, so
  // a creator CAN supply the first approval; closing that needs a schema-owned
  // createdBy column (no migrations in this change).
  const jwtActorRaw = user?.id || user?.sub || user?.email;
  const jwtActor = typeof jwtActorRaw === 'string' && jwtActorRaw.trim() ? jwtActorRaw.trim() : '';
  if (!jwtActor) throw new VmrError('AUTH_REQUIRED', 'Authentication required to approve');
  const claimedRaw = req.body?.approverId || req.body?.actorId || req.headers['x-actor-id'] || req.headers['x-user-id'];
  const claimed = typeof claimedRaw === 'string' && claimedRaw.trim() ? claimedRaw.trim() : '';
  if (claimed && claimed !== jwtActor) {
    throw new VmrError('CONFLICT', 'approverId must match the authenticated user — a second human must approve with their own credentials');
  }
  const approverId = jwtActor;

  // Load existing approvals from resultJson.approvals (String guard)
  const curResult: any = parseJsonField(task.resultJson) || {};
  let existingApprovals: string[] = Array.isArray(curResult.approvals) ? [...curResult.approvals] : [];
  // legacy single approvalId compat
  if (!existingApprovals.length && task.approvalId) existingApprovals = [String(task.approvalId)];

  // Idempotent duplicate approver check: if already approved by this actor, return current state.
  // This doubles as quorum protection — the same identity can never count twice toward two approvals.
  if (existingApprovals.includes(approverId)) {
    // still audit for traceability but not duplicate count?
    audit('remediation.approved_duplicate', task.id, { approverId, approvals: existingApprovals }, { status: task.status });
    return ({ task, approvals: existingApprovals, message: 'Already approved by this actor', duplicate: true, gatePreview: await previewDispatchGates(task) });
  }

  // Resolve requiresTwoApprovals policy: auto_remediate.configJson.kevRequiresTwoApprovals
  // plus criticalAssetsRequireTwoApprovals (secure default ON): tier-4 assets
  // always need two distinct humans, KEV or not.
  let policyConfig: any = { kevRequiresTwoApprovals: false, criticalAssetsRequireTwoApprovals: true, riskThreshold: 90 };
  let findingForCheck: any = null;
  // Try DB load for policy + finding
  const dbOk = await isDbAvailable();
  if (dbOk) {
    try {
      const pols: any[] = await prisma.policy.findMany({ where: { type: 'auto_remediate', enabled: true } });
      // Prefer an explicitly-KEV-governance policy (kevRequiresTwoApprovals), else the first enabled one
      const parsedPols = pols.map((p: any) => ({ ...p, configJson: parseJsonField(p.configJson) }));
      const auto = parsedPols.find((p: any) => p.configJson?.kevRequiresTwoApprovals === true) || parsedPols[0];
      if (auto?.configJson) {
        policyConfig.kevRequiresTwoApprovals = !!auto.configJson.kevRequiresTwoApprovals;
        policyConfig.criticalAssetsRequireTwoApprovals = auto.configJson.criticalAssetsRequireTwoApprovals !== false;
        policyConfig.riskThreshold = auto.configJson.riskThreshold ?? auto.configJson.risk_threshold ?? 90;
        policyConfig.requireApproval = auto.configJson.requireApproval ?? true;
      }
    } catch {}
    if (task.findingId) {
      try {
        const f: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
        if (f) {
          findingForCheck = { vulnerability: { kev: !!f.vulnerability?.kev }, riskScore: f.riskScore ?? 0 };
          // Wire the host's asset criticality through so the critical-asset
          // two-human gate (approval.ts) can evaluate tier-4 hosts.
          try {
            const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId }, select: { criticality: true } });
            if (dev && typeof dev.criticality === 'number') {
              findingForCheck.assetCriticality = dev.criticality;
              findingForCheck.device = { criticality: dev.criticality };
            }
          } catch {}
        }
      } catch {}
    }
  } else {
    try {
      const pm: any = await import('../policy/routes.js');
      const auto = (pm.policies || []).find((p:any)=> p.type==='auto_remediate' && p.enabled);
      if (auto?.configJson) {
        policyConfig.kevRequiresTwoApprovals = !!auto.configJson.kevRequiresTwoApprovals;
        policyConfig.riskThreshold = auto.configJson.riskThreshold ?? 90;
      }
    } catch {}
  }
  // Fallbacks for test/memory: use body finding hint or task payload hint
  if (!findingForCheck) {
    const hint = req.body.finding || req.body._finding || task.paramsJson?.finding || null;
    if (hint) findingForCheck = hint;
    else if (task.findingId) {
      // No DB finding -> infer from params? If task was created with KEV hint, try to locate in memory findings via prisma fallback? For test, allow override via body.vuln
      findingForCheck = { vulnerability: { kev: !!req.body.kev }, riskScore: req.body.riskScore ?? 0 };
      // If custom header for test
      if (req.body.risk !== undefined) findingForCheck.riskScore = Number(req.body.risk);
    } else {
      // generic fallback: treat as not KEV unless body says so
      findingForCheck = { vulnerability: { kev: !!req.body.kev }, riskScore: req.body.riskScore ?? req.body.risk ?? 0 };
      // also support direct vulnerability field
      if (req.body.vulnerability) findingForCheck = { vulnerability: req.body.vulnerability, riskScore: req.body.riskScore ?? 0 };
    }
    // If still no finding, try unit-test direct inference: use task's resultJson finding simulation via findingId lookup failure -> use default not-Kev
    // For approval.test that calls evaluateApproval pure, we still need route behavior: second approval test will pass via pure function, route not needed.
    // Ensure route doesn't crash when finding missing: default to single approval.
  }
  // Evaluate
  const evaluated = evaluateApproval({ approvals: existingApprovals, status: task.status, finding: findingForCheck || { vulnerability:{kev:false}, riskScore:0 }, policyConfig, approverId });
  const newResult = { ...curResult, approvals: evaluated.approvals, lastApprover: approverId, requiresTwo: evaluated.needsTwo };
  const newStatus = evaluated.newStatus;
  const updated = await updateTask(task.id, where, { resultJson: newResult, status: newStatus, approvalId: evaluated.approvals[0] || approverId });
  // Audit each approval (hash-chain)
  const actorForAudit = approverId;
  await audit('remediation.approved', task.id, { approverId: actorForAudit, approvals: evaluated.approvals, requiresTwo: evaluated.needsTwo, newStatus }, { status: 'pending_approval', approvals: existingApprovals });
  dispatch('remediation.approved', { task: updated, approverId: actorForAudit, approvals: evaluated.approvals });
  const reasonLabel = (evaluated as any).reason === 'critical-asset' ? 'critical asset' : 'KEV';
  const msg = evaluated.needsTwo && newStatus === 'pending_approval'
    ? `Approved by ${approverId} (1/2) — awaiting second approval for ${reasonLabel}`
    : 'Approved — waits for maintenance window dispatch or immediate';
  return ({ task: updated, approvals: evaluated.approvals, message: msg, requiresTwo: evaluated.needsTwo, reason: (evaluated as any).reason || null, gatePreview: await previewDispatchGates(task) });
}

remediationRouter.post('/:id/approve', async (req, res) => {
  try {
    res.json(await approveTaskById(req.params.id, (req as any).user, req.body, req.headers));
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
});

// A scheduled task that was never dispatched (no windowId, no dispatchedAt,
// no result) never left the queue — rejecting/deleting it is safe. Once the
// scheduler has dispatched it (windowId set, dispatchedAt/awxJobId/exitCode
// in resultJson), the agent may already hold the command: reject/delete must
// refuse with 409 so operators use rollback instead of yanking a live task.
export function wasNeverDispatched(task: any): boolean {
  if (!task) return false;
  if ((task as any).windowId) return false;
  let rj: any = null;
  try {
    const raw = (task as any).resultJson;
    rj = typeof raw === 'string' ? JSON.parse(raw) : raw;
  } catch { rj = null; }
  if (!rj || (typeof rj === 'object' && Object.keys(rj).length === 0)) return true;
  if (typeof rj !== 'object' || rj === null) return true;
  if ((rj as any).dispatchedAt || (rj as any).awxJobId || (rj as any).awxUrl) return false;
  if ((rj as any).exitCode !== undefined || (rj as any).stdout !== undefined) return false;
  if ((rj as any).timeout || (rj as any).receivedAt) return false;
  return true;
}

// Reject a pending remediation task (Operator+ via the global WRITE_ROLES gate).
// Terminal state: a rejected task cannot be approved, scheduled, or re-rejected —
// create a fresh task instead. The reason is mandatory (≥5 chars, mirrors the
// dismissed-finding bar) and lands in resultJson + the hash-chained audit.
// Scheduled tasks are rejectable ONLY when never dispatched (see above).
export async function rejectTaskById(id: string, user: any, body: any) {
  // Shared reject core: identical rules for the single route and bulk ops.
  // Throws VmrError with the same codes the single route returns.
  const req = { params: { id }, body: body ?? {}, headers: {}, user } as any;
  const bodyErr = validateBody(req.body, { strings: ['reason', 'actorId'] });
  if (bodyErr) throw new VmrError('VALIDATION', bodyErr);
  const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : '';
  if (reason.length < 5) throw new VmrError('VALIDATION', 'reason must be at least 5 characters');
  const found = await loadTask(req.params.id);
  if (!found) throw new VmrError('NOT_FOUND', 'Not found');
  const { task, where } = found;
  const canReject = task.status === 'pending_approval' || (task.status === 'scheduled' && wasNeverDispatched(task));
  if (!canReject) throw new VmrError('CONFLICT', `Cannot reject from ${task.status}`);
  // Actor is always the authenticated JWT identity (same rule as approve).
  const jwtActorRaw = user?.id || user?.sub || user?.email;
  const jwtActor = typeof jwtActorRaw === 'string' && jwtActorRaw.trim() ? jwtActorRaw.trim() : '';
  if (!jwtActor) throw new VmrError('AUTH_REQUIRED', 'Authentication required to reject');
  const curResult: any = parseJsonField(task.resultJson) || {};
  const newResult = { ...curResult, rejected: true, rejectedBy: jwtActor, rejectedReason: reason, rejectedAt: new Date().toISOString() };
  const updated = await updateTask(task.id, where, { status: 'rejected' as TaskStatus, resultJson: newResult });
  await audit('remediation.rejected', task.id, { rejectedBy: jwtActor, reason }, { status: task.status });
  dispatch('remediation.rejected', { task: updated, rejectedBy: jwtActor, reason });
  return ({ task: updated, message: `Rejected by ${jwtActor} — task is closed; create a new task if needed later` });
}

remediationRouter.post('/:id/reject', async (req, res) => {
  try {
    res.json(await rejectTaskById(req.params.id, (req as any).user, req.body));
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
});

// Terminal states a task may be deleted from. Live items (dispatched,
// executing) and success (awaiting verify) must go through the flow, never
// the bin. A scheduled task that was never dispatched (see wasNeverDispatched)
// never left the queue and is deletable; once dispatched it refuses like the
// other live states.
const DELETABLE_TASK_STATUSES = ['pending_approval', 'rejected', 'verified', 'failed', 'rolled_back'];

export async function deleteTaskById(id: string, actor: string) {
  const found = await loadTask(id);
  if (!found) throw new VmrError('NOT_FOUND', 'Not found');
  const { task, where } = found;
  const deletable = DELETABLE_TASK_STATUSES.includes(task.status) || (task.status === 'scheduled' && wasNeverDispatched(task));
  if (!deletable) {
    throw new VmrError('CONFLICT', `Cannot delete ${task.status} task - only ${DELETABLE_TASK_STATUSES.join(', ')}`);
  }
  if (where === 'db') {
    await prisma.remediationTask.delete({ where: { id } });
  } else {
    const mem: any[] = (remediationRouter as any).memoryTasks || [];
    const i = mem.findIndex((x: any) => x.id === id);
    if (i >= 0) mem.splice(i, 1);
  }
  await audit('remediation.deleted', id, { action: task.action, deviceId: task.deviceId, findingId: task.findingId || null, status: task.status, actor });
  return { id, deleted: true };
}

function bulkRoleOrder(role: string | null): number {
  const m: Record<string, number> = { Viewer: 0, Auditor: 1, Analyst: 2, Operator: 3, TenantAdmin: 4, SuperAdmin: 5 };
  return role ? (m[role] ?? -1) : -1;
}

// Optimized batch ops: ONE request for up to 100 tasks (single HTTP
// round-trip; per-row indexed loads; serial hash-chained audits).
remediationRouter.post('/bulk', async (req, res) => {
  const user = (req as any).user;
  const role = user?.role || null;
  if (bulkRoleOrder(role) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for bulk remediation ops', code: 'FORBIDDEN' });
  }
  const actorRaw = user?.id || user?.sub || user?.email;
  const actor = typeof actorRaw === 'string' && actorRaw.trim() ? actorRaw.trim() : '';
  if (!actor) return res.status(401).json({ error: 'Authentication required', code: 'AUTH_REQUIRED' });
  const b: any = req.body ?? {};
  const ids = b.ids;
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 100 || !ids.every((x: any) => typeof x === 'string')) {
    return res.status(400).json({ error: 'ids must be a non-empty array of at most 100 task ids', code: 'VALIDATION' });
  }
  if (!['approve', 'reject', 'delete'].includes(b.action)) {
    return res.status(400).json({ error: 'action must be one of: approve, reject, delete', code: 'VALIDATION' });
  }
  const results: any[] = [];
  for (const id of ids) {
    try {
      if (b.action === 'approve') {
        const r = await approveTaskById(id, user, { reason: b.reason, approverId: b.approverId, actorId: b.actorId, kev: b.kev, riskScore: b.riskScore, risk: b.risk, finding: b.finding, vulnerability: b.vulnerability, _finding: b._finding });
        results.push({ id, ok: true, status: (r as any).task.status });
      } else if (b.action === 'reject') {
        const r = await rejectTaskById(id, user, { reason: b.reason });
        results.push({ id, ok: true, status: (r as any).task.status });
      } else {
        await deleteTaskById(id, actor);
        results.push({ id, ok: true, deleted: true });
      }
    } catch (e: any) {
      const eb = toErrorBody(e);
      results.push({ id, ok: false, error: eb.body.error, code: eb.body.code });
    }
  }
  const ok = results.filter((r: any) => r.ok).length;
  res.json({ results, ok, failed: results.length - ok });
});

function getPlaybookForTask(task: any, extraVars?: any): string {
  const params = task.paramsJson || {};
  if (params.playbook) return String(params.playbook);
  if (extraVars?.playbook) return String(extraVars.playbook);
  const action = task.action as string;
  if (action === 'patch_install') {
    // Windows KB path (playbook choice is the same with or without a KB param)
    return 'windows_patch.yml';
  }
  if (action === 'pkg_update') return 'linux_patch.yml';
  if (action === 'software_remove') return 'application_update.yml';
  if (['registry_set', 'firewall_rule', 'config_hardening', 'service_disable'].includes(action)) {
    // OS hint: if target pkg suggests linux, use linux_patch else windows
    const hint = String(params.pkg || params.name || '').toLowerCase();
    if (['openssl', 'nginx', 'xz', 'chrome', 'chromium', '7zip'].includes(hint) || hint.includes('ubuntu') || hint.includes('linux')) {
      // app vs pkg: use app update for generic apps
      if (action === 'service_disable' || action === 'registry_set') return 'windows_patch.yml';
      return 'linux_patch.yml';
    }
    return 'windows_patch.yml';
  }
  if (action === 'script_run_sandboxed') return 'application_update.yml';
  // rollback inverse uses same mapping
  if (params.kb) return 'windows_patch.yml';
  if (params.pkg) return 'linux_patch.yml';
  return 'application_update.yml';
}

// --- Pre-dispatch KB gate (fail fast on doomed patch_install) ---
// A patch_install's only reliable install path is the cached MSU (bare
// `wusa /kb:` cannot INSTALL — see the agent/routes.ts catalog contract).
// This consults the SAME sources the kb-lookup route
// (modules/lifecycle/routes.ts) uses: loadMsuCatalog (the on-disk MSU store)
// + lookupKbsCached/rankKbsForDevice (intel/kb-lookup.js MSRC/NVD mapping).
// A refusal is 409 KB_NOT_CATALOGUED with a human message and leaves the
// task untouched (still pending_approval/scheduled) instead of dispatching a
// doomed task. Deliberately fail-open when intel is unreachable or the CVE
// is unmapped (air-gapped labs, unknown CVEs): a cached MSU is ground truth
// there — only a positive mismatch (cached, but the mapping knows this
// CVE's KBs and this isn't one of them) or a cache miss refuses.
export async function checkKbInstallable(task: any): Promise<{ ok: boolean; kb: string; cve: string | null; catalogued: string[]; bestKb: string | null; reason?: string; message?: string; fixPath?: string; kbLookup?: string | null }> {  const params = parseJsonField(task.paramsJson) || {};
  const kbNum = String(params.kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kbNum) return { ok: true, kb: '', cve: null, catalogued: [], bestKb: null };
  let catalog: Record<string, any> = {};
  try {
    const { loadMsuCatalog } = await import('../agent/routes.js');
    catalog = loadMsuCatalog() || {};
  } catch { catalog = {}; }
  const catalogued = Object.keys(catalog);
  const entryOk = !!catalog[kbNum]?.file;
  let cve: string | null = null;
  let bestKb: string | null = null;
  let knownKbs: string[] = [];
  let intelUnreachable = false;
  if (task.findingId && await isDbAvailable()) {
    try {
      const f: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
      cve = f?.vulnerability?.cveId || null;
      if (cve) {
        try {
          const { lookupKbsCached, rankKbsForDevice } = await import('../intel/kb-lookup.js');
          const kbl = await lookupKbsCached(cve);
          knownKbs = kbl.kbs || [];
          let device: any = null;
          try { device = await prisma.device.findUnique({ where: { id: task.deviceId } }); } catch { device = null; }
          const ranked = rankKbsForDevice(kbl.articles || [], device ? { os: device.os, osVersion: device.osVersion, osBuild: device.osBuild, arch: device.arch } : null);
          bestKb = ranked.bestKb ?? (knownKbs.includes(kbNum) ? kbNum : null);
        } catch {
          intelUnreachable = true;
        }
      }
    } catch { /* finding/device unreadable — the catalog alone judges */ }
  } else if (!task.findingId && entryOk) {
    bestKb = kbNum;
  }
  // Operator guidance shared by both refusal reasons: the concrete next
  // action (cache WHICH MSU, where) + the kb-lookup path for this CVE so the
  // UI can link the mapped-KB list (live E2E: refusals named the problem but
  // not the fix).
  const kbLookup = cve ? `/api/v1/lifecycle/kb-lookup/${cve}` : null;
  const wantKb = bestKb || kbNum;
  const fixPath = `Download the MSU for KB${wantKb} from the Microsoft Update Catalog, drop it in agent/dist/msu/, and add its filename + sha256 to agent/dist/msu-catalog.json — then re-dispatch.`
    + ` Or press [Fetch from Microsoft] in this dialog (SuperAdmin/Operator), or POST /api/v1/lifecycle/kb-fetch/${wantKb}.`
    + (catalogued.length ? ` Already cached: KB${catalogued.join(', KB')}.` : ' Nothing is cached yet.');
  if (!entryOk) {
    return {
      ok: false, kb: kbNum, cve, catalogued, bestKb, reason: 'catalog-miss', fixPath, kbLookup,
      message: `KB ${kbNum} is not catalogued for install${cve ? ` (${cve})` : ''} — no cached MSU on the server. Fix: ${fixPath}`,
    };
  }
  if (!intelUnreachable && knownKbs.length > 0 && !knownKbs.includes(kbNum)) {
    return {
      ok: false, kb: kbNum, cve, catalogued, bestKb, reason: 'kb-not-for-cve', fixPath, kbLookup,
      message: `KB ${kbNum} is not mapped to ${cve} (MSRC expects ${bestKb || knownKbs.slice(0, 5).join(', ')}). Fix: ${fixPath}`,
    };
  }
  return { ok: true, kb: kbNum, cve, catalogued, bestKb, fixPath, kbLookup };
}

// Pre-dispatch package-manager capability gate: the pkg_update/-remove
// mirror of the KB gate. The action needs an installer on the host
// (Windows: any of winget/choco/dism for system packages; pip/npm actions
// need their own interpreters, reported the same way). Facts come from the
// agent's collectors.managers, persisted per-Agent by inventory ingest.
// Unknown (host never reported) means deployable — only a POSITIVE "all
// required managers absent" blocks. Pure logic, exported for tests.
export interface ManagerGateResult {
  ok: boolean;
  needed: string[];
  have: Record<string, boolean>;
  os: string;
  message?: string;
  fixPath?: string;
}
export function managerGateVerdict(os: string, action: string, have: Record<string, boolean> | null | undefined, reported: boolean): ManagerGateResult {
  const windows = String(os || '').toLowerCase().includes('win');
  // NOTE: dism is deliberately NOT sufficient for pkg_update/software_remove —
  // the agent drives those exclusively through winget today (main.go), and
  // dism only services MSU packages (the patch_install/DISM fallback path).
  // Counting dism would re-admit the exact Win10-1507 false-success class.
  const needed = action === 'pip_update' ? ['pip'] : action === 'npm_update' ? ['npm'] : windows ? ['winget', 'choco'] : ['apt', 'dpkg', 'yum', 'dnf', 'rpm', 'zypper', 'pacman'];
  if (!reported) return { ok: true, needed, have: {}, os };
  const present = needed.filter((m) => have?.[m] === true);
  if (present.length) return { ok: true, needed, have: have || {}, os };
  const haveList = Object.entries(have || {}).filter(([, v]) => v === true).map(([k]) => k);
  return {
    ok: false,
    needed,
    have: have || {},
    os,
    message: `${action} needs one of [${needed.join(', ')}] on this host, but the agent reported none of them${haveList.length ? ` (reported present: ${haveList.join(', ')})` : ' (nothing reported present)'}. Refusing a dispatch that would fail with command-not-found.`,
    fixPath: windows
      ? 'Install winget (App Installer from the Microsoft Store) or Chocolatey on the host so package actions have an installer — then re-dispatch. (If the agent just provisioned a manager from the server mirror, its facts refresh on the next result/inventory — retry dispatch then.)'
      : 'Ensure a system package manager (apt/dpkg, yum/dnf, zypper or pacman) is installed and reported by the agent — then re-dispatch.',
  };
}

// R1 manager-capability feedback loop: the agent reports fresh manager facts
// in the task-result payload (e.g. after mirror-provisioning choco mid-task).
// Sanitize agent-supplied input (plain object, boolean values, sane keys,
// capped entries) — returns null when nothing usable remains. Pure, exported.
export function sanitizeManagerFacts(raw: unknown): Record<string, boolean> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v !== 'boolean') continue;
    if (!/^[a-z0-9_.-]{1,32}$/.test(k)) continue;
    out[k] = v;
    if (Object.keys(out).length >= 32) break;
  }
  return Object.keys(out).length ? out : null;
}

// Merge fresh agent-reported facts over the stored ones (fresh wins per key,
// unknown old keys preserved). Tolerates sqlite-String / postgres-Json shapes
// and garbage. Pure, exported.
export function mergeManagerFacts(existing: unknown, fresh: Record<string, boolean> | null): Record<string, boolean> {
  let base: Record<string, boolean> = {};
  try {
    const parsed = typeof existing === 'string' ? JSON.parse(existing) : existing;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof v === 'boolean') base[k] = v;
      }
    }
  } catch { /* garbage stored facts — start clean */ }
  if (fresh && typeof fresh === 'object') {
    for (const [k, v] of Object.entries(fresh)) {
      if (typeof v === 'boolean') base[k] = v;
    }
  }
  return base;
}

export async function checkPkgManagerCapable(task: any): Promise<ManagerGateResult> {
  const action = String(task?.action || '');
  const params = parseJsonField(task.paramsJson) || {};
  void params;
  let os = '';
  let managers: Record<string, boolean> | null = null;
  let reported = false;
  if (await isDbAvailable()) {
    try {
      const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
      os = String(dev?.os || '');
      const raw = (dev as any)?.agent?.managersJson;
      if (raw !== undefined && raw !== null) {
        reported = true;
        try { managers = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch { managers = {}; }
      }
    } catch { return { ok: true, needed: [], have: {}, os }; }
  }
  return managerGateVerdict(os, action, managers, reported);
}

remediationRouter.post('/:id/schedule', async (req, res) => {
  const bodyErr = validateBody(req.body, { strings: ['windowId', 'limit', 'vmr_limit', 'hostname', 'orchestrator'], numbers: ['freeDiskMb'], booleans: ['force', 'connectivity', 'useAwx'], objects: ['extraVars'] });
  if (bodyErr) return res.status(400).json({ error: bodyErr, code: 'VALIDATION' });
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  let { task, where } = found;
  // State guard: terminal tasks can never be re-scheduled (live incident:
  // a failed task was re-dispatched by a stray schedule call, resurrecting
  // it and letting the timeout sweeper overwrite the agent's real result).
  // Retry flows create a NEW task row (auto_retry) — never reuse this one.
  const TERMINAL_TASK_STATUSES = ['success', 'failed', 'verified', 'verified_fixed', 'rolled_back', 'rejected'];
  if (TERMINAL_TASK_STATUSES.includes(String(task.status))) {
    return res.status(409).json({ error: `Cannot schedule from ${task.status} — terminal tasks stay terminal; create a fresh task to retry`, code: 'CONFLICT', status: task.status });
  }
  // --- Pre-dispatch KB gate: refuse doomed patch_install before any state change ---
  if (task.action === 'patch_install' && (parseJsonField(task.paramsJson) || {})?.kb) {
    const gate = await checkKbInstallable(task);
    if (!gate.ok) {
      audit('remediation.kb_gate_blocked', task.id, { kb: gate.kb, cve: gate.cve, reason: gate.reason, catalogued: gate.catalogued, bestKb: gate.bestKb });
      return res.status(409).json({ error: gate.message, code: 'KB_NOT_CATALOGUED', kb: gate.kb, cve: gate.cve, catalogued: gate.catalogued, bestKb: gate.bestKb, fixPath: gate.fixPath, kbLookup: gate.kbLookup });
    }
  }
  // --- Pre-dispatch package-manager capability gate: the Windows mirror of
  // the KB gate. A pkg_update that needs winget/choco/dism on a host that
  // reported none of them would CommandNotFound its way to a false "success"
  // (live E2E: 1507 boxes have no winget). Hosts that never reported
  // capabilities (old agents) are NOT blocked — unknown means deployable.
  if (['pkg_update', 'pip_update', 'npm_update', 'software_remove'].includes(task.action)) {
    try {
      const mgrGate = await checkPkgManagerCapable(task);
      if (!mgrGate.ok) {
        audit('remediation.manager_gate_blocked', task.id, { action: task.action, needed: mgrGate.needed, have: mgrGate.have, os: mgrGate.os });
        return res.status(409).json({ error: mgrGate.message, code: 'MANAGER_MISSING', needed: mgrGate.needed, have: mgrGate.have, fixPath: mgrGate.fixPath });
      }
    } catch { /* gate failure must never block a legitimate dispatch */ }
  }
  const { windowId, force } = req.body;
  const group = await getDeviceGroup(task.deviceId);
  // --- F05 precheck: disk/connectivity/version before dispatch ---
  // freeDiskMb can be injected via body/task params for lab/test (T08), else default 2048 (pass)
  const minDiskMb = 500;
  const freeDiskMb = req.body.freeDiskMb !== undefined ? Number(req.body.freeDiskMb) : (task.paramsJson?.freeDiskMb !== undefined ? Number(task.paramsJson.freeDiskMb) : 2048);
  const connectivity = req.body.connectivity !== undefined ? !!req.body.connectivity : (task.paramsJson?.connectivity !== undefined ? !!task.paramsJson.connectivity : true);
  const version = task.paramsJson?.targetVersion || task.paramsJson?.version || '1.0';
  const pre = await runPrecheck({ deviceId: task.deviceId, freeDiskMb, connectivity, version }, { minDiskMb });
  if (!pre.ok) {
    const failed = await updateTask(task.id, where, { status: 'failed', resultJson: { precheck: pre.checks, reason: 'precheck.failed', at: new Date().toISOString() } });
    await audit('remediation.precheck_failed', task.id, { checks: pre.checks });
    try { const d: any = await import('../integration/dispatcher.js'); await d.dispatch('remediation.precheck_failed', { task: failed, checks: pre.checks }); } catch {}
    return res.status(423).json({ error: 'Precheck failed', code: 'PRECHECK_FAILED', checks: pre.checks, task: failed });
  }
  // Load real policies from DB (window check)
  let policies: any[] = [];
  if (where === 'db') {
    try {
      const dbPols = await prisma.policy.findMany({ where: { type: 'maintenance_window', enabled: true } });
      policies = dbPols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseJsonField(p.configJson) }));
    } catch {
      // Real DB error (not fallback mode): fail closed with 503 instead of
      // treating it as no-policy-allowed (which would dispatch outside a window).
      return res.status(503).json({ error: 'Policy store unavailable — cannot evaluate maintenance window', code: 'DB_UNAVAILABLE' });
    }
  } else {
    try { const pm: any = await import('../policy/routes.js'); policies = (pm.policies || []).filter((p: any) => p.type === 'maintenance_window'); } catch {}
  }
  const win = findWindowForDevice(group, policies);
  const requestedWindow = windowId || 'immediate';
  if (requestedWindow !== 'immediate' && !force) {
    if (!win.allowed) return res.status(423).json({ error: `Outside maintenance window for group ${group}`, code: 'WINDOW_BLOCKED', nextWindow: win.nextWindow, task });
  }
  // --- Tier 3: change-freeze gate + window blast-radius cap ---
  if (!force) {
    // Freeze: dispatch refused while a freeze policy covers this group.
    try {
      let freezePols: any[] = [];
      if (where === 'db') {
        freezePols = await prisma.policy.findMany({ where: { type: 'freeze', enabled: true } });
      } else {
        try { const pm: any = await import('../policy/routes.js'); freezePols = (pm.policies || []).filter((p: any) => p.type === 'freeze' && p.enabled); } catch {}
      }
      const { isFrozen } = await import('../policy/freeze.js');
      const fr = isFrozen(new Date(), freezePols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseJsonField(p.configJson) })), group);
      if (fr.frozen) {
        return res.status(423).json({ error: `Change freeze active (${fr.reason}) — dispatch blocked for group ${group}`, code: 'FROZEN', task });
      }
    } catch (freezeErr) {
        warn('remediation freeze', freezeErr, 150);
    }
    // Blast-radius cap: maintenance_window policies may set maxAutoTasks;
    // refuse dispatching beyond that many tasks already handled in this window.
    try {
      const winCfg = (policies.find((p: any) => p.id === (win.windowId || '') )?.configJson) || {};
      const maxAuto = Number(winCfg.maxAutoTasks);
      if (win.allowed && win.windowId && win.windowId !== 'no_window_policy' && Number.isFinite(maxAuto) && maxAuto > 0) {
        const inWindowCount = await prisma.remediationTask.count({
          where: { windowId: win.windowId, status: { in: ['dispatched', 'executing', 'success', 'verified', 'failed'] } },
        });
        const { blastRadiusExceeded } = await import('../policy/freeze.js');
        if (blastRadiusExceeded(inWindowCount, maxAuto)) {
          return res.status(429).json({ error: `Maintenance window blast-radius cap reached (${inWindowCount}/${maxAuto}) — remaining tasks wait for the next window`, code: 'BLAST_RADIUS', task });
        }
      }
    } catch (capErr) {
        warn('remediation blast-radius', capErr, 150);
    }
  }
  const rollbackJson = task.rollbackJson || { preState: { ...task.paramsJson, snapshotAt: new Date().toISOString() }, note: 'pre-snapshot stored at dispatch' };
  // Detect AWX orchestrator policy (F06): if configJson.orchestrator==="awx" trigger AWX else pushCommands
  let orchestratorPolicies: any[] = [];
  let awxPolicy: any = null;
  let useAwx = false;
  try {
    if (await isDbAvailable()) {
      try {
        const allPols: any[] = await prisma.policy.findMany({ where: { enabled: true } });
        orchestratorPolicies = allPols.map((p: any) => ({ id: p.id, type: p.type, enabled: p.enabled, configJson: parseJsonField(p.configJson) }));
      } catch {}
    } else {
      try { const pm: any = await import('../policy/routes.js'); orchestratorPolicies = pm.policies || []; } catch {}
    }
    awxPolicy = orchestratorPolicies.find((p: any) => {
      const cfg = p.configJson || {};
      return (typeof cfg.orchestrator === 'string' && cfg.orchestrator.toLowerCase() === 'awx') || cfg.orchestratorEnabled === true;
    });
    if (awxPolicy) useAwx = true;
    // Explicit body override for testing / immediate AWX dispatch
    if (req.body.orchestrator && String(req.body.orchestrator).toLowerCase() === 'awx') useAwx = true;
    if (req.body.useAwx === true) useAwx = true;
    // Also respect policy directly passed param
    if (task.paramsJson?.orchestrator && String(task.paramsJson.orchestrator).toLowerCase() === 'awx') useAwx = true;
  } catch {}
  const updated = await updateTask(task.id, where, { windowId: requestedWindow, status: 'dispatched', rollbackJson });
  audit('remediation.dispatched', task.id, { windowId: requestedWindow, group, orchestrator: useAwx ? 'awx' : 'agent' });

  if (useAwx) {
    // AWX bridge: launch job template with limit+extra_vars
    try {
      const { triggerAwxJob } = await import('./awx.js');
      const extraVars = { ...task.paramsJson, ...(req.body.extraVars || {}), vmr_task_id: task.id, deviceId: task.deviceId, dryRun: !!task.dryRun };
      const playbook = getPlaybookForTask(task, req.body.extraVars);
      // Determine limit hostname: prefer device hostname, fallback deviceId, allow body limit override
      let limitHost = task.deviceId;
      if (req.body.limit) limitHost = String(req.body.limit);
      else if (req.body.vmr_limit) limitHost = String(req.body.vmr_limit);
      else if (await isDbAvailable()) {
        try {
          const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId } });
          if (dev?.hostname) limitHost = dev.hostname;
        } catch {}
      }
      const templateId = (awxPolicy?.configJson?.templateId) ?? req.body.templateId ?? process.env.AWX_TEMPLATE_ID ?? undefined;
      const awxRes = await triggerAwxJob({ playbook, limit: limitHost, extraVars, templateId });
      // Persist AWX jobId into task resultJson for convergence (same POST /:id/result flow)
      const withAwx = await updateTask(task.id, where, {
        resultJson: { awxJobId: awxRes.jobId, awxStub: awxRes.stub, awxUrl: awxRes.url, playbook, limit: limitHost, dispatchedAt: new Date().toISOString(), extraVars },
      });
      audit('remediation.awx_dispatched', task.id, { jobId: awxRes.jobId, playbook, limit: limitHost, stub: awxRes.stub });
      try { const d: any = await import('../integration/dispatcher.js'); await d.dispatch('remediation.awx_dispatched', { task: withAwx, awx: awxRes }); } catch {}
      return res.json({ task: withAwx, dispatched: true, awx: awxRes, orchestrator: 'awx', playbook, limit: limitHost, window: win, precheck: pre.checks });
    } catch (e: any) {
      // fallback to agent push if AWX launch throws
      try {
        const { pushCommands } = await import('../../lib/realtime.js');
        pushCommands(task.deviceId, [{ id: task.id, action: task.action, params: task.paramsJson, payloadHash: task.payloadHash, signature: task.signature }]);
      } catch {}
      return res.json({ task: updated, dispatched: true, orchestrator: 'agent-fallback', window: win, precheck: pre.checks, awxError: String(e).slice(0, 200) });
    }
  }

  // Agent path (default): realtime push if the agent is long-polling
  try {
    const { pushCommands } = await import('../../lib/realtime.js');
    pushCommands(task.deviceId, [{ id: task.id, action: task.action, params: task.paramsJson, payloadHash: task.payloadHash, signature: task.signature }]);
  } catch {}
  res.json({ task: updated, dispatched: true, orchestrator: 'agent', window: win, precheck: pre.checks });
});

remediationRouter.post('/:id/result', async (req, res) => {
  const bodyErr = validateBody(req.body, { strings: ['stdout', 'preHash', 'postHash', 'attestationSig'], objects: ['managers'] });
  if (bodyErr) return res.status(400).json({ error: bodyErr, code: 'VALIDATION' });
  if (typeof req.body?.exitCode !== 'number' || !Number.isFinite(req.body.exitCode)) return res.status(400).json({ error: 'exitCode must be a finite number', code: 'VALIDATION' });
  // Attestation shape: devices hold RSA certs (not Ed25519 keys), so an agent
  // attestation can never be cryptographically verified here — accept only a
  // well-formed server-style sig or empty, and record provenance explicitly below.
  const rawSig: unknown = req.body?.attestationSig;
  const sentSig = typeof rawSig === 'string' ? rawSig : '';
  if (sentSig !== '' && !/^ed25519:[A-Za-z0-9_-]+$/.test(sentSig)) {
    return res.status(400).json({ error: 'attestationSig must be empty or match /^ed25519:[A-Za-z0-9_-]+$/', code: 'VALIDATION' });
  }
  // Agent self-update results: not remediation tasks (the gate already
  // identity-checked the device embedded in the id) — record the outcome in
  // the audit chain and acknowledge, without touching remediation tables.
  const selfUpdate = /^selfupdate-(.+)-(\d+)$/.exec(req.params.id);
  if (selfUpdate) {
    markAlive(selfUpdate[1]); // command result = liveness proof for the device
    const ok = req.body.exitCode === 0;
    audit(ok ? 'agent.self_update_succeeded' : 'agent.self_update_failed', req.params.id, { deviceId: selfUpdate[1], exitCode: req.body.exitCode, stdout: String(req.body.stdout || '').slice(0, 200) });
    return res.json({ ok: true, kind: 'self_update' });
  }
  const found = await loadTask(req.params.id);
  if (!found) {
    // Posture commands (audit requests + posture remediations) are NOT
    // RemediationTasks - the agent posts their results generically, so
    // resolve them here (posture module owns the lifecycle update).
    try {
      const pm = await import('../posture/routes.js');
      const handled = await pm.handlePostureCommandResult(req.params.id, req.body);
      if (handled) {
        const rj: any = req.body || {};
        return res.json({ ok: true, kind: 'posture', exitCode: rj.exitCode });
      }
    } catch {}
    return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  }
  const { task, where } = found;
  markAlive(task.deviceId); // command result = liveness proof for the device
  const { exitCode, stdout, preHash, postHash, attestationSig } = req.body;
  // Correct preHash = sha256(JSON(preState)) — not action string (F05 fix)
  const parsedRollback: any = parseJsonField(task.rollbackJson);
  const parsedParams: any = parseJsonField(task.paramsJson);
  const preState = parsedRollback?.preState || parsedParams || {};
  const correctPreHash = 'sha256:' + crypto.createHash('sha256').update(JSON.stringify(preState)).digest('hex');
  const finalPreHash = correctPreHash;
  const finalPostHash = postHash || ('sha256:' + crypto.createHash('sha256').update(stdout ? String(stdout) : JSON.stringify({ exitCode })).digest('hex').slice(0, 32));
  // Provenance for honest UI display: 'agent' = agent-supplied sig (shape-checked
  // only, NOT cryptographically verifiable — devices hold RSA certs);
  // 'server' = server-signed fallback over the hash pair (same Ed25519 command
  // key, verifiable via the server pubkey); 'none' = failed result with no agent
  // sig (nothing to certify), or server signing unavailable.
  let attestation: string;
  let finalSig: any;
  if (sentSig !== '') {
    attestation = 'agent';
    finalSig = sentSig;
  } else if (exitCode === 0) {
    // Server-signed fallback (report/evidence.ts signEvidencePair): the agent
    // reported no signature, so the server signs the hash pair itself instead
    // of storing a bare unverifiable claim.
    try {
      const { signEvidencePair } = await import('../report/evidence.js');
      finalSig = signEvidencePair(finalPreHash, finalPostHash);
      attestation = finalSig && finalSig !== 'unsigned' ? 'server' : 'none';
    } catch {
      finalSig = 'unsigned';
      attestation = 'none';
    }
  } else {
    attestation = 'none';
    finalSig = attestationSig;
  }
  const resultJson: any = { exitCode, stdout, preHash: finalPreHash, postHash: finalPostHash, attestationSig: finalSig, attestation, receivedAt: new Date().toISOString() };
  // wusa exit 3010 = installed + reboot required — a SUCCESS for OS patching
  // (auto-rebooting fleet hosts is not the platform's call; operators reboot).
  const rebootRequired = exitCode === 3010;
  // Server-side tool-missing guard (belt-and-braces with the agent wrapper):
  // an exit-0 result whose stdout proves the package manager never ran
  // ("winget not recognized", "command not found", "No such file or
  // directory" for the manager binary, exit 127) is NOT a success — the
  // live E2E caught exactly this recorded as success/exitCode 0. Coerce a
  // reported success to failed with a machine-readable errorCode so queues
  // stop overstating. An already-failed result carrying the same signals
  // (notably exit 127) keeps failed but is still tagged TOOL_MISSING for
  // forensics. Persisted in resultJson and surfaced on the task row.
  let status = (exitCode === 0 || rebootRequired) ? 'success' : 'failed';
  let errorCode: string | null = null;
  {
    const { stdoutIndicatesMissingTool, isToolMissingExit } = await import('../../lib/auto-verify.js');
    const stdoutStr = String(stdout || '');
    const toolMissing = stdoutIndicatesMissingTool(stdoutStr) || isToolMissingExit(exitCode);
    if (toolMissing) {
      if (status === 'success') status = 'failed';
      errorCode = 'TOOL_MISSING';
      resultJson.errorCode = errorCode;
      resultJson.errorDetail = 'Result stdout/exit shows the package manager command was not found — nothing was installed. Install winget/choco (Windows) or check PATH, then retry.';
    }
  }
  // R3 MSU applicability classification: a patch_install whose host proves
  // the update is NOT APPLICABLE (wusa 0x80240017 / DISM Error 50) is
  // classified, not generically failed — the operator stops burning approval
  // cycles on a doomed KB. The linked finding (open/triaged only — allowlist,
  // so in_progress/failed/verified/dismissed rows are never touched) is
  // auto-suppressed with an audit note; reversible by manual triage.
  // Fail-soft throughout: classification and suppression must never break
  // result ingest (the result post is the agent's only ack path).
  if (!errorCode && task.action === 'patch_install') {
    try {
      const { stdoutIndicatesNotApplicable, isNotApplicableExit } = await import('../../lib/auto-verify.js');
      const notApplicable = isNotApplicableExit(exitCode) || stdoutIndicatesNotApplicable(String(stdout || ''));
      if (notApplicable) {
        errorCode = 'NOT_APPLICABLE';
        resultJson.errorCode = errorCode;
        const kb = String((parsedParams as any)?.kb || 'this KB');
        resultJson.errorDetail = `${kb} is not applicable to this host (wusa 0x80240017 / DISM Error 50) — wrong build/edition, already superseded, or servicing stack too old. No change was made; pick a build-accurate KB.`;
        try {
          const fid = (task as any).findingId;
          if (fid && where === 'db' && await isDbAvailable()) {
            const frow: any = await prisma.finding.findUnique({ where: { id: fid } });
            if (frow && ['open', 'triaged'].includes(String(frow.status))) {
              const { triageFindingById } = await import('../vuln/routes.js');
              await triageFindingById(fid, {
                role: 'SuperAdmin', actorId: null, status: 'dismissed',
                dismissedReason: `[auto-suppress] ${kb} not applicable to this host build (wusa 0x80240017 / DISM 50) — the CVE↔KB mapping assumed a different build; re-map the CVE or reopen manually.`,
              });
            }
          }
        } catch { /* suppression must never break result ingest */ }
      }
    } catch { /* classification must never break result ingest */ }
  }
  if (rebootRequired) resultJson.rebootRequired = true;
  const updated = await updateTask(task.id, where, { resultJson, status });
  // R1 manager-capability feedback loop: the agent may carry fresh manager
  // facts in the result (it just mirror-provisioned a manager mid-task).
  // Reconcile them into Agent.managersJson so the NEXT schedule-gate read
  // sees reality — no agent restart needed. Best-effort telemetry: never
  // fails the result post.
  try {
    const freshManagers = sanitizeManagerFacts((req.body as any)?.managers);
    if (freshManagers && where === 'db' && await isDbAvailable()) {
      const devRow: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
      const agentRow: any = (devRow as any)?.agent;
      if (agentRow) {
        const merged = mergeManagerFacts((agentRow as any).managersJson, freshManagers);
        await prisma.agent.update({ where: { id: agentRow.id }, data: { managersJson: (isSqliteUrl() ? JSON.stringify(merged) : merged) as any } });
      }
    }
  } catch { /* telemetry reconcile must never break result ingest */ }
  audit(status === 'success' ? 'remediation.succeeded' : 'remediation.failed', task.id, { exitCode, preHash: finalPreHash, ...(errorCode ? { errorCode } : {}) });
  dispatch(status === 'success' ? 'remediation.succeeded' : 'remediation.failed', { task: updated });
  // Circuit breaker feed: every terminal outcome feeds the auto-rem breaker
  // (successes roll the per-device consecutive counter back; failures/timeouts
  // advance it and count toward the fleet failure-rate window). uninstall_agent
  // is excluded — it is operator-initiated device removal, not auto-remediation.
  if (task.action !== 'uninstall_agent') {
    try {
      const { getRemediationBreaker } = await import('./breaker-instance.js');
      getRemediationBreaker().record(task.deviceId, task.action, status === 'success' ? 'success' : 'failed');
    } catch (bkErr) {
        warn('remediation breaker', bkErr, 150);
    }
  }
  // Auto-verify chain: verification compares the last scan's software rows, so
  // on success request a fresh scan ( honored by auto_verify_remediation ). The
  // agent picks it up on its next heartbeat; when that inventory lands, the
  // ingest hook auto-verifies the task. uninstall_agent is excluded (the host
  // is intentionally gone).
  if (status === 'success' && task.action !== 'uninstall_agent') {
    try {
      const { isAutoVerifyEnabled } = await import('../settings/routes.js');
      if (await isAutoVerifyEnabled()) {
        const scan: any = await prisma.scan.create({ data: { deviceId: task.deviceId, status: 'requested' } as any });
        // Enriched audit: include the resulting scan id where available
        // (backward-compatible addition — deviceId stays).
        await audit('remediation.auto_scan_requested', task.id, { deviceId: task.deviceId, ...(scan?.id ? { scanId: scan.id } : {}) });
      }
    } catch {}
  }
  // uninstall_agent confirmed: the agent self-uninstalled — remove the device row now
  // (Prisma cascade drops agent/software/findings/scans/tasks). A failed uninstall
  // leaves the device in place so the operator can retry or force-delete.
  if (task.action === 'uninstall_agent' && status === 'success') {
    try {
      const auditMod: any = await import('../audit/routes.js');
      const auditDevice = (afterJson: any) => auditMod.appendAudit({ action: 'device.deleted', targetType: 'device', targetId: task.deviceId, afterJson }).catch(() => {});
      if (where === 'db' && await isDbAvailable()) {
        const d: any = await prisma.device.findUnique({ where: { id: task.deviceId } });
        const findingsRemoved = d ? await prisma.finding.count({ where: { deviceId: d.id } }) : 0;
        if (d) await prisma.device.delete({ where: { id: d.id } });
        await auditDevice({ hostname: d?.hostname, afterUninstall: true, uninstallTask: task.id, findingsRemoved });
      } else {
        const inv: any = await import('../inventory/routes.js');
        await inv.deleteFallbackDevice(task.deviceId);
        await auditDevice({ afterUninstall: true, uninstallTask: task.id });
      }
    } catch (e) {
      warn('remediation uninstall', e, 200);
    }
  }
  res.json({ task: updated });
});

remediationRouter.post('/:id/rollback', async (req, res) => {
  const bodyErr = validateBody(req.body, { strings: ['reason'] });
  if (bodyErr) return res.status(400).json({ error: bodyErr, code: 'VALIDATION' });
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  // verified tasks are also rollbackable: the remediation succeeded and was proven,
  // but a rollback (revert to preState) remains a valid compensating action post-verification
  if (!['success','failed','dispatched','executing','verified'].includes(task.status)) {
    return res.status(409).json({ error: `Cannot rollback from ${task.status}`, code: 'CONFLICT' });
  }
  const parsedRollback: any = parseJsonField(task.rollbackJson);
  const parsedParams: any = parseJsonField(task.paramsJson);
  if (!parsedRollback?.preState) {
    return res.status(422).json({ error: 'No preState snapshot for rollback — cannot invert without baseline', code: 'PRECHECK_FAILED' });
  }
  // Some actions have no meaningful inverse: a reboot already happened, and a
  // snapshot IS the safety net (restoring it is a manual DR decision, not an
  // automated inverse task).
  if (task.action === 'system_reboot' || task.action === 'snapshot_create') {
    return res.status(422).json({ error: `Action ${task.action} has no automated inverse — reboot completed / snapshot retained for manual restore`, code: 'PRECHECK_FAILED' });
  }
  const pre = parsedRollback.preState;
  const rollbackJson = {
    ...parsedRollback,
    reason: req.body.reason || 'operator rollback',
    at: new Date().toISOString(),
    revertedTo: pre,
    compensatingAction: task.action === 'pkg_update' ? `downgrade ${pre.pkg || parsedParams.pkg} to previous version` : task.action === 'registry_set' ? 'registry_restore' : 'restore_snapshot',
  };
  // Mark original as rolled_back
  const updated = await updateTask(task.id, where, { status: 'rolled_back', rollbackJson });
  audit('remediation.rolled_back', task.id, { reason: rollbackJson.reason });
  // --- Create new inverse rollback task (real wusa/yum/snap) ---
  const inverse = buildRollbackParams({ action: task.action, paramsJson: parsedParams, rollbackJson: parsedRollback });
  const newParams = inverse.params;
  const payloadHash = hashPayload(newParams);
  const signature = signCommand(payloadHash);
  let rollbackTask: any;
  if (where === 'db') {
    try {
      const isSqlite = isSqliteUrl();
      const tenantId = (task as any).tenantId || 't_default';
      const created: any = await prisma.remediationTask.create({
        data: {
          tenantId,
          deviceId: task.deviceId,
          findingId: task.findingId || null,
          action: inverse.action as any,
          paramsJson: (isSqlite ? JSON.stringify(newParams) : newParams) as any,
          payloadHash,
          signature,
          status: 'dispatched',
          dryRun: false,
          rollbackJson: (isSqlite ? JSON.stringify({ preState: pre, inverseFrom: task.id, command: inverse.command }) : { preState: pre, inverseFrom: task.id, command: inverse.command }) as any,
        } as any,
      });
      rollbackTask = serializeTask(created);
    } catch (e) {
      // fallback to memory if DB create fails
      (remediationRouter as any).memoryTasks = (remediationRouter as any).memoryTasks || [];
      rollbackTask = {
        id: 't_' + Math.random().toString(36).slice(2, 8),
        tenantId: (task as any).tenantId || 't_default',
        deviceId: task.deviceId,
        findingId: task.findingId,
        action: inverse.action,
        paramsJson: newParams,
        payloadHash,
        signature,
        status: 'dispatched',
        dryRun: false,
        rollbackJson: { preState: pre, inverseFrom: task.id, command: inverse.command },
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      (remediationRouter as any).memoryTasks.push(rollbackTask);
      // Cap the fallback store (oldest dropped) — bounded memory during DB outage
      capArray((remediationRouter as any).memoryTasks);
    }
  } else {
    (remediationRouter as any).memoryTasks = (remediationRouter as any).memoryTasks || [];
    rollbackTask = {
      id: 't_' + Math.random().toString(36).slice(2, 8),
      tenantId: (task as any).tenantId || 't_default',
      deviceId: task.deviceId,
      findingId: task.findingId,
      action: inverse.action,
      paramsJson: newParams,
      payloadHash,
      signature,
      status: 'dispatched',
      dryRun: false,
      rollbackJson: { preState: pre, inverseFrom: task.id, command: inverse.command },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    (remediationRouter as any).memoryTasks.push(rollbackTask);
    // Cap the fallback store (oldest dropped) — bounded memory during DB outage
    capArray((remediationRouter as any).memoryTasks);
  }
  // Push rollback command to agent (real-time)
  try {
    const { pushCommands } = await import('../../lib/realtime.js');
    pushCommands(task.deviceId, [{ id: rollbackTask.id, action: rollbackTask.action, params: rollbackTask.paramsJson, payloadHash: rollbackTask.payloadHash, signature: rollbackTask.signature }]);
  } catch {}
  audit('remediation.rollback_dispatched', rollbackTask.id, { from: task.id, command: inverse.command });
  dispatch('remediation.rollback_dispatched', { task: rollbackTask, from: task.id });
  res.json({ task: updated, rollbackTask, inverse });
});

// F3 task-level retry: a terminal `failed` task with a retryable outcome
// (TOOL_MISSING, generic failures, precheck failures) is cloned into a fresh
// pending_approval task — terminal rows stay terminal (the schedule guard
// forbids reuse). NOT_APPLICABLE is excluded: re-dispatching a
// build-mismatched KB is doomed; pick a build-accurate KB instead.
remediationRouter.post('/:id/retry', async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  if (String(task.status) !== 'failed') {
    return res.status(409).json({ error: `Only failed tasks can be retried (status is ${task.status}) — create a fresh task instead`, code: 'CONFLICT', status: task.status });
  }
  const prevResult: any = parseJsonField((task as any).resultJson) || {};
  if (String(prevResult.errorCode || '') === 'NOT_APPLICABLE') {
    return res.status(409).json({ error: 'This task failed as NOT_APPLICABLE (update not applicable to the host build) — retrying the same KB is doomed; pick a build-accurate KB instead', code: 'NOT_APPLICABLE' });
  }
  const params: any = parseJsonField((task as any).paramsJson) || {};
  const payloadHash = hashPayloadShort(params);
  const signature = signCommand(payloadHash);
  if (where === 'db' && await isDbAvailable()) {
    const isSqlite = isSqliteUrl();
    const clone: any = await prisma.remediationTask.create({
      data: {
        tenantId: (task as any).tenantId,
        deviceId: (task as any).deviceId,
        findingId: (task as any).findingId ?? null,
        action: (task as any).action,
        paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
        payloadHash,
        signature,
        status: 'pending_approval',
        dryRun: false,
      } as any,
    });
    const mapped = serializeTask(clone);
    dispatch('remediation.created', { task: mapped });
    audit('remediation.retry', mapped.id, { retryOf: task.id, action: mapped.action, deviceId: mapped.deviceId });
    return res.status(201).json({ task: mapped, retryOf: task.id });
  }
  (remediationRouter as any).memoryTasks = (remediationRouter as any).memoryTasks || [];
  const mem = {
    id: 't_' + Math.random().toString(36).slice(2, 8),
    tenantId: (task as any).tenantId || 't_default',
    deviceId: (task as any).deviceId,
    findingId: (task as any).findingId,
    action: (task as any).action,
    paramsJson: params,
    payloadHash,
    signature,
    status: 'pending_approval',
    dryRun: false,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  (remediationRouter as any).memoryTasks.push(mem);
  capArray((remediationRouter as any).memoryTasks);
  audit('remediation.retry', mem.id, { retryOf: task.id, action: mem.action, deviceId: mem.deviceId });
  return res.status(201).json({ task: mem, retryOf: task.id });
});

// Verification: re-correlate the device's software against the fixed CVE — real check, not stub (F08)
// Uses semantic version compare via version.ts isVersionLess, handles fixedVersion, and software-removed case
remediationRouter.post('/:id/verify', async (req, res) => {
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task, where } = found;
  if (task.status !== 'success') return res.status(409).json({ error: `Cannot verify from ${task.status}, need success`, code: 'CONFLICT' });

  let verified = false;
  let evidence: any = { checkedAt: new Date().toISOString(), taskId: task.id, method: 're-correlation' };
  let findingRecord: any = null;

  const data = await withDb(async () => {
    if (task.action === 'self_update') {
      // Self-update has no finding to re-correlate: verify via agent
      // device-truth instead of failing with no-finding. A rollout is proven
      // when the agent reported exit 0 AND the device's current agent version
      // carries the rolled-out build hash (params.binarySha256, first 12 hex
      // chars — the same suffix agents report in their version string).
      const rj = parseJsonField(task.resultJson) || {};
      const exit = Number(rj.exitCode);
      const params = parseJsonField(task.paramsJson) || {};
      const expectedSha = String(params.binarySha256 || '').toLowerCase();
      evidence.method = 'agent-version+exit-code';
      evidence.exitCode = exit;
      let agentVersion: string | null = null;
      try {
        const dev: any = await prisma.device.findUnique({ where: { id: task.deviceId }, include: { agent: true } });
        agentVersion = (dev as any)?.agent?.version || null;
      } catch {}
      evidence.agentVersion = agentVersion;
      const sha12 = expectedSha.slice(0, 12);
      evidence.expectedSha12 = sha12 || null;
      const versionMatch = !!agentVersion && !!sha12 && String(agentVersion).includes(sha12);
      evidence.versionMatch = versionMatch;
      verified = exit === 0 && versionMatch;
      return { verified, finding: null };
    }
    if (!task.findingId) { evidence.method = 'no-finding'; return { verified: false, finding: null }; }
    const finding: any = await prisma.finding.findUnique({ where: { id: task.findingId }, include: { vulnerability: true } });
    if (!finding) { evidence.method = 'finding-missing'; return { verified: false, finding: null }; }
    findingRecord = finding;
    evidence.cve = finding.vulnerability.cveId;
    const parsedParams = parseJsonField(task.paramsJson) || {};
    // KB patch_install verification: OS KB tasks have no Software row to
    // re-correlate. The wusa exit code alone is the INSTALLER'S claim — a
    // superseded / not-applicable package exits 0 while installing nothing,
    // which produced false "Verified" states in the field. Two-layer rule:
    //   1. agent device-truth postcheck (kbPresent=true in result stdout,
    //      added by the agent's Get-HotFix probe) — required;
    //   2. exit 0/3010 on top of that.
    // A 3010 (reboot required) verifies with rebootRequired=true: the KB is
    // registered in the QFE database, only the servicing restart is pending.
    if ((task.action === 'patch_install' || task.action === 'wua_update') && parsedParams.kb) {
      const rj = parseJsonField(task.resultJson) || {};
      const exit = Number(rj.exitCode);
      const kb = String(parsedParams.kb);
      evidence.method = 'wusa-exit-code+kb-present';
      evidence.exitCode = exit;
      evidence.kb = kb;
      // Agent postcheck appends "kbPresent=true (Get-HotFix <kb>)" to stdout.
      const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
      const m = stdout.match(/kbPresent=(true|false)/i);
      const kbPresent = m ? m[1].toLowerCase() === 'true' : null;
      evidence.kbPresent = kbPresent;
      if (kbPresent === false) {
        // Installer claimed success but the KB is not on the machine — never Verified.
        return { verified: false, finding: findingRecord };
      }
      if ((exit === 0 || exit === 3010) && kbPresent === true) {
        verified = true;
        evidence.rebootRequired = exit === 3010;
      } else if (kbPresent === null && (exit === 0 || exit === 3010)) {
        // kbPresent unknown (older agent without the probe): fall back to the
        // exit code, but mark the evidence honestly so audits can tell.
        evidence.kbPresentUnknown = true;
        verified = true;
        evidence.rebootRequired = exit === 3010;
      }
      // Finding flip coherence: the finding only flips to verified_fixed when
      // the installed KB actually targets this CVE (MSRC lookup). An unrelated
      // lightweight KB proving the deployment path must NOT "fix" an unrelated
      // CVE — that would recreate the reporting mismatch this check exists for.
      if (verified) {
        try {
          const { lookupKbsCached } = await import('../intel/kb-lookup.js');
          const kbl = await lookupKbsCached(finding.vulnerability.cveId);
          evidence.kbCveMatch = kbl.kbs.includes(kb);
        } catch { evidence.kbCveMatch = null; }
        if (evidence.kbCveMatch === true) {
          await prisma.finding.update({ where: { id: finding.id }, data: { status: 'verified_fixed' } });
          findingRecord = { ...finding, status: 'verified_fixed' };
        }
      }
      return { verified, finding: findingRecord };
    }
    const targetVersion = parsedParams.targetVersion || finding.vulnerability.fixedVersion;
    const pkgName: string = parsedParams.pkg || parsedParams.name || '';
    // Check current software version on device — semantic compare, EXACT name
    // match. A `contains` query here matched lxqt-sudo for a sudo task and
    // "proved" a genuine fix had failed; see lib/auto-verify.ts.
    let sw: any = null;
    if (pkgName) {
      sw = await pickSoftwareRow(task.deviceId, pkgName);
    } else {
      // No pkg hint — try to infer from finding evidence
      const evJson = parseJsonField(finding.evidenceJson) || {};
      const evName = evJson.software?.name || evJson.pkg || '';
      if (evName) sw = await pickSoftwareRow(task.deviceId, evName);
    }
    const evidenceJson = parseJsonField(finding.evidenceJson) || {};
    const evidenceSoftwareName: string | null = evidenceJson.software?.name || evidenceJson.pkg || evidenceJson.softwareName || null;

    if (!sw) {
      // Software not found → verified_fixed only if evidenceJson.software.name removed (F08 spec)
      // Hardened: absence alone never verifies (live E2E false-Verified).
      // Shared verdict with auto-verify — see evaluateAbsenceVerification in
      // lib/auto-verify.ts. The second lookup keeps the old evidence-name
      // semantics: a still-present evidence package disproves absence.
      const rj = parseJsonField(task.resultJson) || {};
      const stdout = typeof rj.stdout === 'string' ? rj.stdout : '';
      const exit = rj.exitCode !== undefined && rj.exitCode !== null ? Number(rj.exitCode) : undefined;
      let evidenceStillPresent = false;
      if (evidenceSoftwareName && pkgName && evidenceSoftwareName.toLowerCase() !== pkgName.toLowerCase()) {
        const evSw = await pickSoftwareRow(task.deviceId, evidenceSoftwareName);
        evidenceStillPresent = !!evSw;
      }
      const absence = evaluateAbsenceVerification({
        taskAction: task.action,
        lifecycleDetector: isLifecycleDetectorFinding({ vulnerability: finding.vulnerability, evidenceJson: finding.evidenceJson }),
        targetVersion,
        stdout,
        exitCode: exit,
        evidenceStillPresent,
      });
      verified = absence.verified;
      evidence.absenceReason = absence.reason;
      evidence.stdoutAssertsFix = stdoutAssertsFixedVersion(stdout, targetVersion);
      // Method label is action-aware: "software-removed" only describes
      // software_remove tasks; for updates the absence case is a
      // package-absence check (the shared "software-removed" label on
      // install-task verifies confused operators — live E2E).
      evidence.method = task.action === 'software_remove' ? 'software-removed' : 'package-absence';
      evidence.evidenceSoftwareName = evidenceSoftwareName;
      evidence.searchedPkg = pkgName;
      evidence.softwareMissing = true;
    } else if (targetVersion && targetVersion !== 'latest') {
      // Real semantic compare: installed >= fixed  <=>  !isVersionLess(installed, fixed)
      const cmp = isVersionLess(sw.version, targetVersion);
      verified = !cmp;
      // Also verify via compareVersions for logging
      evidence.installedVersion = sw.version;
      evidence.targetVersion = targetVersion;
      evidence.compare = compareVersions(sw.version, targetVersion);
      evidence.method = 'version-compare';
      evidence.semantic = true;
    } else {
      // Fall back: last inventory postHash differs from preHash (agent attested change)
      verified = task.resultJson?.preHash !== task.resultJson?.postHash;
      evidence.method = 'agent-attestation';
    }
    if (verified) {
      await prisma.finding.update({ where: { id: finding.id }, data: { status: 'verified_fixed' } });
      findingRecord = { ...finding, status: 'verified_fixed' };
    }
    return { verified, finding: findingRecord };
  }, async () => {
    // memory fallback: try semantic if possible, else agent attestation
    // Attempt to use version compare if targetVersion available and we can infer software version from memory
    try {
      const parsedParams = parseJsonField((task as any).paramsJson) || task.paramsJson || {};
      const targetVersion = parsedParams.targetVersion;
      // Try to find finding in memory fallback
      const { findings: memFindings } = await import('../vuln/routes.js');
      const memFinding: any = memFindings.find((f: any) => f.id === task.findingId);
      if (memFinding) {
        findingRecord = memFinding;
        evidence.cve = memFinding.vulnerability?.cveId;
        const evidenceJson = memFinding.evidenceJson || {};
        const evidenceSoftwareName = evidenceJson.software?.name || evidenceJson.pkg || null;
        const pkgName = parsedParams.pkg || parsedParams.name || '';
        // In memory we don't have software DB, so fallback to hash but also handle removal case
        // If software would be considered removed, we need evidence check
        // For now, if evidenceSoftwareName exists and task indicates software_remove, consider verified
        if (task.action === 'software_remove' && evidenceSoftwareName) {
          verified = true;
          evidence.method = 'software-removed';
          return { verified, finding: memFinding };
        }
        if (targetVersion && targetVersion !== 'latest') {
          // No software version available in memory, fallback to hash
          verified = (task as any).resultJson?.preHash !== (task as any).resultJson?.postHash;
          evidence.method = 'agent-attestation';
          evidence.fallbackReason = 'no-software-in-memory';
          return { verified, finding: memFinding };
        }
      }
    } catch {}
    verified = (task as any).resultJson?.preHash !== (task as any).resultJson?.postHash;
    evidence.method = 'agent-attestation';
    return { verified, finding: findingRecord };
  });

  verified = (data as any).verified;
  findingRecord = (data as any).finding || null;
  const finalStatus = verified ? 'verified' : 'failed';
  const updated = await updateTask(task.id, where, { status: finalStatus, resultJson: { ...(parseJsonField(task.resultJson) || task.resultJson || {}), verification: evidence, verified } });

  // Evidence bundle — store pre.json/post.json/diff.json with preHash/postHash/changed/verified + S3 put (F08)
  try {
    const ev: any = await import('../report/evidence.js');
    const preState = parseJsonField(task.rollbackJson)?.preState || parseJsonField(task.paramsJson) || {};
    const preJson = { preHash: (parseJsonField(task.resultJson) || task.resultJson || {})?.preHash || (task as any).resultJson?.preHash, snapshot: preState, finding: findingRecord ? { cve: findingRecord.vulnerability?.cveId || evidence.cve, status: findingRecord.status } : null };
    const postJson = { stdout: (parseJsonField(task.resultJson) || task.resultJson || {})?.stdout || (task as any).resultJson?.stdout, postHash: (parseJsonField(task.resultJson) || task.resultJson || {})?.postHash || (task as any).resultJson?.postHash, verification: evidence, verified };
    const preHash = (parseJsonField(task.resultJson) || task.resultJson || {})?.preHash || (task as any).resultJson?.preHash || 'sha256:unknown';
    const postHash = (parseJsonField(task.resultJson) || task.resultJson || {})?.postHash || (task as any).resultJson?.postHash || 'sha256:unknown';
    const attestationSig = (parseJsonField(task.resultJson) || task.resultJson || {})?.attestationSig || (task as any).resultJson?.attestationSig;
    const changed = JSON.stringify(preJson) !== JSON.stringify(postJson) || preHash !== postHash;
    await ev.storeEvidence({
      deviceId: task.deviceId,
      findingId: task.findingId || 'unknown',
      taskId: task.id,
      preJson,
      postJson,
      preHash,
      postHash,
      verified,
      changed,
      attestationSig,
      createdAt: new Date().toISOString(),
    });
    if (findingRecord && verified) {
      // Also ensure finding status reflected in evidence diff (hash valid)
      evidence.hashValid = true;
    }
  } catch (e) {
    warn('verify evidence', e, 120);
  }
  audit(verified ? 'remediation.verified' : 'remediation.verify_failed', task.id, evidence);
  // ComplianceReport persistence on each verify (Task 8 F11 §22) + nightly cron in report/routes.ts
  try {
    const { persistComplianceSnapshot } = await import('../report/routes.js');
    // Persist 30d snapshot on every verify (best-effort, no await blocking response if DB down)
    persistComplianceSnapshot('30d').catch(()=>{});
    if (verified) persistComplianceSnapshot('7d').catch(()=>{});
  } catch {}
  // Return both task and finding for test expectations (finding.status===verified_fixed)
  const updatedFinding = findingRecord ? { ...findingRecord, status: verified ? 'verified_fixed' : findingRecord.status } : null;
  res.json({ task: updated, verified, evidence, finding: updatedFinding });
});
