import { Router } from 'express';
import { z } from 'zod';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import multer from 'multer';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDurableWrite } from '../../lib/db.js';
import { VmrError } from '../../lib/errors.js';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { packagesDir as mirrorPackagesDir, trivyDir as mirrorTrivyDir } from '../../lib/agent-mirror.js';

export const settingsRouter = Router();

export const SETTING_KEYS = [
  'auto_remediation_enabled',
  'auto_verify_remediation',
  'scan_frequency_hours',
  'default_scan_group',
  'max_findings_per_scan',
  'package_mirror_retain_server',
  'trivy_auto_update_engine',
  'trivy_auto_update_db',
  'maintenance_windows',
  'posture_auto_audit',
  'kev_two_approvals',
] as const;

/** Package-mirror retention (v2): ON (default) keeps staged app MSIs on
 * server disk for air-gapped serving; OFF makes the server a pass-through
 * cache (fetch upstream, stream to agent, delete). */
export async function isPackageMirrorRetained(): Promise<boolean> {
  const v = await getSetting('package_mirror_retain_server');
  return v !== 'false'; // default true
}

async function getSetting(key: string): Promise<string | null> {
  if (!(await isDbAvailable())) return null;
  const s = await prisma.platformSetting.findUnique({ where: { key } });
  return s?.value ?? null;
}

/** Check if auto-remediation is globally enabled. Defaults to false (safe). */
export async function isAutoRemediationEnabled(): Promise<boolean> {
  const v = await getSetting('auto_remediation_enabled');
  return v === 'true';
}

/**
 * Auto-verify remediations once fresh inventory confirms the fix. Defaults to
 * ON: without it, verification compares the LAST scan's inventory and a task
 * that genuinely fixed the host reads as "not fixed" until someone rescans.
 */
export async function isAutoVerifyEnabled(): Promise<boolean> {
  const v = await getSetting('auto_verify_remediation');
  return v !== 'false'; // default true
}

/**
 * Maintenance-window enforcement at dispatch (field-test round 3): previously
 * "immediate" schedules skipped the window gate entirely. Default ON; set
 * 'false' to let any schedule dispatch immediately regardless of policy windows.
 */
export async function isMaintenanceWindowsEnforced(): Promise<boolean> {
  const v = await getSetting('maintenance_windows');
  return v !== 'false'; // default true
}

// All settings reads require auth, writes require SuperAdmin
settingsRouter.use('/', asyncHandler(authRequired));

settingsRouter.get('/', asyncHandler(async (_req: any, res) => {
  // P1 Task 31: the code travels WITH the refusal. `PUT /settings` below has
  // always sent `code: 'DB_UNAVAILABLE'`; the read did not, so the console could
  // only tell a database outage from a proxy's 503 by inferring from the status —
  // and a console that cannot name the outage renders a complete settings page
  // out of the hardcoded defaults it was left holding.
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Settings require DB', code: 'DB_UNAVAILABLE' });
  const rows = await prisma.platformSetting.findMany();
  const map: Record<string, string> = {};
  for (const r of rows) map[r.key] = r.value;
  if (!('auto_remediation_enabled' in map)) map['auto_remediation_enabled'] = 'false';
  if (!('auto_verify_remediation' in map)) map['auto_verify_remediation'] = 'true';
  if (!('package_mirror_retain_server' in map)) map['package_mirror_retain_server'] = 'true';
  if (!('maintenance_windows' in map)) map['maintenance_windows'] = 'true';
  if (!('posture_auto_audit' in map)) map['posture_auto_audit'] = 'true';
  res.json({ settings: map, keys: SETTING_KEYS, source: 'db' });
}));

const updateSchema = z.object({
  key: z.enum(['auto_remediation_enabled', 'auto_verify_remediation', 'scan_frequency_hours', 'default_scan_group', 'max_findings_per_scan', 'package_mirror_retain_server', 'trivy_auto_update_engine', 'trivy_auto_update_db', 'maintenance_windows', 'posture_auto_audit', 'kev_two_approvals'] as [string, ...string[]]),
  value: z.string(),
});

settingsRouter.put('/', requireRole('SuperAdmin'), asyncHandler(async (req: any, res) => {
  const parsed = updateSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Settings require DB', code: 'DB_UNAVAILABLE' });
  const { key, value } = parsed.data;
  if ((key === 'auto_remediation_enabled' || key === 'auto_verify_remediation' || key === 'package_mirror_retain_server' || key === 'trivy_auto_update_engine' || key === 'trivy_auto_update_db') && !['true', 'false'].includes(value)) {
    return res.status(400).json({ error: `${key} must be "true" or "false"`, code: 'VALIDATION' });
  }
  // P1 Task 8: a platform setting is a security-relevant mutation (it turns
  // auto-remediation and auto-verify on and off for the whole platform), so the
  // upsert and its `setting.updated` event are ONE transaction. The previous
  // `try { appendAudit } catch {}` committed the new value whether or not the
  // audit landed, and appendAudit answered normally from the memory chain even
  // when the durable append had failed — so the change was applied and
  // unattributable. There is no demo mode for settings: the GET already refuses
  // without a database, so the fallback is the same refusal.
  //
  // P1 Task 31: the answer is the STORED ROW, not an echo of the request. The
  // console now takes local state from this value rather than from what the
  // operator typed, so a caller that gets back something else is told what the
  // server is actually running instead of believing its own request.
  const stored = await withDurableWrite(
    async (tx: any) => tx.platformSetting.upsert({ where: { key }, update: { value }, create: { key, value } }),
    (tx: any, row: any) => ({ action: 'setting.updated', targetType: 'setting', targetId: key, afterJson: { key, value: row?.value ?? value } }),
    async () => { throw new VmrError('DB_UNAVAILABLE', 'Settings require DB'); },
    { op: 'settings:update' },
  );
  res.json({ ok: true, key: stored?.key ?? key, value: stored?.value ?? value });
}));

settingsRouter.get('/auto-remediation', asyncHandler(async (_req: any, res) => {
  const enabled = await isAutoRemediationEnabled();
  res.json({ auto_remediation_enabled: enabled });
}));

// --- Trivy engine + DB lifecycle (Settings page) ---
// GET  /settings/trivy           — status: staged/latest versions, db age,
//                                  lastChecked, both toggle states
// PUT  /settings  (key: trivy_auto_update_engine|trivy_auto_update_db)
// POST /settings/trivy/check     — unified "Check for Updates" (SuperAdmin)

// The mirror directories are owned by lib/agent-mirror.ts. This module used to
// carry its own `resolveTrivyDir` probe (a verbatim copy of the one in
// worker/trivy-release.ts, same four candidates) and a third variant
// (`packagesDir`, probing for an existing directory), so the settings page
// could report on a different trivy mirror than the one the worker publishes
// into and the one /agent/trivy serves. Resolved per call, never a constant.
function trivyStatusPayload() {
  let stagedVersion: string | null = null;
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(mirrorTrivyDir(), 'trivy-meta.json'), 'utf8'));
    stagedVersion = String(meta.version || '') || null;
  } catch {}
  let dbSeed: { sizeBytes: number; modifiedAt: string } | null = null;
  try {
    const st = fs.statSync(path.join(mirrorTrivyDir(), 'trivy-db.tar.gz'));
    dbSeed = { sizeBytes: st.size, modifiedAt: st.mtime.toISOString() };
  } catch {}
  const binaryFiles = ['trivy-windows-amd64.exe', 'trivy-linux-amd64', 'trivy-linux-arm64'];
  const binaries: Record<string, { sizeBytes: number; sha256: string }> = {};
  for (const f of binaryFiles) {
    try {
      const p = path.join(mirrorTrivyDir(), f);
      const st = fs.statSync(p);
      binaries[f] = { sizeBytes: st.size, sha256: crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex') };
    } catch {}
  }
  return { stagedVersion, dbSeed, binaries };
}

settingsRouter.get('/trivy', asyncHandler(async (_req: any, res) => {
  // Same typed refusal as the read above and the write below (P1 Task 31): the
  // console must be able to NAME the outage rather than infer it from a 503, and
  // this read is the only thing standing between "the server said nothing" and
  // two auto-update switches drawn as ON.
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Settings require DB', code: 'DB_UNAVAILABLE' });
  const rows = await prisma.platformSetting.findMany({ where: { key: { in: ['trivy_update_available', 'trivy_last_checked', 'trivy_auto_update_engine', 'trivy_auto_update_db'] } } });
  const map: Record<string, string> = {};
  for (const r of rows) map[r.key] = r.value;
  let updateInfo: any = null;
  try { updateInfo = map.trivy_update_available ? JSON.parse(map.trivy_update_available) : null; } catch {}
  res.json({
    ...trivyStatusPayload(),
    latest: updateInfo?.latest ?? null,
    updateAvailable: !!updateInfo,
    lastChecked: map.trivy_last_checked ?? null,
    autoUpdateEngine: map.trivy_auto_update_engine ? map.trivy_auto_update_engine !== 'false' : true,
    autoUpdateDb: map.trivy_auto_update_db ? map.trivy_auto_update_db !== 'false' : true,
  });
}));

settingsRouter.post('/trivy/check', requireRole('SuperAdmin'), asyncHandler(async (_req: any, res) => {
  // Unified update check: queries upstream for the engine release AND runs
  // the db freshness check (which re-syncs when the db toggle is ON and the
  // seed is stale). Reports both results.
  const { checkTrivyRelease, syncTrivyDbIfStale } = await import('../../worker/trivy-release.js');
  const engine = await checkTrivyRelease();
  const db = await syncTrivyDbIfStale();
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'trivy.manual_check', targetType: 'platform', targetId: 'trivy', afterJson: { engine, db } });
  } catch {}
  res.json({ engine, db, ...trivyStatusPayload(), lastChecked: new Date().toISOString() });
}));

// --- Fleet-data reset (Settings Danger Zone) ---
// Router is mounted at /api/v1/settings (see main.ts) →
//   GET  /api/v1/settings/reset-preview
//   POST /api/v1/settings/reset

const resetSchema = z.object({ scope: z.literal('fleet'), confirm: z.literal('RESET') });

// Live counts WITHOUT deleting. Never 404: DB counts primary,
// in-memory stores fallback (same dynamic-import pattern as inventory/vuln/remediation routes).
settingsRouter.get('/reset-preview', asyncHandler(async (_req: any, res: any, next: any) => {
  try {
    const data = await withDb(async () => {
      const [devices, agents, software, findings, tasks, scans] = await Promise.all([
        prisma.device.count(),
        prisma.agent.count(),
        prisma.software.count(),
        prisma.finding.count(),
        prisma.remediationTask.count(),
        prisma.scan.count(),
      ]);
      return { devices, agents, software, findings, tasks, remediations: tasks, scans };
    }, async () => {
      let devices = 0, agents = 0, software = 0, findings = 0, tasks = 0, scans = 0;
      try { const m: any = await import('../inventory/routes.js'); if (Array.isArray(m.devices)) devices = m.devices.length; if (Array.isArray(m.softwareDb)) software = m.softwareDb.length; if (Array.isArray(m.agents)) agents = m.agents.length; } catch {}
      try { const m: any = await import('../vuln/routes.js'); if (Array.isArray(m.findings)) findings = m.findings.length; } catch {}
      try { const m: any = await import('../remediation/routes.js'); const t = m.remediationRouter?.memoryTasks ?? m.memoryTasks ?? []; if (Array.isArray(t)) tasks = t.length; } catch {}
      try { const m: any = await import('../scan/routes.js'); if (Array.isArray(m.scans)) scans = m.scans.length; } catch {}
      return { devices, agents, software, findings, tasks, remediations: tasks, scans };
    });
    res.json(data);
  } catch (e) { next(e); }
}));

// --- On-demand per-app package staging (v2) ---
// POST /settings/packages/stage (SuperAdmin, multipart: installer file +
// app + version fields) — stages ONE app installer into
// agent/dist/packages/ + packages-meta.json so agents can provision it via
// GET /agent/packages/:app. This is the on-demand path: nothing is
// pre-staged; the operator stages an app when first needed (or runs
// scripts/sync-packages.ps1 -App <name> -Version <ver> on the server).
const stageUpload = multer({ storage: multer.diskStorage({ destination: (_req, _file, cb) => { const d = path.join(os.tmpdir(), 'vmr-stage'); try { fs.mkdirSync(d, { recursive: true }); } catch {} cb(null, d); }, filename: (_req, file, cb) => cb(null, `stage-${Date.now()}-${Math.random().toString(36).slice(2,8)}-${file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0,60)}`) }), limits: { fileSize: 150 * 1024 * 1024, files: 1 } });
const STAGE_APP_RE = /^[a-z0-9._-]{1,64}$/;

// The staging target is the ONE packages dir (lib/agent-mirror.ts) — the same
// one /agent/packages serves from and the same one a suite can redirect. The
// old local `packagesDir()` probe answered with whichever of four candidates
// happened to be an existing directory, so staging and serving could disagree.

settingsRouter.post('/packages/stage', requireRole('SuperAdmin'), stageUpload.single('installer'), asyncHandler(async (req: any, res) => {
  const app = String(req.body?.app || '').toLowerCase();
  const version = String(req.body?.version || '').slice(0, 32);
  const file = (req as any).file;
  if (!STAGE_APP_RE.test(app)) { try { if (file?.path) fs.unlinkSync(file.path); } catch {} return res.status(400).json({ error: 'app must match [a-z0-9._-], max 64 chars', code: 'VALIDATION' }); }
  if (!version.trim()) { try { if (file?.path) fs.unlinkSync(file.path); } catch {} return res.status(400).json({ error: 'version is required', code: 'VALIDATION' }); }
  // Support both disk (path) and memory (buffer) uploads
  let installerBytes: Buffer | null = null;
  try {
    if (file?.buffer?.length) installerBytes = file.buffer;
    else if (file?.path) installerBytes = fs.readFileSync(file.path);
  } catch {}
  if (!installerBytes?.length) { try { if (file?.path) fs.unlinkSync(file.path); } catch {} return res.status(400).json({ error: 'installer file required (field: installer)', code: 'VALIDATION' }); }
  const origExt = path.extname(String(file.originalname || '')).toLowerCase();
  if (!/^\.(msi|exe|msix|msixbundle|nupkg|zip)$/.test(origExt)) {
    try { if (file?.path) fs.unlinkSync(file.path); } catch {}
    return res.status(400).json({ error: 'installer must be .msi/.exe/.msix/.msixbundle/.nupkg/.zip', code: 'VALIDATION' });
  }
  const dir = mirrorPackagesDir();
  fs.mkdirSync(dir, { recursive: true });
  const fileName = `${app}-${version}${origExt}`;
  // Belt-and-braces: constructed name can never escape (app/version charsets).
  if (fileName.includes('/') || fileName.includes('\\') || fileName.includes('..')) {
    try { if (file?.path) fs.unlinkSync(file.path); } catch {}
    return res.status(400).json({ error: 'invalid app/version combination', code: 'VALIDATION' });
  }
  // Stream copy (no double-buffer): disk tmp → final dest
  try {
    if (file?.path) fs.copyFileSync(file.path, path.join(dir, fileName));
    else fs.writeFileSync(path.join(dir, fileName), installerBytes);
  } catch (e: any) {
    try { if (file?.path) fs.unlinkSync(file.path); } catch {}
    return res.status(500).json({ error: 'stage write failed: ' + String(e?.message || e).slice(0,120) });
  }
  try { if (file?.path) fs.unlinkSync(file.path); } catch {}
  const sha256 = crypto.createHash('sha256').update(installerBytes).digest('hex');
  let meta: any = {};
  const metaPath = path.join(dir, 'packages-meta.json');
  try { meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch {}
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) meta = {};
  if (!meta.apps || typeof meta.apps !== 'object') meta.apps = {};
  meta.apps[app] = { version, file: fileName };
  meta.syncedAt = new Date().toISOString();
  fs.writeFileSync(metaPath, JSON.stringify(meta, null, 2));
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'package.staged', targetType: 'package', targetId: `${app}@${version}`, actorId: req.user?.id, afterJson: { app, version, file: fileName, sizeBytes: installerBytes.length, sha256 } });
  } catch {}
  res.json({ ok: true, app, version, file: fileName, sizeBytes: installerBytes.length, sha256 });
}));

// Deletes ONLY fleet runtime data (devices + their agents, software, findings,
// remediation tasks, scans). PRESERVES users, policies, vulnerabilities/intel,
// audit events, platform settings, tenants. Audit is append-only and survives:
// a system.reset entry is appended AFTER deletion.
settingsRouter.post('/reset', requireRole('SuperAdmin'), asyncHandler(async (req: any, res: any, next: any) => {
  try {
    const parsed = resetSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; ') });
    // Fresh re-auth: JWT must have been issued within the last 5 minutes.
    try {
      const { default: jwtFresh } = await import('jsonwebtoken');
      const { getJwtSecret: getFreshSecret } = await import('../../lib/vault.js');
      let raw: string | null = null;
      const h = req.headers?.authorization;
      if (typeof h === 'string' && h.startsWith('Bearer ')) raw = h.slice(7);
      else if (typeof req.headers?.cookie === 'string') {
        for (const part of String(req.headers.cookie).split(';')) {
          const kv = part.trim().split('=');
          if (kv[0] === 'vmr_token' && kv.slice(1).join('=')) { try { raw = decodeURIComponent(kv.slice(1).join('=')); } catch { raw = null; } break; }
        }
      } else if ((req as any).cookies?.vmr_token) raw = String((req as any).cookies.vmr_token);
      if (!raw) return res.status(401).json({ error: 'Fresh login required for fleet reset', code: 'AUTH_REQUIRED' });
      const dec: any = jwtFresh.verify(raw, getFreshSecret(), { algorithms: ['HS256'] });
      const iatMs = Number(dec?.iat || 0) * 1000;
      if (!Number.isFinite(iatMs) || !iatMs || (Date.now() - iatMs) > 5 * 60 * 1000) {
        return res.status(401).json({ error: 'Token too old for fleet reset — re-login within the last 5 minutes', code: 'REAUTH_REQUIRED' });
      }
    } catch (e: any) {
      // Expired token is a re-login prompt (same UX as stale iat), not an
      // access problem — map TokenExpiredError to REAUTH_REQUIRED so the UI
      // never mislabels it "requires SuperAdmin".
      if (e && (e.name === 'TokenExpiredError' || /expired/i.test(String(e?.message || '')))) {
        return res.status(401).json({ error: 'Token expired for fleet reset — re-login within the last 5 minutes', code: 'REAUTH_REQUIRED' });
      }
      return res.status(401).json({ error: 'Fresh login required for fleet reset', code: 'AUTH_REQUIRED' });
    }
    try {
      const aPre: any = await import('../audit/routes.js');
      await aPre.appendAudit({ action: 'system.reset_requested', targetType: 'system', targetId: 'fleet', actorId: req.user?.id, afterJson: { scope: 'fleet', confirm: 'RESET' } });
    } catch {}
    let deleted: { devices: number; findings: number; tasks: number; scans: number };
    if (await isDbAvailable()) {
      try {
        // Best-effort FK-safe order: tasks → findings → scans → software → agents → devices
        const tasks = await prisma.remediationTask.deleteMany({});
        const findings = await prisma.finding.deleteMany({});
        const scans = await prisma.scan.deleteMany({});
        await prisma.software.deleteMany({});
        await prisma.agent.deleteMany({});
        const devices = await prisma.device.deleteMany({});
        deleted = { devices: devices.count, findings: findings.count, tasks: tasks.count, scans: scans.count };
      } catch (e) { return next(e); }
    } else {
      // Fallback memory mode: remove the same entities from the in-memory stores
      // (intel `vulns` and `policies` are intentionally left untouched).
      try {
        let findingsN = 0, tasksN = 0, devicesN = 0, scansN = 0;
        try { const m: any = await import('../vuln/routes.js'); if (Array.isArray(m.findings)) { findingsN = m.findings.length; m.findings.splice(0, m.findings.length); } } catch {}
        try {
          const m: any = await import('../remediation/routes.js');
          const t = m.remediationRouter?.memoryTasks ?? m.memoryTasks ?? [];
          if (Array.isArray(t)) { tasksN = t.length; t.splice(0, t.length); }
        } catch {}
        try { const m: any = await import('../inventory/routes.js'); if (Array.isArray(m.devices)) { devicesN = m.devices.length; m.devices.splice(0, m.devices.length); } if (Array.isArray(m.softwareDb)) m.softwareDb.splice(0, m.softwareDb.length); } catch {}
        try { const m: any = await import('../scan/routes.js'); if (Array.isArray(m.scans)) { scansN = m.scans.length; m.scans.splice(0, m.scans.length); } } catch {}
        deleted = { devices: devicesN, findings: findingsN, tasks: tasksN, scans: scansN };
      } catch (e) { return next(e); }
    }
    try {
      const a: any = await import('../audit/routes.js');
      await a.appendAudit({ action: 'system.reset', targetType: 'system', targetId: 'fleet', actorId: req.user?.id, afterJson: { scope: 'fleet', deleted } });
    } catch {}
    res.json({ deleted });
  } catch (e) { next(e); }
}));
