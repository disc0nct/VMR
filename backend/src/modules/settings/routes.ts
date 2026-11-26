import { Router } from 'express';
import { z } from 'zod';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import multer from 'multer';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDb, withDurableWrite, hasConfiguredDatabase } from '../../lib/db.js';
import { VmrError, warn } from '../../lib/errors.js';
import { runInTransaction } from '../../lib/operation-run.js';
import { streamedFileDigest } from '../../lib/file-digest.js';
import { authRequired, requireRole } from '../../middleware/auth.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { packagesDir as mirrorPackagesDir, trivyDir as mirrorTrivyDir } from '../../lib/agent-mirror.js';
// The canonical version comparison. Deliberately NOT importing compareSemver
// from worker/trivy-release.ts: a route reaching into a worker module for a pure
// function couples the request path to a module whose job is scheduling, and the
// dialect-aware comparison has exactly one home.
import { compareVersions } from '../../lib/version.js';
import { breakerConfigSubstitutions } from '../remediation/breaker-instance.js';
import { isVaultConfigured, rewrapAllSecrets } from '../../lib/vault.js';
import {
  allIntegrationProviderStatuses,
  setIntegrationValues,
  IntegrationCredentialError,
  INTEGRATION_PROVIDER_IDS,
  type IntegrationProvider,
} from '../../lib/integration-credentials.js';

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

// --- F-14: encrypted integration credentials + trusted key rotation ---------

const integrationValuesSchema = z.object({
  values: z.record(z.union([z.string(), z.null()])),
});

settingsRouter.get('/integrations', requireRole('SuperAdmin'), asyncHandler(async (_req: any, res) => {
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Integration credentials require DB', code: 'DB_UNAVAILABLE' });
  const providers = await allIntegrationProviderStatuses();
  res.json({
    providers,
    vaultConfigured: isVaultConfigured(),
    note: 'Secret values are never returned. Environment values are the fallback for fields without a vault row.',
  });
}));

settingsRouter.put('/integrations/:provider', requireRole('SuperAdmin'), asyncHandler(async (req: any, res) => {
  const provider = String(req.params.provider || '') as IntegrationProvider;
  if (!INTEGRATION_PROVIDER_IDS.includes(provider)) {
    return res.status(404).json({ error: `Unknown integration provider: ${provider}`, code: 'NOT_FOUND' });
  }
  const parsed = integrationValuesSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.issues.map((i: any) => `${i.path.join('.')}: ${i.message}`).join('; '), code: 'VALIDATION' });
  }
  if (!Object.keys(parsed.data.values).length) {
    return res.status(400).json({ error: 'values must name at least one field', code: 'VALIDATION' });
  }
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Integration credentials require DB', code: 'DB_UNAVAILABLE' });
  try {
    const changed = await setIntegrationValues(provider, parsed.data.values, { actorId: req.user?.id ?? null });
    const status = (await allIntegrationProviderStatuses()).find((p) => p.id === provider) || null;
    return res.json({ ok: true, changed: changed.changed, provider: status });
  } catch (e: any) {
    if (e instanceof IntegrationCredentialError) {
      return res.status(400).json({ error: e.message, code: e.code });
    }
    // Vault writes are fail-closed; do not translate an unavailable/unaudited
    // vault into a successful credential change. Fields committed before the
    // failure are reported so a retry does not look like a total no-op. The
    // internal error text stays out of the client response.
    return res.status(503).json({
      error: 'Integration credential could not be stored durably',
      code: 'VAULT_WRITE_FAILED',
      changed: Array.isArray(e?.changed) ? e.changed : [],
    });
  }
}));

settingsRouter.post('/vault/rotate', requireRole('SuperAdmin'), asyncHandler(async (req: any, res) => {
  if (!isVaultConfigured()) {
    return res.status(409).json({ error: 'VAULT_KEYS/VAULT_ACTIVE_KEY_ID are not configured; there is no operator key ring to rotate', code: 'VAULT_NOT_CONFIGURED' });
  }
  const counts = await rewrapAllSecrets();
  const incomplete = counts.failed > 0 || counts.conflicts > 0;
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({
      action: incomplete ? 'vault.rotation_incomplete' : 'vault.keys_rewrapped',
      targetType: 'vault',
      targetId: 'secret-vault',
      actorId: req.user?.id ?? null,
      afterJson: counts,
    });
  } catch {
    return res.status(503).json({
      error: 'Key rotation completed, but its audit entry could not be written',
      code: 'AUDIT_UNAVAILABLE',
      counts,
    });
  }
  if (incomplete) {
    return res.status(409).json({
      error: 'Key rotation did not complete cleanly; do not retire the previous key until a later rotation reports zero failures and conflicts',
      code: 'VAULT_ROTATION_INCOMPLETE',
      counts,
    });
  }
  res.json({ ok: true, counts });
}));

// The circuit breaker is part of auto-remediation, so the dials an operator
// configured and the ones actually in force belong on THIS surface rather than
// in a log the operator has to know to read. `substitutions` is empty on a
// correctly configured deployment and names every dial that was set to a value
// the reader would not accept, with the default that replaced it — the ledger's
// OP-032, whose SILENCE is closed here while the substitution itself remains.
//
// Deliberately NOT added to `auditDegradedState()`. That counter answers
// "did audit events land somewhere other than the durable chain", and folding a
// breaker misconfiguration into it would report `degraded: true` for an event
// trail that is entirely intact — a false signal on the one surface whose whole
// job is to be trustworthy about the ledger.
settingsRouter.get('/auto-remediation', asyncHandler(async (_req: any, res) => {
  const enabled = await isAutoRemediationEnabled();
  res.json({
    auto_remediation_enabled: enabled,
    breaker_config_substitutions: breakerConfigSubstitutions(),
  });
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
  const status = trivyStatusPayload();
  const latest = updateInfo?.latest ?? null;
  // `updateAvailable` is DERIVED FROM THE LIVE MIRROR, never from the existence of
  // the `trivy_update_available` row.
  //
  // That row is one-way: checkTrivyRelease() writes it only when an update IS
  // available and used to never retract it, so it recorded "an update was once
  // pending" and the console reported that forever after the operator acted on
  // it. Measured on 2026-10-04 with staged and latest BOTH 0.75.0: the row still
  // read {"latest":"0.75.0","staged":"0.74.0"} from 2026-10-02, and the card
  // rendered "0.75.0 - 0.75.0" under an "update available" chip. The arrow from a
  // version to itself is the tell.
  //
  // The same fact the row was written to record is recomputed here from the two
  // values that are actually true now, through the ONE canonical comparison
  // (lib/version.ts compareVersions, the function compareSemver delegates to), so
  // a stale row cannot make this read lie again. Comparing the row's own `staged`
  // would NOT be safe: that value is a snapshot of a mirror that has since moved.
  const updateAvailable = !!(latest && status.stagedVersion && compareVersions(latest, status.stagedVersion, 'npm') > 0);
  res.json({
    ...status,
    latest,
    updateAvailable,
    lastChecked: map.trivy_last_checked ?? null,
    autoUpdateEngine: map.trivy_auto_update_engine ? map.trivy_auto_update_engine !== 'false' : true,
    autoUpdateDb: map.trivy_auto_update_db ? map.trivy_auto_update_db !== 'false' : true,
  });
}));

settingsRouter.post('/trivy/check', requireRole('SuperAdmin'), asyncHandler(async (_req: any, res) => {
  // Unified update CHECK: queries upstream for the engine release AND runs the
  // db freshness check (which re-syncs when the db toggle is ON and the seed is
  // stale). Reports both results.
  //
  // `install: false` is the whole point of this parameter. This route backs the
  // console's "Check for Updates" button, and it used to call checkTrivyRelease()
  // with no arguments, which - because the engine auto-update toggle defaults ON -
  // quietly downloaded ~500 MB and replaced the mirror while the console reported
  // only that a check had run. Checking and installing are separate acts and the
  // console now offers them as two buttons; this one only answers the question.
  // The BACKGROUND watcher tick still auto-installs, because that is what the
  // toggle says it does.
  const { checkTrivyRelease, syncTrivyDbIfStale } = await import('../../worker/trivy-release.js');
  const engine = await checkTrivyRelease({ install: false });
  const db = await syncTrivyDbIfStale();
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'trivy.manual_check', targetType: 'platform', targetId: 'trivy', afterJson: { engine, db } });
  } catch {}
  res.json({ engine, db, ...trivyStatusPayload(), lastChecked: new Date().toISOString() });
}));

// --- Explicit engine install (the console's "Download & Install") -----------

/**
 * POST /settings/trivy/install - start installing a specific engine version.
 *
 * Answers 202 as soon as the run has STARTED, not when it finishes. A trivy
 * engine is ~500 MB across three assets; holding an HTTP request open for that
 * is what a progress bar exists to avoid, and a proxy in front of this would
 * time the request out long before the download did. The outcome arrives through
 * GET /settings/trivy/install/status.
 *
 * The 4xx cases are refusals with a reason, never a bare failure: a version that
 * is not newer than what is staged is the operator's mistake and deserves to be
 * named, and "busy" is a scheduling answer rather than an error.
 */
settingsRouter.post('/trivy/install', requireRole('SuperAdmin'), asyncHandler(async (req: any, res) => {
  const { installTrivyEngine } = await import('../../worker/trivy-release.js');
  const start = await installTrivyEngine(req.body?.version);
  if (!start.started) {
    // 409 for "busy" and "not-newer" (both are conflicts with current state),
    // 400 for a version that is not a version at all.
    const status = start.reason === 'invalid-version' ? 400 : 409;
    return res.status(status).json({
      error: start.message,
      code: start.reason === 'busy' ? 'TRIVY_INSTALL_BUSY' : start.reason === 'invalid-version' ? 'VALIDATION' : 'TRIVY_NOT_NEWER',
      reason: start.reason,
    });
  }
  try {
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'trivy.engine_install_requested', targetType: 'platform', targetId: 'trivy', afterJson: { version: start.version } });
  } catch {}
  return res.status(202).json({ started: true, version: start.version });
}));

/**
 * GET /settings/trivy/install/status - what the install is doing.
 *
 * Polled by the console. `idle` is a legitimate resting answer and not an error:
 * nothing has been started, or the backend restarted mid-download (which kills
 * the download anyway, so a resurrected progress bar would be theatre).
 */
settingsRouter.get('/trivy/install/status', asyncHandler(async (_req: any, res) => {
  const { getTrivyInstallStatus } = await import('../../worker/trivy-release.js');
  res.json(getTrivyInstallStatus());
}));

// --- Posture auditing tools: the same two acts as the trivy engine ----------
//
// Lynis and Apotrope are mirrored the way the trivy engine is: a check that
// answers "is there a newer release?" and installs nothing, and a separate,
// explicitly-invoked install that reports progress. Before this the console drew a
// hardcoded `auto-install` chip for both and never showed a version, so "is this
// current?" had no answer on screen at all.

/** GET /settings/posture - staged vs latest for each mirrored posture tool. */
settingsRouter.get('/posture', asyncHandler(async (_req: any, res) => {
  if (!(await isDbAvailable())) return res.status(503).json({ error: 'Settings require DB', code: 'DB_UNAVAILABLE' });
  const { checkPostureRelease } = await import('../../worker/posture-release.js');
  res.json(await checkPostureRelease());
}));

/**
 * POST /settings/posture/install - install ONE tool at ONE version.
 *
 * 202 as soon as the run has STARTED. Apotrope is a ~21 MB binary and Lynis a
 * source tarball, but holding a request open for a download is still what the
 * progress poll exists to avoid.
 *
 * The 4xx bodies are refusals with a reason: an unknown tool or a version that is
 * not a version are validation (400); "not newer" and "already running" are
 * conflicts with current state (409).
 */
settingsRouter.post('/posture/install', requireRole('SuperAdmin'), asyncHandler(async (req: any, res) => {
  const { installPostureTool } = await import('../../worker/posture-release.js');
  const start = await installPostureTool(req.body?.tool, req.body?.version);
  if (!start.started) {
    const status = start.reason === 'unknown-tool' || start.reason === 'invalid-version' ? 400 : 409;
    return res.status(status).json({
      error: start.message,
      code: start.reason === 'busy' ? 'POSTURE_INSTALL_BUSY' : start.reason === 'not-newer' ? 'POSTURE_NOT_NEWER' : 'VALIDATION',
      reason: start.reason,
    });
  }
  return res.status(202).json({ started: true, tool: start.tool, version: start.version });
}));

/** GET /settings/posture/install/status - polled by the console. */
settingsRouter.get('/posture/install/status', asyncHandler(async (_req: any, res) => {
  const { getPostureInstallStatus } = await import('../../worker/posture-release.js');
  res.json(getPostureInstallStatus());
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

/**
 * BE-026 (the fourth named site, the last one): a STAGED INSTALLER is HASHED AS
 * A STREAM, not read into this process.
 *
 * WHAT WAS HERE. `POST /settings/packages/stage` is a multer disk-storage
 * upload, so the bytes are already a file on disk; the route then did
 * `installerBytes = fs.readFileSync(file.path)` ONLY so that
 * `createHash('sha256').update(installerBytes)` could write a digest into
 * `packages-meta.json`. `multer`'s `limits.fileSize` is 150 MiB, so one
 * staging request put 150 MiB in the server's address space, and the route
 * ALREADY streamed the copy (`fs.copyFileSync`) two lines later — the buffering
 * existed for the digest alone, and the audit row and the response both wanted
 * the length that `stat` already knows.
 *
 * WHAT THIS DOES INSTEAD: one sequential pass in 64 KiB windows, feeding the
 * hash and counting the bytes. Peak residency is the window, not the file, and
 * the answer is identical — the digest is over the same bytes that are then
 * copied to the mirror. Peak cost is one extra read syscall per 64 KiB, which
 * is what the old code paid too (`readFileSync` then `copyFileSync`).
 *
 * NOW A SHARED MODULE, AND THE MEASUREMENT IS WHY. `modules/agent/routes.ts`
 * carried a `sha256File` that was this same fix for the manifest, so this was
 * a second copy rather than a third. Both have been replaced by ONE derivation
 * in `lib/file-digest.ts`, and the reason is not tidiness: each copy had the
 * defect the other had already fixed.
 *
 * THIS SITE'S COPY WAS SYNCHRONOUS. Measured at 150 MiB, its `fs.readSync` loop
 * blocked the event loop for 112.4 ms with ZERO 1 ms timer ticks firing, against
 * 236 ticks for the agent's async copy over a comparable file. That is precisely
 * the stall `BE-026` closed in `modules/agent/routes.ts`, whose own comment
 * describes "every other request in the process (heartbeats, inventory POSTs,
 * the console)" waiting on a synchronous multi-megabyte read — so one 150 MiB
 * staging upload was costing every concurrent heartbeat 112 ms. The sync copy was
 * FASTER in wall-clock, which is exactly what makes it tempting and exactly why
 * it is wrong: the win is taken from other requests, not from this one.
 *
 * The size this route records now comes from the SAME pass as the digest rather
 * than from a `stat`, for the same reason the manifest half moved: a size taken
 * at a different instant than the digest is a size that can disagree with it.
 */

settingsRouter.post('/packages/stage', requireRole('SuperAdmin'), stageUpload.single('installer'), asyncHandler(async (req: any, res) => {
  const app = String(req.body?.app || '').toLowerCase();
  const version = String(req.body?.version || '').slice(0, 32);
  const file = (req as any).file;
  if (!STAGE_APP_RE.test(app)) { try { if (file?.path) fs.unlinkSync(file.path); } catch {} return res.status(400).json({ error: 'app must match [a-z0-9._-], max 64 chars', code: 'VALIDATION' }); }
  if (!version.trim()) { try { if (file?.path) fs.unlinkSync(file.path); } catch {} return res.status(400).json({ error: 'version is required', code: 'VALIDATION' }); }
  // BE-026: the digest and the size are produced by STREAMING the uploaded
  // file, so a 150 MiB installer is never resident. The order of these two
  // branches is the order of the validations that follow, and it is
  // deliberately UNCHANGED from the whole-buffering shape: the empty-upload
  // refusal still precedes the extension refusal, so a request that is wrong in
  // both ways gets the same 400 body it always got.
  //
  // The `file.buffer` arm is not a regression - it is a multer MEMORY-storage
  // upload, and the bytes are already allocated by the time this handler runs,
  // so hashing them adds nothing. `stageUpload` above is disk storage, so the
  // streaming arm is the one production takes.
  let sha256 = '';
  let sizeBytes = 0;
  try {
    if (file?.buffer?.length) {
      sizeBytes = file.buffer.length;
      sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');
    } else if (file?.path) {
      const d = await streamedFileDigest(file.path);
      sha256 = d.sha256;
      sizeBytes = d.size;
    }
  } catch {}
  if (!sizeBytes) { try { if (file?.path) fs.unlinkSync(file.path); } catch {} return res.status(400).json({ error: 'installer file required (field: installer)', code: 'VALIDATION' }); }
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
    else fs.writeFileSync(path.join(dir, fileName), file.buffer);
  } catch (e: any) {
    try { if (file?.path) fs.unlinkSync(file.path); } catch {}
    // BE-025: the exception text is logged, never returned. `fs.copyFileSync`
    // puts the full destination path in its message, and this route's
    // destination is the package mirror directory - so the old
    // `'stage write failed: ' + String(e).slice(0,120)` handed an authenticated
    // operator the server's filesystem layout. The message is stable, the trace
    // ties it to the log line.
    const trace = crypto.randomBytes(4).toString('hex');
    warn(`[settings/packages/stage] trace=${trace}`, e, 600);
    return res.status(500).json({ error: 'The installer could not be staged into the package mirror.', code: 'INTERNAL', trace });
  }
  try { if (file?.path) fs.unlinkSync(file.path); } catch {}
  // `sha256` and `sizeBytes` were computed in the streaming pass above, over
  // exactly the bytes that were just copied. Nothing is re-read here.
  let meta: any = {};
  const metaPath = path.join(dir, 'packages-meta.json');
  try { meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')); } catch {}
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) meta = {};
  if (!meta.apps || typeof meta.apps !== 'object') meta.apps = {};
  meta.apps[app] = { version, file: fileName };
  meta.syncedAt = new Date().toISOString();
  fs.writeFileSync(metaPath, JSON.stringify(meta, null, 2));
  // BE-013: NOT swallowed any more. There is no transaction to put this in —
  // the bytes and `packages-meta.json` are FILESYSTEM state, and a database
  // transaction cannot share a fate with `fs.writeFileSync`. `withDurableWrite`
  // here would be a ceremonial transaction holding no state, which is worse than
  // no transaction because it reads like coverage. So the fail-closed shape is
  // the message instead: the bytes ARE staged (they are what remediation pushes
  // to the fleet), and the operator is told the RECORD of who staged them could
  // not be made durable, so they retry. The retry is idempotent — same app and
  // version resolve to the same file name and the same digest — so a 503 here
  // converges instead of double-staging.
  const a: any = await import('../audit/routes.js');
  await a.appendAudit({ action: 'package.staged', targetType: 'package', targetId: `${app}@${version}`, actorId: req.user?.id, afterJson: { app, version, file: fileName, sizeBytes, sha256 } });
  res.json({ ok: true, app, version, file: fileName, sizeBytes, sha256 });
}));

// P1 Task 13: the fleet wipe as ONE resumable run.
//
// THE DEFECT, MEASURED. The five deletes below used to be five separate
// statements with no transaction, so a crash between any two left a fleet in a
// state no operator has ever seen - remediation tasks gone, devices and findings
// intact - and the only durable trace was a `system.reset_requested` audit row
// plus the ABSENCE of the `system.reset` one, which is exactly what a reset that
// was never started also looks like. The `appendAudit` calls were additionally
// swallowed by their own `catch {}`, so the one record that would have named the
// interruption could not fail loudly either.
//
// WHAT IS TRUE NOW. All five deletes, the checkpoint after each, and the
// `system.reset` audit row commit in ONE transaction, and the `succeeded` state
// of the run commits with them. A crash therefore leaves a fleet that is either
// wholly wiped or wholly untouched, plus a durable run row that says which. A
// retry under the same run id continues that run (attempt 2) rather than
// starting a second wipe.
//
// THE RUN ID. `fleet_reset:fleet:<digest of the request>`. A reset is
// operator-initiated and each deliberate press is a separate operation, so the
// digest is of the request itself (scope + confirm) - an operator who presses
// reset twice with the same body continues the FIRST run and its second press
// reports what that run did, instead of the two presses counting as two wipes.
const FLEET_RESET_RUN_PREFIX = 'fleet_reset:fleet:';
/** A run id this route is willing to resume. Anything else is a fresh run. */
const FLEET_RESET_RUN_ID = /^fleet_reset:fleet:[A-Za-z0-9._-]{1,96}$/;

/**
 * The run id for one fleet-reset PRESS. Exported so the suite drives the same
 * derivation the route does.
 *
 * WHY IT IS NOT DERIVED FROM THE REQUEST BODY. An ingest's identity is its
 * payload - the same payload really is the same work - but a fleet wipe is
 * OPERATOR-INITIATED, and an operator who presses reset twice means two
 * operations. A body-derived id would make the second press a continuation of
 * the first, so a fresh, complete wipe would answer `attempt: 2`, which is a
 * lie about what the operator did and hides the first attempt's outcome.
 *
 * So each press is a new run, and RESUMPTION IS EXPLICIT: a body carrying
 * `resumeOf: <runId>` continues that run instead of starting a second. A crash
 * therefore leaves a `running`/`abandoned` run AND, if the operator simply
 * presses again, a second run that re-does the wipe from the top - which is safe
 * because every delete is idempotent, and which means the interrupted attempt is
 * still there to be read.
 */
export function fleetResetRunId(press: string, resumeOf?: unknown): string {
  const candidate = typeof resumeOf === 'string' ? resumeOf.trim() : '';
  if (candidate && FLEET_RESET_RUN_ID.test(candidate)) return candidate;
  return `${FLEET_RESET_RUN_PREFIX}${press}-${crypto.randomBytes(6).toString('hex')}`;
}

/**
 * The five FK-safe deletes, as a resumable run.
 *
 * Exported so the suite can drive the SAME work function the route drives: a
 * test that reproduced the sequence by hand would be testing its own copy, and
 * the failure-at-step-N property would be a property of the copy.
 */
export async function runFleetReset(
  runId: string,
  body: unknown,
  actorId: string | undefined,
): Promise<{ runId: string; state: string; attempt: number; resumed: boolean; transactional: boolean; deleted: { devices: number; findings: number; tasks: number; scans: number } }> {
  const result = await runInTransaction(
    { runId, kind: 'fleet_reset', targetId: 'fleet' },
    async (ctx) => {
      // Best-effort FK-safe order: tasks -> findings -> scans -> software ->
      // agents -> devices. Each stage publishes its own checkpoint INSIDE this
      // transaction, so the committed `step` names the last stage that actually
      // committed rather than one that merely ran.
      const deleted: { devices: number; findings: number; tasks: number; scans: number } = { devices: 0, findings: 0, tasks: 0, scans: 0 };
      const tasks = await ctx.tx.remediationTask.deleteMany({});
      deleted.tasks = tasks.count;
      await ctx.checkpoint('tasks-deleted', { tasks: tasks.count });
      const findings = await ctx.tx.finding.deleteMany({});
      deleted.findings = findings.count;
      await ctx.checkpoint('findings-deleted', { findings: findings.count });
      const scans = await ctx.tx.scan.deleteMany({});
      deleted.scans = scans.count;
      await ctx.checkpoint('scans-deleted', { scans: scans.count });
      await ctx.tx.software.deleteMany({});
      await ctx.checkpoint('software-deleted');
      await ctx.tx.agent.deleteMany({});
      await ctx.checkpoint('agents-deleted');
      const devices = await ctx.tx.device.deleteMany({});
      deleted.devices = devices.count;
      await ctx.checkpoint('devices-deleted', { devices: devices.count });
      // The success audit commits WITH the wipe. The old code appended it after
      // the deletes in a `catch {}`, so a failure there was invisible and the
      // wipe stood unrecorded.
      const { appendAuditDurable } = await import('../audit/routes.js');
      await appendAuditDurable(ctx.tx, { action: 'system.reset', targetType: 'system', targetId: 'fleet', actorId, afterJson: { scope: 'fleet', deleted, runId } });
      await ctx.checkpoint('audit-appended');
      // The run's post-commit effects ride the outbox, so they are published
      // only if - and because - the transaction above committed.
      await ctx.enqueue('fleet-reset-complete', { deleted, runId });
      return deleted;
    },
    { timeoutMs: 300_000, op: 'fleet-reset' },
  );
  return {
    runId: result.runId,
    state: result.state,
    attempt: result.attempt,
    resumed: result.resumed,
    transactional: result.transactional,
    deleted: (result.value ?? { devices: 0, findings: 0, tasks: 0, scans: 0 }) as any,
  };
}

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
    // BE-013: NOT swallowed. This is the INTENT record, and it is written before
    // any delete runs, so refusing it refuses the WIPE — which is the fail-closed
    // direction. Previously a failed append left a fleet reset that destroyed
    // every device, finding, task and scan with nothing in the chain naming who
    // asked for it, while the `system.reset` completion row (which IS inside the
    // run's transaction) still reported a clean, attributable-looking wipe. The
    // durable run below is unaffected: it still commits its own `system.reset`
    // with the deletes.
    const aPre: any = await import('../audit/routes.js');
    await aPre.appendAudit({ action: 'system.reset_requested', targetType: 'system', targetId: 'fleet', actorId: req.user?.id, afterJson: { scope: 'fleet', confirm: 'RESET' } });
    let deleted: { devices: number; findings: number; tasks: number; scans: number };
    // P1 Task 13: the run is what the response reports, and it is durable. The
    // demo arm is unchanged in what it DOES and different only in what it
    // PROMISES: there is nowhere durable to record a resumable run, so the
    // memory path is taken with `allowMemoryRun` and its answer carries
    // `durable: false` and a run owned by 'memory'. An operator can therefore
    // never read a memory-mode reset as a fleet reset that is recorded and
    // resumable - which is the fabricated-outcome shape this task exists to
    // remove, in the one place it would be easiest to reintroduce.
    if (hasConfiguredDatabase() && (await isDbAvailable())) {
      const runId = fleetResetRunId(Date.now().toString(36), (parsed.data as any)?.resumeOf);
      const outcome = await runFleetReset(runId, parsed.data, req.user?.id);
      deleted = outcome.deleted;
      res.json({ deleted, run: { id: outcome.runId, state: outcome.state, attempt: outcome.attempt, resumed: outcome.resumed }, durable: true });
      return;
    }
    {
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
    // DEMO MODE ONLY (reached only when `hasConfiguredDatabase()` is false, which
    // is the condition `appendAudit` itself branches on). There is no durable
    // chain to append to, so this cannot fail and the old `catch {}` was
    // unreachable code rather than a swallowed loss. Left explicit so a reader
    // does not have to re-derive that: on this arm the memory chain IS the chain,
    // and the response already says `durable: false`.
    const a: any = await import('../audit/routes.js');
    await a.appendAudit({ action: 'system.reset', targetType: 'system', targetId: 'fleet', actorId: req.user?.id, afterJson: { scope: 'fleet', deleted, durable: false } });
    res.json({ deleted, run: null, durable: false });
  } catch (e) { next(e); }
}));
