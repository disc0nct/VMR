/**
 * Posture tool mirror: the same two-act shape the trivy engine mirror uses.
 *
 * `check` answers whether a newer Lynis or Apotrope exists and touches nothing.
 * `install` replaces the mirrored artifact. They are separate because they were
 * not always separate here either: the trivy engine's "Check for Updates" button
 * installed a new engine as a side effect, and the posture mirror had no check at
 * all - the console showed a hardcoded `auto-install` chip for every tool and
 * never showed a version, so "is this current?" had no answer on screen.
 *
 * DIFFERENCES FROM THE TRIVY MIRROR, stated rather than glossed over, because
 * pretending the two are the same shape is how a mirror ends up fetching an asset
 * that does not exist:
 *
 *  - TWO tools, independently versioned, rather than one engine with a DB
 *    alongside it. A check reports both; an install takes ONE kind, so a stale
 *    Lynis cannot drag Apotrope down with it.
 *  - Lynis publishes a source tarball at a `tags` archive URL with no checksum
 *    manifest, so it is staged WITHOUT a digest comparison. Apotrope publishes
 *    its own SHA256SUMS and is verified against it before publication. The
 *    distinction is recorded in POSTURE_TOOLS rather than decided per call site.
 *  - Lynis's staged FILENAME carries its version, so a successful install leaves
 *    the previous tarball behind. It is reaped by shape allowlist; see
 *    `reapSupersededLynisTarballs`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { prisma } from '../lib/prisma.js';
import { compareVersions } from '../lib/version.js';
import {
  POSTURE_KINDS,
  POSTURE_TOOLS,
  checksumUrlFor,
  readPostureMeta,
  stagedPostureVersion,
  writePostureMetaAtomically,
  type PostureMeta,
  type PostureToolKind,
  type PostureToolSpec,
} from '../lib/posture-meta.js';
import { postureDir } from '../lib/agent-mirror.js';

const RELEASE_CHECK_TIMEOUT_MS = 20_000;
const DOWNLOAD_TIMEOUT_MS = 900_000;
const MAX_ARTIFACT_BYTES = 200 * 1024 * 1024;
const PROGRESS_EMIT_MS = 150;
const UA = 'VMR-posture-mirror/0.1';

// ---------------------------------------------------------------------------
// Progress
// ---------------------------------------------------------------------------

export type PostureInstallPhase = 'starting' | 'manifest' | 'download' | 'verify' | 'publish' | 'done' | 'failed';

export interface PostureInstallProgress {
  phase: PostureInstallPhase;
  message: string;
  tool: PostureToolKind | null;
  version?: string | null;
  receivedBytes?: number | null;
  /** null when upstream declared no Content-Length. NOT zero. */
  totalBytes?: number | null;
  percent?: number | null;
}

export interface PostureSyncEnv {
  dir?: string;
  fetch?: typeof fetch;
  now?: () => number;
  maxArtifactBytes?: number;
  onProgress?: (p: PostureInstallProgress) => void;
}

/** A reporter must never fail the install it is watching. */
function report(env: PostureSyncEnv | undefined, p: PostureInstallProgress): void {
  const cb = env?.onProgress;
  if (!cb) return;
  try { cb(p); } catch { /* a reporter must never fail the install */ }
}

// ---------------------------------------------------------------------------
// Check
// ---------------------------------------------------------------------------

export interface PostureToolStatus {
  kind: PostureToolKind;
  label: string;
  /** What is mirrored now, or null. */
  staged: string | null;
  /** What upstream says is newest, or null when it could not be reached. */
  latest: string | null;
  updateAvailable: boolean;
  /** Why `latest` is null. Never a bare false. */
  error?: string;
}

export interface PostureCheckResult {
  tools: Record<PostureToolKind, PostureToolStatus>;
  /** True when at least one tool could not be reached. */
  partial: boolean;
}

async function resolveLatest(spec: PostureToolSpec, fetchImpl: typeof fetch): Promise<{ version: string | null; error?: string }> {
  try {
    const res = await fetchImpl(spec.latestUrl, {
      headers: { 'User-Agent': UA, Accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(RELEASE_CHECK_TIMEOUT_MS),
    });
    if (!res.ok) return { version: null, error: `GitHub API HTTP ${res.status}` };
    const body: any = await res.json();
    const tag = String(body?.tag_name || '').replace(/^v/, '');
    if (!tag) return { version: null, error: 'no tag_name in release payload' };
    return { version: tag };
  } catch (e: any) {
    return { version: null, error: String(e?.message || e).slice(0, 120) };
  }
}

/**
 * Ask what is newest for each tool. Touches nothing.
 *
 * NEVER installs, and never writes: a check that changed the mirror would make
 * "is there an update?" a question with consequences, which is the defect this
 * shape exists to remove.
 */
export async function checkPostureRelease(env?: PostureSyncEnv): Promise<PostureCheckResult> {
  const fetchImpl = env?.fetch ?? fetch;
  const tools = {} as Record<PostureToolKind, PostureToolStatus>;
  let partial = false;
  for (const kind of POSTURE_KINDS) {
    const spec = POSTURE_TOOLS[kind];
    const staged = stagedPostureVersion(kind);
    const { version: latest, error } = await resolveLatest(spec, fetchImpl);
    if (error) partial = true;
    // Derived from what is true NOW, never from a stored flag: the staged
    // version is read live and the comparison is the canonical dialect-aware one.
    const updateAvailable = !!(latest && staged && compareVersions(latest, staged, 'npm') > 0);
    tools[kind] = { kind, label: spec.label, staged, latest, updateAvailable, ...(error ? { error } : {}) };
  }
  return { tools, partial };
}

// ---------------------------------------------------------------------------
// Install
// ---------------------------------------------------------------------------

export interface PostureInstallStatus {
  state: 'idle' | 'running' | 'done' | 'failed';
  tool: PostureToolKind | null;
  version: string | null;
  progress: PostureInstallProgress | null;
  startedAt: string | null;
  finishedAt: string | null;
  /** Set on done/failed so the console can explain itself afterwards. */
  message?: string | null;
}

let status: PostureInstallStatus = {
  state: 'idle', tool: null, version: null, progress: null, startedAt: null, finishedAt: null, message: null,
};

const inFlight = new Set<PostureToolKind>();

export function getPostureInstallStatus(): PostureInstallStatus {
  return { ...status, progress: status.progress ? { ...status.progress } : null };
}

export type PostureInstallStart =
  | { started: true; tool: PostureToolKind; version: string }
  | { started: false; reason: 'busy' | 'not-newer' | 'invalid-version' | 'unknown-tool'; message: string };

function isPlausibleVersion(v: unknown): v is string {
  return typeof v === 'string' && /^\d+\.\d+\.\d+$/.test(v.trim());
}

/**
 * Start an EXPLICIT install of one tool at one version.
 *
 * Refuses, with a reason, before a single byte moves:
 *   - an unknown tool name (it becomes a path);
 *   - a version that is not `digits.digits.digits` (also a path component);
 *   - a version not NEWER than the staged one, which is also what stops a
 *     DOWNGRADE being pushed to a fleet; and
 *   - a second install of the SAME tool, since two writers on one file is the
 *     torn-artifact bug. A DIFFERENT tool may install concurrently - they write
 *     different files - with the shared meta write serialised below.
 */
export async function installPostureTool(kind: unknown, version: unknown, env?: PostureSyncEnv): Promise<PostureInstallStart> {
  if (typeof kind !== 'string' || !(kind in POSTURE_TOOLS)) {
    return { started: false, reason: 'unknown-tool', message: `"${String(kind)}" is not a mirrored posture tool (known: ${POSTURE_KINDS.join(', ')})` };
  }
  const tool = kind as PostureToolKind;
  if (!isPlausibleVersion(version)) {
    return { started: false, reason: 'invalid-version', message: `"${String(version)}" is not a version (expected digits and dots, e.g. 3.1.7)` };
  }
  const target = version.trim();
  const staged = stagedPostureVersion(tool);
  if (staged && compareVersions(target, staged, 'npm') <= 0) {
    return {
      started: false,
      reason: 'not-newer',
      message: staged === target
        ? `${POSTURE_TOOLS[tool].label} ${target} is already the staged version`
        : `refusing to install ${POSTURE_TOOLS[tool].label} ${target}: the mirror has ${staged}, which is not older`,
    };
  }
  if (inFlight.has(tool)) {
    return { started: false, reason: 'busy', message: `a ${POSTURE_TOOLS[tool].label} install is already running` };
  }

  inFlight.add(tool);
  status = {
    state: 'running', tool, version: target,
    progress: { phase: 'starting', message: `Starting ${POSTURE_TOOLS[tool].label} ${target} install`, tool, version: target, percent: 0 },
    startedAt: new Date().toISOString(), finishedAt: null, message: null,
  };

  void runInstall(tool, target, env)
    .then((r) => {
      status = {
        ...status,
        state: r.ok ? 'done' : 'failed',
        finishedAt: new Date().toISOString(),
        message: r.ok ? r.message : r.message,
        progress: {
          phase: r.ok ? 'done' : 'failed',
          message: r.message,
          tool, version: target,
          percent: r.ok ? 100 : null,
        },
      };
    })
    .catch((e: any) => {
      // runInstall resolves rather than throws; this is the belt-and-braces path
      // that keeps a throw from leaving the console's bar spinning forever.
      status = {
        ...status,
        state: 'failed',
        finishedAt: new Date().toISOString(),
        message: `Install failed: ${String(e?.message || e).slice(0, 160)}`,
        progress: { phase: 'failed', message: `Install failed: ${String(e?.message || e).slice(0, 160)}`, tool, version: target, percent: null },
      };
    })
    .finally(() => { inFlight.delete(tool); });

  return { started: true, tool, version: target };
}

interface InstallOutcome { ok: boolean; message: string }

async function runInstall(tool: PostureToolKind, version: string, env?: PostureSyncEnv): Promise<InstallOutcome> {
  const spec = POSTURE_TOOLS[tool];
  const fetchImpl = env?.fetch ?? fetch;
  const now = env?.now ?? (() => Date.now());
  const maxBytes = env?.maxArtifactBytes ?? MAX_ARTIFACT_BYTES;
  const dir = env?.dir ?? postureDir();
  const file = spec.fileFor(version);
  const finalPath = path.join(dir, file);
  // Same directory, so publication is a rename on the same volume.
  const stagedPath = path.join(dir, `.${file}.tmp`);
  const sha = createHash('sha256');
  let received = 0;
  let lastEmit = 0;
  let declared = Number.NaN;
  /** The digest the manifest promised, read in the manifest step and spent in
   * the verify step. A local, not module state: two concurrent installs of two
   * different tools must not be able to read each other's promise. */
  let expectedDigest: string | null = null;

  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      received += chunk.length;
      if (received > maxBytes) return cb(new Error(`exceeded the ${maxBytes} byte cap after ${received} bytes`));
      const t = now();
      if (t - lastEmit >= PROGRESS_EMIT_MS || (Number.isFinite(declared) && received === declared)) {
        lastEmit = t;
        report(env, {
          phase: 'download',
          message: `Downloading ${spec.label} ${version}`,
          tool, version, receivedBytes: received,
          totalBytes: Number.isFinite(declared) && declared > 0 ? declared : null,
          percent: null,
        });
      }
      cb(null, chunk);
    },
  });
  const digest = new Transform({
    transform(chunk: Buffer, _enc, cb) { sha.update(chunk); cb(null, chunk); },
  });

  const fail = (msg: string): InstallOutcome => {
    try { fs.rmSync(stagedPath, { force: true }); } catch { /* nothing staged */ }
    const message = `${spec.label} ${version} install failed: ${msg}`;
    report(env, { phase: 'failed', message, tool, version, percent: null });
    return { ok: false, message };
  };

  try {
    fs.mkdirSync(dir, { recursive: true });

    // --- digest manifest, where the project publishes one -------------------
    if (spec.verifiesDigest) {
      report(env, { phase: 'manifest', message: `Fetching the ${spec.label} checksum manifest`, tool, version, percent: null });
      const sumsUrl = checksumUrlFor(tool, version);
      const res = await fetchImpl(sumsUrl as string, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(60_000) });
      if (!res.ok) return fail(`checksum manifest HTTP ${res.status} — refusing to stage an artifact this server cannot verify`);
      const sums = await res.text();
      const expected = pickDigest(sums, path.basename(spec.assetUrl(version)));
      if (!expected) return fail(`no sha256 for ${path.basename(spec.assetUrl(version))} in the checksum manifest — refusing to stage`);
      expectedDigest = expected;
    }

    // --- the artifact --------------------------------------------------------
    report(env, { phase: 'download', message: `Downloading ${spec.label} ${version}`, tool, version, receivedBytes: 0, totalBytes: null, percent: null });
    const res = await fetchImpl(spec.assetUrl(version), { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
    if (!res.ok) return fail(`HTTP ${res.status}`);
    if (!res.body) return fail('the response carried no body');
    declared = Number(res.headers?.get?.('content-length') ?? NaN);
    if (Number.isFinite(declared) && declared > maxBytes) return fail(`declared ${declared} bytes exceeds the ${maxBytes} byte cap`);

    try {
      await pipeline(Readable.fromWeb(res.body as any), meter, digest, fs.createWriteStream(stagedPath));
    } catch (e: any) {
      return fail(String(e?.message || e).slice(0, 120));
    }

    const size = (() => { try { return fs.statSync(stagedPath).size; } catch { return 0; } })();
    if (size === 0) return fail('empty download');

    // --- verification --------------------------------------------------------
    if (spec.verifiesDigest) {
      report(env, { phase: 'verify', message: `Verifying ${spec.label} ${version}`, tool, version, percent: null });
      const expected = expectedDigest;
      const actual = sha.digest('hex');
      if (!expected) return fail('the checksum manifest was never read');
      if (actual.toLowerCase() !== expected.toLowerCase()) {
        return fail(`sha256 ${actual} does not match the release manifest (${expected}) — refusing to stage`);
      }
    }

    // --- publish -------------------------------------------------------------
    report(env, { phase: 'publish', message: `Publishing ${spec.label} ${version}`, tool, version, percent: null });
    fs.renameSync(stagedPath, finalPath);

    const meta: PostureMeta = readPostureMeta();
    if (tool === 'lynis') meta.lynis = { version, tarball: { file } };
    else meta.apotrope = { version, exe: { file } };
    meta.syncedAt = new Date().toISOString();
    writePostureMetaAtomically(meta);

    // Lynis's filename carries its version, so the previous tarball is now
    // unreferenced. Reaped by SHAPE ALLOWLIST and only after the new file and
    // the new meta are both published, so a failure above leaves the old mirror
    // fully intact and serving.
    const reap = reapSupersededLynisTarballs(meta.lynis?.tarball?.file);
    // The install SUCCEEDED - the bytes and the meta are both published - so a
    // reap that could not finish is reported in the message rather than turned
    // into a failure of work that is already correctly done. Silence here is what
    // would let an unreadable mirror look clean on every run forever.
    let suffix = '';
    if (reap.listingFailed) {
      suffix = ' (WARNING: the posture mirror directory could not be read, so superseded tarballs were NOT removed)';
    } else if (reap.skipped.length) {
      suffix = ` (WARNING: ${reap.skipped.length} superseded tarball${reap.skipped.length === 1 ? '' : 's'} could not be deleted and ${reap.skipped.length === 1 ? 'is' : 'are'} still on disk)`;
    } else if (reap.reaped.length) {
      suffix = ` (reaped ${reap.reaped.length} superseded tarball${reap.reaped.length === 1 ? '' : 's'})`;
    }
    const message = `Installed ${spec.label} ${version}${suffix}`;
    report(env, { phase: 'done', message, tool, version, percent: 100 });

    try {
      const { appendAudit } = await import('../modules/audit/routes.js');
      await appendAudit({
        action: 'posture.tool_installed', targetType: 'platform', targetId: tool,
        afterJson: {
          version, bytes: size, digestVerified: spec.verifiesDigest,
          reaped: reap.reaped, reapSkipped: reap.skipped, reapListingFailed: reap.listingFailed,
        },
      });
    } catch { /* an audit outage must not undo a completed publication */ }

    return { ok: true, message };
  } finally {
    try { if (fs.existsSync(stagedPath)) fs.rmSync(stagedPath, { force: true }); } catch { /* already moved or absent */ }
  }
}

/**
 * Pull one digest out of a `SHA256SUMS`-shaped document.
 *
 * GNU format is `<hex>  <name>`, but a missing entry and a malformed one must be
 * the SAME answer - "we did not find it" - because both mean the server cannot
 * verify this artifact, and collapsing them into a pass is the defect this
 * returns null to prevent.
 */
function pickDigest(sums: string, filename: string): string | null {
  for (const line of sums.split(/\r?\n/)) {
    const m = line.trim().match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (!m) continue;
    if (path.basename(m[2].trim()) === filename) return m[1].toLowerCase();
  }
  return null;
}

/**
 * The outcome of a reap, which is deliberately NOT a bare list of deleted files.
 *
 * `listingFailed` exists because "I removed nothing" and "I could not look" are
 * different facts that a returned array renders identically. Collapsing them makes
 * a mirror whose directory has become unreadable report a clean sweep on every
 * run forever, while the superseded tarballs it was there to remove pile up - the
 * silent-empty-substitution shape `tests/be068-unreadable-store.test.ts` exists to
 * catch, so this returns the distinction instead of hiding it.
 */
interface ReapOutcome {
  reaped: string[];
  listingFailed: boolean;
  /** Files this worker recognised but could not delete (locked, in use). */
  skipped: string[];
}

/**
 * Remove `lynis-<version>.tar.gz` files the current meta no longer points at.
 *
 * Shape-allowlisted on purpose: this sweeps a directory a human also stages into,
 * so the pattern is anchored to the one filename shape this worker produces
 * rather than to "anything that looks old". A file the meta still references is
 * never removed, so a partially failed install cannot delete the tool it was
 * replacing.
 */
function reapSupersededLynisTarballs(currentFile: string | undefined): ReapOutcome {
  if (!currentFile) return { reaped: [], listingFailed: false, skipped: [] };
  const dir = postureDir();
  const reaped: string[] = [];
  const skipped: string[] = [];
  let entries: string[];
  try {
    entries = fs.readdirSync(dir);
  } catch (e) {
    // Reported, never swallowed, and said in the LOG as well as the install
    // status: an install message is read once by whoever triggered it, while a
    // mirror that has quietly stopped reclaiming tarballs is a standing condition
    // an operator has to be able to find afterwards. `tests/be068` holds this
    // boundary to the rule - a listing that threw is a store this worker did not
    // see, and "removed nothing" must never be the answer it reports.
    console.warn(`[posture-release] could not read ${dir} to reap superseded Lynis tarballs:`, e);
    return { reaped: [], listingFailed: true, skipped: [] };
  }
  for (const name of entries) {
    if (name === currentFile) continue;
    if (!/^lynis-\d+\.\d+\.\d+\.tar\.gz$/.test(name)) continue;
    try { fs.rmSync(path.join(dir, name), { force: true }); reaped.push(name); }
    catch { skipped.push(name); }
  }
  return { reaped, listingFailed: false, skipped };
}