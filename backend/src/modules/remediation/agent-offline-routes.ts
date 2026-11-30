// F-18 stage 10: the offline-bundle fallback and download surface, extracted
// from the agent router. The pin, reservation and auth contracts are unchanged.
import { Router } from 'express';
import { prisma, isDbAvailable } from '../../lib/prisma.js';
import { withDbWrite, isSqliteUrl, parseJsonField } from '../../lib/db.js';
import { VmrError, toErrorBody, warn } from '../../lib/errors.js';
import { taskIndexFields } from '../../lib/finding-index.js';
import { mtlsEnforceDeniesDevice } from '../../lib/mtls.js';
import { resolveServerUrl } from '../../lib/net.js';
import { type FetchImpl } from '../../lib/offline-pkg-sources.js';
import { isRevoked, signCommand } from '../../lib/pki.js';
import { OPEN_TASK_STATUSES } from '../../lib/remediation-contract.js';
import { createTaskGuarded } from '../../lib/remediation-dedupe.js';
import { isTokenRevoked } from '../auth/routes.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { hashPayload, issueTaskCommand, stampTaskSignature } from './command.js';
import { bulkRoleOrder } from './task-helpers.js';
import { assertTaskInTenant, audit, dispatch, loadTask } from './task-store.js';
import { serializeTask } from './task-support.js';

export const offlineRouter = Router();
const noRedirectUpstreamFetch: FetchImpl = async (url: string, init?: Record<string, unknown>) => {
  const merged: Record<string, unknown> = { ...(init || {}) };
  if (!('redirect' in merged)) merged.redirect = 'manual';
  if (!(merged as any).signal) {
    try {
      (merged as any).signal = AbortSignal.timeout(30000);
    } catch {
      /* signal unsupported — fetch proceeds without a timeout */
    }
  }
  const res: any = await (globalThis as any).fetch(url, merged);
  const status = Number(res?.status || 0);
  if (status >= 300 && status < 400) {
    return { ok: false, status, headers: { get: () => null }, arrayBuffer: async () => new Uint8Array() };
  }
  return { ok: !!res?.ok, status, headers: res?.headers, arrayBuffer: () => res.arrayBuffer() };
};

// --- Track C: server-side offline-package fallback (APPENDED — existing blocks untouched) ---
// Contract with Track B: the agent implements `offline_pkg_install` consuming
// params { pkg, kind, sha256, url, targetVersion }. This track produces those
// params: POST fallback-resolve pins an upstream bundle into content-addressed
// FS storage and returns the agent params with an absolute bundle url; GET
// serves the pinned bytes under device-identity auth. No new DB columns —
// bundles live on FS (backend/data/offline-pkg/<sha256>/), audit rows reuse
// the existing appendAudit chain (sqlite duality handled there).
export const offlinePkgRouter = Router();

const OFFLINE_PKG_SHA_RE = /^[0-9a-fA-F]{64}$/;
const OFFLINE_PKG_WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator'];
const OFFLINE_PKG_EXT: Record<string, string> = { deb: 'deb', rpm: 'rpm', apk: 'apk', arch: 'pkg.tar.zst' };

// backend/src/modules/remediation/agent-offline-routes.ts -> 3x up = backend/ -> data/offline-pkg.
// BE-068: the SAME override worker/offline-bundle-gc.ts already reads
// (`VMR_OFFLINE_PKG_DIR`), whose own comment at line 123 says its default
// "mirrors remediation/routes.ts offlinePkgBaseDir". It mirrored the DEFAULT and
// not the override, so the writer side could be pointed at a scratch store while
// this reader could not - and the arm that needed proving here is precisely the
// one that cannot be reached without redirecting this path. One derivation, one
// override, one answer to "where are the bundles". Unset in every deployment
// manifest in this repository, so production behaviour is unchanged.
async function offlinePkgBaseDir(): Promise<string> {
  const pathMod: any = await import('node:path');
  const override = String(process.env.VMR_OFFLINE_PKG_DIR || '').trim();
  if (override) return pathMod.resolve(override);
  const urlMod: any = await import('node:url');
  const here = urlMod.fileURLToPath((import.meta as any).url);
  return pathMod.resolve(pathMod.dirname(here), '..', '..', '..', 'data', 'offline-pkg');
}

/**
 * WK-012: is the pinned bundle actually still ON DISK?
 *
 * `POST /:id/fallback-resolve` returns `offline_pkg_install` params and
 * explicitly creates NO task; the operator reviews them and later
 * `POST /remediations` creates the task that points at the bytes. Between those
 * two calls `worker/offline-bundle-gc.ts` can read its reference set - built
 * from non-terminal `offline_pkg_install` tasks, so a bundle nothing points at
 * yet is invisible to it - and `rmSync` the directory. The task is then created
 * against a sha whose bytes are gone, and the agent's fetch 404s
 * (`PACKAGE_NOT_MIRRORED`) at the moment it tries to install.
 *
 * This is the half of that race the remediation module can close by itself: a
 * task may only be created for a bundle this server can still serve. The OTHER
 * half - the durable reservation - is `reserveResolvedOfflineBundle` below, which
 * makes the RESOLVE create the task instead of leaving the window to the operator.
 */
export async function mirroredBundleOnDisk(sha256: unknown): Promise<{ present: boolean; unreadable?: true; sizeBytes?: number; file?: string }> {
  const sha = String(sha256 || '').trim().toLowerCase();
  if (!OFFLINE_PKG_SHA_RE.test(sha)) return { present: false };
  const fsMod: any = await import('node:fs');
  const pathMod: any = await import('node:path');
  let baseDir = '';
  // BE-068. THE WORST MEMBER OF THE FAMILY, and the only one that writes a
  // durable record of the wrong answer. This used to answer `{ present: false }`
  // for a store it could not LIST, and the caller turns that into a 409
  // `BUNDLE_NOT_MIRRORED` whose body says "is not in this server's mirror ANY
  // MORE" and whose remedy is "re-run fallback-resolve to pin the bytes again".
  // On an unreadable store every clause of that is false, and it is written to
  // the audit chain by `remediation.offline_bundle_missing` - so an operator who
  // acts on it re-downloads a bundle that was never gone. A THIRD answer is
  // needed, and the two must stay distinguishable exactly as
  // `lib/offline-bundle-gc.ts`'s `referencedBundleShas` does: `null` for a store
  // that could not be read, so the sweeper deletes nothing, and the difference
  // from "the store is empty" is never left to the caller's imagination.
  //
  // THE BASE DIRECTORY IS PROBED SEPARATELY, and that is the whole subtlety.
  // `readdirSync(<base>/<sha>)` throws ENOENT for a bundle that is genuinely not
  // there - which is the common case, not an outage - so treating that throw as
  // "unreadable" would convert every legitimate BUNDLE_NOT_MIRRORED into a 503
  // telling the operator to retry and NOT to re-run fallback-resolve, which is
  // the opposite of the remedy they need. A base that does not exist at all is an
  // EMPTY store (a first boot), and a base that exists but cannot be listed is an
  // unreadable one. Only the second is an outage.
  try {
    baseDir = await offlinePkgBaseDir();
    if (fsMod.existsSync(baseDir)) fsMod.readdirSync(baseDir);
  } catch (e) {
    console.warn(`[remediation] offline bundle store UNREADABLE at ${baseDir || '(base dir unresolved)'}: ${String((e as any)?.message || e).slice(0, 200)}`);
    return { present: false, unreadable: true };
  }
  try {
    const dir = pathMod.join(baseDir, sha);
    const names: string[] = fsMod.readdirSync(dir);
    const bin = names.find((n) => /^package\./.test(n));
    if (!bin) return { present: false };
    const full = pathMod.join(dir, bin);
    const st = fsMod.statSync(full);
    // A zero-byte artifact is not a bundle: it would be served and installed.
    if (!st.isFile() || !(st.size > 0)) return { present: false };
    return { present: true, sizeBytes: st.size, file: full };
  } catch (e) {
    // ENOENT here is the honest absent answer: this sha has no directory. Every
    // other code is a store that could not be read under a path that exists.
    if ((e as any)?.code === 'ENOENT') return { present: false };
    console.warn(`[remediation] offline bundle dir UNREADABLE for sha=${sha.slice(0, 12)} under ${baseDir}: ${String((e as any)?.message || e).slice(0, 200)}`);
    return { present: false, unreadable: true };
  }
}

/**
 * WK-012: THE RESOLVE CREATES THE TASK, so the sha is named by a row from the
 * moment the operator receives the params.
 *
 * THE WINDOW THIS CLOSES. `worker/offline-bundle-gc.ts` builds its reference set
 * from TASKS (`referencedBundleShas`), so an operator who has resolved a bundle
 * and has not yet pressed a button is indistinguishable from one who never will:
 *
 *   resolver returns params and creates no task -> operator think-time (UNBOUNDED)
 *   -> POST /remediations creates the task
 *
 * BOTH decision records agree the OUTPUT is what decides this.
 * `docs/decisions/2026-09-29-wk008-auto-remediate-claim-release-point.md` states
 * the discriminator - a claim closes a row when the operation's own output has its
 * creation instant INSIDE the claimed window - and records that `WK-012`'s output
 * was a bundle DIRECTORY, which is not something a row can hold.
 * `docs/decisions/2026-09-29-wk012-no-output-inside-the-window.md` narrows that to
 * a mismatch of MEDIA: the claim is read from a DATABASE ROW and the resolver's
 * output was on the FILESYSTEM, so "the output exists" and "the claim holds" were
 * two different facts about two different stores. Making the resolver write a
 * `RemediationTask` puts the output back in the store the claim is read from, which
 * flips the answer to YES and needs no migration. This is the operator's decision;
 * this is its implementation.
 *
 * --------------------------------------------------------------------------------
 * Q1. WHAT STATE THE TASK IS CREATED IN, AND WHY IT IS ONE THE SWEEPER READS.
 *
 * `pending_approval`. It is a member of `OPEN_TASK_STATUSES`
 * (`lib/remediation-contract.ts`, re-exported by `lib/remediation-dedupe.ts`),
 * which is the same set `offline-bundle-gc.ts` reads through
 * `NON_TERMINAL_OFFLINE_TASK_STATUSES`. A task in a state the reference set does
 * not read protects NOTHING, and that is this row's own failure mode one level
 * down - so the state is chosen against the sweeper's predicate, not against what
 * reads prettiest in a queue. It is also exactly what `POST /remediations`
 * produces today, so the approval gate is unchanged: the task exists before a human
 * approves it in both shapes. `scheduled`/`dispatched` would be resolvable by an
 * accidental approve, which is a worse outcome than the race this closes.
 *
 * --------------------------------------------------------------------------------
 * Q2. WHAT HAPPENS WHEN THE OPERATOR DECLINES, AND WHY THE COST IS VISIBLE.
 *
 * The decided cost is "an operator who resolves to look and then declines leaves a
 * task to cancel". That is only honest if the task can be FOUND and can be CLOSED,
 * so all three halves are wired:
 *
 *   reported  - the resolve response carries `reservation` (id, status, `reused`, and
 *               the exact door to decline through). A field on a response, not a
 *               sentence in a log line nobody reads.
 *   audited   - `remediation.created` for the task, and `remediation.fallback_resolved`
 *               naming `reservationTaskId`, so the queue and the trail agree about
 *               what now exists.
 *   releasable- `POST /api/v1/remediations/:id/reject` accepts `pending_approval` and
 *               writes `rejected` (`rejectTaskById`), and `rejected` is in NEITHER
 *               open set - so declining RELEASES the bundle for the next sweep
 *               instead of pinning it forever. There is deliberately NO delete door
 *               named in the response: `deleteTaskById` is reachable only through the
 *               bulk route, so naming it would be pointing an operator at a door
 *               that is not on the wall.
 *
 * A reservation nobody can observe is not a safety property, and a reservation
 * nobody can release is a leak. The task's own lifecycle answers both, which is
 * also why no lease and no releaser is needed anywhere.
 *
 * --------------------------------------------------------------------------------
 * Q3. WHY AN EXISTING TASK IS RE-USED, AND WHY THE PREDICATE IS NOT A SECOND LIST.
 *
 * Re-use is decided by `(deviceId, action=offline_pkg_install, sha256, OPEN_TASK_STATUSES)`,
 * read INSIDE the transaction that would otherwise create it - so a second resolve,
 * or a resolve after the operator already queued the task by hand, mints nothing and
 * reports the task that is already holding the bytes.
 *
 * The status vocabulary is `OPEN_TASK_STATUSES` IMPORTED from
 * `lib/remediation-dedupe.ts`, never restated. A restated list is the defect this
 * repository has shipped repeatedly: the sweeper would then read a set this writer
 * does not write into, and the reservation would hold nothing.
 *
 * The predicate is deliberately NOT the finding-scoped one, and `createTaskGuarded`
 * is called with a null finding id on purpose. A reservation is a statement about
 * BYTES, not a remediation of a finding: `duplicateTaskRefusal` refuses a closed or
 * verified finding, and refuses a finding that has ANY open task - including a
 * `pkg_update` that names no sha at all. Either refusal would leave the bundle
 * unpinned, which is the defect rather than a fix for it, and reporting the refused
 * task as "the reservation" would name a task that does not hold these bytes.
 * `createTaskGuarded` still earns its place: it is the ONE wrapper for "check and
 * insert in a single transaction", and its discriminated union is what makes "did I
 * create one, or did I re-use one" un-mis-answerable at the type level.
 *
 * `taskIndexFields` stamps `targetCve`/`targetPkg` exactly as `POST /remediations`
 * does, so the denormalization invariant holds at this writer too.
 */
export type OfflineBundleReservation = {
  /** The task naming these bytes, or null in demo mode - see the demo note below. */
  task: any | null;
  taskId: string | null;
  status: string | null;
  /** True when an OPEN task already named this sha, so nothing new was minted. */
  reused: boolean;
  /** The doors this task can be declined through, named exactly. */
  decline: string | null;
};

/**
 * The one derivation of "is some OPEN offline task already holding these bytes?".
 *
 * `paramsJson` is a `String` on sqlite and native `Json` on postgres, so the sha is
 * compared in JS on rows the (indexed) device/action/status filter already narrowed.
 * There is deliberately NO `take`: a capped read that silently drops the row holding
 * the reference is the exact truncation defect `referencedBundleShas` was rewritten
 * to remove, and a duplicate reservation is cheaper than an unpinned bundle.
 */
async function findOpenBundleReservation(db: any, deviceId: string, sha: string): Promise<{ id: string; status: string } | null> {
  const rows: any[] = await db.remediationTask.findMany({
    where: { deviceId, action: 'offline_pkg_install', status: { in: [...OPEN_TASK_STATUSES] } },
    select: { id: true, status: true, paramsJson: true },
    orderBy: { createdAt: 'asc' },
  });
  for (const r of rows) {
    let p: any = null;
    try { p = typeof (r as any).paramsJson === 'string' ? JSON.parse((r as any).paramsJson) : (r as any).paramsJson; } catch { p = null; }
    if (String(p?.sha256 || '').trim().toLowerCase() === sha) {
      return { id: String((r as any).id), status: String((r as any).status || '') };
    }
  }
  return null;
}

/**
 * Create (or re-use) the `offline_pkg_install` task that pins `sha` for this device.
 *
 * DEMO MODE CREATES NOTHING, deliberately. With no `DATABASE_URL` there is no
 * database for `referencedBundleShas()` to read, and it answers `null` for an
 * unavailable one, so the sweeper deletes nothing and there is no race to protect.
 * An in-memory "reservation" here would be a claim nothing can see, and the response
 * says so with `taskId: null` rather than implying a task exists.
 */
export async function reserveResolvedOfflineBundle(input: {
  sourceTask: any;
  params: any;
}): Promise<OfflineBundleReservation> {
  const source = input.sourceTask as any;
  const deviceId = String(source?.deviceId || '');
  const tenantId = String(source?.tenantId || '') || 't_default';
  const sha = String((input.params as any)?.sha256 || '').trim().toLowerCase();
  const findingId = String(source?.findingId ?? '').trim() || null;
  const none: OfflineBundleReservation = { task: null, taskId: null, status: null, reused: false, decline: null };

  // An un-shapeable sha cannot be pinned by name, so there is nothing honest to
  // create. The route has already refused such params (`offlineBundleParamsError`
  // requires 64 hex), so this is a guard, not a new refusal.
  if (!OFFLINE_PKG_SHA_RE.test(sha)) return none;

  const isSqlite = isSqliteUrl();
  const params = input.params;
  let payloadHash = hashPayload(params);
  let signature = signCommand(payloadHash);

  const out = await withDbWrite(async () => {
    // `null` finding id: see Q3 above. The check-and-insert transaction is what
    // this call is here for, and the reuse decision is made inside it.
    const outcome = await createTaskGuarded(prisma, null, async (tx: any) => {
      const existing = await findOpenBundleReservation(tx, deviceId, sha);
      if (existing) return { reused: true as const, row: existing };
      const row: any = await tx.remediationTask.create({
        data: {
          tenantId,
          deviceId,
          findingId,
          action: 'offline_pkg_install',
          paramsJson: (isSqlite ? JSON.stringify(params) : params) as any,
          ...taskIndexFields(params),
          payloadHash,
          signature,
          status: 'pending_approval',
          dryRun: false,
        } as any,
      });
      return { reused: false as const, row };
    });
    if ('refusal' in outcome) return { reserved: null, reused: false };
    const { reused, row } = outcome.created as { reused: boolean; row: any };
    // Re-read the committed row ONCE and use it for both the envelope and the
    // response, so the signed envelope and the serialized task are the same row
    // rather than two reads that can disagree under a concurrent transition.
    let fresh: any = row;
    try { fresh = (await prisma.remediationTask.findUnique({ where: { id: String(row.id) } })) ?? row; } catch { fresh = row; }
    if (!reused) {
      // AG-001, the same contract the create route uses: the queued intent is
      // signed at create time and re-signed with a reserved nonce at dispatch. A
      // failed re-sign must not lose the row that is now holding the bytes, so it
      // is warned rather than thrown.
      try {
        const envelope = await issueTaskCommand({ task: fresh, params, persistence: 'delivery', recordAttempt: false });
        await stampTaskSignature(String(fresh.id), envelope);
        payloadHash = envelope.payloadHash;
        signature = envelope.signature;
      } catch (e) {
        warn('fallback-resolve reservation envelope', e, 200);
      }
    }
    const mapped = serializeTask(fresh);
    if (!reused) dispatch('remediation.created', { task: mapped });
    return { reserved: mapped, reused };
  }, () => ({ reserved: null, reused: false }));

  const reserved: any = out?.reserved ?? null;
  if (!reserved || !reserved.id) {
    return { task: null, taskId: null, status: null, reused: false, decline: null };
  }
  const id = String(reserved.id);
  return {
    task: reserved,
    taskId: id,
    status: String(reserved.status || 'pending_approval'),
    reused: !!out.reused,
    decline: `POST /api/v1/remediations/${id}/reject (reason >= 5 chars) - moves it to rejected, which releases this bundle for the next sweep`,
  };
}

// A failed task qualifies for fallback only when its result proves a
// locate/version failure: the manager ran but the package/version was not
// found (apt "Unable to locate package", yum "No match", exit 127,
// TOOL_MISSING coercion, …). Generic failures stay on the retry path.
export function isLocateVersionFailure(resultJson: unknown): boolean {
  let rj: any = null;
  try {
    rj = typeof resultJson === 'string' ? JSON.parse(resultJson as string) : resultJson;
  } catch {
    rj = null;
  }
  if (!rj || typeof rj !== 'object') return false;
  const code = String((rj as any).errorCode || '');
  if (code === 'TOOL_MISSING') return true;
  if (code === 'PACKAGE_NOT_MIRRORED' || code === 'UPSTREAM_UNAVAILABLE') return true;
  const stdout = String((rj as any).stdout || '');
  const detail = String((rj as any).errorDetail || '');
  const blob = `${stdout}\n${detail}`;
  if (/(unable to locate package|package .* not found|no such package|no match for|failed to find|version .* not found|could not find .* version|command not found|not installed|404)/i.test(blob)) {
    return true;
  }
  const exit = Number((rj as any).exitCode);
  if (Number.isFinite(exit) && (exit === 127 || exit === 100) && blob.trim().length > 0) return true;
  return false;
}

// Device-identity gate for bundle downloads (mirrors main.ts deviceIdentityCheck
// semantics without importing main.ts — remediation/routes.ts is imported BY
// main.ts, so a static import would be circular): fingerprint pin wins, then
// write-role-JWT fallback; read-only JWTs get 403, anonymous gets 401, and an
// unreachable DB fails closed to 503 (cert state lives in the DB).
async function checkOfflinePkgDownloadAuth(req: any, res: any): Promise<{ ok: true; via: 'fingerprint' | 'jwt' } | null> {
  const { isDbAvailable: dbOkFn, prisma: prismaClient } = await import('../../lib/prisma.js');
  if (!(await dbOkFn())) {
    res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
    return null;
  }
  const fp = String(req.headers?.['x-vmr-cert-fingerprint'] || '').trim();
  if (fp) {
    try {
      const hit: any = await (prismaClient as any).device.findFirst({
        where: { certFingerprint: fp },
        select: { id: true, certFingerprint: true, tenantId: true, os: true, osVersion: true, osBuild: true, arch: true, agent: { select: { certExpiry: true } } },
      });
      if (hit?.id) {
        // S3 parity with main.ts deviceIdentityCheck (which cannot be imported
        // here — main.ts imports this module, so a static import would cycle):
        // expired certs, revoked certs, and mTLS-enforced tenants presenting
        // only a fingerprint are all denied, same codes as the main gate.
        const expiry = hit.agent?.certExpiry ? new Date(hit.agent.certExpiry) : null;
        if (expiry && Number.isFinite(expiry.getTime()) && expiry.getTime() < Date.now()) {
          res.status(401).json({ error: 'Device certificate expired', code: 'AUTH_REQUIRED' });
          return null;
        }
        try {
          const storedFp = hit.certFingerprint ? String(hit.certFingerprint) : '';
          if ((storedFp && isRevoked(storedFp)) || isRevoked(hit.id)) {
            res.status(401).json({ error: 'Device certificate revoked', code: 'AUTH_REQUIRED' });
            return null;
          }
        } catch {
          /* revocation-list read failure: fall through to the pin check below */
        }
        try {
          if (mtlsEnforceDeniesDevice({ os: hit.os, osVersion: hit.osVersion, osBuild: hit.osBuild, arch: hit.arch }, hit.tenantId, 'fingerprint')) {
            res.status(401).json({ error: 'mTLS client certificate required', code: 'AUTH_REQUIRED' });
            return null;
          }
        } catch {
          res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
          return null;
        }
        try {
          (req as any).authDeviceId = hit.id;
        } catch {}
        try {
          (req as any).authMethod = 'fingerprint';
        } catch {}
        return { ok: true, via: 'fingerprint' };
      }
    } catch {
      res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
      return null;
    }
  }
  const h = String(req.headers?.authorization || '');
  if (h.startsWith('Bearer ')) {
    try {
      const { getJwtSecret } = await import('../../lib/vault.js');
      const jwtMod: any = await import('jsonwebtoken');
      const jwtLib: any = jwtMod.default ?? jwtMod;
      const decoded: any = jwtLib.verify(h.slice(7), getJwtSecret(), { algorithms: ['HS256'] });
      const role = String(decoded?.role || '');
      if (!OFFLINE_PKG_WRITE_ROLES.includes(role)) {
        res.status(403).json({ error: 'Insufficient role for agent endpoints', code: 'FORBIDDEN' });
        return null;
      }
      const { isTokenRevoked: revokedFn } = await import('../auth/routes.js');
      if (await revokedFn(h.slice(7))) {
        res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'AUTH_REQUIRED' });
        return null;
      }
      try {
        (req as any).authMethod = 'jwt';
      } catch {}
      return { ok: true, via: 'jwt' };
    } catch {
      // fall through to 401 below
    }
  }
  if (fp) {
    res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'AUTH_REQUIRED' });
    return null;
  }
  res.status(401).json({ error: 'Authentication required', code: 'AUTH_REQUIRED' });
  return null;
}

// POST /remediations/:id/fallback-resolve — Operator+: pin a failed
// locate/version task's package into a content-addressed bundle and return
// offline_pkg_install params.
//
// WK-012: it CREATES the task, in `pending_approval`, and reports it as
// `reservation` / `reservationTaskId`. It used to create NO task and return
// params for an operator to press a button for, which left the sha named by
// nothing while the operator thought - unbounded - and the GC's reference set
// is built from tasks, so the bytes could be collected in that gap. The task IS
// the reservation. See `reserveResolvedOfflineBundle` for the state, the decline
// path and the re-use rule.
offlineRouter.post('/:id/fallback-resolve', asyncHandler(async (req: any, res) => {
  const user = (req as any).user;
  if (!user) {
    const eb = toErrorBody(new VmrError('AUTH_REQUIRED', 'Unauthorized'));
    return res.status(eb.status).json(eb.body);
  }
  if (bulkRoleOrder(user?.role || null) < 3) {
    return res.status(403).json({ error: 'Forbidden: Operator+ required for fallback resolve', code: 'FORBIDDEN' });
  }
  const found = await loadTask(req.params.id);
  if (!found) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const { task } = found;
  if (!(await assertTaskInTenant(task, req, res))) return;
  if (String(task.status) !== 'failed') {
    return res.status(409).json({ error: `Only failed tasks can be fallback-resolved (status is ${task.status}) — create a fresh task instead`, code: 'CONFLICT', status: task.status });
  }
  if (!isLocateVersionFailure((task as any).resultJson)) {
    return res.status(409).json({ error: 'Task failure does not show a locate/version failure (expected "Unable to locate package" / version-not-found stdout or TOOL_MISSING) — use retry instead', code: 'CONFLICT' });
  }
  const params: any = parseJsonField((task as any).paramsJson) || {};
  const pkg = String(params.pkg || params.name || '').trim();
  const targetVersion = String(params.targetVersion || params.version || '').trim();
  if (!pkg) return res.status(400).json({ error: 'task has no package (params.pkg/name) to resolve', code: 'VALIDATION' });
  if (!targetVersion || targetVersion === 'latest') {
    return res.status(409).json({ error: 'task has no pinned targetVersion — offline bundles require an exact upstream version', code: 'PACKAGE_NOT_MIRRORED' });
  }
  let device: any = null;
  try {
    if (await isDbAvailable()) {
      device = await prisma.device.findUnique({ where: { id: task.deviceId } });
    }
  } catch {
    device = null;
  }
  if (!device) return res.status(503).json({ error: 'Device unavailable — cannot determine distro for fallback resolve', code: 'DB_UNAVAILABLE' });
  const lib: any = await import('../../lib/offline-pkg-sources.js');
  const distroToken = lib.deviceDistroFromOs((device as any).os, (device as any).osVersion);
  if (!distroToken) {
    return res.status(404).json({ error: `unsupported distro "${String((device as any).os || '')} ${String((device as any).osVersion || '')}".trim() || 'unknown'} — no offline mirror configured`, code: 'PACKAGE_NOT_MIRRORED' });
  }
  let resolved: any;
  try {
    resolved = await lib.resolveOfflinePkg({
      pkg,
      targetVersion,
      distro: distroToken,
      arch: String((device as any).arch || 'x64'),
      release: String((device as any).osVersion || ''),
    }, { fetchImpl: noRedirectUpstreamFetch });
  } catch (e: any) {
    const eb = toErrorBody(e);
    return res.status(eb.status).json(eb.body);
  }
  if (!resolved || resolved.ok !== true) {
    const code = String(resolved?.code || 'UPSTREAM_UNAVAILABLE');
    const status = code === 'PACKAGE_NOT_MIRRORED' ? 404 : 502;
    return res.status(status).json({ error: String(resolved?.reason || 'upstream unavailable'), code, reason: resolved?.reason, distro: distroToken });
  }
  if (!lib.isAllowedDownloadUrl(resolved.url)) {
    return res.status(502).json({ error: 'resolver returned a non-allow-listed host — refusing (pkgs.org is discovery only)', code: 'UPSTREAM_UNAVAILABLE' });
  }
  // Content-addressed store: backend/data/offline-pkg/<sha256>/ (+meta.json).
  // Download once — a second resolve for the same bytes reuses the dir.
  const fsMod: any = await import('node:fs');
  const pathMod: any = await import('node:path');
  const baseDir = await offlinePkgBaseDir();
  const sha = String(resolved.sha256).toLowerCase();
  const dir = pathMod.join(baseDir, sha);
  const ext = OFFLINE_PKG_EXT[String(resolved.kind)] || 'bin';
  const fileName = `package.${ext}`;
  const filePath = pathMod.join(dir, fileName);
  const metaPath = pathMod.join(dir, 'meta.json');
  try {
    const alreadyMeta: string | null = (() => {
      try {
        return fsMod.existsSync(filePath) && fsMod.existsSync(metaPath) ? fsMod.readFileSync(metaPath, 'utf8') : null;
      } catch {
        return null;
      }
    })();
    if (!alreadyMeta) {
      const maxBytes = Number(lib.OFFLINE_PKG_MAX_BYTES || 512 * 1024 * 1024);
      // B4+S9: never follow redirects off the allowlist (redirect:'manual' +
      // 3xx refusal + final-URL re-validation), bounded by a 30s timeout.
      const dl: Response = await (globalThis as any).fetch(resolved.url, { redirect: 'manual', signal: AbortSignal.timeout(30000) });
      if (!dl || !(dl as any).ok) {
        return res.status(502).json({ error: `upstream fetch failed for ${pkg} ${targetVersion} (${(dl as any)?.status || 'network-error'})`, code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin });
      }
      const dlStatus = Number((dl as any)?.status || 0);
      if (dlStatus >= 300 && dlStatus < 400) {
        return res.status(502).json({ error: `upstream redirect refused for ${pkg} ${targetVersion} (${dlStatus}) — mirrors must serve bytes directly`, code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin });
      }
      const finalUrl = String((dl as any)?.url || resolved.url);
      if (!lib.isAllowedDownloadUrl(finalUrl)) {
        return res.status(502).json({ error: 'upstream final URL is not allow-listed — refusing (pkgs.org is discovery only)', code: 'UPSTREAM_UNAVAILABLE' });
      }
      const lenRaw = (dl as any).headers?.get?.('content-length');
      const len = lenRaw != null ? Number(lenRaw) : NaN;
      if (Number.isFinite(len) && len > maxBytes) {
        return res.status(502).json({ error: `upstream bundle is ${len} bytes (cap ${maxBytes})`, code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin });
      }
      // BE-026 (the third named site): STAGE THE BUNDLE AS A STREAM.
      //
      // The shape that was here read the whole upstream artifact into this
      // process before anything was written - `await res.arrayBuffer()` then
      // `createHash().update(bytes)` then `writeFileSync(tmp, bytes)` - so a
      // single fallback-resolve held the ENTIRE package in memory. The cap
      // above is `OFFLINE_PKG_MAX_BYTES`, 512 MiB by default, and a real
      // offline mirror serves a whole distro .deb/.rpm/.msi; the identical
      // shape was already removed from the agent manifests in wave 3 and this
      // is the last copy of it.
      //
      // The digest is now produced in the SAME pass as the write, from the
      // chunks on their way to disk, so the artifact is never resident. That
      // also makes the cap real rather than after-the-fact: the old code could
      // only compare `bytes.length` once 512 MiB was already allocated, so an
      // upstream that lied about (or omitted) content-length got its whole body
      // buffered before the refusal. The meter aborts the stream the moment
      // the cap is crossed, and says how far it got - a bound silently reached
      // is the same defect one level down.
      const { default: cryptoMod } = await import('node:crypto');
      const { Readable, Transform } = await import('node:stream');
      const { pipeline } = await import('node:stream/promises');
      fsMod.mkdirSync(dir, { recursive: true });
      const tmp = `${filePath}.tmp-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      const dropTmp = () => {
        try { fsMod.rmSync(tmp, { force: true }); } catch { /* nothing staged */ }
        // The directory was created by THIS call, moments ago, and a failed
        // stage leaves it empty. `rmdirSync` refuses a non-empty directory, so
        // this can only ever remove the husk this call made - it is not a
        // delete of a bundle some other resolve owns. An empty husk is inert
        // (`mirroredBundleOnDisk` needs a `package.*`), but it is a
        // content-addressed directory that claims a sha exists, and the next
        // resolve's `existsSync(metaPath)` would find nothing and simply
        // restage. Removing it keeps "a sha directory exists" meaning "a
        // bundle is there".
        try { fsMod.rmdirSync(dir); } catch { /* not empty, or already gone */ }
      };
      const hash = cryptoMod.createHash('sha256');
      let written = 0;
      const meter = new Transform({
        transform(chunk: any, _enc: string, cb: (e?: Error | null, c?: any) => void) {
          written += chunk.length;
          if (written > maxBytes) {
            cb(new Error(`upstream bundle exceeds the ${maxBytes}-byte cap (read ${written} bytes before aborting)`));
            return;
          }
          hash.update(chunk);
          cb(null, chunk);
        },
      });
      let actual = '';
      try {
        const body = (dl as any).body;
        if (!body || typeof body.getReader !== 'function') throw new Error('upstream response carried no readable body stream');
        await pipeline(Readable.fromWeb(body), meter, fsMod.createWriteStream(tmp));
        if (!written) {
          dropTmp();
          return res.status(502).json({ error: 'upstream bundle empty or exceeds size cap', code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin });
        }
        actual = hash.digest('hex');
      } catch (e: any) {
        // Every refusal leaves NO staged bytes behind: an aborted or failed
        // stream must not leave a half-written .tmp that the next resolve
        // would treat as a complete mirror.
        dropTmp();
        return res.status(502).json({ error: String((e as any)?.message || 'bundle download failed').slice(0, 200), code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin, bytesRead: written, cap: maxBytes });
      }
      if (actual.toLowerCase() !== sha) {
        dropTmp();
        return res.status(502).json({ error: 'upstream bundle hash mismatch — mirror changed mid-resolve', code: 'UPSTREAM_UNAVAILABLE', origin: resolved.origin, bytesRead: written });
      }
      fsMod.renameSync(tmp, filePath);
      fsMod.writeFileSync(
        metaPath,
        JSON.stringify({ pkg, targetVersion, distro: distroToken, arch: resolved.arch, kind: resolved.kind, origin: resolved.origin, upstreamUrl: resolved.url, sha256: sha, size: written, storedAt: new Date().toISOString() }),
      );
    }
  } catch (e: any) {
    const eb = toErrorBody(e);
    if (eb.status >= 500) return res.status(502).json({ error: String((e as any)?.message || 'bundle download failed').slice(0, 200), code: 'UPSTREAM_UNAVAILABLE' });
    return res.status(eb.status).json(eb.body);
  }
  const bundleUrl = `${resolveServerUrl(req).replace(/\/$/, '')}/api/v1/agent/offline-pkg/${sha}`;
  const agentParams = { pkg, kind: resolved.kind, sha256: sha, url: bundleUrl, targetVersion };
  // WK-012: the RESERVE. Until this call the sha was named by nothing anywhere, and
  // `worker/offline-bundle-gc.ts` reads its reference set from tasks, so the bytes
  // could be collected during exactly the unbounded think-time between this response
  // and the operator's `POST /remediations`. Creating the task HERE makes the row the
  // reservation: no lease, no releaser, no duration, and no migration. See
  // `reserveResolvedOfflineBundle` for the three questions it answers.
  //
  // It THROWS rather than degrading: a resolve that cannot record a reservation must
  // not answer 200 with params and an implied safety property it does not have.
  // `withDbWrite` turns a failing primary into a retryable 503 DB_UNAVAILABLE, and a
  // demo-mode resolve (no DATABASE_URL, so no sweeper can delete anything) reports
  // `taskId: null` explicitly rather than pretending.
  const reservation = await reserveResolvedOfflineBundle({ sourceTask: task, params: agentParams });
  await audit('remediation.fallback_resolved', task.id, {
    url: bundleUrl, sha, origin: resolved.origin, pkg, targetVersion, kind: resolved.kind, deviceId: task.deviceId,
    // The two facts a reader of the trail needs and which used to be unfalsifiable:
    // WHICH task now holds these bytes, and whether this call created it or re-used
    // one that already did.
    reservationTaskId: reservation.taskId,
    reservationReused: reservation.reused,
  });
  return res.json({
    taskId: task.id,
    params: agentParams,
    bundle: { sha256: sha, size: resolved.size, origin: resolved.origin, url: bundleUrl, upstreamUrl: resolved.url },
    // WK-012: the DECIDED COST, made visible. `reservationTaskId` is the task that
    // pins these bytes; `reused` says whether this call minted it; `decline` names
    // the exact door for an operator who resolves to look and then decides against
    // it. Without this the cost is a task nobody knows about, which sits in the
    // queue forever and pins a bundle forever.
    reservationTaskId: reservation.taskId,
    reservation: {
      taskId: reservation.taskId,
      status: reservation.status,
      action: 'offline_pkg_install',
      deviceId: task.deviceId,
      reused: reservation.reused,
      decline: reservation.decline,
      note: reservation.taskId
        ? 'This task pins the bundle against worker/offline-bundle-gc until it reaches a terminal state. Approve it to install, or decline it through `decline` to release the bundle.'
        : 'No task was created (no DATABASE_URL), so there is no sweeper reading a reference set and nothing to pin.',
    },
  });
}));

// GET /api/v1/agent/offline-pkg/:sha256 — stream a pinned bundle (mounted in
// main.ts at /api/v1/agent/offline-pkg). Device-identity auth: enrolled
// fingerprint pin or write-role JWT; read-only JWTs get 403.
offlinePkgRouter.get('/:sha256', asyncHandler(async (req: any, res) => {
  const gate = await checkOfflinePkgDownloadAuth(req, res);
  if (!gate) return;
  const sha = String(req.params.sha256 || '').toLowerCase();
  if (!OFFLINE_PKG_SHA_RE.test(sha)) {
    return res.status(400).json({ error: 'sha256 must be a 64-char hex digest', code: 'VALIDATION' });
  }
  const pathMod: any = await import('node:path');
  const fsMod: any = await import('node:fs');
  const baseDir = await offlinePkgBaseDir();
  const dir = pathMod.join(baseDir, sha);
  const resolvedBase = pathMod.resolve(baseDir);
  const resolvedDir = pathMod.resolve(dir);
  if (resolvedDir !== pathMod.join(resolvedBase, sha)) {
    return res.status(400).json({ error: 'invalid bundle id', code: 'VALIDATION' });
  }
  let meta: any = null;
  try {
    meta = JSON.parse(fsMod.readFileSync(pathMod.join(resolvedDir, 'meta.json'), 'utf8'));
  } catch {
    meta = null;
  }
  const ext = OFFLINE_PKG_EXT[String(meta?.kind)] || 'bin';
  const filePath = pathMod.join(resolvedDir, `package.${ext}`);
  const legacyPath = pathMod.join(resolvedDir, 'package.bin');
  let servePath: string | null = null;
  try {
    if (fsMod.existsSync(filePath)) servePath = filePath;
    else if (fsMod.existsSync(legacyPath)) servePath = legacyPath;
  } catch {
    servePath = null;
  }
  if (!servePath) {
    return res.status(404).json({ error: `offline bundle not mirrored: ${sha}`, code: 'PACKAGE_NOT_MIRRORED', hint: 'resolve it first: POST /api/v1/remediations/:id/fallback-resolve' });
  }
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Package-SHA256', sha);
  res.setHeader('Content-Disposition', `attachment; filename="${sha}.${ext}"`);
  return res.sendFile(servePath);
}));

