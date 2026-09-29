/**
 * WK-012, wave 8: THE RESOLVE CREATES THE TASK, so the sha is named by a row from
 * the moment the operator gets the params back.
 *
 * THE FILED WINDOW, which is what this closes:
 *
 *   resolver returns params and creates no task -> operator think-time (UNBOUNDED)
 *   -> POST /remediations creates the task
 *
 * `worker/offline-bundle-gc.ts` builds its reference set from TASKS, so during that
 * window an operator who has resolved a bundle is indistinguishable from one who
 * never will, and the sweep can `tombstoneBundle()` bytes the not-yet-created task
 * will point at. Three earlier passes closed the OTHER windows (create-side
 * `BUNDLE_NOT_MIRRORED`, the atomic rename, the pre-removal re-read); this one is
 * the window they all restated as unclosable, and the operator's decision is that
 * the resolver creates the task so the row IS the reservation.
 *
 * WHY THE INSTRUMENT IS A CONSEQUENCE AND NOT A COUNTER. Asserting that the route
 * "returned a reservation", or that `referencedBundleShas()` contains the sha,
 * would each be satisfiable on a tree where the sweeper reads a different set. So
 * every case here drives the REAL `sweepOfflineBundles` against a temp bundle store
 * with the REAL database behind it, and asserts the BYTES SURVIVE - and every one
 * of those cases carries, in the same test, a positive control: an unreferenced
 * expired bundle in the SAME pass, which MUST be removed. If the sweep is inert the
 * control fails, and a test that cannot fail is worse than no test.
 *
 * WHY THE FIXTURE IS PRE-AGED. `fallback-resolve` writes `storedAt: now`, and a
 * bundle stamped now is inside the 7-day TTL and cannot be swept at all - so a
 * fresh resolve would prove nothing about the reference set. `docs/decisions/
 * 2026-09-29-offline-bundle-gc-reservation.md` names the real case: a RE-resolve
 * of bytes already 7+ days old. The fixture therefore stages an expired bundle
 * under the exact sha the stubbed upstream resolves to, so the route reuses it and
 * TTL selection - not the reference set - is never what protects it.
 *
 * WHAT IS **NOT** CLAIMED HERE, and is stated rather than left implied:
 *   - the reservation is created through `createTaskGuarded(prisma, null, ...)` with
 *     a DELIBERATELY null finding id, so the finding-scoped predicate in
 *     `lib/remediation-dedupe.ts` does not gate it. See the Q3 comment on
 *     `reserveResolvedOfflineBundle`. The sha-scoped predicate inside the same
 *     transaction is what decides reuse, and its status vocabulary is
 *     `OPEN_TASK_STATUSES` imported from that same module - never restated.
 *   - there is no concurrency case here. Two resolves racing on one sha need a
 *     unique constraint to be closed, which is a migration and is forbidden for
 *     every lane in this campaign. That residual is in the ledger row, not here.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { app } from '../../main.js';
import { prisma } from '../../lib/prisma.js';
import { requireDb } from '../../../tests/require-db.js';
import { ensureTestUser, testBearer } from '../../../tests/jwt-test-helper.js';
import { referencedBundleShas, sweepOfflineBundles } from '../../worker/offline-bundle-gc.js';

const uid = () => Math.random().toString(36).slice(2, 8);
const isSqlite = () => (process.env.DATABASE_URL || '').startsWith('file:');
const DAY = 24 * 60 * 60 * 1000;
const EXPIRED_AGO_MS = 8 * DAY;

let opAuth = '';

/**
 * The route's own bundle store, derived from `import.meta.url` and never from
 * `process.cwd()`: the root vitest config and this workspace's config collect the
 * same file, and a cwd-derived path has two answers for one file.
 */
function bundleBaseDir(): string {
  const here = fileURLToPath(import.meta.url);
  return path.resolve(path.dirname(here), '..', '..', '..', 'data', 'offline-pkg');
}

beforeAll(async () => {
  const tenantId = (await prisma.tenant.findFirst({ where: { name: 'default' } }) || (await prisma.tenant.create({ data: { name: 'default' } } as any))).id;
  await ensureTestUser('wk012res-op', 'Operator', { tenantId });
  opAuth = testBearer('Operator', tenantId, 'wk012res-op');
});

const stagedShas: string[] = [];

afterEach(() => {
  unstubFetch();
  for (const sha of stagedShas.splice(0)) {
    try { fs.rmSync(path.join(bundleBaseDir(), sha), { recursive: true, force: true }); } catch { /* best effort */ }
  }
});

/**
 * Stage an EXPIRED bundle under the exact sha the stubbed upstream will resolve to,
 * so `fallback-resolve` finds `existsSync(package.deb) && existsSync(meta.json)` and
 * reuses the bytes instead of downloading them. One `globalThis.fetch` call then
 * serves the route's resolver; there is no second download to answer.
 */
function stageExpiredBundle(sha: string, body: Buffer) {
  stagedShas.push(sha);
  const dir = path.join(bundleBaseDir(), sha);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.deb'), body);
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({
    sha256: sha, size: body.length, kind: 'deb', pkg: 'offline-reserved', targetVersion: '1.2.3',
    // 8 days old: past OFFLINE_BUNDLE_TTL_DAYS (7), so the sweep reaches the
    // reference check for this bundle instead of keeping it on age.
    storedAt: new Date(Date.now() - EXPIRED_AGO_MS).toISOString(),
  }));
  return dir;
}

/**
 * The route reaches upstream through `noRedirectUpstreamFetch`, which bottoms out in
 * `globalThis.fetch`, so a `globalThis` stub is what the resolver actually sees.
 * This is the instrument BE-026 already proved reaches the route: patching the
 * `node:fs` CJS exports object does NOT reach the ESM namespace, and `vi.spyOn` does
 * not reach a static ESM import.
 */
function stubResolverFetch(body: Buffer) {
  const g: any = globalThis as any;
  if (!g.__wk012resOrigFetch) g.__wk012resOrigFetch = g.fetch;
  g.fetch = async () => ({
    ok: true,
    status: 200,
    url: 'https://deb.debian.org/debian/pool/x/x.deb',
    headers: { get: (n: string) => (String(n).toLowerCase() === 'content-length' ? String(body.length) : null) },
    arrayBuffer: async () => body,
    text: async () => body.toString('utf8'),
    blob: async () => body,
  });
}

function unstubFetch() {
  const g: any = globalThis as any;
  if (g.__wk012resOrigFetch) { g.fetch = g.__wk012resOrigFetch; delete g.__wk012resOrigFetch; }
}

async function mkDevice(tag: string) {
  let tenant = await prisma.tenant.findFirst({ where: { name: 'default' } });
  if (!tenant) tenant = await prisma.tenant.create({ data: { name: 'default' } } as any);
  const dev: any = await prisma.device.create({
    data: { id: `dev_wk012res_${tag}`, tenantId: tenant.id, hostname: `wk012res-${tag}`, os: 'Ubuntu', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'lab' } as any,
  });
  return { tenant, dev };
}

/** A failed locate/version task with NO finding - the shape fallback-resolve takes. */
async function mkFailedTask(deviceId: string, tenantId: string, pkg: string) {
  const payloadHash = `wk012res-${uid()}`;
  const { signCommand } = await import('../../lib/pki.js');
  const result = { exitCode: 100, stdout: `E: Unable to locate package ${pkg}` };
  return prisma.remediationTask.create({
    data: {
      tenantId, deviceId, action: 'pkg_update',
      paramsJson: (isSqlite() ? JSON.stringify({ pkg, targetVersion: '1.2.3' }) : { pkg, targetVersion: '1.2.3' }) as any,
      payloadHash, signature: signCommand(payloadHash), status: 'failed', dryRun: false,
      resultJson: (isSqlite() ? JSON.stringify(result) : result) as any,
    } as any,
  });
}

async function cleanupDevice(deviceId: string) {
  try { await prisma.remediationTask.deleteMany({ where: { deviceId } }); } catch { /* best effort */ }
  try { await prisma.device.delete({ where: { id: deviceId } }); } catch { /* best effort */ }
}

const resolveOf = (deviceId: string, taskId: string) =>
  request(app).post(`/api/v1/remediations/${taskId}/fallback-resolve`).set('Authorization', opAuth).send({});

/** Copy a staged bundle into a disposable store the sweeper may act on freely. */
function copyInto(sweepBase: string, sha: string, body: Buffer) {
  const dir = path.join(sweepBase, sha);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.deb'), body);
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ sha256: sha, size: body.length, storedAt: new Date(Date.now() - EXPIRED_AGO_MS).toISOString() }));
}

function mkSweepBase(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-wk012res-sweep-'));
}

async function offlineTasksFor(deviceId: string): Promise<any[]> {
  return (await prisma.remediationTask.findMany({
    where: { deviceId, action: 'offline_pkg_install' },
    select: { id: true, status: true, paramsJson: true },
  })) as any[];
}

describe('WK-012: the resolve CREATES the task, so the sha is named while the operator thinks', () => {
  it('leaves a row the GC can read, and the real sweep then KEEPS the bytes while deleting an unreferenced neighbour', async () => {
    await requireDb('wk-012-resolve-reservation');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    const pkg = `wk012res${tag.toLowerCase()}`;
    const body = Buffer.concat(Array.from({ length: 4 }, (_, i) => Buffer.alloc(512, i + 1)));
    const sha = crypto.createHash('sha256').update(body).digest('hex');
    let sweepBase = '';
    try {
      stageExpiredBundle(sha, body);
      stubResolverFetch(body);
      const failed = await mkFailedTask(dev.id, tenant.id, pkg);

      const r = await resolveOf(dev.id, failed.id);
      expect(r.status, `fallback-resolve refused: ${JSON.stringify(r.body).slice(0, 400)}`).toBe(200);
      expect(String(r.body?.params?.sha256), 'the resolve did not return the sha it staged').toBe(sha);

      // ---- Q1, as an assertion: the created state is one the SWEEPER READS.
      // `referencedBundleShas` is the sweeper's own query. A reservation in a
      // state it does not read pins nothing, and this is the only thing in the
      // tree that would notice.
      const rows = await offlineTasksFor(dev.id);
      expect(rows.length, `the resolve created ${rows.length} offline tasks, expected exactly 1`).toBe(1);
      expect(String(rows[0].status), 'the reservation is not in the open class POST /remediations uses').toBe('pending_approval');
      const referenced = await referencedBundleShas();
      expect(referenced, 'the sweeper could not load its reference set, so nothing below proves anything').not.toBeNull();
      expect(
        referenced!.has(sha),
        `the sweeper's own reference set does not name ${sha.slice(0, 12)} - the reservation protects nothing`,
      ).toBe(true);

      // ---- Q2 (reported + audited): the DECIDED COST has to be visible.
      expect(String(r.body?.reservationTaskId || ''), 'the response does not name the task it created').toBe(rows[0].id);
      expect(String(r.body?.reservation?.decline || ''), 'the response names no way to decline').toContain('/reject');
      const ev: any[] = await prisma.auditEvent.findMany({
        where: { action: 'remediation.fallback_resolved', targetId: failed.id },
        select: { afterJson: true },
      });
      const trail = JSON.stringify(ev[ev.length - 1]?.afterJson ?? '');
      expect(trail, 'the audit trail does not say which task now holds these bytes').toContain(rows[0].id);

      // ---- THE CONSEQUENCE, through the REAL sweeper against a disposable store.
      // No injected `referencedShas` and no `referencedLoader`: the sweep reads the
      // real database, so this is the production path, not a fixture of it.
      sweepBase = mkSweepBase();
      const freeSha = crypto.createHash('sha256').update(`unreferenced-${tag}-${Date.now()}`).digest('hex');
      copyInto(sweepBase, sha, body);
      copyInto(sweepBase, freeSha, Buffer.from('no task names this bundle'));

      const out = await sweepOfflineBundles(Date.now(), { baseDir: sweepBase });

      expect(
        fs.existsSync(path.join(sweepBase, sha)),
        'the sweep collected a bundle a task the RESOLVER created was holding - the window is still open',
      ).toBe(true);
      expect(out.scanned, 'both fixtures did not reach TTL selection').toBe(2);
      // `skippedReferenced`, NOT `kept`: the sweeper counts a reference keep in its
      // own column and does not also fold it into the TTL-keep count, so asserting
      // `kept` here would be asserting a number that is not this fact.
      expect(out.skippedReferenced, 'the bundle survived but the sweep does not report why').toBe(1);

      // --- POSITIVE CONTROL, IN THE SAME PASS AND THE SAME STORE. The neighbour
      // names no open task, so it MUST be removed. Without it, "the bytes
      // survived" is satisfied by a sweep that deletes nothing at all - which is
      // exactly the shape of a test that cannot fail. It is also what fixes the
      // reading of `deleted`: the pass deleted exactly ONE bundle and it is this
      // one, so the reserved bundle's survival is not a counted artefact.
      expect(fs.existsSync(path.join(sweepBase, freeSha)), 'POSITIVE CONTROL FAILED: the unreferenced neighbour survived, so the sweep is inert and the keep above proves nothing').toBe(false);
      expect(out.deleted, 'the unreferenced expired bundle was not removed - the control is not exercising deletion').toBe(1);
      expect(out.tombstoned, 'the control bundle was not tombstoned').toBe(1);
    } finally {
      unstubFetch();
      if (sweepBase) { try { fs.rmSync(sweepBase, { recursive: true, force: true }); } catch { /* best effort */ } }
      await cleanupDevice(dev.id);
    }
  }, 60000);

  it('resolving the same bundle TWICE mints ONE task and reports the second as a re-use', async () => {
    await requireDb('wk-012-resolve-reservation');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    const pkg = `wk012res${tag.toLowerCase()}`;
    const body = Buffer.concat(Array.from({ length: 4 }, (_, i) => Buffer.alloc(512, i + 40)));
    const sha = crypto.createHash('sha256').update(body).digest('hex');
    try {
      stageExpiredBundle(sha, body);
      stubResolverFetch(body);
      const failed = await mkFailedTask(dev.id, tenant.id, pkg);

      const first = await resolveOf(dev.id, failed.id);
      expect(first.status, `first resolve refused: ${JSON.stringify(first.body).slice(0, 400)}`).toBe(200);
      expect(first.body?.reservation?.reused, 'the FIRST resolve claimed a re-use - there was nothing to re-use').toBe(false);

      // --- POSITIVE CONTROL for the count below: after one resolve there is
      // exactly one offline task, so "only one exists after two" is a statement
      // about the second resolve and not about a resolver that creates nothing.
      const afterFirst = await offlineTasksFor(dev.id);
      expect(afterFirst.length, `one resolve created ${afterFirst.length} tasks`).toBe(1);

      const second = await resolveOf(dev.id, failed.id);
      expect(second.status, `second resolve refused: ${JSON.stringify(second.body).slice(0, 400)}`).toBe(200);
      expect(second.body?.reservation?.reused, 'the second resolve minted a new task instead of re-using the one already holding the bytes').toBe(true);
      expect(String(second.body?.reservationTaskId || ''), 'the second resolve named a different task').toBe(afterFirst[0].id);

      const afterSecond = await offlineTasksFor(dev.id);
      expect(
        afterSecond.length,
        `two resolves of one bundle produced ${afterSecond.length} offline tasks - the re-use rule did not fire`,
      ).toBe(1);

      // The single row is still one the sweeper reads, which is the property the
      // whole thing rests on; a "re-used" answer pointing at a closed task would
      // leave the bundle collectable again.
      const referenced = await referencedBundleShas();
      expect(referenced, 'the sweeper could not load its reference set').not.toBeNull();
      expect(referenced!.has(sha), 'the re-used row is not in the sweeper reference set').toBe(true);
    } finally {
      unstubFetch();
      await cleanupDevice(dev.id);
    }
  }, 60000);

  it('declining RELEASES the bundle: after reject the sweeper stops seeing the sha and removes the bytes', async () => {
    await requireDb('wk-012-resolve-reservation');
    const tag = uid();
    const { tenant, dev } = await mkDevice(tag);
    const pkg = `wk012res${tag.toLowerCase()}`;
    const body = Buffer.concat(Array.from({ length: 4 }, (_, i) => Buffer.alloc(512, i + 90)));
    const sha = crypto.createHash('sha256').update(body).digest('hex');
    let sweepBase = '';
    try {
      stageExpiredBundle(sha, body);
      stubResolverFetch(body);
      const failed = await mkFailedTask(dev.id, tenant.id, pkg);
      const r = await resolveOf(dev.id, failed.id);
      expect(r.status, `fallback-resolve refused: ${JSON.stringify(r.body).slice(0, 400)}`).toBe(200);
      const reservationId = String(r.body?.reservationTaskId || '');
      expect(reservationId, 'the resolve created no reservation to decline').not.toBe('');

      // The decline door the response NAMED must be the door that works. Naming
      // a route that 409s would be worse than naming none: an operator who follows
      // the hint lands on a refusal and concludes the task is stuck forever.
      const named = String(r.body?.reservation?.decline || '');
      const rejectPath = named.match(/POST (\S+)/)?.[1];
      expect(rejectPath, `the response's decline hint does not name a route: ${named}`).toBe(`/api/v1/remediations/${reservationId}/reject`);
      const decline = await request(app).post(rejectPath!).set('Authorization', opAuth).send({ reason: 'wk-012 looked at it and decided against it' });
      expect(decline.status, `the named decline door refused: ${JSON.stringify(decline.body).slice(0, 300)}`).toBe(200);

      // --- POSITIVE CONTROL, IN THE SAME TEST AND BEFORE THE SWEEP: after the
      // decline the sha must be GONE from the sweeper's own reference set. If it
      // were still there, "the bytes were removed" below would be proved by
      // nothing at all.
      const referenced = await referencedBundleShas();
      expect(referenced, 'the sweeper could not load its reference set').not.toBeNull();
      expect(referenced!.has(sha), 'a DECLINED reservation still pins the bundle - the task leaks forever').toBe(false);

      sweepBase = mkSweepBase();
      copyInto(sweepBase, sha, body);
      const out = await sweepOfflineBundles(Date.now(), { baseDir: sweepBase });

      // A reservation nobody can release is a leak that replaces the race, so the
      // decline half is asserted as a DELETION, not as a status string.
      expect(fs.existsSync(path.join(sweepBase, sha)), 'the bundle a declined reservation was holding was NOT collected - the reservation leaks').toBe(false);
      expect(out.deleted, 'the released bundle was not counted as deleted').toBe(1);
      expect(out.scanned, 'the released bundle did not reach TTL selection').toBe(1);
    } finally {
      unstubFetch();
      if (sweepBase) { try { fs.rmSync(sweepBase, { recursive: true, force: true }); } catch { /* best effort */ } }
      await cleanupDevice(dev.id);
    }
  }, 60000);
});
