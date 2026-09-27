/**
 * P2 Task 24: the two FABRICATED OUTCOMES the shutdown measurement found, each
 * locked behaviourally.
 *
 * Neither is about timers. Both are about what a worker REPORTS when the
 * database could not be reached or written — the state a worker is in during
 * the window between `server.close()` and `prisma.$disconnect()`, and the state
 * it is in for the whole run whenever a SQLite file is locked, a migration is
 * in flight, or a disk is full.
 *
 * MEASURED, with the fixtures present and a client that cannot serve them:
 *
 *   epss-refresh   the score arm landed (the vulnerability's epss went to 0.9)
 *                  and the recompute arm's finding write threw. `riskScore`
 *                  stayed 1. The log read
 *                  `{"recomputed":1,"msg":"EPSS refresh recompute applied"}`.
 *                  A counter that incremented after a swallowed write.
 *
 *   slaChecker     the healthy sweep found the overdue fixture (count 1). With
 *                  the client refusing `SELECT 1`, the same call returned
 *                  `{overdue: [], count: 0}` — read from the EMPTY in-memory
 *                  demo store. The fleet's overdue backlog reported as clear
 *                  because the sweeper could not read the database. This is the
 *                  memory-arm-on-a-failing-primary shape `lib/db.ts
 *                  withDbWrite` was hardened against, and `hasConfiguredDatabase`
 *                  is the rule that already exists for it.
 *
 * THE VACUITY TRAP IN BOTH. "It reported zero" is also what a worker that did
 * no work at all reports. So each test establishes the fixture EXISTS and is
 * VISIBLE to the code under test BEFORE breaking anything:
 *   * epss: `getEpss` is asserted to return a hit for the fixture CVE, the
 *     vulnerability's stored score is read back, and the finding is read back.
 *     A run that never reached the recompute arm reports `recomputed: 0` AND
 *     `recomputeFailed: 0`, and the test requires `recomputeFailed > 0`.
 *   * slaChecker: the healthy `checkOverdue()` must return the fixture's own
 *     finding id. The test then breaks the client and requires that same
 *     overdue row to still be in the database while the sweep refuses to
 *     report.
 *
 * HOW THE FAILURE IS INJECTED. `vi.spyOn` on the Prisma CLIENT OBJECT, at the
 * call production code actually makes. Not `vi.mock` of a module: vitest
 * 4.1.11 reports an error thrown by a `vi.mock`-module function as a TEST
 * ERROR even when production code catches it, so a `vi.mock` injection could
 * never prove a `catch` block works. `vi.spyOn(prisma, '$queryRaw')` and
 * `vi.spyOn(prisma.finding, 'update')` land inside the same `catch` the
 * production code has, which is the whole point.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import { checkOverdue } from './slaChecker.js';
import { refreshEpssScores } from './epss-refresh.js';
import { hasConfiguredDatabase } from '../lib/db.js';

const uid = () => Math.random().toString(36).slice(2, 8);

afterEach(() => {
  vi.restoreAllMocks();
});

describe('P2 Task 24 — a worker must not report an outcome for work it did not do', () => {
  it('slaChecker refuses to report an empty backlog from the memory store when the configured database cannot be reached', async () => {
    await requireDb('t24/sla-memory-arm');
    // The precondition the fix keys on, asserted rather than assumed: a
    // database IS configured, so the in-memory arm is not demo mode.
    expect(hasConfiguredDatabase()).toBe(true);

    const tenant: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const tag = uid();
    const cve = `CVE-2099-SLA${tag.toUpperCase()}`;
    const dev: any = await prisma.device.create({
      data: { id: 'dev_t24sla_' + tag, tenantId: tenant.id, hostname: 't24sla-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    const vuln: any = await prisma.vulnerability.create({ data: { cveId: cve, cvss: 9.0, description: 't24 overdue probe' } as any });
    const finding: any = await prisma.finding.create({
      data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 95, slaDue: new Date(Date.now() - 3600_000), evidenceJson: JSON.stringify({ probe: true }) } as any,
    });

    try {
      // POSITIVE CONTROL. The fixture is overdue and the healthy sweep SEES
      // it. Without this, a "0 overdue" assertion below would be satisfied by
      // a sweep that never looked at anything.
      const healthy = await checkOverdue();
      const sawFixture = healthy.overdue.some((o) => o.id === finding.id);
      expect(sawFixture).toBe(true);
      expect(healthy.count).toBeGreaterThanOrEqual(1);
      expect((healthy as any).unavailable).toBeFalsy();

      // The client stops answering `SELECT 1` — a torn engine, a locked file, a
      // client that has just been disconnected. Injected at the call
      // `isDbAvailable()` actually makes.
      // The cast is because Prisma's generated client types `$queryRaw` as an
      // overloaded tagged-template function; the runtime property is an
      // ordinary method and the worker calls it as one.
      const spy = vi.spyOn(prisma as any, '$queryRaw').mockRejectedValue(new Error('P2T24 engine unavailable'));
      try {
        const dead = await checkOverdue();
        // The refusal. A clean "nothing is overdue" answer is indistinguishable
        // from a fleet with no breaches, and it is what the pre-fix memory arm
        // produced from an empty store.
        expect((dead as any).unavailable).toBe(true);
        // And the sweep reported NO overdue list at all, rather than an empty
        // one presented as fact.
        expect(dead.overdue).toEqual([]);
      } finally {
        spy.mockRestore();
      }

      // The half that makes the refusal meaningful: the breach is still there.
      // The database did not become clean because the client became deaf.
      const stillOverdue: any = await prisma.finding.findUnique({ where: { id: finding.id } });
      expect(stillOverdue).toBeTruthy();
      expect(new Date(stillOverdue.slaDue).getTime()).toBeLessThan(Date.now());
      expect(stillOverdue.status).toBe('open');
    } finally {
      await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
    }
  }, 30000);

  it('epss-refresh counts a recompute write that failed as FAILED, not as applied', async () => {
    await requireDb('t24/epss-recompute-fabrication');
    const tag = uid();
    // getEpss only answers for a CVE-shaped id and reads a file cache, so a
    // pre-seeded FRESH cache entry gives a real hit with no network egress —
    // which is what makes the recompute arm reachable deterministically.
    const num = String(31000 + Math.floor(Math.random() * 8000));
    const cve = `CVE-2099-${num}`;
    const tenant: any = await prisma.tenant.findFirst({ where: { name: 'default' } });
    const vuln: any = await prisma.vulnerability.create({
      data: { cveId: cve, cvss: 9.0, epss: 0.01, epssUpdatedAt: new Date(Date.now() - 2 * 86400_000) } as any,
    });
    const dev: any = await prisma.device.create({
      data: { id: 'dev_t24eps_' + tag, tenantId: tenant.id, hostname: 't24eps-' + tag, os: 'Linux', osVersion: '22.04', arch: 'x64', criticality: 2, group: 'default' } as any,
    });
    const finding: any = await prisma.finding.create({
      data: { tenantId: tenant.id, deviceId: dev.id, vulnerabilityId: vuln.id, status: 'open', riskScore: 1, slaDue: new Date(Date.now() + 3600_000), evidenceJson: JSON.stringify({ probe: true }) } as any,
    });

    // Quarantine every OTHER vulnerability so the batch is only ours. A far-
    // future stamp puts them outside the "never stamped or older than 24h"
    // select, and it is undone in the finally.
    const far = new Date(Date.now() + 30 * 86400_000);
    await prisma.vulnerability.updateMany({ where: { cveId: { not: cve } }, data: { epssUpdatedAt: far } });

    const prevCache = process.env.EPSS_CACHE_PATH;
    const cacheDir = path.join(os.tmpdir(), 'vmr-t24-epss-' + tag);
    fs.mkdirSync(cacheDir, { recursive: true });
    const cachePath = path.join(cacheDir, 'epss-cache.json');
    fs.writeFileSync(cachePath, JSON.stringify({ [cve]: { score: 0.9, percentile: 0.99, fetchedAt: Date.now() } }), 'utf8');

    try {
      // POSITIVE CONTROL for the score arm. The module under test reads the
      // cache through the same seam, so this proves the recompute arm WILL be
      // reached — i.e. that a `recomputeFailed: 0` below would mean "the arm
      // never ran", not "nothing needed recomputing".
      const { getEpss } = await import('../modules/intel/epss.js');
      process.env.EPSS_CACHE_PATH = cachePath;
      const hit = await getEpss(cve);
      expect(hit).toBeTruthy();
      expect(hit!.score).toBeCloseTo(0.9, 5);

      const before = (await prisma.finding.findUnique({ where: { id: finding.id } }) as any).riskScore;
      expect(before).toBe(1);

      // The torn client: the score write lands, every RECOMPUTE write throws.
      // Only `finding` is broken, so the run genuinely scores (and genuinely
      // populates changedIds) and then genuinely fails to recompute — the exact
      // mid-run sequence a `$disconnect` race produces.
      const spy = vi.spyOn(prisma.finding as any, 'update').mockRejectedValue(new Error('P2T24 engine unavailable'));
      let out: any;
      try {
        out = await refreshEpssScores();
      } finally {
        spy.mockRestore();
      }

      // The score arm really ran: the vulnerability's epss moved.
      expect(out.scored).toBeGreaterThanOrEqual(1);
      const scored: any = await prisma.vulnerability.findUnique({ where: { id: vuln.id } });
      expect(scored.epss).toBeCloseTo(0.9, 5);

      // The property. A write that threw is counted as FAILED, and the applied
      // counter is not incremented for it.
      expect(out.recomputeFailed).toBeGreaterThanOrEqual(1);
      expect(out.recomputed).toBe(0);
      // And the durable state agrees with the report: the recompute did not
      // happen, and the report says so.
      const after = (await prisma.finding.findUnique({ where: { id: finding.id } }) as any).riskScore;
      expect(after).toBe(before);
    } finally {
      if (prevCache === undefined) delete process.env.EPSS_CACHE_PATH;
      else process.env.EPSS_CACHE_PATH = prevCache;
      await prisma.vulnerability.updateMany({ where: { cveId: { not: cve }, epssUpdatedAt: { gte: far } }, data: { epssUpdatedAt: null } }).catch(() => {});
      await prisma.finding.deleteMany({ where: { id: finding.id } }).catch(() => {});
      await prisma.device.deleteMany({ where: { id: dev.id } }).catch(() => {});
      await prisma.vulnerability.deleteMany({ where: { id: vuln.id } }).catch(() => {});
      try { fs.rmSync(cacheDir, { recursive: true, force: true }); } catch {}
    }
  }, 30000);
});
