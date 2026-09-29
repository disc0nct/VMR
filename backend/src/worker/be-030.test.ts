/**
 * BE-030, WORKER HALF: the 10-minute tick in `worker/msrc-refresh.ts`.
 *
 * The wave-1 fix gated the ROUTE. This file covers the other caller, which the
 * route gate does not reach: the tick `main.ts` arms through the worker
 * registry. The claim under test is not "the database was unavailable" - it is
 * "NOTHING ANYWHERE SAID SO", which is why the unit under test is
 * `msrcRefreshTick` (the caller) and not `refreshMsrcKbMap` (the callee). A
 * test of the callee alone would have stayed green with the caller reverted to
 * `try { await refreshMsrcKbMap(); } catch {}`, which is the whole defect.
 *
 * HOW THE UNAVAILABLE DATABASE IS PRODUCED: `process.env.DATABASE_URL` is unset
 * for the duration of the call, and the worker's own REAL `isDbAvailable()` -
 * imported statically from `lib/prisma.js`, with no spy and no `vi.mock` - reads
 * it and returns false. Nothing is stubbed on the path under test. (This is also
 * why the rules' warning about `vi.spyOn` not reaching a static ESM import does
 * not apply here: there is no spy to miss.)
 *
 * EVERY NEGATIVE CLAIM HAS ITS POSITIVE CONTROL IN THE SAME TEST:
 *   - "a down database is reported" is paired with "an UP database resolves the
 *     SAME all-zero stats object", because that ambiguity is precisely why the
 *     fix had to be a typed error and not a sentinel;
 *   - "the tick logs" is paired with a tick that logs a DIFFERENT, observable
 *     line (the recovery), so a spy that captured nothing cannot pass the
 *     `not.toContain` half;
 *   - "the streak grows" is paired with "the streak clears on recovery".
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';

// The SUG is stubbed so a REAL run cannot egress. The module under test still
// runs its own logic end to end; only Microsoft's API is answered locally.
vi.mock('../modules/intel/kb-lookup.js', () => ({ lookupKbsCached: vi.fn(async () => ({ cveId: 'CVE-2099-00001', kbs: [], source: 'none', articles: [] })) }));

import { prisma } from '../lib/prisma.js';
import { requireDb } from '../../tests/require-db.js';
import {
  refreshMsrcKbMap,
  msrcRefreshTick,
  msrcRefreshSkipState,
  __resetMsrcRefreshSkipState,
  MsrcRefreshUnavailableError,
} from './msrc-refresh.js';

/** Every console.warn the module emitted, in order. */
let warnings: string[] = [];
let warnSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  warnings = [];
  warnSpy = vi.spyOn(console, 'warn').mockImplementation((...a: unknown[]) => { warnings.push(a.map(String).join(' ')); });
  __resetMsrcRefreshSkipState();
});

afterAll(() => {
  warnSpy?.mockRestore();
});

/** Run `fn` with the database genuinely unreachable, then put it back. */
async function withDatabaseUnset<T>(fn: () => Promise<T>): Promise<T> {
  const saved = process.env.DATABASE_URL;
  // The provisioner publishes an ABSOLUTE url, so this is never a relative path.
  delete process.env.DATABASE_URL;
  try {
    return await fn();
  } finally {
    process.env.DATABASE_URL = saved;
  }
}

// One real CVE -> KB candidate, so the positive control does actual work.
const CANDIDATE = 'CVE-2099-44311';
let vulnId = '';
let vulnCveId = '';

async function seedCandidate(): Promise<void> {
  if (vulnId) return;
  const v: any = await prisma.vulnerability.create({ data: { cveId: CANDIDATE, cvss: 7.8 } as any });
  vulnId = v.id;
  vulnCveId = CANDIDATE;
  await prisma.patch.create({ data: { vulnerabilityId: v.id, os: 'windows', pkg: 'windows_7', fixedVersion: '*', source: 'nvd' } as any });
}

afterAll(async () => {
  await prisma.msrcClaim.deleteMany({ where: { cveId: vulnCveId } }).catch(() => {});
  await prisma.patch.deleteMany({ where: { vulnerabilityId: vulnId } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: vulnId } }).catch(() => {});
});

describe('BE-030 (worker half): refreshMsrcKbMap does not resolve a stats object it could not measure', () => {
  it('refuses with a TYPED, retryable error - and a live database resolves the SAME all-zero object, which is why a sentinel could never be the fix', async () => {
    await requireDb('be-030: a real run needs a real database');

    // ---------------------------------------------------------------------
    // POSITIVE CONTROL FIRST. This is the ambiguity, stated as a fact rather
    // than as prose: a genuine run over an empty candidate set resolves an
    // object whose every counter is zero. Any fix that reads "all zero" as
    // "failed" would break THIS answer, and any fix that returns a different
    // all-zero object for a failed run is indistinguishable from it.
    // ---------------------------------------------------------------------
    const live = await refreshMsrcKbMap({ limit: 1, only: ['be030-no-such-vulnerability-id'] });
    expect(live).toEqual({
      checked: 0, kbRows: 0, noneRows: 0, failed: 0, pending: 0, quarantined: 0, held: 0, backedOff: 0,
    });
    expect(live.pending, 'the positive control did not actually run against a live database').toBe(0);

    // THE DEFECT. Same call, database unreachable.
    const thrown = await withDatabaseUnset(async () => {
      try {
        await refreshMsrcKbMap({ limit: 1, only: ['be030-no-such-vulnerability-id'] });
        return null;
      } catch (e) {
        return e;
      }
    });
    expect(thrown, 'an unavailable database still resolved the all-zero stats object').not.toBeNull();
    expect(thrown).toBeInstanceOf(MsrcRefreshUnavailableError);
    expect((thrown as any).code).toBe('MSRC_REFRESH_DB_UNAVAILABLE');
    expect((thrown as any).retryable, 'a database outage is retryable and the next 10-minute tick tries again').toBe(true);
    // The two causes `isDbAvailable()` collapses are named apart, because they
    // are different operator actions.
    expect((thrown as any).databaseUrlPresent, 'this environment has no DATABASE_URL at all').toBe(false);
    expect(String((thrown as any).message)).toMatch(/did not run/i);

    // And it is back: the endpoint is not wedged by the refusal.
    const again = await refreshMsrcKbMap({ limit: 1, only: ['be030-no-such-vulnerability-id'] });
    expect(again.pending).toBe(0);
  }, 60_000);
});

describe('BE-030 (worker half): the TICK - the caller that used to discard the value', () => {
  it('reports the skipped run, counts the streak, and says so in the log - and logs a DIFFERENT line when the run happens', async () => {
    await requireDb('be-030: the recovery half needs a real database');

    // A real candidate, so the recovery tick does actual work rather than
    // returning a vacuous zero.
    await seedCandidate();

    // =====================================================================
    // NEGATIVE: two consecutive ticks with an unreachable database.
    // =====================================================================
    const first = await withDatabaseUnset(() => msrcRefreshTick());
    expect(first.ran, 'a tick with no database claimed to have run').toBe(false);
    expect(first.skipped).toBe('db-unavailable');
    // `stats` is NULL, not zeros. A caller reading counters off a skipped tick
    // is reading numbers that describe no run at all.
    expect(first.stats, 'a skipped tick handed back a stats object').toBeNull();
    expect(first.consecutiveSkips).toBe(1);

    const second = await withDatabaseUnset(() => msrcRefreshTick());
    expect(second.ran).toBe(false);
    expect(second.consecutiveSkips, 'the outage was not counted, so an hour of drip still reads as healthy').toBe(2);
    expect(msrcRefreshSkipState().consecutiveSkips).toBe(2);
    expect(msrcRefreshSkipState().lastRanAt, 'a skipped tick claimed to have run').toBeNull();

    // The log is the OPERATOR-FACING half of the fix, so it is asserted as text
    // an operator would search for, and the negative half below proves the
    // capture is live rather than an artefact of a spy that caught nothing.
    expect(warnings.length, 'two skipped ticks produced no log output at all').toBe(2);
    for (const w of warnings) {
      expect(w).toMatch(/did NOT happen/i);
      expect(w).toMatch(/CVE-to-KB/);
      expect(w, 'the line does not say WHY the run did not happen').toMatch(/database is unavailable/i);
      expect(w).toMatch(/#2 in a row|#1 in a row/);
    }
    expect(warnings[1], 'the second line did not report the growing streak').toMatch(/#2 in a row/);
    expect(warnings[1], 'the line does not say the run wrote nothing').toMatch(/no Patch row was written/i);

    // =====================================================================
    // POSITIVE CONTROL: the database comes back. Same spy, same tick.
    // =====================================================================
    const back = await msrcRefreshTick();
    expect(back.ran, `the run did not resume: ${JSON.stringify(back).slice(0, 300)}`).toBe(true);
    expect(back.skipped).toBeNull();
    expect(back.stats, 'a completed tick returned no stats').not.toBeNull();
    expect(back.stats!.checked + back.stats!.pending + back.stats!.quarantined + back.stats!.held + back.stats!.backedOff)
      .toBeGreaterThan(0);
    expect(back.consecutiveSkips, 'the streak did not clear on recovery').toBe(0);
    expect(msrcRefreshSkipState().lastRanAt).not.toBeNull();

    // The recovery line is a THIRD distinct string, which is what makes the two
    // `toMatch` assertions above a discrimination rather than a blank cheque: a
    // spy that captured nothing could not satisfy this one.
    const recovery = warnings.filter((w) => /is back after/.test(w));
    expect(recovery.length, `the outage never closed in the log: ${JSON.stringify(warnings).slice(0, 400)}`).toBe(1);
    expect(recovery[0]).toMatch(/after 2 skipped tick\(s\)/);
    expect(recovery[0]).toMatch(/wrote \d+ KB row\(s\)|checked \d+/);

    // NEGATIVE CONTROL on the capture: a run that changes nothing logs no
    // recovery line at all, so `recovery.length === 1` above is not "the spy
    // logs everything".
    const quiet = await msrcRefreshTick();
    expect(quiet.ran).toBe(true);
    expect(warnings.filter((w) => /is back after/.test(w)).length,
      'a recovery line was logged for a tick that skipped nothing').toBe(1);
  }, 120_000);

  it('a run that fails for a reason OTHER than the database is named differently, so the two outages are not conflated', async () => {
    await requireDb('be-030: distinguishing the two failure kinds');
    await seedCandidate();

    // The database is genuinely UP and reachable, and the run genuinely throws
    // part-way through - the star walk in `refreshMsrcKbMap` is not wrapped in a
    // try/catch, so a failing read propagates to the tick.
    //
    // The seam is a PROPERTY of the shared client object, not a module binding:
    // `prisma` is one object, `prisma.patch.findMany` is one method on it, and
    // production reads it through the same reference. (The rules' warning about
    // `vi.spyOn` missing a STATIC ESM IMPORT does not apply to a property of an
    // object both sides hold; it is exactly the case where the spy does reach.)
    const findMany = vi.spyOn(prisma.patch, 'findMany').mockRejectedValue(new Error('be030-sentinel: the read failed'));
    let out: Awaited<ReturnType<typeof msrcRefreshTick>>;
    let injectedCalls = 0;
    try {
      out = await msrcRefreshTick();
      // POSITIVE CONTROL: the injection really was reached, so the classification
      // below is the tick's and not a tick that simply always refuses.
      injectedCalls = findMany.mock.calls.length;
    } finally {
      findMany.mockRestore();
    }
    expect(injectedCalls, 'the injected read failure never reached the worker, so this case proves nothing').toBeGreaterThan(0);

    expect(out.ran).toBe(false);
    expect(out.skipped, 'a mid-run failure was reported as a database outage, which is a different operator action').toBe('run-failed');
    expect(out.stats, 'a failed run handed back stats').toBeNull();
    expect(out.consecutiveSkips).toBe(1);
    expect(String(out.logged), 'the line does not say the run failed').toMatch(/the run failed/i);
    // It must NOT read as the database outage, or an operator would go looking
    // at the database for a failure that was never the database's.
    expect(String(out.logged)).not.toMatch(/database is unavailable/i);

    // And the worker is not wedged by the failure: the next tick runs, on the
    // RESTORED client, and against the same row the failed run was reading.
    const healthy = await msrcRefreshTick();
    expect(healthy.ran, `a failed run left the worker broken: ${JSON.stringify(healthy).slice(0, 300)}`).toBe(true);
    expect(msrcRefreshSkipState().consecutiveSkips).toBe(0);
    expect(await prisma.patch.count({ where: { vulnerabilityId: vulnId } }), 'the restored client is still a double').toBeGreaterThan(0);
  }, 60_000);
});
