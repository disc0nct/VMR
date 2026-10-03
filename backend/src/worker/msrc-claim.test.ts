/**
 * P2 Task 20: the durable MSRC claim, the mapping identity, and the terminal
 * quarantine - proved behaviourally, against the real provisioned test
 * database.
 *
 * WHY THIS FILE IS A DATABASE TEST AND NOT A UNIT TEST. The three properties
 * this task exists to establish are all statements about what a SECOND writer
 * can do to the same row:
 *
 *   - two workers must not both run the external lookup for one CVE,
 *   - two workers must not both publish the same mapping row,
 *   - a worker that cannot ever look a CVE up must leave a durable, terminal
 *     record of that instead of vanishing.
 *
 * None of them is observable from a fake. An in-memory `rows` array has no
 * unique index, no lease column and no transaction, so a suite built on one
 * would pass while the defect was live - which is the shape of the vacuous test
 * this campaign has shipped a dozen of. Every case here drives the real
 * `refreshMsrcKbMap` / `claimMsrcRow` / `publishMsrcMapping` against the real
 * Prisma client, and the whole point of the first case is that it needs TWO of
 * them in flight at once.
 *
 * THE MEASURED DEFECTS these lock (2026-09-26, pre-fix, same fixtures):
 *   1. two concurrent workers, one CVE -> 2 SUG lookups and 2 identical Patch
 *      rows, because the duplicate guard was a findFirst-then-create and the
 *      database refused nothing;
 *   2. a CVE whose lookup always throws -> re-queried on every cycle for ever
 *      (4 cycles, 4 lookups, `pending` never clearing), with no attempt count,
 *      no backoff and no record anywhere;
 *   3. a CVE id the SUG parser rejects -> `continue`d in silence while still
 *      consuming a slot of the bounded run, so with limit 1 it took the whole
 *      budget and the valid CVE behind it got nothing.
 *
 * Every fixture is namespaced `cmt_t20_*` and deleted by TRACKED ID in afterAll.
 * No case asserts a table-wide count, and the seeded `cmt_testseed_*` rows are
 * never named, so a shared database cannot make one of these pass or fail.
 *
 * TIMEOUTS. Every case here does real database I/O in a loop (a paced SUG call
 * is 260 ms by design), so the bare 5 s default is not a budget, it is a
 * coincidence. Measured on this machine with `--reporter=verbose`: 786, 572,
 * 293, 23, 304, 302, 38, 867, 40, 15 and 1 ms. The declared budgets below are
 * 60 s (90 s for the one that runs four cycles) - roughly 30x the slowest
 * measurement - so a failure means the property broke, not that the box was
 * busy.
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';

// SUG is mocked: these cases lock the PERSISTENCE and CLAIMING contract, not
// Microsoft's API. The mock is per-file, and `vi.spyOn` does not reach a static
// ESM import, which is why the module itself is replaced.
vi.mock('../modules/intel/kb-lookup.js', () => ({ lookupKbsCached: vi.fn() }));

import { prisma } from '../lib/prisma.js';
import { lookupKbsCached } from '../modules/intel/kb-lookup.js';
import {
  claimMsrcRow,
  ensureMsrcClaim,
  msrcMappingKey,
  msrcQuarantineReason,
  parseMsrcCveId,
  publishMsrcMapping,
  refreshMsrcKbMap,
} from './msrc-refresh.js';
import { requireDb } from '../../tests/require-db.js';

const kbLookup = vi.mocked(lookupKbsCached);

/** Tracked so cleanup can delete exactly what this file created, by id. */
const madeVulnIds: string[] = [];
const madeCveIds: string[] = [];

/** Monotone, collision-free within a run, and inside the SUG id contract. */
let seq = 0;
function digits(): string {
  seq += 1;
  return String(Date.now()).slice(-5) + String(seq).padStart(2, '0');
}

/** A '*' windows patch is what makes a CVE a candidate for the worker at all. */
async function starVuln(cveId: string): Promise<{ id: string; cveId: string }> {
  const v: any = await prisma.vulnerability.create({ data: { cveId, cvss: 7.8 } as any });
  madeVulnIds.push(v.id);
  madeCveIds.push(cveId);
  await prisma.patch.create({ data: { vulnerabilityId: v.id, os: 'windows', pkg: 'windows_7', fixedVersion: '*', source: 'nvd' } as any });
  return { id: v.id, cveId };
}

const WIN7 = 'Windows 7 for x64-based Systems Service Pack 1';
const WIN10 = 'Windows 10 Version 22H2 for x64-based Systems';

/** One article, one family, one KB: the shape of a real single-KB answer. */
function sugAnswer(cveId: string, articles: Array<{ kb: string; product: string }>): any {
  return { cveId, kbs: articles.map((a) => a.kb), source: 'msrc', articles } as any;
}

const msrcRowsFor = (vulnerabilityId: string) =>
  prisma.patch.findMany({ where: { vulnerabilityId, source: 'msrc' } });
const claimFor = (cveId: string) => prisma.msrcClaim.findUnique({ where: { cveId } });
const lookupsOf = (cveId: string) => kbLookup.mock.calls.filter((c) => c[0] === cveId).length;

beforeEach(() => kbLookup.mockReset());

describe('P2 Task 20: one CVE, one external lookup, one mapping row', () => {
  // Measured pre-fix: 2 lookups, 2 identical rows. The first `expect` is the
  // positive control - a run in which the lookup never happened at all would
  // otherwise satisfy "exactly one row" by doing nothing.
  it('two concurrent workers publish one mapping row and run the lookup once', async () => {
    await requireDb('msrc-claim: concurrent workers');
    const v = await starVuln(`CVE-2099-${digits()}`);
    // A REAL overlap window, not a microtask race. The first worker is held
    // inside the SUG call for 250 ms - comfortably longer than the other worker
    // needs to reach its own claim - so the two genuinely contend for one claim
    // while one of them holds a LIVE lease. (Without the hold the first worker
    // finishes and releases the claim before the second reaches it, and the
    // case would measure nothing.)
    let calls = 0;
    kbLookup.mockImplementation(async (cve: string) => {
      calls += 1;
      if (calls === 1) await new Promise((r) => setTimeout(r, 250));
      return sugAnswer(cve, [{ kb: '4500327', product: WIN7 }]);
    });

    const [a, b] = await Promise.all([
      refreshMsrcKbMap({ limit: 10, only: [v.id] }),
      refreshMsrcKbMap({ limit: 10, only: [v.id] }),
    ]);

    expect(lookupsOf(v.cveId), 'neither worker reached the SUG, so the assertions below are vacuous').toBeGreaterThan(0);
    expect(lookupsOf(v.cveId), 'both workers ran the external lookup for one CVE').toBe(1);
    // Exactly one of the two took the claim, and the other said so rather than
    // skipping the CVE for no stated reason.
    expect([a.checked, b.checked].sort()).toEqual([0, 1]);
    expect(a.held + b.held).toBe(1);
    expect(await msrcRowsFor(v.id), 'the same mapping row was published twice').toHaveLength(1);
    // One claim for one CVE: the natural key is cveId, so a second row is not
    // possible and "one lookup per claim" is a property of the schema.
    expect(await prisma.msrcClaim.count({ where: { cveId: v.cveId } })).toBe(1);
  }, 60_000);

  // The belt to the claim's braces. Reproduces a lease that expires UNDER a
  // slow lookup: while worker A is inside the SUG call, its claim is put back in
  // a claimable state and worker B takes it and finishes the job. A then
  // publishes the SAME derivation, and the database - not a pre-read - is what
  // has to refuse it. Measured pre-fix: 2 rows.
  it('a lease that expires under a slow lookup cannot publish the same mapping twice', async () => {
    await requireDb('msrc-claim: expired lease mid-lookup');
    const v = await starVuln(`CVE-2099-${digits()}`);
    let calls = 0;
    kbLookup.mockImplementation(async (cve: string) => {
      calls += 1;
      if (calls === 1) {
        // Owner A is mid-lookup and its lease is declared dead.
        await prisma.msrcClaim.update({ where: { cveId: cve }, data: { state: 'pending', owner: null, leaseExpiresAt: null } });
        await refreshMsrcKbMap({ limit: 10, only: [v.id] });
      }
      return sugAnswer(cve, [{ kb: '4500327', product: WIN7 }]);
    });

    await refreshMsrcKbMap({ limit: 10, only: [v.id] });

    expect(calls, 'the takeover never happened, so the second publication is untested').toBe(2);
    expect(await msrcRowsFor(v.id), 'a republished mapping became a second row').toHaveLength(1);
  }, 60_000);

  it('a repeat cycle neither grows the claim table nor re-queries MSRC', async () => {
    await requireDb('msrc-claim: repeat cycle');
    const v = await starVuln(`CVE-2099-${digits()}`);
    kbLookup.mockImplementation(async (cve: string) => sugAnswer(cve, [{ kb: '4500327', product: WIN7 }]));

    for (let cycle = 0; cycle < 4; cycle++) await refreshMsrcKbMap({ limit: 10, only: [v.id] });

    expect(lookupsOf(v.cveId), 'a healthy CVE was re-queried after its mapping existed').toBe(1);
    expect(await msrcRowsFor(v.id)).toHaveLength(1);
    // The claim table must not grow either: one CVE, one row, whatever the cycle
    // count. This is the "the table that grows" half of the property.
    expect(await prisma.msrcClaim.count({ where: { cveId: v.cveId } })).toBe(1);
    const claim = await claimFor(v.cveId);
    expect(claim?.state).toBe('checked');
    // And the claim explains itself: the mapping it published is on the row.
    expect(String(claim?.mappingsJson ?? '')).toContain('KB4500327');
  }, 60_000);
});

describe('P2 Task 20: the lease', () => {
  it('refuses a live lease and takes over an expired one, and the winner is the owner', async () => {
    await requireDb('msrc-claim: lease predicate');
    const v = await starVuln(`CVE-2099-${digits()}`);
    const ref = { cveId: v.cveId, vulnerabilityId: v.id };
    const now = Date.parse('2026-09-25T00:00:00.000Z');

    await ensureMsrcClaim(ref, now);
    // Positive control: the first owner really does get the claim.
    const first = await claimMsrcRow(ref, 'owner-a', now, 1_000);
    expect(first.acquired).toBe(true);
    expect(first.claim?.owner).toBe('owner-a');

    // A live lease is not stealable, and the refusal names the holder.
    const contested = await claimMsrcRow(ref, 'owner-b', now + 500, 1_000);
    expect(contested.acquired, 'a live lease was taken from its owner').toBe(false);
    expect((await claimFor(v.cveId))?.owner).toBe('owner-a');

    // One millisecond past the lease it is reclaimable, and the state follows
    // the new owner - this is the recovery path for an owner that died.
    const second = await claimMsrcRow(ref, 'owner-b', now + 1_001, 1_000);
    expect(second.acquired).toBe(true);
    expect((await claimFor(v.cveId))?.owner).toBe('owner-b');
  }, 60_000);

  it('a live lease makes the worker skip the CVE and a dead one lets it proceed', async () => {
    await requireDb('msrc-claim: worker honours the lease');
    const v = await starVuln(`CVE-2099-${digits()}`);
    kbLookup.mockImplementation(async (cve: string) => sugAnswer(cve, [{ kb: '4500327', product: WIN7 }]));

    // Another process is mid-lookup, and says so with a lease.
    await ensureMsrcClaim({ cveId: v.cveId, vulnerabilityId: v.id }, Date.now());
    await claimMsrcRow({ cveId: v.cveId, vulnerabilityId: v.id }, 'other-process', Date.now(), 120_000);

    const held = await refreshMsrcKbMap({ limit: 10, only: [v.id] });
    // Positive control: the candidate WAS considered - it is in `pending` and
    // was skipped for the lease reason, not overlooked.
    expect(held.pending).toBe(1);
    expect(held.held).toBe(1);
    expect(held.checked).toBe(0);
    expect(lookupsOf(v.cveId)).toBe(0);
    expect(await msrcRowsFor(v.id)).toHaveLength(0);

    // The owner stops renewing: its lease is now in the past.
    await prisma.msrcClaim.update({ where: { cveId: v.cveId }, data: { leaseExpiresAt: new Date(Date.now() - 1) } });
    const taken = await refreshMsrcKbMap({ limit: 10, only: [v.id] });
    expect(taken.checked).toBe(1);
    expect(lookupsOf(v.cveId)).toBe(1);
    expect(await msrcRowsFor(v.id)).toHaveLength(1);
  }, 60_000);
});

describe('P2 Task 20: a CVE that can never be looked up is quarantined, not skipped', () => {
  it('quarantines a malformed id terminally and still processes the valid row at limit one', async () => {
    await requireDb('msrc-claim: quarantine');
    // Created FIRST so it sorts first in the keyset walk: at limit 1 the
    // pre-fix worker spent the whole budget on it and the valid CVE behind it
    // got nothing. Asserted below so this case cannot pass for the wrong
    // reason if the ordering assumption ever stops holding.
    const bad = await starVuln(`NOT-A-CVE-${digits()}`);
    const good = await starVuln(`CVE-2099-${digits()}`);
    expect(bad.id < good.id, 'the malformed row no longer sorts first, so this case no longer tests the budget').toBe(true);
    kbLookup.mockImplementation(async (cve: string) => sugAnswer(cve, [{ kb: '4500327', product: WIN7 }]));

    const run = await refreshMsrcKbMap({ limit: 1, only: [bad.id, good.id] });

    // The malformed id is a terminal, persisted, FINDABLE decision...
    expect(run.quarantined).toBe(1);
    // ...and it cost the run nothing, so the valid row behind it was served.
    expect(run.checked, 'one malformed row consumed the whole limit-1 budget').toBe(1);
    expect(await msrcRowsFor(good.id)).toHaveLength(1);
    expect(lookupsOf(good.cveId)).toBe(1);
    expect(lookupsOf(bad.cveId), 'a rejected id was still sent to the SUG').toBe(0);

    const claim = await claimFor(bad.cveId);
    expect(claim?.state).toBe('quarantined');
    // The reason is persisted, so "which CVEs did the worker give up on, and
    // why" is a query and not an inference from missing Patch rows.
    expect(claim?.reason).toContain('MALFORMED_CVE_ID');
    expect(claim?.reason).toContain(bad.cveId);
  }, 60_000);

  it('never re-attempts a quarantined CVE, and a second run says so', async () => {
    await requireDb('msrc-claim: quarantine is terminal');
    const bad = await starVuln(`NOT-A-CVE-${digits()}`);
    kbLookup.mockImplementation(async (cve: string) => sugAnswer(cve, [{ kb: '4500327', product: WIN7 }]));

    await refreshMsrcKbMap({ limit: 10, only: [bad.id] });
    const second = await refreshMsrcKbMap({ limit: 10, only: [bad.id] });

    // Still pending, because the star patch is still there and the mapping
    // still does not exist - the claim is what stops the work, not the shape of
    // the candidate list.
    expect(second.pending).toBe(1);
    expect(second.checked).toBe(0);
    expect(second.quarantined, 'a terminal quarantine was re-derived').toBe(1);
    expect(lookupsOf(bad.cveId)).toBe(0);
    expect((await claimFor(bad.cveId))?.state).toBe('quarantined');
  }, 60_000);
});

describe('P2 Task 20: a poison row backs off and counts its attempts', () => {
  // The failure is injected at the MAPPING WRITE, not at the SUG mock, and that
  // is deliberate twice over.
  //
  // First: it is the same `catch` block. Anything thrown between taking the
  // claim and completing it - a refused lookup, a failed publication - lands in
  // the same `out.failed++; await failMsrcClaim(...)` arm, so this proves the
  // routing without depending on which producer threw.
  //
  // Second, and not a convenience: vitest 4.1.11 reports an error thrown by a
  // `vi.mock` module function as a TEST ERROR even when the production code
  // catches it. Verified here - a mock whose implementation rejects, awaited
  // and caught inside the worker, still failed the test, and a process-level
  // `unhandledRejection` listener recorded ZERO events, so the worker leaks
  // nothing and the report is a harness behaviour. `vi.spyOn` on the prisma
  // delegate (which the worker reaches as a property at call time, unlike the
  // static ESM import a spy cannot reach) is the repo-idiomatic mechanism that
  // does not have it - see src/modules/async-handler.test.ts.
  //
  // And it proves one more thing a rejecting SUG mock could not: a write that
  // fails is reported as a FAILURE, never as a duplicate. A refused insert and
  // a lost insert look identical to a caller that only catches, and conflating
  // them is a dedup that silently drops a row it should have kept.
  it('a failed publication is counted, backed off, and not retried until the backoff elapses', async () => {
    await requireDb('msrc-claim: poison backoff');
    const v = await starVuln(`CVE-2099-${digits()}`);
    kbLookup.mockImplementation(async (cve: string) => sugAnswer(cve, [{ kb: '4500327', product: WIN7 }]));
    // The write refuses, and leaves nothing behind - so it is a failure, not a
    // duplicate.
    const create = vi.spyOn(prisma.patch, 'create').mockRejectedValueOnce(new Error('SQLITE_BUSY: database is locked'));

    try {
      const first = await refreshMsrcKbMap({ limit: 10, only: [v.id] });
      expect(first.checked).toBe(1);
      expect(first.failed, 'a refused mapping write was reported as a duplicate, not a failure').toBe(1);
      expect(first.kbRows).toBe(0);
      expect(lookupsOf(v.cveId)).toBe(1);

      const claim = await claimFor(v.cveId);
      // Positive control: the failure is VISIBLE. A claim row that did not exist
      // would make "no second lookup" vacuous.
      expect(claim, 'the failed attempt left no durable record at all').toBeTruthy();
      expect(claim?.attempts).toBe(1);
      expect(claim?.reason).toContain('msrc mapping write failed');
      expect(claim?.nextAttemptAt, 'a poison row was given no backoff at all').toBeTruthy();
      expect(claim?.nextAttemptAt!.getTime()).toBeGreaterThan(Date.now());

      // The next cycle must NOT re-query: measured pre-fix this was 4 cycles, 4
      // lookups, `pending` never clearing, for ever.
      const second = await refreshMsrcKbMap({ limit: 10, only: [v.id] });
      expect(second.checked).toBe(0);
      expect(second.backedOff).toBe(1);
      expect(lookupsOf(v.cveId), 'a backed-off poison row was re-queried immediately').toBe(1);
      expect(create).toHaveBeenCalledTimes(1);
      expect((await claimFor(v.cveId))?.attempts).toBe(1);
    } finally {
      create.mockRestore();
    }

    // Once the backoff has elapsed it is retried, and a SECOND consecutive
    // failure both counts again and waits LONGER - so a permanently broken CVE
    // stops costing egress instead of costing one lookup per cycle for ever.
    await prisma.msrcClaim.update({ where: { cveId: v.cveId }, data: { nextAttemptAt: null } });
    const secondFailure = vi.spyOn(prisma.patch, 'create').mockRejectedValueOnce(new Error('SQLITE_BUSY: database is locked'));
    let secondWait = 0;
    try {
      const third = await refreshMsrcKbMap({ limit: 10, only: [v.id] });
      expect(third.checked).toBe(1);
      expect(third.failed).toBe(1);
      expect(lookupsOf(v.cveId)).toBe(2);
      const after = await claimFor(v.cveId);
      expect(after?.attempts).toBe(2);
      secondWait = after!.nextAttemptAt!.getTime() - Date.now();
    } finally {
      secondFailure.mockRestore();
    }
    // 2^1 * the 60s base, with slack for the clock and the run itself - twice
    // the wait the first failure scheduled, which the first block asserted as
    // "> now" only. Assert the growth explicitly so a backoff that stopped
    // doubling cannot pass.
    expect(secondWait).toBeGreaterThan(90_000);
    expect(secondWait).toBeLessThan(200_000);

    // And a CVE that recovers is published and its claim is terminal: the
    // attempt count is KEPT (it is a failure count, not a try count) and the
    // backoff is cleared.
    await prisma.msrcClaim.update({ where: { cveId: v.cveId }, data: { nextAttemptAt: null } });
    const fourth = await refreshMsrcKbMap({ limit: 10, only: [v.id] });
    expect(fourth.checked).toBe(1);
    expect(fourth.kbRows, 'the retry after the backoff did not publish the mapping').toBe(1);
    expect(await msrcRowsFor(v.id)).toHaveLength(1);
    const recovered = await claimFor(v.cveId);
    expect(recovered?.state).toBe('checked');
    expect(recovered?.attempts).toBe(2);
    expect(recovered?.nextAttemptAt).toBeNull();
  }, 90_000);
});

describe('P2 Task 20: what makes two mapping rows the same row', () => {
  // The natural key is `msrcMappingKey` = vulnerability | source | pkg |
  // fixedVersion. This case is the WIDTH of that key, and it is written as
  // accept/reject pairs on purpose: a key that refuses everything would satisfy
  // "no duplicates" and lose every mapping, so the four acceptances below are
  // the positive control that the refusals mean something.
  it('accepts every distinct mapping and refuses only the exact repeat', async () => {
    await requireDb('msrc-claim: mapping identity width');
    const a = await starVuln(`CVE-2099-${digits()}`);
    const b = await starVuln(`CVE-2099-${digits()}`);

    // The refusal: the identical mapping, twice.
    expect(await publishMsrcMapping({ vulnerabilityId: a.id, source: 'msrc', pkg: 'windows_7', fixedVersion: 'KB4500327' })).toBe('inserted');
    expect(await publishMsrcMapping({ vulnerabilityId: a.id, source: 'msrc', pkg: 'windows_7', fixedVersion: 'KB4500327' })).toBe('duplicate');

    // Same CVE, same KB, DIFFERENT family: two facts, both kept. Dropping `pkg`
    // from the key would silently lose the second.
    expect(await publishMsrcMapping({ vulnerabilityId: a.id, source: 'msrc', pkg: 'windows_10_22h2', fixedVersion: 'KB4500327' })).toBe('inserted');
    // Same CVE, same family, DIFFERENT KB: one family's fix is a SET of KBs.
    // Dropping `fixedVersion` would silently keep only the first.
    expect(await publishMsrcMapping({ vulnerabilityId: a.id, source: 'msrc', pkg: 'windows_7', fixedVersion: 'KB4500328' })).toBe('inserted');
    // DIFFERENT CVE, same family, same KB: routinely true, and the case a key
    // of (source, pkg, fixedVersion) alone would REFUSE - losing a real mapping
    // while looking exactly like a duplicate.
    expect(await publishMsrcMapping({ vulnerabilityId: b.id, source: 'msrc', pkg: 'windows_7', fixedVersion: 'KB4500327' })).toBe('inserted');
    // The negative-cache marker is a different fact about the same CVE.
    expect(await publishMsrcMapping({ vulnerabilityId: a.id, source: 'msrc-none', pkg: '-', fixedVersion: 'none' })).toBe('inserted');

    expect(await msrcRowsFor(a.id)).toHaveLength(3);
    expect(await msrcRowsFor(b.id)).toHaveLength(1);
    // The negative marker is a fourth, different row for the same CVE.
    expect(await prisma.patch.count({ where: { vulnerabilityId: a.id, source: 'msrc-none' } })).toBe(1);
    // Every published row carries the identity it was deduplicated by, so the
    // guarantee is auditable from the data and not only from the worker.
    const keys = (await prisma.patch.findMany({ where: { vulnerabilityId: { in: [a.id, b.id] }, source: { in: ['msrc', 'msrc-none'] } } })).map((r) => r.msrcMappingKey);
    expect(keys.filter(Boolean)).toHaveLength(5);
    expect(new Set(keys.filter(Boolean)).size).toBe(5);
    expect(keys.every((k) => k === null || k.includes('|'))).toBe(true);
    // And the key is literally the derivation under test.
    expect(msrcMappingKey(a.id, 'msrc', 'windows_7', 'KB4500327')).toBe(`${a.id}|msrc|windows_7|KB4500327`);
  }, 60_000);

  it('leaves rows written by other producers unconstrained', async () => {
    await requireDb('msrc-claim: other producers are untouched');
    const v = await starVuln(`CVE-2099-${digits()}`);
    // Two identical nvd rows: the msrc identity must NOT reach them, because
    // NULLs are distinct in a unique index on both providers. If the key were
    // mandatory this write - the shape every other producer uses - would break.
    const row = { vulnerabilityId: v.id, os: 'linux', pkg: 'openssl', fixedVersion: '1.1.1n', source: 'nvd' } as any;
    await prisma.patch.create({ data: row });
    await prisma.patch.create({ data: row });
    const nvd = await prisma.patch.findMany({ where: { vulnerabilityId: v.id, source: 'nvd', pkg: 'openssl' } });
    expect(nvd).toHaveLength(2);
    expect(nvd.every((r) => r.msrcMappingKey === null)).toBe(true);
  }, 60_000);
});

describe('P2 Task 20: the SUG id contract is one derivation', () => {
  it('accepts only what the SUG accepts, and names every rejection', () => {
    // Accepted: the contract, unchanged from Round 6.
    expect(parseMsrcCveId('CVE-2099-12345')).toBe('CVE-2099-12345');
    expect(parseMsrcCveId('  CVE-2014-1234  ')).toBe('CVE-2014-1234');
    // Rejected, each with a reason an operator can act on. The 8-digit case is
    // the one this task found by measurement: the guard rejected it and the
    // rejection used to leave no trace at all.
    for (const bad of ['CVE-2099-12345678', 'NOT-A-CVE-1', 'CVE-99-1234', 'CVE-2099-123', '', '   ', null, undefined, 42]) {
      expect(parseMsrcCveId(bad as any), `${String(bad)} was accepted`).toBeNull();
    }
    expect(msrcQuarantineReason('NOT-A-CVE-1')).toBe('MALFORMED_CVE_ID:NOT-A-CVE-1');
    expect(msrcQuarantineReason('')).toBe('NO_CVE_ID');
    expect(msrcQuarantineReason(null)).toBe('NO_CVE_ID');
  });
});

afterAll(async () => {
  // By TRACKED ID only. The seeded cmt_testseed_* rows are never named, and no
  // case above asserts a table-wide count.
  await prisma.msrcClaim.deleteMany({ where: { cveId: { in: madeCveIds } } }).catch(() => {});
  await prisma.patch.deleteMany({ where: { vulnerabilityId: { in: madeVulnIds } } }).catch(() => {});
  await prisma.vulnerability.deleteMany({ where: { id: { in: madeVulnIds } } }).catch(() => {});
});
