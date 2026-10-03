/**
 * WORKER SOURCE-GREP LOCKS — a STATIC suite, and deliberately NOT behavioural
 * coverage.
 *
 * WHAT THIS FILE IS. Six assertions that read a worker's TypeScript as TEXT and
 * assert a substring is present or absent. It exists so that the grep-shaped
 * locks the hardening campaign inherited are VISIBLE and LABELLED in one place,
 * with their disposition written down, instead of being counted as evidence
 * because they happen to be green.
 *
 * WHAT THIS FILE IS NOT. It is not coverage of anything. A test in here passes
 * when a substring is present, so it CANNOT DETECT A BEHAVIOUR THAT CHANGED
 * WHILE THE SUBSTRING SURVIVED. It cannot count rows, cannot run a sweep, cannot
 * observe a query, and cannot fail because the code stopped doing the thing the
 * test's name promises. Two of the six are worse than that: the substring they
 * match lives in a COMMENT that says the opposite of what the test name claims.
 *
 * THE BEHAVIOURAL TWIN — where one exists, THAT is the file that matters, and
 * this file is at best a mechanism echo of it. Named per test below. Do not read
 * a green run of this file as "the worker behaviour is covered"; read the twin.
 *
 *
 * CONCRETE EXAMPLE, FROM THIS FILE, OF WHY A GREP CANNOT SEE BEHAVIOUR
 * --------------------------------------------------------------------
 * `fix23 backlog includes triaged` asserts, in full:
 *
 *     expect(src('../worker/auto-dispatch.ts')).toMatch(/'triaged'/)
 *
 * The string `'triaged'` occurs TWICE in that file. ONCE it is prose in
 * the comment at `auto-dispatch.ts:259` — "// 'triaged' included deliberately
 * (analyst-triaged = still actionable by ...)". ONCE more — at
 * `auto-dispatch.ts:265` — it is the only line that EXECUTES:
 *
 *     status: { in: ['open', 'triaged'] },
 *
 * So the assertion is held up by a comment and by one code line, and the comment
 * alone is enough. Delete `'triaged'` from line 265 and the auto-dispatch backlog
 * sweep stops selecting analyst-triaged findings — precisely the defect the test
 * exists to prevent — and it is a type-legal one-line edit: `tsc -p
 * tsconfig.check.json --noEmit` still exits 0. The test is still GREEN, because
 * the comment at line 259 alone satisfies `/'triaged'/`.
 *
 * DEMONSTRATED, NOT ASSUMED. That edit was made for real, and with it in place:
 *   tsc -p tsconfig.check.json --noEmit .............. exit 0
 *   hardening-workers.static.test.ts ................. 6/6 PASS (fix23 included)
 *   worker/auto-dispatch.test.ts ..................... 7/7 PASS
 *   lib/policy-scope.test.ts ......................... 5/5 PASS
 * The production file was then restored and verified byte-exact against
 * `git rev-parse HEAD:backend/src/worker/auto-dispatch.ts`
 * (4660f18411dfe27932eed7120d83d47141dbd7ab) and against its pre-edit file
 * sha256. So: the grep cannot see this, and NO other backend suite can either.
 * fix23 is the weakest lock in this file and the hole is live.
 *
 * The same failure mode, structural this time: `fix16/17/27/28 pagination`
 * asserts `toMatch(/skip/)` against scan-scheduler, epss-refresh and
 * msrc-refresh. All three use KEYSET pagination (`id: { gt: lastId }`,
 * `vulnerabilityId: { gt: last }`) which has NO `skip` option by design. The only
 * `skip` in each of those three files is inside a comment that says there is no
 * skip/take — `scan-scheduler.ts:129`, `epss-refresh.ts:517`,
 * `msrc-refresh.ts:465` ("no skip/take offsets for concurrent inserts to
 * shift"). The assertion is satisfied by prose asserting its own negation.
 *
 * PER AGENTS.md, the repo's own rule is "Never assert on source text" and the
 * fix32 note in `hardening-campaign.test.ts` records a grep in this family being
 * proven unable to fail (`/Promise\.all/` satisfied by `Promise.allSettled`;
 * `/INGEST_CONCURRENCY/` first matching a comment). These six are the worker
 * residue of that same class. They are moved HERE, not deleted, so the record
 * survives and the dispositions below are reviewable — the deletions those
 * dispositions recommend are the controller's call, not this lane's.
 *
 * MOVE MAP (what the controller removes from hardening-campaign.test.ts):
 *   fix15                     -> here
 *   fix16/17/27/28            -> here
 *   fix23                     -> here
 *   fix26                     -> here
 *   fix31 (grep test ONLY)    -> here
 *   fix12/13                  -> here
 *   fix2 `source calls isTokenRevoked in MFA paths`  -> STAYS. It reads
 *       ../modules/auth/routes.ts, an auth module, not a worker. Another lane
 *       owns it; it was not duplicated here.
 *   fix31's SECOND test ("prunes old non-latest audits ...") is BEHAVIOURAL and
 *       STAYS in hardening-campaign.test.ts. It must not follow the grep here.
 *       It is also already duplicated in worker/posture-sweep.test.ts.
 *
 * This suite touches no database, so it cannot skip and cannot move the
 * silent-skip ratchet in backend/tests/silent-skip.test.ts.
 */
import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

// Local copy on purpose: hardening-campaign.test.ts is being edited by parallel
// lanes, so nothing is imported from it. This is the same two-line helper it
// declares locally.
function src(rel: string): string {
  return fs.readFileSync(path.resolve(__dirname, rel), 'utf8');
}

// 15. task-timeouts 24h window
//
// DISPOSITION: BEHAVIOURAL TWIN EXISTS.
//   src/worker/task-timeouts.test.ts, describe('task-timeouts 24h retry window
//   (fix15)'), it('ancient terminal history does NOT park retries (windowed
//   count)') and it('recent terminal history DOES park at the cap (no extra
//   retries)').
//   The twin creates 3 real terminal tasks aged 48h (outside the window) plus
//   one dispatched 2h old, runs the real sweepTimedOutTasks(), and asserts a
//   scheduled retry row exists; the second case does the mirror image with
//   MAX_AUTO_RETRIES tasks aged 1h and asserts the retry is PARKED. Both bite on
//   the `updatedAt: { gte: since }` decision the grep below is echoing.
//   These two greps are therefore REDUNDANT. They are load-bearing in exactly
//   one direction: a wholesale deletion of the windowed count fails the twin
//   too, so nothing is lost by dropping them — but nothing is protected by
//   keeping them either, and they will break on a harmless rename of `since`.
describe('fix15 task-timeouts 24h window', () => {
  it('terminalPrior count is windowed by updatedAt gte', () => {
    const t = src('../worker/task-timeouts.ts');
    expect(t).toMatch(/terminalPrior/);
    expect(t).toMatch(/updatedAt:\s*\{\s*gte:\s*since/);
  });
});

// 16/17/27/28 pagination markers
//
// DISPOSITION: MIXED — split verdict, one test, because the four assertions are
// not the same quality and collapsing them would hide the difference.
//
//   (1) slaChecker `take: 500` — BEHAVIOURAL TWIN EXISTS.
//       src/worker/slaChecker.test.ts, it('surfaces all 501 overdue findings
//       (no 500-row tail loss)'). It writes 501 overdue findings and asserts
//       the real checkOverdue() surfaces every one, which is the actual
//       "no unbounded take" claim. This is the one that matters.
//
//   (2)(3)(4) scan-scheduler / epss-refresh / msrc-refresh `toMatch(/skip/)` —
//       NOTHING TO PIN. Delete these three assertions. Reason, with evidence:
//       all three workers page by KEYSET (`id: { gt: lastId }` at
//       scan-scheduler.ts:136, `id: { gt: lastId }` at epss-refresh.ts:522,
//       `vulnerabilityId: { gt: last }` at msrc-refresh.ts:471), which by
//       construction passes no `skip` option to Prisma. The regex therefore
//       matches nothing executable. What it DOES match, in each file, is a
//       comment saying there is no skip/take — scan-scheduler.ts:129,
//       epss-refresh.ts:517, msrc-refresh.ts:465 — plus the unrelated
//       `skippedInflight` counter (scan-scheduler.ts:92,151,163,216,225) and
//       `skipped?: 'disabled'` (epss-refresh.ts:198,414). So the assertion is
//       satisfied by prose asserting its own negation, and it would be equally
//       satisfied by the word "skipped" appearing anywhere. It cannot fail.
//
//       NO behavioural twin exists for the two real keyset walks, and one is
//       POSSIBLE for each: for scan-scheduler, create 501 in-scope devices,
//       run scheduleScansByPolicy() and assert all 501 got a scan (its four
//       existing tests use 1-2 devices and cannot see a 500-row page
//       boundary); for epss-refresh, create >500 findings sharing one changed
//       CVE and assert `summary.recomputed` counts every one — nothing in
//       epss-refresh.test.ts so much as mentions `recomputed`, so that
//       recompute walk is currently uncovered end to end. msrc-refresh's
//       2000-row star-Patch walk has no twin either; `msrc-claim.test.ts`
//       exercises claim/lease/quarantine semantics, not page coverage.
//
//   The `take: 500` grep on slaChecker is a mechanism echo of its twin and is
//   kept only because it is also true; drop it and the twin still bites.
describe('fix16/17/27/28 pagination', () => {
  it('workers page (no unbounded take)', () => {
    expect(src('../worker/slaChecker.ts')).toMatch(/take:\s*500/);
    expect(src('../worker/scan-scheduler.ts')).toMatch(/skip/);
    expect(src('../worker/epss-refresh.ts')).toMatch(/skip/);
    expect(src('../worker/msrc-refresh.ts')).toMatch(/skip/);
  });
});

// 23. backlog includes triaged
//
// DISPOSITION: NO TWIN. Say it plainly: nothing in the backend suite asserts
// that the auto-dispatch sweep selects triaged findings. `auto-dispatch.test.ts`
// (7 tests) never writes the word `triaged`; the backlog keyset-cursor tests
// there are about ordering, not eligibility; `maybeAutoRemediate` coverage in
// `lib/policy-scope.test.ts` exercises the inventory trigger, which is a
// different call site from this sweep's `whereBase`.
//
//   A twin is POSSIBLE and is CHEAP — this is not an "expensive I/O in a loop"
//   case. `auto-dispatch.test.ts` already has a device + finding + auto_remediate
//   policy fixture harness; a case that creates one TRIAGED high-risk finding on
//   an enabled-policy tenant, runs one sweep tick, and asserts a remediation task
//   is created would fail on this exact regression in well under a second.
//
//   Until that test exists, this grep is the ONLY thing standing between the
//   code and a silent "analyst-triaged findings are never auto-dispatched"
//   regression — and as the header shows, it is satisfied by ONE COMMENT
//   (auto-dispatch.ts:259) even with the code line emptied, so it does not
//   actually stand between anything. Net: NO TWIN, and the grep is not an
//   adequate stand-in. This is the weakest lock in the file, and the
//   demonstration in the header shows the hole is live.
describe('fix23 backlog includes triaged', () => {
  it("sweep whereBase covers open+triaged", () => {
    expect(src('../worker/auto-dispatch.ts')).toMatch(/'triaged'/);
  });
});

// 26. watchdog: NO equals:null arms (Prisma rejects equals:null on NOT NULL
// columns at validation time — the throw was swallowed by the sweep catch-all
// and silently disabled stuck/silent detection).
//
// DISPOSITION: BEHAVIOURAL TWIN EXISTS — and it is strong.
//   src/worker/scan-watchdog.test.ts, it('aged requested scan is failed; silent
//   host alerts'). It creates a real Scan aged 2x SCAN_BUDGET_MS and an Agent
//   row heartbeated 2x OFFLINE_ALERT_AFTER_MS, runs the real sweepScanWatchdog(),
//   and asserts out.scansFailed >= 1, that the scan's status became 'failed',
//   and out.offlineAlerts >= 1. An `equals: null` arm is rejected by Prisma at
//   query-validation time, the catch-all swallows the throw, scansFailed stays 0
//   — so the twin fails on exactly the defect the grep was added for.
//   FOLLOW-UP FOR THE CONTROLLER (not this lane's file to edit): that same test
//   file ALSO carries a one-line duplicate of the `not.toMatch(/equals: null/)`
//   grep at scan-watchdog.test.ts:20-23, and its header comment at line 12-13
//   says "grep-pinned in lib/hardening-campaign.test.ts". Once the block moves
//   here, that comment dangles and the duplicate should be dropped.
//   The two POSITIVE greps below (the plain age-based `lt` filters) have no
//   direct twin of their own — the twin only proves the sweep ALERTED, not that
//   it alerted on those two specific columns. Keep them for that narrow reason.
describe('fix26 watchdog null handling', () => {
  it('no equals:null arms on NOT NULL columns (would void the sweep)', () => {
    const t = src('../worker/scan-watchdog.ts');
    expect(t).not.toMatch(/equals:\s*null/);
    expect(t).toMatch(/startedAt: \{ lt: cutoff \}/);
    expect(t).toMatch(/lastHeartbeat: \{ lt: silentAfter \}/);
  });
});

// 31. posture-sweep exact latest-per-device (grouped max).
//
// DISPOSITION: BEHAVIOURAL TWIN EXISTS, WITH A STATED LIMIT ON WHAT IT PINS.
//   src/worker/posture-sweep.test.ts, it('deletes old non-latest audits, keeps
//   recent latest and old sole-latest'). It creates 3 audits for one device
//   (100d, 95d, 0d) and one sole audit for a second device at 100d, runs the
//   real sweepPostureRetention(), and asserts exactly which four rows survive.
//   The same scenario is also still present, behaviourally, as the second test in
//   `fix31 posture-sweep batch` in hardening-campaign.test.ts — do not move that
//   one into this file.
//
//   THE LIMIT, stated rather than glossed: the twin pins WHICH ROWS SURVIVE, not
//   the MECHANISM. A reversion to a per-device `latestByDevice` fallback would
//   pass it identically — it would merely be slower (one query per device
//   instead of one grouped max). So `expect(t).not.toMatch(/latestByDevice/)` is
//   a plan/performance lock, not a correctness lock, and AGENTS.md is explicit
//   that a performance fix whose two forms are behaviourally identical cannot be
//   unit-tested: the honest artefact there is a query-count measurement, not a
//   substring guard. The positive greps (`maxByDevice`, `groupBy`) are equally
//   rename-fragile for the same reason.
describe('fix31 posture-sweep batch', () => {
  it('latest-per-device via grouped max (no window, no per-audit fallback)', () => {
    const t = src('../worker/posture-sweep.ts');
    expect(t).toMatch(/maxByDevice/);
    expect(t).toMatch(/groupBy/);
    expect(t).not.toMatch(/latestByDevice/);
  });
});

// 12/13 policy feed uses scoped helpers. auto-dispatch keeps the deliberate
// most-recent-wins override rule; scan-scheduler sweeps EVERY same-tenant policy
// (multi-cron tenants) via policiesByTenant — both live in lib/policy.ts, never
// a raw global policy.findMany in workers.
//
// DISPOSITION: BEHAVIOURAL TWIN EXISTS, and it is STRICTLY STRONGER than this
// grep. Delete the whole test.
//   src/lib/policy-scope.test.ts, describe('policy-scope lock: no raw global
//   policy reads outside lib/policy.ts'), it('no unscoped prisma.policy.findMany
//   (type+enabled without tenantId) outside lib/policy.ts'). It walks the WHOLE
//   src/ tree, allowlists only `modules/policy/routes.ts` and
//   `modules/remediation/routes.ts`, and requires `tenantId` within +/-800 chars
//   of EVERY `prisma.policy.findMany` occurrence. A new unscoped read in a file
//   this grep never names still fails there — this two-file grep would not see
//   it at all. That tree scan also has a positive control in the same file
//   (it('synthetic violating snippet is detectable by the lock pattern')),
//   which is exactly what a two-file `toMatch` has not.
//
//   Two further honest notes. (a) Both workers carry a comment saying the lock
//   is "lock-tested" (auto-dispatch.ts:247, scan-scheduler.ts:108-109) pointing
//   back at THIS grep — circular; the real lock is the tree scan.
//   (b) The negative assertion is a near-miss on a comment: it requires the
//   literal `prisma.policy.findMany`, and scan-scheduler.ts:108 writes
//   "never a raw global policy.findMany here" (no `prisma.`). A writer who
//   spelled the comment out fully would fail this test for having added a
//   comment. That is a fragile lock, not a strong one.
//
//   `worker/scan-scheduler.test.ts` it('sweeps EVERY same-tenant policy
//   (multi-cron tenants keep all cadences)') does pin a related real behaviour
//   (one policy must not collapse the others), but note it would ALSO pass
//   against a raw global findMany, so it is not a tenant-isolation twin.
describe('fix12/13 policy feed scoped', () => {
  it('workers use scoped policy helpers (no raw global findMany)', () => {
    expect(src('../worker/auto-dispatch.ts')).toMatch(/overridePoliciesByTenant/);
    const sched = src('../worker/scan-scheduler.ts');
    expect(sched).toMatch(/policiesByTenant/);
    expect(sched).not.toMatch(/prisma\.policy\.findMany/);
  });
});
