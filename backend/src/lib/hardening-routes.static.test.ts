/**
 * ============================================================================
 * WHAT THIS FILE IS, AND WHAT IT IS NOT
 * ============================================================================
 *
 * THIS IS A STATIC SOURCE-GREP SUITE. IT IS NOT BEHAVIOURAL COVERAGE, and it
 * must never be counted as such. Every test in it is satisfied by a SUBSTRING
 * being present in a file on disk; not one of them calls a route, drives a
 * function, or observes a single row or response.
 *
 * It exists for one reason: to make the grep-shaped locks VISIBLE and
 * DELIBERATELY LABELLED. AGENTS.md says "never assert on source text" — this
 * file is the place that rule is being applied as an audit, not an aspiration.
 * These blocks were moved here out of `hardening-campaign.test.ts` (the removal
 * was done centrally; this file only records what each one is worth). Keeping
 * them in a file that announces itself is the difference between a known
 * limitation and a test suite whose green run is quoted as evidence.
 *
 * THE MECHANICAL LIMIT, STATED PLAINLY
 * ------------------------------------
 * A test in this file passes when a substring is present. Therefore it CANNOT
 * detect a behaviour that changed while the substring survived. Three concrete
 * examples, all from this file:
 *
 *   1. `fix3 audit append-only` greps `/Preserve original/`. That pattern
 *      matches a COMMENT at `src/modules/audit/routes.ts:97`. Deleting the
 *      `continue` at :101 and the UPDATE at :110 — i.e. letting the migration
 *      rewrite every stored hash, which is precisely what append-only forbids —
 *      leaves the comment, so the grep is green while the property is gone.
 *   2. `fix40/41 seed + triage index` greps `/Evidence unchanged here/`. That
 *      pattern matches a COMMENT at `src/modules/vuln/routes.ts:659`. Re-adding
 *      `evidenceJson: f.evidenceJson` to the triage update at :655 reintroduces
 *      exactly the verbatim rewrite the test names, and every substring in the
 *      test still matches. Note this one is worse than the others: the property
 *      is an ABSENCE ("triage does not rewrite evidence"), and a grep can only
 *      match presence, so no spelling of this assertion could ever fail for the
 *      reason it exists.
 *   3. `fix40/41 seed + triage index` also greps `/findingIndexFields/` in
 *      `src/seed.ts`. `src.includes(...)` is true when the identifier appears in
 *      ANY function — here, the import on `src/seed.ts:3` alone satisfies it.
 *      Removing the `...findingIndexFields(f.evidence)` spread from the
 *      `prisma.finding.create` at :170 breaks index stamping on every seeded
 *      Finding row and leaves the grep green. This exact blindness was just
 *      proven in this campaign, and the file still carries the scar: at
 *      `src/modules/inventory/routes.ts:2810` a `prisma.remediationTask.create`
 *      shipped with no `...taskIndexFields(...)` spread, and the file-level
 *      tripwire stayed green because the identifier appears eight times
 *      elsewhere in that file — the comment the fix added at :2816-2821 says so
 *      in as many words. Same defect, sibling helper: `findingIndexFields` here,
 *      `taskIndexFields` there. The replacement is the call-site-scoped sweep in
 *      `backend/tests/index-stamp-coverage.test.ts` — see that test's
 *      disposition below. The demonstration at the bottom of this header was
 *      run against that pair, and the grep stayed green while the sweep went
 *      red.
 *
 * So: WHERE A BEHAVIOURAL TWIN EXISTS, THE TWIN IS THE FILE THAT MATTERS. The
 * disposition comment above each test below names it. Where there is no twin,
 * the comment says so and says whether one is possible. No twin has been
 * invented for the sake of symmetry.
 *
 * ONE OF THESE HAS NOW BEEN RETIRED IN FAVOUR OF ITS TWIN
 * -------------------------------------------------------
 * `fix53 verify-cert guard` (the enrollment IP limiter on `POST /verify-cert`,
 * a route the BE-028 row names) was removed on 2026-09-28 — after the twin was
 * built AND MEASURED against this exact revert: dropping the middleware argument
 * from the mount left this file green and turned
 * `src/modules/auth/auth-route-class.test.ts` red with "the eleventh probe must
 * be limited: expected 200 to be 429". Its slot at the bottom of the file
 * records that measurement instead of being deleted, so what this file used to
 * assert is still readable. That is the exit the file was designed for: a
 * disposition reading "NO TWIN" is a standing invitation to go build one.
 *
 * WHAT THESE TESTS ARE STILL WORTH
 * -------------------------------
 * A grep lock does catch one real class: a wholesale deletion or a refactor that
 * renames the identifier. `expect(t).not.toMatch(/take:\s*6000/)` fails when the
 * unbounded query comes back; that is a genuine tripwire against a regression
 * someone re-introduces from an old branch. What it cannot do is notice that the
 * page size changed from 1000 to 250 while the loop's `if (page.length < 1000)
 * break` guard stayed, which truncates silently. Read the dispositions, then
 * read the twin.
 *
 * No test here touches the database, so none of them can flake. That is also why
 * none of them can detect much.
 *
 * NO PRODUCTION FILE IS MODIFIED BY THIS SUITE, and it is not part of any fix —
 * it is the documentation of record for what these seven assertions are worth,
 * and for the eighth it no longer makes.
 * ============================================================================
 */
import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

/**
 * The one local helper, defined here rather than imported: the blocks were
 * lifted out of `hardening-campaign.test.ts` and that shared file is owned by
 * another lane, so nothing in it is touched or depended on.
 */
function src(rel: string): string {
  return fs.readFileSync(path.resolve(__dirname, rel), 'utf8');
}

// ---------------------------------------------------------------------------
// DISPOSITION: NO TWIN for the migration this test names.
//
//   `migrateLegacyChain` (src/modules/audit/routes.ts:82) is module-private and
//   runs once at boot behind the `audit_legacy_migration_done` PlatformSetting.
//   Nothing exports it and no test calls it.
//
//   Why the grep cannot see the property, specifically:
//     - `/needsFill/`          the local at :94 — the whole decision is one line.
//     - `/Preserve original/`  a COMMENT at :97. The `continue` at :101 and the
//                             UPDATE at :110 are the behaviour, and neither is
//                             named by any pattern here.
//     - `/AUDIT_CHAIN_VERSION/`  matched first by the IMPORT at :13, so it says
//                             nothing about the `chainVersion` stamp at :144 or
//                             the PlatformSetting write at :123.
//     - `/audit_chain_version/`  the `CHAIN_VERSION_KEY` constant at :81, which
//                             is a spelling, not the upsert that uses it.
//
//   NEAREST RELATIVES (about the other half of the same design, neither runs the
//   migration):
//     - `src/modules/audit/chain.test.ts` :: "tolerates a pre-v2
//       undefined-dropped row (legacyTolerated), still catches tamper" pins the
//       VERIFIER's tolerance of legacy rows.
//     - `src/lib/audit-chain-append-only.test.ts` :: "refuses a delete and LEAVES
//       THE ROW IN PLACE" pins the adjacent "never rewrite history" property,
//       with the row-survives-the-refusal half that a bare `rejects` would miss.
//
//   POSSIBLE? Yes, and the seam is the only thing missing. Insert one row with
//   `hashChain: 'temp'` and one with a deliberately wrong existing hash, re-run
//   the migration, then assert the first got a hash, the second is byte-identical
//   to what it was, and `audit_chain_version` was upserted. That needs a
//   test-only export of `migrateLegacyChain`, which this lane must not add.
// ---------------------------------------------------------------------------
describe('fix3 audit append-only', () => {
  it('migration only fills NULL hashes; existing preserved; versioned', () => {
    const t = src('../modules/audit/routes.ts');
    expect(t).toMatch(/needsFill/);
    expect(t).toMatch(/Preserve original/);
    expect(t).toMatch(/AUDIT_CHAIN_VERSION/);
    expect(t).toMatch(/audit_chain_version/);
  });
});

// ---------------------------------------------------------------------------
// DISPOSITION: NO TWIN for the claim as titled. Two partial relatives, and the
// gap is exactly the audit.
//
//   The single pattern matches ONE string literal — the `afterJson.reason` at
//   `src/modules/remediation/routes.ts:955`. It is satisfied by that literal
//   existing anywhere, including in a comment or a branch nothing reaches.
//   Deleting the `continue` at :957 — so the doomed task is created anyway,
//   right after the suppression was audited — keeps every substring.
//
//   PARTIAL RELATIVE 1: `src/worker/kernel-purge.test.ts` :: "policy without
//   software_remove suppresses instead of queueing a doomed pkg_update" proves
//   the SUPPRESSION, but for `sweepBacklogAutoRem` (a different door) and it
//   asserts `remediationTask.count === 0` only. Nothing about the audit.
//
//   PARTIAL RELATIVE 2: same file :: "bulk-create routes kernel fan-out to ONE
//   software_remove purge task (not one per finding)" drives the bulk-create
//   door named here, but with `allowActions: ['pkg_update','software_remove']` —
//   the ALLOW branch. The disallow branch of that door is uncovered.
//
//   POSSIBLE? Yes, and every fixture it needs already exists in
//   `kernel-purge.test.ts` (`arm`, `headerFinding`, `linuxDevice`, `cleanup`):
//   `arm(['pkg_update'])`, POST `/api/v1/remediations/bulk-create` with a
//   kernel-pinned finding, assert `skipped[].reason` names software_remove,
//   assert zero task rows, and assert an `auto_suppressed_recent` audit row
//   exists whose parsed `afterJson.window` is `kernel-pinned-package`. Cheap,
//   and absent.
// ---------------------------------------------------------------------------
describe('fix18 bulk-create allow check', () => {
  it('kernel-pinned purge gated by policy allowActions + suppression audit', () => {
    const t = src('../modules/remediation/routes.ts');
    expect(t).toMatch(/bulk-create: policy allowActions lacks software_remove/);
  });
});

// ---------------------------------------------------------------------------
// DISPOSITION: NO TWIN for the pagination itself.
//
//   The two `take: 1000` sites are the page sizes of the skip-advancing
//   `for (;;)` loops at `src/modules/inventory/routes.ts:1503` (trivy-side
//   resolver) and :1587 (version-compare resolver).
//
//   Why the grep cannot see it:
//     - `not.toMatch(/take:\s*6000/)` is satisfied by the absence of one literal.
//     - `toMatch(/take:\s*1000/)` is satisfied by ONE occurrence in a ~2,900-line
//       file, with no relation to which loop it sits in, or to whether the loop
//       still terminates on it. There are exactly two `take: 1000` sites in the
//       file, so changing ONE of them — say :1503 to `take: 250`, leaving :1587
//       to satisfy the pattern — while leaving `if (page.length < 1000) break` at
//       :1508 makes the trivy-side resolver stop after the first page. A real,
//       silent truncation of every finding past 250, and BOTH halves of this
//       test stay green.
//
//   NEAREST RELATIVES (about the RESOLVER, not its page size; both use a handful
//   of rows, so both pass identically at a page size of 1):
//     - `src/modules/inventory/resolve.test.ts` :: "scan1 discovers both; scan2
//       misses CVE_A -> it resolves verified_fixed, CVE_B stays open; scan3 sees
//       CVE_A again -> reopens" (trivy side).
//     - `src/modules/inventory/corr-resolver.test.ts` :: "closes correlation
//       finding when its package vanishes from a NO-TRIVY inventory" — the
//       version-compare side, and the 4,074-row live defect that nesting it
//       inside `if (trivy)` caused.
//
//   POSSIBLE? Yes: seed >1,000 open trivy findings on one device, post an
//   inventory whose trivy section omits them all, assert every one reached
//   `verified_fixed`. `prisma.finding.createMany` makes the fixture cheap; it is
//   absent because nobody wanted the row count, not because it is impossible.
// ---------------------------------------------------------------------------
describe('fix19 resolvers paginated', () => {
  it('inventory resolvers page (no take:6000)', () => {
    // F-18 stage 6: the resolver pages live in the extracted ingest pipeline.
    const t = src('../modules/inventory/ingest.ts');
    expect(t).not.toMatch(/take:\s*6000/);
    expect(t).toMatch(/take:\s*1000/);
  });
});

// ---------------------------------------------------------------------------
// DISPOSITION, SPLIT — the two halves are worth different amounts.
//
//   VULN HALF (`/findingRiskFor/` in src/modules/vuln/routes.ts): NO TWIN.
//     The pattern is satisfied by the IMPORT at :4. The call it is meant to pin
//     is the one at :939, inside `POST /findings/correlate` (mounted at
//     `/api/v1/findings` — src/main.ts:616).
//     PARTIAL RELATIVE: `src/modules/scan/correlate.test.ts` :: "matches a
//     non-hardcoded CVE by alias + older version" drives that exact route and
//     asserts only `typeof hits[0].riskScore === 'number'`. Swapping
//     `findingRiskFor(v, { criticality: 3 })` for the raw `computeRiskScore(v)`
//     that the code's own comment at :936-938 says not to use — dropping the
//     EPSS exploit-maturity term and drifting from stored rows — leaves that
//     test green and this grep green.
//     POSSIBLE? Yes, and it must be built with a discriminating second
//     assertion or it is tautological: seed a Vulnerability carrying `epss`
//     (a real column — prisma/schema.sqlite.prisma:291), POST
//     `/api/v1/findings/correlate`, then assert the returned `riskScore` equals
//     `findingRiskFor(row, { criticality: 3 }).riskScore` AND does NOT equal
//     `computeRiskScore({ cvss, isKev, criticality: 3 })`. The inequality is what
//     proves the EPSS term is actually in the number.
//
//   REMEDIATION HALF (`/deriveFindingPackage\(p/` in
//   src/modules/remediation/routes.ts): BEHAVIOURAL TWIN EXISTS, partial.
//     The pattern usefully DISCRIMINATES: it matches the preview call at :819
//     (whose first argument is `p`) and not the other three in that file, which
//     pass `ev` (:443, :461) or `evJson` (:3645).
//     TWIN: `src/modules/remediation/preview.test.ts` :: "reports
//     wouldCreate/blocked with real trigger semantics" asserts
//     `freshEntry.pkg === 'openssl'` for evidence
//     `{ software: { name: 'openssl', version: '3.0.2' } }` — the DERIVED package
//     reaching the response body.
//     THE HONEST LIMIT OF THAT TWIN: for that evidence shape a hand-rolled
//     `p?.software?.name` in the route answers identically, so the twin pins the
//     OUTPUT and not the canonical derivation. The grep is currently the only
//     thing ruling the shortcut out — which is exactly backwards from how this
//     file should read. A discriminating twin needs an evidence shape where the
//     canonical precedence differs from `p.software.name` (see the OS/lifecycle
//     and trivy pkg===target exclusions in `lib/finding-package.ts`).
// ---------------------------------------------------------------------------
describe('fix20/21 preview canonical', () => {
  it('vuln preview uses findingRiskFor; remediation preview uses deriveFindingPackage', () => {
    expect(src('../modules/vuln/routes.ts')).toMatch(/findingRiskFor/);
    expect(src('../modules/remediation/routes.ts')).toMatch(/deriveFindingPackage\(p/);
  });
});

// ---------------------------------------------------------------------------
// DISPOSITION: PARTIAL TWIN. The audit is proven; the allow-mismatch branch is
// not.
//
//   The pattern matches one string — `afterJson.window` at
//   `src/modules/inventory/routes.ts:241`, inside the
//   `!allowActions.includes(action)` arm of `maybeAutoRemediate`. Deleting the
//   `await appendAudit(...)` on that line makes the suppression SILENT, which is
//   the entire defect this finding names, and the grep stays green.
//
//   TWIN (mechanism, not this branch): `src/modules/inventory/trivy-auto-rem
//   .test.ts` :: "trivy row whose only package identity is a TARGET FILE never
//   spawns a doomed pkg_update" asserts a
//   `remediation.auto_suppressed_recent` row exists whose afterJson contains the
//   CVE and the reason `no-package-evidence`. So the suppression-audit path on
//   the trivy ingest is genuinely covered — for the EMPTY-PACKAGE reason.
//
//   THE GAP: no test drives a policy whose `allowActions` excludes the action the
//   trigger chose, so `window: 'allow-actions'` is never observed in a row.
//   POSSIBLE and cheap: reuse that file's `autoOn`/`autoOff` with
//   `allowActions: ['software_remove']` and a trivy finding whose package IS in
//   the inventory, then read the `auto_suppressed_recent` row and assert its
//   PARSED `afterJson.window === 'allow-actions'` — parsed, because sqlite stores
//   the JSON column as TEXT (lib/db.ts `isSqliteUrl()`).
// ---------------------------------------------------------------------------
describe('fix24 allowActions suppression audit', () => {
  it('inventory allow-mismatch emits suppression audit', () => {
    // F-18 stage 6: the auto-remediation trigger lives in auto-remediate.ts.
    expect(src('../modules/inventory/auto-remediate.ts')).toMatch(/window:\s*'allow-actions'/);
  });
});

// ---------------------------------------------------------------------------
// DISPOSITION: HALF TWIN. The db arm is properly covered; the fallback arm this
// test's NAME claims is covered by nothing.
//
//   `/memoryTasks.*PACKAGE_OP_BUSY|PACKAGE_OP_BUSY.*memoryTasks/s` — note the `s`
//   flag. It is satisfied by the two tokens appearing ANYWHERE in a ~4,000-line
//   file, in either order. `memoryTasks` occurs 24 times in that file, so the
//   fallback arm at :2293-2298 can be deleted outright and the regex still
//   matches (`PACKAGE_OP_BUSY` at :2291 pairs with any of the other 23).
//
//   TWIN, db arm: `src/modules/remediation/batch1-hardening.test.ts` :: "second
//   package task on a busy device gets 409 PACKAGE_OP_BUSY; ignoreMutex
//   overrides" — status 409, `body.code`, `body.busyTaskId`, and the
//   `ignoreMutex:true` override. Also
//   `src/modules/remediation/bulk-dispatch.test.ts` :: "second same-host dispatch
//   reports busy (pkg mutex), row stays scheduled" — the same 409 through the
//   bulk door, plus the loser row left `scheduled`. Both drive `where === 'db'`.
//
//   NO TWIN, fallback arm. `memoryTasks` appears in four test files and all four
//   only READ or MUTATE the array for setup/cleanup —
//   `src/modules/settings/reset.test.ts:205,246`,
//   `src/lib/write-durability.test.ts:281`,
//   `src/modules/remediation/error-shape.test.ts:29-30`. None schedules a task
//   through the `else` arm at :2293, so the memory-mode mutex is unexercised.
//
//   POSSIBLE? Yes — it needs the memory arm reachable, i.e. a run with no
//   `DATABASE_URL` (explicit demo mode) or a task row seeded straight into
//   `remediationRouter.memoryTasks`, then two dispatches of different
//   `PKG_MUTEX_ACTIONS` for one device and the second asserted 409. Feasible;
//   simply nobody has stood it up, which is why a test titled "in db + fallback
//   modes" is, today, a claim about one of them.
// ---------------------------------------------------------------------------
describe('fix33 mutex both modes', () => {
  it('pkg mutex applies in db + fallback modes', () => {
    const t = src('../modules/remediation/routes.ts');
    expect(t).toMatch(/memoryTasks.*PACKAGE_OP_BUSY|PACKAGE_OP_BUSY.*memoryTasks/s);
  });
});

// ---------------------------------------------------------------------------
// DISPOSITION, SPLIT.
//
//   SEED HALF: THE IDENTIFIER GREP IS BLIND BY CONSTRUCTION, and the real twin
//   is named.
//     `expect(seedSrc).toMatch(/findingIndexFields/)` is true when the identifier
//     appears in ANY function of `src/seed.ts` — the import at :3 alone does it.
//     The behaviour is the spread at :178 inside the `prisma.finding.create` at
//     :170, and the grep has no idea that spread is there.
//     TWIN: `backend/tests/index-stamp-coverage.test.ts` :: "every prod Finding
//     create CALL SITE spreads findingIndexFields". It walks every non-test
//     `.ts` under `backend/src` (so `src/seed.ts` is in scope), strips comments
//     so a commented-out stamp does not count, bounds each
//     `prisma.finding.create*(` call to ITS OWN balanced argument list, and
//     requires the helper inside that window. Its own self-test :: "THE CASE THE
//     FILE-LEVEL CHECK MISSED: a helper used in ANOTHER call does not stamp this
//     one" is the exact blindness, reproduced in miniature. `seed.ts:170` is a
//     tier-1 site (inline `data: {`).
//     The demonstration run for this file (recorded in the lane report) removed
//     the spread at :178: this test stayed green and that sweep went red.
//
//   TRIAGE HALF: NO TWIN, and the assertion as written CANNOT fail for its
//   stated reason.
//     `/Evidence unchanged here/` matches a COMMENT at
//     `src/modules/vuln/routes.ts:659`. The property is an ABSENCE — triage must
//     not rewrite `evidenceJson` — and a grep can only match presence, so no
//     spelling of "the string is absent" would help either: the intended code is
//     the absence of a spread, and the string that is actually present is the
//     comment saying so.
//     NEAREST, and it does not cover this: `tests/status-vocabulary.test.ts`
//     :: "POST /findings/:id/triage accepts exactly the canonical vocabulary" and
//     `src/lib/write-durability.test.ts` :: "finding triage rolls back when its
//     audit append cannot be made durable" both drive triage; neither reads
//     `evidenceJson` afterwards.
//     POSSIBLE? Yes, and it is the cheapest twin on this list. Create a finding
//     with a non-trivial evidence document, read the stored `evidenceJson` RAW,
//     POST `/findings/:id/triage`, read it again, assert the two are
//     byte-identical and that `evidenceKind`/`evidencePkg` did not move. Worth
//     adding on its own merits: `evidencePkg` appears in exactly two test files
//     in the whole repo and NEITHER reads it.
// ---------------------------------------------------------------------------
describe('fix40/41 seed + triage index', () => {
  it('seed spreads findingIndexFields; triage skips verbatim evidence rewrite', () => {
    expect(src('../seed.ts')).toMatch(/findingIndexFields/);
    const t = src('../modules/vuln/routes.ts');
    expect(t).toMatch(/Evidence unchanged here/);
  });
});

// ---------------------------------------------------------------------------
// DISPOSITION: RETIRED — the behavioural twin now exists, and it was measured
// failing where this grep stayed green.
//
// This block asserted that `enrollIpGuard` is mounted on `POST /verify-cert` by
// matching the two tokens anywhere in `src/modules/auth/routes.ts`, in either
// order. Dropping the middleware argument from that one mount left every
// substring in place — the blindness this file's own header describes, and the
// one its previous disposition called "the cheapest of the missing twins".
//
// It is now retired, not because the twin is nicer, but because the twin was
// MEASURED against this exact revert:
//
//   revert: `authRouter.post('/verify-cert', asyncHandler(enrollIpGuard), …)`
//           →  `authRouter.post('/verify-cert', asyncHandler(…))`
//   result: `fix53 verify-cert guard` — GREEN (both tokens still in the file)
//           `auth-route-class.test.ts` — RED:
//             "the eleventh probe must be limited: expected 200 to be 429"
//
// TWIN: `src/modules/auth/auth-route-class.test.ts` :: "ten authorised probes
// are served and the eleventh is refused with X-RateLimit-Limit: 10". It drives
// the real route with a real write-role JWT and reads the real responses, and it
// lives in the same file as the BE-028 authentication-class lock because
// `/verify-cert` is one of the routes that row names: its answers distinguish
// unknown device from revoked from mismatched, so a JWT-gated oracle is a
// fingerprint-enumeration primitive unless it is rate limited.
//
// The NEAREST RELATIVES named by the retired disposition are unchanged and
// still cover their own halves: `src/modules/auth/ratelimit-headers.test.ts` ::
// "enroll guard 429 carries Retry-After header" (the same 10/5min bucket, on
// `POST /api/v1/enroll`), and `src/modules/auth/verify-cert.test.ts` (the route's
// CRL semantics). What neither of them covered was the mount on `/verify-cert`
// itself, which is why the grep existed and why the twin was worth building.
//
// Its other original pattern, `/JWT-gated/`, was never carried into this file:
// it matches a PROSE COMMENT and cannot fail for any reason except someone
// retyping a comment.
// ---------------------------------------------------------------------------
