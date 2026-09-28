/**
 * ===========================================================================
 * STATIC SOURCE-GREP SUITE.  THIS IS *NOT* BEHAVIOURAL COVERAGE.
 * ===========================================================================
 *
 * WHAT THIS FILE IS
 * -----------------
 * Seven source-text assertions, moved here VERBATIM out of
 * `hardening-campaign.test.ts`. They live here so the grep-shaped locks in
 * that file become VISIBLE AND DELIBERATELY LABELLED — so that nobody counts
 * them as evidence. Not because a grep can hold a production invariant.
 *
 * WHAT THIS FILE IS NOT
 * ---------------------
 * A test in here passes when a SUBSTRING is present. That is the entire
 * mechanism; there is no other. Therefore, plainly:
 *
 *   * It CANNOT detect a behaviour that changed while the substring survived.
 *   * It passes for the wrong reason often enough to be actively dangerous,
 *     because `/findingIndexFields/` is satisfied by an import statement AND
 *     by a comment, `/deleteMany/` is satisfied by an EMPTY `else if` branch,
 *     and `catch { return false }` is a spelling, not a control-flow shape.
 *   * "This suite is green" and "this suite can detect the defect" are
 *     different claims. Only the second is worth anything, and for most of
 *     the seven the honest answer is that this suite cannot.
 *
 * ONE EXCEPTION, MEASURED, because a blanket condemnation would itself be the
 * defect this file is about. `fix6` was revert-proven: reintroducing a
 * `jwt.decode` fallback into `getUserKey` turns BOTH this case and its
 * behavioural twin red. Not every grep here is decorative. Each case's
 * disposition says which ones are, and the dispositions were obtained by
 * running the revert, not by reading the regex.
 *
 * This repo's own rule already says it: "Never assert on source text." Every
 * case below breaks that rule. The reason they are not simply deleted is that
 * deleting them without a record would have silently reduced the *apparent*
 * coverage of seven production invariants, and the campaign's worst habit is
 * a green run that stopped doing its work while still reporting a pass. This
 * file is the record. Where a case is genuinely vacuous, that is stated in its
 * disposition below and in the manifest at the end of this file — it is NOT
 * preserved because deleting it would look like reducing coverage.
 *
 * Where a case is vacuous, the honest move is to DELETE the production lock
 * and rebuild it behaviourally, or to accept that the invariant is unguarded.
 * Keeping a passing grep is the third option and it is the worst of the three,
 * because it reads as a lock.
 *
 * ---------------------------------------------------------------------------
 * THE THREE WORST CASES IN THE REPOSITORY ARE HERE. READ THIS NEXT.
 * ---------------------------------------------------------------------------
 *
 * Three of the seven assert that ANOTHER TEST FILE contains a string. That
 * compounds the defect instead of softening it: a test file is being used as
 * the evidence for a production invariant, and the ONLY way such a test can
 * pass is if somebody writes the words somewhere. A test file is not a
 * contract; it is a suggestion that the words were once typed.
 *
 *   * `fix44` greps `src/lib/pg-parity.test.ts`            (a TEST FILE)
 *   * `fix45` greps `tests/e2e/t01-t10.e2e.test.ts`        (a TEST FILE)
 *   * `fix42` greps `tests/setup-index-stamp.ts`           (a TEST FILE)
 *
 * ---------------------------------------------------------------------------
 * ON THE e2e GATE — `fix45`, `t01-t10 asserts isDbAvailable true at gate`
 * ---------------------------------------------------------------------------
 *
 * THE MANDATORY 10/10 e2e GATE IS NOT LOCKED BY ANYTHING.
 *
 * The gate itself is real. `backend/tests/e2e/t01-t10.e2e.test.ts:180` reads
 *
 *     expect(await isDbAvailable(), 'E2E gate requires DB: ...').toBe(true)
 *
 * inside `beforeAll`, and it does run: `.github/workflows/ci.yml` has a
 * dedicated `t01-t10` job that executes the file and fails the build on a
 * non-zero exit. That part is fine.
 *
 * What is NOT true is any claim that the gate is *protected*. This grep was
 * the only thing in the entire repository that ever read that line, and it is
 * satisfied by the literal text with the enforcement removed — because a
 * substring cannot tell an assertion that fails from a tautology that reads
 * the same. A reader who believes the required 10/10 e2e gate is locked is
 * wrong, and that belief is expensive: it is the belief that a lane which
 * failed to provision its database cannot quietly report 10/10 against the
 * in-memory fallback. The suite is DELIBERATELY dual-path
 * (`ensureVuln`/`ensureVulnMemory`, `manualCreateFindingMemory` — memory
 * fallback at t01-t10.e2e.test.ts:43-:88), which is precisely why that gate
 * exists; delete the gate and the divergence it was there to make loud becomes
 * silent. In CI it would not even be noticed, because the `t01-t10` job
 * provisions the database first, so `isDbAvailable()` is `true` whether or not
 * the gate exists.
 *
 * WHAT A REAL LOCK LOOKS LIKE, and does not exist: a vitest-level meta test
 * that RUNS the t01-t10 file with no database configured and requires a
 * non-zero exit plus the gate's message. That is a behavioural test of a
 * process contract, and it is entirely possible. It has never been written.
 * This lane does not write it — it records that the gate is unguarded.
 *
 * ---------------------------------------------------------------------------
 * ON `fix44`, the pg-parity lock — THE HONEST EXCEPTION
 * ---------------------------------------------------------------------------
 *
 * This one is DIFFERENT, and forcing it into the bucket above would be wrong.
 * `AGENTS.md` names `backend/src/lib/pg-parity.test.ts` as a build-breaking
 * guard whose subject genuinely IS the text, and that is true: a Prisma filter
 * like `evidenceJson: { contains: 'x' }` type-checks identically to
 * `evidencePkg: { contains: 'x' }` (the column is `String?` on SQLite and
 * `Json?` on Postgres), a `$queryRaw` template literal is not a runtime object
 * you can intercept, and a `LIKE` clause is not visible to `tsc`. There is no
 * instrument that is not a scan. `backend/tests/index-stamp-coverage.test.ts`
 * argues the same thing for the write side in its own header, and that argument
 * is sound. So the SCAN in pg-parity.test.ts is justified. Keep it.
 *
 * This particular assertion, however, is still NOTHING TO PIN, for a second
 * and independent reason: it is not the guard, it is a POINTER AT the guard,
 * and the guard already self-tests. `pg-parity.test.ts:111`
 * ('lock patterns catch startsWith/endsWith/queryRaw/LIKE (synthetic
 * violating snippets)') already applies the real `FORBIDDEN` regex and the
 * real per-line raw/LIKE rule to synthetic violating snippets and requires
 * them to match. So the words `startsWith` and `queryRaw` being in the file is
 * evidence of nothing at all: they appear in the regex source, in the
 * synthetic snippets, in the self-test, and in the file's own header comment.
 * `pg-parity.test.ts:134` additionally proves the guard's column list is
 * complete against both Prisma schemas, which the strings-not-names trap would
 * not have survived. The justified instrument is three lines away and is not
 * this.
 *
 * ===========================================================================
 */

import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Local helper. `hardening-campaign.test.ts` keeps its own `src()` and that
 * file belongs to a different lane in a parallel campaign, so nothing is
 * imported from it.
 *
 * `readSource` THROWS on a missing or unreadable subject. There is no catch and
 * no skip: a subject that moved must fail loudly, because a guard that quietly
 * stops guarding is indistinguishable from one that has nothing to say.
 */
function readSource(rel: string): string {
  return fs.readFileSync(path.resolve(__dirname, rel), 'utf8');
}

// ---------------------------------------------------------------------------
// MOVED FROM hardening-campaign.test.ts — describe 'fix6 rateLimit pre-auth
// IP-only'. Title and assertion kept byte-identical so the controller's
// central removal can match them.
//
// DISPOSITION: **BEHAVIOURAL TWIN EXISTS** — and it actually bites.
//
//   backend/src/security/paranoia.test.ts
//   > 'rate limiter has two limiters 100/user 1000/ip and isRateLimited checks both'
//
// The twin is a genuine positive control, not a smoke test. It consumes the
// per-user bucket for `u_test_rate` to exhaustion (100 consumes, then it
// asserts the 101st is blocked), and THEN presents a *correctly signed* Bearer
// token carrying that same `sub` with **no `req.user`** on the request, and
// requires the answer to be `false`. If `getUserKey` decoded the unverified
// JWT, that request would consume the exhausted user bucket and answer `true`,
// and the twin would fail. That is exactly the attack the invariant is about:
// an attacker minting arbitrary subs to shard the per-user bucket.
//
// What the grep below adds, and how much: LESS than this file's header would
// lead you to expect, and the difference was measured rather than guessed.
// Reintroducing the real defect — a `jwt.decode` fallback in `getUserKey` that
// keys the per-user bucket off an unverified token — was tried against BOTH
// this case and the twin, and BOTH went red:
//
//     FAIL src/lib/hardening-guard.static.test.ts
//          > fix6 rateLimit pre-auth IP-only > getUserKey never decodes unverified JWT
//       AssertionError: expected 'import type { Request, Response, Next...'
//                      not to match /jwt\.decode/
//     FAIL src/security/paranoia.test.ts
//          > rate limiter has two limiters 100/user 1000/ip and isRateLimited checks both
//       AssertionError: expected true to be false
//         at src/security/paranoia.test.ts:168     <- the pre-auth assertion
//
// So this is the ONE case in the file where the grep is not decorative, and an
// earlier draft of this comment — which called the grep vacuous because the
// call could be RENAMED to `decodeJwt` — was wrong about the case that
// matters. A rename still evades it; the actual regression does not. Both were
// restored byte-exact and the tree re-verified green (22/22 across the two
// files). The twin is the better instrument and this grep is a genuine second
// witness, not a substitute.
// ---------------------------------------------------------------------------
describe('fix6 rateLimit pre-auth IP-only', () => {
  it('getUserKey never decodes unverified JWT', () => {
    const t = readSource('../middleware/rateLimit.ts');
    // POSITIVE CONTROL. Without it, "the subject file moved" and "the subject
    // file is clean" are the same observation to a `not.toMatch`. Measured:
    // this case is NOT vacuous — see the disposition above.
    expect(t, 'middleware/rateLimit.ts did not load, or no longer defines getUserKey').toContain('function getUserKey');
    expect(t).not.toMatch(/jwt\.decode/);
    expect(t).toMatch(/Post-auth only/);
  });
});

// ---------------------------------------------------------------------------
// MOVED FROM hardening-campaign.test.ts — describe 'fix1 auth fail-closed
// revocation', source half only.
//
// DISPOSITION: **BEHAVIOURAL TWIN EXISTS**, in the SAME describe, and this
// lane does NOT move it:
//
//   hardening-campaign.test.ts
//   > 'forced revocation outage -> 503 (mock via env hook)'
//
// It sets `VMR_FORCE_REVOCATION_FAIL=1`, issues a real authenticated GET, and
// requires `503` with `code === 'AUTH_REVOCATION_UNAVAILABLE'`. That is the
// behaviour, executed. **DEPENDENCY FLAG for the controller: this twin is a
// sibling `it()` inside this describe. If the central removal takes whole
// describes rather than single cases, the twin goes with the grep and the
// fail-closed-503 invariant loses its only behavioural coverage.** Please
// check that before the removal lands.
//
// What the static form does and does not establish, precisely:
//   * `/RevocationUnavailableError/` and `/AUTH_REVOCATION_UNAVAILABLE/` are
//     BOTH satisfied by the class declaration at middleware/auth.ts:20-21. They
//     survive `authRequired` being rewritten to fail open, because the class
//     would still be declared and simply never thrown by the gate.
//   * `/status\(503\)/` matches any 503 anywhere in the file.
//   * Only the negative clause has subject-matter, and only because it names
//     the exact historical fail-open spelling. A positive control below proves
//     that spelling still matches something, so the negative is not inert.
// ---------------------------------------------------------------------------
describe('fix1 auth fail-closed revocation', () => {
  it('authRequired answers 503 AUTH_REVOCATION_UNAVAILABLE on infra error', () => {
    const FAIL_OPEN = /catch\s*\{\s*return false/;

    // POSITIVE CONTROL for the negative assertion that follows. A
    // `not.toMatch` on a fail-open SPELLING is worth nothing until the pattern
    // is shown to fire; this is the synthetic fail-open it exists to catch.
    expect(
      FAIL_OPEN.test('try { await isTokenRevoked(t); } catch { return false }'),
      'the fail-open pattern no longer matches the historical fail-open spelling, so the negative assertion below is inert and this case needs re-reading',
    ).toBe(true);

    const t = readSource('../middleware/auth.ts');
    // POSITIVE CONTROL: the subject loaded and is the one we mean.
    expect(t, 'middleware/auth.ts did not load, or no longer exports authRequired').toContain('export async function authRequired');
    expect(t).toMatch(/RevocationUnavailableError/);
    expect(t).toMatch(/AUTH_REVOCATION_UNAVAILABLE/);
    expect(t).toMatch(/status\(503\)/);
    // No fail-open `return false` in the revocation path
    expect(t).not.toMatch(FAIL_OPEN);
  });
});

// ---------------------------------------------------------------------------
// MOVED FROM hardening-campaign.test.ts — describe 'fix2 MFA revocation',
// SOURCE HALF ONLY. The live half of that describe, 'revoked token -> 401 on
// /mfa/setup (mirror /me)', is NOT part of this lane and stays behind.
//
// SUBJECT: `src/modules/auth/routes.ts`, the isTokenRevoked / MFA half only.
// A different lane owns the enroll-IP-guard half of that same file (the
// `fix53` case), so nothing here overlaps it.
//
// DISPOSITION: **NOTHING TO PIN, as written.** The assertion is a
// DISJUNCTION, `/mfaVerify|isTokenRevoked\(token\)/`, and in
// modules/auth/routes.ts:
//
//   * `mfaVerify` is the NAME OF THE GATE. It matches whether or not the gate
//     consults the revocation list, so the left arm is satisfied by the
//     function's own declaration.
//   * `isTokenRevoked(token)` appears at routes.ts:281 (inside mfaVerify) and
//     AGAIN at routes.ts:361, which is the **enroll-token** path — nowhere
//     near MFA. So even with `mfaVerify` absent from the file, the right arm
//     matches a call site in an unrelated route.
//
// Consequence, verified rather than argued: deleting the revocation check at
// routes.ts:281 — the exact line this assertion names — leaves both arms
// satisfied and this test green. A positive control below demonstrates the
// vacuity in-test, so the claim does not rest on this comment.
//
// TWIN: yes — the live half of the same describe, which really runs
// `mfaVerify`. It is WEAKER than its name: `expect([401, 503]).toContain(r.status)`
// also admits 503, so it pins "refused, not served, not a 500 throw" rather
// than "401 revoked". Tightening it is a fix and is deliberately NOT done
// here.
//
// The honest replacement, recorded and not applied: bound the match window to
// `mfaVerify`'s own body before testing, so a call site in another route can
// no longer satisfy an MFA claim.
// ---------------------------------------------------------------------------
describe('fix2 MFA revocation', () => {
  it('source calls isTokenRevoked in MFA paths', () => {
    const DISJUNCTION = /mfaVerify|isTokenRevoked\(token\)/;

    // POSITIVE CONTROL, stated as the defect it demonstrates: the disjunction
    // fires on a function that declares mfaVerify and never consults the
    // revocation list. If this ever goes false the case stopped being vacuous
    // and every line of this disposition needs re-reading.
    expect(
      DISJUNCTION.test('async function mfaVerify(req, res) { return res.status(200).json({}); }'),
      'the disjunction no longer matches a bare mfaVerify declaration — re-read this disposition, the case may have become meaningful',
    ).toBe(true);

    const t = readSource('../modules/auth/routes.ts');
    // POSITIVE CONTROL: the subject loaded and is the one we mean. This proves
    // the FILE was found; it says nothing about what the file enforces.
    expect(t, 'modules/auth/routes.ts did not load, or no longer defines mfaVerify').toContain('async function mfaVerify');
    expect(t).toMatch(DISJUNCTION);
  });
});

// ---------------------------------------------------------------------------
// MOVED FROM hardening-campaign.test.ts — describe 'fix29 lifecycle-sync
// stamps index'.
//
// WHAT IT ACTUALLY READS, because the title is mislabelled three ways (all
// verified against commit c3e1c33, the commit that introduced the code):
//
//   1. It reads `src/lib/lifecycle-sync.ts`. That file is correct FOR THE
//      msrc close path, but the msrc close path is inside `evaluateWindowsOs`
//      — the MSRC KB oracle — and it has nothing to do with the lifecycle sync
//      pass the describe names. A reader who goes looking for "lifecycle-sync"
//      opens `src/modules/lifecycle/routes.ts` (the only other file with that
//      name) and finds nothing. The label points at the wrong module.
//   2. The test is named after `findingIndexFields`, but the spread it claims
//      to pin is written through a destructured ALIAS: the msrc close path
//      writes `...idxFields(ev)` at lifecycle-sync.ts:385, never
//      `findingIndexFields(`. `/findingIndexFields/` matches 8 sites in that
//      file, and NOT ONE of them is that spread: the import at :19, three
//      `detectEol` spreads at :161/:165/:169, the `toCreate.push` spread at
//      :332, a COMMENT at :373, and two dynamic-`import()` bindings at
//      :377/:403. Deleting the spread from the msrc close path leaves all 8
//      and this test stays green.
//   3. The same commit ALSO added the sibling stamp `...idxFields2(ev)` on the
//      stale-resolve path at lifecycle-sync.ts:408 — the second of the two
//      paths the fix touched. Nothing here mentions it, so "lifecycle-sync
//      stamps index" is unpinned on one of its two subjects.
//
// PER-ASSERTION HONESTY: 1 of 3 clauses does not bite, 1 bites weakly, 1
// bites.
//   * `/findingIndexFields/`  — 8 sites, import + comment among them.
//                              DOES NOT BITE for its stated subject.
//   * `/priorEvidence/`       — 2 hits: the assignment at :382, and the
//                              COMMENT at :372. Survives losing the
//                              assignment, dies with the block. WEAK.
//   * `/msrcResolved/`        — 1 hit, :383, the assignment itself. BITES.
//
// DISPOSITION: **PARTIAL BEHAVIOURAL TWIN EXISTS.** —
//
//   backend/src/lib/msrc-oracle.test.ts
//   > 'KB-installed windows-os finding auto-closes as false_positive; others
//      stay open'
//
// It drives the real `evaluateWindowsOs` on a Win7 host carrying the fixing KB
// and asserts the three status outcomes (covered -> false_positive, mapped but
// not installed -> open, unmapped -> open). That is the behaviour, executed,
// and it is the reason the msrc path has any coverage at all.
//
// WHERE THE TWIN STOPS, precisely: it asserts STATUS ONLY. It never reads
// `evidenceJson` back. So it cannot detect the loss of `priorEvidence`, the
// absence of the `msrcResolved` marker, or a dropped `...idxFields(ev)` — all
// three of which are the actual subject of the grep being moved here. A real
// twin for THIS case would read the closed row's `evidenceJson` and assert
// `priorEvidence` survived, `msrcResolved.reason` is the KB reason, and
// `evidenceKind`/`evidencePkg`/`evidenceKb` were stamped. That is writable
// today against the same fixture; it has not been written.
//
// ---------------------------------------------------------------------------
// RESOLVED AS TO THE INDEX SPREAD (WK-032, 2026-09-28). The behavioural twin
// above is STILL unwritten, and clause 1 of the assertions below still does not
// bite for its stated subject. What changed is that the spread is no longer
// merely unpinned — it is now GUARDED, by a sweep that can actually see it:
//
//   backend/tests/index-stamp-coverage.test.ts
//
// That file already swept `prisma.finding.create*` call sites and therefore
// never reached this path at all, because the msrc close is an UPDATE. It now
// also sweeps `prisma.finding.update(updateMany)?` call sites, and it RESOLVES
// THE ALIAS: it derives the set of names the helper is bound to from the
// module's import — including `const { findingIndexFields: idxFields } = await
// import('./finding-index.js')` — and requires the call's `data:` to SPREAD one
// of them. So `...idxFields(ev)` at lifecycle-sync.ts:385 is now a judged call
// site, and deleting it turns the sweep red naming the file and the line.
//
// The `...idxFields2(ev)` spread on the sibling stale-resolve path (:408) is
// deliberately NOT independently pinned, and the reason is worth keeping here:
// that update writes `status` plus index columns and does not rewrite
// `evidenceJson`, so under the sweep's stated scope rule (a write carries a
// stamping obligation only if it changes the payload the index is derived from)
// it has none — and manufacturing a rule that appeared to pin it would be a
// check that cannot fail. The one spread that IS load-bearing is the one that
// rewrites the payload.
// ---------------------------------------------------------------------------
describe('fix29 lifecycle-sync stamps index', () => {
  it('msrc close path spreads findingIndexFields + priorEvidence', () => {
    const t = readSource('./lifecycle-sync.ts');
    // POSITIVE CONTROL: the subject loaded and is the file the disposition
    // above names. It does NOT establish that any of these three substrings
    // sits on the msrc close path — see clause 2 in the comment above.
    expect(t, 'src/lib/lifecycle-sync.ts did not load, or no longer exports evaluateWindowsOs').toContain('export async function evaluateWindowsOs');
    expect(t).toMatch(/findingIndexFields/);
    expect(t).toMatch(/priorEvidence/);
    expect(t).toMatch(/msrcResolved/);
  });
});

// ---------------------------------------------------------------------------
// MOVED FROM hardening-campaign.test.ts — describe 'fix42 setup-index-stamp'.
//
// DISPOSITION: **NOTHING TO PIN. Vacuous as written; should be deleted.**
//
// The subject is `backend/tests/setup-index-stamp.ts` — a TEST-ONLY Prisma
// `$use` middleware whose entire purpose is to be INVISIBLE, emulating the
// production writers' index stamping for direct-DB test seeds.
//
//   * `/updateMany/` matches two `else if (params.action === 'updateMany')`
//     branches (lines 30 and 41).
//   * `/deleteMany/` matches two `else if (params.action === 'deleteMany')`
//     branches (lines 31 and 42) whose bodies are EMPTY — the source's own
//     comment calls the second `/* no-op safe */`.
//
// So the assertion pins the existence of two branches, one pair of which does
// literally nothing. Deleting the `deleteMany` arms outright — which is what
// "the deleteMany no-op is covered" would have to mean — changes no observable
// behaviour anywhere in the suite, and it makes this test FAIL. The assertion
// is a lock on a name, and the thing it names does not exist.
//
// IS A TWIN POSSIBLE? Yes, and it is simple; nobody has written it. Seed a
// Finding through `prisma.finding.create` with an `evidenceJson` payload and no
// `evidenceKind`, read the row back, and require `evidenceKind` /
// `evidencePkg` / `evidenceKb` to be populated — then the NEGATIVE CONTROL
// that the shim does not clobber a payload that already carries them (the
// shim's `!('evidenceKind' in data)` guard, line 23, is a real rule and
// currently unguarded). Same for `RemediationTask.targetCve` / `targetPkg`.
// So this is NOT "not unit-testable as written"; it is untested, and the grep
// is standing in for a test nobody wrote.
//
// Do not confuse this with the PRODUCTION half of the same round-6 invariant,
// which IS covered properly: `backend/tests/index-stamp-coverage.test.ts`
// sweeps every `prisma.finding.create*` CALL SITE for `findingIndexFields`,
// strips comments first, bounds each match to its own argument list, and
// adversarially self-tests its own extractor with 9 cases. That file's header
// explains why the production sweep must stay static. It says nothing
// whatsoever about the shim.
// ---------------------------------------------------------------------------
describe('fix42 setup-index-stamp', () => {
  it('shim covers update/updateMany + deleteMany no-op', () => {
    const t = readSource('../../tests/setup-index-stamp.ts');
    // POSITIVE CONTROL: the subject loaded. It establishes that the shim file
    // is where we think it is; it cannot establish that the shim covers
    // anything, because a coverage claim is not a substring.
    expect(t, 'tests/setup-index-stamp.ts did not load, or is no longer a Prisma $use shim').toContain('prisma.$use');
    expect(t).toMatch(/updateMany/);
    expect(t).toMatch(/deleteMany/);
  });
});

// ---------------------------------------------------------------------------
// MOVED FROM hardening-campaign.test.ts — describe 'fix44 pg-parity extended'.
//
// DISPOSITION: **NOTHING TO PIN.** The SCAN it points at is justified; this
// pointer is not. See the file header for the full argument, which is
// deliberately not a bucket:
//
//   * `pg-parity.test.ts` is a legitimate static guard. A Prisma `contains` /
//     `startsWith` / `endsWith` filter on a JSON-duality column compiles to
//     JSONB containment on postgres and silently matches nothing (or throws),
//     and that is invisible to `tsc` on both dialects. There is no
//     behavioural instrument. `AGENTS.md` names it as a build-breaking guard
//     whose subject genuinely IS the text, and that is correct.
//   * BUT this assertion is not the guard, it is a POINTER AT the guard, and
//     the guard already self-tests. `pg-parity.test.ts:111`
//     ('lock patterns catch startsWith/endsWith/queryRaw/LIKE (synthetic
//     violating snippets)') applies the real `FORBIDDEN` regex and the real
//     per-line raw/LIKE rule to synthetic violating snippets and requires them
//     to match — a positive control, on the real patterns, in the guard's own
//     file. `pg-parity.test.ts:134` additionally proves the guard's column list
//     is complete against BOTH Prisma schemas.
//   * So `/startsWith/` and `/queryRaw/i` being present in that file is
//     evidence of nothing: they occur in the `FORBIDDEN`/`FORBIDDEN_RAW` regex
//     sources, in the synthetic snippets, in the self-test, and in the file's
//     own header comment. This assertion would survive the guard being
//     deleted outright, provided the comment above it was left behind.
//
// The positive control below establishes only that the file exists. The real
// lock is `pg-parity.test.ts:46` ('backend/src contains no
// `<jsonCol>: { contains|startsWith|endsWith }` Prisma filters') and it is a
// genuine scan of production code, not of a test file.
// ---------------------------------------------------------------------------
describe('fix44 pg-parity extended', () => {
  it('lock covers startsWith/endsWith/queryRaw/LIKE', () => {
    const t = readSource('./pg-parity.test.ts');
    // POSITIVE CONTROL: the subject loaded. Note what this does NOT buy: the
    // assertion below is satisfied by that same header comment, so this
    // control cannot rescue a case whose only subject is a file's own prose.
    expect(t, 'src/lib/pg-parity.test.ts did not load, or no longer declares the forbidden-pattern guard').toContain('const FORBIDDEN');
    expect(t).toMatch(/startsWith/);
    expect(t).toMatch(/queryRaw/i);
  });
});

// ---------------------------------------------------------------------------
// MOVED FROM hardening-campaign.test.ts — describe 'fix45 e2e gate'.
//
// DISPOSITION: **SUPERSEDED BY A BEHAVIOURAL TWIN. This grep is not the lock, and
// it never was.** Full statement in the file header; the short form:
//
//   * The gate is real: `tests/e2e/t01-t10.e2e.test.ts` asserts
//     `isDbAvailable()` is `true` in `beforeAll`, and the dedicated `t01-t10`
//     job in `.github/workflows/ci.yml` runs the file and fails the build on a
//     non-zero exit.
//   * This grep cannot tell that from a tautology that reads identically. The
//     demonstration recorded with the original lane neutralised the gate to
//     `expect(await isDbAvailable() ? true : true, ...).toBe(true)` — with the
//     matched substring byte-for-byte intact — and this test stayed green.
//   * It is ALSO NOT SUFFICIENT, which is a different and worse problem, and the
//     reason the twin below had to be behavioural. `isDbAvailable()` is a
//     CONNECTIVITY probe: sqlite CREATES the file it opens and `SELECT 1` does
//     not need a table, so it answers `true` for a connected database with no
//     schema. Measured three ways, and all three reported 10/10 green. The gate
//     could not fire from the environment.
//   * THE TWIN IS `tests/e2e-gate-locked.test.ts`. It RUNS the t01-t10 file in
//     a child process against an unprovisioned lane database and requires a
//     non-zero exit whose output names the refusal (`E2E_GATE_DB_REFUSED`), with
//     a positive control in the same file that requires the same command to
//     report 10 passed on a provisioned database. That is a process contract, the
//     same shape as `backend/e2e-test.contract.test.ps1` uses for the live smoke.
//
// WHAT WOULD MAKE THIS FILE WRONG AGAIN: if the twin were deleted, this grep
// would be the only thing left, and it would be reporting a lock it does not
// provide. That is why the manifest row below now names the twin.
// ---------------------------------------------------------------------------
describe('fix45 e2e gate', () => {
  it('t01-t10 asserts isDbAvailable true at gate', () => {
    const t = readSource('../../tests/e2e/t01-t10.e2e.test.ts');
    // POSITIVE CONTROL: the subject loaded, and it is the T01-T10 suite. This
    // is the strongest control available for this case and it is still not
    // enough — see the header. It catches a renamed or emptied file; it does
    // not catch a gate that no longer fails, which is what the twin is for.
    expect(t, 'tests/e2e/t01-t10.e2e.test.ts did not load, or is no longer the T01-T10 suite').toContain('T01-T10 E2E');
    expect(t).toMatch(/isDbAvailable\(\).*toBe\(true\)/);
  });
});

// ---------------------------------------------------------------------------
// MANIFEST — the seven cases above, and what each one is actually worth.
// Deliberately a table in code: the file's purpose is to make the grep-shaped
// locks countable, and a manifest you cannot run is a comment.
//
// This asserts only that the seven SUBJECTS are readable. It is an inventory,
// not coverage: it cannot fail because a production behaviour changed, and it
// is not offered as anything else. It exists so that the labels are visible in
// test output, and so that a subject file being renamed or moved is loud.
// ---------------------------------------------------------------------------
describe('hardening-guard.static: the seven moved greps and their dispositions', () => {
  const CASES: Array<{ subject: string; twin: string; verdict: string }> = [
    { subject: '../middleware/rateLimit.ts', twin: 'security/paranoia.test.ts', verdict: 'BEHAVIOURAL TWIN EXISTS — and the grep bites too (revert-proven both ways)' },
    { subject: '../middleware/auth.ts', twin: 'hardening-campaign.test.ts sibling it (does NOT move)', verdict: 'BEHAVIOURAL TWIN EXISTS (controller must not remove it)' },
    { subject: '../modules/auth/routes.ts', twin: 'hardening-campaign.test.ts live half (does NOT move)', verdict: 'NOTHING TO PIN — vacuous disjunction' },
    { subject: './lifecycle-sync.ts', twin: 'lib/msrc-oracle.test.ts (status only)', verdict: 'PARTIAL TWIN — 1 of 3 clauses cannot fail' },
    { subject: '../../tests/setup-index-stamp.ts', twin: 'none written', verdict: 'NOTHING TO PIN — pins empty branches' },
    { subject: './pg-parity.test.ts', twin: 'itself, at :111 and :134', verdict: 'NOTHING TO PIN — the guard self-tests; this only points at it' },
    { subject: '../../tests/e2e/t01-t10.e2e.test.ts', twin: 'tests/e2e-gate-locked.test.ts + tests/e2e/gate-db.test.ts', verdict: 'BEHAVIOURAL TWIN EXISTS — child-process refusal + positive control; this grep is not the lock' },
  ];

  it('every subject is still readable (inventory, not coverage)', () => {
    const unreadable: string[] = [];
    for (const c of CASES) {
      try {
        readSource(c.subject);
      } catch (e) {
        unreadable.push(`${c.subject}: ${(e as Error).message}`);
      }
    }
    expect(unreadable, 'a subject of a moved static case is no longer readable:\n' + unreadable.join('\n')).toEqual([]);
  });

  it('the manifest names a twin or says there is none, for all seven', () => {
    // A disposition of "BEHAVIOURAL TWIN EXISTS" with an empty `twin` field
    // would be the exact failure this file exists to prevent: a claim with no
    // referent. The positive control is the length assertion, so an empty
    // verdict field cannot pass as "documented".
    expect(CASES.length).toBe(7);
    for (const c of CASES) expect(c.twin.length, `${c.subject} has no twin named`).toBeGreaterThan(0);
    for (const c of CASES) expect(c.verdict.length, `${c.subject} has no verdict`).toBeGreaterThan(0);
  });
});
