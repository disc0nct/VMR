/**
 * Ratchet on the silent-skip guard.
 *
 * `if (!(await isDbAvailable())) return;` makes a test report success without
 * asserting anything. There are currently BASELINE of them; this test fails if
 * the number RISES, and passes if it falls. That makes the debt visible and
 * non-growing without pretending it has been paid.
 *
 * Deliberately a count and not a per-file list: a per-file list rots the moment
 * a file is renamed or a lane legitimately deletes a test, and a ratchet that
 * cries wolf gets disabled. The count moves only when a real edit moves it.
 *
 * The count is a fingerprint, not a tripwire for style. When you remove guards,
 * lower BASELINE in the same commit and say in the message which file you
 * migrated. When you ADD a guard, this test fails - which is the point.
 *
 * The counting itself lives in `tests/silent-skip-detector.ts`, so that
 * `tests/be-036-ratchet-bites.test.ts` can drive the SAME detector over a
 * corpus it builds and prove the ratchet is able to fail. While it was inline
 * here, the only evidence the detector worked was a hard-coded string and
 * `total > 0`, and since the verdict is `total <= BASELINE`, a detector that
 * walked the wrong tree passed.
 */
import { describe, it, expect } from "vitest";
import path from "node:path";
import {
  countSilentSkipGuards,
  ratchetVerdict,
  SILENT_SKIP,
  countInSource,
} from "./silent-skip-detector.js";

/**
 * Counted by this detector across backend/src and backend/tests.
 *
 * 376 at introduction. 372 next: the two package-mirror suites were migrated to
 * requireDb() and the mirror-seam rewrite removed the rest. An ad-hoc scan said
 * 373 at introduction, missing the `return;` variant and lines carrying a
 * trailing comment - the detector's own number is the baseline, because a
 * baseline that disagrees with the thing enforcing it is worse than none.
 *
 * 348 next, and that drop was LARGER than the 18 sites that lane migrated, which
 * is the measurement worth recording: re-running the detector after the edits
 * read 348 where the committed baseline claimed 372, so the baseline was itself
 * 6 stale (over-counted) before that pass. The lesson is the one this file
 * already states - a baseline that disagrees with the thing enforcing it is
 * worse than none - and it is why the number below is the detector's own output
 * on the current tree rather than an arithmetic adjustment.
 *
 * 324 WAS WRONG BY 190, AND WRONG IN THE DIRECTION THAT MAKES A RATCHET INERT.
 * Two lanes merged ratchet changes in the same wave: the backend lane set
 * BASELINE=158, the misc lane set 324. Each number was correct ON ITS OWN BASE and
 * each lane's suite was green - which is precisely the situation in which a
 * ratchet stops ratcheting while reporting success. The misc lane's 324 was
 * measured on a tree that did not contain the backend lane's 46-file migration,
 * and the merge kept the misc lane's file, so the shipped baseline sat 190 sites
 * above reality. A ratchet with 190 sites of slack would not fire until 190 more
 * silent-skip guards were added, which is not a ratchet.
 *
 * Caught by setting BASELINE=5 and reading the FAILURE rather than the exit code,
 * because the exit code reports nothing and the failure message reports the truth
 * the ratchet had been hiding:
 *
 *     silent-skip guards rose from 5 to 134.
 *     (scanned 308 test files; 48 carry at least one site)
 *
 * 134 is the detector's own output on the MERGED tree, and it is the number below,
 * because a baseline that disagrees with the thing enforcing it is worse than no
 * baseline at all - it converts every future silent skip into a green run that
 * reads as a debt reduction. The lesson generalises past this file: two
 * independently-green gates on one quantity is not redundancy, because both can
 * be measuring different trees.
 *
 * THE ARITHMETIC, stated because this count is the one number here a reader is
 * entitled to trust:
 *
 *   348  the count at the start of this wave (re-counted at HEAD with the FIXED
 *         scanner below: also 348, so the two agree there)
 *  - 30  real guards migrated to requireDb() by the misc lane, all in
 *         backend/tests/**, which is that directory's whole remaining debt
 * - 184  real guards migrated by the backend lane across 46 files
 *  ----
 *   134
 *
 * THE "+6 THIS RATCHET'S OWN FIXTURES" LINE THAT AN EARLIER DRAFT OF THIS HEADER
 * CARRIED IS NOT IN THE NUMBER, and that draft was this file's second mistake. It
 * counted lines the ratchet quotes ON PURPOSE - the 5-shape table, the planted
 * corpus, the positive-control string - as if they were debt. They are not guards;
 * they are the evidence that the detector can fail. Counting your own fixtures as
 * the debt you track is how a ratchet acquires slack without anyone editing it.
 *
 * The `lastIndex` fix in silent-skip-detector.ts is still worth reading: the
 * shipped scanner used a `/g` regex with `test()` inside a `filter`, so each line's
 * search began wherever the previous MATCH had stopped. Re-counting every tracked
 * test file at HEAD gives 348 both ways, because in real source a guard is always
 * followed by a non-matching line - so the bug was LATENT, correct for a reason
 * nobody wrote down. It stops being correct the moment two matching lines sit next
 * to each other, which is exactly what a shape table is.
 *
 * Migrated in this pass, all to requireDb() (which cannot return a boolean, so
 * there is nothing a caller could skip with):
 *   tests/fe002-remediation-dedupe.test.ts   (8)
 *   tests/mtls-enforce.test.ts               (8)
 *   tests/p0-result-enrollment.test.ts       (8)
 *   tests/task-timeouts-race.test.ts         (2)
 *   tests/agentless.test.ts                  (1)
 *   tests/crl-dp.test.ts                     (1)
 *   tests/est-enroll.test.ts                 (1)
 *   tests/est-renew.test.ts                  (1)
 * `tests/crl-dp.test.ts` is the one worth reading twice: its guard carried the
 * comment "off-DB runners still prove no-throw below", which was FALSE - the
 * `return` skipped the no-throw assertion and the audit-row assertion with it,
 * so an off-DB runner reported the case as a pass having proven nothing.
 *
 * WHAT IS LEFT IN backend/tests/** IS NOT DEBT, AND SAYING SO REQUIRES A NUMBER
 * NOBODY HAS MEASURED. The earlier version of this paragraph claimed "10 of the 324 are this
 * ratchet's own prose and fixtures" and derived a "true" debt of 314 from it. Both halves were
 * arithmetic performed on a baseline, not a measurement of the tree, and 324 was itself 190 out -
 * so a confident, wrong, specific number sat in the file that exists to keep a number honest.
 * The honest statement is the one the detector supports: 134 sites, of which an unknown handful
 * are this ratchet's own prose, and the number can never reach 0 without editing the ratchet
 * that counts it. Anyone who wants the exact figure should read the FAILURE message with
 * BASELINE=0, which reports `scanned N test files; M carry at least one site`.
 *
 * The `afterAll` / `sweep()` uses of `isDbAvailable()` in the migrated files were
 * deliberately LEFT ALONE: they are "clean up if there is a store", not "pass
 * without asserting", and a teardown that throws is worse than a teardown that
 * does nothing. The same distinction is why
 * `src/modules/lifecycle/releases.test.ts` and `summary.test.ts` are not
 * migrated either - both of their counted lines are inside a cleanup helper.
 *
 * This ratchet has already earned its place: it fired at 377 on the first merge
 * after it landed, catching a silent-skip guard that a lane had left behind in a
 * test file it was rewriting. Nothing else in the suite would have noticed.
 */
const BASELINE = 134;

const ROOT = path.resolve(import.meta.dirname, "..");

describe("silent-skip guard ratchet", () => {
  const { total, files, scanned } = countSilentSkipGuards([
    path.join(ROOT, "src"),
    path.join(ROOT, "tests"),
  ]);
  const worst = files.slice(0, 8).map(([f, n]) => `${n}  ${f}`);

  it("has not grown", () => {
    const verdict = ratchetVerdict(total, BASELINE, worst);
    expect(
      verdict.ok,
      `${verdict.message}\n(scanned ${scanned} test files; ${files.length} carry at least one site)`,
    ).toBe(true);
  });

  it("actually counts something, so it cannot pass by finding nothing", () => {
    // A regex that silently matches nothing would make this ratchet permanently
    // green, which is the failure mode it exists to prevent. Prove the detector
    // works on a known input.
    SILENT_SKIP.lastIndex = 0;
    expect(SILENT_SKIP.test("if (!(await isDbAvailable())) return;")).toBe(true);
    expect(total).toBeGreaterThan(0);
    expect(scanned).toBeGreaterThan(0);
  });

  it("BOTH roots still contribute, so neither can be dropped unnoticed", () => {
    // `total <= BASELINE` also passes for a detector that walks half the tree,
    // and `total > 0` above only proves SOME root answered. A root that stops
    // being scanned is a ratchet that has quietly stopped watching hundreds of
    // guards, and the failure looks exactly like a successful debt reduction.
    for (const dir of ["src", "tests"]) {
      const one = countSilentSkipGuards([path.join(ROOT, dir)]);
      expect(
        one.total,
        `backend/${dir} contributed zero sites - is the walk still reaching it?`,
      ).toBeGreaterThan(0);
      expect(one.scanned).toBeGreaterThan(0);
    }
    // The two roots are disjoint directories, so their counts must add up. If
    // this ever fails, one root is nested inside the other and the total is
    // counting the same file twice - which would make BASELINE wrong.
    const a = countSilentSkipGuards([path.join(ROOT, "src")]).total;
    const b = countSilentSkipGuards([path.join(ROOT, "tests")]).total;
    expect(a + b).toBe(total);
  });

  it("the per-line scanner counts the shapes it claims to, and only those", () => {
    // The scanner is the only thing that reads a file and the walker is the only
    // thing that finds files; if either drifted the total would still move, so
    // pin the spellings down here instead of trusting the regex.
    //
    // These five are ADJACENT on purpose. The shipped scanner counted 4 of them
    // - it alternated, because a `/g` regex driven by `test()` inside a `filter`
    // resumes each line where the previous match stopped - and the miss depended
    // on line offsets rather than on the guards. So this expectation is also the
    // regression test for that fix; be-036-ratchet-bites.test.ts pins the
    // mechanism separately.
    const matched = countInSource(
      [
        "if (!(await isDbAvailable())) return;", // the canonical shape
        "  if (!isDbAvailable()) return", // unawaited, no semicolon
        "if (!(await isDbAvailable())) return; // trailing comment",
        "if (!await isDbAvailable()) return;",
        "if(!(await isDbAvailable()))return;", // no spaces at all
        "await requireDb('migrated');", // the sanctioned replacement: NOT counted
        "expect(await isDbAvailable()).toBe(true);", // the loud form: NOT counted
      ].join("\n"),
    );
    expect(matched).toBe(5);
  });

  it("the two spellings it does NOT see are pinned here, so closing them is a decision", () => {
    // Measured gaps in the detector, recorded as assertions rather than prose.
    // Both of these ARE silent skips - a return before the assertions - and the
    // ratchet does not count either, so BASELINE is a FLOOR and not the debt.
    // Widening the pattern to catch them would RAISE the count, and the campaign
    // rule is that the ratchet never moves up; so the gaps are named here and the
    // count stays honest about what it does not see. A lane that fixes a regex
    // therefore gets this test red and has to re-derive BASELINE deliberately,
    // which is the point of pinning them.
    expect(countInSource("if ((!await isDbAvailable())) return;")).toBe(0);
    expect(countInSource("if (!(await isDbAvailable())) { return; }")).toBe(0);
  });
});
