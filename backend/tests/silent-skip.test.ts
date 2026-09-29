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
 * 324 now, and the arithmetic is stated in full because this number is the one
 * thing a reader of the ledger is entitled to trust:
 *
 *   348  the count on the tree as it was (re-counted at HEAD with the FIXED
 *         scanner below: also 348, so the two agree there)
 *  - 30  real guards migrated to requireDb() this pass, all in backend/tests/**,
 *         which is that directory's whole remaining debt
 *  +  6  lines in this ratchet's own two test files that quote the pattern on
 *         purpose: the 5-shape table here, the planted `GUARD` constant and the
 *         bare-return fixture line in be-036-ratchet-bites.test.ts
 *  ----
 *   324
 *
 * So of the 324, exactly ZERO are unfailable guards in backend/tests/**. The
 * 10 this ratchet counts inside that directory are its own prose and fixtures -
 * the header above, the failure-message template, the `known` positive-control
 * string, the shape table, the planted corpus, and the header of
 * `require-db.test.ts`. The detector deliberately does not skip comment lines
 * (see silent-skip-detector.ts for the two reasons it does not), so the true
 * number of unfailable guards left in the repository is 314, and this number can
 * never reach 0 without editing the ratchet that counts it.
 *
 * THE +6 IS THE PRICE OF BEING ABLE TO SEE, and both halves are named rather
 * than absorbed. The `lastIndex` fix in silent-skip-detector.ts is the one worth
 * reading: the shipped scanner used a `/g` regex with `test()` inside a
 * `filter`, so each line's search began wherever the previous MATCH had stopped.
 * Re-counting every tracked test file at HEAD gives 348 both ways, because in
 * real source a guard is always followed by a non-matching line - so the bug was
 * LATENT, correct for a reason nobody wrote down. It stops being correct the
 * moment two matching lines sit next to each other, which is exactly what a
 * shape table is. Fixing a counter that undercounts is not "lowering the
 * ratchet": it is the number finally being the number, and it is stated here
 * because a baseline that quietly absorbs a fix to its own instrument is the
 * failure this file was written to prevent.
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
 * WHAT IS LEFT IN backend/tests/** IS NOT DEBT, AND THE COUNT SAYS SO ONLY IF YOU
 * KNOW IT: 10 of the 324 are this ratchet's own prose and fixtures - the header
 * above, the failure-message template, the `known` positive-control string, the
 * shape table in this file, the planted corpus in be-036-ratchet-bites.test.ts,
 * and the header of `require-db.test.ts`. The detector deliberately does not
 * skip comment lines (see silent-skip-detector.ts for the two reasons it does
 * not), so the true number of unfailable guards left is 314, and this number
 * can never reach 0 without editing the ratchet that counts it.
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
const BASELINE = 324;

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
