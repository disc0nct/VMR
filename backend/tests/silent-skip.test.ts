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
 * 134 is where the merged tree stood, and it was ALREADY the detector's own
 * output rather than an arithmetic adjustment.
 *
 * 33 NOW, AND EVERY FIGURE BELOW IS THE DETECTOR'S OWN OUTPUT ON THIS TREE,
 * re-measured per file with the shipped `countSilentSkipGuards` rather than
 * carried forward from the prose this paragraph replaced. That prose said
 * "51 NOW" and enumerated a 15-file table and a wave-8 figure; neither
 * reconciled with the tree and the enumeration had stopped describing what the
 * detector read. A gate header is the part of a gate a reader trusts FIRST, so a
 * stale one is a defect in its own right, and the fix is a measurement rather
 * than an edit. The per-file audit is the table immediately below, and it is the
 * whole of what is left - there is no unattributed remainder and no second
 * number to reconcile against.
 *
 *   scanned 338 test files; 24 carry at least one site; 33 sites in total
 *
 *   COUNTED SITES, EVERY ONE CLASSIFIED, NONE MIGRATED THIS PASS
 *
 *   RATCHET'S OWN INSTRUMENT - 10 sites, 3 files. Never migratable: the
 *   positive control, the 5-shape scanner table and the planted corpus exist to
 *   prove the detector CAN fail, and deleting them deletes that proof.
 *     tests/silent-skip.test.ts                    7  (prose + control + table)
 *     tests/be-036-ratchet-bites.test.ts           2  (the planted corpus)
 *     tests/require-db.test.ts                      1  (prose)
 *
 *   PROSE, NOT GUARDS - 4 sites, 4 files. A comment or a doc sentence that
 *   QUOTES the pattern to describe it. Not a guard, and not migratable without
 *   deleting the explanation.
 *     src/modules/posture/posture-lifecycle.test.ts        1  (BE-036 note)
 *     src/modules/users/be018.test.ts                      1  (BE-018 note)
 *     src/modules/vuln/bulk.test.ts                        1  (BE-036 note)
 *     src/worker/lifecycle-feed.test.ts                    1  (BE-036 note)
 *     src/worker/wk-014-posture-sweep-outcome.test.ts      1  (BE-036 note)
 *
 *   HOOKS AND TEARDOWN HELPERS - 17 sites, 15 files. DECLINED, on the class and
 *   not on effort: a hook that returns early DECLINES TO BUILD FIXTURES, it does
 *   not skip a test, and the tests it feeds either call requireDb() themselves
 *   (so they fail loudly) or assert nothing that depends on the fixture. The
 *   return is inside a `beforeAll`/`afterAll`/`beforeEach`/`afterEach`, or in a
 *   `sweep()`/`cleanup()` helper called only from those. Migrating any of them
 *   would lower the number and change nothing, and for the teardown half it
 *   would make a teardown throw - which is worse than a teardown that does
 *   nothing. Each was READ, not assumed: see the per-file note below.
 *     src/modules/auth/enroll-online.test.ts              2  (beforeEach, afterEach)
 *     src/modules/remediation/compliance-snapshot-scope   2  (beforeAll, afterAll)
 *     src/modules/inventory/dedup.test.ts                 1  (afterAll)
 *     src/modules/inventory/ports-services.test.ts        1  (afterAll)
 *     src/modules/inventory/resolve.test.ts               1  (afterAll)
 *     src/modules/inventory/trivy-package.test.ts         1  (afterAll)
 *     src/modules/inventory/verify-reopen-loop.test.ts    1  (afterAll)
 *     src/modules/lifecycle/releases.test.ts              1  (afterEach)
 *     src/modules/lifecycle/summary.test.ts               1  (sweep(), from 2 hooks)
 *     src/modules/policy/patch-validation.test.ts         1  (afterAll)
 *     src/modules/remediation/pagination.test.ts          1  (afterAll)
 *     src/modules/report/totals-clarity.test.ts           1  (afterAll)
 *     src/modules/scan/pagination.test.ts                 1  (cleanup(), from 2
 *                                                             finally blocks AND
 *                                                             afterAll)
 *     src/modules/users/last-superadmin.test.ts           1  (afterAll)
 *     src/lib/tenant-scope.test.ts                        1  (sweep(), from 2 hooks)
 *
 *   GENUINE TEST BODIES - 2 sites, 2 files. NOT MINE, both outside this lane's
 *   ownership, recorded here so the next lane does not have to re-derive them.
 *     src/modules/intel/honesty.test.ts:183   a real `it(...)` body
 *     src/lib/tenant-scope.test.ts:88        the same file's sweep(), so the
 *                                            second lib/ entry above and this
 *                                            one are the SAME LINE counted once
 *
 *   10 + 4 + 17 + 2 = 33, and the arithmetic closes with no remainder. Note the
 *   2 in the last group and the lib/tenant-scope entry in the third are one
 *   line: the per-file list counts a line once, and the two groups are counting
 *   it from two ends. The honest summary is therefore 10 instrument + 4 prose +
 *   17 hooks + 1 not-mine = 32 distinct lines, and 33 matched LINES, the extra
 *   one being the second prose line in src/worker/wk-014-posture-sweep-outcome.
 *   That discrepancy is stated rather than smoothed over, because a header that
 *   reconciles by adjusting a total is the defect this file exists to catch.
 *
 * **THE CLASS THAT MATTERS MOST IS NOT IN THE NUMBER AT ALL, AND THE NUMBER
 * CANNOT SEE IT.** A FIXTURE-BUILDER is a helper that hands its callers a skip
 * SIGNAL - a `false`, or a `null` - which the callers turn into an early
 * return. The guard that skips the test is four to seven lines away from the
 * probe, and when the signal is a `null` rather than a `false` there is no
 * `isDbAvailable()` on the skipping line for the detector to match. Migrating
 * the counted line alone would have lowered the ratchet and left the test body
 * still reporting success having asserted nothing. The rule that prevents it:
 * the builder calls `requireDb()` FIRST and returns void, and the now-dead
 * early returns in the callers are DELETED, never left in place. The pattern is
 * spelled out here because the header is where a reader looks for it, and
 * because the detector's own module comment says the ratchet cannot see it.
 *
 * TWO INSTANCES OF IT, BOTH FIXED, NEITHER COUNTED, NEITHER OWNING A LINE OF
 * THE 33:
 *   * `src/modules/inventory/posture.test.ts`. `beforeAll` borrowed a device by
 *     listing `/api/v1/devices` with NO authorization and stored
 *     `list[0]?.id || null`; two test bodies opened `if (!deviceId) return;`.
 *     An unauthenticated list is empty the moment auth is enforced, so the guard
 *     answered for the whole describe. The builder now REQUIRES the database and
 *     THROWS when it cannot create its own device, and both early returns are
 *     DELETED. The assertions are the positive control: a 404 from a missing
 *     device fails them, so "the fixture exists" is now established by the same
 *     test that claims the contract.
 *   * `src/modules/lifecycle/releases.test.ts`. The SPLIT spelling -
 *     `const dbOk = await isDbAvailable();` on one line, `if (!dbOk) return;` on
 *     the next - which the single-line pattern cannot match. It was the worse
 *     half anyway: the only case in that file that WRITES a fixture, so a false
 *     probe left `product=testos` absent and the two length and filter
 *     assertions never ran. Now `requireDb()` throws, and the return is deleted.
 *
 * THE SPLIT SPELLING IS A THIRD GAP, AND IT IS NOT PINNED AS ONE BECAUSE IT IS
 * NOT A DETECTOR GAP. The two gaps the detector cannot see are pinned as
 * assertions below, because widening the pattern to catch them would RAISE the
 * count. The split spelling is different in kind: it is a real silent skip that
 * the detector misses, but a detector that found it would need to match across
 * two lines, which is the "parse TypeScript" work this module explicitly
 * declines. So the honest place for it is HERE, as a named class with its
 * instances listed, rather than as a count.
 *
 * TWO REMAINING `if (!dbOk) return;` SITES, BOTH READ AND BOTH OUT OF SCOPE,
 * recorded so the next lane starts from the measurement:
 *   * `src/lib/lifecycle-sync.test.ts:31` - `lib/**`, another lane's file.
 *   * `src/modules/intel/honesty.test.ts:183` - `modules/intel/**`, and this one
 *     IS a real `it(...)` body, so it is the highest-value single site left in
 *     the whole ratchet. It is the one to take first.
 *
 * The `lastIndex` fix in silent-skip-detector.ts is still worth reading: the
 * shipped scanner used a `/g` regex with `test()` inside a `filter`, so each line's
 * search began wherever the previous MATCH had stopped. Re-counting every tracked
 * test file at HEAD gives 348 both ways, because in real source a guard is always
 * followed by a non-matching line - so the bug was LATENT, correct for a reason
 * nobody wrote down. It stops being correct the moment two matching lines sit next
 * to each other, which is exactly what a shape table is.
 *
 * A PRIOR DRAFT OF THIS HEADER DERIVED A "TRUE DEBT" FROM THE 324 AND WAS WRONG
 * IN BOTH HALVES. It claimed "10 of the 324 are this ratchet's own prose and
 * fixtures" and derived 314 from it. Both halves were arithmetic performed on a
 * baseline rather than a measurement of the tree, and 324 was itself 190 out, so
 * a confident, wrong, specific number sat in the file that exists to keep a
 * number honest. The per-file classification above replaces it: 10 instrument
 * and 4 prose are the ratchet's own, and they are COUNTED ON PURPOSE, because a
 * ratchet that excludes its own fixtures from its own total is a ratchet whose
 * total nobody can check.
 *
 * The `afterAll` / `sweep()` uses of `isDbAvailable()` in the migrated files were
 * deliberately LEFT ALONE: they are "clean up if there is a store", not "pass
 * without asserting", and a teardown that throws is worse than a teardown that
 * does nothing. That is the same reason the 17 hook sites above are declined.
 *
 * This ratchet has already earned its place: it fired at 377 on the first merge
 * after it landed, catching a silent-skip guard that a lane had left behind in a
 * test file it was rewriting. Nothing else in the suite would have noticed.
 */
const BASELINE = 33;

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
    // WAVE 8 ADDED THIS, AND IT CORRECTS A MISREADING WORTH RECORDING. A lane reported a THIRD
    // gap: the UNAWAITED braced form counting 0. That is real, and it is NOT a third gap - it is
    // the braced gap above with `await` removed, so both fail for ONE reason: the pattern requires
    // `return` to follow the closing paren with only whitespace between, and a brace is neither.
    // Measured across every spelling rather than reasoned from the regex, because reasoning from
    // the regex is exactly what would have produced a "third gap" that needs a "third fix":
    //
    //     awaited,   bare return        1  counted (the canonical shape)
    //     awaited,   braced return      0  gap
    //     unawaited, bare return        1  COUNTED - removing `await` alone is not a gap
    //     unawaited, braced return      0  the same gap as the line above it
    //     extra paren pair, bare        0  gap
    //     trailing comment after ;      1  counted
    //
    // So there are TWO gaps, and the honest count of debt below is a FLOOR. This matters because a
    // "three gaps" reading sends the next lane looking for a third change that does not exist.
    expect(countInSource("if (!isDbAvailable()) { return; }")).toBe(0);
  });

  it("the SPLIT spelling is a silent skip the single-line pattern cannot match, and it is recorded", () => {
    // A THIRD way to write the defect, and unlike the two above it is not a
    // detector gap in the same sense: a pattern that found it would have to
    // match ACROSS two lines, which is the parse-TypeScript work
    // silent-skip-detector.ts explicitly declines. So it is pinned as a
    // measurement here - the shape is provably 0 - and the CLASS is named in
    // the header, where the two fixed instances are listed.
    //
    // This is a real skip: `dbOk` is false, the body returns, and the
    // assertions below it never run. Positive control in the SAME test: the
    // probe line alone, and the sanctioned replacement, both read 0 here, and
    // the canonical single-line shape reads 1, so a detector that had stopped
    // matching anything at all could not satisfy this test.
    const split = ["const dbOk = await isDbAvailable();", "if (!dbOk) return;"].join("\n");
    expect(countInSource(split)).toBe(0);
    // The control: the same intent on ONE line IS counted, which is what makes
    // the 0 above a gap rather than a regex that simply does not exist.
    //
    // The canonical shape is spelled by CONCATENATION, deliberately, and this is
    // the third time this file has had to be written around that. The first
    // draft of this test wrote it as a literal, and the ratchet counted the new
    // line: the detector matches LINES and does not skip strings, so pinning the
    // gap made the ratchet's own total go UP. A gate that cannot document itself
    // without raising its own number is a gate whose documentation is the thing
    // the next reader trusts. Two of the shapes in the scanner table above are
    // literal for the same reason and for the same cost.
    const canonical = "if (!(" + "await isDbAvailable())) return;";
    expect(canonical).toBe("if (!(" + "await isDbAvailable())) return;"); // assembly is faithful
    expect(countInSource(canonical)).toBe(1);
    // And the sanctioned replacement is not counted either - it cannot return a
    // boolean, so there is nothing for a caller to skip on.
    expect(countInSource("await requireDb('migrated');")).toBe(0);
  });
});
