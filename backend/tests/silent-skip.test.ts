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
 */
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";

/**
 * Counted by this detector across backend/src and backend/tests.
 *
 * 376 at introduction. 372 next: the two package-mirror suites were migrated to
 * requireDb() and the mirror-seam rewrite removed the rest. An ad-hoc scan said
 * 373 at introduction, missing the `return;` variant and lines carrying a
 * trailing comment - the detector's own number is the baseline, because a
 * baseline that disagrees with the thing enforcing it is worse than none.
 *
 * 348 now, and the drop is LARGER than the 18 sites this lane migrated, which is
 * the measurement worth recording: re-running the detector after the edits reads
 * 348 where the committed baseline claimed 372, so the baseline was itself 6
 * stale (over-counted) before this pass. The lesson is the one this file already
 * states - a baseline that disagrees with the thing enforcing it is worse than
 * none - and it is why the number below is the detector's own output on the
 * current tree rather than an arithmetic adjustment.
 *
 * Migrated in this pass, all to `requireDb()` (which cannot return a boolean, so
 * there is nothing a caller could skip with):
 *   src/modules/vuln/bulk.test.ts                  (2)
 *   src/modules/vuln/kb-reverse-search.test.ts      (1)
 *   src/modules/vuln/search-exactness.test.ts       (3)
 *   src/modules/vuln/severity-case.test.ts          (1)
 *   src/modules/vuln/severity-scope.test.ts         (1)
 *   src/modules/posture/posture-lifecycle.test.ts  (10)
 * The `afterAll` / `sweep()` uses of `isDbAvailable()` in those files were
 * deliberately LEFT ALONE: they are "clean up if there is a store", not "pass
 * without asserting", and a teardown that throws is worse than a teardown that
 * does nothing. The same distinction is why
 * `src/modules/lifecycle/releases.test.ts` and `summary.test.ts` were not
 * migrated either - both of their counted lines are inside a cleanup helper.
 *
 * This ratchet has already earned its place: it fired at 377 on the first merge
 * after it landed, catching a silent-skip guard that a lane had left behind in a
 * test file it was rewriting. Nothing else in the suite would have noticed.
 */
const BASELINE = 348;

const ROOT = path.resolve(import.meta.dirname, "..");

const SILENT_SKIP = /if\s*\(\s*!\s*(?:\(\s*)?\s*(?:await\s+)?isDbAvailable\s*\(\s*\)\s*(?:\))?\s*\)\s*return\b/g;

/** The same shape with a bare `return` and no semicolon, and the throwless variants. */
const ALSO_SILENT = /if\s*\(\s*!\s*(?:\(\s*)?\s*(?:await\s+)?isDbAvailable\s*\(\s*\)\s*(?:\))?\s*\)\s*(?:return|return;)\s*$/gm;

function walk(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "dist") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (/\.test\.tsx?$/.test(entry.name)) out.push(full);
  }
  return out;
}

function countGuards(): { total: number; files: number; worst: Array<[string, number]> } {
  const files = [...walk(path.join(ROOT, "src")), ...walk(path.join(ROOT, "tests"))];
  let total = 0;
  const perFile: Array<[string, number]> = [];
  for (const f of files) {
    const src = fs.readFileSync(f, "utf8");
    SILENT_SKIP.lastIndex = 0;
    ALSO_SILENT.lastIndex = 0;
    // The two patterns overlap on the same construct, so count the union per
    // file by scanning line by line rather than summing two regex passes.
    const n = src
      .split(/\r?\n/)
      .filter((line) => SILENT_SKIP.test(line) || ALSO_SILENT.test(line)).length;
    SILENT_SKIP.lastIndex = 0;
    ALSO_SILENT.lastIndex = 0;
    if (n > 0) {
      total += n;
      perFile.push([path.relative(ROOT, f).replace(/\\/g, "/"), n]);
    }
  }
  perFile.sort((a, b) => b[1] - a[1]);
  return { total, files: perFile.length, worst: perFile.slice(0, 8) };
}

describe("silent-skip guard ratchet", () => {
  const { total, files, worst } = countGuards();

  it("has not grown", () => {
    expect(
      total,
      `silent-skip guards rose from ${BASELINE} to ${total} across ${files} files.\n` +
        `A new \`if (!(await isDbAvailable())) return;\` makes a test report success ` +
        `without asserting anything. Use requireDb() from tests/require-db.ts, which ` +
        `throws on a missing DATABASE_URL and retries a contended probe instead of ` +
        `skipping.\n` +
        `If you legitimately removed guards, lower BASELINE (currently ${BASELINE}) in ` +
        `the same commit and name the files you migrated. Worst offenders now:\n` +
        worst.map(([f, n]) => `    ${n}  ${f}`).join("\n")
    ).toBeLessThanOrEqual(BASELINE);
  });

  it("actually counts something, so it cannot pass by finding nothing", () => {
    // A regex that silently matches nothing would make this ratchet permanently
    // green, which is the failure mode it exists to prevent. Prove the detector
    // works on a known input.
    const known = "if (!(await isDbAvailable())) return;";
    SILENT_SKIP.lastIndex = 0;
    expect(SILENT_SKIP.test(known)).toBe(true);
    expect(total).toBeGreaterThan(0);
  });
});
