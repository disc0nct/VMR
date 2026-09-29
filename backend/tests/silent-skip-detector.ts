/**
 * The silent-skip DETECTOR, extracted so it can be driven against a corpus the
 * caller chooses.
 *
 * Why it is not inline in `silent-skip.test.ts` any more: that file could only
 * ever measure the ONE real tree, so the only thing pinning the detector was a
 * hard-coded string and a `total > 0` assertion. A detector that walked the
 * wrong directory, stopped recursing, or stopped matching the *current* spelling
 * of the guard would still have been green — and because the ratchet compares
 * `total <= BASELINE`, a detector that finds nothing is a detector that passes.
 * That is the "absence" defect class one level down from the one this module
 * exists to keep visible, so the counting is now a function over an explicit list
 * of roots and `be-036-ratchet-bites.test.ts` drives it over a corpus it builds.
 *
 * TWO THINGS THIS MODULE DELIBERATELY DOES NOT DO, because both would be a way
 * to make the number smaller without making a single test less vacuous:
 *
 *   1. It does not skip comment lines. Measured on the tree this was extracted
 *      from: of the sites counted in backend/tests/**, 10 are prose — a
 *      `// BE-036: these ten cases each began ...` note, sentences that quote the
 *      pattern to describe it, `silent-skip.test.ts`'s own positive-control string
 *      and failure-message template, and the fixtures in
 *      `be-036-ratchet-bites.test.ts` that plant the pattern on purpose. Those
 *      are not guards, so the true remaining debt is lower than the number, and
 *      the number can never reach 0 on its own. Excluding them would be a more
 *      accurate count, but it would also mean the ratchet's own documentation
 *      decided how much debt the repository appears to have.
 *   2. It does not try to parse TypeScript. A real parser would also answer
 *      "is this line code?", and then the count would depend on which parser
 *      the project happened to install.
 *
 * So the count is a TEXT count, honestly labelled, and the floor is documented
 * rather than engineered away.
 *
 * MEASURED GAPS, pinned as assertions in silent-skip.test.ts so that closing one
 * is a deliberate act rather than an accident. Both of these are real silent
 * skips — a `return` before the assertions — and the detector sees neither:
 *
 *     if ((!await isDbAvailable())) return;      // the extra paren pair
 *     if (!(await isDbAvailable())) { return; } // braces around the return
 *
 * So BASELINE undercounts. It is a floor, not the debt, and anyone quoting the
 * number as "the number of unfailable tests" is quoting a lower bound.
 */
import fs from "node:fs";
import path from "node:path";

/**
 * `if (!(await isDbAvailable())) return;` and the shapes around it: an extra
 * paren pair, an unawaited probe, a bare `return` with no semicolon, and a
 * trailing comment after the semicolon.
 */
export const SILENT_SKIP = /if\s*\(\s*!\s*(?:\(\s*)?\s*(?:await\s+)?isDbAvailable\s*\(\s*\)\s*(?:\))?\s*\)\s*return\b/g;

/** The same shape with a bare `return` at end of line, and the throwless variants. */
export const ALSO_SILENT = /if\s*\(\s*!\s*(?:\(\s*)?\s*(?:await\s+)?isDbAvailable\s*\(\s*\)\s*(?:\))?\s*\)\s*(?:return|return;)\s*$/gm;

/** Every `*.test.ts` / `*.test.tsx` file under `dir`, recursively. */
export function collectTestFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "dist" || entry.name === ".next") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) collectTestFiles(full, out);
    else if (/\.test\.tsx?$/.test(entry.name)) out.push(full);
  }
  return out;
}

/**
 * Matched lines in ONE file. Scanned line by line rather than by two whole-file
 * regex passes because the two patterns overlap on the same construct, and
 * summing two passes double-counts it.
 *
 * `lastIndex` is reset BEFORE every test, and that is a FIX, not a style
 * choice. Both patterns are `/g`, and `RegExp.prototype.test` on a global regex
 * advances `lastIndex` on a hit and leaves it at 0 on a miss, so the shipped
 * form (`filter(line => RE.test(line) || RE2.test(line))`, reset after the loop)
 * began each line's search wherever the previous HIT had stopped. Measured on a
 * corpus of 5 matching lines where 4 of them follow a match, the shipped form
 * counted 3 and this one counts 5 — the alternation is decided by line OFFSETS,
 * not by anything about the guards.
 *
 * It does not change the number on the tree as it stands: re-counting every
 * tracked test file at HEAD gives 348 both ways, because in real source a guard
 * is always followed by a non-matching line, which resets the cursor. So the bug
 * was LATENT there, not absent — which is a worse thing to leave in place than
 * a live one, because the count is right for a reason nobody wrote down and
 * stops being right the moment two guards sit next to each other.
 */
export function countInSource(src: string): number {
  let n = 0;
  for (const line of src.split(/\r?\n/)) {
    SILENT_SKIP.lastIndex = 0;
    ALSO_SILENT.lastIndex = 0;
    if (SILENT_SKIP.test(line) || ALSO_SILENT.test(line)) n += 1;
  }
  SILENT_SKIP.lastIndex = 0;
  ALSO_SILENT.lastIndex = 0;
  return n;
}

export type GuardCount = {
  total: number;
  /** Files with at least one site, worst first. */
  files: Array<[string, number]>;
  /** Files scanned, whether or not they carry a site. */
  scanned: number;
};

/** Count every silent-skip site under each root in turn. */
export function countSilentSkipGuards(roots: string[]): GuardCount {
  const perFile: Array<[string, number]> = [];
  let total = 0;
  let scanned = 0;
  for (const root of roots) {
    for (const f of collectTestFiles(root)) {
      scanned += 1;
      const n = countInSource(fs.readFileSync(f, "utf8"));
      if (n > 0) {
        total += n;
        perFile.push([path.relative(root, f).replace(/\\/g, "/"), n]);
      }
    }
  }
  perFile.sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return { total, files: perFile, scanned };
}

export type RatchetVerdict = { ok: boolean; message: string };

/**
 * The ratchet's DECISION, as a value, so a caller can assert on the decision
 * and not on the tree. This is the function that has to be able to say "no":
 * everything else in the module only ever counts.
 */
export function ratchetVerdict(total: number, baseline: number, detail: string[] = []): RatchetVerdict {
  if (total <= baseline) return { ok: true, message: `${total} of ${baseline} sites` };
  return {
    ok: false,
    message:
      `silent-skip guards rose from ${baseline} to ${total}.\n` +
      `A new \`if (!(await isDbAvailable())) return;\` makes a test report success ` +
      `without asserting anything. Use requireDb() from tests/require-db.ts, which ` +
      `throws on a missing DATABASE_URL and retries a contended probe instead of ` +
      `skipping.\n` +
      `If you legitimately removed guards, lower BASELINE (currently ${baseline}) in ` +
      `the same commit and name the files you migrated.` +
      (detail.length ? `\nWorst offenders now:\n${detail.map((d) => `    ${d}`).join("\n")}` : ""),
  };
}
