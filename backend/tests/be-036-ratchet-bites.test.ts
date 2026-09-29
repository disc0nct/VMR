/**
 * BE-036 - the silent-skip ratchet must be ABLE TO FAIL.
 *
 * The ratchet exists because a test that returns early when its dependency is
 * missing reports success having asserted nothing, and that failure is
 * invisible: a broken run is green. So the ratchet's own failure mode is the
 * same shape as the one it guards. Concretely, three ways the ratchet used to
 * be unfailable, all of which are closed here:
 *
 *   1. `expect(total).toBeLessThanOrEqual(BASELINE)` passes for a detector that
 *      finds NOTHING, because 0 <= BASELINE. (The "cannot pass by finding
 *      nothing" case in silent-skip.test.ts closes this for the live tree; this
 *      file closes it for the verdict function itself.)
 *   2. The only evidence the detector matched anything was a hard-coded string
 *      inside the file that asserts the detector works, so nothing tied the
 *      regex to a file that actually exists on disk.
 *   3. Nothing ever ran the ratchet's DECISION against a corpus where the
 *      honest answer is "no". A working ratchet and a ratchet that has stopped
 *      biting print the same green line.
 *
 * This file drives the SAME detector and the SAME verdict the ratchet uses
 * (both imported from silent-skip-detector.ts - not reimplemented here, because
 * a second copy of the count is a second number) over a corpus it builds in a
 * temp directory, and asserts:
 *
 *   - a planted guard IS found, through a real directory walk that has to
 *     recurse and has to filter, with a non-test sibling that must NOT count;
 *   - the file that counts zero is live input - putting a guard in it moves the
 *     number - so "zero" is a measurement and not a file the walker skipped;
 *   - the verdict says NO when the baseline is below the count, YES when it is at
 *     or above, and the two messages are different strings.
 *
 * Every negative claim is paired with its positive control in the same `it`,
 * because a guard that always answers false satisfies "nothing was counted"
 * forever. Nothing here reads the repository: the corpus is synthetic and in
 * TEMP, so this file is not a second opinion about the live tree (that is
 * silent-skip.test.ts's job) and cannot rot when a file is renamed.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  countSilentSkipGuards,
  ratchetVerdict,
  collectTestFiles,
  countInSource,
} from "./silent-skip-detector.js";

let root = "";
let guarded = "";
let migrated = "";

const GUARD = "if (!(await isDbAvailable())) return;";
const MIGRATED = "await requireDb('this case');";

beforeAll(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "vmr-be036-"));
  // Nested, so the walk has to RECURSE to reach it, and with a non-test sibling,
  // so the walk has to FILTER. Both are one-line changes that would otherwise
  // turn the count into zero without turning the suite red.
  const nested = path.join(root, "src", "modules", "deep");
  fs.mkdirSync(nested, { recursive: true });
  guarded = path.join(nested, "planted.test.ts");
  migrated = path.join(nested, "migrated.test.ts");
  fs.writeFileSync(
    guarded,
    [
      "// THREE real guards below, and two lines that are not guards at all but",
      "// that a text detector counts anyway. Both are planted deliberately: a",
      "// fixture holding only the easy case would make every number below",
      "// meaningless.",
      "async function a() {",
      `  ${GUARD}`,
      "}",
      "async function b() {",
      "  if (!isDbAvailable()) return",
      `  ${GUARD}`,
      "}",
      "// PROSE that spells the guard: counted, and wrong. That over-count is the",
      "// detector's documented false positive, and it is why the expectation",
      "// below is 5 and not 3.",
      `// ${GUARD}`,
      `export const canonical = ${JSON.stringify(GUARD)};`,
    ].join("\n"),
    "utf8",
  );
  fs.writeFileSync(
    migrated,
    [
      "async function a() {",
      `  ${MIGRATED}`,
      "}",
      "async function b() {",
      `  ${MIGRATED}`,
      "}",
    ].join("\n"),
    "utf8",
  );
  // A real TypeScript file that is NOT a test, holding the same guard. If the
  // include filter ever widened, this would silently inflate every baseline.
  fs.writeFileSync(
    path.join(nested, "helper.ts"),
    ["export function guard() {", `  ${GUARD}`, "}"].join("\n"),
    "utf8",
  );
});

afterAll(() => {
  if (root) fs.rmSync(root, { recursive: true, force: true });
});

describe("BE-036 - the silent-skip ratchet can fail", () => {
  it("finds a planted guard in a nested file, and not in a non-test sibling", () => {
    // Positive control AND negative claim in one corpus: the number only means
    // something because the same tree also holds a file that must not count.
    const found = collectTestFiles(root).map((f) => path.basename(f)).sort();
    expect(found).toEqual(["migrated.test.ts", "planted.test.ts"]);

    const counted = countSilentSkipGuards([root]);
    // 5 matched lines in planted.test.ts, of which 3 are real guards; the other
    // two are a comment that spells the shape and a string literal holding it.
    // Zero from migrated.test.ts, and zero from helper.ts, which is not a test.
    expect(counted.total).toBe(5);
    expect(counted.files).toEqual([["src/modules/deep/planted.test.ts", 5]]);
    expect(counted.scanned).toBe(2);
  });

  it("the file that counts zero is live input: a guard in it moves the number", () => {
    // Without this, "migrated.test.ts contributes 0" would be satisfied by a
    // detector that had simply stopped reading that file - the same absence one
    // level down.
    const original = fs.readFileSync(migrated, "utf8");
    const before = countSilentSkipGuards([root]);
    try {
      expect(before.files.some(([f]) => f.endsWith("migrated.test.ts"))).toBe(false);
      fs.writeFileSync(migrated, ["async function a() {", `  ${GUARD}`, "}"].join("\n"), "utf8");
      const after = countSilentSkipGuards([root]);
      expect(after.total).toBe(before.total + 1);
      expect(after.files).toContainEqual(["src/modules/deep/migrated.test.ts", 1]);
    } finally {
      fs.writeFileSync(migrated, original, "utf8");
    }
    // Restored, and the count is back where it started, so the case after this
    // one cannot be order-dependent on it.
    expect(countSilentSkipGuards([root]).total).toBe(before.total);
  });

  it("the ratchet says NO when the baseline is below the count", () => {
    // THE case this file exists for. A ratchet that has stopped biting prints
    // the same green line as one that is working, so its decision is asserted
    // directly, on a corpus where the honest answer is a failure.
    const real = countSilentSkipGuards([root]);
    expect(real.total).toBe(5);

    const under = ratchetVerdict(real.total, real.total - 1, ["5  src/modules/deep/planted.test.ts"]);
    expect(under.ok).toBe(false);
    // The message has to name both numbers and the file, because "the ratchet
    // failed" without them is not an actionable CI failure.
    expect(under.message).toContain(`rose from ${real.total - 1} to ${real.total}`);
    expect(under.message).toContain("requireDb()");
    expect(under.message).toContain("src/modules/deep/planted.test.ts");
  });

  it("the ratchet says YES at the baseline and above it - the other direction", () => {
    // Without this, `ok === false` in the case above could be satisfied by a
    // function that always answers false, which is the shape of every unfailable
    // test in this repository's history.
    expect(ratchetVerdict(3, 3).ok).toBe(true);
    expect(ratchetVerdict(3, 4).ok).toBe(true);
    expect(ratchetVerdict(0, 0).ok).toBe(true);
  });

  it("the failure message and the success message are different strings", () => {
    // A verdict that reported ok:true with a failure message (or the reverse)
    // would defeat anyone reading the CI log instead of the exit code.
    const bad = ratchetVerdict(9, 4);
    const good = ratchetVerdict(4, 9);
    expect(bad.ok).toBe(false);
    expect(good.ok).toBe(true);
    expect(bad.message).not.toBe(good.message);
    expect(good.message).toBe("4 of 9 sites");
  });

  it("a match on one line never hides the next line's match", () => {
    // The ratchet counted 348 on the tree as it stood WITH a `/g` regex driven
    // by `test()` inside a `filter`, which starts each line's search wherever the
    // previous match stopped. On real source that happens to be harmless (a guard
    // is always followed by a non-matching line, which resets the cursor), so
    // the count was right for a reason nobody wrote down. This corpus is the
    // case that breaks it: matching lines ADJACENT to each other.
    const adjacent = Array.from({ length: 5 }, () => GUARD).join("\n");
    expect(countInSource(adjacent)).toBe(5);

    // The OLD form, restated here on purpose: it is the only way to show the fix
    // fixed something. It misses 2 of those 5, and WHICH two it drops depends on
    // the offsets rather than on anything about the guards.
    const shippedForm = (src: string) => {
      const re = /if\s*\(\s*!\s*(?:\(\s*)?\s*(?:await\s+)?isDbAvailable\s*\(\s*\)\s*(?:\))?\s*\)\s*return\b/g;
      const n = src.split(/\r?\n/).filter((line) => re.test(line)).length;
      re.lastIndex = 0;
      return n;
    };
    expect(shippedForm(adjacent)).toBeLessThan(5);
  });
});
