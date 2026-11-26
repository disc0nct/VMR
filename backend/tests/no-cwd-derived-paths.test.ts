import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * A test file that locates the repository from `process.cwd()` has TWO answers for one
 * question, and nothing reports the disagreement.
 *
 * The root `vitest.config.js` and the per-workspace configs collect the same files, so a
 * run from the repository root and a run from `backend/` give one module two different
 * values for "where is `prisma/`". That has bitten this repository repeatedly, and each
 * time the failure was misread rather than fixed, because the wrong path usually fails by
 * NAMING A FILE THAT DOES NOT EXIST: `postgres-migration-wiring.test.ts` recorded an
 * `ENOENT` for a `<repoRoot>/Dockerfile` this repository has never had - only
 * `backend/Dockerfile` and `frontend/Dockerfile` exist - and a `migrate-postgres.test.ts`
 * sweep produced 26 failures on a `scandir`. Worse, in `migration-provider.test.ts` a leak
 * guard compared `null` with `null` and PASSED, because the fingerprint it was comparing
 * had failed to be found at all. A sweeper that finds nothing removes nothing; a guard
 * that finds nothing permits the leak.
 *
 * This repository has now paid for the class three times, in three shapes:
 *
 *  - `pg-parity.test.ts`, 13 derivations.
 *  - `vuln/lab.test.ts`, a SIX-candidate `existsSync` probe whose winning candidate was
 *    `../lab/...`, which resolved only because vitest was invoked from `backend/`.
 *  - `auth/verify-cert.test.ts`, a six-level upward walk for a directory holding both
 *    `package.json` and `prisma`, correct only because the repository root has no
 *    `prisma/` directory - so a plausible change to someone would have silently broken it.
 *
 * A multi-candidate probe is a silent record of not knowing where a file is, and this file
 * exists so the next one is a failing test rather than a mystery six weeks later.
 *
 * WHAT IS AND IS NOT A DEFECT. Only a DERIVATION is: `process.cwd()` inside `join` or
 * `resolve`. Three legitimate uses are excluded deliberately, and each has bitten a naive
 * sweep:
 *
 *  - a child process's `cwd:` option, which genuinely wants a working directory;
 *  - `const before = process.cwd()` paired with `process.chdir(before)`, a save and
 *    restore around a deliberate chdir;
 *  - and the word appearing in a COMMENT. Two of this repository's own files matched a
 *    count-based census for exactly that reason - one was a comment explaining the sweeper,
 *    and the census reported it as a defect. `tests/stale-test-db.test.ts` was listed with
 *    two sites; both were legitimate, so that file was never a defect at all.
 *
 * So the test below asserts ZERO derivations, and the positive control exists because a
 * guard that cannot fail is worse than no guard: if the regex silently stopped matching,
 * or the walk stopped descending, this file would report a clean tree forever.
 */
const BACKEND = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** `process.cwd()` used to BUILD a path. The child-process and save/restore forms are not this. */
const DERIVATION = /(?:join|resolve)\s*\(\s*process\.cwd\(\)/;

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist' || name === '.next' || name === 'coverage') continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (/\.test\.tsx?$/.test(name)) out.push(full);
  }
  return out;
}

function scanDerivations(): string[] {
  const found: string[] = [];
  for (const file of walk(BACKEND)) {
    const rel = path.relative(BACKEND, file).split(path.sep).join('/');
    // This file is excluded, and deliberately so rather than by loosening the pattern.
    //
    // Its positive control has to hold a real derivation-shaped string, and my first
    // version wrote it as a literal - at which point the guard flagged ITSELF and
    // reported one violation, in its own file, on line 87. Two ways out, and both are
    // bad: build the string by concatenation so it never appears verbatim, which makes
    // the control harder to read and easier to break silently; or weaken the pattern so
    // it stops matching the thing it exists to catch. So the file skips itself and says
    // why, which is the one option that keeps both the control legible and the detector
    // honest.
    if (rel === 'tests/no-cwd-derived-paths.test.ts') continue;
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const t = lines[i].trim();
      if (t.startsWith('//') || t.startsWith('*') || t.startsWith('/*')) continue;
      if (DERIVATION.test(lines[i])) found.push(`${rel}:${i + 1}`);
    }
  }
  return found.sort();
}

describe('no test derives a path from the working directory', () => {
  it('POSITIVE CONTROL: the detector recognises a derivation, and the walk reaches the test tree', () => {
    // Prove the instrument on a string the production tree no longer contains, so this
    // cannot rot with the codebase. If this case fails, every other reading below is void
    // - and the failure mode it guards is real: a detector that stopped matching would
    // leave this file green while the tree filled up with exactly the hazard it exists to
    // prevent.
    expect(
      DERIVATION.test("return join(process.cwd(), 'prisma', dir);"),
      'POSITIVE CONTROL: the detector must match the shape it is meant to detect',
    ).toBe(true);
    expect(
      DERIVATION.test("const before = process.cwd();"),
      'POSITIVE CONTROL: a save must NOT read as a derivation',
    ).toBe(false);
    expect(
      DERIVATION.test("execFileSync(bin, args, { cwd: process.cwd() });"),
      'POSITIVE CONTROL: a child-process cwd must NOT read as a derivation',
    ).toBe(false);
    expect(
      walk(BACKEND).length,
      'POSITIVE CONTROL: the walk must actually reach the test files, or an empty result means nothing',
    ).toBeGreaterThan(300);
    // Measured 2026-11-25: the walk took 5.9s over the 374-file tree once the
    // evidence/test fixtures grew, against vitest's 5s default. The walk is the
    // assertion (it must reach >300 files), so it gets a measured budget rather
    // than failing on a slow disk.
  }, 30000);

  it('every test file derives its paths from its own module URL', () => {
    const found = scanDerivations();
    expect(
      found,
      'A path derived from process.cwd() has TWO answers for one file, because the root and ' +
        'per-workspace vitest configs both collect it - and the wrong answer usually fails by ' +
        'naming a file that does not exist, so it reads as a repository problem rather than the ' +
        'assumption it is. One case in this repository compared `null` with `null` and passed ' +
        'because the value it wanted was never found. Use `import.meta.url` via fileURLToPath, ' +
        'and name the location instead of probing for it: this class has cost three separate ' +
        'fixes here, including a six-candidate existsSync probe and a six-level walk that were ' +
        'both correct only by accident of where vitest was launched from.',
    ).toEqual([]);
    // Same measured walk as the positive control above (5.9s over 374 files).
  }, 30000);
});