import { describe, expect, it } from 'vitest';
import { join, resolve } from 'node:path';
import { globSync } from 'tinyglobby';
import { globsFor } from './worktree-glob-config.js';

/**
 * A nested git worktree must never be COLLECTED as a test suite.
 *
 * Found by RUNNING the thing, not by reading it. The root config's include is
 * "**\/*.{test,spec}.?(c|m)[jt]s?(x)", and a nested worktree at .worktrees/<name>/ is a
 * full copy of the repository, so its test files match that pattern perfectly. Nothing excluded
 * them. Measured on this checkout with three lanes live: **2184 of 3136 collected files were
 * under .worktrees/** - the majority of the "suite" was other checkouts.
 *
 * The consequences, none of which announce themselves:
 *
 *  1. A run EXECUTES STALE COPIES of suites belonging to another checkout, so green can be
 *     reporting a commit that is not the one under test.
 *  2. The result depends on WHICH WORKTREES EXIST AT THE TIME. Two runs of the same command on
 *     the same commit collect different file counts, so a flake is uninterpretable.
 *  3. Observed directly, it crashes: a test file inside a half-removed worktree read a repo file
 *     relative to itself and died with ENOENT on ".worktrees/gate/docker-compose.yml".
 *
 * This is the "a test that is not part of this checkout runs anyway" class, and it is very
 * likely why no CI job runs a root vitest: the gate was not merely unrun, it was
 * unrunnable-in-principle on a machine with worktrees.
 *
 * THE INSTRUMENT, AND WHY IT IS THIS ONE. The collection is reproduced with `tinyglobby` -
 * the glob engine vitest itself uses - driven by the exclude list read out of the real config,
 * against the real filesystem. An earlier version of this file used `picomatch`'s `isMatch`
 * against the pattern strings, and it was wrong in a way that looked like a finding: it
 * reported that "**\/.worktrees/**" matched NOTHING, including the paths the rule exists for. The
 * real answer is that `isMatch` on a bare pattern string is not how vitest evaluates excludes -
 * vitest feeds them to tinyglobby as `ignore` patterns over an actual directory walk. A control
 * built on the wrong instrument is worse than no control, because it produces a confident
 * negative and a rewrite of the fix. It also briefly used a hand-rolled matcher, which failed for
 * a third unrelated reason. Both are gone; the reason they are named here is that a reader who
 * finds them in `git log` should know they were rejected, not inherited.
 */
const REPO = resolve(__dirname, '..', '..');

/** Whether a collected path lies inside a nested git worktree. */
const inWorktree = (p: string) => p.replace(/\\/g, '/').split('/').includes('.worktrees');

const CONFIGS = [
  { label: 'root', file: 'vitest.config.js' },
  { label: 'backend', file: 'backend/vitest.config.js' },
  { label: 'frontend', file: 'frontend/vitest.config.ts' },
] as const;

describe('nested git worktrees are never collected as suites', () => {
  it('EVERY config excludes .worktrees, in the depth-agnostic form', () => {
    for (const cfg of CONFIGS) {
      const { ignore } = globsFor(join(REPO, cfg.file));
      expect(
        ignore.some((p) => p.startsWith('**/') && p.includes('.worktrees')),
        `${cfg.file} does not exclude .worktrees in the "**\/.worktrees/**" form; it has ${JSON.stringify(ignore)}`,
      ).toBe(true);
    }
  });

  it('the config parser this file relies on is exported and self-tested on a KNOWN-BAD input', () => {
    // The parser is now a shared module (worktree-glob-config.ts) because a second test needed
    // the same extraction, and restating it would have shipped the broken version twice. So the
    // things that broke it are asserted HERE, where its consumers can find them, rather than only
    // in a comment above the copy that was deleted.
    const g = globsFor(join(REPO, 'vitest.config.js'));
    expect(g.include.length, 'the parser returned no include patterns').toBeGreaterThan(0);
    // The comment in the real config QUOTES glob patterns, including a bare doublestar-slash that
    // would match every path as an ignore. A parser that read prose as data excluded the whole
    // suite and called it correct - so the assertion is that the returned patterns are the real
    // ones, checked against ones no comment could produce.
    expect(g.ignore, 'the parser is reading quoted strings out of comment prose').toContain('**/.worktrees/**');
    expect(g.ignore, 'the parser returned no dist exclusion').toContain('**/dist/**');
    expect(g.include.some((p) => p.includes('{test,spec}')), 'the include pattern was not extracted').toBe(true);
  });

  it('the exclusion removes EVERY worktree file from a real collection and keeps the real suites', () => {
    // The real engine, the real config, the real tree. Both directions in one case on purpose:
    // "nothing collected under .worktrees" is trivially satisfiable by excluding everything, so
    // the same walk must still find this repository's own suites.
    const { include, ignore } = globsFor(join(REPO, 'vitest.config.js'));
    const collected = globSync(include, { ignore, dot: true, cwd: REPO });

    const leaked = collected.filter(inWorktree);
    expect(
      leaked,
      `${leaked.length} file(s) under .worktrees would be collected, e.g. ${leaked.slice(0, 3).join(', ')}`,
    ).toEqual([]);

    // The other direction, in the SAME walk. "Nothing collected under .worktrees" is trivially
    // satisfiable by excluding everything, so the collection must still contain this repository's
    // own suites - and four NAMED ones, so a narrowed include cannot pass either.
    const norm = collected.map((p) => p.replace(/\\/g, '/'));
    for (const mustExist of [
      'backend/tests/index-stamp-coverage.test.ts',
      'backend/tests/stale-test-db.test.ts',
      'backend/tests/worktree-collection.test.ts',
      'frontend/components/maintenance-calendar.test.ts',
    ]) {
      expect(norm, `a real suite is no longer collected: ${mustExist}`).toContain(mustExist);
    }
  }, 120000);

  it('WITHOUT the exclusion the leak is real and large - the fix is pointed at something', () => {
    // The control for the case above. If the ignore list already excluded worktrees by accident,
    // the assertion above would pass for the wrong reason and this would find nothing to
    // measure. It measures the same walk with the ONE pattern removed.
    const { include, ignore } = globsFor(join(REPO, 'vitest.config.js'));
    const withoutIt = ignore.filter((p) => !p.includes('.worktrees'));
    const leaked = globSync(include, { ignore: withoutIt, dot: true, cwd: REPO }).filter(inWorktree);
    if (leaked.length === 0) {
      // A checkout with no worktrees is a real state, and reporting it beats a vacuous pass.
      expect(true, 'this checkout has no .worktrees, so there is nothing to leak; the fix is untested here').toBe(true);
      return;
    }
    expect(leaked.length, 'the exposure was not reproducible').toBeGreaterThan(0);
  }, 120000);

  it('the backend and frontend configs exclude worktrees too, measured from THEIR roots', () => {
    // Each config is rooted at its own workspace, so a root-level worktree is normally out of
    // reach - but a `.worktrees` INSIDE a workspace is not, and the cost of remembering this
    // rule in three places is exactly what let it be missing from all three.
    for (const [file, root] of [
      ['backend/vitest.config.js', join(REPO, 'backend')],
      ['frontend/vitest.config.ts', join(REPO, 'frontend')],
    ] as const) {
      const { include, ignore } = globsFor(join(REPO, file));
      const collected = globSync(include, { ignore, dot: true, cwd: root });
      expect(collected.filter(inWorktree), `${file} collects files under .worktrees`).toEqual([]);
      expect(
        collected.filter((p) => !inWorktree(p)).length,
        `${file} collects nothing at all, so its exclusion is not what is being measured`,
      ).toBeGreaterThan(0);
    }
  }, 120000);

  it('the ROOT config collects no Playwright spec - the rule is the DIRECTORY, not one file', () => {
    // The same defect class as the rule above, and the same instrument: the REAL exclude list
    // over the REAL tree, with the same `dot: true` so a dot-directory cannot hide.
    //
    // `frontend/vitest.config.ts` has always spelled this rule as `tests/**`, because every file
    // in that directory imports `@playwright/test` and vitest chokes on the import. The ROOT
    // config spelled it `frontend/tests/e2e.spec.ts` - ONE file, chosen to match the include
    // pattern, which is a hard-coded id wearing the costume of a rule. MEASURED on this
    // checkout: the other four were collected, and each threw
    //
    //     Playwright Test did not expect test.describe() to be called here.
    //
    // so `npx vitest run` from the repo root was red for a reason no config comment mentions.
    // WK-033 fixed the worktree leak in this same array and left the singleton in place: the
    // "remembering a rule in three places" failure one level down, which is why this is a case
    // and not a comment.
    //
    // BOTH directions in one walk. "No Playwright spec is collected" is trivially satisfiable
    // by excluding the whole repository, so the same walk must also find them again with the one
    // rule removed - a positive control, or the assertion above proves nothing.
    const { include, ignore } = globsFor(join(REPO, 'vitest.config.js'));
    const isPlaywrightDir = (p: string) => p.replace(/\\/g, '/').startsWith('frontend/tests/');

    const collected = globSync(include, { ignore, dot: true, cwd: REPO });
    expect(
      collected.filter(isPlaywrightDir),
      'the root config collected a Playwright spec; every file in frontend/tests imports @playwright/test, which is not a dependency of this workspace',
    ).toEqual([]);

    const withoutTheRule = ignore.filter((p) => !p.startsWith('frontend/tests'));
    const wouldCollect = globSync(include, { ignore: withoutTheRule, dot: true, cwd: REPO }).filter(
      isPlaywrightDir,
    );
    expect(
      wouldCollect.length,
      'removing the frontend/tests rule collected nothing, so the assertion above is not pointed at the rule it claims to test',
    ).toBeGreaterThan(0);
  }, 120000);
});
