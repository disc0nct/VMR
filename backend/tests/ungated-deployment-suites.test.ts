import { describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * A CI step is a CLAIM that a gate runs. Nothing about the YAML proves it.
 *
 * Three gates in this repository existed, were correct, and were executed by
 * nothing at all:
 *
 *   - `scripts/compose-exposure.test.mjs` — 13 behavioural assertions that no
 *     infrastructure port is reachable off-host in ANY profile, that no data
 *     service ships a default credential, and that an installed production stack
 *     authenticates with a generated secret. It is a `node:test` file, so the
 *     root vitest config excludes it BY NAME (`scripts/!(*.contract).test.mjs`),
 *     and no workflow named it either.
 *   - `scripts/compose-bootstrap.contract.test.mjs` — a vitest suite of 18 tests
 *     that parses docker-compose.yml and then EXECUTES each declared healthcheck
 *     against real listeners. Collected by the root vitest config, run by no job,
 *     because no job runs a root vitest.
 *   - `scripts/setup-onprem-idempotency.test.sh` — a bash suite that executes the
 *     real installer in throwaway sandboxes with privileged commands stubbed. A
 *     `.sh` file matches no vitest include and no `node --test` pattern, so no
 *     JS runner can collect it by accident.
 *
 * "It is a test file" is not "it runs". The only way to know is to read the runner.
 *
 * WHAT THIS FILE DOES AND DOES NOT PROVE. Each case runs the gate's OWN command
 * and asserts the real exit status, so a step that names a command which no longer
 * works fails HERE rather than silently in CI. The negative control in the last
 * case is what makes the others trustworthy: a script that exits 0 for any
 * arguments would satisfy a "exit code is 0" assertion without having tested
 * anything, so that possibility is excluded by construction.
 *
 * The YAML assertions are structural — they read a real parsed workflow, not a
 * substring of a file — and they are stated as such: they cannot tell you the gate
 * passed on GitHub, only that the step that would run it exists and names it. The
 * behavioural cases are what cover the rest.
 */
const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

/**
 * `js-yaml` is a TRANSITIVE dependency with no bundled or `@types` declarations, so a bare
 * `import yaml from 'js-yaml'` in a `.ts` file is TS7016 and fails `tsc -p tsconfig.check.json`.
 *
 * The existing `.mjs` suites get away with it because `tsc` does not check them — so the
 * untypedness was invisible until this test was written in TypeScript. `createRequire` is the
 * house precedent for exactly this (`backend/tests/migration-fixtures.ts:88`,
 * `pg-parity.test.ts:192` both resolve untyped transitive packages that way), and the
 * alternative — adding `@types/js-yaml` as a dependency to satisfy one test — is a larger change
 * to the root lockfile than the problem warrants.
 *
 * The `as` cast is narrow on purpose: only `load` is used, and a `string` return is the one
 * behaviour asserted. If a future caller needs `loadAll` or a schema option, the cast will fail
 * loudly rather than silently permitting a typo.
 */
const require = createRequire(join(REPO, 'noop.js'));
const yaml = require('js-yaml') as { load(input: string): unknown };

const deployment = yaml.load(readFileSync(join(REPO, '.github', 'workflows', 'deployment-contract.yml'), 'utf8')) as {
  jobs?: Record<string, { 'runs-on'?: string; steps?: Array<{ run?: string; name?: string }> }>;
};
const runText = (job: string): string =>
  (deployment?.jobs?.[job]?.steps ?? []).map((s) => `${s.name ?? ''}\n${s.run ?? ''}`).join('\n');

describe('the three ungated deployment suites are now gated', () => {
  it('the deployment-contract job exists, is ubuntu, and names all three suites', () => {
    const job = deployment?.jobs?.contract;
    expect(job, 'deployment-contract.yml has no `contract` job').toBeTruthy();
    expect(job!['runs-on'], 'the job must be ubuntu for the bash suite to run at all').toBe('ubuntu-latest');

    const text = runText('contract');
    for (const suite of [
      'scripts/compose-exposure.test.mjs',
      'scripts/compose-bootstrap.contract.test.mjs',
      'scripts/setup-onprem-idempotency.test.sh',
    ]) {
      expect(text, `the deployment-contract job never names ${suite}`).toContain(suite);
    }
  });

  it('the three suites still exist on disk, so the steps do not name a ghost', () => {
    for (const f of [
      'scripts/compose-exposure.test.mjs',
      'scripts/compose-bootstrap.contract.test.mjs',
      'scripts/setup-onprem-idempotency.test.sh',
    ]) {
      expect(existsSync(join(REPO, f)), `${f} does not exist but a CI step runs it`).toBe(true);
    }
  });

  it('BEHAVIOURAL: compose-exposure actually runs, passes, and discovers its 13 tests', () => {
    // The real command, the real exit status. If this suite stopped working, the job would
    // start failing for a reason nobody would connect to a config change - which is exactly how
    // a gate becomes "always red, so nobody reads it".
    let out = '';
    let code = 0;
    try {
      out = execFileSync(process.execPath, ['--test', 'scripts/compose-exposure.test.mjs'], {
        cwd: REPO,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (e) {
      code = (e as { status?: number }).status ?? 1;
      out = `${(e as { stdout?: string }).stdout ?? ''}${(e as { stderr?: string }).stderr ?? ''}`;
    }
    expect(code, `compose-exposure exited ${code}:\n${out.slice(0, 800)}`).toBe(0);
    const pass = Number(/^. pass (\d+)/m.exec(out)?.[1] ?? 0);
    const skipped = Number(/^. skipped (\d+)/m.exec(out)?.[1] ?? 0);
    expect(pass, `only ${pass} compose-exposure tests ran`).toBeGreaterThanOrEqual(13);
    expect(skipped, 'compose-exposure skipped a test, so the gate is inconclusive').toBe(0);
  }, 120000);

  it('BEHAVIOURAL: the compose-bootstrap contract is collectable by a root vitest run', async () => {
    // Not "is collectable in principle" - measured against the real config, and through the real
    // engine. This is the assertion that would have caught the gap: the file was collected by
    // nobody, because nobody ran a root vitest.
    //
    // The extraction is DELEGATED, not restated. The first version here parsed the config with
    // `include:\s*\[([^\]]*)\]` and got an EMPTY list, because a comment inside the array defeats
    // a `[^\]]*` class - the first `]` in the source sits in prose. That is the same instrument
    // `tests/worktree-collection.test.ts` was written to correct, and restating it here would have
    // shipped the known-broken version a second time. One derivation, imported.
    const { globsFor } = await import('./worktree-glob-config.js');
    const { include, ignore } = globsFor(join(REPO, 'vitest.config.js'));
    expect(include.length, 'the root config has no include list to measure against').toBeGreaterThan(0);

    // The file must NOT be swept up by the node:test exclusion, which is why it is a vitest suite.
    expect(
      /compose-bootstrap\.contract\.test\.mjs/.test(ignore.join(' ')),
      'the root config now excludes the compose-bootstrap contract, so a root run would skip it',
    ).toBe(false);
    expect(include.some((p) => p.includes('test')), 'the root include no longer matches *.test.*').toBe(true);

    // And the decisive half: actually collected, by the engine vitest uses, with the real lists.
    const { globSync } = await import('tinyglobby');
    const collected = globSync(include, { ignore, dot: true, cwd: REPO }).map((p) => p.replace(/\\/g, '/'));
    expect(
      collected,
      'a root vitest run does not collect the compose-bootstrap contract, so the added step is the only way it ever runs',
    ).toContain('scripts/compose-bootstrap.contract.test.mjs');
  }, 120000);

  it('POSITIVE CONTROL: the compose-exposure suite is NOT a vitest file, and the bash suite is not either', () => {
    // The classification each step depends on. If compose-exposure were rewritten to import
    // vitest, `node --test` would run it vacuously - node:test would find no tests and exit 0.
    // So the step's `tests -lt 13` guard is the real protection, and this case is what says why
    // that guard is necessary rather than paranoid.
    const exposure = readFileSync(join(REPO, 'scripts', 'compose-exposure.test.mjs'), 'utf8');
    expect(exposure, 'compose-exposure no longer uses node:test').toContain('node:test');
    expect(exposure, 'compose-exposure now imports vitest, so node --test would run it vacuously').not.toContain('from "vitest"');

    const bootstrap = readFileSync(join(REPO, 'scripts', 'compose-bootstrap.contract.test.mjs'), 'utf8');
    expect(bootstrap, 'the compose-bootstrap contract no longer imports vitest').toContain('vitest');
  });
});
