import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

// A STALE INSTALL IS A DEFECT IN THE VERIFICATION, AND IT READS LIKE A DEFECT IN THE TREE.
//
// Measured on 2026-10-03, on `main` immediately after the campaign merged. The backend
// typecheck failed twice, with two different errors that had nothing to do with each other:
//
//   tests/setup-test-identities.ts(103,9): error TS2353: ... 'enabled' does not exist in
//       type 'Without<UserCreateInput, ...>'                       <- a stale generated client
//   scripts/migrate-postgres.ts(5,24): error TS2307: Cannot find module 'pg' or its
//       corresponding type declarations.                          <- a dependency not installed
//
// BOTH were environmental. `User.enabled` is in the schema and in the generated client the
// moment the client is regenerated; `pg` IS declared (`backend/package.json`, 8.23.0), IS in
// `package-lock.json`, and IS installed by `npm ci` at the root. What was wrong was that
// main's `node_modules` predated the dependency being added - it had been installed before
// the campaign merged, and nothing had reconciled it since.
//
// WHY IT IS WORTH A GATE. Both errors point at SOURCE FILES. TS2307 in particular names a
// line of code that is correct, and the natural reading is "the tree is broken" - which is
// what I assumed, and it sent the next two steps down a rebase-and-bisect path that could
// not have worked, because the tree was byte-identical between the failing and passing runs
// and the only thing that changed was `npm ci`. A green run that has been earned against a
// correct install and a red run against a stale one are not comparable, and nothing in the
// suite says so.
//
// THE CHECK IS DELIBERATELY ABOUT RESOLUTION, NOT ABOUT THE CLOCK. "Is node_modules older
// than package.json" is a heuristic that fires on a correct install and stays quiet on a
// broken one. What actually matters is the question the developer is asking - can this
// dependency be loaded - and that is decidable exactly.
//
// POSITIVE CONTROL, because a list of zero missing packages is satisfied by a scan that
// found nothing to scan. The manifests must actually declare dependencies, and the scan
// must be shown to notice one that is absent.

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const resolveFrom = createRequire(path.join(REPO, 'package.json'));

const WORKSPACES = ['', 'backend' + path.sep, 'frontend' + path.sep];

/** `name` -> declared version, for the three dependency fields that get installed. */
function declared(ws: string): Array<[string, string]> {
  const raw = readFileSync(path.join(REPO, ws, 'package.json'), 'utf8');
  const json = JSON.parse(raw) as Record<string, Record<string, string> | undefined>;
  const out: Array<[string, string]> = [];
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies'] as const) {
    for (const [name, range] of Object.entries(json[field] ?? {})) out.push([name, range]);
  }
  return out;
}

function resolves(name: string, ws: string): boolean {
  const paths = [path.join(REPO, ws || '.')];
  // `workspace:` ranges are not fetched from a registry; the workspace itself provides
  // them, so they are satisfied by the directory existing rather than by resolution.
  for (const attempt of [`${name}/package.json`, name]) {
    try {
      resolveFrom.resolve(attempt, { paths });
      return true;
    } catch {
      /* try the next spelling */
    }
  }
  return false;
}

describe('the install is fresh enough to answer for the manifests', () => {
  it('POSITIVE CONTROL: the manifests really do declare installable dependencies', () => {
    // Without this the case below is `[] === []`, which is the exact vacuity this file
    // exists to prevent: a scan pointed at nothing reports that nothing is missing.
    const all = WORKSPACES.flatMap((ws) => declared(ws));
    expect(all.length, 'no workspace declares any dependency, so the scan below cannot fail').toBeGreaterThan(20);
    expect(all.some(([n]) => n === 'pg'), 'pg is expected to be declared; its absence changes what this proves').toBe(true);
    // NOT asserted: that a `workspace:` range exists. There are none in these manifests -
    // measured, not assumed - so demanding one would have made this file red for a reason
    // that has nothing to do with what it checks. The `workspace:` branch in the scan below
    // is kept because it is correct for a manifest that uses one, and it costs nothing
    // when none do, but its ABSENCE here is not asserted either way. An earlier draft of
    // this file asserted one existed; the instrument probe found the manifests have zero,
    // which is exactly the "a guard whose expectation is a guess gets edited to agree with
    // whatever it sees" failure - except that in this case the guess was caught by a probe
    // BEFORE the test was ever run, which is the only good place to catch it.
  });

  it('POSITIVE CONTROL: the scan really does report a dependency that is absent', () => {
    // The scanner's own instrument check. If `resolves` answered true for everything, the
    // case below would pass on an install missing every package.
    expect(resolves('pg', 'backend'), 'the scan cannot detect a missing package, so it proves nothing').toBe(true);
    expect(resolves('definitely-not-a-real-package-xyzzy-42', 'backend')).toBe(false);
    expect(resolves('definitely-not-a-real-package-xyzzy-42', '')).toBe(false);
  });

  it('every declared dependency resolves, so a typecheck failure is evidence about the tree', () => {
    const missing: string[] = [];
    const workspaceOnly: string[] = [];
    for (const ws of WORKSPACES) {
      for (const [name, range] of declared(ws)) {
        if (range.startsWith('workspace:')) {
          // Satisfied by the linked workspace directory, which is what npm creates.
          if (!existsDirectory(path.join(REPO, ws, name))) workspaceOnly.push(`${ws || '(root)'} ${name}`);
          continue;
        }
        if (!resolves(name, ws)) missing.push(`${ws || '(root)'} ${name}@${range}`);
      }
    }
    expect(workspaceOnly, 'a workspace: dependency has no directory on disk').toEqual([]);
    expect(
      missing,
      'these declared dependencies do not resolve. The install is STALE - not the source. ' +
        'Run `npm ci` at the repository root (never inside a workspace), then `npm run ' +
        'prisma:generate:sqlite`, and re-run. A TS2307 "Cannot find module" for a DECLARED ' +
        'dependency is an install problem wearing a source problem\'s clothes.',
    ).toEqual([]);
  });
});

function existsDirectory(p: string): boolean {
  try {
    return readFileSync(path.join(p, 'package.json'), 'utf8').length > 0;
  } catch {
    return false;
  }
}