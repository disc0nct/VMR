/**
 * The include/exclude lists of a vitest config, read from the file as text.
 *
 * `absPath` is an ABSOLUTE path and is not optional. This signature is deliberate and it exists
 * because a relative one was shipped first: `globsFor('vitest.config.js')` inside a backend
 * suite resolves against `process.cwd()`, which is `backend/`, so it silently read
 * **backend/vitest.config.js** instead of the root one - a config whose exclude list has no
 * `frontend/tests` rule. The test then reported that the root config collected four Playwright
 * specs, which was not true of the root config at all. It is `WK-034`'s own `process.cwd()`
 * defect, committed into the file that documents it, five lines after the other five call sites
 * were converted. Every call site now joins `REPO`, and the resolution is the caller's because a
 * helper that guesses its own root is a helper with two answers for one file.
 *
 * This exists as its own module because TWO tests need the same extraction, and restating it
 * would have shipped a known-broken copy a second time - which is the restated-expression defect
 * this campaign keeps closing. `worktree-collection.test.ts` owns the behavioural cases against
 * the real configs; `ungated-deployment-suites.test.ts` needs the lists to measure collection.
 *
 * WHY A TEXT PARSE AT ALL. `vitest.config.js` can be imported (it is the backend suite's own
 * config, and the root one is plain JS), but `frontend/vitest.config.ts` is TypeScript and
 * importing it would drag the frontend toolchain into a backend process. Reading text covers all
 * three uniformly. It is called out as a structural read rather than smuggled: the assertions
 * that MATTER do not stop at this module's output - they feed it to `tinyglobby`, the engine
 * vitest itself uses, over the real tree, and assert on what was collected. A wrong parse makes
 * those cases FAIL. A string test that stands alone is a decoration; a string feeding a real walk
 * is plumbing.
 *
 * THE TWO WAYS THIS WAS WRONG, both discovered by the parse being confidently incorrect:
 *
 *  1. A single `include:\s*\[([^\]]*)\]` match returns an EMPTY list, because a comment inside the
 *     array defeats a `[^\]]*` class - the first `]` in the source sits inside prose. The array
 *     is therefore matched by BRACKET BALANCE, and comments are blanked first.
 *
 *  2. Blanking comments alone is not enough, and the reason is the one worth keeping. The
 *     explanatory comment in `vitest.config.js` QUOTES glob patterns:
 *
 *         //   observed directly, it CRASHES - ... died with ENOENT on
 *         //      ".worktrees/gate/docker-compose.yml".
 *
 *     Those quoted strings sit inside the array's bracket span, so the extractor read them as
 *     patterns. One of them is a bare double-star-slash - and that as an `ignore` pattern matches
 *     EVERY path. So a parser faithful to the source faithfully excluded the entire suite and
 *     reported `collected: 0` as correct. **Prose about a pattern is not a pattern**, and an
 *     instrument that cannot tell the two reports the wrong answer with total confidence.
 *
 * Comments are BLANKED rather than deleted, so every surviving index still points at the right
 * character and the bracket walk cannot be thrown off by the removal.
 */
import { readFileSync } from 'node:fs';

/** vitest's documented default `include`, which two of this repo's three configs also spell out. */
export const VITEST_DEFAULT_INCLUDE = '**/*.{test,spec}.?(c|m)[jt]s?(x)';

export interface ConfigGlobs {
  include: string[];
  /** What vitest consumes as `ignore` patterns. */
  ignore: string[];
}

export function globsFor(absPath: string): ConfigGlobs {
  const text = blankComments(readFileSync(absPath, 'utf8'));
  const pick = (key: string): string[] | null => {
    if (!new RegExp(`${key}:\\s*\\[`).test(text)) return null;
    const body = extractBalancedArray(text, key);
    if (body === null) return null;
    return [...body.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  };
  const include = pick('include');
  // An ABSENT include is not an error: frontend/vitest.config.ts relies on vitest's default. A
  // parser that demanded a literal array would be testing a coding convention, not the rule.
  return { include: include?.length ? include : [VITEST_DEFAULT_INCLUDE], ignore: pick('exclude') ?? [] };
}

/** The contents of the first `key: [...]` array, comments already blanked. */
export function extractBalancedArray(text: string, key: string): string | null {
  const start = new RegExp(`${key}:\\s*\\[`).exec(text);
  if (!start) return null;
  const from = start.index + start[0].length;
  let depth = 1;
  let i = from;
  let quote: string | null = null;
  while (i < text.length && depth > 0) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '[') depth += 1;
    else if (ch === ']') depth -= 1;
    i += 1;
  }
  return depth === 0 ? text.slice(from, i - 1) : null;
}

/** Replace every comment's characters with spaces, preserving length and newlines. */
export function blankComments(src: string): string {
  const out = src.split('');
  let i = 0;
  let inLine = false;
  let inBlock = false;
  let quote: string | null = null;
  const blank = (n: number) => {
    for (let k = 0; k < n; k += 1) if (out[i + k] !== '\n') out[i + k] = ' ';
  };
  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];
    if (inLine) {
      if (ch === '\n') inLine = false;
      else out[i] = ' ';
    } else if (inBlock) {
      if (ch === '*' && next === '/') { blank(2); i += 2; inBlock = false; continue; }
      if (ch !== '\n') out[i] = ' ';
    } else if (quote) {
      if (ch === '\\') { i += 2; continue; }
      if (ch === quote) quote = null;
    } else if (ch === '/' && next === '/') { blank(2); i += 2; inLine = true; continue; }
    else if (ch === '/' && next === '*') { blank(2); i += 2; inBlock = true; continue; }
    else if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    i += 1;
  }
  return out.join('');
}
