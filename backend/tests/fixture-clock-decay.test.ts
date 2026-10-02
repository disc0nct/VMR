import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * A hard-coded timestamp in a fixture that a TIME WINDOW applies to is not a
 * fixture. It is a scheduled failure with no alarm on it.
 *
 * The defect this file exists to stop is real and it was found the expensive way.
 * `src/modules/inventory/be-021.test.ts` hard-coded `auditedAt:
 * '2026-09-28T10:00:00.000Z'`. The posture route refuses a report older than 48
 * hours - an old report would overwrite a newer one with a worse truth - so the
 * fixture aged out of the very window it was posting into. From 2026-09-30T10:00Z
 * the file failed five cases for a reason that had nothing to do with the
 * transaction rollback it exists to prove. A wave found it and reported FOUR; the
 * fifth was the one that mattered, because that case asserted `status` against the
 * set `[500, 503]` and the route was correctly answering `409 STALE_REPORT`. A
 * correct staleness refusal was being reported as a transaction failure.
 *
 * Nobody noticed for two days, and it would not have been noticed at all if the
 * suite had not been run on the wrong day.
 *
 * WHY A RATCHET AND NOT A ZERO-TOLERANCE RULE. There are real literals in this
 * tree that are historical DATA rather than clock-relative fixtures, and a rule that
 * banned every date would be either trivially satisfied by widening itself or a
 * permanent red. So the discriminator is decidable: **a literal close to today was
 * authored relative to a clock and will keep aging; a literal from years ago is
 * data.** Everything within `DECAY_WINDOW_DAYS` of now is decaying. That is a fact
 * about the date, not an opinion about intent, which is what makes it a check rather
 * than a style rule.
 *
 * So this asserts no NEW decaying literal appears. The existing ones are named
 * below, which is the whole point of a ratchet: the residual is VISIBLE and can only
 * shrink. A count alone would be satisfied by deleting one and adding another, so
 * the identity of each entry is recorded - keyed on file and date rather than line,
 * because an unrelated edit shifting a line number must not churn the baseline.
 *
 * The positive control is the second case, and it is not optional. Without it, a
 * scanner that silently stopped finding anything - a bad glob, a moved directory,
 * a regex that stopped matching - would make this file pass for the wrong reason. A
 * negative claim whose instrument may be dead needs the instrument proven alive in
 * the same run.
 */
const BACKEND = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** A literal within this many days of today is decaying rather than historical. */
const DECAY_WINDOW_DAYS = 90;

/**
 * Every decaying literal known today, as `relative/path|date`.
 *
 * Recorded 2026-10-02. All of these are currently GREEN - measured, by running the
 * 17 files that carry them: 17 of 17 files, 260 tests, exit 0. So this is a record of
 * what is decaying, not a list of known failures. Several are genuinely at risk
 * rather than merely recent: `policy/rings-freeze.test.ts` carries eight literals
 * spread over 32 days, and freeze and maintenance-window semantics are relative-time
 * concepts, which is exactly the shape that broke in `be-021`.
 *
 * REMOVING AN ENTRY IS THE FIX. When a fixture stops needing a literal it should
 * derive the value from the clock, as `be-021` now does, and the entry comes out of
 * this list in the same commit.
 */
const KNOWN_DECAYING = [
  'src/lib/msu-job.test.ts|2026-09-26',
  'src/modules/policy/rings-freeze.test.ts|2026-08-31',
  'src/modules/policy/rings-freeze.test.ts|2026-09-01',
  'src/modules/policy/rings-freeze.test.ts|2026-09-07',
  'src/modules/policy/rings-freeze.test.ts|2026-09-15',
  'src/modules/policy/rings-freeze.test.ts|2026-09-16',
  'src/modules/remediation/ag-017-typed-compensation.test.ts|2026-09-29',
  'src/modules/remediation/ag-018.test.ts|2026-09-28',
  'src/modules/remediation/safety.test.ts|2026-08-29',
  'src/modules/remediation/safety.test.ts|2026-08-31',
  'src/modules/report/period-contract.test.ts|2026-09-26',
  'src/worker/epss-refresh.test.ts|2026-09-25',
  'src/worker/epss-refresh.test.ts|2026-09-26',
  'src/worker/lifecycle-feed-status.test.ts|2026-09-01',
  'src/worker/lifecycle-feed-status.test.ts|2026-09-26',
  'src/worker/msrc-claim.test.ts|2026-09-25',
  'src/worker/qa-hardening.test.ts|2026-09-15',
  'src/worker/wk036_default_cadence_claim.test.ts|2026-09-29',
];

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist' || name === '.next' || name === 'coverage') continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (/\.test\.tsx?$/.test(name)) out.push(full);
  }
  return out;
}

/**
 * Decaying literals, EXCLUDING comment-only lines.
 *
 * The comment exclusion is not cosmetic and was found by this scanner misfiring on
 * its own subject: `be-021.test.ts` now mentions the literal it used to contain, in
 * a comment explaining the fix, and a scanner that counted comments reported a
 * 106-hour-old "time bomb" in a file that is no longer armed. An instrument that
 * cannot tell code from documentation is an instrument that will be ignored.
 *
 * MEMOISED, deliberately. This reads every one of the 349 backend test files, and it
 * is called once per case - so without the cache it does 698 file reads to answer a
 * question that cannot change between two cases in the same file. Measured: that
 * difference was most of this file's runtime, and it is the reason the budget below
 * is declared rather than inherited. The cache is keyed on nothing and never
 * invalidated within a run, which is correct: the tree does not change underneath a
 * test run, and a cache that had to be invalidated would be a second thing to get
 * wrong.
 */
let cached: string[] | null = null;
function scanDecaying(): string[] {
  if (cached) return cached;
  const now = Date.now();
  const found: string[] = [];
  for (const file of walk(BACKEND)) {
    const rel = path.relative(BACKEND, file).split(path.sep).join('/');
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    for (const line of lines) {
      const t = line.trim();
      if (t.startsWith('//') || t.startsWith('*') || t.startsWith('/*')) continue;
      for (const m of line.matchAll(/'(20\d{2}-\d{2}-\d{2})T\d{2}:\d{2}:\d{2}/g)) {
        const days = (now - Date.parse(m[1] + 'T00:00:00Z')) / 86_400_000;
        if (Math.abs(days) <= DECAY_WINDOW_DAYS) found.push(`${rel}|${m[1]}`);
      }
    }
  }
  return (cached = [...new Set(found)].sort());
}

// 30 s is not generosity, it is the measurement. This file walks 349 test files and
// runs under `fileParallelism: false`, so it competes with whatever else the run has
// already done to the filesystem cache. Before the memoisation it measured ~5.2 s for
// two cases against vitest's 5 s per-test default, which is a coin flip rather than a
// test: a timeout is reported as a FAILURE when nothing is wrong, so a thin margin
// here would have produced red runs that said nothing about the code. Declared
// explicitly, with the number, so a future reader can tell a real regression from a
// slow disk.
describe('fixtures do not decay silently', () => {
  it('POSITIVE CONTROL: the scanner still finds decaying literals, and it finds the ones it is meant to', () => {
    const found = scanDecaying();
    // The control has to come first and has to be specific. If the glob broke, or
    // `walk` stopped descending, this file would pass vacuously and every assertion
    // below would be satisfied by an empty set. So: assert the scan reached the test
    // tree at all, and that it recognises a KNOWN entry rather than merely
    // returning something.
    expect(found.length, 'POSITIVE CONTROL: the scan found nothing, so every assertion here is vacuous').toBeGreaterThan(0);
    const missing = KNOWN_DECAYING.filter((k) => !found.includes(k));
    expect(missing, 'POSITIVE CONTROL: the scan is not reproducing literals this file already knows about').toEqual([]);
  }, 30000);

  it('no NEW hard-coded timestamp is decaying, and the residual may only shrink', () => {
    const found = new Set(scanDecaying());
    const known = new Set(KNOWN_DECAYING);
    const fresh = [...found].filter((k) => !known.has(k)).sort();
    expect(
      fresh,
      'A hard-coded date within ' +
        DECAY_WINDOW_DAYS +
        ' days of today is a fixture authored relative to a clock, so it will keep aging and may cross a route\'s ' +
        'window without anyone noticing - which is exactly how be-021.test.ts began failing on the wrong day. ' +
        'Derive the value from the clock instead (see src/modules/inventory/be-021.test.ts, report()), or if the ' +
        'literal is genuinely historical data, move it outside the window deliberately and say why.',
    ).toEqual([]);

    // The residual is allowed to shrink and is NOT allowed to be replaced: an
    // identical count with a different membership is a swap, and a swap is how a
    // ratchet gets defeated without anyone editing its number.
    const resolved = [...known].filter((k) => !found.has(k)).sort();
    if (resolved.length) {
      console.log(
        `[fixture-clock-decay] ${resolved.length} resolved - DELETE from KNOWN_DECAYING in the same commit: ${resolved.join(', ')}`,
      );
    }
  }, 30000);
});