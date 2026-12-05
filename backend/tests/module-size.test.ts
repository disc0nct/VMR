/**
 * Module-size ratchet for the backend split surfaces.
 *
 * The F-18/backend-splits campaign moves handler bodies out of oversized
 * routers. A split that only moves code once is not a fix: the next feature
 * lands back in the convenient file and the 1,300-line module returns. This
 * ratchet makes that visible.
 *
 * Two rules:
 *   1. A baselined file may not GROW past the size recorded here. Shrinking is
 *      expected and does not need a baseline update; the recorded number only
 *      moves DOWN when a later split makes it smaller.
 *   2. A file that is not baselined may not exceed MAX_NEW_FILE_LINES. New
 *      modules are the output of the split, so a new monolith fails.
 *
 * The scan is limited to the surfaces this campaign owns. Scanning every
 * backend module would turn unrelated workers' in-progress edits into failures
 * here, and a ratchet that fails for somebody else's file is a ratchet people
 * learn to ignore.
 *
 * Sizes are physical lines (a trailing newline does not add a line). The
 * measurement lives in one helper so the baseline and the assertion can never
 * count differently.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BACKEND_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Directories whose production TypeScript is covered by this ratchet. */
const SCAN_DIRS = [
  'src/modules/vuln',
  'src/modules/posture',
  'src/modules/agent',
  'src/lib/trivy',
];

/** Individual production files outside the scanned directories. */
const SCAN_FILES = [
  'src/modules/inventory/ingest.ts',
  'src/worker/trivy-release.ts',
];

export const MAX_NEW_FILE_LINES = 600;

/**
 * Pre-split sizes, recorded before the backend-splits stages moved a line.
 * A baselined file may only stay the same size or shrink.
 *
 * The five split targets were tightened to their POST-SPLIT size after the
 * extraction. Leaving the pre-split number there would let a later edit grow
 * the thin router back toward 1,400 lines and still pass, which is the exact
 * regression this ratchet exists to catch.
 */
export const BASELINE: Readonly<Record<string, number>> = {
  'src/modules/agent/attempt-lease.ts': 237,
  'src/modules/agent/est-pin.ts': 330,
  'src/modules/agent/est.ts': 739,
  'src/modules/agent/routes.ts': 39,
  'src/modules/inventory/ingest.ts': 230,
  'src/modules/posture/routes.ts': 54,
  'src/modules/vuln/routes.ts': 42,
  'src/lib/trivy/archive.ts': 81,
  'src/lib/trivy/backoff.ts': 33,
  'src/lib/trivy/checksum.ts': 18,
  'src/lib/trivy/child-process.ts': 82,
  'src/lib/trivy/contracts.ts': 181,
  'src/lib/trivy/fetch.ts': 150,
  'src/lib/trivy/metadata.ts': 11,
  'src/lib/trivy/progress.ts': 8,
  'src/lib/trivy/signature-fetch.ts': 46,
  'src/lib/trivy/signature.ts': 351,
  'src/lib/trivy/version.ts': 11,
  'src/worker/trivy-release.ts': 1206,
};

/** Physical line count: a trailing newline is a terminator, not a line. */
export function countLines(text: string): number {
  if (!text) return 0;
  const breaks = text.split('\n').length;
  return text.endsWith('\n') ? breaks - 1 : breaks;
}

function collectProductionTs(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectProductionTs(full));
      continue;
    }
    if (!entry.name.endsWith('.ts')) continue;
    if (entry.name.endsWith('.test.ts') || entry.name.endsWith('.spec.ts')) continue;
    if (entry.name.endsWith('.d.ts')) continue;
    out.push(full);
  }
  return out;
}

/** Relative POSIX paths and their physical line counts, sorted for stable output. */
export function measureCoveredFiles(backendRoot: string): Record<string, number> {
  const absolute: string[] = [];
  for (const rel of SCAN_DIRS) {
    const dir = path.join(backendRoot, rel);
    if (statSync(dir).isDirectory()) absolute.push(...collectProductionTs(dir));
  }
  for (const rel of SCAN_FILES) absolute.push(path.join(backendRoot, rel));
  const measured: Record<string, number> = {};
  for (const file of absolute) {
    const rel = path.relative(backendRoot, file).replace(/\\/g, '/');
    measured[rel] = countLines(readFileSync(file, 'utf8'));
  }
  return Object.fromEntries(Object.entries(measured).sort(([a], [b]) => a.localeCompare(b)));
}

/**
 * The decision, separated from the file system so its ability to FAIL can be
 * tested against a corpus (see the positive controls below).
 */
export function sizeProblems(
  actual: Readonly<Record<string, number>>,
  baseline: Readonly<Record<string, number>> = BASELINE,
  maxNewLines: number = MAX_NEW_FILE_LINES,
): string[] {
  const problems: string[] = [];
  for (const file of Object.keys(actual).sort()) {
    const lines = actual[file];
    const recorded = baseline[file];
    if (recorded === undefined) {
      if (lines > maxNewLines) problems.push(`${file}: ${lines} lines exceeds the ${maxNewLines}-line limit for a new module`);
      continue;
    }
    if (lines > recorded) problems.push(`${file}: grew from ${recorded} to ${lines} lines; extract instead of growing the baselined module`);
  }
  for (const file of Object.keys(baseline).sort()) {
    if (actual[file] === undefined) problems.push(`${file}: baselined file is missing; update the baseline when a split removes a path`);
  }
  return problems;
}

describe('backend module-size ratchet', () => {
  it('covered files stay at or below their baseline, and new modules stay under 600 lines', () => {
    const actual = measureCoveredFiles(BACKEND_ROOT);
    const problems = sizeProblems(actual);
    expect(problems, `module-size ratchet violations:\n  ${problems.join('\n  ')}`).toEqual([]);
  });

  it('baselines every split target, so the ratchet is not vacuous', () => {
    for (const target of [
      'src/modules/vuln/routes.ts',
      'src/modules/posture/routes.ts',
      'src/modules/inventory/ingest.ts',
      'src/modules/agent/routes.ts',
      'src/worker/trivy-release.ts',
    ]) {
      expect(BASELINE[target], `${target} is not baselined; the ratchet would not notice it growing`).toBeGreaterThan(0);
    }
  });

  it('fails a baselined file that grows by a single line', () => {
    expect(sizeProblems({ 'a.ts': 100 }, { 'a.ts': 100 })).toEqual([]);
    const problems = sizeProblems({ 'a.ts': 101 }, { 'a.ts': 100 });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('grew from 100 to 101');
  });

  it('fails a new module at 601 lines and passes it at 600', () => {
    expect(sizeProblems({ 'new.ts': 600 }, {})).toEqual([]);
    const problems = sizeProblems({ 'new.ts': 601 }, {});
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('exceeds the 600-line limit');
  });

  it('fails a stale baseline entry rather than letting a removed path keep its allowance', () => {
    const problems = sizeProblems({}, { 'gone.ts': 10 });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('baselined file is missing');
  });
});
