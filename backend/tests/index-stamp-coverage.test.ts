import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * P2: index-stamp coverage tripwire. The test-only Prisma middleware
 * (tests/setup-index-stamp.ts) auto-stamps evidenceKind/evidencePkg/evidenceKb
 * + targetCve/targetPkg for direct-DB seeds — so a production writer that
 * forgets finding-index.ts stamping still passes tests while breaking prod
 * JSON-text queries. This test fails when any NON-test source file creates
 * Finding/RemediationTask rows without spreading the canonical helpers.
 * (pg-parity.test.ts guards the query side; this guards the write side.)
 *
 * ---------------------------------------------------------------------------
 * WHAT IS STILL STATIC, AND WHY THAT IS THE RIGHT TRADE
 * ---------------------------------------------------------------------------
 * This remains a source check, and it has to: the property is "EVERY one of the
 * ~50 production writers stamps its index columns", the test-only middleware
 * exists precisely to hide a missing stamp from every behavioural test, and
 * there is no way to execute 50 call sites across 20 modules and observe 50
 * resulting rows without the middleware stamping them. A behavioural rewrite
 * here would be a test that passes for the wrong reason — worse than this one.
 *
 * WHAT WAS ACTUALLY WRONG, AND IS FIXED BELOW: the check was FILE-LEVEL.
 *
 *     if (/\.finding\.create(Many)?\s*\(/.test(src) && !src.includes('findingIndexFields'))
 *
 * `src.includes(...)` is true if the identifier appears ANYWHERE in the file —
 * in another function, in an import that is never used, in a comment. So a file
 * with one correctly-stamped writer and one bare writer passed, and the bare
 * writer is the defect this test exists to find. The check is now
 * CALL-SITE-SCOPED: every `prisma.finding.create*(` site is bounded to its own
 * argument list and required to carry the helper inside THAT window.
 *
 * And the extractor is adversarially self-tested below, because an extractor
 * that silently returns an empty window would make every site look compliant.
 */
const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src');

function walk(dir: string, out: string[] = []): string[] {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.isFile() && p.endsWith('.ts') && !p.endsWith('.test.ts')) out.push(p);
  }
  return out;
}

/**
 * Remove comments WITHOUT being fooled by a `//` inside a string — the naive
 * `src.replace(/\/\/.*$/gm, '')` would eat half a route file the moment a URL
 * appeared in a literal, and would leave a commented-out
 * `...findingIndexFields(evidenceJson)` looking like a live stamp, which is the
 * precise failure this file exists to prevent, one level down.
 */
function stripComments(src: string): string {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === "'" || c === '"' || c === '`') {
      const quote = c;
      out += c;
      i++;
      while (i < n) {
        if (src[i] === '\\') { out += src[i] + (src[i + 1] ?? ''); i += 2; continue; }
        out += src[i];
        if (src[i] === quote) { i++; break; }
        i++;
      }
      continue;
    }
    if (c === '/' && src[i + 1] === '/') { while (i < n && src[i] !== '\n') i++; continue; }
    if (c === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

/**
 * The argument list of the call whose `(` is at `open`, as a closed window.
 *
 * Walks with a paren counter that SKIPS quoted regions, because a `)` inside a
 * string literal would otherwise close the window early and make a stamped
 * writer look unstamped (a false alarm) or, worse, a window that runs on into
 * the next statement (a false all-clear). Refuses to return a truncated window:
 * a window with no matching close is a parse failure and is reported as one,
 * never silently narrowed.
 */
function argumentWindow(src: string, open: number): string {
  let depth = 0;
  let i = open;
  const n = src.length;
  const CAP = 20_000;
  while (i < n) {
    if (i - open > CAP) throw new Error(`index-stamp: call at offset ${open} has no balanced ')' within ${CAP} chars`);
    const c = src[i];
    if (c === "'" || c === '"' || c === '`') {
      const quote = c;
      i++;
      while (i < n) {
        if (src[i] === '\\') { i += 2; continue; }
        if (src[i] === quote) { i++; break; }
        i++;
      }
      continue;
    }
    if (c === '(') depth++;
    else if (c === ')') {
      depth--;
      if (depth === 0) return src.slice(open + 1, i);
    }
    i++;
  }
  throw new Error(`index-stamp: call at offset ${open} is unterminated`);
}

interface Site { file: string; line: number; call: string; tier: 'call-site' | 'file'; }

const helperIn = (window: string, helper: string) => new RegExp(`\\b${helper}\\s*\\(`).test(window);

/**
 * `true` when `data:` is followed by an INLINE object, i.e. the row fields are
 * written at the call site and can therefore be judged exactly.
 */
function dataIsInline(window: string): boolean {
  return /(?:^|[,{(\s])data\s*:\s*\{/.test(window);
}

function callSites(files: string[], callRe: RegExp, helper: string): Site[] {
  const sites: Site[] = [];
  for (const f of files) {
    const src = stripComments(fs.readFileSync(f, 'utf8'));
    for (const m of src.matchAll(callRe)) {
      const open = src.indexOf('(', m.index + m[0].length - 1);
      const window = argumentWindow(src, open);
      // TIER 1 — the row object is written here, so the stamp must be here.
      if (dataIsInline(window)) {
        if (!helperIn(window, helper)) {
          sites.push({ file: path.relative(SRC, f).replace(/\\/g, '/'), line: src.slice(0, m.index).split('\n').length, call: m[0].trim(), tier: 'call-site' });
        }
        continue;
      }
      // TIER 2 — `createMany({ data: rows })`. The rows are stamped where they
      // are BUILT, which may be upstream of this call and outside this window,
      // so a call-site rule here would report a real, correctly-stamped writer
      // as a defect. lib/lifecycle-sync.ts is the case in point: it spreads
      // findingIndexFields into each row in `toCreate.push({...})` and then
      // inserts with `createMany({ data: rows })`. The fallback is therefore
      // FILE-scoped for this tier — the same granularity the check had before,
      // and no stronger. Stated rather than hidden: a `createMany` fed by a
      // builder in ANOTHER file is not covered by either tier.
      if (!helperIn(src, helper)) {
        sites.push({ file: path.relative(SRC, f).replace(/\\/g, '/'), line: src.slice(0, m.index).split('\n').length, call: m[0].trim(), tier: 'file' });
      }
    }
  }
  return sites;
}

const FINDING_CALL = /\.finding\.create(?:Many)?\s*\(/g;
const TASK_CALL = /remediationTask\.create\s*\(/g;

/** How many call sites exist at all — the sweep's own positive control. */
function totalSites(files: string[], callRe: RegExp): number {
  let n = 0;
  for (const f of files) {
    const src = stripComments(fs.readFileSync(f, 'utf8'));
    n += [...src.matchAll(callRe)].length;
  }
  return n;
}

describe('self-test — the call-site extractor cannot be fooled', () => {
  // Without this, an extractor that returned an empty window (or the whole
  // file) for every site would make the two sweeps below pass for the wrong
  // reason, which is the defect class this conversion exists to remove.
  const sitesIn = (raw: string, callRe: RegExp, helper: string): number => {
    const src = stripComments(raw);
    let flagged = 0;
    for (const m of src.matchAll(callRe)) {
      const open = src.indexOf('(', m.index + m[0].length - 1);
      const window = argumentWindow(src, open);
      const stamped = dataIsInline(window) ? helperIn(window, helper) : helperIn(src, helper);
      if (!stamped) flagged++;
    }
    return flagged;
  };

  it('flags a bare create with no spread', () => {
    expect(sitesIn("await prisma.finding.create({ data: { id: 'f1' } });", FINDING_CALL, 'findingIndexFields')).toBe(1);
  });

  it('accepts a create that spreads the helper', () => {
    expect(sitesIn("await prisma.finding.create({ data: { id: 'f1', ...findingIndexFields(ev) } });", FINDING_CALL, 'findingIndexFields')).toBe(0);
  });

  it('THE CASE THE FILE-LEVEL CHECK MISSED: a helper used in ANOTHER call does not stamp this one', () => {
    // The old assertion was `!src.includes('findingIndexFields')`, which is false
    // for this whole source — so the bare writer below passed the tripwire.
    const raw = [
      "await prisma.finding.create({ data: { ...findingIndexFields(ev) } });",
      "await prisma.finding.create({ data: { id: 'f2' } });",
    ].join('\n');
    expect(sitesIn(raw, FINDING_CALL, 'findingIndexFields'), 'the second, unstamped create was not flagged').toBe(1);
  });

  it('an import that is never used does not count as a stamp', () => {
    const raw = [
      "import { findingIndexFields } from '../lib/finding-index.js';",
      "await prisma.finding.create({ data: { id: 'f3' } });",
    ].join('\n');
    expect(sitesIn(raw, FINDING_CALL, 'findingIndexFields')).toBe(1);
  });

  it('a commented-out stamp is not a stamp', () => {
    const raw = [
      "await prisma.finding.create({",
      "  // data: { ...findingIndexFields(ev) }",
      "  data: { id: 'f4' },",
      "});",
    ].join('\n');
    expect(sitesIn(raw, FINDING_CALL, 'findingIndexFields')).toBe(1);
  });

  it('a `)` inside a string literal does not close the window early', () => {
    // A naive paren counter stops at the ')' in the note string and reports a
    // tiny window; the real stamp further down must still be found.
    const raw = [
      "await prisma.finding.create({ data: { note: 'a ) b', ...findingIndexFields(ev) } });",
    ].join('\n');
    expect(sitesIn(raw, FINDING_CALL, 'findingIndexFields')).toBe(0);
  });

  it('an unterminated call is a parse failure, not a silent all-clear', () => {
    const raw = "await prisma.finding.create({ data: { id: 'f5' } ";
    expect(() => sitesIn(raw, FINDING_CALL, 'findingIndexFields'), 'an unterminated call was reported as compliant').toThrow();
  });

  it('a createMany fed PRE-BUILT stamped rows is not reported as a defect', () => {
    // The tier-2 case, taken from the real lib/lifecycle-sync.ts shape: the
    // stamp goes into each row where the row is built, and the bulk insert then
    // names a variable. A call-site-only rule would flag this correctly-stamped
    // production writer, which is how a static guard teaches people to ignore it.
    const raw = [
      "toCreate.push({ id: 'f6', evidenceJson: ev, ...findingIndexFields(ev) });",
      "const rows = toCreate.map((r) => r);",
      "await prisma.finding.createMany({ data: rows });",
    ].join('\n');
    expect(sitesIn(raw, FINDING_CALL, 'findingIndexFields'), 'a correctly-stamped createMany was flagged').toBe(0);
  });

  it('but a createMany whose rows are never stamped IS still flagged', () => {
    const raw = [
      "const rows = [{ id: 'f7', evidenceJson: ev }];",
      "await prisma.finding.createMany({ data: rows });",
    ].join('\n');
    expect(sitesIn(raw, FINDING_CALL, 'findingIndexFields')).toBe(1);
  });
});

describe('index-stamp writer coverage (P2)', () => {
  const files = walk(SRC);

  it('the sweep actually FINDS production writers (its own positive control)', () => {
    // If this is zero the two sweeps below are looking at nothing and would
    // pass for the wrong reason — the exact "a negative claim needs a positive
    // control" rule.
    const findings = totalSites(files, FINDING_CALL);
    const tasks = totalSites(files, TASK_CALL);
    expect(findings, 'no prisma.finding.create sites were found — this sweep is looking at nothing').toBeGreaterThan(0);
    expect(tasks, 'no remediationTask.create sites were found — this sweep is looking at nothing').toBeGreaterThan(0);
  });

  it('every prod Finding create CALL SITE spreads findingIndexFields', () => {
    const bad = callSites(files, FINDING_CALL, 'findingIndexFields');
    expect(bad, `unstamped Finding writers (tier tells you how each was judged):\n${bad.map((s) => `  ${s.file}:${s.line}  ${s.call}  [${s.tier}]`).join('\n')}`).toEqual([]);
  });

  it('every prod RemediationTask create CALL SITE spreads taskIndexFields', () => {
    const bad = callSites(files, TASK_CALL, 'taskIndexFields');
    expect(bad, `unstamped RemediationTask writers (tier tells you how each was judged):\n${bad.map((s) => `  ${s.file}:${s.line}  ${s.call}  [${s.tier}]`).join('\n')}`).toEqual([]);
  });
});
