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
 *
 * ---------------------------------------------------------------------------
 * WK-032, PART 2: THE SECOND BLINDNESS WAS THE CALL, NOT THE FILE
 * ---------------------------------------------------------------------------
 * The call-site scoping above fixed granularity but not the SET of calls, and
 * the set had two holes that a `findingIndexFields` name-grep could never see.
 *
 * 1. UPDATES WERE NEVER SWEPT AT ALL. `FINDING_CALL` matched
 *    `.finding.create(createMany)?` and nothing else, so every
 *    `prisma.finding.update(updateMany)?` in the tree was outside the guard.
 *    The MSRC close path (`lib/lifecycle-sync.ts`, inside `evaluateWindowsOs`)
 *    is an update: it rewrites `evidenceJson` on a false-positive close, which
 *    is precisely a write that can put the index columns out of lockstep.
 *
 * 2. THE STAMP WAS WRITTEN THROUGH A DESTRUCTURED ALIAS. The close path binds
 *    `const { findingIndexFields: idxFields } = await import('./finding-index.js')`
 *    and spreads `...idxFields(ev)`. A checker that looks for the literal name
 *    `findingIndexFields(` in the window does not see it — not there, not at the
 *    sibling stale-resolve spread, and not at the `import` that binds it. This
 *    is the same failure as BE-056, where a file-level `includes()` hid a
 *    genuinely missing `...taskIndexFields(params)` spread in inventory routes.
 *
 * So `helperBindings()` below RESOLVES the binding: every local name the
 * canonical helper is known by in this file — its own name, an `import`ed
 * rename, and a dynamic `import()` destructuring rename — and a site counts as
 * stamped only if the window SPREADS one of those names. The import specifier
 * must point at the canonical module, so a same-named export from somewhere
 * else is not accepted as the helper.
 *
 * THE SCOPE RULE FOR UPDATES, stated because it is a judgement call:
 * the index columns are a pure function of the JSON payload column, so a write
 * can only create drift if it changes that payload (or writes an index column
 * itself). An update whose `data:` names neither the payload column nor an index
 * column — the `status:`/`riskScore:`/`slaDue:` writers, which is most of the
 * tree — cannot move the index out of lockstep and carries NO stamping
 * obligation. Requiring a spread there would flag ~13 correct writers and teach
 * readers to ignore the guard, which is how a static guard dies. Scope and stamp
 * are therefore both judged on the `data:` VALUE alone, never the `where:`
 * clause: `vuln/routes.ts` carries a comment naming `evidenceJson` and
 * `findingIndexFields` precisely to explain why it must NOT rewrite the payload,
 * and a whole-window search would read that comment as a stamping obligation.
 *
 * STATED LIMITATION, not hidden: a site that spreads the helper to HEAL drift
 * without rewriting the payload (`...idxFields2(ev)` on a status-only close at
 * lifecycle-sync.ts) is outside this rule — it names no payload or index column,
 * so there is no obligation to require, and requiring the spread there would be
 * a check that cannot fail. The extractor still resolves its alias, so it is
 * still counted, but it is not independently pinned. The site that DOES rewrite
 * `evidenceJson` — the msrc close path — is pinned, and pinning it requires
 * alias resolution, which is what makes that resolution load-bearing rather
 * than dead code exercised only by the self-tests.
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
 *
 * It also REPORTS where the string literals ended up in the output. That is what
 * lets `helperBindings` refuse an `import { findingIndexFields } ...` that is
 * merely TEXT inside a quoted string — a decoy binding is the one failure mode
 * that widens acceptance, and widening acceptance is the direction that produces
 * a green all-clear. Offsets are output offsets, which is what the later
 * `matchAll` searches see.
 */
function strip(src: string): { code: string; strings: Array<[number, number]>; lineOf: Int32Array } {
  let out = '';
  const strings: Array<[number, number]> = [];
  const lines: number[] = [];
  let line = 1;
  // One push per OUTPUT character: the original line each surviving character
  // came from. Without this a failure names a line from the STRIPPED source,
  // which is not a line a developer can go and look at — the create sweep's
  // `line` was doing exactly that, and a stripped-source line number is a
  // strictly worse report than no line number at all.
  const emit = (ch: string) => { out += ch; lines.push(line); if (ch === '\n') line++; };
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === "'" || c === '"' || c === '`') {
      const quote = c;
      const start = out.length;
      emit(c);
      i++;
      while (i < n) {
        if (src[i] === '\\') { emit(src[i]); emit(src[i + 1] ?? ''); i += 2; continue; }
        emit(src[i]);
        if (src[i] === quote) { i++; break; }
        i++;
      }
      strings.push([start, out.length]);
      continue;
    }
    if (c === '/' && src[i + 1] === '/') { while (i < n && src[i] !== '\n') i++; continue; }
    if (c === '/' && src[i + 1] === '*') {
      // A block comment's newlines leave `out` but MUST still advance `line`,
      // or every line number after the first multi-line JSDoc block is short by
      // the number of newlines the comment swallowed. That is not a cosmetic
      // off-by-one: it reported the queue-coalesce update at routes.ts:1007 as
      // ":981", which is a `if (curTarget && need)` line. A guard that names
      // the wrong line is a guard nobody can act on.
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) { if (src[i] === '\n') line++; i++; }
      i += 2;
      continue;
    }
    emit(c);
    i++;
  }
  return { code: out, strings, lineOf: Int32Array.from(lines) };
}

function stripComments(src: string): string {
  return strip(src).code;
}

/** `true` when `pos` (an offset into `strip(src).code`) sits inside a literal. */
function insideLiteral(strings: Array<[number, number]>, pos: number): boolean {
  for (const [a, b] of strings) if (pos >= a && pos < b) return true;
  return false;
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

interface Site { file: string; line: number; call: string; tier: 'call-site' | 'file' | 'update'; }

const IDENT = '[A-Za-z_$][\\w$]*';

/**
 * The module the canonical helpers live in. An import of the same NAME from any
 * other module is some other function, so the specifier is part of the match:
 * a `findingIndexFields` from a decoy module must never satisfy a stamp, because
 * satisfying one is exactly how a missing stamp stays green.
 */
const HELPER_MODULE_RE = /(^|\/)finding-index(\.js|\.ts)?$/;

const escRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Every local name this file calls the canonical helper by.
 *
 * Resolves the three binding forms that occur in this tree:
 *   import { findingIndexFields } from './finding-index.js'
 *   import { findingIndexFields as f } from './finding-index.js'
 *   const { findingIndexFields: idx } = await import('./finding-index.js')
 *
 * The third is the whole point of WK-032: `lib/lifecycle-sync.ts` binds
 * `idxFields`/`idxFields2` that way and spreads THOSE names, so a checker that
 * searches for `findingIndexFields(` cannot see a single one of its stamps.
 *
 * Deliberately NOT resolved (each has a self-test): a nested destructure
 * (`{ findingIndexFields: { a, b } }` is a re-export, not a binding of the
 * helper), a binding from any module other than the canonical one, and a
 * binding that exists only as quoted text.
 */
function helperBindings(src: string, helper: string, strings: Array<[number, number]> = []): Set<string> {
  const names = new Set<string>([helper]); // the module's own export name
  const take = (clauses: string) => {
    for (const part of clauses.split(',')) {
      const t = part.trim();
      if (!t) continue;
      // The local name must be a PLAIN IDENTIFIER, so the nested-destructure
      // re-export shape cannot masquerade as a binding. The capture group on
      // the alias is load-bearing and was the first version's silent bug: with
      // the parens missing, EVERY case "passed" by adding nothing at all.
      const m = new RegExp(`^(${IDENT})(?:\\s*(?::|\\s+as)\\s*(${IDENT}))?$`).exec(t);
      if (!m || m[1] !== helper) continue;
      names.add(m[2] ?? helper);
    }
  };
  const forms: Array<[RegExp, number]> = [
    [/import\s*\{([^}]*)\}\s*from\s*(['"])([^'"]*)\2/g, 3],
    [/(?:const|let|var)\s*\{([^}]*)\}\s*=\s*await\s+import\(\s*(['"])([^'"]*)\2\s*\)/g, 3],
  ];
  for (const [re, specAt] of forms) {
    for (const m of src.matchAll(re)) {
      if (insideLiteral(strings, m.index)) continue;   // quoted text, not code
      if (!HELPER_MODULE_RE.test(m[specAt])) continue; // right name, wrong module
      take(m[1]);
    }
  }
  return names;
}

/**
 * `true` when the window SPREADS one of the bound names. The `...` is required:
 * the invariant is that the helper's three columns are merged into `data:`, and a
 * bare call (`evidenceKind: findingIndexFields(ev).evidenceKind`) is a partial
 * stamp that silently leaves the other two behind.
 */
function spreadsHelper(window: string, names: Set<string>): boolean {
  if (names.size === 0) return false;
  return new RegExp(`\\.\\.\\.\\s*(?:${[...names].map(escRe).join('|')})\\s*\\(`).test(window);
}

/** The text INSIDE the balanced bracket pair whose opener is at `i`. */
function readBalanced(src: string, i: number, open: string, close: string): string {
  if (src[i] !== open) throw new Error(`index-stamp: expected '${open}' at offset ${i}, saw '${src[i]}'`);
  let depth = 0;
  const start = i;
  while (i < src.length) {
    const c = src[i];
    if (c === "'" || c === '"' || c === '`') {
      const q = c; i++;
      while (i < src.length) {
        if (src[i] === '\\') { i += 2; continue; }
        if (src[i] === q) { i++; break; }
        i++;
      }
      continue;
    }
    if (c === open) { depth++; i++; continue; }
    if (c === close) { depth--; i++; if (depth === 0) return src.slice(start + 1, i - 1); continue; }
    i++;
  }
  throw new Error(`index-stamp: unbalanced '${open}' at offset ${start}`);
}

/**
 * The call's `data:` property, as `{ text, inline }` — the inner text of an
 * inline object, or the bare expression of `data: rows`. `null` when the call
 * has no `data:` at all.
 *
 * ONE derivation, and every caller reads it. The previous version expressed the
 * same question TWICE — a `dataIsInline()` regex beside a `dataValue()` reader,
 * with the two disagreeing on whether `(` may precede the `data` key. They
 * happened to agree on every site in this tree, which is exactly why a drifting
 * pair like that survives: nothing failed, and the next person to widen one of
 * them inherits a guard whose scope they cannot reason about.
 *
 * Both the scope test and the stamp test run on THIS and never on the whole
 * argument list. That is what makes a `where:` predicate, an `include:`, or a
 * `select:` that happens to name an index column incapable of manufacturing a
 * stamping obligation — and `modules/vuln/routes.ts` depends on exactly that:
 * it carries a comment naming `evidenceJson` and `findingIndexFields` to explain
 * why triage must NOT rewrite the payload. A whole-window search reads that
 * comment as an obligation and reports a correct writer as a defect.
 */
function dataValue(window: string): { text: string; inline: boolean } | null {
  for (const m of window.matchAll(/(?:^|[{,\s])data\s*:/g)) {
    let i = m.index + m[0].length;
    while (i < window.length && /\s/.test(window[i])) i++;
    if (window[i] === '{') return { text: readBalanced(window, i, '{', '}'), inline: true };
    let j = i;
    while (j < window.length && window[j] !== ',' && window[j] !== '}') j++;
    return { text: window.slice(i, j).trim(), inline: false };
  }
  return null;
}

/**
 * In-memory file overlay, used ONLY by the self-tests below.
 *
 * It exists so a self-test can hand a synthetic source to the REAL sweep
 * functions. The first version of this block instead re-implemented the
 * classification inline, in `sitesIn`/`updatesIn` — a second copy of the sweep's
 * own logic, living in the test. That is the restated-expression defect wearing
 * a self-test costume: the copies can drift from `updateSites` and then the
 * self-tests keep passing while the sweep that actually guards production is
 * broken. A negative claim needs its positive control on the same code path, so
 * the synthetic file goes through `updateSites`/`callSites` themselves.
 */
const VIRTUAL_FILES = new Map<string, string>();

function readSourceFile(f: string): string {
  const v = VIRTUAL_FILES.get(f);
  return v !== undefined ? v : fs.readFileSync(f, 'utf8');
}

/** One file's worth of the two inputs every sweep needs: the comment-stripped
 *  code, and the set of names the helper is bound to. Cached per path so the
 *  four sweeps do not each re-strip the whole tree. */
const STRIP_CACHE = new Map<string, { code: string; strings: Array<[number, number]>; lineOf: Int32Array }>();

function prepare(f: string, helper: string): { code: string; names: Set<string>; lineOf: Int32Array } {
  let s = STRIP_CACHE.get(f);
  if (!s) { s = strip(readSourceFile(f)); STRIP_CACHE.set(f, s); }
  return { code: s.code, names: helperBindings(s.code, helper, s.strings), lineOf: s.lineOf };
}

const relFile = (f: string) => path.relative(SRC, f).replace(/\\/g, '/');

/** The ORIGINAL (unstripped) 1-based line a code offset came from. */
const lineAt = (lineOf: Int32Array, offset: number) => (offset < lineOf.length ? lineOf[offset] : 0);

function callSites(files: string[], callRe: RegExp, helper: string): Site[] {
  const sites: Site[] = [];
  for (const f of files) {
    const { code, names, lineOf } = prepare(f, helper);
    for (const m of code.matchAll(callRe)) {
      const open = code.indexOf('(', m.index + m[0].length - 1);
      const window = argumentWindow(code, open);
      const at = { file: relFile(f), line: lineAt(lineOf, m.index), call: m[0].trim() };
      const dv = dataValue(window);
      // TIER 1 — the row object is written here, so the stamp must be here.
      if (dv?.inline) {
        if (!spreadsHelper(dv.text, names)) sites.push({ ...at, tier: 'call-site' });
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
      if (!spreadsHelper(code, names)) sites.push({ ...at, tier: 'file' });
    }
  }
  return sites;
}

/**
 * One denormalisation invariant: `index[]` is a pure function of `payload`, so
 * a write can only put them out of lockstep by changing `payload` or by writing
 * an `index[]` column itself.
 */
interface IndexSpec {
  call: RegExp;
  helper: string;
  payload: string;
  index: string[];
  label: string;
}

const FINDING_INDEX: IndexSpec = {
  call: /\.finding\.update(?:Many)?\s*\(/g,
  helper: 'findingIndexFields',
  payload: 'evidenceJson',
  index: ['evidenceKind', 'evidencePkg', 'evidenceKb'],
  label: 'Finding',
};

const TASK_INDEX: IndexSpec = {
  call: /remediationTask\.update(?:Many)?\s*\(/g,
  helper: 'taskIndexFields',
  payload: 'paramsJson',
  index: ['targetCve', 'targetPkg'],
  label: 'RemediationTask',
};

/**
 * The in-scope test for an update: does its `data:` write the payload column or
 * an index column? A `status:`/`riskScore:`/`slaDue:` writer cannot move the
 * index out of lockstep, so it carries no obligation and is not a finding —
 * demanding a spread there would flag a dozen correct writers and is how a
 * static guard teaches its readers to ignore it.
 */
function touchesIndex(dataText: string, spec: IndexSpec): boolean {
  return new RegExp(`\\b(?:${spec.payload}|${spec.index.join('|')})\\b`).test(dataText);
}

/** Update call sites that carry a stamping obligation and do not satisfy it. */
function updateSites(files: string[], spec: IndexSpec): Site[] {
  const sites: Site[] = [];
  for (const f of files) {
    const { code, names, lineOf } = prepare(f, spec.helper);
    for (const m of code.matchAll(spec.call)) {
      const open = code.indexOf('(', m.index + m[0].length - 1);
      const dv = dataValue(argumentWindow(code, open));
      if (dv === null || !touchesIndex(dv.text, spec)) continue; // no obligation
      if (spreadsHelper(dv.text, names)) continue;              // stamped
      sites.push({ file: relFile(f), line: lineAt(lineOf, m.index), call: m[0].trim(), tier: 'update' });
    }
  }
  return sites;
}

/** How many update sites carry an obligation at all — the sweep's own control. */
function inScopeCount(files: string[], spec: IndexSpec): number {
  let n = 0;
  for (const f of files) {
    const { code } = prepare(f, spec.helper);
    for (const m of code.matchAll(spec.call)) {
      const open = code.indexOf('(', m.index + m[0].length - 1);
      const dv = dataValue(argumentWindow(code, open));
      if (dv !== null && touchesIndex(dv.text, spec)) n++;
    }
  }
  return n;
}

/**
 * In-scope update sites stamped through a name OTHER than the helper's own —
 * the ones that exist only because `helperBindings` resolves aliases.
 *
 * This is a DIFFERENTIAL control, and it is what makes alias resolution
 * load-bearing rather than a feature exercised only by the self-tests: it is
 * computed from the alias set alone, so if binding resolution ever regressed to
 * an empty set this returns 0 and fails, instead of the two aliased production
 * spreads quietly ceasing to count as stamps.
 */
function aliasedStampCount(files: string[], spec: IndexSpec): number {
  let n = 0;
  for (const f of files) {
    const { code, names } = prepare(f, spec.helper);
    const aliases = new Set([...names].filter((x) => x !== spec.helper));
    if (aliases.size === 0) continue;
    for (const m of code.matchAll(spec.call)) {
      const open = code.indexOf('(', m.index + m[0].length - 1);
      const dv = dataValue(argumentWindow(code, open));
      if (dv === null || !touchesIndex(dv.text, spec)) continue;
      if (spreadsHelper(dv.text, aliases)) n++;
    }
  }
  return n;
}

const FINDING_CALL = /\.finding\.create(?:Many)?\s*\(/g;
const TASK_CALL = /remediationTask\.create\s*\(/g;

/** How many call sites exist at all — the sweep's own positive control. */
function totalSites(files: string[], callRe: RegExp): number {
  let n = 0;
  for (const f of files) {
    const src = stripComments(readSourceFile(f));
    n += [...src.matchAll(callRe)].length;
  }
  return n;
}

/**
 * A synthetic source, presented to the REAL sweep functions.
 *
 * The path is deliberately inside SRC but is NEVER written to disk, so `walk()`
 * cannot pick it up and the production sweeps never see it — it exists only for
 * the duration of one call. `relFile` will label it, which is exactly why the
 * assertions below check COUNTS and not the reported path.
 */
const SYNTHETIC = path.join(SRC, '__wk032_synthetic.ts');

function sweepSynthetic(raw: string, run: (files: string[]) => Site[]): Site[] {
  VIRTUAL_FILES.set(SYNTHETIC, raw);
  STRIP_CACHE.delete(SYNTHETIC);
  try {
    return run([SYNTHETIC]);
  } finally {
    VIRTUAL_FILES.delete(SYNTHETIC);
    STRIP_CACHE.delete(SYNTHETIC);
  }
}

/** Unstamped create sites in a synthetic source — the REAL `callSites`. */
const sitesIn = (raw: string, callRe: RegExp, helper: string): number =>
  sweepSynthetic(raw, (files) => callSites(files, callRe, helper)).length;

/** Unstamped in-scope update sites in a synthetic source — the REAL `updateSites`. */
const updatesIn = (raw: string, spec: IndexSpec): number =>
  sweepSynthetic(raw, (files) => updateSites(files, spec)).length;

describe('self-test — the call-site extractor cannot be fooled', () => {
  // Without this, an extractor that returned an empty window (or the whole
  // file) for every site would make the two sweeps below pass for the wrong
  // reason, which is the defect class this conversion exists to remove.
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

describe('self-test — the BINDING resolver cannot be fooled (WK-032)', () => {
  const bindingsOf = (raw: string, helper = 'findingIndexFields'): string[] =>
    [...helperBindings(strip(raw).code, helper, strip(raw).strings)].sort();

  it('resolves a dynamic-import destructuring rename — the WK-032 shape', () => {
    // This is lib/lifecycle-sync.ts verbatim. A checker that searched for
    // `findingIndexFields(` would see the import and neither spread.
    const raw = "const { findingIndexFields: idxFields } = await import('./finding-index.js');";
    expect(bindingsOf(raw)).toEqual(['findingIndexFields', 'idxFields']);
  });

  it('resolves several renames in ONE destructure alongside other specifiers', () => {
    const raw = "const { taskIndexFields: tif, classifyFindingEvidence, findingIndexFields: fif } = await import('./finding-index.js');";
    expect(bindingsOf(raw, 'findingIndexFields')).toEqual(['fif', 'findingIndexFields']);
  });

  it('resolves a static import and an `as` rename', () => {
    expect(bindingsOf("import { findingIndexFields as fif } from './finding-index.js';")).toEqual(['fif', 'findingIndexFields']);
    expect(bindingsOf("import { findingIndexFields } from '../lib/finding-index.js';")).toEqual(['findingIndexFields']);
  });

  it('REFUSES a same-named import from a different module', () => {
    // The mis-extraction that matters: a decoy module would make a missing
    // stamp look present, and that is a green all-clear, not a false alarm.
    expect(bindingsOf("import { findingIndexFields } from './not-finding-index.js';")).toEqual(['findingIndexFields']);
    expect(bindingsOf("const { findingIndexFields: x } = await import('./decoy/index.js');")).toEqual(['findingIndexFields']);
  });

  it('REFUSES a nested destructure, which is a re-export not a binding', () => {
    const raw = "const { findingIndexFields: { kindOf } } = await import('./finding-index.js');";
    expect(bindingsOf(raw)).toEqual(['findingIndexFields']);
  });

  it('REFUSES a binding that exists only as quoted text', () => {
    const raw = [
      "const doc = \"import { findingIndexFields: sneaky } from './finding-index.js'\";",
      '// const { findingIndexFields: commented } = await import(\'./finding-index.js\');',
      "await prisma.finding.update({ where: { id: 'x' }, data: { evidenceJson: ev, ...sneaky(ev) } });",
    ].join('\n');
    expect(bindingsOf(raw), 'a decoy string literal produced a binding').toEqual(['findingIndexFields']);
    expect(updatesIn(raw, FINDING_INDEX), 'a decoy binding was accepted as a stamp').toBe(1);
  });
});

describe('self-test — the UPDATE sweep cannot be fooled (WK-032)', () => {
  it('THE POSITIVE CONTROL, in the same file as the rule: the real WK-032 shape with the spread REMOVED is reported', () => {
    // lib/lifecycle-sync.ts:385 verbatim, minus `...idxFields(ev)`. If this ever
    // returns 0 the update sweep is not looking at anything, and the sweep
    // below would be green for the wrong reason.
    const raw = [
      "const { findingIndexFields: idxFields } = await import('./finding-index.js');",
      "await prisma.finding.updateMany({ where: { id: r.id, status: { in: ['open'] } }, data: { status: 'false_positive', evidenceJson: stored as any } as any });",
    ].join('\n');
    expect(updatesIn(raw, FINDING_INDEX), 'a Finding update that rewrites evidenceJson without the spread was NOT reported').toBe(1);
  });

  it('and the same source WITH the spread is not reported', () => {
    const raw = [
      "const { findingIndexFields: idxFields } = await import('./finding-index.js');",
      "await prisma.finding.updateMany({ where: { id: r.id }, data: { status: 'false_positive', evidenceJson: stored as any, ...idxFields(ev) } as any });",
    ].join('\n');
    expect(updatesIn(raw, FINDING_INDEX), 'a correctly-stamped aliased update was flagged').toBe(0);
  });

  it('the direct (unaliased) update form is still accepted', () => {
    const raw = "import { findingIndexFields } from './finding-index.js';\nawait prisma.finding.update({ where: { id: 'f' }, data: { evidenceJson: ev, ...findingIndexFields(ev) } });";
    expect(updatesIn(raw, FINDING_INDEX)).toBe(0);
  });

  it('OUT OF SCOPE: a status/risk-only update carries no stamping obligation', () => {
    // The scope rule, stated as a test. These are the ~13 writers that a naive
    // "every update must spread" rule would flag, and flagging them is how a
    // static guard gets ignored.
    for (const data of [
      "{ status: 'verified_fixed' }",
      "{ riskScore: risk, slaDue }",
      "{ status: 'failed', dismissedReason: 'x' } as any",
      "{ lastSeen: new Date() }",
    ]) {
      const raw = `await prisma.finding.updateMany({ where: { id: 'f' }, data: ${data} });`;
      expect(updatesIn(raw, FINDING_INDEX), `out-of-scope write reported as a defect: ${data}`).toBe(0);
    }
  });

  it('OUT OF SCOPE even when it is in a file whose other call spreads the helper', () => {
    // The file-level blindness again, one tier down: a correct status-only
    // writer must not be dragged into scope by a sibling statement.
    const raw = [
      "import { findingIndexFields } from './finding-index.js';",
      "await prisma.finding.update({ where: { id: 'a' }, data: { evidenceJson: ev, ...findingIndexFields(ev) } });",
      "await prisma.finding.updateMany({ where: { id: 'b' }, data: { status: 'verified_fixed' } });",
    ].join('\n');
    expect(updatesIn(raw, FINDING_INDEX), 'a status-only writer inherited a sibling obligation').toBe(0);
  });

  it('a `where:` predicate naming an index column does NOT create an obligation', () => {
    // modules/vuln/routes.ts is this shape in production: its comment explains
    // why it must not rewrite the payload, and a whole-window search would read
    // that as a stamping site and report a correct writer as a defect.
    const raw = [
      "import { findingIndexFields } from './finding-index.js';",
      "await prisma.finding.update({ where: { id, evidencePkg: myPkg }, data: { status: targetStatus, lastSeen: new Date() } as any });",
    ].join('\n');
    expect(updatesIn(raw, FINDING_INDEX), 'a `where:` clause manufactured an obligation').toBe(0);
  });

  it('a bare (unspread) helper call is NOT a stamp', () => {
    // A partial stamp leaves two of the three columns behind, which is the
    // silent-drift this whole file exists to prevent.
    const raw = [
      "import { findingIndexFields } from './finding-index.js';",
      "await prisma.finding.update({ where: { id: 'f' }, data: { evidenceJson: ev, evidenceKind: findingIndexFields(ev).evidenceKind } });",
    ].join('\n');
    expect(updatesIn(raw, FINDING_INDEX), 'a partial (unspread) stamp was accepted').toBe(1);
  });

  it('the task-side twin: a paramsJson rewrite without taskIndexFields IS reported', () => {
    // modules/remediation/routes.ts:1007 verbatim in shape — the queue-coalesce
    // upgrade rewrites paramsJson and re-signs, and must restamp the index.
    const raw = [
      "import { taskIndexFields } from '../../lib/finding-index.js';",
      "await prisma.remediationTask.update({ where: { id: openDup.id }, data: { paramsJson: (isSqlite ? JSON.stringify(np) : np) as any, payloadHash: raised.payloadHash, signature: raised.signature } });",
    ].join('\n');
    expect(updatesIn(raw, TASK_INDEX), 'an unstamped paramsJson rewrite was NOT reported').toBe(1);
  });

  it('and the same source WITH `...taskIndexFields(np)` is not reported', () => {
    const raw = [
      "import { taskIndexFields } from '../../lib/finding-index.js';",
      "await prisma.remediationTask.update({ where: { id: openDup.id }, data: { paramsJson: np as any, ...taskIndexFields(np), payloadHash: h } });",
    ].join('\n');
    expect(updatesIn(raw, TASK_INDEX)).toBe(0);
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

describe('index-stamp UPDATE coverage (WK-032) — the call sites the create sweep never reached', () => {
  const files = walk(SRC);

  it('the update sweep FINDS obligations to check (its own positive control)', () => {
    // Non-vacuity, and it is the reason this cannot pass by looking at nothing:
    // a scope rule that matched no site would make the two sweeps below green
    // while proving nothing. The synthetic counterpart of this control — the
    // WK-032 source with the spread removed, asserted to BE reported — lives in
    // the self-test block above, in the same run.
    const f = inScopeCount(files, FINDING_INDEX);
    const t = inScopeCount(files, TASK_INDEX);
    expect(f, 'no in-scope prisma.finding.update sites — this sweep is looking at nothing').toBeGreaterThan(0);
    expect(t, 'no in-scope prisma.remediationTask.update sites — this sweep is looking at nothing').toBeGreaterThan(0);
  });

  it('ALIAS RESOLUTION IS LOAD-BEARING, not a feature only the self-tests use', () => {
    // Computed from the resolved ALIAS set alone. Zero here means either the
    // resolver regressed to an empty set, or nothing in the tree writes an
    // index stamp through a renamed binding — and in the second case the
    // machinery this lane added is dead code that only its own tests exercise.
    // The first case would also turn the sweep below red, so this cannot be
    // satisfied by a sweep that has quietly stopped seeing the aliased sites.
    const n = aliasedStampCount(files, FINDING_INDEX);
    expect(n, 'no production site stamps the Finding index through an aliased binding — the resolver is unexercised by real code').toBeGreaterThan(0);
  });

  it('every in-scope prod Finding UPDATE spreads findingIndexFields (directly or via a resolved alias)', () => {
    const bad = updateSites(files, FINDING_INDEX);
    expect(bad, `Finding updates that rewrite evidenceJson (or an index column) without restamping it:\n${bad.map((s) => `  ${s.file}:${s.line}  ${s.call}  [${s.tier}]`).join('\n')}`).toEqual([]);
  });

  it('every in-scope prod RemediationTask UPDATE spreads taskIndexFields (directly or via a resolved alias)', () => {
    const bad = updateSites(files, TASK_INDEX);
    expect(bad, `RemediationTask updates that rewrite paramsJson (or an index column) without restamping it:\n${bad.map((s) => `  ${s.file}:${s.line}  ${s.call}  [${s.tier}]`).join('\n')}`).toEqual([]);
  });
});
