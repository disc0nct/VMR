// Completion audit for the read-silence class. Waves 16-19 closed five boundaries and
// about fifteen individual sites, every one of them NAMED by a lane. A class closed by
// enumeration is only closed if the enumeration was complete, and this campaign has
// already been bitten three times by a census that could not see a spelling:
//
//   - a NUL byte made ripgrep report 17 `catch {}` in a file where a NUL-aware read
//     finds 50, a 66% under-count with nothing in the output to signal it;
//   - `catch {}` in a COMMENT was counted by a word match;
//   - a promise `.catch()` is not a TryStatement, so walking try->catch missed all of
//     them (this is how inventory:1016 survived BE-065).
//
// So this walks the TypeScript AST, counts NUL bytes and reports parse diagnostics, and
// looks for BOTH the try/catch form and the promise-catch form.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

// `backend/scripts/` -> ONE level up is `backend/`. My first version went up TWIPLE and
// therefore walked the REPO ROOT, which is how the first run printed `backend/src/...`
// paths and reported 217 files - a tree that includes anything else in the checkout. An
// instrument pointed at the wrong tree produces a plausible number for the wrong
// question, which is the failure mode this file exists to avoid.
const BACKEND = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (['node_modules', 'dist', '.next', 'coverage'].includes(name)) continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (name.endsWith('.ts') && !name.endsWith('.test.ts') && !name.endsWith('.d.ts')) out.push(full);
  }
  return out;
}

// A substituted value: what the catch arm PRODUCES rather than what it throws.
const SUBSTITUTES = /return\s+(null|\[\]|\{\}|0|false|true|''|"")\s*;|=\s*(null|\[\])\s*;|\|\|\s*\[\]|\.catch\(\s*\(\)\s*=>\s*(null|\[\]|\{\}|false|0)/;

const files = walk(BACKEND);
let nulFiles = 0;
let parseIssues = 0;
const findings = [];

for (const file of files) {
  const rel = path.relative(BACKEND, file).split(path.sep).join('/');
  const raw = readFileSync(file);
  if (raw.includes(0)) nulFiles += 1;
  const text = raw.toString('utf8');
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true);
  const diags = sf.parseDiagnostics || [];
  if (diags.length) {
    parseIssues += 1;
    console.log(`  PARSE ISSUE in ${rel}: ${diags.length} diagnostic(s) - this file is NOT counted below`);
  }

  const visit = (node) => {
    // ---- form 1: try { ... } catch { <substitute> } ----
    if (ts.isCatchClause(node)) {
      const body = node.block.getText(sf);
      if (SUBSTITUTES.test(body) && !/rethrow|throw\s/.test(body)) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
        findings.push({ rel, line, form: 'try/catch', body: body.replace(/\s+/g, ' ').slice(0, 80) });
      }
    }
    // ---- form 2: promise .catch() ----
    if (ts.isCallExpression(node) && node.expression.getText(sf).endsWith('.catch')) {
      const arg = node.arguments[0];
      if (arg && SUBSTITUTES.test(arg.getText(sf))) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
        findings.push({ rel, line, form: '.catch()', body: arg.getText(sf).replace(/\s+/g, ' ').slice(0, 80) });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

console.log(`  instrument: TypeScript AST over ${files.length} production .ts files`);
console.log(`  files containing a NUL byte: ${nulFiles}   files with parse diagnostics: ${parseIssues}`);
console.log(`  catch-arms that SUBSTITUTE a value: ${findings.length}`);
const byFile = new Map();
for (const f of findings) byFile.set(f.rel, (byFile.get(f.rel) || 0) + 1);
console.log(`  across ${byFile.size} files`);
console.log('');
for (const f of findings.sort((a, b) => (a.rel + a.line).localeCompare(b.rel + b.line))) {
  console.log(`  ${f.rel}:${f.line}  [${f.form}]  ${f.body}`);
}