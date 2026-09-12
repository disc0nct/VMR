import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { repairMojibakeRun } from './lib/encoding.js';

/**
 * Repo-wide encoding guard (regression net for the mojibake audit).
 * Every source file must be strict-valid UTF-8 with zero cp1252-misread
 * runs: UTF-8 text once read as Windows-1252 and re-saved (the PS5.1 edit
 * vector) is corruption, never intent. Follows the repo's static-test
 * pattern (source-string assertions, cf. widgets.test.tsx).
 * Pure ASCII file by construction — immune to the vector it guards.
 */
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const ROOTS = ['backend/src', 'frontend/app', 'frontend/components', 'agent/supervisor', 'shared', 'scripts'];
const EXTS = new Set(['.ts', '.tsx', '.go', '.ps1', '.js', '.mjs', '.cjs']);
const SKIP_DIRS = new Set(['node_modules', '.next', 'dist', 'coverage', '.git']);

function collect(dir: string, out: string[]) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'mojibake-scan.cjs' || e.name === 'repair-mojibake.ts') continue; // audit scaffolding
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      collect(p, out);
      continue;
    }
    if (EXTS.has(path.extname(e.name))) out.push(p);
  }
}

function sourceFiles(): string[] {
  const out: string[] = [];
  for (const r of ROOTS) {
    const d = path.join(repoRoot, r);
    if (fs.existsSync(d)) collect(d, out);
  }
  return out;
}

describe('repo encoding guard: no mojibake in sources', () => {
  it('every source file is strict-valid UTF-8', () => {
    const bad: string[] = [];
    for (const f of sourceFiles()) {
      try {
        new TextDecoder('utf-8', { fatal: true }).decode(fs.readFileSync(f));
      } catch {
        bad.push(path.relative(repoRoot, f));
      }
    }
    expect(bad).toEqual([]);
  });

  it('no cp1252-misread runs in sources', () => {
    const bad: string[] = [];
    for (const f of sourceFiles()) {
      let text: string;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(fs.readFileSync(f));
      } catch {
        continue; // reported by the strict-validity test above
      }
      const lines = text.split('\n');
      lines.forEach((line, idx) => {
        const re = /[^\x00-\x7F]+/g;
        let m: RegExpExecArray | null;
        while ((m = re.exec(line)) !== null) {
          if (repairMojibakeRun(m[0]).level > 0) {
            bad.push(`${path.relative(repoRoot, f)}:${idx + 1}`);
            break;
          }
        }
      });
    }
    expect(bad).toEqual([]);
  });
});
