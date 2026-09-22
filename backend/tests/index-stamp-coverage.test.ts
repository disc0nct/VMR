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

describe('index-stamp writer coverage (P2)', () => {
  it('every prod Finding create spreads findingIndexFields', () => {
    const bad: string[] = [];
    for (const f of walk(SRC)) {
      const src = fs.readFileSync(f, 'utf8');
      if (/\.finding\.create(Many)?\s*\(/.test(src) && !src.includes('findingIndexFields')) {
        bad.push(path.relative(SRC, f));
      }
    }
    expect(bad).toEqual([]);
  });
  it('every prod RemediationTask create spreads taskIndexFields', () => {
    const bad: string[] = [];
    for (const f of walk(SRC)) {
      const src = fs.readFileSync(f, 'utf8');
      if (/remediationTask\.create\s*\(/.test(src) && !src.includes('taskIndexFields')) {
        bad.push(path.relative(SRC, f));
      }
    }
    expect(bad).toEqual([]);
  });
});
