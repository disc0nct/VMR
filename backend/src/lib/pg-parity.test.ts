import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

// Parity lock (round-6): Prisma `contains` on the String-on-sqlite / Json-on-pg
// columns (evidenceJson, paramsJson, resultJson, rollbackJson, configJson,
// before/afterJson) compiles to JSONB containment on the postgres profile and
// silently matches NOTHING (or throws). Production code must filter the
// denormalized dialect-safe columns instead (Finding.evidenceKind/evidencePkg/
// evidenceKb, RemediationTask.targetCve/targetPkg) - this scan fails the build
// if anyone reintroduces a JSON-column substring filter.

const FORBIDDEN = /\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson|responseJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson)\s*:\s*\{[^}]*\bcontains\b/g;

function walk(dir: string, out: string[] = []): string[] {
  for (const f of fs.readdirSync(dir)) {
    const p = path.join(dir, f);
    const st = fs.statSync(p);
    if (st.isDirectory()) { if (!/node_modules|dist|\.next|generated/.test(f)) walk(p, out); }
    else if (/\.ts$/.test(f) && !/\.test\.ts$/.test(f)) out.push(p);
  }
  return out;
}

describe('pg-parity: no substring filters on JSON-duality columns in production code', () => {
  it('backend/src contains no `<jsonCol>: { contains }` Prisma filters', () => {
    const src = path.resolve(__dirname, '..');
    const offenders: string[] = [];
    for (const file of walk(src)) {
      const t = fs.readFileSync(file, 'utf8');
      for (const m of t.matchAll(FORBIDDEN)) {
        // Explicitly dialect-branched arms (isSqliteUrl() guarding the array
        // spread that contains the filter, same or preceding line) are the
        // sanctioned escape hatch: they only build the filter on sqlite.
        const upto = t.slice(0, m.index);
        const lineStart = upto.lastIndexOf('\n', upto.length - 1) + 1;
        const prevLineStart = upto.lastIndexOf('\n', Math.max(0, lineStart - 2)) + 1;
        const ctx = t.slice(prevLineStart, m.index + m[0].length);
        if (/isSqliteUrl/.test(ctx)) continue;
        offenders.push(`${path.relative(src, file)}: ${m[0].replace(/\s+/g, ' ').slice(0, 70)}`);
      }
    }
    expect(offenders, 'reintroduced JSON-substring filters:\n' + offenders.join('\n')).toEqual([]);
  });
});
