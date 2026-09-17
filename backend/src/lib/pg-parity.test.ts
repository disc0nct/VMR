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

const FORBIDDEN = /\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson|responseJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson)\s*:\s*\{[^}]*\b(contains|startsWith|endsWith)\b/g;
const FORBIDDEN_RAW = /\$queryRaw[^;]*\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson|responseJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson)\b|\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson)\b[^;]*\bLIKE\b/i;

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
  it('backend/src contains no `<jsonCol>: { contains|startsWith|endsWith }` Prisma filters', () => {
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
      // $queryRaw / LIKE on duality columns is never dialect-safe (per-line, not
      // whole-file — comments that merely mention both words are not violations).
      for (const line of t.split('\n')) {
        if (/isSqliteUrl/.test(line)) continue;
        if (/\$queryRaw/.test(line) && /\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson|responseJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson)\b/.test(line)) {
          offenders.push(`${path.relative(src, file)}: raw SQL on duality column: ${line.trim().slice(0, 70)}`);
        } else if (/\bLIKE\b/i.test(line) && /\b(?:evidenceJson|paramsJson|resultJson|rollbackJson|configJson|beforeJson|afterJson)\b/.test(line)) {
          offenders.push(`${path.relative(src, file)}: LIKE on duality column: ${line.trim().slice(0, 70)}`);
        }
      }
    }
    expect(offenders, 'reintroduced JSON-substring filters:\n' + offenders.join('\n')).toEqual([]);
  });

  it('no unguarded `JSON.stringify` writes to Json-on-pg columns in production code', () => {
    // Columns that are native Json on postgres must be written via
    // `(isSqliteUrl() ? JSON.stringify(v) : v)` — a bare stringify stores a
    // JSON string INSIDE the Json column on pg (double-encode; readers then
    // see a string where they expect an object). Columns deliberately String
    // on BOTH dialects (PostureRemediation params/resultJson, EolException
    // approvalsJson — writers stringify, readers parse string-or-object) are
    // allowlisted per file below.
    const WRITE_RE = /\b(paramsJson|resultJson|rollbackJson|evidenceJson|configJson|managersJson|diskJson|portsJson|servicesJson|pendingRebootJson)\s*:\s*JSON\.stringify\(/g;
    const STRING_ON_BOTH = new Set([
      'modules/posture/routes.ts', // PostureRemediation.*Json: String on both dialects by design
      'modules/lifecycle/routes.ts', // EolException.approvalsJson: String on both dialects by design
    ]);
    const src = path.resolve(__dirname, '..');
    const offenders: string[] = [];
    for (const file of walk(src)) {
      const rel = path.relative(src, file).replace(/\\/g, '/');
      if (STRING_ON_BOTH.has(rel)) continue;
      const t = fs.readFileSync(file, 'utf8');
      for (const m of t.matchAll(WRITE_RE)) {
        const upto = t.slice(0, m.index);
        const lineStart = upto.lastIndexOf('\n', upto.length - 1) + 1;
        const prevLineStart = upto.lastIndexOf('\n', Math.max(0, lineStart - 2)) + 1;
        const ctx = t.slice(prevLineStart, m.index + m[0].length);
        // Inline `(isSqliteUrl() ? JSON.stringify(v) : v)` on the same line
        // is the sanctioned pattern (helper-based jsonFor() writes don't
        // match this regex at all, so they pass trivially).
        if (/isSqliteUrl/.test(ctx)) continue;
        offenders.push(`${rel}: ${m[0].replace(/\s+/g, ' ').slice(0, 70)}`);
      }
    }
    expect(offenders, 'unguarded JSON.stringify writes to Json-on-pg columns:\n' + offenders.join('\n')).toEqual([]);
  });

  it('lock patterns catch startsWith/endsWith/queryRaw/LIKE (synthetic violating snippets)', () => {
    const badStarts = `await prisma.finding.findMany({ where: { evidenceJson: { startsWith: '{"a"' } } })`;
    const badEnds = `await prisma.finding.findMany({ where: { paramsJson: { endsWith: '}' } } })`;
    const badRaw = `await prisma.$queryRaw\`SELECT * FROM Finding WHERE evidenceJson LIKE '%x%'\``;
    expect([...badStarts.matchAll(FORBIDDEN)].length).toBeGreaterThan(0);
    expect([...badEnds.matchAll(FORBIDDEN)].length).toBeGreaterThan(0);
    // per-line raw detection (same rule as the scan above)
    const lineHitsRaw = (line: string) => /\$queryRaw/.test(line) && /\bevidenceJson\b/.test(line);
    const lineHitsLike = (line: string) => /\bLIKE\b/i.test(line) && /\bevidenceJson\b/.test(line);
    expect(lineHitsRaw(badRaw) || lineHitsLike(badRaw)).toBe(true);
  });
});
