import { describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { looksLikeBareRpmVersion, refuseLiveDatabase } from '../scripts/backfill-rpm-evr.mjs';

/**
 * AG-035's audit. Two claims are locked here, and both of them are claims about what the tool
 * REFUSES to do, which is the part that can rot silently.
 *
 * 1. `looksLikeBareRpmVersion` recognises the shape the old collector stored and does NOT
 *    misclassify a full EVR as bare. A predicate that flagged every version would produce a
 *    manifest listing the whole fleet, and one that flagged none would report "nothing to
 *    repair" over a database full of prefixes.
 * 2. The live-database refusal actually REFUSES, and the override is explicit. This is the
 *    `destructive-db.ts` rule: a gate that skips is how a green run lost the wipe, so a refusal
 *    that quietly continued would be worse than no refusal.
 */
describe('AG-035 rpm EVR audit', () => {
  it('recognises exactly the shape the old collector stored', () => {
    // POSITIVE CONTROL FIRST: the whole predicate is vacuous if nothing matches, so establish
    // that it matches the real defect before asserting anything about the other direction.
    for (const bare of ['1.2.3', '4.18.0', '5', '1.2.3.4.5']) {
      expect(looksLikeBareRpmVersion(bare), `${bare} IS a bare %VERSION - the old query stored exactly this`).toBe(true);
    }
  });

  it('does NOT flag a version that is already a full EVR', () => {
    // The negative direction, and it is the one that matters: a full EVR flagged as bare would
    // put a correct row in the manifest and send an operator to re-inventory a host for nothing.
    for (const full of ['1.2.3-4.el9', '1:1.0-1', '1.2.3-4.el8_1', '4.18.0-425.13.1.el8_1']) {
      expect(looksLikeBareRpmVersion(full), `${full} is a complete EVR and must not be flagged`).toBe(false);
    }
  });

  it('handles the awkward inputs without a crash or a false positive', () => {
    for (const odd of ['', null, undefined, '1.2.3~rc1', '2:0.1-1', '1.2.3-1.el9_2']) {
      expect(looksLikeBareRpmVersion(odd as never), `${JSON.stringify(odd)} should not be treated as a bare version`).toBe(false);
    }
  });

  it('REFUSES the live database, and says which file and how big', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ag035-'));
    try {
      const live = join(dir, 'dev.db');
      writeFileSync(live, 'x'.repeat(2048));
      // No --i-know-this-is-dev in this process's argv, so this must throw. Asserting the THROW
      // rather than the return is the point: a refusal that returns a note is not a refusal.
      expect(() => refuseLiveDatabase(`file:${live}`), 'the live database was NOT refused').toThrow(/Refusing to audit the LIVE database/);
      expect(() => refuseLiveDatabase(`file:${live}`)).toThrow(/--i-know-this-is-dev/);
      // And it must name the file, so the operator knows what was protected.
      expect(() => refuseLiveDatabase(`file:${live}`)).toThrow(/dev\.db/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('ALLOWS a non-live path, and reports its size - so the refusal is a name rule, not a blanket one', () => {
    // A blanket refusal would be useless: the audit's whole job is to run against a real
    // database. So the positive control is that an ordinary copy IS audited.
    const dir = mkdtempSync(join(tmpdir(), 'ag035-ok-'));
    try {
      const copy = join(dir, 'copy.db');
      writeFileSync(copy, 'x'.repeat(4096));
      const r = refuseLiveDatabase(`file:${copy}`);
      expect(r.note, 'a non-live database was refused anyway').toContain('copy.db');
      expect(r.note, 'the size is not reported, so a mistyped --database fails late').toMatch(/MB/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a missing database is reported, not thrown - there is nothing to audit and nothing to refuse', () => {
    const r = refuseLiveDatabase('file:' + join(tmpdir(), 'definitely-not-here-9f3a.db'));
    expect(r.note).toMatch(/does not exist/);
  });
});
