import { describe, it, expect } from 'vitest';
import {
  suspiciousCount,
  reverseOnce,
  repairMojibakeRun,
  repairMojibakeText,
  repairFileBytes,
} from './encoding.js';

/**
 * Mojibake repair (Phase 1 root cause, byte-proven): UTF-8 text was read as
 * Windows-1252 and re-saved as UTF-8 (once or twice) by legacy editor
 * tooling. The reverse (cp1252-encode + strict-UTF-8-decode, stabilized)
 * restores the original. Guards: strict decode must succeed AND the
 * suspicious-character count must strictly decrease — legitimate Unicode
 * passes through untouched.
 *
 * NOTE: all non-ASCII values below use String.fromCodePoint (never typed
 * raw), so this file is immune to editor transcoding.
 */
const U = (...cps: number[]) => String.fromCodePoint(...cps);
// Reference strings under test:
const EM_DASH = U(0x2014); // — intended char, file bytes E2 80 94
const L1_DASH = U(0x00e2, 0x20ac, 0x201d); // â€" : E2 80 94 misread once
const L2_DASH = U(0x00c3, 0x00a2, 0x00e2, 0x201a, 0x00ac, 0x00e2, 0x20ac, 0x009d); // twice
const ARROW = U(0x2192);
const L1_ARROW = U(0x00e2, 0x2020, 0x2019); // →
const MIDDOT = U(0x00b7);
const L1_MIDDOT = U(0x00c2, 0x00b7); // ·
const LQUOTE = U(0x201c);
const RQUOTE = U(0x201d);
const L1_LQUOTE = U(0x00e2, 0x20ac, 0x009c); // “
const L1_RQUOTE = U(0x00e2, 0x20ac, 0x009d); // â€�
const HELLIP = U(0x2026);
const RSQUO = U(0x2019);
const E_ACUTE = U(0x00e9);
const SECTION = U(0x00a7);

describe('suspiciousCount', () => {
  it('counts cp1252-misread alphabet chars', () => {
    expect(suspiciousCount('abc')).toBe(0);
    expect(suspiciousCount(EM_DASH)).toBe(0);
    expect(suspiciousCount(L1_DASH)).toBeGreaterThan(0);
  });
});

describe('reverseOnce', () => {
  it('reverses single-level mojibake with a proper cp1252 table', () => {
    // â(U+00E2)->E2, EUR(U+20AC)->0x80, ”(U+201D)->0x94 === original E2 80 94
    expect(reverseOnce(L1_DASH)).toBe(EM_DASH);
    expect(reverseOnce(L1_ARROW)).toBe(ARROW);
    expect(reverseOnce(L1_MIDDOT)).toBe(MIDDOT);
  });
  it('returns null when strict UTF-8 decode fails (legit text safe)', () => {
    expect(reverseOnce(HELLIP)).toBeNull(); // U+2026 -> 0x85 lone continuation
    expect(reverseOnce(RSQUO)).toBeNull();
    expect(reverseOnce(E_ACUTE)).toBeNull();
    expect(reverseOnce('plain ascii')).not.toBeNull();
  });
});

describe('repairMojibakeRun', () => {
  it('repairs level-1 runs', () => {
    expect(repairMojibakeRun(L1_DASH)).toEqual({ level: 1, restored: EM_DASH });
    expect(repairMojibakeRun(L1_LQUOTE + 'hi' + L1_RQUOTE)).toEqual({ level: 1, restored: LQUOTE + 'hi' + RQUOTE });
    expect(repairMojibakeRun(L1_MIDDOT)).toEqual({ level: 1, restored: MIDDOT });
  });
  it('repairs level-2 runs (double-encoded em-dash, byte-proven)', () => {
    const r = repairMojibakeRun(L2_DASH);
    expect(r.level).toBe(2);
    expect(r.restored).toBe(EM_DASH);
  });
  it('leaves legitimate Unicode untouched (level 0)', () => {
    expect(repairMojibakeRun(HELLIP)).toEqual({ level: 0, restored: HELLIP });
    expect(repairMojibakeRun(RSQUO)).toEqual({ level: 0, restored: RSQUO });
    expect(repairMojibakeRun(SECTION + '22')).toEqual({ level: 0, restored: SECTION + '22' });
    expect(repairMojibakeRun(ARROW)).toEqual({ level: 0, restored: ARROW });
  });
});

describe('repairMojibakeText', () => {
  it('repairs mixed lines run-by-run, preserving clean text', () => {
    const out = repairMojibakeText('// Device group ' + L1_DASH + ' DB first (no hardcoded map)');
    expect(out.text).toBe('// Device group ' + EM_DASH + ' DB first (no hardcoded map)');
    expect(out.runsFixed).toBe(1);
  });
  it('leaves clean text byte-identical', () => {
    const clean = 'const x = "caf' + E_ACUTE + ' ' + HELLIP + ' ' + ARROW + ' ' + SECTION + '"; // ' + HELLIP + ' fine';
    expect(repairMojibakeText(clean)).toEqual({ text: clean, runsFixed: 0 });
  });
});

describe('repairFileBytes', () => {
  it('maps a raw stray cp1252 byte (0x97) to proper UTF-8 em-dash', () => {
    // live case: describe("create schema <0x97> pip/...") in a test file
    const buf = Buffer.from([0x28, 0x97, 0x29]); // (<0x97>)
    const r = repairFileBytes(buf);
    expect(r.fixedInvalid).toBe(1);
    expect(r.text).toBe('(' + EM_DASH + ')');
  });
  it('passes valid UTF-8 through untouched', () => {
    const buf = Buffer.from('caf' + E_ACUTE + ' ' + HELLIP + ' ' + ARROW, 'utf8');
    const r = repairFileBytes(buf);
    expect(r.fixedInvalid).toBe(0);
    expect(r.text).toBe('caf' + E_ACUTE + ' ' + HELLIP + ' ' + ARROW);
  });
});
