// Mojibake detection + repair (encoding pipeline hardening).
//
// Root cause (byte-proven): UTF-8 source text was read as Windows-1252 and
// re-saved as UTF-8 (once or twice) by legacy editor tooling. The reverse —
// cp1252-encode then strict-UTF-8-decode, stabilized over up to 3 rounds —
// restores the original bytes. Every transform is guarded: the strict decode
// must succeed AND the suspicious-character count must strictly decrease,
// so legitimate Unicode (ellipsis, quotes, section sign, arrows) can never
// qualify and passes through untouched.
//
// This file is pure ASCII by construction (numeric code-point tables only)
// so no editor can re-corrupt it.

/** U+XXXX -> cp1252 byte for the 0x80-0x9F specials. */
const CP1252_REVERSE: Record<number, number> = {
  0x20ac: 0x80, 0x201a: 0x82, 0x0192: 0x83, 0x201e: 0x84, 0x2026: 0x85,
  0x2020: 0x86, 0x2021: 0x87, 0x02c6: 0x88, 0x2030: 0x89, 0x0160: 0x8a,
  0x2039: 0x8b, 0x0152: 0x8c, 0x017d: 0x8e, 0x2018: 0x91, 0x2019: 0x92,
  0x201c: 0x93, 0x201d: 0x94, 0x2022: 0x95, 0x2013: 0x96, 0x2014: 0x97,
  0x02dc: 0x98, 0x2122: 0x99, 0x0161: 0x9a, 0x203a: 0x9b, 0x0153: 0x9c,
  0x017e: 0x9e, 0x0178: 0x9f,
};

/** cp1252 byte -> code point for 0x80-0x9F (stray-byte repair). */
const CP1252_FORWARD: Record<number, number> = {
  0x80: 0x20ac, 0x82: 0x201a, 0x83: 0x0192, 0x84: 0x201e, 0x85: 0x2026,
  0x86: 0x2020, 0x87: 0x2021, 0x88: 0x02c6, 0x89: 0x2030, 0x8a: 0x0160,
  0x8b: 0x2039, 0x8c: 0x0152, 0x8e: 0x017d, 0x91: 0x2018, 0x92: 0x2019,
  0x93: 0x201c, 0x94: 0x201d, 0x95: 0x2022, 0x96: 0x2013, 0x97: 0x2014,
  0x98: 0x02dc, 0x99: 0x2122, 0x9a: 0x0161, 0x9b: 0x203a, 0x9c: 0x0153,
  0x9e: 0x017e, 0x9f: 0x0178,
};

function isSuspiciousChar(cp: number): boolean {
  if (cp === 0x20ac) return true;
  if (cp >= 0xc0 && cp <= 0xff) return true;
  if (cp >= 0x2018 && cp <= 0x201e) return true;
  if (cp === 0x2020 || cp === 0x2021 || cp === 0x2026) return true;
  if (cp === 0x2039 || cp === 0x203a) return true;
  if (cp === 0x0152 || cp === 0x0153 || cp === 0x0178) return true;
  if (cp === 0x02c6 || cp === 0x02dc) return true;
  if (cp === 0x0192 || cp === 0x0160 || cp === 0x0161) return true;
  if (cp === 0x017d || cp === 0x017e || cp === 0x2030 || cp === 0x2122) return true;
  return false;
}

export function suspiciousCount(s: string): number {
  let n = 0;
  for (const ch of s) {
    if (isSuspiciousChar(ch.codePointAt(0) as number)) n++;
  }
  return n;
}

function encodeCp1252Strict(s: string): number[] | null {
  const out: number[] = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0) as number;
    if (Object.prototype.hasOwnProperty.call(CP1252_REVERSE, cp)) {
      out.push(CP1252_REVERSE[cp]);
      continue;
    }
    if (cp <= 0xff) {
      out.push(cp);
      continue;
    }
    return null;
  }
  return out;
}

/** One reverse round; null when strict UTF-8 decode fails. */
export function reverseOnce(s: string): string | null {
  const bytes = encodeCp1252Strict(s);
  if (!bytes) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bytes));
  } catch {
    return null;
  }
}

export function repairMojibakeRun(run: string): { level: number; restored: string } {
  let cur = run;
  let level = 0;
  for (let i = 0; i < 3; i++) {
    const next = reverseOnce(cur);
    if (next === null || next === cur) break;
    if (suspiciousCount(next) >= suspiciousCount(cur)) break;
    cur = next;
    level = i + 1;
  }
  return { level, restored: cur };
}

export function repairMojibakeText(text: string): { text: string; runsFixed: number } {
  let runsFixed = 0;
  const out = text.replace(/[^\x00-\x7F]+/g, (run) => {
    const r = repairMojibakeRun(run);
    if (r.level > 0) {
      runsFixed++;
      return r.restored;
    }
    return run;
  });
  return { text: out, runsFixed };
}

function encodeCodePointUtf8(cp: number): number[] {
  if (cp < 0x80) return [cp];
  if (cp < 0x800) return [0xc0 | (cp >> 6), 0x80 | (cp & 0x3f)];
  if (cp < 0x10000) return [0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f)];
  return [0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f)];
}

function isContinuation(b: number): boolean {
  return (b & 0xc0) === 0x80;
}

/**
 * Byte-level repair: pass through structurally valid UTF-8 sequences
 * untouched; map stray legacy bytes (0x80-0xFF outside any valid sequence)
 * through the cp1252 table to proper UTF-8. Then run text-level repair.
 */
export function repairFileBytes(buf: Uint8Array): { text: string; fixedInvalid: number } {
  const bytes = Array.from(buf);
  const out: number[] = [];
  let fixedInvalid = 0;
  let i = 0;
  const takeSeq = (len: number): boolean => {
    if (i + len > bytes.length) return false;
    for (let j = 1; j < len; j++) {
      if (!isContinuation(bytes[i + j])) return false;
    }
    return true;
  };
  while (i < bytes.length) {
    const b = bytes[i];
    if (b < 0x80) {
      out.push(b);
      i++;
      continue;
    }
    let len = 0;
    if (b >= 0xc2 && b <= 0xdf) len = 2;
    else if (b >= 0xe0 && b <= 0xef) len = 3;
    else if (b >= 0xf0 && b <= 0xf4) len = 4;
    let valid = len > 0 && takeSeq(len);
    if (valid && len === 3) {
      const cp = ((b & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f);
      // Reject overlongs and UTF-16 surrogates.
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) valid = false;
      if (b === 0xe0 && bytes[i + 1] < 0xa0) valid = false;
      if (b === 0xed && bytes[i + 1] > 0x9f) valid = false;
    }
    if (valid && len === 4) {
      const cp = ((b & 0x07) << 18) | ((bytes[i + 1] & 0x3f) << 12) | ((bytes[i + 2] & 0x3f) << 6) | (bytes[i + 3] & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) valid = false;
      if (b === 0xf0 && bytes[i + 1] < 0x90) valid = false;
      if (b === 0xf4 && bytes[i + 1] > 0x8f) valid = false;
    }
    if (valid) {
      for (let j = 0; j < len; j++) out.push(bytes[i + j]);
      i += len;
      continue;
    }
    // Stray legacy byte: map through cp1252 (0x80-0x9F specials, else identity).
    const cp = Object.prototype.hasOwnProperty.call(CP1252_FORWARD, b) ? CP1252_FORWARD[b] : b;
    for (const ob of encodeCodePointUtf8(cp)) out.push(ob);
    fixedInvalid++;
    i++;
  }
  const text = new TextDecoder('utf-8').decode(Uint8Array.from(out));
  return { text, fixedInvalid };
}
