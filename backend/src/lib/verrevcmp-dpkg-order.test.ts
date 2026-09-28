import { describe, expect, it } from 'vitest';
import { compareVersions } from './version.js';

/**
 * AG-036: the server's `verrevcmp` ordering omits half of dpkg's `order()` table.
 *
 * The bug: `ord` returned `ch.charCodeAt(0)` for every non-`~`, non-end character, so punctuation
 * scored by its raw code - `+` is 43, `-` is 45, `.` is 46, and letters start at 65. That makes
 * `1.0+` sort BELOW `1.0a`.
 *
 * dpkg's actual `order()` is:
 *
 *     if (c == '~')    return -1;        // before everything, including end-of-string
 *     if (c == '\0')   return 0;         // end-of-string
 *     if (isalpha(c))  return c;         // letters, by char code
 *     return c + 256;                    // EVERYTHING ELSE, after every letter
 *
 * so dpkg says `1.0+` is GREATER than `1.0a` (299 vs 97). The two implementations are INVERTED
 * on those pairs, and the Go agent is on the correct side - which is the more serious half of
 * this row, because the file header claims dpkg-oracle verification for this comparator.
 *
 * The cases below are the ones that discriminate. A test that only exercised digits and letters
 * would have passed against the broken `ord`, which is why each one here names the character
 * whose placement is at stake.
 */
describe('AG-036: verrevcmp matches dpkg order() for non-letter characters', () => {
  const cases: Array<[string, string, number, string]> = [
    // '+' is the one that matters in practice: it is the only non-letter character that
    // routinely appears INSIDE an upstream version (Debian's `+dfsg`, `+deb1u1` rebuilds), so it
    // is the character whose placement actually reaches `ord` in real version strings.
    ['1.0+', '1.0a', 1, "'+' must sort ABOVE a letter: dpkg gives it c+256, not its raw code"],
    ['1.0a', '1.0+', -1, 'the reverse of the above, so the assertion cannot pass by accident'],
    ['1.0+deb1u1', '1.0', 1, "a real Debian rebuild suffix above the shorter upstream"],
    // '.' likewise reaches ord, because a dot is never the version separator.
    ['1.0.1', '1.0a', 1, "'.' sorts above a letter for the same reason"],
    // '~' is the one the previous code got RIGHT, and it must stay right: it is the only
    // character that sorts before end-of-string, which is what makes a pre-release precede its
    // release.
    ['1.0~rc1', '2.0', -1, "'~' sorts below everything, including the end of a string"],
    ['1.0~', '1.0', -1, "'~' is below end-of-string, so a pre-release precedes its release"],
    ['1.0-1~', '1.0-1', -1, "'~' against an explicit end, the case dpkg encodes as order() == -1"],
    // Punctuation against end-of-string: '+' (299) against the end (0). This is the OTHER side of
    // the +256 branch - the first cases put punctuation against a LETTER (97), this one puts it
    // against the 0 that end-of-string returns, so both branches of the corrected `ord` are
    // exercised and a version that special-cased only the letter edge would still fail here.
    ['1.0+1', '1.0', 1, "'+' (299) above end-of-string (0), so the +256 continuation is the greater version"],
  ];

  it('WHY no case exercises ord(\'-\'): Debian consumes it as the version separator first', () => {
    // This is worth stating rather than papering over with a wrong expectation, because I wrote
    // `1.0-1` vs `1.0a` as a case and it failed - and the failure was my test, not the code.
    // dpkg splits `version-debian_revision` BEFORE comparing, so `1.0-1` is upstream `1.0` plus
    // revision `1`, and `1.0a` is upstream `1.0a` with no revision. The comparison therefore
    // decides on the UPSTREAMS (`1.0` < `1.0a`, because 'a' sorts above end-of-string) and
    // `ord` never sees the '-'. An upstream version may only contain a '-' if it is escaped, so
    // in practice `ord('-')` is nearly unreachable - which is why the cases above use '+', '.'
    // and '~', the characters that actually reach it.
    expect(Math.sign(compareVersions('1.0-1', '1.0a', 'debian')), 'the separator is consumed before ord').toBe(-1);
    expect(Math.sign(compareVersions('1.0-1', '1.0-2', 'debian')), 'equal upstreams must fall through to the REVISION').toBe(-1);
  });

  for (const [a, b, want, why] of cases) {
    it(`${a} vs ${b}`, () => {
      const got = Math.sign(compareVersions(a, b, 'debian'));
      expect(got, `${why}\n  compareVersions(${JSON.stringify(a)}, ${JSON.stringify(b)}, 'debian') = ${got}, want ${want}`).toBe(want);
      // Symmetry is part of the property, not a separate case: a comparator that disagrees with
      // itself under argument swap is broken in a way a one-directional table can miss.
      expect(
        Math.sign(compareVersions(b, a, 'debian')),
        `the reverse comparison disagrees: ${a}/${b} and ${b}/${a} must be exact negatives`,
      ).toBe(-want);
    });
  }

  it('POSITIVE CONTROL: the digit and letter comparisons that were already right stay right', () => {
    // Without this, a "fix" that simply reversed ord would pass every case above and break
    // everything dpkg already had right.
    for (const [a, b, want] of [
      ['1.0', '1.1', -1],
      ['1.10', '1.9', 1],       // numeric, not lexical - the classic trap
      ['1.0a', '1.0b', -1],
      ['1.0', '1.0', 0],
      ['1.01', '1.1', 0],        // leading zeros are not significant
    ] as Array<[string, string, number]>) {
      expect(
        Math.sign(compareVersions(a, b, 'debian')),
        `${a} vs ${b} changed: it was right before and must stay right`,
      ).toBe(want);
    }
  });

  // A test that used to live here asserted that version.ts still MENTIONS dpkg, on the theory
  // that it keeps the file's dpkg-oracle claim honest. It has been removed, and the reason is the
  // point: `expect(src).toMatch(/dpkg/)` is a claim about the TEXT of a file, not about what the
  // code computes. It passed the moment the fix's own comments mentioned dpkg - which they do,
  // because the fix explains itself in place - so it could not tell a correct comparator from a
  // broken one, and it would have failed on a harmless rewording while proving nothing about
  // behaviour. That is this repository's "never assert on source text" rule earning its place in
  // a test I wrote myself, one turn after writing it.
  //
  // What actually holds the claim is behavioural and lives elsewhere: the 20 debian rows in
  // RPM_DIALECT_CASES, asserted by this vitest suite AND independently by the Go contract test
  // in agent/supervisor/rpm_dialect_contract_test.go, with every expected answer written as
  // dpkg's rather than as either implementation's. Two languages, one specification, and a
  // broken comparator on either side turns exactly one of them red.
});
