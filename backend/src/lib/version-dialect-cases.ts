/**
 * SHARED CROSS-LANGUAGE CASE TABLE for the agent/server version comparator.
 *
 * Why this is data and not code. `compareVersions` (this directory's
 * `version.ts`) and the Go agent's `compareVersionsForDialect` (in
 * `agent/supervisor/versiondialect.go`) run in different processes and cannot
 * share a module. A `go test` can read any file in the repository and can call
 * the Go implementation; a vitest process cannot execute Go, so a TypeScript
 * test can never observe what the agent actually answers. The comparison
 * therefore lives in Go, in `agent/supervisor/rpm_dialect_contract_test.go`,
 * which reads THIS file and drives the real Go router with it.
 *
 * Why the `want` column is here and not computed. If the table carried only
 * pairs, the Go test would assert "the agent agrees with the server" - which is
 * satisfied by two identical misunderstandings, and is vacuous the moment either
 * side is edited together with the other. Carrying the expected answer makes
 * the table an external SPECIFICATION that both implementations are pinned to
 * independently: this repository's own vitest asserts the TypeScript comparator
 * against every row, and the Go contract test asserts the Go router against
 * every row. Break either implementation and exactly one side goes red.
 *
 * The `why` column is the justification for that row's `want`, carried IN the
 * data so it cannot drift away from the assertion it explains. Each is stated in
 * terms of rpm(3) rpmvercmp, which is the specification, not in terms of either
 * implementation.
 *
 * SHAPE IS LOAD-BEARING. The Go extractor requires a literal array of
 * five-element rows of `[quoted dialect, quoted a, quoted b, integer want,
 * quoted why]`, each row on its own line. A computed, filtered or
 * object-shaped table makes the extractor return an error instead of a shorter
 * list, so a derivation can never silently reduce the contract's coverage.
 * Ranges, `.filter`, template literals and spread are all refused.
 *
 * SCOPE, and how it grew. The table began as rpm-only, because rpm is the
 * dialect the agent routes on today, and it stayed rpm-only for a reason that
 * was ITSELF a defect (AG-036): the server's dpkg comparator disagreed with
 * dpkg, and a row pinned to a known-wrong side would have made this contract
 * green on the bug. The server is fixed, so the debian rows are here now,
 * carrying dpkg's answers rather than the server's former ones.
 *
 * That makes the `dialect` column load-bearing in a way the rpm-only table
 * never was. Three pairs appear under BOTH dialects with OPPOSITE `want`
 * values, and each side is correct: rpmvercmp skips separators, dpkg's
 * order() ranks them. Those rows are what fail if the ROUTER (dialect ->
 * comparator) regresses rather than only if a comparator does - a router
 * that quietly compared every version with dpkg rules would have satisfied a
 * table containing no cross-dialect pair at all. The table therefore asserts
 * the router, not just the two comparators it dispatches to.
 */
export const RPM_DIALECT_CASES = [
  // --- release participates in the comparison (AG-019's own example) ---
  ["rpm", "1.2.3-4.el9", "1.2.3-5.el9", -1, "version 1.2.3 is equal; release 4 < 5, so the older release sorts first"],
  ["rpm", "1.2.3-5.el9", "1.2.3-4.el9", 1, "mirror of the previous row, so a one-sided comparator cannot pass"],
  ["rpm", "1.2.3-4.el9", "1.2.3-4.el9", 0, "byte-identical identities compare equal"],
  ["rpm", "1.2.3-4", "1.2.3", 1, "a package with a release is newer than the same version without one"],
  ["rpm", "1.2.3", "1.2.3-4", -1, "an absent release sorts before any release, so 1.2.3 < 1.2.3-4"],

  // --- dist tags ride in the release ---
  ["rpm", "1.2.3-4.el8", "1.2.3-4.el9", -1, "release run 'el8' < 'el9' compares the trailing digit run 8 < 9"],
  ["rpm", "1.2.3-4.el9", "1.2.3-4.el8", 1, "mirror: el9 is the newer rebuild of the same base package"],
  ["rpm", "1.2.3-4.fc39", "1.2.3-4.el9", 1, "dist tags compare as part of the release run by run: after the equal '4', alpha 'f' > alpha 'e', so the fc39 build is the newer one"],
  ["rpm", "1.2.3-4.el9", "1.2.3-4.fc39", -1, "mirror of the dist-tag row: el9 < fc39 on the alpha run"],

  // --- RHEL rebuilds: the release is the ONLY field that differs ---
  ["rpm", "4.17.4-1.1.el9", "4.17.4-1.el9", 1, "same version; after the '1' separator the a-side meets digit '1' and the b-side meets alpha 'e', and a digit run beats an alpha run"],
  ["rpm", "4.17.4-1.el9", "4.17.4-1.1.el9", -1, "mirror of the rebuild row: this is the pair the old character sniff answered backwards"],
  ["rpm", "3.9.18-1.2.el9", "3.9.18-1.el9_2", 1, "python3-libs: digit '2' beats alpha 'e' after the separator, so the .2 rebuild wins over the el9_2 rebuild"],
  ["rpm", "4.18.0-425.13.1.el8_1", "4.18.0-425.el8", 1, "kernel: release continues past 425 with digit 13, so it is newer than the plain 425.el8 build"],
  ["rpm", "7.6.1-11.el9_4", "7.6.1-11.el9_4.0.2", -1, "the shorter release is exhausted first, so 11.el9_4 < 11.el9_4.0.2"],
  ["rpm", "1.1.1k-16.el9", "1.1.1k-4.el9", 1, "digit runs compare NUMERICALLY, so release 16 > 4 (not '1' < '4')"],
  ["rpm", "1.2-10", "1.2-9", 1, "digit runs compare numerically after leading zeros are stripped, so 10 > 9"],

  // --- epoch dominates, and epoch 0 is the same as no epoch ---
  ["rpm", "1:1.0", "99.0", 1, "epoch 1 > 0 decides before the version is ever read: 1:1.0 is newer than 99.0"],
  ["rpm", "99.0", "1:1.0", -1, "mirror of the epoch-dominance row"],
  ["rpm", "2:1.0-1.el9", "1:99.0-1.el9", 1, "epoch 2 > 1 beats version 1.0 < 99.0, so the lower version with the higher epoch wins"],
  ["rpm", "0:1.2.3-4.el9", "1.2.3-4.el9", 0, "an explicit epoch of 0 is the same value as an absent epoch"],
  ["rpm", "1.2.3-4.el9", "0:1.2.3-4.el9", 0, "mirror of the epoch-zero row"],

  // --- leading zeros inside a digit run are insignificant ---
  ["rpm", "1.2.3-04.el9", "1.2.3-4.el9", 0, "leading zeros are stripped before a digit run is compared, so 04 and 4 are the same number"],

  // --- tilde pre-release and caret post-release ---
  ["rpm", "1.0-1", "1.0-1~beta", 1, "'~' sorts before end-of-string, so a ~beta build is OLDER than the base"],
  ["rpm", "1.0-1~beta", "1.0-1", -1, "mirror of the tilde row"],
  ["rpm", "2.0-1~rc1", "2.0-1", -1, "an rc pre-release sorts before the release it precedes"],

  // --- digit run vs alpha run at a clash ---
  ["rpm", "1.0-1a", "1.0-1", 1, "after the equal digit run, 'a' continues where the other side ends, so the longer side is greater"],
  ["rpm", "1.0.2g-23.el8", "1.0.2h-15.el8", -1, "versions 1.0.2g < 1.0.2h by ASCII on the alpha run, and the release is never reached"],

  // --- SEPARATORS ARE IGNORED: these are the rows where dpkg and rpm DISAGREE ---
  ["rpm", "1.0-1.0", "1.0-1_0", 0, "'.', '_', '+' and '-' are all separators and a run of them is skipped, so 1.0 and 1_0 are the same release. dpkg's order() instead ranks '.' below '_' and answers -1, so this row can only pass if the ROUTER chose rpm."],
  ["rpm", "1.a-1", "1a-1", 0, "the same separator rule in the VERSION field, with equal releases so the version is what decides: rpmvercmp skips the '.' and calls 1.a and 1a the same version, where dpkg's order() ranks '.' above the end of string and answers +1. Without this row the version half of cmpRpm would be uncovered by the contract - every other row here discriminates in the RELEASE."],
  ["rpm", "1:1.0-1^20240101", "1:1.0-1.0", -1, "'^' sorts after end-of-string but before any continuation, and here the caret side meets the digit 2, so the caret build is the SMALLER one. dpkg has no caret and answers +1, and the old router picked dpkg purely because of the ':'."],
  ["rpm", "1.0-1^git1", "1.0-1.0", -1, "a '^git1' snapshot sorts before the '1.0' continuation, the same caret rule without an epoch to distract from it"],

  // ======================================================================
  // dpkg / debian. Added by AG-036, which had EXCLUDED this dialect.
  // ======================================================================
  //
  // Why they were excluded, and why that exclusion is now itself the defect.
  // The server's `verrevcmp` scored every non-letter, non-'~', non-end character
  // by its RAW byte value, so '+' (43), '-' (45) and '.' (46) all sorted BELOW
  // the letters that start at 65 - while dpkg's own `order()` gives every one of
  // them `c + 256`, ABOVE every letter. The two implementations were INVERTED on
  // those pairs. The agent's `debOrderByte` (main.go) always had the +256 and
  // was correct.
  //
  // So the table deliberately carried no dpkg rows rather than encoding the
  // server's wrong answer as the expected one. That was the right call at the
  // time, and it is precisely why the defect stayed invisible as long as it did:
  // a row that cannot be written is not a row that fails. Now that the server is
  // fixed, the exclusion is the thing that has to change.
  //
  // Every `want` below is dpkg's answer, stated in terms of dpkg(7) - `order()`
  // and `verrevcmp` - and NEVER in terms of either implementation. The three
  // pairs that appear in BOTH dialects (1.0-1.0/1.0-1_0, 1.a-1/1a-1,
  // 1:1.0-1^20240101/1:1.0-1.0) carry OPPOSITE wants on purpose: same inputs,
  // two dialects, two different correct answers. Those rows are what make the
  // ROUTER load-bearing rather than decorative, and they are the reason the
  // table has a dialect column at all.

  // --- the order() table itself: punctuation ranks ABOVE letters ---
  ["debian", "1.0+", "1.0a", 1, "the discriminating row for AG-036: dpkg's order() gives '+' the value 43+256=299, which is ABOVE the letter 'a' (97), so a '+' continuation is the greater version. A comparator scoring '+' by its raw byte (43) answers -1 here - the inverted answer, and exactly the bug that made this dialect have to be excluded."],
  ["debian", "1.0a", "1.0+", -1, "mirror of the '+' row, so a one-sided comparator cannot satisfy the table"],
  ["debian", "1.0+deb1u1", "1.0", 1, "a real Debian rebuild suffix: '+' (299) beats end-of-string (0), so a +deb1u1 build is newer than the plain upstream it was built from"],
  ["debian", "1.0+dfsg1", "1.0", 1, "the same rule with the other common '+' suffix, so the row does not depend on one particular rebuild naming convention"],
  ["debian", "1.0.1", "1.0a", 1, "'.' is 46+256=302, above 'a' (97) for the same reason '+' is, and a dot is never the version separator so it always reaches order()"],
  ["debian", "1.0a", "1.0.1", -1, "mirror of the '.' row"],

  // --- letters sort by character code, so dpkg is CASE-SENSITIVE ---
  ["debian", "1.0A", "1.0a", -1, "letters take their own value in order(), so 'A' (65) is below 'a' (97). This row never enters the +256 branch, which is the point: it pins the branch BOUNDARY, so a 'fix' that gave every non-letter one shared value while flattening the letters together would still fail here."],
  ["debian", "1.0a", "1.0A", 1, "mirror of the case-sensitivity row"],

  // --- '~' is the only character that sorts before end-of-string ---
  ["debian", "1.0~rc1", "2.0", -1, "'~' is -1 in order(), below even the end of a string (0), so a pre-release is older than a version that is numerically larger. This is the whole reason a tilde exists in a Debian version, and it is the branch the pre-fix code already had right - the row is here to keep it that way."],
  ["debian", "1.0~", "1.0", -1, "'~' against an explicit end-of-string: a pre-release precedes the release it precedes, which is the exact case order() == -1 exists for"],
  ["debian", "1.0~rc1", "1.0", -1, "the everyday spelling of the same rule, with a trailing pre-release token rather than a bare tilde"],
  ["debian", "1.0-1~", "1.0-1", -1, "the tilde in the DEBIAN REVISION half: the last '-' is the separator, so this is upstream '1.0' with revision '1~' against revision '1', and '1~' < '1' by the tilde rule. Without this row the revision half of the comparator would be covered only by digit runs."],

  // --- PAIRS THAT APPEAR IN BOTH DIALECTS, WITH OPPOSITE ANSWERS ---
  // rpmvercmp treats '.', '_', '+' and '-' as separators to be skipped; dpkg's
  // order() ranks them. Same pair, both answers correct, opposite results.
  ["debian", "1.0-1.0", "1.0-1_0", -1, "THE ROUTING ROW. rpm calls these equal, because separators are skipped, and that row above carries want 0. dpkg does not: in the revision half '.' is 46+256=302 and '_' is 95+256=351, so '.' sorts below '_' and the answer is -1. A router answering 0 here is using rpm rules on a Debian version; one answering -1 on the rpm row is using dpkg rules on an rpm version."],
  ["debian", "1.0-1_0", "1.0-1.0", 1, "mirror of the dot/underscore routing row"],
  ["debian", "1.a-1", "1a-1", 1, "the separator disagreement in the VERSION half rather than the release: rpm skips the '.' and calls 1.a and 1a the same version, want 0, while dpkg ranks '.' at 302 against the letter 'a' at 97 and answers +1. Without this row the version half of the dpkg comparator would be uncovered."],
  ["debian", "1a-1", "1.a-1", -1, "mirror of the version-half routing row"],
  ["debian", "1:1.0-1^20240101", "1:1.0-1.0", 1, "the routing row for the caret: rpm sorts '^' after end-of-string and answers -1, while dpkg has no special case for '^' at all - it is 94+256=350, above '.' at 302, so dpkg answers +1. The old router picked dpkg purely because of the ':', and this row is what would have caught that."],
  ["debian", "1:1.0-1.0", "1:1.0-1^20240101", -1, "mirror of the caret routing row"],

  // --- epoch, which dpkg spells with ':' exactly as rpm does ---
  ["debian", "1:1.0", "99.0", 1, "the epoch dominates before the version is read, so 1:1.0 is newer than 99.0 - the same dominance rpm shows, reached through a different comparator"],
  ["debian", "1.0-1", "1.0-2", -1, "with equal upstreams the REVISION decides and 1 < 2 numerically, so the revision half is compared rather than skipped"],
] as const;
