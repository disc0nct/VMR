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
 * SCOPE. rpm only, because rpm is the dialect the agent routes on today. The
 * `dialect` column is part of every row anyway: the Go test drives the ROUTER
 * (dialect -> comparator), not the comparator directly, so choosing to contract
 * a second dialect later is a data change rather than a redesign.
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
] as const;
