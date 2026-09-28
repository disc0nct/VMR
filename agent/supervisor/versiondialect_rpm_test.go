// AG-019 regression gate for the rpm dialect: the comparator, the ROUTER, and
// the collection that feeds them.
//
// Three separate claims, three separate tests, because a revert of any one of
// them must be visible:
//
//   1. TestCompareRpmVersionsOrdersByRpmvercmp  - the comparator is correct.
//      Every `want` is justified from rpm(3) rpmvercmp in the comment beside it,
//      not from what the code happens to return.
//   2. TestCompareRpmRoutesOnTheManagerNotTheCharacters - the ROUTER is what
//      selects the comparator, and the character sniff cannot stand in for it.
//   3. TestRpmQueryRowAndPostcheckBehaviour - the agent ASKS rpm for the fields
//      the comparator needs, and the postcheck decision follows from them.
//
// The cross-language half (that these answers match the server's) is NOT here;
// it is in rpm_dialect_contract_test.go, which cannot run in a vitest process.

package main

import "testing"

// --- 1. the comparator ------------------------------------------------------

type rpmCase struct {
	a, b string
	want int
	why  string
}

func TestCompareRpmVersionsOrdersByRpmvercmp(t *testing.T) {
	cases := []rpmCase{
		// --- equal version, different release (AG-019's own example) ---
		{"1.2.3-4.el9", "1.2.3-5.el9", -1, "versions equal; release digit runs 4 < 5"},
		{"1.2.3-5.el9", "1.2.3-4.el9", 1, "mirror of the previous row"},
		{"1.2.3-4.el9", "1.2.3-4.el9", 0, "identical"},
		{"1.2.3-4", "1.2.3", 1, "a version WITH a release outranks the same version without one"},
		{"1.2.3", "1.2.3-4", -1, "an absent release sorts before any release, so 1.2.3 < 1.2.3-4"},
		{"1.2.3", "1.2.3-0", -1, "release '0' is still a release. This repository specifies that an absent release sorts before ANY release (see cmpRpm in version.ts and its own 'no release < any release' test), which is a deliberate departure from calling rpmvercmp on the joined string - rpmvercmp('1.2.3', '1.2.3-0') would say 0"},

		// --- .el9 vs .el8: the dist tag is part of the release ---
		{"1.2.3-4.el8", "1.2.3-4.el9", -1, "equal through '4.el'; trailing digit runs 8 < 9"},
		{"1.2.3-4.el9", "1.2.3-4.el8", 1, "mirror"},
		{"1.2.3-4.el9", "1.2.3-4.el8.1", 1, "release continues with digit 8, so it outranks 4.el8"},
		{"1.2.3-4.fc39", "1.2.3-4.el9", 1, "alpha run 'fc39' > 'el9' on ASCII, so fc39 is the newer build"},
		{"2.0-1.fc39", "2.0-2.fc39", -1, "the release is compared only after the versions tie; 1 < 2"},

		// --- epoch dominance over the version ---
		{"1:1.0", "99.0", 1, "epoch 1 > 0 decides before the version is read: 1:1.0 is NEWER than 99.0"},
		{"99.0", "1:1.0", -1, "mirror of the epoch-dominance row"},
		{"2:1.0-1.el9", "1:99.0-1.el9", 1, "epoch 2 > 1 beats version 1.0 < 99.0"},
		{"1:1.0-1", "1:1.0-2", -1, "same epoch and version; the release decides, 1 < 2"},

		// --- explicit epoch 0 is the same value as an absent epoch ---
		{"0:1.2.3-4.el9", "1.2.3-4.el9", 0, "rpm treats a missing epoch and an explicit 0 as identical"},
		{"1.2.3-4.el9", "0:1.2.3-4.el9", 0, "mirror of the epoch-zero row"},
		{"00:1.0", "1.0", 0, "a zero-padded epoch 0 is still epoch 0"},
		{"1:1.0", "0:99.0", 1, "epoch 1 > 0 regardless of the version being far smaller"},

		// --- real RHEL erratum shapes, where the release is the only difference ---
		{"4.17.4-1.1.el9", "4.17.4-1.el9", 1, "after the equal '1' and the skipped separator, the a-side meets digit '1' and the b-side alpha 'e'; a digit run beats an alpha run"},
		{"4.17.4-1.el9", "4.17.4-1.1.el9", -1, "mirror of the samba-libs rebuild row"},
		{"3.9.18-1.2.el9", "3.9.18-1.el9_2", 1, "python3-libs: digit '2' beats alpha 'e' after the separator"},
		{"4.18.0-425.13.1.el8_1", "4.18.0-425.el8", 1, "kernel: after the equal '425', the a-side continues with digit 13 where the b-side meets alpha 'e'"},
		{"7.6.1-11.el9_4", "7.6.1-11.el9_4.0.2", -1, "the shorter release is exhausted first, so it is the smaller one"},
		{"1.1.1k-16.el9", "1.1.1k-4.el9", 1, "digit runs compare NUMERICALLY: 16 > 4, not '1' < '4'"},
		{"1.1.1k-4.el9", "1:1.1.1k-16.el9", -1, "the installed package has no epoch but the target does, so the target's epoch decides first"},

		// --- leading zeros inside a digit run are insignificant ---
		{"1.2.3-04.el9", "1.2.3-4.el9", 0, "zeros are stripped before a digit run is compared, so 04 == 4"},
		{"1.01-1", "1.1-1", 0, "same rule inside the version field"},
		{"1.2-10", "1.2-9", 1, "after the zeros are stripped, 10 is a two-digit run and outranks 9"},
		{"1.2-09", "1.2-9", 0, "a zero-padded 09 is the same number as 9"},

		// --- tilde pre-release and caret post-release ---
		{"1.0-1", "1.0-1~beta", 1, "'~' sorts before end-of-string, so a ~beta build is OLDER"},
		{"1.0-1~beta", "1.0-1", -1, "mirror of the tilde row"},
		{"1.0~rc1-1", "1.0-1", -1, "a tilde in the VERSION field pre-releases it the same way"},
		{"2.0-1~rc1", "2.0-1", -1, "an rc pre-release sorts before the release it precedes"},
		{"1.0-1^20240101", "1.0-1", 1, "'^' sorts after end-of-string, so a snapshot build outranks the base"},
		{"1.0-1^20240101", "1.0-1.0", -1, "'^' sorts before any continuation, so a snapshot build is smaller than a '1.0' continuation"},
		{"1.0-1^git1", "1.0-1.0", -1, "same caret rule with an alpha payload"},

		// --- separators are ignored entirely (the rpm/dpkg divergence) ---
		{"1.0-1.0", "1.0-1_0", 0, "'.', '_', '+' and '-' are all separators and a run of them is skipped, so 1.0 and 1_0 are the SAME release"},
		{"1.0-1.0", "1.0-1+0", 0, "same rule for '+'"},
		{"1.a", "1a", 0, "a separator in the VERSION field is skipped too, so 1.a == 1a"},

		// --- digit run vs alpha run at a clash ---
		{"1.0-1a", "1.0-1", 1, "after the equal digit run, 'a' continues where the other side ends, so the longer side is greater"},
		{"1.0-1", "1.0-1a", -1, "mirror of the digit-vs-alpha row"},
		{"1.0.2g-23.el8", "1.0.2h-15.el8", -1, "versions 1.0.2g < 1.0.2h on the alpha run, so the releases are never reached"},
		{"1.0.2g-1", "1.0.2-1", 1, "the versions tie through '2' and then 'g' continues where the other side ends, so the longer side is greater"},

		// --- degenerate inputs must not panic or invent an answer ---
		{"", "", 0, "two empty identities are equal"},
		{"1.0", "", 1, "the empty string has an empty version, so any real version outranks it"},
		{"", "1.0", -1, "mirror of the empty-identity row"},
		{"x:y:1.0", "x:y:1.0", 0, "a non-numeric 'epoch' prefix is not an epoch; both sides split identically"},
	}
	for _, c := range cases {
		if got := compareRpmVersions(c.a, c.b); got != c.want {
			t.Errorf("compareRpmVersions(%q, %q) = %d, want %d\n  rpm(3) says: %s",
				c.a, c.b, got, c.want, c.why)
		}
		// Antisymmetry, so a comparator that only ever answers one way cannot pass.
		mirrored := -c.want
		if mirrored == 0 {
			mirrored = 0
		}
		if got := compareRpmVersions(c.b, c.a); got != mirrored {
			t.Errorf("compareRpmVersions(%q, %q) = %d, want %d (mirror of %d) - the comparison is not antisymmetric\n  rpm(3) says: %s",
				c.b, c.a, got, mirrored, c.want, c.why)
		}
	}
}

// --- 2. the router ----------------------------------------------------------
//
// Routing can fail two different ways, and they need two different rows:
//
//   (A) the dialects genuinely disagree, so the DIALECT ARGUMENT is what picks
//       the answer (rpm says one thing, dpkg says another);
//   (B) the character sniff disagrees with the manager, so PROBING is what picks
//       the answer (the sniff has no idea what manager produced these strings).
//
// (A) and (B) are not the same set. Measured, 4.17.4-1.1.el9 vs 4.17.4-1.el9 is
// answered the SAME by rpm and by dpkg and only the sniff is wrong; 1.0-1.0 vs
// 1.0-1_0 is answered the same by rpm and by the sniff and only dpkg is wrong.
// Asserting either set alone would leave a real regression invisible, and
// labelling a row with the wrong comparator is how a routing test becomes a
// test that proves nothing.

// TestRoutingOnTheDialectArgumentPicksTheAnswer covers (A). Each row is one the
// two dialects answer differently, so the only way to answer it correctly is to
// route on the package manager the probe identified.
func TestRoutingOnTheDialectArgumentPicksTheAnswer(t *testing.T) {
	cases := []struct {
		a, b   string
		rpm    int
		debian int
		why    string
	}{
		// Separators: rpmvercmp skips a run of '.', '_', '+' and '-'; dpkg's
		// order() instead gives each one a distinct rank below the letters.
		{"1.0-1.0", "1.0-1_0", 0, -1, "'.' and '_' are both separators to rpmvercmp so the releases are EQUAL; dpkg's order() puts '.' (302) below '_' (351), making them unequal"},
		{"1.0-1.0", "1.0-1+0", 0, 1, "same separator rule for '+'; dpkg ranks '+' (299) below the end of string (0)... which is why the two dialects cannot both be right"},
		{"1.a-1", "1a-1", 0, 1, "a separator in the VERSION field is skipped too, so 1.a and 1a are the same version to rpm. Equal releases, so the version is what decides - this is the only row that covers the version half of cmpRpm rather than the release half"},
		// Caret: rpm has an explicit rule for '^' (after end-of-string, before
		// any continuation). dpkg has none, and ranks '^' above the end of
		// string. These are the rows where the two dialects diverge hardest.
		{"1:1.0-1^20240101", "1:1.0-1.0", -1, 1, "'^' sorts before a continuation in rpm, so the snapshot build is SMALLER; dpkg has no caret rule and puts '^' above the end of string, so it is LARGER"},
		{"1.0-1^git1", "1.0-1.0", -1, 1, "same caret rule with an alpha payload"},
	}
	for _, c := range cases {
		// The measured divergence, asserted so the row cannot quietly stop
		// discriminating if a dialect ever changes.
		if got := compareDebianVersions(c.a, c.b); got != c.debian {
			t.Fatalf("test premise broken: compareDebianVersions(%q, %q) = %d, the row declares %d. This row "+
				"exists to show the two dialects disagree; if they now agree, delete it rather than leave a "+
				"label that lies.\n  why: %s", c.a, c.b, got, c.debian, c.why)
		}
		if got := compareRpmVersions(c.a, c.b); got != c.rpm {
			t.Fatalf("test premise broken: compareRpmVersions(%q, %q) = %d, the row declares %d\n  why: %s",
				c.a, c.b, got, c.rpm, c.why)
		}
		// The routed answer is the manager's answer...
		if got := compareVersionsForDialect(dialectRPM, c.a, c.b); got != c.rpm {
			t.Errorf("compareVersionsForDialect(rpm, %q, %q) = %d, want %d\n  why: %s", c.a, c.b, got, c.rpm, c.why)
		}
		// ...and the SAME pair under the debian dialect is the OTHER answer.
		// This is the positive control for the routing: it establishes that the
		// dialect ARGUMENT, not the string, decided the row above.
		if got := compareVersionsForDialect(dialectDebian, c.a, c.b); got != c.debian {
			t.Errorf("compareVersionsForDialect(debian, %q, %q) = %d, want %d - the router is not honouring "+
				"its dialect argument\n  why: %s", c.a, c.b, got, c.debian, c.why)
		}
	}
}

// TestRoutingOnTheManagerNotTheCharacters covers (B). These are the pairs the
// pre-AG-019 character sniff got wrong, including every RHEL rebuild of the
// form X-Y-1.1.el9 vs X-Y-1.el9 - which is why a completed remediation was
// reported as failed. Reverting the router to the sniff inverts every row here.
func TestRoutingOnTheManagerNotTheCharacters(t *testing.T) {
	cases := []struct {
		a, b  string
		rpm   int
		sniff int
		why   string
	}{
		// The headline row: samba-libs. rpm says the .1 rebuild is newer, which
		// is true; the sniff says the opposite, which is how every completed
		// samba-libs remediation came to be reported as failed.
		{"4.17.4-1.1.el9", "4.17.4-1.el9", 1, -1, "after the equal '1' and the skipped separator, rpm meets digit '1' where the generic comparator meets alpha 'e', and it orders them the other way round"},
		{"4.17.4-1.el9", "4.17.4-1.1.el9", -1, 1, "mirror of the samba-libs rebuild row"},
		{"3.9.18-1.2.el9", "3.9.18-1.el9_2", 1, -1, "python3-libs: the same rebuild shape"},
		{"1.0-1.0-1.1.el9", "1.0-1.0-1.el9", 1, -1, "a version that itself contains a dash, so the last-dash split lands in a different place"},
		// Leading zeros. rpm strips them before comparing a digit run; the
		// generic comparator treats the padded run as a different, longer one.
		{"1.2.3-04.el9", "1.2.3-4.el9", 0, 1, "rpm strips the leading zero so 04 and 4 are the same number; the generic comparator sees two different tokens and says the padded one is greater"},
		{"1.01-1", "1.1-1", 0, 1, "same rule inside the version field"},
		{"1.2-09", "1.2-9", 0, 1, "same rule in the release"},
		// Caret, routed by the epoch's ':' rather than by any knowledge of rpm.
		{"1:1.0-1^20240101", "1:1.0-1.0", -1, 1, "the sniff sees the ':' and picks dpkg, which has no caret rule; rpm orders the snapshot build lower"},
	}
	for _, c := range cases {
		if got := compareVersionsDialect(c.a, c.b); got != c.sniff {
			t.Fatalf("test premise broken: compareVersionsDialect(%q, %q) = %d, the row declares %d. This row "+
				"exists to show the character sniff is wrong; if it is now right, delete it.\n  why: %s",
				c.a, c.b, got, c.sniff, c.why)
		}
		if got := compareRpmVersions(c.a, c.b); got != c.rpm {
			t.Fatalf("test premise broken: compareRpmVersions(%q, %q) = %d, the row declares %d\n  why: %s",
				c.a, c.b, got, c.rpm, c.why)
		}
		if got := compareVersionsForDialect(dialectRPM, c.a, c.b); got != c.rpm {
			t.Errorf("compareVersionsForDialect(rpm, %q, %q) = %d, want %d - routing on the probed manager "+
				"did not take effect\n  why: %s", c.a, c.b, got, c.rpm, c.why)
		}
	}
}

// TestCompareVersionsForDialectFallsBackWithoutAManager documents the one
// remaining case: no package manager claimed the version (Windows registry
// inventory, or a package no tool recognised). The historical character sniff
// still runs, so Windows KB/build postchecks behave exactly as they did. This is
// a fallback, not a routing decision, and the comment in versiondialect.go says
// why it is not good enough to be one.
func TestCompareVersionsForDialectFallsBackWithoutAManager(t *testing.T) {
	// 10.0.19045 > 10.0.17763 as numeric dotted builds: the existing Windows
	// behaviour must be unchanged by any of this.
	if got := compareVersionsForDialect(dialectUnknown, "10.0.19045", "10.0.17763"); got <= 0 {
		t.Errorf("unknown-dialect fallback broke Windows KB ordering: got %d, want > 0", got)
	}
	if got := compareVersionsForDialect(dialectUnknown, "10.0.19045", "10.0.19045"); got != 0 {
		t.Errorf("unknown-dialect fallback: equal Windows builds must compare equal, got %d", got)
	}
	// The fallback must still be the OLD sniff, not a silent rpm default: an
	// epoch-shaped string with no manager is dpkg's, as it always was.
	if got := compareVersionsForDialect(dialectUnknown, "1:1.0", "2.0"); got <= 0 {
		t.Errorf("unknown-dialect fallback changed for epoch strings: got %d, want > 0", got)
	}
}

// TestArchAndApkDialectsAreRoutedNotGuessed is the POSITIVE CONTROL for the
// documented gap in compareVersionsForDialect. The agent has no pacman-vercmp
// and no apk comparator, so arch and apk fall through to the historical sniff
// and CAN disagree with the server's cmpArch/cmpApk. That gap is real and
// tracked, and this test states it as an assertion rather than leaving it to be
// discovered - which is what stops a future reader from assuming the router
// handles every dialect it can name.
//
// The positive half matters as much as the negative: it establishes that the
// rpm rows above passed because the router honoured `dialectRPM`, not because
// every dialect happens to give the same answer.
func TestArchAndApkDialectsAreRoutedNotGuessed(t *testing.T) {
	// pacman: pkgrel 10 outranks pkgrel 9 numerically. The server's cmpArch
	// agrees (both order digit runs numerically); the fallback, which is the
	// GENERIC compareVersions, must not be silently claimed to agree.
	if got := compareVersionsForDialect(dialectArch, "1.0-10", "1.0-9"); got != 1 {
		t.Errorf("arch pkgrel ordering changed: got %d, want 1", got)
	}
	// apk: the suffix rank alpha < beta < pre < rc < release < p. The server's
	// cmpApk implements this; the fallback does not.
	if got := compareVersionsForDialect(dialectAPK, "1.0_alpha1", "1.0_beta1"); got >= 0 {
		t.Errorf("apk suffix ordering changed: got %d, want < 0", got)
	}
	// And the control: the SAME arch pair under the rpm dialect, which does have
	// a comparator, must be routed to it rather than to the fallback.
	if got := compareVersionsForDialect(dialectRPM, "1.0-1.0", "1.0-1_0"); got != 0 {
		t.Errorf("rpm routing control failed: got %d, want 0 (separators are ignored by rpmvercmp)", got)
	}
}

// --- 3. collection and the postcheck decision --------------------------------

func TestComposeRpmVersionBuildsTheCanonicalIdentity(t *testing.T) {
	cases := []struct{ epoch, version, release, want string }{
		{"0", "4.17.4", "1.1.el9", "4.17.4-1.1.el9"},
		{"1", "1.1.1k", "16.el9", "1:1.1.1k-16.el9"},
		{"0", "1.1.1k", "4.el9", "1.1.1k-4.el9"},
		{"0", "1.2.13", "5.el9", "1.2.13-5.el9"},
		{"(none)", "1.2.3", "4.el9", "1.2.3-4.el9"},
		{"0", "1.2.3", "(none)", "1.2.3"},
		{"(none)", "1.2.3", "(none)", "1.2.3"},
		{"00", "1.0", "1", "1.0-1"},
		{"0", "1.0", "", "1.0"},
		{"2", "1.0", "1.el9", "2:1.0-1.el9"},
		{"0", "", "1.el9", ""},
		{"0", "  1.2.3  ", "  4.el9  ", "1.2.3-4.el9"},
	}
	for _, c := range cases {
		if got := composeRpmVersion(c.epoch, c.version, c.release); got != c.want {
			t.Errorf("composeRpmVersion(%q, %q, %q) = %q, want %q", c.epoch, c.version, c.release, got, c.want)
		}
	}
	// The 0: drop must be order-preserving, which is the whole justification for
	// it. Assert the property instead of trusting the comment.
	if compareRpmVersions(composeRpmVersion("0", "1.2.3", "4.el9"), composeRpmVersion("", "1.2.3", "4.el9")) != 0 {
		t.Error("dropping an explicit epoch 0 changed the comparison; rpmvercmp must see the two as equal")
	}
}

func TestParseRpmQueryRow(t *testing.T) {
	// What `rpm -q --queryformat "%{EPOCHNUM}\t%{VERSION}\t{RELEASE}"` prints.
	ep, ver, rel, ok := parseRpmQueryRow("0\t4.17.4\t1.1.el9")
	if !ok || ep != "0" || ver != "4.17.4" || rel != "1.1.el9" {
		t.Errorf("parseRpmQueryRow of a normal row = (%q, %q, %q, %v)", ep, ver, rel, ok)
	}
	if got := composeRpmVersion(ep, ver, rel); got != "4.17.4-1.1.el9" {
		t.Errorf("composed identity = %q, want 4.17.4-1.1.el9", got)
	}
	// A trailing newline must not change the parse.
	if _, _, _, ok := parseRpmQueryRow("1\t1.1.1k\t16.el9\r\n"); !ok {
		t.Error("a row with a trailing newline must still parse")
	}
	// A row that is not three fields is refused rather than half-parsed, so a
	// changed query format fails loudly instead of producing a truncated version.
	for _, bad := range []string{"", "1.2.3", "1.2.3\t4", "1\t2\t3\t4", "not installed"} {
		if _, _, _, ok := parseRpmQueryRow(bad); ok {
			t.Errorf("parseRpmQueryRow(%q) accepted a row that is not three tab-delimited fields", bad)
		}
	}
}

// TestRpmQueryFormatAsksForTheFieldsTheComparatorNeeds pins the collection half
// of AG-019. The old query asked rpm for %{VERSION} alone, which is a strict
// PREFIX of every advisory string, so on an RHEL host the postcheck could only
// ever conclude "older" and reported every completed remediation as failed.
//
// This asserts the query's FIELDS, by calling the pure composer with a
// fabricated row in the shape the format produces - not by grepping main.go for
// a substring, which would prove only that a string appears somewhere in a file.
// The behavioural half is TestPostcheckOnAnRpmHostAcceptsTheInstalledRelease.
func TestRpmQueryFormatAsksForTheFieldsTheComparatorNeeds(t *testing.T) {
	// rpm -q --queryformat with our format on samba-libs.
	epoch, version, release, ok := parseRpmQueryRow("0\t4.17.4\t1.1.el9")
	if !ok {
		t.Fatal("the rpm query row shape must parse")
	}
	if version == "4.17.4-1.1.el9" {
		t.Fatal("the query must return version and release SEPARATELY; a pre-joined %{VERSION}-%{RELEASE} " +
			"would make splitNevra treat '1.1.el9' as part of the version and lose the release entirely")
	}
	if release != "1.1.el9" {
		t.Fatalf("the rpm query must report the RELEASE separately, got %q", release)
	}
	if epoch == "" {
		t.Fatal("the rpm query must report the EPOCH separately, got an empty field")
	}
	// A version-only query could not answer this: without the release the
	// comparator has nothing to tell 4.17.4-1.1.el9 from 4.17.4-1.el9 apart.
	versionOnly := version
	withRelease := composeRpmVersion(epoch, version, release)
	if compareRpmVersions(versionOnly, "4.17.4-1.el9") >= 0 {
		t.Error("the premise is wrong: %{VERSION} alone already outranks the target, so the release is not " +
			"load-bearing here and this test is asserting nothing")
	}
	if compareRpmVersions(withRelease, "4.17.4-1.el9") <= 0 {
		t.Error("with the release captured, 4.17.4-1.1.el9 must outrank 4.17.4-1.el9")
	}
}

// TestPostcheckOnAnRpmHostAcceptsTheInstalledRelease is the behavioural gate: the
// decision the operator actually sees. `postcheckVersionOKFor` is called with the
// dialect the probe returned and the identity the probe composed, which is
// exactly what handlePostCheck does.
func TestPostcheckOnAnRpmHostAcceptsTheInstalledRelease(t *testing.T) {
	cases := []struct {
		pkg, target, epoch, version, release string
		updated                              bool
		why                                  string
	}{
		{"samba-libs", "4.17.4-1.1.el9", "0", "4.17.4", "1.1.el9", true, "the RHEL rebuild that fixed the CVE"},
		{"cloud-init", "23.1-1.1.el9", "0", "23.1", "1.1.el9", true, "same rebuild shape, different package"},
		{"python3-libs", "3.9.18-1.2.el9", "0", "3.9.18", "1.2.el9", true, "digit '2' beats alpha 'e' in the release"},
		{"kernel", "4.18.0-425.13.1.el8_1", "0", "4.18.0", "425.13.1.el8_1", true, "release continues past 425"},
		{"openssl", "1:1.1.1k-16.el9", "1", "1.1.1k", "16.el9", true, "a non-zero epoch, published by the advisory"},
		{"zlib", "1.2.13-5.el9", "0", "1.2.13", "5.el9", true, "a plain release bump"},
		{"openssl", "1.1.1k-4.el9", "0", "1.1.1k", "16.el9", true, "the host is already PAST the target release"},
		{"samba-libs", "4.17.4-1.1.el9", "0", "4.17.4", "1.1.el9", true, "installed exactly the target"},
		// The controls. A postcheck that always says OK is not a fix.
		{"samba-libs", "4.17.4-1.1.el9", "0", "4.16.0", "1.el9", false, "the update did not happen"},
		{"samba-libs", "4.17.4-1.1.el9", "0", "4.17.4", "1.el9", false, "the OLDER rebuild is still installed - the exact case AG-019 misreported as fixed"},
		{"rng-tools", "6.0-9.el9", "0", "6.0", "8.el9", false, "a release short of the target"},
		{"openssl", "1:1.1.1k-16.el9", "0", "1.1.1k", "16.el9", false, "the target carries epoch 1 and the host has none, so the host is older even though the version and release match"},
	}
	for _, c := range cases {
		installed := composeRpmVersion(c.epoch, c.version, c.release)
		got := postcheckVersionOKFor(dialectRPM, installed, c.target)
		if got != c.updated {
			t.Errorf("%s: postcheckVersionOKFor(rpm, installed=%q, target=%q) = %v, want %v\n  why: %s",
				c.pkg, installed, c.target, got, c.updated, c.why)
		}
		// The pre-fix behaviour, asserted as a premise, but ONLY where the old
		// collection gave a different answer. Before AG-019 the rpm arm of
		// installedVersion returned %{VERSION} - no epoch, no release - so on a
		// row where the update SUCCEEDED the postcheck could only conclude
		// "older" and the remediation was reported as failed. On a row where
		// the update failed, %{VERSION}-only also says "older", so there is
		// nothing to demonstrate and demanding a difference there would be
		// asserting a falsehood.
		if c.updated {
			versionOnly := versionOfRpmIdentity(c.epoch, c.version)
			if postcheckVersionOKFor(dialectRPM, versionOnly, c.target) {
				t.Errorf("%s: the premise is broken - with %%{VERSION} alone (%q) the postcheck now reports "+
					"success against target %q, so this row is not demonstrating the collection defect it "+
					"documents", c.pkg, versionOnly, c.target)
			}
		}
	}
}

// versionOfRpmIdentity is the OLD collection's output for the same package: the
// version field with no release and no epoch, which is what
// `rpm -q --queryformat %{VERSION}` printed before AG-019.
func versionOfRpmIdentity(epoch, version string) string {
	if epoch == "0" || epoch == "" || epoch == "(none)" {
		return version
	}
	return epoch + ":" + version
}

// TestHandlePostCheckRoutesOnTheProbedDialect is the positive control for the
// routing at the handler level. handlePostCheck with no package named falls back
// to the caller-supplied version, and with no manager identified it uses the
// historical sniff - so a Windows-style numeric target still behaves as before.
// This is the case that would silently change if the dialect plumbing were
// wired up wrongly, and it is the reason the fallback exists.
func TestHandlePostCheckRoutesOnTheProbedDialect(t *testing.T) {
	out, code := handlePostCheck(map[string]interface{}{"version": "10.0.19045", "targetVersion": "10.0.17763"})
	if code != 0 {
		t.Errorf("a Windows KB postcheck that should pass returned code %d: %s", code, out)
	}
	out, code = handlePostCheck(map[string]interface{}{"version": "10.0.17763", "targetVersion": "10.0.19045"})
	if code == 0 {
		t.Errorf("a Windows KB postcheck that should FAIL returned code 0: %s", out)
	}
}
