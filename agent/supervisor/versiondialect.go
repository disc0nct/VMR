// RPM version dialect and the package-manager-aware comparator router.
//
// AG-019. Before this file the agent had ONE dialect-aware comparator (dpkg) and
// routed to it by SNIFFING the version string for ':' or '~'. That sniff is
// wrong twice over:
//
//  1. It cannot distinguish the dialects. ':' is an rpm epoch AND a dpkg epoch;
//     '-' and '.' are RELEASE separators in rpm and ordinary comparable
//     characters in dpkg. Measured on a 106-version RHEL/Fedora corpus, the
//     old router disagreed with the server's canonical RPM comparator on 124
//     of 11,236 ordered pairs - including every RHEL rebuild pair of the form
//     `X-Y-1.1.el9` vs `X-Y-1.el9`, where the agent called the NEWER package
//     older, so a completed remediation was reported as failed.
//
//  2. A version string does not identify its own dialect. The agent ALREADY
//     knows: installedVersion() probes dpkg-query, dpkg, rpm, pacman and apk in
//     order and knows which one answered. It threw that answer away and guessed
//     from the characters instead. pkgDialect carries the tool's identity, and
//     compareVersionsForDialect routes on THAT.
//
// The dialect-UNKNOWN case (Windows registry inventory, a package no manager
// claims) keeps the historical character sniff, so no existing behaviour is
// removed; it is simply no longer the path a Linux package manager takes.
//
// ONE derivation: compareRpmVersions below is the Go half of the same
// specification as cmpRpm in backend/src/lib/version.ts, and the two are pinned
// to one shared case table by agent/supervisor/rpm_dialect_contract_test.go.
// Do not add a second rpm comparator, and do not "simplify" this one - the
// contract test reads the server's answers and will fail on any divergence.

package main

import (
	"os/exec"
	"strings"
	"time"
)

// pkgDialect names the OS package manager that produced a version string, which
// is the only reliable way to choose a comparator.
type pkgDialect string

const (
	dialectUnknown pkgDialect = ""
	dialectDebian  pkgDialect = "debian"
	dialectRPM     pkgDialect = "rpm"
	dialectArch    pkgDialect = "arch"
	dialectAPK     pkgDialect = "apk"
)

// rpmQueryFormat asks rpm for the three fields that make up an RPM identity as
// SEPARATE tab-delimited columns rather than one pre-joined string. Two things
// are normalised in pure Go (composeRpmVersion) instead of being parsed back
// out of an rpm-formatted blob: the "(none)" rpm prints for an unset field, and
// the "0:" rpm prints for an unset epoch. This is the fix for the second half
// of AG-019 - `%{VERSION}` alone discards the release, and the release is the
// ONLY field that distinguishes a vulnerable RHEL build from its fixed rebuild
// (4.17.4-1.el9 and 4.17.4-1.1.el9 share a version).
const rpmQueryFormat = "%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}"

// rpmNoneField is the literal rpm prints for an unset EPOCH/RELEASE.
const rpmNoneField = "(none)"

// composeRpmVersion joins an rpm query row's epoch/version/release into the
// canonical [epoch:]version[-release] identity that Red Hat advisories publish.
//
// The "0:" drop is order-preserving, not cosmetic convenience: rpmvercmp treats
// a missing epoch and an explicit 0 as the same value, and so does
// splitNevra, so "0:1.2.3" and "1.2.3" already compare equal. Dropping the
// prefix keeps the evidence string byte-identical to what an erratum says
// instead of inventing a spelling no advisory ever contains.
//
// Pure helper; unit-tested.
func composeRpmVersion(epoch, version, release string) string {
	epoch = strings.TrimSpace(epoch)
	version = strings.TrimSpace(version)
	release = strings.TrimSpace(release)
	if epoch == rpmNoneField {
		epoch = ""
	}
	if release == rpmNoneField {
		release = ""
	}
	if isEpochZero(epoch) {
		epoch = ""
	}
	if version == "" {
		return ""
	}
	out := version
	if epoch != "" {
		out = epoch + ":" + out
	}
	if release != "" {
		out = out + "-" + release
	}
	return out
}

// isEpochZero reports whether s is an epoch field that means "no epoch": unset,
// "(none)", or any digit run that evaluates to 0 ("0", "00", "000"). rpm treats
// all of these as identical to an absent epoch, so dropping the prefix cannot
// change any comparison.
func isEpochZero(s string) bool {
	if s == "" || s == rpmNoneField {
		return true
	}
	return isAllDigits(s) && atoi(s) == 0
}

// parseRpmQueryRow splits one `rpm -q --queryformat` line into its epoch,
// version and release fields. Returns ok=false for a row that is not three
// tab-delimited fields, so a changed query format fails loudly instead of
// producing a half-parsed identity. Pure helper; unit-tested.
func parseRpmQueryRow(out string) (epoch, version, release string, ok bool) {
	line := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(out, "\n", "\t"), "\r", ""))
	parts := strings.Split(line, "\t")
	if len(parts) != 3 {
		return "", "", "", false
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]), true
}

// rpmQueryVersion runs the rpm identity query and composes the result. Returns
// "" when rpm is absent, the package is not installed, or the row cannot be
// parsed - every caller treats "" as fail-closed.
func rpmQueryVersion(pkg string) string {
	if _, err := exec.LookPath("rpm"); err != nil {
		return ""
	}
	out, code := runCmd(10*time.Second, "rpm", "-q", "--queryformat", rpmQueryFormat, pkg)
	if code != 0 {
		return ""
	}
	if strings.Contains(out, "is not installed") {
		return ""
	}
	epoch, version, release, ok := parseRpmQueryRow(out)
	if !ok {
		return ""
	}
	return composeRpmVersion(epoch, version, release)
}

// --- rpmvercmp ---------------------------------------------------------------
// rpm(3) rpmvercmp, operating on the VERSION and RELEASE halves. This is a
// byte-wise port; rpm version strings are ASCII ([A-Za-z0-9.~^+_-]) so
// byte iteration is equivalent to the server's code-unit iteration.

func isAlphaByteAt(s string, i int) bool {
	return i < len(s) && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z'))
}

// rpmvercmp compares one rpm version or release fragment run by run.
//
// '.' '_' '+' and '-' are SEPARATORS: a run of them is skipped, so "1.a" and
// "1a" are equal. Digit runs compare numerically with leading zeros stripped
// ("1.01" == "1.1"). Alpha runs compare by ASCII. A digit run beats an alpha
// run at a clash. '~' sorts before everything including end-of-string
// (pre-release); '^' sorts after end-of-string but before any continuation
// (post-release snapshot).
func rpmvercmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		// '~' sorts before everything, including end-of-string.
		aTilde := i < len(a) && a[i] == '~'
		bTilde := j < len(b) && b[j] == '~'
		if aTilde || bTilde {
			if aTilde && bTilde {
				i++
				j++
				continue
			}
			if aTilde {
				return -1
			}
			return 1
		}
		// '^' sorts after end-of-string but before any other continuation.
		aCaret := i < len(a) && a[i] == '^'
		bCaret := j < len(b) && b[j] == '^'
		if aCaret || bCaret {
			if aCaret && bCaret {
				i++
				j++
				continue
			}
			if aCaret {
				if j >= len(b) {
					return 1 // caret vs end-of-string: caret side is greater
				}
				return -1 // caret vs any other char: caret side is smaller
			}
			if i >= len(a) {
				return -1
			}
			return 1
		}
		// Separator run: rpm ignores it. ('~' and '^' cannot reach here -
		// the two branches above are exhaustive for those bytes.)
		aSep := i < len(a) && !isDigitByte(a[i]) && !isAlphaByteAt(a, i)
		bSep := j < len(b) && !isDigitByte(b[j]) && !isAlphaByteAt(b, j)
		if aSep || bSep {
			if aSep {
				i++
			}
			if bSep {
				j++
			}
			continue
		}
		if i >= len(a) && j >= len(b) {
			break
		}
		if i >= len(a) {
			return -1
		}
		if j >= len(b) {
			return 1
		}
		da := isDigitByteAt(a, i)
		db := isDigitByteAt(b, j)
		if da && db {
			for i < len(a) && a[i] == '0' {
				i++
			}
			for j < len(b) && b[j] == '0' {
				j++
			}
			ei := i
			for isDigitByteAt(a, ei) {
				ei++
			}
			ej := j
			for isDigitByteAt(b, ej) {
				ej++
			}
			na := a[i:ei]
			nb := b[j:ej]
			// Length first, then lexicographic: that IS numeric comparison
			// once leading zeros are gone.
			if len(na) != len(nb) {
				if len(na) < len(nb) {
					return -1
				}
				return 1
			}
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
			i, j = ei, ej
			continue
		}
		if da != db {
			// Digit run vs alpha run: the digit run is greater.
			if da {
				return 1
			}
			return -1
		}
		// Both alpha: consume the run, compare ASCII.
		ei := i
		for isAlphaByteAt(a, ei) {
			ei++
		}
		ej := j
		for isAlphaByteAt(b, ej) {
			ej++
		}
		sa := a[i:ei]
		sb := b[j:ej]
		if sa != sb {
			if sa < sb {
				return -1
			}
			return 1
		}
		i, j = ei, ej
	}
	return 0
}

// splitNevra splits [epoch:]version[-release]. A missing epoch is 0, and
// version/release split on the LAST '-' so a version may itself contain dashes.
func splitNevra(v string) (epoch int, version, release string) {
	rest := v
	if i := strings.Index(rest, ":"); i > 0 && isAllDigits(rest[:i]) {
		epoch = atoi(rest[:i])
		rest = rest[i+1:]
	}
	if d := strings.LastIndex(rest, "-"); d >= 0 {
		return epoch, rest[:d], rest[d+1:]
	}
	return epoch, rest, ""
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigitByte(s[i]) {
			return false
		}
	}
	return true
}

// atoi parses a pure digit run, falling back to 0 on overflow. Epochs never
// approach int32 range, and a saturated epoch still compares as "huge", which
// is the correct direction for any real version.
func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
		if n > 1<<30 {
			return 1 << 30
		}
	}
	return n
}

// compareRpmVersions implements rpm(3) NEVRA ordering: epoch, then version,
// then release. Returns -1/0/+1.
func compareRpmVersions(a, b string) int {
	ea, va, ra := splitNevra(a)
	eb, vb, rb := splitNevra(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	// An empty release sorts before any release.
	if ra == "" || rb == "" {
		switch {
		case ra == rb:
			return 0
		case ra == "":
			return -1
		default:
			return 1
		}
	}
	return rpmvercmp(ra, rb)
}

// compareVersionsForDialect routes on the package manager that PRODUCED the
// version strings, never on their characters. Both sides of a postcheck come
// from the same package and the same manager - the installed one from the probe
// below and the target from the advisory for that same package - so the dialect
// of the installed side is the dialect of the comparison.
func compareVersionsForDialect(d pkgDialect, a, b string) int {
	switch d {
	case dialectRPM:
		return compareRpmVersions(a, b)
	case dialectDebian:
		return compareDebianVersions(a, b)
	}
	// Three cases land here, and they are NOT equivalent, so this is stated
	// rather than left to be discovered:
	//
	//   - dialectUnknown: no manager claimed this version at all (Windows
	//     registry inventory, or a package no tool recognised). The historical
	//     character sniff is the right behaviour, because it is all there has
	//     ever been and Windows KB/build postchecks depend on it.
	//   - dialectArch and dialectAPK: the probe DID identify the manager, but
	//     the agent has no pacman-vercmp or apk comparator. The server has both
	//     (cmpArch / cmpApk in version.ts), so agent and server can disagree
	//     here exactly as they did before this file existed. This is a KNOWN,
	//     UNFIXED gap, deliberately not papered over: routing arch strings
	//     through rpmvercmp would be a guess, and the honest state is that
	//     arch/apk postchecks are still unverified. Tracked in the ledger.
	//
	// Either way the fallback is the historical character sniff, not an
	// invented dialect.
	return compareVersionsDialect(a, b)
}

// postcheckVersionOKFor reports installed >= target using the comparator for the
// package's own manager. The dpkg oracle is consulted ONLY for dpkg packages:
// shelling `dpkg --compare-versions` to decide an rpm question would be an
// oracle for the wrong dialect.
func postcheckVersionOKFor(d pkgDialect, installed, target string) bool {
	if d == dialectDebian {
		if ok, valid := dpkgVersionGE(installed, target); valid {
			return ok
		}
	}
	return compareVersionsForDialect(d, installed, target) >= 0
}
