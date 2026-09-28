package main

import (
	"strings"
	"testing"
)

// THE TEST THAT WAS MISSING, and why it is here.
//
// The first version of the AG-035 collector fix shipped the queryformat string inline and tested
// `composeRpmVersion` directly. Reverting the query to `%{VERSION}` alone - the exact pre-fix
// state - left every test GREEN. The tests proved a pure function composes an EVR correctly and
// said nothing about whether the collector ASKS for the three fields that function consumes.
//
// That is the campaign's central defect class pointed at a fix of my own: a verdict derived from
// something that did not happen. And the failure it would have let through is silent and severe -
// a 2-field line does not parse into 4 fields, so every package row is DROPPED and the agent
// reports an empty package list, which looks like "this host has no packages" rather than a bug.
//
// So this file asserts the QUERY and the PARSER agree, which is the claim the inline version made
// impossible to check. `rpmAllQueryFormat()` is a returned value, not a source file read, so this is
// a value assertion and not the source-grep pattern the campaign rejects.

// The format must name all three EVR components. `%{VERSION}` alone is the defect.
func TestRpmQueryFormatNamesTheWholeEVR(t *testing.T) {
	f := rpmAllQueryFormat()
	for _, field := range []string{"%{NAME}", "%{EPOCHNUM}", "%{VERSION}", "%{RELEASE}"} {
		if !strings.Contains(f, field) {
			t.Fatalf("rpmAllQueryFormat() = %q, which does not ask for %s.\n"+
				"  Without it the stored version is a PREFIX of what an advisory names, and a "+
				"prefix compares as older under every comparator - that is AG-035, measured at 9 "+
				"of 10 real postchecks answering FAIL including ones that had succeeded.", f, field)
		}
	}
	// And the ORDER matters, because the parser splits positionally: name, epoch, version,
	// release. A reordering that still contains all four would silently mis-compose every row.
	want := []string{"%{NAME}", "%{EPOCHNUM}", "%{VERSION}", "%{RELEASE}"}
	prev := -1
	for _, field := range want {
		i := strings.Index(f, field)
		if i <= prev {
			t.Fatalf("rpmAllQueryFormat() = %q, whose fields are out of the order the parser splits: %v", f, want)
		}
		prev = i
	}
}

// The parser and the format must agree on the FIELD COUNT. This is the assertion that turns a
// silent query revert into a red test: with `%{VERSION}` alone the format has 2 fields, the
// parser needs 4, and every row is dropped.
func TestRpmQueryFormatFieldCountMatchesTheParser(t *testing.T) {
	fields := strings.Count(rpmAllQueryFormat(), "\t") + 1 // N tab-separated fields

	// A line shaped exactly as rpm would print it for the format the agent asks for.
	sample := "kernel\t0\t4.18.0\t425.13.1.el8_1"
	if got := len(strings.Split(sample, "\t")); got != fields {
		t.Fatalf("the format asks for %d field(s) but a conforming line has %d - the parser "+
			"and the query have drifted, and every row would be DROPPED silently", fields, got)
	}

	// And the decisive end-to-end shape: a CONFORMING line must produce a package row. This is
	// the positive control - without it, "the parser drops everything" would satisfy the
	// field-count check while the agent reported an empty inventory.
	rows := parseRpmQueryOutput(sample + "\n")
	if len(rows) != 1 {
		t.Fatalf("a conforming rpm line produced %d row(s), want 1 - the parser is dropping "+
			"well-formed input, which reads as 'this host has no packages'", len(rows))
	}
	if rows[0]["version"] != "4.18.0-425.13.1.el8_1" {
		t.Fatalf("version = %q, want the full EVR 4.18.0-425.13.1.el8_1", rows[0]["version"])
	}
	if rows[0]["vendor"] != "rpm" {
		t.Fatalf("vendor = %q, want rpm", rows[0]["vendor"])
	}
}

// A line that does NOT conform must be skipped, not stored. Storing a 2-field line is the
// original defect with a new spelling, and storing a 3-field one is the same bug.
func TestRpmParserSkipsMalformedLinesRatherThanStoringThem(t *testing.T) {
	out := strings.Join([]string{
		"kernel\t0\t4.18.0\t425.13.1.el8_1", // conformant
		"bash\t0\t5.1.8",                    // the OLD 3-field shape
		"vim\t0.9",                          // the OLD 2-field shape - the actual pre-fix output
		"\t0\t1.0\t1",                       // no name
		"bash\t0\t",                         // no version -> composeRpmVersion returns ""
		"",                                   // blank line
	}, "\n")

	rows := parseRpmQueryOutput(out)
	if len(rows) != 1 {
		names := make([]string, len(rows))
		for i, r := range rows {
			names[i] = r["name"] + "@" + r["version"]
		}
		t.Fatalf("got %d row(s) %v, want exactly the one conformant line", len(rows), names)
	}
	if rows[0]["name"] != "kernel" {
		t.Fatalf("kept the wrong row: %v", rows)
	}
	// The specific thing AG-035 is about: a 2-field line must not survive as a bare version.
	for _, r := range rows {
		if r["version"] == "0.9" || r["version"] == "5.1.8" {
			t.Fatalf("a malformed line was stored as a bare version %q - that is the defect", r["version"])
		}
	}
}

// Several real rows at once, because rpm returns hundreds and a parser that handled exactly one
// would pass every other test here.
func TestRpmParserHandlesABatchOfRealRows(t *testing.T) {
	out := strings.Join([]string{
		"kernel\t0\t4.18.0\t425.13.1.el8_1",
		"bash\t1\t4.4\t20.el9",
		"openssl\t1\t1.1.1k\t7.el9",
		"glibc\t0\t2.34\t100.el9",
		"tzdata\t0\t2024a\t1.el9",
		"shadow-utils\t0\t4.13\t6.el9",
	}, "\n") + "\n"

	rows := parseRpmQueryOutput(out)
	if len(rows) != 6 {
		t.Fatalf("got %d row(s) from 6 conformant lines", len(rows))
	}
	byName := map[string]string{}
	for _, r := range rows {
		byName[r["name"]] = r["version"]
	}
	for name, want := range map[string]string{
		"kernel":       "4.18.0-425.13.1.el8_1",
		"bash":         "1:4.4-20.el9",
		"openssl":      "1:1.1.1k-7.el9",
		"glibc":        "2.34-100.el9",
		"tzdata":       "2024a-1.el9",
		"shadow-utils": "4.13-6.el9",
	} {
		if byName[name] != want {
			t.Fatalf("%s = %q, want %q", name, byName[name], want)
		}
	}
}
