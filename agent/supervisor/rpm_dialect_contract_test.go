// Cross-language VERSION-DIALECT contract: the Go agent and the TypeScript
// server must order version strings identically.
//
// Why this test exists, and why it is in Go. `compareVersionsForDialect`
// (versiondialect.go) and `compareVersions` (backend/src/lib/version.ts) run in
// different processes and cannot share a module. Only ONE direction of
// comparison is available, and it is this one: a `go test` can read any file in
// the repository and can call the Go implementation, while a vitest process
// cannot execute Go, so a TypeScript test can never observe what the agent
// actually answers. Everything below therefore runs in the existing `go test`
// job, and the server half of the same contract runs in
// `backend/src/lib/version-dialect-cases.test.ts`.
//
// WHAT IS SHARED, AND WHY IT IS DATA. The shared artefact is the literal case
// table `RPM_DIALECT_CASES` in
// `backend/src/lib/version-dialect-cases.ts` - data, not code, because code
// cannot be extracted across a language boundary but a literal list can. The
// table carries its own expected answers, so this is not "the agent agrees with
// the server" (which two identical misunderstandings would also satisfy): both
// implementations are pinned INDEPENDENTLY to one external specification, each
// from its own language's test runner.
//
// WHAT THIS CANNOT CATCH, stated plainly:
//   - Pairs that are not in the table. It is a specification sample, not an
//     exhaustive equivalence proof.
//   - Which dialect the SERVER would pick for a package (that is
//     dialectForVendor, driven by the Software row's vendor, and it is covered
//     on the server side). This test pins the AGENT's routing, given a dialect.
//   - The collection half of AG-019: that rpm is asked for epoch/version/release
//     rather than %{VERSION}. That is a separate, purely-Go test in
//     versiondialect_rpm_test.go, because no cross-language comparison could see
//     an argv vector.
//   - The dpkg dialect. It WAS deliberately absent, and the reason is now the
//     interesting part of this file. The server's `verrevcmp` scored every
//     non-letter, non-'~', non-end character by its RAW byte value, so '+' (43)
//     sorted BELOW the letters that start at 65, while dpkg's own order() gives
//     it c+256, ABOVE every letter. The two were INVERTED, so a dpkg table row
//     would have had to carry the SERVER's answer to keep this test green -
//     which would have pinned the bug in place on both sides. Excluding the
//     dialect was the right call, and it is also why the defect survived so
//     long: a row that cannot be written is not a row that fails.
//     The server is fixed (AG-036), so the debian rows are in the table now,
//     with dpkg's answers, and this test drives them through the ROUTER via
//     pkgDialect("debian") -> compareDebianVersions -> verrevcmp -> debOrderByte,
//     which already carried the +256 and was always correct.
//
// RUN THIS WITH `-count=1`. This test reads backend/src/lib/version-dialect-cases.ts
// from two levels up, which is OUTSIDE the agent/supervisor module, and `go test` only
// tracks files opened inside the module when deciding whether a cached result is still
// valid. A change to the shared table therefore leaves a cached PASS in place and the run
// reports `ok vmr-agent (cached)` - a green verdict for a check that did not execute. This
// was observed, not theorised, while extending action_vocabulary_contract_test.go, which
// shares the property. AGENTS.md, .github/workflows/ci.yml and every gate in this campaign
// already pass `-count=1`, so the shipped commands are safe; a bare `go test` is not. The
// same note applies to redaction_contract_test.go, the third test that reads outside the
// module.
//
// What the debian rows buy that the rpm rows never could. Three pairs appear
// under BOTH dialects with OPPOSITE wants: 1.0-1.0/1.0-1_0 (rpm 0, dpkg -1),
// 1.a-1/1a-1 (rpm 0, dpkg +1), 1:1.0-1^20240101/1:1.0-1.0 (rpm -1, dpkg +1).
// Both answers are correct; they differ because rpmvercmp skips separators and
// dpkg's order() ranks them. A table holding only rpm rows could not detect a
// ROUTER that sent every version to the dpkg comparator, because such a router
// answers rpm rows correctly. The cross-dialect pairs are what make the router,
// and not merely the comparators, part of what is under test.
//
// This is a DATA comparison (parse a literal list, call the real functions). It
// never greps or asserts on main.go's or versiondialect.go's source text, so
// renaming a function or reformatting cannot break or fake it.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// rpmDialectCase is one row of the shared table.
type rpmDialectCase struct {
	dialect pkgDialect
	a, b    string
	want    int
	why     string
}

// rpmCasesPath walks up from the package directory to the repository root and
// then into the backend module. `go test` runs with the working directory set to
// the package directory (agent/supervisor), so two levels up is the root.
func rpmCasesPath() (string, error) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		return "", err
	}
	p := filepath.Join(root, "backend", "src", "lib", "version-dialect-cases.ts")
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("the shared version case table is missing at %s: %w "+
			"(the Go and TypeScript comparators cannot be compared without it)", p, err)
	}
	return p, nil
}

// readRpmDialectCases loads the shared module and delegates every parse decision
// to extractRpmCases, so the extractor's own contract (tested below) is the
// only place that decides what a valid table looks like.
func readRpmDialectCases(t *testing.T) []rpmDialectCase {
	t.Helper()
	p, err := rpmCasesPath()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("reading the shared case table: %v", err)
	}
	cases, err := extractRpmCases(string(b))
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return cases
}

// splitRowFields splits one table row on the commas that sit OUTSIDE a quoted
// string, so a justification may contain commas. It is not a general CSV
// parser: a quote appearing inside a field is an error, not an escape, and that
// is checked by the caller.
func splitRowFields(row string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(row); i++ {
		c := row[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
		case c == '"' || c == '\'':
			quote = c
			cur.WriteByte(c)
		case c == ',':
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	return out
}

// findArrayEnd returns the index of the ']' that closes the array whose opening
// '[' is the last byte of the anchor (so body itself starts just past it),
// ignoring brackets inside a quoted string. A row is itself an array, so the
// FIRST ']' in the text belongs to the first row; taking it would truncate the
// table to one row and silently shrink the cross-language contract.
//
// A quote that is still open when a newline arrives is NOT treated as a string
// opener. The table's rows are one-per-line by construction, so a real value
// string is always closed on its own line; an apostrophe inside a `//` comment
// ("AG-019's own example") would otherwise open a string that swallowed the
// brackets of every following row and made a perfectly good table look
// unterminated. Not a general parser: it exists to find one bracket.
func findArrayEnd(body string) (int, bool) {
	depth := 1
	var quote byte
	for i := 0; i < len(body); i++ {
		c := body[i]
		if quote != 0 {
			switch c {
			case quote:
				quote = 0
			case '\n':
				// Left open across a line boundary: a comment apostrophe,
				// not a string. Drop it and keep scanning.
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

// extractRpmCases is the pure parser. It returns an error instead of a short
// list, so a derived, filtered or reshaped table can never make the
// cross-language comparison silently vacuous.
//
// Strictness is the whole point, so every one of these is refused rather than
// tolerated:
//   - an array that is not literally `export const RPM_DIALECT_CASES = [`
//   - a body that does not end with `] as const;` (a computed list, a .map, a
//     .filter, a spread or a filtered subset all fail here)
//   - a row that is not exactly five comma-separated elements
//   - element 0/1/2/4 not a plain single- or double-quoted string with no
//     escapes, and element 3 not a bare integer literal of -1, 0 or 1
//   - a quoted element containing a quote, backslash or backtick
//   - an empty table, because "zero rows" would let the comparison pass without
//     comparing anything
//   - anything outside the array literal is ignored, so the file's prose and
//     comments cannot affect the parse
func extractRpmCases(src string) ([]rpmDialectCase, error) {
	const anchor = "export const RPM_DIALECT_CASES = ["
	i := strings.Index(src, anchor)
	if i < 0 {
		return nil, fmt.Errorf("no literal array named RPM_DIALECT_CASES (expected %q). The Go/TypeScript "+
			"version contract cannot be pinned against a computed list - restore the literal form.", anchor)
	}
	body := src[i+len(anchor):]
	// The rows are themselves bracketed, so the first ']' closes the first ROW,
	// not the table. Scan for the ']' that closes the ARRAY, tracking quote
	// state (a ']' inside a justification must not count) and depth.
	end, ok := findArrayEnd(body)
	if !ok {
		return nil, fmt.Errorf("unterminated array literal")
	}
	if tail := strings.TrimSpace(body[end+1:]); !strings.HasPrefix(tail, "as const") {
		return nil, fmt.Errorf("the array literal must be followed by `as const` (found %q). A derived or "+
			"filtered list would make the cross-language comparison vacuous.", tail)
	}

	unquote := func(field string, line, idx int) (string, error) {
		raw := strings.TrimSpace(field)
		if len(raw) < 2 {
			return "", fmt.Errorf("row on line %d element %d is empty", line, idx)
		}
		q := raw[0]
		if (q != '"' && q != '\'') || raw[len(raw)-1] != q {
			return "", fmt.Errorf("row on line %d element %d (%s) is not a plain quoted string. Keep the "+
				"table mechanical so the agent and the server can be compared.", line, idx, raw)
		}
		inner := raw[1 : len(raw)-1]
		// Refuse the field's OWN delimiter, a backslash or a backtick. An
		// apostrophe inside a double-quoted field is unambiguous and legitimate
		// (these justifications quote rpm syntax: 'el8' < 'el9'), so it is
		// allowed; a quote of the same kind as the delimiter is not, because
		// that is exactly what would make the extraction ambiguous.
		if strings.ContainsRune(inner, rune(q)) || strings.ContainsAny(inner, "\\`") {
			return "", fmt.Errorf("row on line %d element %d (%s) contains its own quote character, a "+
				"backslash or a backtick. Escape-free values keep the extraction exact.", line, idx, raw)
		}
		return inner, nil
	}

	var out []rpmDialectCase
	for n, line := range strings.Split(body[:end], "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		ln := n + 1
		// Every row is itself a bracketed array and ends with a comma
		// (including the last, which TypeScript allows). Drop both, or the row
		// parses as six elements with a stray bracket on the first.
		row := strings.TrimSpace(strings.TrimSuffix(trimmed, ","))
		if !strings.HasPrefix(row, "[") || !strings.HasSuffix(row, "]") {
			return nil, fmt.Errorf("row on line %d is not a bracketed array: %q", ln, row)
		}
		parts := splitRowFields(row[1 : len(row)-1])
		if len(parts) != 5 {
			return nil, fmt.Errorf("row on line %d has %d elements, want exactly 5: %q. One row per line, "+
				"five elements: [dialect, a, b, want, why].", ln, len(parts), row)
		}
		dialect, err := unquote(parts[0], ln, 1)
		if err != nil {
			return nil, err
		}
		a, err := unquote(parts[1], ln, 2)
		if err != nil {
			return nil, err
		}
		b, err := unquote(parts[2], ln, 3)
		if err != nil {
			return nil, err
		}
		want, cerr := strconv.Atoi(strings.TrimSpace(parts[3]))
		if cerr != nil || (want != -1 && want != 0 && want != 1) {
			return nil, fmt.Errorf("row on line %d has want %q, want a bare -1, 0 or 1", ln, strings.TrimSpace(parts[3]))
		}
		why, err := unquote(parts[4], ln, 5)
		if err != nil {
			return nil, err
		}
		out = append(out, rpmDialectCase{
			dialect: pkgDialect(dialect),
			a:       a,
			b:       b,
			want:    want,
			why:     why,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("RPM_DIALECT_CASES parsed to zero rows, so the cross-language comparison " +
			"would pass without comparing anything")
	}
	return out, nil
}

func TestRpmDialectContractServerAndAgentAgreeOnEverySharedCase(t *testing.T) {
	cases := readRpmDialectCases(t)
	// The table must be big enough to be a specification sample rather than a
	// single convenient row. Measured when it was written: 30 rows.
	if len(cases) < 20 {
		t.Fatalf("shared table has only %d rows; it is too small to pin two independent comparators", len(cases))
	}
	for _, c := range cases {
		got := compareVersionsForDialect(c.dialect, c.a, c.b)
		if got != c.want {
			t.Errorf("agent compareVersionsForDialect(%q, %q, %q) = %d, server/specification says %d\n  why: %s",
				c.dialect, c.a, c.b, got, c.want, c.why)
		}
		// Antisymmetry. A self-equal row has want 0, so normalise: -0 must not
		// be used as the expectation or a correct comparator fails on it.
		mirrored := -c.want
		if mirrored == 0 {
			mirrored = 0
		}
		if got := compareVersionsForDialect(c.dialect, c.b, c.a); got != mirrored {
			t.Errorf("agent compareVersionsForDialect(%q, %q, %q) = %d, want %d (mirror of %d)\n  why: %s",
				c.dialect, c.b, c.a, got, mirrored, c.want, c.why)
		}
		if len(c.why) < 20 {
			t.Errorf("shared row %q vs %q has no justification; a table row nobody can check is a claim", c.a, c.b)
		}
	}
}

// TestRpmDialectContractTheRoutingIsLoadBearing is the POSITIVE CONTROL for the
// contract above. A contract table can pass while being blind: if every row
// happened to be one the character sniff also answers correctly, then deleting
// the router and going back to sniffing would leave this file green, and the
// AG-019 defect would be back with a passing test beside it.
//
// So this asserts the opposite direction: the shared table MUST contain rows the
// character sniff gets wrong, and it must contain enough of them that a partial
// fix cannot slip through. Reverting the router to the sniff fails BOTH this and
// the case table above.
//
// Measured when written: 7 of the 30 shared rows are answered differently by
// compareVersionsDialect than by the routed comparator. The floor here is 5 so
// a single row cannot be deleted to make the control pass.
func TestRpmDialectContractTheRoutingIsLoadBearing(t *testing.T) {
	cases := readRpmDialectCases(t)
	var sniffWrong []string
	for _, c := range cases {
		if compareVersionsDialect(c.a, c.b) != c.want {
			sniffWrong = append(sniffWrong, fmt.Sprintf("%q vs %q (sniff says %d, rpm says %d)",
				c.a, c.b, compareVersionsDialect(c.a, c.b), c.want))
		}
	}
	if len(sniffWrong) < 5 {
		t.Fatalf("only %d of %d shared rows are answered differently by the character sniff %v.\n"+
			"The cross-language table has stopped being able to detect a dpkg-for-rpm router, which is the "+
			"defect AG-019 exists to prevent. Add rows where rpm and dpkg disagree.",
			len(sniffWrong), len(cases), sniffWrong)
	}
	t.Logf("%d of %d shared rows require the rpm dialect; the character sniff is wrong on: %v",
		len(sniffWrong), len(cases), sniffWrong)
}

// TestRpmDialectContractExtractorRefusesADerivedTable pins the extractor's own
// contract. Without it, "the table parsed to zero rows" is a shape change nobody
// would notice until the cross-language comparison had been quietly comparing
// nothing. Each case is a table body that LOOKS like the real one and must be
// rejected.
func TestRpmDialectContractExtractorRefusesADerivedTable(t *testing.T) {
	const good = `export const RPM_DIALECT_CASES = [
  ["rpm", "1.0-1", "1.0-2", -1, "a long enough justification for this row"],
] as const;`
	if _, err := extractRpmCases(good); err != nil {
		t.Fatalf("the extractor refused a well-formed table: %v", err)
	}
	bad := map[string]string{
		"missing as const": `export const RPM_DIALECT_CASES = [\n  ["rpm", "1.0-1", "1.0-2", -1, "justification long enough here"],\n];`,
		"filtered subset":  `export const RPM_DIALECT_CASES = [\n  ["rpm", "1.0-1", "1.0-2", -1, "justification long enough here"],\n].filter(Boolean) as const;`,
		"computed rows":    `export const RPM_DIALECT_CASES = [\n  ...BASE.filter((r) => r[3] !== 0),\n] as const;`,
		"object rows":      `export const RPM_DIALECT_CASES = [\n  { a: "1.0-1", b: "1.0-2", want: -1 },\n] as const;`,
		"wrong arity":      `export const RPM_DIALECT_CASES = [\n  ["rpm", "1.0-1", "1.0-2", -1],\n] as const;`,
		"template literal": "export const RPM_DIALECT_CASES = [\n  [\"rpm\", `1.0-1`, \"1.0-2\", -1, \"justification long enough here\"],\n] as const;",
		"renamed export":   `export const VERSION_CASES = [\n  ["rpm", "1.0-1", "1.0-2", -1, "justification long enough here"],\n] as const;`,
		"non-integer want": `export const RPM_DIALECT_CASES = [\n  ["rpm", "1.0-1", "1.0-2", 2, "justification long enough here"],\n] as const;`,
		"delimiter inside a value": `export const RPM_DIALECT_CASES = [\n  ["rpm", "1.0-1", ` +
			`"1.0-2", -1, "a justification containing its own " delimiter here"],\n] as const;`,
		"backslash in a value": `export const RPM_DIALECT_CASES = [\n  ["rpm", "1.0-1", "1.0-2", -1, "a justification with a backslash \\ in it"],\n] as const;`,
		"empty table":          "export const RPM_DIALECT_CASES = [\n] as const;",
		"unterminated literal": `export const RPM_DIALECT_CASES = [\n  ["rpm", "1.0-1", "1.0-2", -1, "justification long enough here"],\n`,
	}
	for name, src := range bad {
		if _, err := extractRpmCases(src); err == nil {
			t.Errorf("extractor accepted a table it must refuse (%s). A derived or reshaped table makes the "+
				"cross-language comparison vacuous, so this is a hole in the contract, not a style issue.", name)
		}
	}
}
