// Cross-language redaction contract: the Go agent and the TypeScript server must
// remove the SAME set of secrets.
//
// Why this test exists. `redactDiagnosticText` (main.go) and
// `redactDiagnostic` / `redactDiagnosticText`
// (backend/src/lib/diagnostic-redaction.ts) run in different processes and
// cannot share a module. The one thing that CAN be shared is the answer to a
// question: which names are secrets? That vocabulary lives exactly once, in
// `SECRET_FIELD_NAMES` / `SECRET_QUERY_NAMES` in the TypeScript module, and
// this test reads it out of that file and drives the REAL Go implementation with
// every name in it.
//
// DIRECTION OF THE COMPARISON. Only one direction is available, and it is this
// one. A `go test` can read any file in the repository and can call the Go
// implementation; a vitest process cannot execute Go, so a TypeScript test can
// never observe what the agent actually redacts. Putting the comparison here
// therefore covers BOTH drift directions from a single CI job: adding a name to
// the TypeScript vocabulary fails the positive sweep below, and adding one to
// the Go alternation fails the negative sweep in
// TestRedactionContractServerAndAgentAgreeOnEveryNameGoRedacts.
//
// RUN THIS WITH `-count=1`. This test reads backend/src/lib/diagnostic-redaction.ts
// from two levels up, which is OUTSIDE the agent/supervisor module, and `go test` only
// tracks files opened inside the module when deciding whether a cached result is still
// valid. A change to the TypeScript vocabulary therefore leaves a cached PASS in place
// and the run reports `ok vmr-agent (cached)` - a green verdict for a check that did not
// execute. Observed, not theorised, while extending action_vocabulary_contract_test.go,
// which shares the property. AGENTS.md, .github/workflows/ci.yml and every gate in this
// campaign already pass `-count=1`, so the shipped commands are safe; a bare `go test` is
// not. This applies to all three tests that read outside the module: this one,
// rpm_dialect_contract_test.go and action_vocabulary_contract_test.go.
//
// This is a DATA comparison (parse a literal list, call the real function), not
// a regex sweep over the repository: main.go's compiled patterns are never
// parsed, so renaming a Go variable or reformatting a regex cannot break or fake
// this test.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const probeValue = "Zq7Probe"

// contractPath walks up from the package directory to the repository root and
// then into the backend module. `go test` runs with the working directory set to
// the package directory (agent/supervisor), so two levels up is the root.
func contractPath() (string, error) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		return "", err
	}
	p := filepath.Join(root, "backend", "src", "lib", "diagnostic-redaction.ts")
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("the shared redaction vocabulary is missing at %s: %w "+
			"(the Go and TypeScript secret sets cannot be compared without it)", p, err)
	}
	return p, nil
}

func readContract(t *testing.T) string {
	t.Helper()
	p, err := contractPath()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("reading the shared contract: %v", err)
	}
	return string(b)
}

// readStringArray extracts ONE exported `as const` string array from the shared
// contract module and decodes it as JSON, returning an error instead of killing
// the test so the extractor's own contract can be tested.
//
// Strictness is the point. If diagnostic-redaction.ts stops exposing the arrays
// as literal string lists, this returns an error rather than a short list, so a
// derived/filtered vocabulary can never make the comparison silently vacuous.
func readStringArray(src string, name string) ([]string, error) {
	anchor := "export const " + name + " = ["
	i := strings.Index(src, anchor)
	if i < 0 {
		return nil, fmt.Errorf("diagnostic-redaction.ts no longer exports a literal array named %s "+
			"(expected %q). The Go/TypeScript redaction contract cannot be pinned against a "+
			"computed list - restore the literal form.", name, anchor)
	}
	rest := src[i+len(anchor):]
	j := strings.Index(rest, "]")
	if j < 0 {
		return nil, fmt.Errorf("%s: unterminated array literal", name)
	}
	tail := strings.TrimSpace(rest[j+1:])
	if !strings.HasPrefix(tail, "as const") {
		return nil, fmt.Errorf("%s: the array literal must be followed by `as const` (found %q). "+
			"A derived/filtered list would make the cross-language comparison vacuous.", name, tail)
	}
	body := rest[:j]
	quoted := make([]string, 0, 8)
	for _, raw := range strings.Split(body, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		var unquoted string
		switch {
		case strings.HasPrefix(part, `"`) && strings.HasSuffix(part, `"`) && len(part) >= 2:
			unquoted = part[1 : len(part)-1]
		case strings.HasPrefix(part, "'") && strings.HasSuffix(part, "'") && len(part) >= 2:
			unquoted = part[1 : len(part)-1]
		default:
			return nil, fmt.Errorf("%s: element %q is not a plain quoted string. Keep the "+
				"vocabulary parseable so the agent and the server can be compared.", name, part)
		}
		if strings.ContainsAny(unquoted, "\"'`\\") {
			return nil, fmt.Errorf("%s: element %q needs an escape or a quote inside it. Keep the "+
				"vocabulary to bare identifiers so the comparison stays mechanical.", name, part)
		}
		quoted = append(quoted, `"`+unquoted+`"`)
	}
	var out []string
	if err := json.Unmarshal([]byte("["+strings.Join(quoted, ",")+"]"), &out); err != nil {
		return nil, fmt.Errorf("%s: decoding the literal list failed: %w", name, err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: the shared vocabulary is empty - that would silently "+
			"disable redaction", name)
	}
	return out, nil
}

func mustReadStringArray(t *testing.T, src string, name string) []string {
	t.Helper()
	out, err := readStringArray(src, name)
	if err != nil {
		t.Fatal(err)
	}
	assertNoDuplicates(t, name, out)
	return out
}

func assertNoDuplicates(t *testing.T, name string, values []string) {
	t.Helper()
	seen := map[string]int{}
	for _, v := range values {
		seen[v]++
	}
	for v, n := range seen {
		if n > 1 {
			t.Errorf("%s lists %q %d times; a duplicate means two names were pasted for one "+
				"concept and a set comparison would understate the set", name, v, n)
		}
	}
}

// TestRedactionContractGoRemovesEveryServerSecret is the positive half: for
// every name the SERVER treats as a secret, the AGENT must actually redact it,
// in every spelling it can appear in.
func TestRedactionContractGoRemovesEveryServerSecret(t *testing.T) {
	src := readContract(t)
	fieldNames := mustReadStringArray(t, src, "SECRET_FIELD_NAMES")
	queryNames := mustReadStringArray(t, src, "SECRET_QUERY_NAMES")
	keepTokens := mustReadStringArray(t, src, "OPERATIONAL_KEEP_TOKENS")
	nonSecretNames := mustReadStringArray(t, src, "NON_SECRET_KEY_NAMES")

	// Non-vacuity guard: a redaction that matches nothing would make the rest of
	// this file pass for the wrong reason, so prove the sweep can bite first.
	if strings.Contains(redactDiagnosticText("token="+probeValue), probeValue) {
		t.Fatalf("redactDiagnosticText removed nothing at all - every other comparison "+
			"in this file would pass vacuously")
	}

	for _, name := range fieldNames {
		forms := [][2]string{
			{"assignment", name + "=" + probeValue},
			{"spaced", name + " = " + probeValue},
			{"colon", name + ": " + probeValue},
			{"quoted", name + `="` + probeValue + `"`},
			{"exported", "export " + name + "=" + probeValue},
			{"query-first", "?" + name + "=" + probeValue},
			{"query-next", "https://host.test/p?" + name + "=" + probeValue + "&x=1"},
		}
		for _, form := range forms {
			got := redactDiagnosticText(form[1])
			if strings.Contains(got, probeValue) {
				t.Errorf("the server treats %q as a secret, but the agent left it intact in %s form.\n"+
					"  input:  %s\n  output: %s", name, form[0], form[1], got)
			}
		}
	}
	for _, name := range queryNames {
		for _, input := range []string{
			"https://host.test/p?" + name + "=" + probeValue,
			"https://host.test/p?x=1&" + name + "=" + probeValue + "&y=2",
		} {
			got := redactDiagnosticText(input)
			if strings.Contains(got, probeValue) {
				t.Errorf("the server treats query parameter %q as a secret, but the agent left it "+
					"intact.\n  input:  %s\n  output: %s", name, input, got)
			}
		}
	}

	// The negative half, and it matters as much as the positive half: a name the
	// server believes is NOT a secret must survive in the agent too, or the two
	// implementations disagree about what a diagnostic looks like.
	for _, name := range nonSecretNames {
		input := name + "=" + probeValue
		got := redactDiagnosticText(input)
		if !strings.Contains(got, probeValue) {
			t.Errorf("the server treats %q as a NON-secret, but the agent redacted it - the two "+
				"secret sets have drifted.\n  input:  %s\n  output: %s", name, input, got)
		}
	}

	// The operational values the server parses out of the same stdout. If the
	// agent destroys one, verification on the server fails on a value that was
	// never a secret.
	operational := strings.Join(keepTokens, " ")
	got := redactDiagnosticText(operational)
	for _, token := range keepTokens {
		if !strings.Contains(got, token) {
			t.Errorf("the agent destroyed the operational token %q, which the server parses out of "+
				"the same text.\n  input:  %s\n  output: %s", token, operational, got)
		}
	}
}

// TestRedactionContractSecretSetsAreIdentical is the drift check that sampling
// cannot supply, and it runs in the only direction available.
//
// The Go patterns match a name at any WORD boundary, so a behavioural probe
// cannot distinguish "the agent knows this name" from "this name happens to
// contain a name the agent knows" - `access-passwd` is redacted purely because
// `passwd` is a word inside it, and the TypeScript regex, built from the shared
// vocabulary with the same `\b` semantics, redacts it identically. Probing a
// synthetic candidate space therefore proves nothing about the two lists.
//
// So this compares the LANGUAGES the two alternations match: the Go patterns are
// expanded from their compact form (`access[_-]?token` -> three spellings) and
// set-compared with the server's vocabulary, in both directions. Adding a name
// to the TypeScript vocabulary fails here, and adding one to a Go alternation
// fails here. The compiled pattern is read back from the live `*regexp.Regexp`
// (`Regexp.String`), never from main.go's bytes, so renaming a variable or
// reformatting whitespace cannot break or fake this test - and a behavioural
// sweep above proves the patterns these come from actually bite.
func TestRedactionContractSecretSetsAreIdentical(t *testing.T) {
	src := readContract(t)

	cases := []struct {
		label    string
		pattern  *regexp.Regexp
		server   string
		vocArray string
	}{
		{"assignment keys", reSecretAssignment, "SECRET_FIELD_NAMES", "SECRET_FIELD_NAMES"},
		{"query keys", reURLQuerySecret, "SECRET_QUERY_NAMES", "SECRET_QUERY_NAMES"},
		{"auth schemes", reAuthSchemeValue, "AUTH_SCHEMES", "AUTH_SCHEMES"},
	}

	for _, c := range cases {
		c := c
		t.Run(c.label, func(t *testing.T) {
			goNames := expandOptionalSeparators(topLevelAlternation(c.pattern.String()))
			if len(goNames) == 0 {
				t.Fatalf("could not read an alternation out of the Go pattern %q - if the "+
					"pattern was restructured, update this comparison rather than deleting it",
					c.pattern.String())
			}
			serverNames := mustReadStringArray(t, src, c.vocArray)
			assertSameSet(t, c.label, goNames, serverNames)
		})
	}
}

// assertSameSet compares two name sets in BOTH directions and names every
// difference, because "the server lists a name the agent does not redact" and
// "the agent redacts a name the server does not list" are different defects with
// different fixes.
func assertSameSet(t *testing.T, label string, goNames, serverNames []string) {
	t.Helper()
	goSet := map[string]bool{}
	for _, n := range goNames {
		goSet[n] = true
	}
	srvSet := map[string]bool{}
	for _, n := range serverNames {
		srvSet[n] = true
	}
	var onlyGo, onlyServer []string
	for n := range goSet {
		if !srvSet[n] {
			onlyGo = append(onlyGo, n)
		}
	}
	for n := range srvSet {
		if !goSet[n] {
			onlyServer = append(onlyServer, n)
		}
	}
	sort.Strings(onlyGo)
	sort.Strings(onlyServer)
	if len(onlyGo) == 0 && len(onlyServer) == 0 {
		return
	}
	t.Fatalf("the %s secret sets have drifted.\n"+
		"  the agent redacts, the server would keep verbatim: %v\n"+
		"  the server redacts, the agent would keep verbatim: %v\n"+
		"Add every name to both sides, or remove it from both. The server's list lives in "+
		"backend/src/lib/diagnostic-redaction.ts; the agent's lives in the alternation of "+
		"%s.", label, onlyGo, onlyServer, goPatternHint(label))
}

func goPatternHint(label string) string {
	switch label {
	case "assignment keys":
		return "reSecretAssignment in main.go"
	case "query keys":
		return "reURLQuerySecret in main.go"
	default:
		return "reAuthSchemeValue in main.go"
	}
}

// topLevelAlternation returns the `|`-separated branches of the first group in a
// pattern whose body contains a TOP-LEVEL `|`, with a leading `?:` stripped.
// Selecting on the top-level `|` is what makes this work for both shapes used
// here: `(?i)\b(a|b)\b...` (alternation is the first group) and
// `([?&](?:a|b)=)...` (the alternation is a nested group inside a wrapper that
// has no top-level `|` of its own).
func topLevelAlternation(pattern string) []string {
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '[':
			for i++; i < len(pattern) && pattern[i] != ']'; i++ {
				if pattern[i] == '\\' {
					i++
				}
			}
		case '(':
			if strings.HasPrefix(pattern[i:], "(?P<") || strings.HasPrefix(pattern[i:], "(?i:") ||
				strings.HasPrefix(pattern[i:], "(?s:") || strings.HasPrefix(pattern[i:], "(?m:") {
				continue
			}
			body, next, ok := groupBody(pattern, i)
			// A flag-setting group such as `(?i)` is not a real group: step over
			// it and keep looking.
			if !ok {
				if next > i {
					i = next
					continue
				}
				return nil
			}
			if !hasTopLevelPipe(body) {
				// The alternation may be NESTED inside this group (the query
				// pattern wraps it in a `([?&](?:...)=)` prefix/suffix), so resume
				// one character in rather than stepping over the whole group.
				i++
				continue
			}
			if strings.HasPrefix(body, "?:") {
				body = body[2:]
			}
			parts := strings.Split(body, "|")
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				if p = strings.TrimSpace(p); p != "" {
					out = append(out, p)
				}
			}
			return out
		}
	}
	return nil
}

// groupBody returns the raw body of the group starting at `start` (the index of
// its `(`), without the `(` / `)` or a leading `?:`.
func groupBody(pattern string, start int) (string, int, bool) {
	open := start + 1
	if open < len(pattern) && pattern[open] == '?' {
		if open+1 < len(pattern) && pattern[open+1] == ':' {
			open += 2
		} else if open+1 < len(pattern) && (pattern[open+1] == '<' || pattern[open+1] == 'P') {
			for open++; open < len(pattern) && pattern[open] != '>'; open++ {
			}
			if open >= len(pattern) {
				return "", 0, false
			}
			open++
		} else {
			// A flag-setting group such as `(?i)` has no body; report where it
			// ends so the caller can step over it.
			for j := open + 1; j < len(pattern); j++ {
				if pattern[j] == ')' {
					return "", j, false
				}
				if pattern[j] == '\\' {
					j++
				}
			}
			return "", 0, false
		}
	}
	depth := 0
	for i := open; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++
		case '[':
			for i++; i < len(pattern) && pattern[i] != ']'; i++ {
				if pattern[i] == '\\' {
					i++
				}
			}
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return pattern[open:i], i, true
			}
			depth--
		}
	}
	return "", 0, false
}

func hasTopLevelPipe(body string) bool {
	depth := 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '\\':
			i++
		case '[':
			for i++; i < len(body) && body[i] != ']'; i++ {
				if body[i] == '\\' {
					i++
				}
			}
		case '(':
			depth++
		case ')':
			depth--
		case '|':
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

// expandOptionalSeparators turns the compact `[_-]?` spelling into every
// concrete spelling it matches, so a Go alternation and a spelled-out vocabulary
// are directly comparable. A character class with no `?` is left alone.
func expandOptionalSeparators(branches []string) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, b := range branches {
		i := strings.Index(b, "[_-]?")
		if i < 0 {
			add(b)
			continue
		}
		prefix := b[:i]
		suffix := b[i+len("[_-]?"):]
		add(prefix + "-" + suffix)
		add(prefix + "_" + suffix)
		add(prefix + suffix)
	}
	return out
}

// TestRedactionContractServerAndAgentShareTheMarker pins the marker string. It is
// shared state, not a private detail: the server re-redacts whatever the agent
// sends, and an idempotency difference between the two would either re-scrub a
// safe value into noise or leave a real secret in place.
func TestRedactionContractServerAndAgentShareTheMarker(t *testing.T) {
	src := readContract(t)
	const marker = "[redacted]"
	if !strings.Contains(src, "'"+marker+"'") {
		t.Fatalf("the server's redaction marker is no longer %q; the two implementations must emit "+
			"the same marker or already-redacted values are re-scrubbed into noise", marker)
	}
	got := redactDiagnosticText("token=" + probeValue)
	if !strings.Contains(got, marker) {
		t.Fatalf("the agent no longer emits %q: %q", marker, got)
	}
	if second := redactDiagnosticText(got); second != got {
		t.Fatalf("redaction is not idempotent across the two implementations.\n  first:  %q\n  second: %q",
			got, second)
	}
	if !strings.Contains(redactDiagnosticText(marker), marker) {
		t.Fatalf("the marker does not survive re-redaction")
	}
}

// TestReadStringArrayRejectsDrift keeps the extractor honest. Without it,
// rewriting the shared file into a computed list would make every comparison in
// this file compare nothing and pass - the exact failure mode this file was
// written to stop.
func TestReadStringArrayRejectsDrift(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantErr bool
	}{
		{"single quoted literal", "export const SECRET_FIELD_NAMES = [\n  'a',\n  'b',\n] as const;", false},
		{"double quoted literal", "export const SECRET_FIELD_NAMES = ['a', 'b'] as const;", false},
		{"computed list", "export const SECRET_FIELD_NAMES = derive() as const;", true},
		{"template literal element", "export const SECRET_FIELD_NAMES = [`a`] as const;", true},
		{"escaped element", "export const SECRET_FIELD_NAMES = ['a\\'b'] as const;", true},
		{"unterminated", "export const SECRET_FIELD_NAMES = ['a'", true},
		{"empty", "export const SECRET_FIELD_NAMES = [] as const;", true},
		{"missing name", "export const OTHER = ['a'] as const;", true},
		{"non-string element", "export const SECRET_FIELD_NAMES = [1] as const;", true},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			out, err := readStringArray(c.src, "SECRET_FIELD_NAMES")
			if c.wantErr {
				if err == nil {
					t.Fatalf("expected the extractor to reject %q, but it accepted it and returned %v",
						c.src, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected the extractor to accept %q, got: %v", c.src, err)
			}
			if len(out) != 2 || out[0] != "a" || out[1] != "b" {
				t.Fatalf("extractor returned %v, want [a b]", out)
			}
		})
	}
}
