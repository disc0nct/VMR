package main

import "testing"

// The minified bodies below are what api.github.com ACTUALLY returns for
// `releases/latest`: one line, zero newlines. The shipped parser scanned line by
// line and split on the first ':' in the line, so on these inputs the first ':'
// belonged to "url":"https://..." and the parsed "version" was the entire
// remaining document - measured at 81 KB from a real 81,029-byte response, which
// became a 162 KB download URL and then 16 argv entries after `strings.Fields`.
//
// The fixture must carry the REAL shape. A pretty-printed body is the one input
// the old code handled correctly, so a suite built only from those would pass
// with the defect fully present.
const realMinified = `{"url":"https://api.github.com/repos/aquasecurity/trivy/releases/370531397","assets_url":"https://api.github.com/repos/aquasecurity/trivy/releases/370531397/assets","tag_name":"v0.74.0","name":"v0.74.0","body":"Changelog\nHighlights\n* fixes","draft":false,"prerelease":false,"created_at":"2024-01-01T00:00:00Z","assets":[{"name":"trivy_0.74.0_Linux-64bit.tar.gz","size":2121,"state":"uploaded","digest":"sha256:bc701c3"}]}`

func TestParseTrivyTagAcceptsTheRealMinifiedBody(t *testing.T) {
	tag, ok := parseTrivyTag(realMinified)
	if !ok {
		t.Fatal("a real minified GitHub body was REFUSED; the agent would silently keep the pinned default")
	}
	if tag != "0.74.0" {
		t.Fatalf("tag = %q (len %d), want %q - if the length is large the document leaked into the version again", tag, len(tag), "0.74.0")
	}
}

func TestParseTrivyTagAcceptsPrettyPrinted(t *testing.T) {
	// The shape the original code was written for. It must keep working.
	body := "{\n  \"url\": \"https://api.github.com/x\",\n  \"tag_name\": \"v0.74.0\"\n}"
	tag, ok := parseTrivyTag(body)
	if !ok || tag != "0.74.0" {
		t.Fatalf("tag = %q ok = %v, want 0.74.0 / true", tag, ok)
	}
}

func TestParseTrivyTagStopsAtTheQuoteNotTheComma(t *testing.T) {
	// A bare scan to the next ',' would stop inside a string that contains one.
	body := `{"url":"https://x","tag_name":"v1.2.3","body":"a,b,c"}`
	tag, ok := parseTrivyTag(body)
	if !ok || tag != "1.2.3" {
		t.Fatalf("tag = %q ok = %v, want 1.2.3 / true", tag, ok)
	}
}

// Each of these must be REFUSED so the caller keeps its PINNED default. A refusal
// is the safe outcome: a wrong version produces a URL that 404s or, worse,
// resolves to something nobody vetted.
func TestParseTrivyTagRefusesRatherThanSubstituting(t *testing.T) {
	cases := []struct{ name, body string }{
		{"empty body", ``},
		{"no tag_name key", `{"url":"https://api.github.com/x"}`},
		{"path traversal in the tag", `{"url":"https://x","tag_name":"v../../evil"}`},
		{"non-numeric tag", `{"url":"https://x","tag_name":"vlatest"}`},
		{"two components", `{"url":"https://x","tag_name":"v0.74"}`},
		{"four components", `{"url":"https://x","tag_name":"v0.74.0.1"}`},
		{"truncated quote", `{"url":"https://x","tag_name":"v0.74`},
		{"leading dot", `{"url":"https://x","tag_name":"v.0.74"}`},
		{"trailing dot", `{"url":"https://x","tag_name":"v0.74.0."}`},
		{"whitespace inside", `{"url":"https://x","tag_name":"v0. 74.0"}`},
	}
	for _, c := range cases {
		tag, ok := parseTrivyTag(c.body)
		if ok {
			t.Errorf("%s: accepted %q - it must be refused so the pinned default stands", c.name, tag)
		}
		if tag != "" {
			t.Errorf("%s: returned %q alongside ok=false; a refused parse must not also hand back a value", c.name, tag)
		}
	}
}

func TestIsReleaseVersion(t *testing.T) {
	for _, s := range []string{"0.74.0", "1.2.3", "10.20.30", "0.0.0"} {
		if !isReleaseVersion(s) {
			t.Errorf("isReleaseVersion(%q) = false, want true", s)
		}
	}
	for _, s := range []string{
		"", "v1.2.3", "1.2", "1.2.3.4", ".1.2.3", "1.2.3.", "1..3", "1.2.x",
		"1.2.3 ", " 1.2.3", "1.2.3\n", `1.2.3"`, "../../../etc", "1.2.3-beta",
	} {
		if isReleaseVersion(s) {
			t.Errorf("isReleaseVersion(%q) = true, want false", s)
		}
	}
}
