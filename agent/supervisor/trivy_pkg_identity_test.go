package main

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// Production readiness 2026-09-15: blank PkgName used to emit pkg:"" and the
// server rendered an empty Package column (5 live findings on the Lubuntu
// host). PkgID/PkgPath carry the identity in exactly those trivy shapes - the
// parser must fall through to them.
func TestTrivyVulnsPkgIdentityFallback(t *testing.T) {
	raw := `{"Results":[
	 {"Target":"/","Vulnerabilities":[
		 {"VulnerabilityID":"CVE-2024-0001","PkgName":"openssl","PkgID":"openssl_3.0.2-0ubuntu1","InstalledVersion":"3.0.2","FixedVersion":"3.0.2-1","Severity":"HIGH","CVSS":{"nvd":{"V3Score":8.1}}}
	 ]},
	 {"Target":"poetry.lock","Vulnerabilities":[
		 {"VulnerabilityID":"CVE-2024-0002","PkgName":"","PkgID":"requests-2.19.0","InstalledVersion":"2.19.0","Severity":"LOW"}
	 ]},
	 {"Target":"Gemfile.lock","Vulnerabilities":[
		 {"VulnerabilityID":"CVE-2024-0003","PkgName":"","PkgID":"","PkgPath":"Gemfile.lock","Severity":"MEDIUM"}
	 ]},
	 {"Target":"fs","Vulnerabilities":[
		 {"VulnerabilityID":"CVE-2024-0004","PkgName":"  ","PkgID":"  ","PkgID2":"","PkgPath":"  "}
	 ]}
	]}`
	var rep trivyReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	vulns := trivyVulnsFromReport(rep, map[string]bool{"CVE-2024-0001": true})
	byCve := map[string]map[string]interface{}{}
	for _, v := range vulns {
		byCve[v["cve"].(string)] = v
	}
	if got := byCve["CVE-2024-0001"]["pkg"]; got != "openssl" {
		t.Fatalf("PkgName must win: got %v", got)
	}
	if got := byCve["CVE-2024-0001"]["kev"]; got != true {
		t.Fatalf("kev flag lost: %v", got)
	}
	if got := byCve["CVE-2024-0002"]["pkg"]; got != "requests-2.19.0" {
		t.Fatalf("blank PkgName must fall to PkgID: got %v", got)
	}
	if got := byCve["CVE-2024-0003"]["pkg"]; got != "Gemfile.lock" {
		t.Fatalf("blank PkgName+PkgID must fall to PkgPath: got %v", got)
	}
	if got := byCve["CVE-2024-0004"]["pkg"]; got != "" {
		t.Fatalf("whitespace-only must normalize to empty (server has its own fallbacks): got %q", got)
	}
	if n := len(vulns); n != 4 {
		t.Fatalf("want 4 entries, got %d", n)
	}
}

// Live payload blow-up (Ubuntu lab host, 21,997 entries): the identical
// CVE+pkg+version tuple recurs across every venv/layer copy, and each copy
// carried its full NVD description — descriptions alone were 24MB of a 31MB
// inventory the server refused with 413, so no findings ever landed. Exact
// duplicates must collapse and prose must be capped (server caps stored
// descriptions at 2000 chars; 500 keeps the payload bounded with margin).
func TestTrivyVulnsDedupeExactDuplicatesAndCapProse(t *testing.T) {
	// € is 3 bytes in UTF-8: a BYTE cap at 500 would yield 166 runes (and a
	// mid-rune slice at most offsets), a rune cap yields exactly 500 — the
	// assertions below discriminate the two (a 2-byte rune ×600 does not:
	// 500 bytes lands exactly on a boundary at 250 runes).
	longDesc := strings.Repeat("€", 600)
	longTitle := strings.Repeat("€", 600)
	entry := func(installed string) string {
		return `{"VulnerabilityID":"CVE-2024-9999","PkgName":"openssl","InstalledVersion":"` + installed +
			`","FixedVersion":"3.0.13-9","Severity":"HIGH","Title":"` + longTitle +
			`","Description":"` + longDesc + `","CVSS":{"nvd":{"V3Score":7.5}}}`
	}
	raw := `{"Results":[
	 {"Target":"/","Vulnerabilities":[` + entry("3.0.13") + `]},
	 {"Target":"usr/lib/python3/dist-packages","Vulnerabilities":[` + entry("3.0.13") + `]},
	 {"Target":"opt/venv","Vulnerabilities":[` + entry("3.0.2") + `]}
	]}`
	var rep trivyReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	vulns := trivyVulnsFromReport(rep, map[string]bool{})
	if n := len(vulns); n != 2 {
		t.Fatalf("exact duplicate must collapse, distinct version must stay: want 2, got %d (%v)", n, vulns)
	}
	for _, v := range vulns {
		desc, _ := v["description"].(string)
		if n := utf8.RuneCountInString(desc); n != 500 {
			t.Fatalf("description must cap at EXACTLY 500 runes, got %d", n)
		}
		if !utf8.ValidString(desc) {
			t.Fatal("description cap must not split a UTF-8 rune")
		}
		title, _ := v["title"].(string)
		if n := utf8.RuneCountInString(title); n != 500 {
			t.Fatalf("title must cap at EXACTLY 500 runes, got %d", n)
		}
		if !utf8.ValidString(title) {
			t.Fatal("title cap must not split a UTF-8 rune")
		}
	}
}

// The server dedupes by CVE keeping the highest-CVSS entry; the agent-side
// tuple dedupe must not silently keep a LOWER-scored first occurrence when
// a later identical tuple scores higher (risk would be understated).
func TestTrivyVulnsDedupeKeepsHigherScore(t *testing.T) {
	raw := `{"Results":[{"Target":"/","Vulnerabilities":[
	 {"VulnerabilityID":"CVE-2024-7777","PkgName":"openssl","InstalledVersion":"3.0.13","FixedVersion":"3.0.13-9","Severity":"HIGH","CVSS":{"redhat":{"V3Score":5.0}}},
	 {"VulnerabilityID":"CVE-2024-7777","PkgName":"openssl","InstalledVersion":"3.0.13","FixedVersion":"3.0.13-9","Severity":"CRITICAL","CVSS":{"nvd":{"V3Score":9.8}}},
	 {"VulnerabilityID":"CVE-2024-7777","PkgName":"openssl","InstalledVersion":"3.0.13","FixedVersion":"3.0.13-9","Severity":"LOW","CVSS":{"redhat":{"V3Score":2.0}}}
	]}]}`
	var rep trivyReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	vulns := trivyVulnsFromReport(rep, map[string]bool{})
	if n := len(vulns); n != 1 {
		t.Fatalf("identical tuples must collapse to one entry, got %d", n)
	}
	if got := vulns[0]["cvss"]; got != 9.8 {
		t.Fatalf("highest CVSS must win the dedupe, got %v", got)
	}
	if got := vulns[0]["severity"]; got != "CRITICAL" {
		t.Fatalf("kept entry must be the high-score occurrence, got severity %v", got)
	}
}
