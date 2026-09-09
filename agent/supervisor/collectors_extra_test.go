package main

// Unit tests for the E2E collector fixes: pip/npm inventory, Windows hotfix
// cross-check, pending-reboot signals, and PowerShell-hashtable evidence
// serialization. All tests are pure (no exec, no network, no FS except
// t.TempDir where noted) so they run anywhere with `go test`.

import (
	"strings"
	"testing"
)

// --- 1. pip freeze ---

func TestParsePipFreezeCanonical(t *testing.T) {
	data := "requests==2.31.0\nurllib3==1.26.18\nDjango==3.2.10\n"
	rows := parsePipFreeze(data)
	if len(rows) != 3 {
		t.Fatalf("want 3 rows, got %v", rows)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r["name"]] = r["version"]
		if r["vendor"] != "pip" {
			t.Fatalf("vendor must be pip, got %v", r)
		}
	}
	if got["urllib3"] != "1.26.18" || got["requests"] != "2.31.0" || got["Django"] != "3.2.10" {
		t.Fatalf("canonical names/versions wrong: %v", got)
	}
}

func TestParsePipFreezeSkipsNonCanonical(t *testing.T) {
	data := strings.Join([]string{
		"# comment",
		"-e git+https://github.com/pallets/flask.git#egg=flask",
		"./local/path-pkg",
		"/abs/path/pkg==1.0",
		"git+https://example.com/repo.git",
		"",
		"numpy==1.26.4",
		"requests[security]==2.31.0",
		"mylib @ file:///opt/mylib",
		"urllib3==1.26.18; python_version > '2.7'",
	}, "\n")
	rows := parsePipFreeze(data)
	names := map[string]bool{}
	for _, r := range rows {
		names[r["name"]] = true
		if strings.ContainsAny(r["name"], "/\\:") {
			t.Fatalf("must never emit paths/URLs as names: %v", r)
		}
	}
	for _, want := range []string{"numpy", "requests", "mylib", "urllib3"} {
		if !names[want] {
			t.Fatalf("want %q in %v", want, names)
		}
	}
	if len(rows) != 4 {
		t.Fatalf("want exactly 4 rows (comments/paths/editables skipped), got %v", rows)
	}
	// Extras stripped: requests[security] -> requests.
	for _, r := range rows {
		if r["name"] == "requests" && r["version"] != "2.31.0" {
			t.Fatalf("extras must strip, version wrong: %v", r)
		}
	}
}

func TestParsePipFreezeDedupes(t *testing.T) {
	rows := parsePipFreeze("Requests==2.31.0\nrequests==2.31.0\n")
	if len(rows) != 1 {
		t.Fatalf("case-insensitive dupes must collapse, got %v", rows)
	}
}

// --- 1b. npm ls -g --json ---

func TestParseNpmLsJson(t *testing.T) {
	data := `{"dependencies": {"typescript": {"version": "5.4.0"}, "npm": {"version": "10.2.4"}}}`
	rows := parseNpmLsJson(data)
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %v", rows)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r["name"]] = r["version"]
		if r["vendor"] != "npm" {
			t.Fatalf("vendor must be npm, got %v", r)
		}
	}
	if got["typescript"] != "5.4.0" || got["npm"] != "10.2.4" {
		t.Fatalf("wrong versions: %v", got)
	}
}

func TestParseNpmLsJsonRejects(t *testing.T) {
	for _, bad := range []string{"", "not json", `{"dependencies": {}}`, `{"x": 1}`} {
		if rows := parseNpmLsJson(bad); len(rows) != 0 {
			t.Fatalf("input %q must yield no rows, got %v", bad, rows)
		}
	}
}

// --- 2. Windows hotfix cross-check ---

func TestNormalizeKbId(t *testing.T) {
	for in, want := range map[string]string{
		"KB5040442": "KB5040442", "kb5040442": "KB5040442",
		"kb:5040442": "KB5040442",
		`Package_for_KB5040442~31bf3856ad364e35~amd64~~10.0.1.0`: "KB5040442",
	} {
		if got, ok := normalizeKbId(in); !ok || got != want {
			t.Fatalf("normalizeKbId(%q)=%q,%v want %q", in, got, ok, want)
		}
	}
	// Bare digits with no KB prefix are ambiguous (build numbers, versions) —
	// never treat them as a KB id.
	for _, bad := range []string{"no-kb-here", "5040442", ""} {
		if got, ok := normalizeKbId(bad); ok {
			t.Fatalf("normalizeKbId(%q)=%q must not parse", bad, got)
		}
	}
}

func TestParseWmicQfeCsv(t *testing.T) {
	data := "Node,Description,HotFixID,InstalledOn\n" +
		"HOST,Security Update,KB5040442,7/15/2024\n" +
		"HOST,Update,KB5034441,1/9/2024\n" +
		"HOST,Security Update,KB5040442,7/15/2024\n" // dupe
	rows, details := parseWmicQfeCsv(data)
	if len(rows) != 2 || len(details) != 2 {
		t.Fatalf("want 2 deduped rows+details, got %v %v", rows, details)
	}
	if rows[0]["name"] != "KB5040442" || rows[0]["vendor"] != "windows-kb" {
		t.Fatalf("row shape wrong: %v", rows[0])
	}
	if rows[0]["version"] != "7/15/2024" {
		t.Fatalf("installedOn must land in version, got %v", rows[0])
	}
	if details[0]["title"] != "Security Update" || details[0]["installedOn"] != "7/15/2024" {
		t.Fatalf("detail shape wrong: %v", details[0])
	}
}

func TestParseWmicQfeCsvNoHeader(t *testing.T) {
	if r, d := parseWmicQfeCsv("garbage\nno header here\n"); len(r) != 0 || len(d) != 0 {
		t.Fatalf("missing header must yield nothing, got %v %v", r, d)
	}
}

func TestParseGetHotFixJsonArray(t *testing.T) {
	data := `[{"HotFixID":"KB5040442","Description":"Security Update","InstalledOn":"7/15/2024"},` +
		`{"HotFixID":"KB5034441","Description":"Update","InstalledOn":""}]`
	rows, details := parseGetHotFixJson(data)
	if len(rows) != 2 || len(details) != 2 {
		t.Fatalf("want 2 rows, got %v %v", rows, details)
	}
	if rows[1]["version"] != "0" {
		t.Fatalf("empty InstalledOn must fall back to 0, got %v", rows[1])
	}
}

func TestParseGetHotFixJsonSingle(t *testing.T) {
	rows, _ := parseGetHotFixJson(`{"HotFixID":"KB5040442","Description":"Security Update","InstalledOn":"7/15/2024"}`)
	if len(rows) != 1 || rows[0]["name"] != "KB5040442" {
		t.Fatalf("single object must parse, got %v", rows)
	}
}

func TestParseCbsPackageKb(t *testing.T) {
	kb, ok := parseCbsPackageKb(`Package_for_KB5040442~31bf3856ad364e35~amd64~~10.0.1.0`)
	if !ok || kb != "KB5040442" {
		t.Fatalf("got %q %v", kb, ok)
	}
	if _, ok := parseCbsPackageKb(`Package_for_RollupFix~~amd64~~10.0.1.0`); ok {
		t.Fatal("KB-less package must not parse")
	}
}

// --- 3. pending reboot ---

func TestParseRebootRequiredPkgs(t *testing.T) {
	pkgs := parseRebootRequiredPkgs("linux-image-6.8\n# comment\n\nopenssl\n")
	if len(pkgs) != 2 || pkgs[0] != "linux-image-6.8" || pkgs[1] != "openssl" {
		t.Fatalf("got %v", pkgs)
	}
	if got := parseRebootRequiredPkgs(""); len(got) != 0 {
		t.Fatalf("empty must yield none, got %v", got)
	}
}

func TestPendingRebootResultShape(t *testing.T) {
	r := pendingRebootResult(true, []string{"cbs:RebootPending"}, map[string]interface{}{"cbsRebootPending": true})
	if r["pending"] != true {
		t.Fatalf("pending must be bool true, got %#v", r)
	}
	if _, ok := r["reasons"].([]string); !ok {
		t.Fatalf("reasons must be a string list, got %#v", r)
	}
	if _, ok := r["details"].(map[string]interface{}); !ok {
		t.Fatalf("details must be an object, got %#v", r)
	}
	// Never a stringified struct: must marshal as a JSON object.
	r2 := pendingRebootResult(false, nil, nil)
	if _, ok := r2["reasons"].([]string); !ok {
		t.Fatalf("nil reasons must normalize to empty list, got %#v", r2)
	}
}

func TestPendingRebootCollectorNeverNil(t *testing.T) {
	// Runs the real per-OS probe (fail-soft by contract): must always return
	// the documented object shape, never nil, never a string.
	r := pendingRebootCollector()
	if r == nil {
		t.Fatal("must never be nil")
	}
	if _, ok := r["pending"].(bool); !ok {
		t.Fatalf("pending must be bool, got %#v", r)
	}
}

// --- 4. PowerShell hashtable evidence serialization ---

func TestParsePowerShellHashtable(t *testing.T) {
	m, ok := parsePowerShellHashtable(`@{name=urllib3; version=1.26.18}`)
	if !ok || m["name"] != "urllib3" || m["version"] != "1.26.18" {
		t.Fatalf("got %v %v", m, ok)
	}
	m, ok = parsePowerShellHashtable(`@{DisplayName=Google Chrome; DisplayVersion=120.0.6099.71; Publisher=Google LLC}`)
	if !ok || m["DisplayName"] != "Google Chrome" || m["Publisher"] != "Google LLC" {
		t.Fatalf("got %v %v", m, ok)
	}
	if _, ok := parsePowerShellHashtable(`{"name":"x"}`); ok {
		t.Fatal("JSON object must not parse as hashtable")
	}
	if _, ok := parsePowerShellHashtable(`not a hashtable`); ok {
		t.Fatal("plain string must not parse")
	}
	if _, ok := parsePowerShellHashtable(`@{}`); ok {
		t.Fatal("empty hashtable must not parse")
	}
}

func TestSoftwareFromHashtableRegression(t *testing.T) {
	// Live E2E sample shape: a Windows software object stringified by
	// PowerShell default formatting instead of ConvertTo-Json.
	row, ok := softwareFromHashtable(`@{DisplayName=Google Chrome; DisplayVersion=120.0.6099.71; Publisher=Google LLC}`, "windows")
	if !ok {
		t.Fatal("must convert hashtable sample")
	}
	if row["name"] != "Google Chrome" || row["version"] != "120.0.6099.71" || row["vendor"] != "Google LLC" {
		t.Fatalf("wrong conversion: %v", row)
	}
	for _, v := range row {
		if strings.Contains(v, "@{") {
			t.Fatalf("converted row must contain no hashtable strings: %v", row)
		}
	}
}

func TestNormalizeSoftwareRowPassthrough(t *testing.T) {
	clean := map[string]string{"name": "openssl", "version": "3.0.2", "vendor": "deb"}
	out := normalizeSoftwareRow(clean)
	if out["name"] != "openssl" {
		t.Fatalf("clean rows must pass through untouched, got %v", out)
	}
	dirty := map[string]string{"name": `@{DisplayName=7-Zip; DisplayVersion=23.01; Publisher=Igor Pavlov}`, "version": "", "vendor": "windows"}
	out = normalizeSoftwareRow(dirty)
	if out["name"] != "7-Zip" || out["version"] != "23.01" || out["vendor"] != "Igor Pavlov" {
		t.Fatalf("hashtable name must become a real object, got %v", out)
	}
}

func TestNormalizeSoftwareRowsNilSafe(t *testing.T) {
	if out := normalizeSoftwareRows(nil); out != nil {
		t.Fatalf("nil must stay nil, got %v", out)
	}
}

func TestParseGetHotFixJsonHashtableFallback(t *testing.T) {
	// Pre-ConvertTo-Json hosts (PS 2.0): Get-HotFix renders as hashtable lines.
	data := "@{HotFixID=KB5040442; Description=Security Update; InstalledOn=7/15/2024}\n" +
		"@{HotFixID=KB5034441; Description=Update; InstalledOn=1/9/2024}"
	rows, details := parseGetHotFixJson(data)
	if len(rows) != 2 || len(details) != 2 {
		t.Fatalf("hashtable lines must become real objects, got %v %v", rows, details)
	}
	if rows[0]["name"] != "KB5040442" || rows[0]["vendor"] != "windows-kb" {
		t.Fatalf("wrong row: %v", rows[0])
	}
}
