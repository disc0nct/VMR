package main

// Batch agent fixes: Windows language-ecosystem collectors, tool-missing
// honesty, osquery zero-row observability, arch/vendor completeness.
// All tests are pure (no exec of real managers, no network) so they run
// anywhere with `go test`. Go 1.20-compatible (no newer-stdlib-only APIs).

import (
	"strings"
	"testing"
)

// --- 2. Tool-missing honesty ---

func TestToolMissingResult(t *testing.T) {
	out, code := toolMissingResult("winget")
	if code == 0 {
		t.Fatalf("TOOL_MISSING must be non-zero, got %d", code)
	}
	if !strings.Contains(out, "TOOL_MISSING:") {
		t.Fatalf("must contain TOOL_MISSING marker, got %q", out)
	}
	if !strings.Contains(out, "winget") {
		t.Fatalf("must name the tool, got %q", out)
	}
	for _, tool := range []string{"choco", "apt", "dpkg", "pip", "npm"} {
		o, c := toolMissingResult(tool)
		if c == 0 || !strings.Contains(o, "TOOL_MISSING:") {
			t.Fatalf("tool %q must be honest non-zero+marker, got %d %q", tool, c, o)
		}
	}
	// Empty tool still honest, never empty output.
	if o, c := toolMissingResult(""); c == 0 || !strings.Contains(o, "TOOL_MISSING:") {
		t.Fatalf("empty tool must still be honest, got %d %q", c, o)
	}
}

func TestSelectWindowsPkgManager(t *testing.T) {
	if got := selectWindowsPkgManager(true, true); got != "winget" {
		t.Fatalf("winget must win, got %q", got)
	}
	if got := selectWindowsPkgManager(false, true); got != "choco" {
		t.Fatalf("choco fallback, got %q", got)
	}
	if got := selectWindowsPkgManager(true, false); got != "winget" {
		t.Fatalf("winget alone, got %q", got)
	}
	if got := selectWindowsPkgManager(false, false); got != "" {
		t.Fatalf("neither must yield empty (caller returns TOOL_MISSING), got %q", got)
	}
}

func TestSelectLinuxPkgManager(t *testing.T) {
	if got := selectLinuxPkgManager(true, true, true, true, true, true); got != "apt-get" {
		t.Fatalf("apt must win, got %q", got)
	}
	if got := selectLinuxPkgManager(false, true, true, true, true, true); got != "dnf" {
		t.Fatalf("dnf fallback, got %q", got)
	}
	if got := selectLinuxPkgManager(false, false, true, true, true, true); got != "yum" {
		t.Fatalf("yum third, got %q", got)
	}
	if got := selectLinuxPkgManager(false, false, false, true, true, true); got != "zypper" {
		t.Fatalf("zypper fourth, got %q", got)
	}
	if got := selectLinuxPkgManager(false, false, false, false, true, true); got != "pacman" {
		t.Fatalf("pacman fifth, got %q", got)
	}
	if got := selectLinuxPkgManager(false, false, false, false, false, true); got != "apk" {
		t.Fatalf("apk last resort, got %q", got)
	}
	if got := selectLinuxPkgManager(false, false, false, false, false, false); got != "" {
		t.Fatalf("none must yield empty (caller returns TOOL_MISSING), got %q", got)
	}
}

func TestToolMissingInOutputExtended(t *testing.T) {
	// Linux apt/dpkg/pip spellings must also trip the guard.
	for _, s := range []string{
		"apt: command not found",
		"dpkg-query: command not found",
		"pip: command not found",
		"npm: command not found",
		"'apt-get' is not recognized as an internal or external command",
	} {
		if !toolMissingInOutput(s) {
			t.Fatalf("must detect tool-missing in %q", s)
		}
	}
}

// --- 3. Osquery zero-row observability ---

func TestParseOsqueryVersion(t *testing.T) {
	if got := parseOsqueryVersion("osqueryi version 5.12.1"); got != "5.12.1" {
		t.Fatalf("got %q", got)
	}
	if got := parseOsqueryVersion("5.12.1"); got != "5.12.1" {
		t.Fatalf("bare version must parse, got %q", got)
	}
	if got := parseOsqueryVersion(""); got != "" {
		t.Fatalf("empty must yield empty, got %q", got)
	}
	if got := parseOsqueryVersion("no version here"); got != "" {
		t.Fatalf("non-version must yield empty, got %q", got)
	}
}

func TestEnrichOsquerySoftwareRows(t *testing.T) {
	rows := []map[string]interface{}{
		{"name": "Google Chrome", "version": "120.0", "vendor": "osquery"},
		{"name": "7-Zip", "version": "23.01"},
		nil,
	}
	enrichOsquerySoftwareRows(rows)
	if rows[0]["arch"] == nil || rows[0]["arch"] == "" {
		t.Fatalf("existing vendor row must gain arch, got %v", rows[0])
	}
	if rows[0]["vendor"] != "osquery" {
		t.Fatalf("existing vendor must be kept, got %v", rows[0])
	}
	if v, _ := rows[1]["vendor"].(string); v == "" {
		t.Fatalf("missing vendor must default, got %v", rows[1])
	}
	if v, _ := rows[1]["arch"].(string); v == "" {
		t.Fatalf("missing arch must default, got %v", rows[1])
	}
}

// --- 4. Arch/vendor completeness ---

func TestMapArchDefaults(t *testing.T) {
	if got := mapArch(""); got != "unknown" {
		t.Fatalf("empty arch must default to unknown, got %q", got)
	}
	if got := mapArch("   "); got != "unknown" {
		t.Fatalf("blank arch must default to unknown, got %q", got)
	}
	if got := mapArch("amd64"); got != "x86_64" {
		t.Fatalf("amd64 must map, got %q", got)
	}
	if got := mapArch("386"); got == "" {
		t.Fatalf("386 must never be empty, got %q", got)
	}
}

func TestNormalizeSoftwareRowCompleteness(t *testing.T) {
	// Bare row gains arch + vendor defaults, never empty.
	out := normalizeSoftwareRow(map[string]string{"name": "foo", "version": "1.0"})
	if strings.TrimSpace(out["arch"]) == "" {
		t.Fatalf("arch must never be empty, got %v", out)
	}
	if strings.TrimSpace(out["vendor"]) == "" {
		t.Fatalf("vendor must never be empty, got %v", out)
	}
	// Hashtable-converted rows must ALSO carry arch (early-return bug).
	dirty := map[string]string{"name": "@{DisplayName=7-Zip; DisplayVersion=23.01; Publisher=Igor Pavlov}", "version": "", "vendor": "windows"}
	out = normalizeSoftwareRow(dirty)
	if out["name"] != "7-Zip" {
		t.Fatalf("hashtable must convert, got %v", out)
	}
	if strings.TrimSpace(out["arch"]) == "" {
		t.Fatalf("converted row must carry arch, got %v", out)
	}
	if out["vendor"] != "Igor Pavlov" {
		t.Fatalf("converted vendor must be kept, got %v", out)
	}
	// Truthful ecosystem vendors survive normalization.
	for _, vendor := range []string{"pip", "npm", "windows", "windows-kb", "debian", "rpm"} {
		r := normalizeSoftwareRow(map[string]string{"name": "x", "version": "1", "vendor": vendor})
		if r["vendor"] != vendor {
			t.Fatalf("vendor %q must survive, got %q", vendor, r["vendor"])
		}
	}
}

// --- 1. Windows language-ecosystem collectors ---

func TestManagerCapabilitiesHasLanguageKeys(t *testing.T) {
	caps := managerCapabilities()
	for _, k := range []string{"python", "pip", "node", "npm"} {
		if _, ok := caps[k]; !ok {
			t.Fatalf("managers must include %q flag (heartbeat/inventory), got %v", k, caps)
		}
	}
}

func TestPipCandidatesIncludePy(t *testing.T) {
	found := false
	for _, c := range pipCandidates() {
		if c == "py" {
			found = true
		}
	}
	if !found {
		t.Fatalf("pipCandidates must include py launcher, got %v", pipCandidates())
	}
	// py uses -m pip like the other interpreters.
	bin, argv := pipInstallArgv("py", "requests", "")
	if bin != "py" || len(argv) < 2 || argv[0] != "-m" || argv[1] != "pip" {
		t.Fatalf("py must use -m pip prefix, got %q %v", bin, argv)
	}
	bin, argv = pipShowArgv("py", "requests")
	if bin != "py" || len(argv) < 2 || argv[0] != "-m" {
		t.Fatalf("py show must use -m pip, got %q %v", bin, argv)
	}
}

func TestPipFreezeVendorAndNpmVendor(t *testing.T) {
	rows := parsePipFreeze("requests==2.31.0\n")
	if len(rows) != 1 || rows[0]["vendor"] != "pip" {
		t.Fatalf("pip rows must carry vendor=pip, got %v", rows)
	}
	nrows := parseNpmLsJson(`{"dependencies": {"typescript": {"version": "5.4.0"}}}`)
	if len(nrows) != 1 || nrows[0]["vendor"] != "npm" {
		t.Fatalf("npm rows must carry vendor=npm, got %v", nrows)
	}
	// Normalized rows keep ecosystem vendor and gain arch.
	r := normalizeSoftwareRow(rows[0])
	if r["vendor"] != "pip" || strings.TrimSpace(r["arch"]) == "" {
		t.Fatalf("pip row must keep vendor + gain arch, got %v", r)
	}
}
