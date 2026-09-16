package main

import "testing"

// Round-5 (2026-09-15): UBR (cumulative update revision) collection so the
// backend can RESOLVE windows-os findings on serviced hosts, and exclusion of
// the scanners' own binaries from trivy results (self-FP factory).

func TestParseRegValue(t *testing.T) {
	out := `

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
    UBR    REG_DWORD    0x4392
    CurrentBuildNumber    REG_SZ    10240
`
	if got := parseRegValue(out, "UBR"); got != "17298" { // 0x4392
		t.Fatalf("hex UBR: got %q want 17298", got)
	}
	if got := parseRegValue(out, "currentbuildnumber"); got != "10240" { // case-insensitive name, REG_SZ
		t.Fatalf("REG_SZ: got %q", got)
	}
	if got := parseRegValue(out, "Missing"); got != "" {
		t.Fatalf("absent value must be empty: %q", got)
	}
	if got := parseRegValue("    UBR    REG_DWORD    99", "UBR"); got != "99" {
		t.Fatalf("decimal dword: got %q", got)
	}
	if got := parseRegValue("garbage", "UBR"); got != "" {
		t.Fatalf("garbage: got %q", got)
	}
}

func TestJoinWinBuild(t *testing.T) {
	if got := joinWinBuild("10240", "17304"); got != "10240.17304" {
		t.Fatalf("join: %q", got)
	}
	if got := joinWinBuild("10240", ""); got != "10240" {
		t.Fatalf("no ubr: %q", got)
	}
	if got := joinWinBuild("", "17304"); got != "" {
		t.Fatalf("no build: %q", got)
	}
	if got := joinWinBuild("10240.5", "17304"); got != "10240.5" {
		t.Fatalf("already dotted stays: %q", got)
	}
}

func TestScannerSelfTargetExclusion(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"usr/local/bin/trivy", true},
		{"/usr/bin/trivy", true},
		{"C:\\Program Files\\osquery\\osqueryd.exe", true},
		{"apotrope.exe", true},
		{"/", false},
		{"poetry.lock", false},
		{"", false},
		{"trivydb", false}, // prefix must not self-hit
	} {
		if got := isScannerSelfTarget(tc.in); got != tc.want {
			t.Fatalf("isScannerSelfTarget(%q)=%v want %v", tc.in, got, tc.want)
		}
	}
}

func TestTrivyReportSkipsSelfScan(t *testing.T) {
	rep := trivyReport{Results: []trivyResultBlock{
		{Target: "usr/local/bin/trivy", Vulnerabilities: []trivyVulnEntry{
			{VulnerabilityID: "CVE-2026-56855", PkgName: "golang.org/x/crypto"},
		}},
		{Target: "poetry.lock", Vulnerabilities: []trivyVulnEntry{
			{VulnerabilityID: "CVE-2024-1", PkgName: "requests"},
		}},
	}}
	vulns := trivyVulnsFromReport(rep, map[string]bool{})
	if len(vulns) != 1 {
		t.Fatalf("self-scan block must be dropped entirely: %+v", vulns)
	}
	if vulns[0]["cve"] != "CVE-2024-1" {
		t.Fatalf("wrong survivor: %v", vulns[0]["cve"])
	}
}
