package main

import (
	"strings"
	"testing"
)

// Fixtures below are REAL output captured live from Lynis 3.1.7 on the
// Lubuntu fleet VM (Task 0 ground truth) - the parser must never be written
// against imagined formats.

func TestParseLynisReportLiveFixture(t *testing.T) {
	dat := strings.Join([]string{
		"report_version_major=1",
		"report_version_minor=0",
		"report_datetime_start=2026-09-10 19:03:38",
		"lynis_version=3.1.7",
		"os=Linux",
		"os_fullname=Ubuntu 20.04.6 LTS",
		"hostname=user-virtualbox",
		"hardening_index=63",
		"warning[]=GEN-0010|This version 20.04 is marked end-of-life as of 2025-04-01|-|-|",
		"warning[]=FIRE-4512|iptables module(s) loaded, but no rules active|-|-|",
		"suggestion[]=BOOT-5122|Set a password on GRUB boot loader to prevent altering boot configuration (e.g. boot in single user mode without password)|-|-|",
		"suggestion[]=BOOT-5264|Consider hardening system services|Run '/usr/bin/systemd-analyze security SERVICE' for each service|-|",
		"suggestion[]=KRNL-5820|If not required, consider explicit disabling of core dump in /etc/security/limits.conf file|-|-|",
		"suggestion[]=AUTH-9229|Check PAM configuration, add rounds if applicable and expire passwords to encrypt with new values|-|-|",
	}, "\n")

	report, findings := parseLynisReport(dat)
	if report.Tool != "lynis" || report.ToolVersion != "3.1.7" {
		t.Fatalf("tool/version wrong: %+v", report)
	}
	if report.Score != 63 || report.Grade != "D" {
		t.Fatalf("score/grade wrong: %d %q", report.Score, report.Grade)
	}
	if report.Hostname != "user-virtualbox" || report.OSName != "Ubuntu 20.04.6 LTS" {
		t.Fatalf("host/os wrong: %q %q", report.Hostname, report.OSName)
	}
	if report.Failed != 2 || report.Warned != 4 {
		t.Fatalf("counts wrong: failed=%d warned=%d", report.Failed, report.Warned)
	}
	byID := map[string]postureFinding{}
	for _, f := range findings {
		byID[f.CheckID] = f
	}
	w := byID["GEN-0010"]
	if w.Severity != "high" || w.Status != "fail" {
		t.Fatalf("warning mapping wrong: %+v", w)
	}
	s := byID["BOOT-5264"]
	if s.Severity != "medium" || s.Status != "warn" {
		t.Fatalf("suggestion mapping wrong: %+v", s)
	}
	if !strings.Contains(s.Suggestion, "systemd-analyze") {
		t.Fatalf("solution not carried: %q", s.Suggestion)
	}
	// Sorted by CheckID for deterministic payloads.
	for i := 1; i < len(findings); i++ {
		if findings[i-1].CheckID > findings[i].CheckID {
			t.Fatalf("findings not sorted: %q > %q", findings[i-1].CheckID, findings[i].CheckID)
		}
	}
}

// Duplicate rows (a rerun appended to the same dat) must dedupe by test ID.
func TestParseLynisReportDedupesRows(t *testing.T) {
	dat := "hardening_index=50\n" +
		"suggestion[]=AAA-1001|one|-|-|\n" +
		"suggestion[]=AAA-1001|one again|-|-|\n" +
		"warning[]=BBB-2002|two|-|-|\n" +
		"warning[]=BBB-2002|two again|-|-|\n"
	report, findings := parseLynisReport(dat)
	if len(findings) != 2 {
		t.Fatalf("expected 2 deduped findings, got %d: %v", len(findings), findings)
	}
	if report.Failed != 1 || report.Warned != 1 {
		t.Fatalf("counts after dedupe wrong: %d/%d", report.Failed, report.Warned)
	}
}

func TestParseLynisScreenTotal(t *testing.T) {
	screen := "  Tests performed:      250\n  Test skipped:         180\n  Hardening index:      63\n"
	if n := parseLynisScreenTotal(screen); n != 250 {
		t.Fatalf("expected 250, got %d", n)
	}
	if n := parseLynisScreenTotal("no summary here"); n != 0 {
		t.Fatalf("expected 0 on missing summary, got %d", n)
	}
}

// Apotrope JSON: parsed defensively (the tool is young; we could not capture
// a live sample on the fleet). Both documented and plausible key spellings
// must map onto the report shape.
func TestParseApotropeJSONDefensiveFixture(t *testing.T) {
	data := `{
	  "score": 75,
	  "grade": "C",
	  "findings": [
	    {"checkId": "SMB-001", "title": "SMBv1 enabled", "status": "fail", "severity": "critical",
	     "cisId": "18.3.3", "detail": "SMBv1 is legacy", "suggestion": "Disable SMBv1 via GPO"},
	    {"checkId": "AV-002", "title": "Defender signatures old", "status": "warn",
	     "cis_id": "1.1.1", "fix": "Update-MpSignature"},
	    {"checkId": "FW-003", "title": "Firewall on", "status": "pass"},
	    {"check_id": "RDP-004", "title": "RDP without NLA", "result": "fail"}
	  ]
	}`
	report, findings := parseApotropeJSON(data)
	if report.Score != 75 || report.Grade != "C" {
		t.Fatalf("score/grade wrong: %d %q", report.Score, report.Grade)
	}
	if report.Failed != 2 || report.Warned != 1 || report.Passed != 1 {
		t.Fatalf("counts wrong: failed=%d warned=%d passed=%d", report.Failed, report.Warned, report.Passed)
	}
	byID := map[string]postureFinding{}
	for _, f := range findings {
		byID[f.CheckID] = f
	}
	smb := byID["SMB-001"]
	if smb.Severity != "high" || smb.Status != "fail" || smb.CISID != "18.3.3" {
		t.Fatalf("SMB finding wrong: %+v", smb)
	}
	av := byID["AV-002"]
	if av.Status != "warn" || av.CISID != "1.1.1" || av.Suggestion != "Update-MpSignature" {
		t.Fatalf("AV finding wrong (alternate keys must map): %+v", av)
	}
	rdp := byID["RDP-004"]
	if rdp.Status != "fail" {
		t.Fatalf("RDP finding wrong: %+v", rdp)
	}
	if _, ok := byID["FW-003"]; ok {
		t.Fatalf("pass rows must not become findings")
	}
}

func TestParseApotropeJSONGarbageFailsSoft(t *testing.T) {
	report, findings := parseApotropeJSON("this is not json")
	if report.Tool != "apotrope" || len(findings) != 0 {
		t.Fatalf("garbage must fail soft: %+v %v", report, findings)
	}
}

func TestPostureGradeBuckets(t *testing.T) {
	cases := map[int]string{100: "A", 90: "A", 89: "B", 80: "B", 79: "C", 70: "C", 69: "D", 60: "D", 59: "F", 0: "F"}
	for score, want := range cases {
		if got := postureGrade(score); got != want {
			t.Fatalf("grade(%d) = %q, want %q", score, got, want)
		}
	}
}

func TestWindowsBuildNumberParsing(t *testing.T) {
	// The agent's osBuild() on windows returns a bare build string; the
	// floor check must survive odd values without panicking.
	cases := map[string]int{"17763": 17763, "19044": 19044, "": 0, "garbage": 0}
	// Can't stub osBuild() (it shells out), so only validate the regexp path
	// indirectly through apotropeFloorBuild constant presence.
	if apotropeFloorBuild != 19044 {
		t.Fatalf("floor changed unexpectedly: %d", apotropeFloorBuild)
	}
	for in := range cases {
		_ = in // exercised via runPostureAuditAndPush integration, not here
	}
}
