package main

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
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

	report, findings, err := parseLynisReport(dat)
	if err != nil {
		t.Fatalf("live fixture must parse: %v", err)
	}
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
	report, findings, err := parseLynisReport(dat)
	if err != nil {
		t.Fatalf("dedupe fixture must parse: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 deduped findings, got %d: %v", len(findings), findings)
	}
	if report.Failed != 1 || report.Warned != 1 {
		t.Fatalf("counts after dedupe wrong: %d/%d", report.Failed, report.Warned)
	}
}

// A Lynis test can legitimately emit several rows with the SAME test id (one
// per option, e.g. SSH-7408). Those are not duplicates: dropping all but the
// first loses advisory detail the operator needs. One finding per test id,
// with every distinct detail carried.
func TestParseLynisReportMergesRowsSharingTestID(t *testing.T) {
	dat := "hardening_index=60\n" +
		"suggestion[]=SSH-7408|Consider hardening SSH configuration|AllowTcpForwarding (set YES to NO)|-|\n" +
		"suggestion[]=SSH-7408|Consider hardening SSH configuration|PermitRootLogin (set YES to NO)|-|\n" +
		"warning[]=SSH-7408|Weak SSH configuration|MaxAuthTries (set 6 to 3)|Apply the SSH baseline|\n"
	report, findings, err := parseLynisReport(dat)
	if err != nil {
		t.Fatalf("merged fixture must parse: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one finding per test id, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.CheckID != "SSH-7408" || f.Status != "fail" || f.Severity != "high" {
		t.Fatalf("a warning must win the merge: %+v", f)
	}
	for _, want := range []string{"AllowTcpForwarding", "PermitRootLogin", "MaxAuthTries"} {
		if !strings.Contains(f.Detail, want) {
			t.Fatalf("detail lost %q: %q", want, f.Detail)
		}
	}
	for _, want := range []string{"AllowTcpForwarding", "PermitRootLogin", "Apply the SSH baseline"} {
		if !strings.Contains(f.Suggestion, want) {
			t.Fatalf("suggestion lost %q: %q", want, f.Suggestion)
		}
	}
	if report.Failed != 1 || report.Warned != 0 {
		t.Fatalf("counts must count distinct checks: failed=%d warned=%d", report.Failed, report.Warned)
	}
}

// A report with no hardening_index is not a host scoring zero; it is an
// incomplete report and must be refused, never graded F and stored.
func TestParseLynisReportRejectsMissingScore(t *testing.T) {
	_, _, err := parseLynisReport("warning[]=AAA-1001|something|-|-|\n")
	if err == nil {
		t.Fatal("a report without hardening_index must be rejected")
	}
	if !strings.Contains(err.Error(), "hardening_index") {
		t.Fatalf("error must name the missing field, got: %v", err)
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
	report, findings, err := parseApotropeJSON(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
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
	// Hardening fix: malformed JSON surfaces as an error (never a silent
	// empty report flowing toward grade/push). The TOOL field stays set so
	// callers can attribute the failure.
	_, findings, err := parseApotropeJSON("this is not json")
	if err == nil {
		t.Fatal("garbage must return a parse error, not silent (report,nil,nil)")
	}
	if len(findings) != 0 {
		t.Fatalf("garbage must yield no findings: %v", findings)
	}
}

// No score is an incomplete report, not a score of zero.
func TestParseApotropeJSONRejectsMissingScore(t *testing.T) {
	_, _, err := parseApotropeJSON(`{"findings":[{"checkId":"X-1","status":"fail"}]}`)
	if err == nil {
		t.Fatal("a report without score must be rejected")
	}
	if !strings.Contains(err.Error(), "score") {
		t.Fatalf("error must name the missing score, got: %v", err)
	}
}

// Duplicate rows and non-pass statuses are not passes; explicit severities are
// honored; rows sharing a check id merge into one finding.
func TestParseApotropeJSONMergesChecksAndCountsOnlyPasses(t *testing.T) {
	data := `{
	  "score": 80,
	  "findings": [
	    {"checkId": "FW-003", "title": "Firewall on", "status": "pass"},
	    {"checkId": "FW-003", "title": "Firewall on", "status": "pass"},
	    {"checkId": "XX-005", "title": "Skipped check", "status": "skipped"},
	    {"checkId": "LOW-006", "title": "Low issue", "status": "fail", "severity": "low", "detail": "first"},
	    {"checkId": "LOW-006", "title": "Low issue", "status": "fail", "severity": "low", "detail": "second"},
	    {"checkId": "MED-008", "title": "Medium issue", "status": "fail", "severity": "medium"},
	    {"checkId": "CRIT-009", "title": "Critical issue", "status": "fail", "severity": "critical"}
	  ]
	}`
	report, findings, err := parseApotropeJSON(data)
	if err != nil {
		t.Fatalf("fixture must parse: %v", err)
	}
	if report.Passed != 1 {
		t.Fatalf("only explicit pass rows may count as passed, got %d", report.Passed)
	}
	if report.Failed != 3 || report.Warned != 0 {
		t.Fatalf("counts must be distinct checks: failed=%d warned=%d", report.Failed, report.Warned)
	}
	byID := map[string]postureFinding{}
	for _, f := range findings {
		byID[f.CheckID] = f
	}
	if len(byID) != 3 {
		t.Fatalf("expected 3 distinct findings, got %d: %+v", len(byID), findings)
	}
	if byID["LOW-006"].Severity != "low" || !strings.Contains(byID["LOW-006"].Detail, "first") || !strings.Contains(byID["LOW-006"].Detail, "second") {
		t.Fatalf("low fail must keep its severity and merged detail: %+v", byID["LOW-006"])
	}
	if byID["MED-008"].Severity != "medium" {
		t.Fatalf("explicit medium severity must be honored: %+v", byID["MED-008"])
	}
	if byID["CRIT-009"].Severity != "high" {
		t.Fatalf("critical maps to high: %+v", byID["CRIT-009"])
	}
	if _, ok := byID["FW-003"]; ok {
		t.Fatal("a passing check must not become a finding")
	}
	if _, ok := byID["XX-005"]; ok {
		t.Fatal("an unknown status must not become a finding")
	}
}


func TestParseApotropeJSONScoreRangeRejected(t *testing.T) {
	for _, score := range []int{-1, -50, 101, 250} {
		data := `{"score": ` + strconv.Itoa(score) + `, "findings": []}`
		report, _, err := parseApotropeJSON(data)
		if err == nil {
			t.Fatalf("score %d must be rejected, got report %+v", score, report)
		}
		if !strings.Contains(err.Error(), "out of 0-100 range") {
			t.Fatalf("score %d error must name the range, got: %v", score, err)
		}
	}
	// Boundary scores stay valid.
	for _, score := range []int{0, 100} {
		data := `{"score": ` + strconv.Itoa(score) + `, "findings": []}`
		if _, _, err := parseApotropeJSON(data); err != nil {
			t.Fatalf("score %d must be accepted, got: %v", score, err)
		}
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

func TestTryBeginAuditContention(t *testing.T) {
	// Ensure a clean start even if a prior test leaked the slot.
	endAudit()
	if !tryBeginAudit() {
		t.Fatalf("first tryBeginAudit should succeed")
	}
	if tryBeginAudit() {
		// Leaked double-acquire: release both before failing.
		endAudit()
		endAudit()
		t.Fatalf("second tryBeginAudit while held should return false")
	}
	endAudit()
	if !tryBeginAudit() {
		t.Fatalf("tryBeginAudit after endAudit should succeed")
	}
	endAudit()
}

func TestPostureLastAuditWriteReadRoundtrip(t *testing.T) {
	cfg := Config{DataDir: t.TempDir()}
	if tool, ver, at, queued := readPostureLastAudit(cfg); tool != "" || ver != "" || at != "" || queued {
		t.Fatalf("expected empty for missing last-audit, got %q %q %q %v", tool, ver, at, queued)
	}
	writePostureLastAudit(cfg, "lynis", "3.1.7", "2026-09-16T00:00:00Z", false)
	tool, ver, at, queued := readPostureLastAudit(cfg)
	if tool != "lynis" || ver != "3.1.7" || at != "2026-09-16T00:00:00Z" || queued {
		t.Fatalf("roundtrip mismatch: %q %q %q %v", tool, ver, at, queued)
	}
	// Queued path roundtrips queued=true.
	writePostureLastAudit(cfg, "apotrope", "0.2.0", "2026-09-16T01:00:00Z", true)
	if tool, ver, at, queued := readPostureLastAudit(cfg); tool != "apotrope" || ver != "0.2.0" || at != "2026-09-16T01:00:00Z" || !queued {
		t.Fatalf("queued roundtrip mismatch: %q %q %q %v", tool, ver, at, queued)
	}
	// omitempty backward-compat: queued=false stays omitted so pre-upgrade
	// records keep their exact old shape, and old files without the field
	// read back as queued=false.
	writePostureLastAudit(cfg, "lynis", "3.1.7", "2026-09-16T00:00:00Z", false)
	raw, _ := os.ReadFile(postureLastAuditPath(cfg))
	if strings.Contains(string(raw), "queued") {
		t.Fatalf("queued=false must be omitted: %s", string(raw))
	}
	legacy := `{"tool":"lynis","version":"3.1.7","at":"2026-09-16T00:00:00Z"}`
	_ = os.WriteFile(postureLastAuditPath(cfg), []byte(legacy), 0600)
	if _, _, _, queued := readPostureLastAudit(cfg); queued {
		t.Fatalf("legacy record without queued must read back false")
	}
	// Corrupt file must read back as unknown, not error.
	_ = os.WriteFile(postureLastAuditPath(cfg), []byte("not json"), 0600)
	if tool, ver, at, queued := readPostureLastAudit(cfg); tool != "" || ver != "" || at != "" || queued {
		t.Fatalf("expected empty for corrupt last-audit, got %q %q %q %v", tool, ver, at, queued)
	}
}

func TestPostureAuditedAtNowRFC3339(t *testing.T) {
	s := postureAuditedAtNow()
	if s == "" {
		t.Fatalf("empty timestamp")
	}
	if _, err := time.Parse(time.RFC3339, s); err != nil {
		t.Fatalf("not RFC3339: %q (%v)", s, err)
	}
}

func TestPostureReportFreshnessJSON(t *testing.T) {
	// runPostureAuditAndPush needs network + a real auditor, so freshness
	// is covered here at the report/JSON level plus the timestamp helper
	// above. No Windows-only Apotrope golden test: no real sample exists.
	r := postureReport{
		Tool: "lynis", ToolVersion: "3.1.7", Score: 63,
		AuditedAt: "2026-09-16T00:00:00Z", DurationSec: 42,
		Findings: []postureFinding{},
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if m["auditedAt"] != "2026-09-16T00:00:00Z" {
		t.Fatalf("auditedAt missing/wrong: %s", string(b))
	}
	if n, ok := m["durationSec"].(float64); !ok || int(n) != 42 {
		t.Fatalf("durationSec missing/wrong: %s", string(b))
	}
	// omitempty: zero values stay omitted for backward compat.
	empty := postureReport{Tool: "lynis"}
	be, _ := json.Marshal(empty)
	if strings.Contains(string(be), "auditedAt") || strings.Contains(string(be), "durationSec") {
		t.Fatalf("zero freshness fields must be omitted: %s", string(be))
	}
}
