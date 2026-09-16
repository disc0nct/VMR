package main

import (
	"encoding/json"
	"testing"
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
