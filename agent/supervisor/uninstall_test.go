package main

import (
	"strings"
	"testing"
)

func TestUninstallAgentAllowed(t *testing.T) {
	if !allowList["uninstall_agent"] {
		t.Fatal("uninstall_agent must be in the agent allowList (dispatched via heartbeat like other signed commands)")
	}
}

func TestBuildUninstallScriptLinux(t *testing.T) {
	s := buildUninstallScript("linux", "/var/lib/vmr")
	for _, want := range []string{
		"systemctl stop vmr-agent.service",      // stop FIRST: no restart race
		"systemctl disable --now vmr-agent.service",
		"daemon-reload",
		"rm -rf '/var/lib/vmr'",                // wipe binary + identity
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("linux uninstall script missing %q:\n%s", want, s)
		}
	}
	// stop must precede disable/rm (restart race guard)
	if strings.Index(s, "systemctl stop") > strings.Index(s, "rm -rf") {
		t.Fatal("stop must come before rm -rf")
	}
}

func TestBuildUninstallScriptQuotesDataDir(t *testing.T) {
	s := buildUninstallScript("linux", "/var/lib/vmr'; touch /tmp/pwn")
	if strings.Contains(s, "rm -rf /var/lib/vmr'; touch /tmp/pwn") {
		t.Fatal("dataDir must be shell-quoted (injection)")
	}
	if !strings.Contains(s, "'\\''") {
		t.Fatalf("expected escaped quote in:\n%s", s)
	}
}

func TestShouldAdoptPubKey(t *testing.T) {
	if !shouldAdoptPubKey("", "abc123") {
		t.Fatal("must adopt advertised key when none configured (reinstall-kept-identity case)")
	}
	if shouldAdoptPubKey("existing", "abc123") {
		t.Fatal("must NEVER swap an established key via heartbeat (TOFU — key change requires re-enroll)")
	}
	if shouldAdoptPubKey("", "") {
		t.Fatal("nothing to adopt")
	}
}

func TestParseKEVFeed(t *testing.T) {
	body := []byte(`{"vulnerabilities":[{"cveID":"CVE-2024-3094"},{"cveID":"cve-2023-44487"},{"cveID":"not-a-cve"},{"cveID":""}]}`)
	set, err := parseKEVFeed(body)
	if err != nil {
		t.Fatal(err)
	}
	if !set["CVE-2024-3094"] || !set["CVE-2023-44487"] {
		t.Fatalf("expected normalized CVE IDs in set: %v", set)
	}
	if set["not-a-cve"] || set[""] {
		t.Fatal("non-CVE entries must be skipped")
	}
	if _, err := parseKEVFeed([]byte("not json")); err == nil {
		t.Fatal("malformed feed must error")
	}
}

func TestBuildUninstallScriptWindows(t *testing.T) {
	s := buildUninstallScript("windows", `C:\ProgramData\VMR`)
	for _, want := range []string{`sc stop "VMR Agent"`, `sc delete "VMR Agent"`, `rmdir /s /q`} {
		if !strings.Contains(s, want) {
			t.Fatalf("windows uninstall script missing %q:\n%s", want, s)
		}
	}
}
