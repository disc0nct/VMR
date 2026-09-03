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

func TestBuildUninstallScriptWindows(t *testing.T) {
	s := buildUninstallScript("windows", `C:\ProgramData\VMR`)
	for _, want := range []string{`sc stop "VMR Agent"`, `sc delete "VMR Agent"`, `rmdir /s /q`} {
		if !strings.Contains(s, want) {
			t.Fatalf("windows uninstall script missing %q:\n%s", want, s)
		}
	}
}
