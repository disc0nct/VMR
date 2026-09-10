
package main

import "testing"

func TestNormalizeSoftwareRowAddsArch(t *testing.T) {	clean := map[string]string{"name": "openssl", "version": "3.0.2", "vendor": "deb"}
	out := normalizeSoftwareRow(clean)
	if out["arch"] == "" {
		t.Fatalf("arch must be enriched, got %v", out)
	}
	pinned := map[string]string{"name": "curl", "version": "8.0", "arch": "i386"}
	out = normalizeSoftwareRow(pinned)
	if out["arch"] != "i386" {
		t.Fatalf("explicit arch must win, got %v", out)
	}
	if normalizeSoftwareRow(nil) != nil {
		t.Fatalf("nil must stay nil")
	}
}

func TestToolMissingInOutput(t *testing.T) {
	for _, s := range []string{
		"winget: command not found",
		"'winget' is not recognized as an internal or external command",
		"choco   command-not-found",
	} {
		if !toolMissingInOutput(s) {
			t.Fatalf("must detect tool-missing in %q", s)
		}
	}
	for _, s := range []string{
		"Installed KB5034441, reboot_required=true",
		"error: command failed with exit 1",
	} {
		if toolMissingInOutput(s) {
			t.Fatalf("must NOT flag ordinary output %q", s)
		}
	}
}

func TestManagerCapabilitiesShape(t *testing.T) {
	caps := managerCapabilities()
	if len(caps) == 0 {
		t.Fatalf("must report at least one manager key")
	}
	for k := range caps {
		if k == "" {
			t.Fatalf("empty manager key in %v", caps)
		}
	}
}
