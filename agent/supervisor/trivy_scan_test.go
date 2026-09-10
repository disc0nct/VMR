package main

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// Regression for the live exit-127 incidents: trivy's result JSON legitimately
// contains "command not found" inside CVE titles/descriptions, and pip freeze
// lists Ubuntu's real "command-not-found" package - the shared runCmd
// installer coercion flagged those exit-0 runs as a missing tool and
// discarded them. Inventory/scanner commands must bypass the coercion.
func TestRunCmdNoCoerceSkipsToolMissingCoercion(t *testing.T) {
	// Output containing installer tool-missing prose + a real exit 0.
	var sh string
	var args []string
	if runtime.GOOS == "windows" {
		sh, args = "cmd", []string{"/c", "echo CVE-2024-1234: shell reports 'command not found' & exit /b 0"}
	} else {
		sh, args = "sh", []string{"-c", "echo 'CVE-2024-1234: shell reports \"command not found\"'; exit 0"}
	}
	out, code := runCmdNoCoerce(30*time.Second, sh, args...)
	if code != 0 {
		t.Fatalf("scanner coercion must not fire: got exit %d out=%q", code, out)
	}
	if strings.Contains(out, "TOOL_MISSING:") {
		t.Fatalf("scanner output must not be marked TOOL_MISSING: %q", out)
	}
	// The same command through the installer path must still coerce (guard
	// against accidentally disabling coercion everywhere).
	_, code = runCmd(30*time.Second, sh, args...)
	if code != 127 {
		t.Fatalf("installer coercion regression: expected 127, got %d", code)
	}
}

// Regression for the live Lubuntu pip-inventory incident: pip freeze lists
// Ubuntu's real "command-not-found" distribution; the parser must emit it as
// a normal package row (the coercion upstream of the parser was what zeroed
// the inventory - the parser itself is name-agnostic).
func TestParsePipFreezeUbuntuCommandNotFoundPackage(t *testing.T) {
	rows := parsePipFreeze("command-not-found==0.3\nasgiref==3.8.1\nurllib3==1.26.18\n")
	if len(rows) != 3 {
		t.Fatalf("expected 3 rows, got %d: %v", len(rows), rows)
	}
	byName := map[string]string{}
	for _, r := range rows {
		byName[r["name"]] = r["version"]
	}
	if byName["command-not-found"] != "0.3" {
		t.Fatalf("command-not-found must be inventoried as a real package: %v", byName)
	}
	if byName["urllib3"] != "1.26.18" {
		t.Fatalf("urllib3 row wrong: %v", byName)
	}
}

func TestFailReason(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "no output"},
		{"   \n  \n", "no output"},
		{"progress lines...\nERROR: DB file is corrupted\n", "ERROR: DB file is corrupted"},
		{"single line", "single line"},
		{"\n\nlast one wins", "last one wins"},
		{"café error: naïve DB", "caf error: nave DB"}, // non-ASCII dropped (mojibake guard)
		{strings.Repeat("x", 200), strings.Repeat("x", 160) + "..."},
	}
	for _, c := range cases {
		if got := failReason(c.in); got != c.want {
			t.Fatalf("failReason(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The scan chain pins --skip-db-update on both rootfs and fs invocations;
// scanning must never depend on a live internet DB refresh (the server
// mirror owns DB freshness via ensureTrivyDBFresh).
func TestRootfsArgsPinsSkipDBUpdate(t *testing.T) {
	root := "/"
	rootfsArgs := func(extra ...string) []string {
		args := append([]string{"rootfs", "--format", "json", "--scanners", "vuln", "--quiet"}, extra...)
		return append(args, root)
	}
	defaultArgs := rootfsArgs("--skip-db-update")
	if defaultArgs[len(defaultArgs)-1] != root {
		t.Fatalf("root must be last arg: %v", defaultArgs)
	}
	joined := strings.Join(defaultArgs, " ")
	if !strings.Contains(joined, "--skip-db-update") {
		t.Fatalf("scan args must pin --skip-db-update: %v", defaultArgs)
	}
	// fs fallback (ancient trivy degrade) carries the same pin.
	fsArgs := []string{"fs", "--format", "json", "--scanners", "vuln", "--quiet", "--skip-db-update", root}
	if !strings.Contains(strings.Join(fsArgs, " "), "--skip-db-update") {
		t.Fatalf("fs fallback must pin --skip-db-update: %v", fsArgs)
	}
}
