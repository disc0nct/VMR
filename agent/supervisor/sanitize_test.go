package main

// Tests for the shell-metacharacter injection guard (safeShellToken) and its
// enforcement in execWindows (agent-side defense-in-depth: the agent runs as
// SYSTEM/root, so it must refuse metacharacters even against legacy servers
// that lack server-side validation).

import (
	"strings"
	"testing"
)

func TestSafeShellToken(t *testing.T) {
	clean := []string{
		"KB4012212",
		"kb4012212",
		"Google Chrome",
		"openssl",
		"Microsoft.WindowsCalculator_8wekyb3d8bbwe",
		"dotnet-runtime-6.0",
		"libssl-dev+deb11u1",
		"a b_c-d.e+f 1.2.3",
	}
	for _, s := range clean {
		if err := safeShellToken(s); err != nil {
			t.Errorf("safeShellToken(%q) = %v, want nil", s, err)
		}
	}

	malicious := []string{
		"",
		"x'; iex",
		"x`; rm -rf /",
		"$(whoami)",
		"${PATH}",
		"pkg\nmalware",
		"pkg\ttab",
		"a|b",
		"a&b",
		"a>b",
		"a<b",
		"pkg\"quoted",
		"back\\slash",
		"semi;colon",
		"pct%path%",
		"excl!mark",
		"hash#tag",
		"dollar$sign",
		"paren(thesis)",
		"bracke[t]",
		"brac{e}",
		"star*",
		"quest?ion",
		"colon:thing",
		"slash/es",
		"at@sign",
		"equal=sign",
		"caret^x",
		"tilde~x",
		"test\x00nul",
	}
	for _, s := range malicious {
		if err := safeShellToken(s); err == nil {
			t.Errorf("safeShellToken(%q) = nil, want error", s)
		}
	}
}

// Integration-style: execWindows must fail fast with exit 1 and "unsafe" in
// stdout for a metacharacter-laden kb, WITHOUT invoking wusa/powershell. The
// dataDir is a t.TempDir(); with an unsafe kb the function returns before any
// command runs, so this is safe to execute on any host.
func TestExecWindowsPatchInstallRejectsUnsafeKb(t *testing.T) {
	out, code := execWindows(t.TempDir(), "patch_install", "", "KB4012212'; iex", "", "", "", "", "", "", "", "", "", map[string]interface{}{})
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(out, "unsafe") {
		t.Fatalf("stdout %q must mention unsafe", out)
	}
}

// Same guard on the winget path: a malicious pkg/name must be refused.
func TestExecWindowsPkgUpdateRejectsUnsafeName(t *testing.T) {
	out, code := execWindows(t.TempDir(), "pkg_update", "x'; iex", "", "", "", "", "", "", "", "", "", "", map[string]interface{}{})
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(out, "unsafe") {
		t.Fatalf("stdout %q must mention unsafe", out)
	}
}

// Clean KB must proceed past the guard (reaches the legacy wusa fallback, not
// the sanitizer). On non-Windows test hosts wusa is absent, so runCmd returns
// a start error with exit 1 — either way the stdout must NOT mention unsafe,
// which proves the sanitizer did not reject the clean token.
func TestExecWindowsPatchInstallAllowsCleanKb(t *testing.T) {
	out, _ := execWindows(t.TempDir(), "patch_install", "", "KB4012212", "", "", "", "", "", "", "", "", "", map[string]interface{}{})
	if strings.Contains(out, "unsafe") {
		t.Fatalf("clean kb must pass the sanitizer, got: %q", out)
	}
}
