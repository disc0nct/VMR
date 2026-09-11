package main

// Tests for built-in manager provisioning (v2): adaptive winget/choco
// selection per Windows build + on-demand package staging helpers.
// All tests are pure (no downloads, no installs, no network) so they run
// safely anywhere with `go test`, including the Go 1.20 win7 toolchain.

import (
	"net"
	"strings"
	"testing"
)

// --- adaptive manager selection ---

func TestSelectManagerForBuildOldPrefersChoco(t *testing.T) {
	// Win10 1507 (10240) / Win7 cannot run winget (needs 1809+) — even if a
	// winget binary were present, choco is the only viable manager.
	for _, build := range []int{7601, 10240, 17763} {
		if got := selectManagerForBuild(build, true, true); got != "choco" {
			t.Fatalf("build %d must select choco, got %q", build, got)
		}
		if got := selectManagerForBuild(build, false, true); got != "choco" {
			t.Fatalf("build %d with choco-only must select choco, got %q", build, got)
		}
		if got := selectManagerForBuild(build, true, false); got != "" {
			t.Fatalf("build %d with winget-only must select nothing (winget cannot run), got %q", build, got)
		}
	}
}

func TestSelectManagerForBuildModernPrefersWinget(t *testing.T) {
	// 21H2+ (19044): winget first, choco fallback, "" when neither.
	if got := selectManagerForBuild(19044, true, true); got != "winget" {
		t.Fatalf("modern build with both must select winget, got %q", got)
	}
	if got := selectManagerForBuild(22631, false, true); got != "choco" {
		t.Fatalf("modern build with choco-only must select choco, got %q", got)
	}
	if got := selectManagerForBuild(22631, false, false); got != "" {
		t.Fatalf("modern build with neither must select nothing, got %q", got)
	}
}

func TestSelectManagerForBuildUnknownBuildFallsBack(t *testing.T) {
	// build 0/negative = unknown: behave like modern (winget first) rather
	// than stranding the host.
	if got := selectManagerForBuild(0, true, false); got != "winget" {
		t.Fatalf("unknown build with winget must select winget, got %q", got)
	}
	if got := selectManagerForBuild(-1, false, true); got != "choco" {
		t.Fatalf("unknown build with choco must select choco, got %q", got)
	}
}

// --- provisioned-state tracking ---

func TestManagersProvisionedPath(t *testing.T) {
	p := managersProvisionedPath(Config{DataDir: "/tmp/vmr-test"})
	if !strings.HasSuffix(p, "provisioned.json") || !strings.Contains(p, "managers") {
		t.Fatalf("provisioned path must live under managers/, got %q", p)
	}
}

func TestManagersRetryDue(t *testing.T) {
	cfg := Config{DataDir: t.TempDir()}
	if !managersRetryDue(cfg) {
		t.Fatal("fresh host with no attempt must be due")
	}
	recordManagersAttempt(cfg)
	if managersRetryDue(cfg) {
		t.Fatal("host attempted just now must not be due again")
	}
}

// --- outbound IP discovery (device IP regression) ---

func TestOutboundIPShape(t *testing.T) {
	// No network assertion (sandbox may be offline): the helper must never
	// panic and must return "" or a bare parseable IP literal (no port,
	// no CIDR, no hostname).
	ip := outboundIP()
	if ip == "" {
		return
	}
	if parsed := net.ParseIP(ip); parsed == nil {
		t.Fatalf("outboundIP %q is not a bare parseable IP literal", ip)
	}
}

// --- mirrored-MSI install validation ---

func TestInstallMsiFromURLRequiresSha(t *testing.T) {
	// No sha256 = refuse BEFORE any download/exec (same fail-closed rule as
	// the msu download path: the agent never fetches unsigned bytes).
	if _, code := installMsiFromURL("http://vmr:3001/api/v1/agent/packages/7zip", map[string]interface{}{}); code == 0 {
		t.Fatal("msiUrl without msiSha256 must fail without executing")
	}
}

func TestInstallMsiFromURLRejectsUnsafeScheme(t *testing.T) {
	for _, u := range []string{"file:///C:/x.msi", "ftp://h/x.msi", "javascript:alert(1)", ""} {
		if _, code := installMsiFromURL(u, map[string]interface{}{"msiSha256": strings.Repeat("a", 64)}); code == 0 {
			t.Fatalf("unsafe msiUrl %q must fail", u)
		}
	}
}

func TestInstallMsiFromURLRejectsBadSha(t *testing.T) {
	if _, code := installMsiFromURL("http://vmr:3001/api/v1/agent/packages/7zip", map[string]interface{}{"msiSha256": "not-hex"}); code == 0 {
		t.Fatal("malformed msiSha256 must fail")
	}
}

func TestValidateStageAppID(t *testing.T) {
	for _, ok := range []string{"7zip", "google.chrome", "firefox-120", "vlc_3"} {
		if err := validateStageAppID(ok); err != nil {
			t.Fatalf("clean app id %q must pass, got %v", ok, err)
		}
	}
	for _, bad := range []string{"", "../evil", "a/b", "x; rm", "UPPER", strings.Repeat("a", 65)} {
		if err := validateStageAppID(bad); err == nil {
			t.Fatalf("app id %q must be rejected", bad)
		}
	}
}

func TestStageFileName(t *testing.T) {
	if got := stageFileName("7zip", "22.01", ".msi"); got != "7zip-22.01.msi" {
		t.Fatalf("must join app-version+ext, got %q", got)
	}
	if got := stageFileName("chrome", "120.0", ".exe"); got != "chrome-120.0.exe" {
		t.Fatalf("must preserve ext, got %q", got)
	}
}
