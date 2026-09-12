package main

// Tests for built-in manager provisioning (v2): adaptive winget/choco
// selection per Windows build + on-demand package staging helpers.
// All tests are pure (no downloads, no installs, no network) so they run
// safely anywhere with `go test`, including the Go 1.20 win7 toolchain.

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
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

// --- R1 feedback loop: fresh manager facts in the task-result payload ---

func TestResultManagerFactsShape(t *testing.T) {
	// The task-result payload must carry fresh manager facts (all booleans,
	// known keys) so the server can reconcile Agent.managersJson without an
	// agent restart.
	facts := resultManagerFacts()
	if facts == nil {
		t.Fatal("resultManagerFacts returned nil")
	}
	mustHave := []string{"winget", "choco", "pip", "npm"}
	if runtime.GOOS != "windows" {
		mustHave = []string{"apt", "dpkg", "pip", "npm"}
	}
	for _, k := range mustHave {
		if _, ok := facts[k]; !ok {
			t.Fatalf("resultManagerFacts missing key %q (got %v)", k, facts)
		}
	}
}

func TestResultManagerFactsUseWellKnownFallback(t *testing.T) {
	// Well-known-location fallbacks (not just PATH) feed the result facts: a
	// manager installed after process start (PATH stale) still reports
	// present. Windows-only: other platforms probe PATH alone.
	if runtime.GOOS != "windows" {
		t.Skip("windows-only fallback check")
	}
	facts := resultManagerFacts()
	if facts["choco"] != (findChocoBin() != "") {
		t.Fatalf("choco fact %v disagrees with findChocoBin", facts["choco"])
	}
	if facts["winget"] != (findWingetBin() != "") {
		t.Fatalf("winget fact %v disagrees with findWingetBin", facts["winget"])
	}
}

// --- R2 choco-legacy: .NET-floor hosts must not get choco 2.x ---

func TestChocoKindForHost(t *testing.T) {
	// Live E2E: choco 2.x requires .NET 4.8; provisioning it onto a .NET 4.6
	// box (Win10 1507) chains into a failing NDP48 retry loop + ~11GB of
	// C:\ hex-dir churn. Legacy 1.4.7 runs on .NET 4.x.
	if got := chocoKindForHost(true, false); got != "choco-legacy" {
		t.Fatalf("legacy mirrored + no .NET 4.8 must pick choco-legacy, got %q", got)
	}
	if got := chocoKindForHost(true, true); got != "choco" {
		t.Fatalf("legacy mirrored + .NET 4.8 must stay on choco, got %q", got)
	}
	if got := chocoKindForHost(false, true); got != "choco" {
		t.Fatalf("no legacy + .NET 4.8 must stay on choco, got %q", got)
	}
	if got := chocoKindForHost(false, false); got != "" {
		t.Fatalf("no legacy + no .NET 4.8 must skip (doomed provision), got %q", got)
	}
}

func TestParseDotnetRelease(t *testing.T) {
	out := "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full\r\n    Release    REG_DWORD    0x80ff4\r\n"
	if got := parseDotnetRelease(out); got != 0x80ff4 {
		t.Fatalf("must parse hex DWORD, got %d", got)
	}
	if got := parseDotnetRelease(""); got != 0 {
		t.Fatalf("empty output must be 0, got %d", got)
	}
	if got := parseDotnetRelease("Release    REG_DWORD    0xZZZ"); got != 0 {
		t.Fatalf("garbage must be 0, got %d", got)
	}
	// Decimal form (some locales/tools) must also parse.
	if got := parseDotnetRelease("Release    REG_DWORD    528040"); got != 528040 {
		t.Fatalf("must parse decimal DWORD, got %d", got)
	}
}

// --- R4 bootstrap hardening: installers must not use shared TEMP ---

func TestInstallerTmpDirCreated(t *testing.T) {
	// Live E2E: the choco bootstrap's NDP48 extractor dumped ~11GB of hex
	// dirs into C:\ because the Services session TEMP resolved there.
	// Installers now get an agent-owned tmp dir under DataDir.
	base := t.TempDir()
	got, err := installerTmpDir(base)
	if err != nil {
		t.Fatalf("installerTmpDir failed: %v", err)
	}
	want := filepath.Join(base, "tmp")
	if got != want {
		t.Fatalf("must return <datadir>/tmp, got %q", got)
	}
	if st, err := os.Stat(got); err != nil || !st.IsDir() {
		t.Fatalf("tmp dir must exist: %v", err)
	}
	// Idempotent second call.
	if _, err := installerTmpDir(base); err != nil {
		t.Fatalf("second call must succeed: %v", err)
	}
}

func TestInstallerEnvPinsTemp(t *testing.T) {
	env := installerEnv(`C:\x\vmr\tmp`)
	var tmpVals, tempVals []string
	for _, e := range env {
		if strings.HasPrefix(e, "TMP=") {
			tmpVals = append(tmpVals, e[len("TMP="):])
		}
		if strings.HasPrefix(e, "TEMP=") {
			tempVals = append(tempVals, e[len("TEMP="):])
		}
	}
	if len(tmpVals) != 1 || tmpVals[0] != `C:\x\vmr\tmp` {
		t.Fatalf("exactly one TMP= pinned to tmp dir, got %v", tmpVals)
	}
	if len(tempVals) != 1 || tempVals[0] != `C:\x\vmr\tmp` {
		t.Fatalf("exactly one TEMP= pinned to tmp dir, got %v", tempVals)
	}
}

func TestIsChocoKind(t *testing.T) {
	if !isChocoKind("choco") || !isChocoKind("choco-legacy") {
		t.Fatal("both choco kinds must resolve to the choco binary identity")
	}
	if isChocoKind("winget") || isChocoKind("") || isChocoKind("apt") {
		t.Fatal("non-choco kinds must not resolve to choco")
	}
}

// --- provision-outcome streaks (heartbeat `provision` block) ---

func TestRecordProvisionOutcomeStreak(t *testing.T) {
	cfg := Config{DataDir: t.TempDir()}
	if got := readProvisionStreak(cfg); got.ConsecutiveFailures != 0 {
		t.Fatalf("fresh host must have empty streak, got %+v", got)
	}
	recordProvisionOutcome(cfg, "choco-legacy", false, "boom")
	recordProvisionOutcome(cfg, "choco-legacy", false, "boom again")
	st := readProvisionStreak(cfg)
	if st.Kind != "choco-legacy" || st.ConsecutiveFailures != 2 || st.LastError != "boom again" {
		t.Fatalf("streak must accumulate per kind, got %+v", st)
	}
	recordProvisionOutcome(cfg, "winget", false, "other")
	if st := readProvisionStreak(cfg); st.Kind != "winget" || st.ConsecutiveFailures != 1 {
		t.Fatalf("kind switch must restart the streak, got %+v", st)
	}
	recordProvisionOutcome(cfg, "winget", true, "")
	if st := readProvisionStreak(cfg); st.ConsecutiveFailures != 0 {
		t.Fatalf("success must reset the streak, got %+v", st)
	}
}

func TestStreakHeartbeatBlockShapes(t *testing.T) {
	if b := streakHeartbeatBlock(provisionStreak{}, false); b != nil {
		t.Fatalf("empty streak must report nothing, got %v", b)
	}
	fail := provisionStreak{Kind: "choco-legacy", ConsecutiveFailures: 3, LastError: "boom"}
	b := streakHeartbeatBlock(fail, false)
	if b == nil || b["kind"] != "choco-legacy" || b["ok"] != false {
		t.Fatalf("failing streak must report kind+ok:false, got %v", b)
	}
	if b := streakHeartbeatBlock(fail, true); b == nil || b["ok"] != true {
		// Ground truth wins: a present binary heals the streak even if the
		// recorded state is stale (e.g. operator installed manually while
		// the hourly ensure never ran).
		t.Fatalf("present binary must report success, got %v", b)
	}
}

func TestProvisionHeartbeatBlockEmpty(t *testing.T) {
	cfg := Config{DataDir: t.TempDir()}
	if b := provisionHeartbeatBlock(cfg); b != nil {
		t.Fatalf("host with no streak must omit the block, got %v", b)
	}
	recordProvisionOutcome(cfg, "choco", false, "x")
	if b := provisionHeartbeatBlock(cfg); b == nil || b["kind"] != "choco" {
		t.Fatalf("recorded failure must surface in the block, got %v", b)
	}
}
