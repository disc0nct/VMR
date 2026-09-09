package main

// Tests for system_reboot / pip_update / npm_update pure helpers.
// All tests are pure (no exec of shutdown/pip/npm) so they run safely
// anywhere with `go test`.

import (
	"math"
	"strings"
	"testing"
)

// --- reboot delay parsing ---

func TestParseRebootDelayDefaults(t *testing.T) {
	if got, err := parseRebootDelay(nil); err != nil || got != 60 {
		t.Fatalf("nil params must default to 60, got %d err %v", got, err)
	}
	if got, err := parseRebootDelay(map[string]interface{}{}); err != nil || got != 60 {
		t.Fatalf("missing delaySeconds must default to 60, got %d err %v", got, err)
	}
}

func TestParseRebootDelayClamp(t *testing.T) {
	got, err := parseRebootDelay(map[string]interface{}{"delaySeconds": float64(5000)})
	if err != nil {
		t.Fatal(err)
	}
	if got != 3600 {
		t.Fatalf("delaySeconds 5000 must clamp to 3600, got %d", got)
	}
	got, err = parseRebootDelay(map[string]interface{}{"delaySeconds": 3600})
	if err != nil || got != 3600 {
		t.Fatalf("3600 must be accepted, got %d err %v", got, err)
	}
}

func TestParseRebootDelayRejects(t *testing.T) {
	bad := []map[string]interface{}{
		{"delaySeconds": float64(-1)},
		{"delaySeconds": float64(math.NaN())},
		{"delaySeconds": float64(math.Inf(1))},
		{"delaySeconds": float64(math.Inf(-1))},
		{"delaySeconds": "60"},
		{"delaySeconds": true},
	}
	for i, p := range bad {
		if _, err := parseRebootDelay(p); err == nil {
			t.Fatalf("case %d (%v) must be rejected", i, p)
		}
	}
}

func TestParseRebootDelayIntTypes(t *testing.T) {
	if got, err := parseRebootDelay(map[string]interface{}{"delaySeconds": 90}); err != nil || got != 90 {
		t.Fatalf("int 90 must parse, got %d err %v", got, err)
	}
	if got, err := parseRebootDelay(map[string]interface{}{"delaySeconds": int64(30)}); err != nil || got != 30 {
		t.Fatalf("int64 30 must parse, got %d err %v", got, err)
	}
}

// --- reboot minutes / windows clamp ---

func TestRebootMinutes(t *testing.T) {
	cases := map[int]int{
		0: 1, 1: 1, 30: 1, 59: 1, 60: 1, 61: 2, 90: 2, 120: 2, 121: 3, 3600: 60,
	}
	for in, want := range cases {
		if got := rebootMinutes(in); got != want {
			t.Fatalf("rebootMinutes(%d)=%d, want %d", in, got, want)
		}
	}
}

func TestClampWindowsReboot(t *testing.T) {
	if got := clampWindowsRebootDelay(700); got != 600 {
		t.Fatalf("700 must clamp to 600, got %d", got)
	}
	if got := clampWindowsRebootDelay(3600); got != 600 {
		t.Fatalf("3600 must clamp to 600 on windows, got %d", got)
	}
	if got := clampWindowsRebootDelay(60); got != 60 {
		t.Fatalf("60 must stay 60, got %d", got)
	}
}

// --- reboot message ---

func TestValidateRebootMessage(t *testing.T) {
	clean := []string{"", "hello world", "VMR pre-remediation reboot", "Rebooting for updates 1234"}
	for _, m := range clean {
		if err := validateRebootMessage(m); err != nil {
			t.Errorf("validateRebootMessage(%q) = %v, want nil", m, err)
		}
	}
	for _, bad := range []string{"a;b", "a&b", "a|b", "a$b", "a`b", `a\b`, `a"b`, "a'b", "a\nb", "a\rb"} {
		if err := validateRebootMessage(bad); err == nil {
			t.Errorf("validateRebootMessage(%q) = nil, want error", bad)
		}
	}
}

func TestTruncateRebootMessage(t *testing.T) {
	long := strings.Repeat("x", 150)
	if got := truncateRebootMessage(long, 100); len([]rune(got)) != 100 {
		t.Fatalf("must truncate to 100 runes, got %d", len([]rune(got)))
	}
	if got := truncateRebootMessage("short", 100); got != "short" {
		t.Fatalf("short message must pass through, got %q", got)
	}
}

func TestBuildRebootLinuxArgs(t *testing.T) {
	args := buildRebootLinuxArgs(30, "")
	if len(args) != 2 || args[0] != "-r" || args[1] != "+1" {
		t.Fatalf("delay<60 must use +1, got %v", args)
	}
	args = buildRebootLinuxArgs(90, "hello world")
	if len(args) != 3 || args[1] != "+2" || args[2] != "hello world" {
		t.Fatalf("90s must use +2 with message, got %v", args)
	}
}

func TestBuildRebootWindowsArgs(t *testing.T) {
	args := buildRebootWindowsArgs(5000, "hi")
	if args[0] != "/r" || args[1] != "/t" || args[2] != "600" {
		t.Fatalf("/t must clamp to 600, got %v", args)
	}
	long := strings.Repeat("y", 150)
	args = buildRebootWindowsArgs(60, long)
	if len(args) != 5 || args[3] != "/c" || len([]rune(args[4])) != 100 {
		t.Fatalf("message must truncate to 100 chars, got %v", args)
	}
	args = buildRebootWindowsArgs(60, "")
	if len(args) != 3 {
		t.Fatalf("empty message must omit /c, got %v", args)
	}
}

// Validation-only handle calls (return before any shutdown exec).

func TestHandleSystemRebootRejectsBadDelay(t *testing.T) {
	out, code := handleSystemReboot("linux", map[string]interface{}{"delaySeconds": float64(-5)})
	if code == 0 {
		t.Fatalf("negative delay must fail, got %q", out)
	}
}

func TestHandleSystemRebootRejectsBadMessage(t *testing.T) {
	out, code := handleSystemReboot("linux", map[string]interface{}{"message": "bad;rm"})
	if code != 1 {
		t.Fatalf("metachar message must fail, got %d %q", code, out)
	}
	if !strings.Contains(out, "unsafe") {
		t.Fatalf("must mention unsafe, got %q", out)
	}
}

// --- pip helpers ---

func TestPipTarget(t *testing.T) {
	if got := pipTarget("requests", ""); got != "requests" {
		t.Fatalf("empty version must not pin, got %q", got)
	}
	if got := pipTarget("requests", "latest"); got != "requests" {
		t.Fatalf("latest must not pin, got %q", got)
	}
	if got := pipTarget("requests", "LATEST"); got != "requests" {
		t.Fatalf("LATEST must not pin, got %q", got)
	}
	if got := pipTarget("requests", "2.31.0"); got != "requests==2.31.0" {
		t.Fatalf("pin must use ==, got %q", got)
	}
}

func TestBuildPipArgs(t *testing.T) {
	args := buildPipArgs("requests", "")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--upgrade") || !strings.Contains(joined, "requests") {
		t.Fatalf("unpinned must include --upgrade, got %v", args)
	}
	args = buildPipArgs("requests", "latest")
	if !strings.Contains(strings.Join(args, " "), "--upgrade") {
		t.Fatalf("latest must include --upgrade, got %v", args)
	}
	args = buildPipArgs("requests", "2.31.0")
	joined = strings.Join(args, " ")
	if strings.Contains(joined, "--upgrade") {
		t.Fatalf("pinned must not include --upgrade, got %v", args)
	}
	if !strings.Contains(joined, "requests==2.31.0") {
		t.Fatalf("pinned must use ==, got %v", args)
	}
	if !strings.Contains(joined, "--quiet") {
		t.Fatalf("must include --quiet, got %v", args)
	}
}

func TestPipInstallArgv(t *testing.T) {
	bin, argv := pipInstallArgv("python3", "requests", "")
	if bin != "python3" {
		t.Fatalf("bin must pass through, got %q", bin)
	}
	if len(argv) < 3 || argv[0] != "-m" || argv[1] != "pip" {
		t.Fatalf("python interp must use -m pip prefix, got %v", argv)
	}
	bin, argv = pipInstallArgv("pip3", "requests", "2.0")
	if bin != "pip3" {
		t.Fatalf("bin must pass through, got %q", bin)
	}
	if len(argv) == 0 || argv[0] == "-m" {
		t.Fatalf("pip3 interp must not use -m pip prefix, got %v", argv)
	}
	if !strings.Contains(strings.Join(argv, " "), "requests==2.0") {
		t.Fatalf("must carry pin, got %v", argv)
	}
}

func TestParsePipShow(t *testing.T) {
	out := "Name: requests\nVersion: 2.31.0\nSummary: x\n"
	n, v, ok := parsePipShow(out)
	if !ok || n != "requests" || v != "2.31.0" {
		t.Fatalf("must parse Name/Version, got %q %q %v", n, v, ok)
	}
	if _, _, ok := parsePipShow("Name: requests\nSummary: no version\n"); ok {
		t.Fatal("missing Version must not verify")
	}
	if _, _, ok := parsePipShow(""); ok {
		t.Fatal("empty output must not verify")
	}
}

func TestPipVerifyOK(t *testing.T) {
	out := "Name: requests\nVersion: 2.31.0\n"
	if !pipVerifyOK(out, 0, "requests") {
		t.Fatal("matching show with exit 0 must verify")
	}
	if pipVerifyOK(out, 1, "requests") {
		t.Fatal("non-zero exit must not verify")
	}
	if pipVerifyOK(out, 0, "other") {
		t.Fatal("name mismatch must not verify")
	}
	if pipVerifyOK("", 0, "requests") {
		t.Fatal("empty show must not verify (post-verify-failure path)")
	}
}

func TestValidatePkgStrict(t *testing.T) {
	if err := validatePkgStrict("pip_update", "requests"); err != nil {
		t.Fatalf("clean pkg must pass, got %v", err)
	}
	if err := validatePkgStrict("pip_update", "my pkg"); err == nil {
		t.Fatal("pkg with space must be rejected (strict, no spaces)")
	}
	if err := validatePkgStrict("pip_update", "x; rm"); err == nil {
		t.Fatal("metachar pkg must be rejected")
	}
	if err := validatePkgStrict("npm_update", ""); err == nil {
		t.Fatal("empty pkg must be rejected")
	}
}

// Handle validation paths (return before any pip/npm exec).

func TestHandlePipUpdateRequiresPkg(t *testing.T) {
	out, code := handlePipUpdate("", map[string]interface{}{})
	if code != 1 || !strings.Contains(out, "requires pkg") {
		t.Fatalf("missing pkg must fail with requires pkg, got %d %q", code, out)
	}
}

func TestHandlePipUpdateRejectsUnsafe(t *testing.T) {
	out, code := handlePipUpdate("x; rm", map[string]interface{}{})
	if code != 1 || !strings.Contains(out, "unsafe") {
		t.Fatalf("unsafe pkg must fail with unsafe, got %d %q", code, out)
	}
	out, code = handlePipUpdate("my pkg", map[string]interface{}{})
	if code != 1 || !strings.Contains(out, "unsafe") {
		t.Fatalf("spaced pkg must fail strict, got %d %q", code, out)
	}
}

// --- npm helpers ---

func TestNpmTarget(t *testing.T) {
	if got := npmTarget("typescript", ""); got != "typescript" {
		t.Fatalf("empty version must not pin, got %q", got)
	}
	if got := npmTarget("typescript", "latest"); got != "typescript" {
		t.Fatalf("latest must not pin, got %q", got)
	}
	if got := npmTarget("typescript", "5.4.0"); got != "typescript@5.4.0" {
		t.Fatalf("pin must use @, got %q", got)
	}
}

func TestBuildNpmArgs(t *testing.T) {
	args := buildNpmArgs("typescript", "")
	joined := strings.Join(args, " ")
	for _, want := range []string{"install", "-g", "--no-audit", "--no-fund", "typescript"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("npm args must contain %q, got %v", want, args)
		}
	}
	args = buildNpmArgs("typescript", "5.4.0")
	if !strings.Contains(strings.Join(args, " "), "typescript@5.4.0") {
		t.Fatalf("pinned must use @, got %v", args)
	}
}

func TestNpmVerifyOK(t *testing.T) {
	out := "/usr/lib\n`-- typescript@5.4.0\n"
	if !npmVerifyOK(out, 0, "typescript") {
		t.Fatal("matching ls with exit 0 must verify")
	}
	if npmVerifyOK(out, 1, "typescript") {
		t.Fatal("non-zero exit must not verify")
	}
	if npmVerifyOK("(empty)\n", 0, "typescript") {
		t.Fatal("missing pkg in ls output must not verify (post-verify-failure path)")
	}
}

func TestHandleNpmUpdateRequiresPkg(t *testing.T) {
	out, code := handleNpmUpdate("", map[string]interface{}{})
	if code != 1 || !strings.Contains(out, "requires pkg") {
		t.Fatalf("missing pkg must fail with requires pkg, got %d %q", code, out)
	}
}

func TestHandleNpmUpdateRejectsUnsafe(t *testing.T) {
	out, code := handleNpmUpdate("x|y", map[string]interface{}{})
	if code != 1 || !strings.Contains(out, "unsafe") {
		t.Fatalf("unsafe pkg must fail with unsafe, got %d %q", code, out)
	}
}

func TestAllowListNewActions(t *testing.T) {
	for _, a := range []string{"system_reboot", "pip_update", "npm_update", "snapshot_create"} {
		if !allowList[a] {
			t.Fatalf("allowList must contain %s", a)
		}
	}
}

func TestParseWhoDisplaysGraphical(t *testing.T) {
	out := parseWhoDisplays("user     :0           2026-09-09 03:40 (:0)\nroot     pts/0        2026-09-09 03:41 (192.168.1.22)\n")
	if len(out) != 1 || out[0][0] != "user" || out[0][1] != ":0" {
		t.Fatalf("expected one graphical session, got %#v", out)
	}
}

func TestParseWhoDisplaysEmpty(t *testing.T) {
	if out := parseWhoDisplays(""); len(out) != 0 {
		t.Fatalf("expected none, got %#v", out)
	}
	if out := parseWhoDisplays("root pts/0 2026-09-09 (ssh)\n"); len(out) != 0 {
		t.Fatalf("expected no graphical sessions, got %#v", out)
	}
}

func TestParseWhoDisplaysDedupes(t *testing.T) {
	out := parseWhoDisplays("user :0 2026-09-09 (:0)\nuser :0 2026-09-09 (:0)\nuser :1 2026-09-09 (:1)\n")
	if len(out) != 2 {
		t.Fatalf("expected 2 unique sessions, got %#v", out)
	}
}
func TestParseWhoDisplaysCommentField(t *testing.T) {
	// Lubuntu style: display lives in the trailing comment, not the line field
	out := parseWhoDisplays("user     tty1         2026-09-09 03:52 (:0)\nroot     pts/0        2026-09-09 03:41 (192.168.1.22)\n")
	if len(out) != 1 {
		t.Fatalf("expected 1 session (ssh has no display), got %#v", out)
	}
	if out[0][0] != "user" || out[0][1] != ":0" {
		t.Fatalf("expected user/:0 first, got %#v", out[0])
	}
}
func TestIsDisplayToken(t *testing.T) {
	cases := map[string]bool{
		":0": true, ":0.0": true, "host:0": true, "mybox:10.0": true,
		"03:41": false, "03:41:22": false, "192.168.1.22": false,
		"pts/0": false, "tty1": false, "": false, ":": false,
	}
	for in, want := range cases {
		if got := isDisplayToken(in); got != want {
			t.Errorf("isDisplayToken(%q) = %v, want %v", in, got, want)
		}
	}
}