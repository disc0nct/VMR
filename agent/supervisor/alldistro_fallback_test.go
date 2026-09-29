package main

// All-distro fallback review fixes: apk/arch offline kinds, pacman/apk
// executor legs, staged extensions, installedVersion pacman/apk parsing,
// pacman/apk inventory collectors, apk capability probe, pinned server
// bundle fetch (cfg threading), offline manager-facts, windows refusal text.
// All tests are pure (no exec of real managers; loopback httptest only for
// the sha-mismatch paths which return before any install exec) so they run
// anywhere with `go test`. Go 1.20-compatible.

import (
	"net/http"
	"path/filepath"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// --- B1: apk/arch validation accept ---

func TestAllDistroOfflineKindsAccept(t *testing.T) {
	for _, kind := range []string{"deb", "rpm", "apk", "arch"} {
		p := map[string]interface{}{
			"pkg": "nginx", "kind": kind,
			"sha256": strings.Repeat("a", 64),
			"url":    "https://vmr.example.com/api/v1/agent/packages/nginx.bin",
		}
		if _, got, _, _, _, err := validateOfflinePkgParams(p); err != nil || got != kind {
			t.Fatalf("kind %q must pass, got %v kind %q", kind, err, got)
		}
	}
	// Case-insensitive + trimmed, lowercased on return.
	p := map[string]interface{}{
		"pkg": "nginx", "kind": "  APK ",
		"sha256": strings.Repeat("a", 64),
		"url":    "https://vmr.example.com/x",
	}
	if _, got, _, _, _, err := validateOfflinePkgParams(p); err != nil || got != "apk" {
		t.Fatalf("kind APK must normalize to apk, got %v %q", err, got)
	}
	p["kind"] = "Arch"
	if _, got, _, _, _, err := validateOfflinePkgParams(p); err != nil || got != "arch" {
		t.Fatalf("kind Arch must normalize to arch, got %v %q", err, got)
	}
	// Old rejection still holds for unknown kinds.
	bad := map[string]interface{}{"pkg": "nginx", "kind": "msi", "sha256": strings.Repeat("a", 64), "url": "https://x/y"}
	if _, _, _, _, _, err := validateOfflinePkgParams(bad); err == nil {
		t.Fatal("kind msi must still be rejected")
	}
	if _, _, _, _, _, err := validateOfflinePkgParams(map[string]interface{}{"pkg": "nginx", "kind": "", "sha256": strings.Repeat("a", 64), "url": "https://x/y"}); err == nil {
		t.Fatal("empty kind must be rejected")
	}
}

// --- B1: staged extensions ---

// The staged name still carries the kind's extension and the digest prefix, so
// a staging path in a log identifies its artifact - but it is now built INSIDE
// a caller-supplied private directory, and an empty directory is REFUSED rather
// than falling back to the shared temp dir. The old signature derived the path
// from os.TempDir(), which is the AG-011 defect this ledger row closes.
func TestAllDistroOfflineStagedPath(t *testing.T) {
	sha := strings.Repeat("e", 64)
	dir := filepath.Join(t.TempDir(), "vmr-priv-fixed")
	p := func(kind string) string {
		got, err := offlineStagedPath(dir, sha, kind)
		if err != nil {
			t.Fatalf("offlineStagedPath(%q): %v", kind, err)
		}
		return got
	}
	if v := p("apk"); !strings.HasSuffix(v, ".apk") || !strings.Contains(v, sha[:16]) {
		t.Fatalf("apk staged path wrong: %q", v)
	}
	if v := p("arch"); !strings.HasSuffix(v, ".pkg.tar.zst") || !strings.Contains(v, sha[:16]) {
		t.Fatalf("arch staged path wrong: %q", v)
	}
	// deb/rpm unchanged.
	if v := p("deb"); !strings.HasSuffix(v, ".deb") {
		t.Fatalf("deb staged path regressed: %q", v)
	}
	if v := p("rpm"); !strings.HasSuffix(v, ".rpm") {
		t.Fatalf("rpm staged path regressed: %q", v)
	}
	// Every kind lands INSIDE the private directory, not beside it.
	for _, kind := range []string{"apk", "arch", "deb", "rpm"} {
		if got := filepath.Dir(p(kind)); got != dir {
			t.Fatalf("kind %s staged outside the private dir: %q vs %q", kind, p(kind), dir)
		}
	}
	// No staging directory at all is a refusal, not a shared-temp fallback.
	if _, err := offlineStagedPath("", sha, "deb"); err == nil {
		t.Fatal("an empty staging directory must be refused, not replaced with os.TempDir()")
	}
}

// --- B1: pacman/apk executor command shape (pure helper, no shell-out) ---

func TestAllDistroOfflineInstallCmds(t *testing.T) {
	stagedArch := "/tmp/vmr-offline-abc123.pkg.tar.zst"
	if bin, args := offlineInstallCmd("arch", stagedArch); bin != "pacman" || strings.Join(args, " ") != "-U --noconfirm "+stagedArch {
		t.Fatalf("arch offline install must be pacman -U --noconfirm staged, got %q %v", bin, args)
	}
	stagedApk := "/tmp/vmr-offline-abc123.apk"
	if bin, args := offlineInstallCmd("apk", stagedApk); bin != "apk" || strings.Join(args, " ") != "add "+stagedApk {
		t.Fatalf("apk offline install must be apk add staged, got %q %v", bin, args)
	}
	if bin, args := offlineInstallCmd("deb", "/tmp/x.deb"); bin != "" || args != nil {
		t.Fatalf("deb must not route through the single-shot helper, got %q %v", bin, args)
	}
	if bin, args := offlineInstallCmd("rpm", "/tmp/x.rpm"); bin != "" || args != nil {
		t.Fatalf("rpm must not route through the single-shot helper, got %q %v", bin, args)
	}
	if bin, args := offlineInstallCmd("msi", "/tmp/x.msi"); bin != "" || args != nil {
		t.Fatalf("unknown kind must yield empty, got %q %v", bin, args)
	}
}

// --- sha-mismatch refusal still holds (returns before any install exec) ---

func TestAllDistroOfflineShaMismatchApkArch(t *testing.T) {
	for _, kind := range []string{"apk", "arch"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("fake-package-bytes"))
		}))
		params := map[string]interface{}{
			"pkg": "nginx", "kind": kind,
			"sha256": strings.Repeat("f", 64),
			"url":    srv.URL + "/nginx.bin",
		}
		out, code := handleOfflinePkgInstall(Config{ServerURL: srv.URL, DataDir: t.TempDir()}, params)
		srv.Close()
		if code == 0 {
			t.Fatalf("kind %s sha mismatch must fail, got %q", kind, out)
		}
		if !strings.Contains(out, "sha256 mismatch") {
			t.Fatalf("kind %s mismatch must be explicit, got %q", kind, out)
		}
	}
}

// --- B1/S2: installedVersion pacman/apk parsing (pure, no exec) ---

func TestAllDistroParsePacmanQVersion(t *testing.T) {
	out := "linux 6.8.1.arch1-1\nnginx 1.24.0-1\n"
	if got := parsePacmanQVersion("nginx", out); got != "1.24.0-1" {
		t.Fatalf("pacman version wrong, got %q", got)
	}
	if got := parsePacmanQVersion("missing", out); got != "" {
		t.Fatalf("absent pkg must yield empty, got %q", got)
	}
	if got := parsePacmanQVersion("", out); got != "" {
		t.Fatalf("empty pkg must yield empty, got %q", got)
	}
	if got := parsePacmanQVersion("nginx", "garbage-without-fields"); got != "" {
		t.Fatalf("unparseable output must yield empty, got %q", got)
	}
}

func TestAllDistroSplitApkNameVersion(t *testing.T) {
	cases := []struct{ in, name, ver string }{
		{"musl-1.2.5-r0", "musl", "1.2.5-r0"},
		{"busybox-1.36.1-r0", "busybox", "1.36.1-r0"},
		{"foo-bar-1.2.3-r0", "foo-bar", "1.2.3-r0"},
		{"libcrypto3-3.1.5-r0", "libcrypto3", "3.1.5-r0"},
	}
	for _, c := range cases {
		if n, v := splitApkNameVersion(c.in); n != c.name || v != c.ver {
			t.Fatalf("split %q = %q/%q, want %q/%q", c.in, n, v, c.name, c.ver)
		}
	}
	if n, v := splitApkNameVersion("noversion"); n != "" || v != "" {
		t.Fatalf("versionless token must yield empty, got %q/%q", n, v)
	}
}

func TestAllDistroParseApkInfoVVersion(t *testing.T) {
	out := "musl-1.2.5-r0\nbusybox-1.36.1-r0\n"
	if got := parseApkInfoVVersion("busybox", out); got != "1.36.1-r0" {
		t.Fatalf("apk version wrong, got %q", got)
	}
	if got := parseApkInfoVVersion("missing", out); got != "" {
		t.Fatalf("absent pkg must yield empty, got %q", got)
	}
	if got := parseApkInfoVVersion("musl", "musl\n"); got != "" {
		t.Fatalf("bare existence line carries no version, got %q", got)
	}
}

// --- S1: collectors pacman/apk row parsing (pure, no exec) ---

func TestAllDistroParsePacmanQ(t *testing.T) {
	rows := parsePacmanQ("linux 6.8.1.arch1-1\nnginx 1.24.0-1\n\nbrokenline\n")
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %v", rows)
	}
	if rows[1]["name"] != "nginx" || rows[1]["version"] != "1.24.0-1" || rows[1]["vendor"] != "arch" {
		t.Fatalf("pacman row shape wrong: %v", rows[1])
	}
	if got := parsePacmanQ(""); len(got) != 0 {
		t.Fatalf("empty input must yield no rows, got %v", got)
	}
}

func TestAllDistroParseApkInfoV(t *testing.T) {
	rows := parseApkInfoV("musl-1.2.5-r0\nbusybox-1.36.1-r0\n\nnotaversion\n")
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %v", rows)
	}
	if rows[0]["name"] != "musl" || rows[0]["version"] != "1.2.5-r0" || rows[0]["vendor"] != "apk" {
		t.Fatalf("apk row shape wrong: %v", rows[0])
	}
	if got := parseApkInfoV(""); len(got) != 0 {
		t.Fatalf("empty input must yield no rows, got %v", got)
	}
}

func TestAllDistroDpkgParsingUnchanged(t *testing.T) {
	data := "Package: nginx\nStatus: install ok installed\nVersion: 1.24.0-1\n\nPackage: old\nStatus: deinstall ok config-files\nVersion: 0.1\n\n"
	rows := parseDpkgStatus(data)
	if len(rows) != 1 || rows[0]["name"] != "nginx" || rows[0]["vendor"] != "debian" {
		t.Fatalf("dpkg parsing must be unchanged, got %v", rows)
	}
}

// --- B2: apk capability probe ---

func TestAllDistroManagerCapsIncludeApk(t *testing.T) {
	// THE ASSERTION IS NOW ON THE COMPILED VOCABULARY, not on collectors.go's text.
	//
	// This used to read the source of `managerCapabilities` and require the
	// literal `probe("apk", "apk")` in it, with a comment admitting it was
	// "source-level" because the behavioural check only runs on Linux. That is
	// the source-text trap this repository has already paid for once, and it is
	// how AG-027's own vocabulary guard ended up with a `[a-z_]` character class
	// that matched nothing. It also broke the moment the probe lists were moved
	// into a declared table (which is the row's whole fix): the row the apk
	// fallback was filed for had been closed by turning the list into DATA, and
	// the check reported the closure as a defect.
	//
	// The declaration is now the artifact, so it is the artifact that is checked -
	// on every platform, not only the one the suite happens to run on.
	for _, key := range []string{"apk", "pacman", "apt", "dpkg", "yum", "dnf", "rpm", "zypper"} {
		if _, ok := agentPublishedVocabulary(platformPosix)[key]; !ok {
			t.Fatalf("the agent's declared posix capability vocabulary has no %q key (declared: %v). "+
				"The apk/dpkg/apt fallback is the row's subject and a missing key is a host the "+
				"server's gate cannot drive.", key, sortedAgentVocabularyKeys(platformPosix))
		}
	}
	// A declared key that can never answer is indistinguishable from a host that
	// lacks the manager, which is the false positive AG-027 exists to remove.
	for _, d := range managerCapabilityVocabulary {
		if d.Key == "apk" && len(d.Probe) == 0 && d.Derived == nil {
			t.Fatalf("apk is declared but has neither a probe list nor a derived source, so it " +
				"can only ever report false")
		}
	}
	if runtime.GOOS == "windows" {
		// The remaining assertions below read the WINDOWS report, which has no apk.
		return
	}
	caps := managerCapabilities()
	if _, ok := caps["apk"]; !ok {
		t.Fatalf("managers must include apk flag, got %v", caps)
	}
	if _, ok := caps["pacman"]; !ok {
		t.Fatalf("managers must keep pacman flag, got %v", caps)
	}
}

// --- B6: cfg threading / server-vs-external URL routing (pure) ---

func TestAllDistroIsServerBundleURL(t *testing.T) {
	cfg := Config{ServerURL: "https://vmr.example.com:3001", ServerURLs: []string{"https://backup.example.com:3001/"}, DataDir: t.TempDir()}
	if !isServerBundleURL(cfg, "https://vmr.example.com:3001/api/v1/agent/packages/nginx.apk") {
		t.Fatal("primary server URL must route pinned")
	}
	if !isServerBundleURL(cfg, "https://backup.example.com:3001/api/v1/agent/packages/nginx.apk") {
		t.Fatal("failover server URL must route pinned")
	}
	if isServerBundleURL(cfg, "https://cdn.example.com/nginx.apk") {
		t.Fatal("genuinely-external URL must stay plain")
	}
	if !isServerBundleURL(Config{}, "http://127.0.0.1:1/x") {
		t.Fatal("empty config means server-owned by construction (pinned)")
	}
	if isServerBundleURL(cfg, "") {
		t.Fatal("empty URL must not route pinned")
	}
	// A1: prefix-confusion must not pass — a sibling domain sharing the
	// string prefix is a different origin.
	if isServerBundleURL(cfg, "https://vmr.example.com:3001.evil.com/api/v1/agent/packages/nginx.apk") {
		t.Fatal("prefix-sibling domain must not route pinned")
	}
	if isServerBundleURL(cfg, "https://vmr.example.com:3002/api/v1/agent/packages/nginx.apk") {
		t.Fatal("same host with a different port must not route pinned")
	}
	if isServerBundleURL(cfg, "http://vmr.example.com:3001/api/v1/agent/packages/nginx.apk") {
		t.Fatal("same host with a different scheme must not route pinned")
	}
	if !isServerBundleURL(cfg, "https://VMR.EXAMPLE.COM:3001/api/v1/agent/packages/nginx.apk") {
		t.Fatal("hostname comparison must be case-insensitive")
	}
}

func TestAllDistroExecLinuxCfgThreading(t *testing.T) {
	// Validation-only path: returns before any download/exec, proving the
	// cfg-threaded execLinux -> handleOfflinePkgInstall wiring compiles and
	// fails closed on bad params.
	if out, code := execLinux(Config{}, "offline_pkg_install", "", "", "", "", "", nil); code == 0 || !strings.Contains(out, "requires") {
		t.Fatalf("cfg-threaded execLinux offline nil params must fail, got %d %q", code, out)
	}
}

// --- NIT: windows refusal text ---

func TestAllDistroWindowsRefusalText(t *testing.T) {
	out, code := execWindows(t.TempDir(), "offline_pkg_install", "", "", "", "", "", "", "", "", "", "", "", nil)
	if code == 0 {
		t.Fatalf("windows offline must fail, got %q", out)
	}
	if !strings.Contains(out, "(linux only)") {
		t.Fatalf("refusal must say (linux only), got %q", out)
	}
	if strings.Contains(out, "deb/rpm") {
		t.Fatalf("refusal must not mention only deb/rpm now that apk/arch exist, got %q", out)
	}
}
