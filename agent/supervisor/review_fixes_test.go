package main

// Task 4 (review remediation) regression tests: pinned mirror TLS, rollback
// injection gates, re-hashed self-update with backup/restore, PS quoting,
// heartbeat 4xx backoff + body cap, apt quoting, clock-skew detection.
// Pure/local only (loopback httptest at most); stdlib only; Go 1.20-safe.

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- 1. pinned mirror TLS: one constructor wrapping buildTransport(cfg) ---

func TestPinnedMirrorClientWiring(t *testing.T) {
	cfg := Config{ServerURL: "http://localhost:3001", DataDir: t.TempDir()}
	c := pinnedMirrorClient(cfg, 20*time.Second)
	if c.Timeout != 20*time.Second {
		t.Fatalf("pinned client must honor the timeout, got %v", c.Timeout)
	}
	frt, ok := c.Transport.(*fingerprintRoundTripper)
	if !ok {
		t.Fatalf("pinned client must wrap buildTransport(cfg), got %T", c.Transport)
	}
	base, ok := frt.base.(*http.Transport)
	if !ok {
		t.Fatalf("pinned transport base must be *http.Transport, got %T", frt.base)
	}
	if base.TLSClientConfig == nil || base.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatal("pinned transport must enforce TLS 1.2 minimum")
	}
}

func TestMirrorManifestGetsUsePinnedClient(t *testing.T) {
	// Every server-mirror manifest GET must route through pinnedMirrorClient
	// (source-level: the plain-client constructor must be gone from those
	// functions). Public CISA/GitHub fallbacks keep their own plain clients
	// with comments and are asserted separately below.
	for _, site := range []struct{ file, fn string }{
		{"managers.go", "fetchManagersManifest"},
		{"main.go", "fetchTrivyManifest"},
		{"posture.go", "ensurePostureFromServer"},
		{"packages.go", "ensurePackageFromServer"},
		{"main.go", "downloadFileHashedPinned"},
	} {
		body := funcBody(t, site.file, site.fn)
		if !strings.Contains(body, "pinnedMirrorClient(cfg") {
			t.Errorf("%s:%s must route its mirror GET through pinnedMirrorClient(cfg)", site.file, site.fn)
		}
		if strings.Contains(body, "&http.Client{") {
			t.Errorf("%s:%s must not construct a plain &http.Client{}", site.file, site.fn)
		}
	}
}

func TestPublicFallbackClientsStayPlainAndCommented(t *testing.T) {
	// Plain clients survive ONLY for public-internet fallbacks (CISA KEV feed,
	// GitHub releases, osquery.io) — each must carry a comment saying so, so a
	// future reader never "fixes" them onto the VMR pin (which fails closed on
	// public chains and leaks the device fingerprint header to third parties).
	for _, site := range []struct{ file, fn string }{
		{"main.go", "kevHTTPClient"},
		{"main.go", "httpDownloadFile"},
		{"main.go", "downloadFileHashed"},
	} {
		body := strings.ToLower(funcBody(t, site.file, site.fn))
		if !strings.Contains(body, "public") {
			t.Errorf("%s:%s plain client must carry a public-fallback comment", site.file, site.fn)
		}
	}
}

func TestManagersManifestRoundTripThroughPinnedClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"available":true}`)
	}))
	defer srv.Close()
	cfg := Config{ServerURL: srv.URL, DataDir: t.TempDir()}
	mf := fetchManagersManifest(cfg)
	if mf == nil || !mf.Available {
		t.Fatal("managers manifest must parse through the pinned client")
	}
}

func TestTrivyManifestRoundTripThroughPinnedClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"available":true,"version":"v1"}`)
	}))
	defer srv.Close()
	cfg := Config{ServerURL: srv.URL, DataDir: t.TempDir()}
	mf, err := fetchTrivyManifest(cfg)
	if err != nil || mf == nil || !mf.Available {
		t.Fatalf("trivy manifest must parse through the pinned client: %v", err)
	}
}

// funcBody extracts the source of the named func from file (same dir),
// including its leading doc-comment block (where the public-fallback and
// pinning-model notes live).
func funcBody(t *testing.T, file, fn string) string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	src := string(b)
	start := strings.Index(src, "func "+fn+"(")
	if start < 0 {
		t.Fatalf("func %s not found in %s", fn, file)
	}
	// Walk back over the contiguous preceding // comment lines (stops at a
	// blank line, code, or the top of file).
	cur := start
	for cur > 0 {
		// cur is the start of the current line; the previous line ends at cur-1.
		p := strings.LastIndex(src[:cur-1], "\n")
		var prevLine string
		if p < 0 {
			prevLine = src[:cur-1]
		} else {
			prevLine = src[p+1 : cur-1]
		}
		if !strings.HasPrefix(strings.TrimSpace(prevLine), "//") {
			break
		}
		if p < 0 {
			cur = 0
		} else {
			cur = p + 1
		}
	}
	start = cur
	rest := src[start:]
	// next top-level func starts at "\nfunc " after the target's own line
	ownLine := strings.Index(rest, "func "+fn+"(")
	after := rest[ownLine+len("func "+fn):]
	if i := strings.Index(after, "\nfunc "); i >= 0 {
		return rest[:ownLine+len("func "+fn)+i]
	}
	return rest
}

// --- 2. handleRollback injection gates ---

func TestRollbackRejectsInjection(t *testing.T) {
	if err := validateRollbackInputOK("1';rm -rf / #", "pkg');evil;#"); err == nil {
		t.Fatal("expected injection rejected")
	}
}

func validateRollbackInputOK(kb, pkg string) error {
	_, err := validateRollbackInput(kb, pkg)
	return err
}

func TestValidateRollbackInput(t *testing.T) {
	bad := []struct{ kb, pkg string }{
		{"1';rm -rf / #", ""},          // shell breakout via kb
		{"", "pkg');evil;#"},           // PS single-quote breakout via pkg
		{"$(whoami)", ""},              // PS subexpression via kb
		{"`id`", "x"},                  // backtick via kb
		{"1234;uninstall", "x"},        // command chaining via kb
		{"KB1234 | Format-Custom", ""}, // pipeline via kb
		{"", "a;rm -rf /"},             // chaining via pkg
		{"", "pkg\";evil;#"},           // double-quote breakout via pkg
		{"", ""},                       // neither: nothing to roll back
		{"KB", ""},                     // prefix with no digits
		{"latest", "nginx"},            // non-numeric kb word
	}
	for _, c := range bad {
		if _, err := validateRollbackInput(c.kb, c.pkg); err == nil {
			t.Errorf("validateRollbackInput(%q,%q) = nil, want rejection", c.kb, c.pkg)
		}
	}
	good := []struct{ kb, pkg, wantKB string }{
		{"4499164", "", "4499164"},
		{"KB4499164", "", "4499164"},
		{"kb:4499164", "", "4499164"},
		{"  kb4499164  ", "", "4499164"},
		{"", "nginx", ""},
		{"", "Google Chrome", ""},
		{"4499164", "nginx", "4499164"},
	}
	for _, c := range good {
		got, err := validateRollbackInput(c.kb, c.pkg)
		if err != nil {
			t.Errorf("validateRollbackInput(%q,%q) = %v, want accept", c.kb, c.pkg, err)
		} else if got != c.wantKB {
			t.Errorf("validateRollbackInput(%q,%q) kb = %q, want %q", c.kb, c.pkg, got, c.wantKB)
		}
	}
}

// --- 3. self-update: re-hash before swap, versioned backup, restore, plausibility ---

func TestStagedUpdateRehashDetectsTamper(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "vmr-agent.update")
	// Plausible-size staged binary (verifyStagedUpdate also checks size+magic).
	payload := make([]byte, minAgentBinaryBytes+16)
	if runtime.GOOS == "windows" {
		copy(payload, []byte("MZ"))
	} else {
		copy(payload, []byte{0x7f, 'E', 'L', 'F'})
	}
	copy(payload[16:], []byte("fake-agent-binary-bytes"))
	if err := os.WriteFile(staged, payload, 0600); err != nil {
		t.Fatal(err)
	}
	want, err := hashFileSHA256(staged)
	if err != nil || want == "" {
		t.Fatalf("hashFileSHA256 must hash the staged file: %v", err)
	}
	cfg := Config{DataDir: dir}
	if err := os.WriteFile(stagedUpdateExpectPath(cfg), []byte(want), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyStagedUpdate(cfg); err != nil {
		t.Fatalf("untampered staged file must verify: %v", err)
	}
	// Attacker flips a byte after the download-time check (TOCTOU).
	b, _ := os.ReadFile(staged)
	b[0] ^= 0xff
	if err := os.WriteFile(staged, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyStagedUpdate(cfg); err == nil {
		t.Fatal("tampered staged file must fail the pre-swap re-hash")
	}
}

func TestVerifyStagedUpdateFailsClosedWithoutExpectation(t *testing.T) {
	cfg := Config{DataDir: t.TempDir()}
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "vmr-agent.update"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyStagedUpdate(cfg); err == nil {
		t.Fatal("staged file with no recorded expectation must fail closed")
	}
}

func TestCheckBinaryPlausible(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small.bin")
	if err := os.WriteFile(small, []byte("MZ"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkBinaryPlausible(small); err == nil {
		t.Fatal("implausibly small binary must be rejected")
	}
	big := make([]byte, minAgentBinaryBytes+16)
	if runtime.GOOS == "windows" {
		copy(big, []byte("MZ"))
	} else {
		copy(big, []byte{0x7f, 'E', 'L', 'F'})
	}
	okPath := filepath.Join(dir, "ok.bin")
	if err := os.WriteFile(okPath, big, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkBinaryPlausible(okPath); err != nil {
		t.Fatalf("well-formed staged binary must pass: %v", err)
	}
	big[0], big[1] = 'X', 'X'
	badPath := filepath.Join(dir, "bad.bin")
	if err := os.WriteFile(badPath, big, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkBinaryPlausible(badPath); err == nil {
		t.Fatal("wrong magic must be rejected (arch/executability check)")
	}
}

func TestBackupAgentBinaryRotation(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "vmr-agent")
	if err := os.WriteFile(exe, []byte("binary-v1-contents"), 0755); err != nil {
		t.Fatal(err)
	}
	var first string
	for i := 0; i < 4; i++ {
		p, err := backupAgentBinary(exe, dir)
		if err != nil {
			t.Fatalf("backup must succeed: %v", err)
		}
		if i == 0 {
			first = p
		}
		time.Sleep(time.Millisecond) // distinct versioned names
	}
	baks, _ := filepath.Glob(filepath.Join(dir, "vmr-agent.bak-*"))
	if len(baks) != 2 {
		t.Fatalf("must keep exactly 2 versioned backups, have %d (%v)", len(baks), baks)
	}
	for _, b := range baks {
		if b == first {
			t.Fatal("oldest backup must be pruned")
		}
		got, _ := os.ReadFile(b)
		if string(got) != "binary-v1-contents" {
			t.Fatal("backup must preserve the running binary bytes")
		}
	}
}

// --- 4. self-swap PS quoting ---

func TestSelfSwapScriptEscapesQuotes(t *testing.T) {
	script := buildSelfSwapScript(`C:\vmr\o'brien\staged.bin`, `C:\vmr\app's\vmr-agent.exe`, `C:\vmr\c'fg.json`, 1234, strings.Repeat("a", 64), `C:\vmr\vmr-agent.bak-1`)
	for _, want := range []string{"o''brien", "app''s", "c''fg"} {
		if !strings.Contains(script, want) {
			t.Errorf("PS path must double single quotes, missing %q", want)
		}
	}
	if strings.Contains(script, "o'brien") || strings.Contains(script, "app's") {
		t.Fatal("raw single quotes must not survive into the PS script")
	}
	if !strings.Contains(script, "Get-FileHash") || !strings.Contains(script, strings.Repeat("a", 64)) {
		t.Fatal("swap script must re-verify the staged hash before moving")
	}
}

// --- 5. heartbeat: 4xx backoff + body cap ---

func TestHeartbeatBacksOffOn4xx(t *testing.T) {
	for _, s := range []int{200, 201, 204} {
		if heartbeatShouldBackoff(s) {
			t.Errorf("status %d must not back off", s)
		}
	}
	// 4xx backs off (the 404x3 re-enroll exit stays in noteDeviceStatus).
	for _, s := range []int{400, 401, 403, 404, 408, 422, 429} {
		if !heartbeatShouldBackoff(s) {
			t.Errorf("status %d must back off", s)
		}
	}
	for _, s := range []int{500, 502, 503} {
		if !heartbeatShouldBackoff(s) {
			t.Errorf("status %d must back off", s)
		}
	}
}

func TestHeartbeatBodyCapped(t *testing.T) {
	small := "hello"
	got, err := readHeartbeatBody(strings.NewReader(small))
	if err != nil || string(got) != small {
		t.Fatalf("small body must round-trip: %v %q", err, got)
	}
	big := strings.NewReader(strings.Repeat("x", heartbeatMaxBodyBytes+1024))
	got, err = readHeartbeatBody(big)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != heartbeatMaxBodyBytes {
		t.Fatalf("heartbeat body must cap at %d bytes, got %d", heartbeatMaxBodyBytes, len(got))
	}
}

// --- 6. apt pkg_update quoting ---

func TestAptPkgUpdateQuotesName(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "apt-get install --only-upgrade -y %s") {
		t.Fatal("apt pkg_update must keep the --only-upgrade shape")
	}
	// Track B moved the apt argv into linuxPkgUpdateCmd (param is pkg there,
	// name at the execLinux call site): assert the quoting contract, not the
	// variable name - the upgrade line must interpolate shQuote(...), never
	// the bare name.
	if !strings.Contains(s, "apt-get install --only-upgrade -y %s\", shQuote(") {
		t.Fatal("apt pkg_update must interpolate shQuote(...), never the bare name")
	}
}

// --- 7. clock skew ---

func TestCertTimeErrorDetection(t *testing.T) {
	for _, msg := range []string{
		"x509: certificate has expired or is not yet valid",
		"certificate has expired",
		"certificate is not valid yet: current time before valid",
		"Certificate Not Yet Valid",
		"x509: certificate has expired or is not yet valid: current time 2026-09-18",
	} {
		if !isCertTimeError(fmt.Errorf("%s", msg)) {
			t.Errorf("must flag skew-suspect x509 error: %q", msg)
		}
	}
	if isCertTimeError(fmt.Errorf("x509: certificate signed by unknown authority")) {
		t.Error("unknown-authority is not a time error")
	}
	if isCertTimeError(fmt.Errorf("connection refused")) {
		t.Error("transport errors are not time errors")
	}
	if isCertTimeError(nil) {
		t.Error("nil error is not a time error")
	}
}

func TestCacheFreshnessFlagsFutureMtime(t *testing.T) {
	now := time.Now()
	if fresh, skewed := cacheFresh(now.Add(-time.Hour), now, 24*time.Hour); !fresh || skewed {
		t.Fatal("hour-old cache must be fresh without skew")
	}
	if fresh, skewed := cacheFresh(now.Add(-25*time.Hour), now, 24*time.Hour); fresh || skewed {
		t.Fatal("day-old cache must be stale without skew")
	}
	// Future mtime = suspected clock skew: never treat as fresh (a skewed
	// "fresh" verdict would pin a stale KEV DB fleet-wide).
	if fresh, skewed := cacheFresh(now.Add(time.Hour), now, 24*time.Hour); fresh || !skewed {
		t.Fatal("future mtime must be stale + skewed")
	}
}

func TestFutureTimestampDetection(t *testing.T) {
	now := time.Now()
	if !isFutureTimestamp(now.Add(time.Hour).UTC().Format(time.RFC3339), now) {
		t.Fatal("future RFC3339 timestamp must flag skew")
	}
	if isFutureTimestamp(now.Add(-time.Hour).UTC().Format(time.RFC3339), now) {
		t.Fatal("past timestamp must not flag skew")
	}
	if isFutureTimestamp("not-a-time", now) {
		t.Fatal("garbage timestamp must not flag skew")
	}
	if isFutureTimestamp("", now) {
		t.Fatal("empty timestamp must not flag skew")
	}
}
