package main

// Hardening-campaign regression tests (GO AGENT stream, fixes 1-17).
// All tests are pure/local (no real fleet network except loopback httptest
// servers, no shared state) so they run anywhere with `go test ./...`.
// Go 1.20-compatible: no newer-stdlib-only APIs.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- Fix 1: -tokenEnv flag resolving os.Getenv(name) into cfg.EnrollToken ---

func TestResolveEnrollTokenFromEnv(t *testing.T) {
	t.Setenv("VMR_ENROLL_TOKEN", "env-secret")
	got, err := resolveEnrollToken("", "VMR_ENROLL_TOKEN")
	if err != nil {
		t.Fatalf("env-backed token must resolve, got error: %v", err)
	}
	if got != "env-secret" {
		t.Fatalf("env-backed token wrong: got %q", got)
	}
}

func TestResolveEnrollTokenFlagPrecedence(t *testing.T) {
	t.Setenv("VMR_ENROLL_TOKEN", "env-secret")
	got, err := resolveEnrollToken("flag-secret", "VMR_ENROLL_TOKEN")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "flag-secret" {
		t.Fatalf("-token must keep precedence over -tokenEnv, got %q", got)
	}
}

func TestResolveEnrollTokenNeitherYieldsEmpty(t *testing.T) {
	got, err := resolveEnrollToken("", "")
	if err != nil {
		t.Fatalf("no flags must not error, got: %v", err)
	}
	if got != "" {
		t.Fatalf("no flags must yield empty token, got %q", got)
	}
}

func TestResolveEnrollTokenEmptyEnvErrors(t *testing.T) {
	// A named-but-empty env var is an operator error (fail closed), never a
	// silent empty-token enroll.
	os.Unsetenv("VMR_ENROLL_TOKEN_EMPTY_PROBE")
	got, err := resolveEnrollToken("", "VMR_ENROLL_TOKEN_EMPTY_PROBE")
	if err == nil {
		t.Fatalf("named-but-unset env var must error, got token %q", got)
	}
	t.Setenv("VMR_ENROLL_TOKEN_EMPTY_PROBE", "")
	if _, err := resolveEnrollToken("", "VMR_ENROLL_TOKEN_EMPTY_PROBE"); err == nil {
		t.Fatal("named-but-empty env var must error")
	}
}

// --- Fix 2c: legacy (Win7) x/sys allowlist ---

// TestLegacySyscallAllowlist guards the Win7 legacy toolchain surface
// (Go 1.20.14 + x/sys v0.17.0, see LEGACY-BUILD.md): no NEW direct x/sys
// imports beyond the documented set, and decode_windows.go must resolve
// kernel32 via LazyProc (x/sys v0.17.0 lacks the MultiByteToWideChar /
// UTF16ToString wrappers).
func TestLegacySyscallAllowlist(t *testing.T) {
	allowed := map[string]bool{
		"decode_windows.go":  true,
		"disk_windows.go":    true,
		"service_windows.go": true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "golang.org/x/sys") && !allowed[name] {
			t.Errorf("new direct x/sys import in %s — extend LEGACY-BUILD.md allowlist + verify the Win7 build", name)
		}
	}
	dec, err := os.ReadFile("decode_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(dec)
	if !strings.Contains(s, `NewProc("MultiByteToWideChar")`) {
		t.Errorf("decode_windows.go must resolve MultiByteToWideChar via LazyProc NewProc (x/sys v0.17 lacks the wrapper)")
	}
	if !strings.Contains(s, `NewProc("GetConsoleOutputCP")`) {
		t.Errorf("decode_windows.go must resolve GetConsoleOutputCP via LazyProc NewProc")
	}
	if strings.Contains(s, "windows.MultiByteToWideChar(") {
		t.Errorf("decode_windows.go must not call windows.MultiByteToWideChar directly (absent from x/sys v0.17.0)")
	}
	if strings.Contains(s, "windows.UTF16ToString(") {
		t.Errorf("decode_windows.go must not call windows.UTF16ToString directly (absent from x/sys v0.17.0)")
	}
}

// --- Fix 3: enroll pin must equal verify pin (CA-vs-leaf consistency) ---

// fixtureChain builds a CA + leaf with DIFFERENT keys (the production shape)
// and returns (leafDER, caDER, leafFirstChainPEM, otherDER).
func fixtureChain(t *testing.T) (leafDER, caDER []byte, chainPEM []byte, otherDER []byte) {
	t.Helper()
	mkCert := func(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, isCA bool) ([]byte, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  isCA,
		}
		if isCA {
			tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		}
		signer := tmpl
		signerKey := key
		if parent != nil {
			signer = parent
			signerKey = parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, key
	}
	caDER, caKey := mkCert("test-ca", nil, nil, true)
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, _ = mkCert("test-leaf", caCert, caKey, false)
	otherDER, _ = mkCert("unrelated", nil, nil, true)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return leafDER, caDER, append(leafPEM, caPEM...), otherDER
}

func TestEnrollPinMatchesVerifyPinForFixtureChain(t *testing.T) {
	leafDER, caDER, chainPEM, otherDER := fixtureChain(t)
	enrollPin, err := enrollPinForChainPEM(string(chainPEM))
	if err != nil {
		t.Fatalf("enroll pin derivation failed: %v", err)
	}
	if enrollPin == "" {
		t.Fatal("enroll pin must not be empty")
	}
	// CA-vs-leaf: the enroll pin must identify the LEAF (first chain cert),
	// never the CA — pinning the CA could never match the verify side.
	if enrollPin == pinForDER(caDER) {
		t.Fatal("enroll pin must be the leaf pin, not the CA pin")
	}
	leafSPKI, err := spkiPinForDER(leafDER)
	if err != nil {
		t.Fatalf("leaf SPKI pin failed: %v", err)
	}
	if enrollPin != leafSPKI {
		t.Fatalf("enroll pin %q must equal the leaf SPKI pin %q", enrollPin, leafSPKI)
	}
	// Verify side (VerifyPeerCertificate) must accept the enroll pin when the
	// presented chain serves that leaf.
	if !certPinMatchesAny([][]byte{leafDER, caDER}, enrollPin) {
		t.Fatal("verify side must accept the enroll pin for the fixture chain")
	}
	// An unrelated key must never match (no cross-cert confusion).
	if certPinMatchesAny([][]byte{otherDER}, enrollPin) {
		t.Fatal("unrelated cert must not match the enroll pin")
	}
	// Backward compat: legacy hex(sha256(DER)) pins keep verifying.
	if !certPinMatchesAny([][]byte{leafDER}, pinForDER(leafDER)) {
		t.Fatal("legacy Raw-DER pins must keep verifying")
	}
}

func TestEnrollPinForChainPEMErrorsOnGarbage(t *testing.T) {
	if _, err := enrollPinForChainPEM("not pem at all"); err == nil {
		t.Fatal("garbage chain must error, not yield an empty pin")
	}
	if _, err := enrollPinForChainPEM(""); err == nil {
		t.Fatal("empty chain must error")
	}
}

// --- Fix 5: enroll() must return non-nil errors on failure ---

func isolateEnroll(t *testing.T) {
	t.Helper()
	oldPool := defaultPool
	defaultPool = &serverPool{}
	t.Cleanup(func() { defaultPool = oldPool })
	oldPath := configFilePath
	configFilePath = ""
	t.Cleanup(func() { configFilePath = oldPath })
}

func TestEnrollTransportFailureReturnsError(t *testing.T) {
	isolateEnroll(t)
	cfg := Config{ServerURL: "http://127.0.0.1:1", DataDir: t.TempDir(), EnrollToken: "test-token"}
	id, _, _, err := enroll(cfg)
	if err == nil {
		t.Fatal("enroll against a dead server must return a non-nil error (never stub+nil)")
	}
	if !isStubIdentity(id) {
		t.Fatalf("failed enroll must keep the stub identity marker, got %q", id)
	}
}

func TestEnrollHTTPFailureReturnsError(t *testing.T) {
	isolateEnroll(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()
	cfg := Config{ServerURL: srv.URL, DataDir: t.TempDir(), EnrollToken: "test-token"}
	id, _, _, err := enroll(cfg)
	if err == nil {
		t.Fatal("enroll HTTP 500 must return a non-nil error (never stub+nil)")
	}
	if !isStubIdentity(id) {
		t.Fatalf("failed enroll must keep the stub identity marker, got %q", id)
	}
}

func TestEnrollSuccessStillClean(t *testing.T) {
	isolateEnroll(t)
	// Minimal success: deviceId only (no CaChain → no pin derivation, no
	// device.crt/ca.crt writes) — proves the error migration did not break
	// the happy path and the identity is NOT a stub.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"deviceId":"dev-abc-123","serverPublicKey":"key","certFingerprint":"fp"}`))
	}))
	defer srv.Close()
	cfg := Config{ServerURL: srv.URL, DataDir: t.TempDir(), EnrollToken: "test-token"}
	id, pub, fp, err := enroll(cfg)
	if err != nil {
		t.Fatalf("enroll success must stay nil-error, got: %v", err)
	}
	if id != "dev-abc-123" || pub != "key" || fp != "fp" {
		t.Fatalf("enroll success values wrong: %q %q %q", id, pub, fp)
	}
	if isStubIdentity(id) {
		t.Fatalf("success identity must not be a stub: %q", id)
	}
}

// --- Fix 6: shared 0-100 posture-score validator (Lynis path) ---

func TestValidatePostureScoreRange(t *testing.T) {
	for _, s := range []int{-1, -50, 101, 250, 500} {
		if err := validatePostureScore("lynis", s); err == nil {
			t.Fatalf("lynis score %d must be rejected", s)
		} else if !strings.Contains(err.Error(), "out of 0-100 range") {
			t.Fatalf("lynis score %d error must name the range, got: %v", s, err)
		}
	}
	for _, s := range []int{0, 63, 100} {
		if err := validatePostureScore("lynis", s); err != nil {
			t.Fatalf("lynis score %d must be accepted, got: %v", s, err)
		}
	}
}

func TestParseLynisReportRejectsOutOfRangeScore(t *testing.T) {
	dat := "lynis_version=3.1.7\nhardening_index=500\n" +
		"suggestion[]=XX-0001|inflated|fix it|-|-|\n"
	_, _, err := parseLynisReport(dat)
	if err == nil {
		t.Fatal("hardening_index=500 must be rejected before grade/push (backend 400/500s it)")
	}
	if !strings.Contains(err.Error(), "out of 0-100 range") {
		t.Fatalf("error must name the range, got: %v", err)
	}
}

// --- Fix 7: dialect-aware postcheck version compare (epoch/tilde) ---

func TestCompareVersionsDialectEpochTilde(t *testing.T) {
	// Epoch dominates: 1:1.0 > 2.0 (generic numeric compare says otherwise).
	if got := compareVersionsDialect("1:1.0", "2.0"); got <= 0 {
		t.Fatalf("epoch 1 must win over epoch 0, got %d", got)
	}
	if got := compareVersionsDialect("2.0", "1:1.0"); got >= 0 {
		t.Fatalf("epoch 0 must lose to epoch 1, got %d", got)
	}
	// Tilde pre-releases sort BEFORE the release.
	if got := compareVersionsDialect("1.0~beta1", "1.0"); got >= 0 {
		t.Fatalf("tilde pre-release must sort before release, got %d", got)
	}
	if got := compareVersionsDialect("1.0", "1.0~beta1"); got <= 0 {
		t.Fatalf("release must sort after tilde pre-release, got %d", got)
	}
	// Non-dialect versions keep generic numeric semantics.
	if got := compareVersionsDialect("1.10", "1.9"); got != 1 {
		t.Fatalf("generic ordering must survive, got %d", got)
	}
	if got := compareVersionsDialect("1.2.3", "1.2.3"); got != 0 {
		t.Fatalf("equality must survive, got %d", got)
	}
}

func TestCompareVersionsWindowsBuildParity(t *testing.T) {
	// Backend parity (backend lib/version.ts fix34 + dialectForVendor
	// windows-kb→windows): Windows build numbers are plain dotted numerics
	// with no epoch/tilde, so the dialect router must keep generic numeric
	// semantics and AGREE with the backend's windows verdict — the agent's
	// postcheck and the backend's verify must never disagree on whether a
	// host build satisfies a KB floor (10.0.19045 vs 10.0.17763).
	if got := compareVersionsDialect("10.0.19045", "10.0.17763"); got <= 0 {
		t.Fatalf("10.0.19045 must beat 10.0.17763, got %d", got)
	}
	if got := compareVersionsDialect("10.0.17763", "10.0.19045"); got >= 0 {
		t.Fatalf("10.0.17763 must lose to 10.0.19045, got %d", got)
	}
	if got := compareVersionsDialect("10.0.19045", "10.0.19045"); got != 0 {
		t.Fatalf("equal builds must compare 0, got %d", got)
	}
	if !postcheckVersionOK("10.0.19045", "10.0.17763") {
		t.Fatal("postcheck must accept a build above the KB floor")
	}
	if postcheckVersionOK("10.0.17763", "10.0.19045") {
		t.Fatal("postcheck must reject a build below the KB floor")
	}
}

func TestPostcheckVersionOKDebianCases(t *testing.T) {
	// Through the postcheck entrypoint (dpkg oracle when present, Go
	// dialect fallback otherwise — both must agree on these cases).
	out, code := handlePostCheck(map[string]interface{}{"version": "1:1.0", "targetVersion": "2.0"})
	if code != 0 {
		t.Fatalf("epoch 1:1.0 satisfies 2.0, want ok: %s", out)
	}
	out, code = handlePostCheck(map[string]interface{}{"version": "1.0~beta1", "targetVersion": "1.0"})
	if code == 0 {
		t.Fatalf("1.0~beta1 does not satisfy 1.0, want fail: %s", out)
	}
}

// --- Fix 8: dispatched freeDiskMb override gated out of prod ---

func TestEffectiveFreeMbProdIgnoresOverride(t *testing.T) {
	// Prod default (no opt-in): dispatched params must never spoof disk
	// readings — a malicious/buggy task could otherwise fake a green precheck.
	os.Unsetenv("VMR_ALLOW_PRECHECK_OVERRIDE")
	allowPrecheckParamOverride = false
	if got := effectiveFreeMb(1234, map[string]interface{}{"freeDiskMb": float64(999)}); got != 1234 {
		t.Fatalf("prod must ignore freeDiskMb override, got %d", got)
	}
}

func TestEffectiveFreeMbOverrideWhenExplicitlyAllowed(t *testing.T) {
	// Explicit operator opt-in (lab rigs) or test var: override honored.
	t.Setenv("VMR_ALLOW_PRECHECK_OVERRIDE", "1")
	if got := effectiveFreeMb(1234, map[string]interface{}{"freeDiskMb": float64(999)}); got != 999 {
		t.Fatalf("explicit opt-in must honor override, got %d", got)
	}
	allowPrecheckParamOverride = true
	defer func() { allowPrecheckParamOverride = false }()
	os.Unsetenv("VMR_ALLOW_PRECHECK_OVERRIDE")
	if got := effectiveFreeMb(1234, map[string]interface{}{"freeDiskMb": 777}); got != 777 {
		t.Fatalf("test-var opt-in must honor override, got %d", got)
	}
}

// --- Fix 9: atomic state writes (tmp+fsync+rename, 0600) ---

func TestWriteFileAtomicRoundtrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	payload := []byte(`{"sha256":"abc","n":3}`)
	if err := writeFileAtomic(p, payload, 0600); err != nil {
		t.Fatalf("atomic write failed: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(payload) {
		t.Fatalf("roundtrip mismatch: got %q", b)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("written file must be valid JSON: %v", err)
	}
}

func TestWriteFileAtomicPreservesValidJSONOnFailure(t *testing.T) {
	// A crash/failed write must never leave torn JSON at the destination:
	// simulate failure (parent is a regular file) and prove the pre-existing
	// valid file is untouched.
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	good := []byte(`{"ok":true}`)
	if err := writeFileAtomic(p, good, 0600); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(blocker, "state.json"), []byte(`{"ok":false`), 0600); err == nil {
		t.Fatal("write under a regular file must fail")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(good) {
		t.Fatalf("failed write must leave the old complete file, got %q", b)
	}
}

func TestWriteFileAtomicNoTempLeftovers(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		if err := writeFileAtomic(filepath.Join(dir, "s.json"), []byte(`{"i":1}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "s.json" {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("tmp files must never linger, dir holds: %v", names)
	}
}

// --- Fix 11: Apotrope parse errors surface; posture queue is transport/5xx/429-only ---

func TestParseApotropeJSONGarbageReturnsError(t *testing.T) {
	// Malformed JSON must surface as an error — never a silent
	// (report, nil, nil) that pushes an empty grade downstream.
	_, _, err := parseApotropeJSON("this is not json")
	if err == nil {
		t.Fatal("malformed Apotrope JSON must return a parse error")
	}
}

func TestPosturePushShouldQueue(t *testing.T) {
	// Queue (retry later): transport failures and server-side/rate-limit
	// statuses, plus 408 (never emitted by the backend — a proxy/LB timeout
	// a retry may survive). Fail fast (never queue): other 4xx poison the
	// server will never accept — queueing them just replays a doomed report
	// forever.
	if !posturePushShouldQueue(fmt.Errorf("dial refused"), 0) {
		t.Fatal("transport failure must queue")
	}
	for _, s := range []int{408, 429, 500, 502, 503} {
		if !posturePushShouldQueue(nil, s) {
			t.Fatalf("status %d must queue", s)
		}
	}
	for _, s := range []int{200, 201, 400, 403, 404, 422} {
		if posturePushShouldQueue(nil, s) {
			t.Fatalf("status %d must never queue (success or fail-fast 4xx)", s)
		}
	}
}

// --- Fix 12: kernel running-family refusal compares tokens, not substrings ---

func TestKernelPkgIsRunning(t *testing.T) {
	// Same build family: refuse.
	if !kernelPkgIsRunning("linux-headers-5.15.0-139-generic", "5.15.0-139-generic") {
		t.Fatal("running kernel headers family must be refused")
	}
	if !kernelPkgIsRunning("linux-image-5.15.0-139-generic", "5.15.0-139-generic") {
		t.Fatal("running kernel image must be refused")
	}
	// REQUIRED: 5.15.0-13 vs 5.15.0-139 must NOT match (substring trap:
	// "5.15.0-13" is a string prefix of "5.15.0-139").
	if kernelPkgIsRunning("linux-headers-5.15.0-139-generic", "5.15.0-13-generic") {
		t.Fatal("5.15.0-139 is not the running 5.15.0-13 kernel")
	}
	if kernelPkgIsRunning("linux-headers-5.15.0-13-generic", "5.15.0-139-generic") {
		t.Fatal("5.15.0-13 is not the running 5.15.0-139 kernel")
	}
	// Short/container uname without flavor: core still compared exactly.
	if kernelPkgIsRunning("linux-image-5.15.0-139-generic", "5.15.0-13") {
		t.Fatal("short running release must not substring-match a newer ABI")
	}
	// Unknown running release: never refuse (fail-open contract for removal).
	if kernelPkgIsRunning("linux-image-5.15.0-139-generic", "") {
		t.Fatal("empty uname must not refuse")
	}
	// Non-pinned packages never match.
	if kernelPkgIsRunning("nginx", "5.15.0-139-generic") {
		t.Fatal("non-kernel package must never match")
	}
	// Different flavor, same ABI: not the running kernel.
	if kernelPkgIsRunning("linux-image-5.15.0-139-lowlatency", "5.15.0-139-generic") {
		t.Fatal("different flavor must not match")
	}
}

// --- Fix 13: heartbeat carries the real inventory hash (never "stub") ---

func TestHashInventoryBytesDeterministic(t *testing.T) {
	a := hashInventoryBytes([]byte(`{"os":"Linux"}`))
	if !strings.HasPrefix(a, "sha256:") || len(a) != len("sha256:")+64 {
		t.Fatalf("hash shape wrong: %q", a)
	}
	if hashInventoryBytes([]byte(`{"os":"Linux"}`)) != a {
		t.Fatal("hash must be deterministic")
	}
	if hashInventoryBytes([]byte(`{"os":"Windows"}`)) == a {
		t.Fatal("hash must change with content")
	}
}

func TestHeartbeatInventoryHashReal(t *testing.T) {
	isolateEnroll(t) // failover-pool + config-path isolation
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	cfg := Config{ServerURL: srv.URL, DataDir: t.TempDir()}

	// No inventory pushed yet → field omitted (never "stub").
	setLastInventoryHash("")
	if _, ok := heartbeat(cfg, "d-test"); !ok {
		t.Fatal("heartbeat against the test server must succeed")
	}
	last := bodies[len(bodies)-1]
	if strings.Contains(last, "stub") {
		t.Fatalf("heartbeat must never send inventoryHash stub: %s", last)
	}
	if strings.Contains(last, "inventoryHash") {
		t.Fatalf("unhashable inventory must omit the field: %s", last)
	}

	// After an inventory push → the real hash travels.
	want := hashInventoryBytes([]byte(`{"os":"Linux"}`))
	setLastInventoryHash(want)
	defer setLastInventoryHash("")
	if _, ok := heartbeat(cfg, "d-test"); !ok {
		t.Fatal("heartbeat must succeed")
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(bodies[len(bodies)-1]), &m); err != nil {
		t.Fatal(err)
	}
	if m["inventoryHash"] != want {
		t.Fatalf("heartbeat must carry the real inventory hash, got: %v", m)
	}
}

// --- Fix 14: free space measured on the data-dir volume (not hardcoded C:\) ---

func TestFreeMBSystemForDir(t *testing.T) {
	// The agent data dir's own volume: TempDir always exists.
	mb, ok := freeMBSystemForDir(t.TempDir())
	if !ok || mb <= 0 {
		t.Fatalf("data-dir volume must report positive free MB, got %v %v", mb, ok)
	}
	// Empty dir falls back to the system default (never hard-fails).
	if _, ok := freeMBSystemForDir(""); !ok {
		t.Fatal("empty dir must fall back to the system volume, not fail")
	}
}

// --- Fix 15: device_id whitespace trimming on every read path ---

func TestCleanDeviceID(t *testing.T) {
	// Editors and provisioning scripts leave trailing newlines/BOM-adjacent
	// whitespace; an untrimmed id 404s every device-scoped call.
	cases := map[string]string{
		"abc-123":         "abc-123",
		"abc-123\n":       "abc-123",
		"abc-123\r\n":     "abc-123",
		"  abc-123  \r\n": "abc-123",
		"\t abc-123 \n":   "abc-123",
		"":                "",
		"   \n":           "",
	}
	for in, want := range cases {
		if got := cleanDeviceID(in); got != want {
			t.Fatalf("cleanDeviceID(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- Fix 16: failover list validated; serverUrls patched atomically ---

func TestEffectiveServersValidatesSchemes(t *testing.T) {
	cfg := Config{
		ServerURL:  "http://primary:3001",
		ServerURLs: []string{"file:///etc/passwd", "gopher://x:70", "https://good:3001", "not a url", ""},
	}
	got := effectiveServers(cfg)
	for _, s := range got {
		if !validateServerURL(s) {
			t.Fatalf("effectiveServers leaked unvalidated entry %q (got %v)", s, got)
		}
	}
	if len(got) != 2 || got[0] != "https://good:3001" || got[1] != "http://primary:3001" {
		t.Fatalf("validated order wrong: %v", got)
	}
}

func TestPatchServerURLsJSONPreservesOtherKeys(t *testing.T) {
	raw := []byte("{\n  \"serverUrl\": \"http://a:3001\",\n  \"enrollToken\": \"sekret\",\n  \"serverUrls\": [\"http://old:3001\"],\n  \"dataDir\": \"./data\"\n}")
	nb, err := patchServerURLsJSON(raw, []string{"http://new:3001", "http://a:3001"})
	if err != nil {
		t.Fatal(err)
	}
	// Every other key survives byte-identical (no whole-config re-marshal).
	for _, keep := range []string{`"serverUrl": "http://a:3001"`, `"enrollToken": "sekret"`, `"dataDir": "./data"`} {
		if !strings.Contains(string(nb), keep) {
			t.Fatalf("other keys must survive byte-identical; missing %s in %s", keep, nb)
		}
	}
	var m map[string]interface{}
	if err := json.Unmarshal(nb, &m); err != nil {
		t.Fatalf("patched config must stay valid JSON: %v", err)
	}
	list, _ := m["serverUrls"].([]interface{})
	if len(list) != 2 || list[0] != "http://new:3001" || list[1] != "http://a:3001" {
		t.Fatalf("serverUrls not patched: %v", m["serverUrls"])
	}
}

func TestPatchServerURLsJSONInsertsMissingKey(t *testing.T) {
	raw := []byte(`{"serverUrl":"http://a:3001","dataDir":"./data"}`)
	nb, err := patchServerURLsJSON(raw, []string{"http://a:3001"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(nb, &m); err != nil {
		t.Fatalf("inserted config must be valid JSON: %v (%s)", err, nb)
	}
	if m["serverUrl"] != "http://a:3001" || m["dataDir"] != "./data" {
		t.Fatalf("existing keys must survive insert: %s", nb)
	}
	list, _ := m["serverUrls"].([]interface{})
	if len(list) != 1 || list[0] != "http://a:3001" {
		t.Fatalf("serverUrls not inserted: %s", nb)
	}
}

func TestPatchServerURLsJSONRejectsGarbage(t *testing.T) {
	if _, err := patchServerURLsJSON([]byte("not json"), []string{"http://a:3001"}); err == nil {
		t.Fatal("garbage config must error, never be rewritten")
	}
	if _, err := patchServerURLsJSON([]byte(`[1,2]`), []string{"http://a:3001"}); err == nil {
		t.Fatal("non-object config must error")
	}
}

// --- Fix 17: KEV refresh transport split (public feed vs same-host mirror) ---

func TestKEVClientExternalFeedIsPlain(t *testing.T) {
	// Public feed (default cisa.gov, different host than the server): PLAIN
	// client — system roots (RootCAs nil), NO device fingerprint header, NO
	// VMR-server pin. Sharing buildTransport here fails closed the wrong way
	// (private-only roots reject the public chain → stale KEV fleet-wide) and
	// leaks X-VMR-Cert-Fingerprint to a third party.
	cfg := Config{ServerURL: "http://localhost:3001", DataDir: t.TempDir()}
	c := kevHTTPClient(cfg)
	if c.Timeout != 60*time.Second {
		t.Fatalf("KEV client timeout must stay 60s, got %v", c.Timeout)
	}
	if _, ok := c.Transport.(*fingerprintRoundTripper); ok {
		t.Fatal("external KEV feed must not carry the device fingerprint header")
	}
	base, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("external KEV transport must be *http.Transport, got %T", c.Transport)
	}
	if base.TLSClientConfig != nil && base.TLSClientConfig.RootCAs != nil {
		t.Fatal("external KEV feed must use system roots, not the private VMR CA pool")
	}
	if base.TLSClientConfig != nil && base.TLSClientConfig.VerifyPeerCertificate != nil {
		t.Fatal("external KEV feed must not be checked against the VMR-server pin")
	}
}

func TestKEVClientExternalFeedSkipsVMRPin(t *testing.T) {
	// CaPin identifies the VMR server, not cisa.gov: with a pin set and the
	// public feed host, the pin callback must be disarmed — otherwise every
	// refresh fails closed and KEV goes stale fleet-wide.
	cfg := Config{ServerURL: "http://vmr-local:3001", DataDir: t.TempDir(), CaPin: strings.Repeat("a", 64)}
	c := kevHTTPClient(cfg)
	if _, ok := c.Transport.(*fingerprintRoundTripper); ok {
		t.Fatal("external KEV feed must not reuse the fingerprinted transport")
	}
	base, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("KEV transport base must be *http.Transport, got %T", c.Transport)
	}
	if base.TLSClientConfig != nil && base.TLSClientConfig.VerifyPeerCertificate != nil {
		t.Fatal("external KEV feed must not be checked against the VMR-server pin")
	}
}

func TestKEVClientSameHostMirrorKeepsPin(t *testing.T) {
	// Air-gapped mirror: feed same-host with the VMR server → full pinning
	// (including CaPin) stays on.
	oldFeed := kevFeedURL
	kevFeedURL = "https://vmr-local:3001/feeds/kev.json"
	defer func() { kevFeedURL = oldFeed }()
	cfg := Config{ServerURL: "https://vmr-local:3001", DataDir: t.TempDir(), CaPin: strings.Repeat("b", 64)}
	c := kevHTTPClient(cfg)
	frt, ok := c.Transport.(*fingerprintRoundTripper)
	if !ok {
		t.Fatalf("KEV client must reuse buildTransport wiring, got %T", c.Transport)
	}
	base, ok := frt.base.(*http.Transport)
	if !ok {
		t.Fatalf("KEV transport base must be *http.Transport, got %T", frt.base)
	}
	if base.TLSClientConfig == nil || base.TLSClientConfig.VerifyPeerCertificate == nil {
		t.Fatal("same-host (mirror) KEV feed must keep the VMR-server pin check")
	}
}

// --- Fix 10: staged downloads are 0600 + fsync'd before rename ---

func TestDownloadFileHashedSecureStaging(t *testing.T) {
	content := []byte("secure-staging-payload")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(content)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "pkg.bin")
	if _, err := downloadFileHashed(dst, srv.URL, msuMaxDownloadBytes); err != nil {
		t.Fatalf("download failed: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != string(content) {
		t.Fatalf("staged content mismatch: %v %q", err, b)
	}
	// 0600: staged patch binaries must never be world/group-readable.
	// Windows ACLs cannot express Unix mode bits (Go synthesizes 0666
	// there), so the assertion is Unix-only; the OpenFile flag + Sync
	// path is shared on all platforms.
	if runtime.GOOS != "windows" {
		st, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0600 {
			t.Fatalf("staged download must be 0600, got %o", st.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("staging tmp must never linger: %s", e.Name())
		}
	}
}
