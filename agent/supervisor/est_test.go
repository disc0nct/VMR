// Task 6 Phase B — EST enroll skeleton tests (stdlib only, no network).
//
// Hermetic: CSR fixtures are generated in-test with crypto/rsa + x509 (no
// fixture files, no server). Env is scoped per-test with t.Setenv.

package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// makeTestCSRPEM generates a valid PKCS#10 CSR PEM in-memory (stdlib only).
func makeTestCSRPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "test-device"}}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("create test CSR: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestEstDisabledByDefault(t *testing.T) {
	t.Setenv("VMR_EST_URL", "")
	if isEstEnabled() {
		t.Fatal("EST must be off when VMR_EST_URL is unset (existing enroll path unchanged)")
	}
	if got := estEnrollURL(); got != "" {
		t.Fatalf("estEnrollURL must be empty when disabled, got %q", got)
	}
}

func TestEstEnabledWhenURLSet(t *testing.T) {
	t.Setenv("VMR_EST_URL", "https://vmr.local:3001  ")
	if !isEstEnabled() {
		t.Fatal("EST must be on when VMR_EST_URL is set")
	}
	if got := estEnrollURL(); got != "https://vmr.local:3001" {
		t.Fatalf("estEnrollURL must trim whitespace, got %q", got)
	}
}

func TestEstEnrollRequestRejectsGarbageCSR(t *testing.T) {
	t.Setenv("VMR_EST_URL", "https://vmr.local:3001")
	for name, csr := range map[string]string{
		"empty":      "",
		"garbage":    "not-a-pem-block",
		"wrong type": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})),
	} {
		if _, err := buildEstEnrollRequest("https://vmr.local:3001", csr); err == nil {
			t.Fatalf("%s CSR must be rejected before any request is built", name)
		}
	}
	if _, err := buildEstEnrollRequest("  ", makeTestCSRPEM(t)); err == nil {
		t.Fatal("empty server URL must be rejected")
	}
}

func TestEstEnrollRequestShape(t *testing.T) {
	csr := makeTestCSRPEM(t)
	req, err := buildEstEnrollRequest("https://vmr.local:3001/", csr)
	if err != nil {
		t.Fatalf("valid CSR must build: %v", err)
	}
	if req.Method != "POST" {
		t.Fatalf("EST simpleenroll must POST, got %s", req.Method)
	}
	if !strings.HasSuffix(req.URL.String(), "/.well-known/est/simpleenroll") {
		t.Fatalf("unexpected EST target %s", req.URL.String())
	}
	if ct := req.Header.Get("Content-Type"); ct != "application/pkcs10" {
		t.Fatalf("Content-Type must be application/pkcs10, got %q", ct)
	}
	if err := validateCSRPEM(csr); err != nil {
		t.Fatalf("generated CSR must validate: %v", err)
	}
}

func TestLoadDeviceCertPairMissingIsError(t *testing.T) {
	if _, err := loadDeviceCertPair(t.TempDir()); err == nil {
		t.Fatal("missing device pair must error (caller falls back to fingerprint header)")
	}
}

func TestDeviceCertPathsHonorConfig(t *testing.T) {
	cfg := Config{DataDir: t.TempDir(), DeviceCertPath: "c.crt", DeviceKeyPath: "c.key"}
	if c, k := deviceCertPaths(cfg); c != "c.crt" || k != "c.key" {
		t.Fatalf("explicit paths must win, got %q %q", c, k)
	}
	cfg2 := Config{DataDir: "/var/lib/vmr"}
	if c, k := deviceCertPaths(cfg2); c == "" || k == "" || !strings.HasSuffix(c, "device.crt") || !strings.HasSuffix(k, "device.key") {
		t.Fatalf("defaults must be DataDir/device.crt+key, got %q %q", c, k)
	}
}

// --- Task 2 wiring: key -> CSR (device-id subject) -> simpleenroll -> persist.
// Hermetic (stdlib only); the one live roundtrip below uses httptest. ---

// makeTestCSRPEMForCN builds a CSR with an explicit CN via stdlib directly
// (bypasses buildDeviceCSRPEM so negative subjects can be constructed).
func makeTestCSRPEMForCN(t *testing.T, cn string, key any) string {
	t.Helper()
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("create test CSR: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func mustRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}
	return key
}

// makeTestCertPEM mints a self-signed leaf cert PEM (+ key PEM) for persist/
// parse roundtrips — stdlib only, no fixture files.
func makeTestCertPEM(t *testing.T, cn string) (certPEM, keyPEM, fpHex string) {
	t.Helper()
	key := mustRSAKey(t, 2048)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test cert: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	sum := sha256.Sum256(der)
	return certPEM, keyPEM, hex.EncodeToString(sum[:])
}

func TestBuildDeviceCSRSubjectBindsDeviceID(t *testing.T) {
	key := mustRSAKey(t, 2048)
	csrPEM, err := buildDeviceCSRPEM(key, "dev_abc123")
	if err != nil {
		t.Fatalf("valid device id must build: %v", err)
	}
	if err := validateCSRPEM(csrPEM); err != nil {
		t.Fatalf("built CSR must pass the skeleton validator: %v", err)
	}
	block, _ := pem.Decode([]byte(csrPEM))
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("built CSR must parse: %v", err)
	}
	if req.Subject.CommonName != "dev_abc123" {
		t.Fatalf("CSR CN must equal the device id, got %q", req.Subject.CommonName)
	}
	for name, id := range map[string]string{"empty": "", "blank": "   ", "wildcard": "*.fleet.local", "star": "*"} {
		if _, err := buildDeviceCSRPEM(key, id); err == nil {
			t.Fatalf("%s device id must be rejected locally (never hits the wire)", name)
		}
	}
	if _, err := buildDeviceCSRPEM(nil, "dev_abc123"); err == nil {
		t.Fatal("nil key must be rejected")
	}
}

func TestValidateCSRForDeviceStrictness(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	valid := makeTestCSRPEMForCN(t, "dev_abc123", mustRSAKey(t, 2048))
	if err := validateCSRForDevice(valid, "dev_abc123"); err != nil {
		t.Fatalf("valid RSA-2048 CSR for the device must pass: %v", err)
	}
	if err := validateCSRForDevice(makeTestCSRPEMForCN(t, "dev_abc123", ecKey), "dev_abc123"); err != nil {
		t.Fatalf("P-256 CSR for the device must pass: %v", err)
	}
	cases := map[string]struct {
		csr string
		id  string
	}{
		"wrong subject": {makeTestCSRPEMForCN(t, "dev_other", mustRSAKey(t, 2048)), "dev_abc123"},
		"wildcard CN":   {makeTestCSRPEMForCN(t, "*.fleet.local", mustRSAKey(t, 2048)), "dev_abc123"},
		"empty CN":      {makeTestCSRPEMForCN(t, "", mustRSAKey(t, 2048)), "dev_abc123"},
		"weak RSA-1024": {makeTestCSRPEMForCN(t, "dev_abc123", mustRSAKey(t, 1024)), "dev_abc123"},
		"garbage":       {"not-a-pem-block", "dev_abc123"},
		"wrong type":    {string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})), "dev_abc123"},
		"empty device":  {valid, "  "},
	}
	for name, c := range cases {
		if err := validateCSRForDevice(c.csr, c.id); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestPersistAndLoadDeviceCertRoundtrip(t *testing.T) {
	dir := t.TempDir()
	if err := persistDeviceCert(dir, "garbage", ""); err == nil {
		t.Fatal("garbage cert must never be persisted")
	}
	if _, err := os.Stat(filepath.Join(dir, "device.crt")); !os.IsNotExist(err) {
		t.Fatal("rejected persist must not leave a device.crt behind")
	}
	certPEM, keyPEM, _ := makeTestCertPEM(t, "dev_abc123")
	if err := persistDeviceCert(dir, certPEM, ""); err != nil {
		t.Fatalf("valid cert must persist: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "device.key"), []byte(keyPEM), 0600); err != nil {
		t.Fatalf("stage key: %v", err)
	}
	// The DIAL path (loadDeviceCertPair, as buildTransport uses it) must load
	// exactly what the EST path persisted — the two must never drift.
	pair, err := loadDeviceCertPair(dir)
	if err != nil {
		t.Fatalf("dial pair must load the persisted pair: %v", err)
	}
	if len(pair.Certificate) == 0 {
		t.Fatal("dial pair carries no leaf")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("dial leaf must parse: %v", err)
	}
	if leaf.Subject.CommonName != "dev_abc123" {
		t.Fatalf("persisted cert CN must survive, got %q", leaf.Subject.CommonName)
	}
}

func TestEstSimpleEnrollJSONShape(t *testing.T) {
	key := mustRSAKey(t, 2048)
	csrPEM, err := buildDeviceCSRPEM(key, "dev_abc123")
	if err != nil {
		t.Fatalf("build CSR: %v", err)
	}
	req, err := buildEstSimpleEnrollJSON("https://vmr.local:3001/", "tok123", "dev_abc123", csrPEM, "")
	if err != nil {
		t.Fatalf("valid enroll must build: %v", err)
	}
	if req.Method != "POST" {
		t.Fatalf("simpleenroll must POST, got %s", req.Method)
	}
	if !strings.HasSuffix(req.URL.String(), "/api/v1/agent/est/simpleenroll") {
		t.Fatalf("unexpected EST target %s", req.URL.String())
	}
	if ct := req.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type must be application/json, got %q", ct)
	}
	var body estEnrollRequestJSON
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		t.Fatalf("body must be JSON: %v", err)
	}
	if body.EnrollToken != "tok123" || body.DeviceID != "dev_abc123" || body.CSR != csrPEM {
		t.Fatalf("envelope must carry token+device+csr, got %+v", body)
	}
	for name, args := range map[string][4]string{
		"empty base":  {"  ", "tok123", "dev_abc123", csrPEM},
		"empty token": {"https://vmr.local:3001", "  ", "dev_abc123", csrPEM},
		"empty dev":   {"https://vmr.local:3001", "tok123", "", csrPEM},
		"bad csr":     {"https://vmr.local:3001", "tok123", "dev_abc123", "garbage"},
	} {
		if _, err := buildEstSimpleEnrollJSON(args[0], args[1], args[2], args[3], ""); err == nil {
			t.Fatalf("%s must be rejected before any request is built", name)
		}
	}
}

func TestParseEstEnrollResponse(t *testing.T) {
	certPEM, _, fp := makeTestCertPEM(t, "dev_abc123")
	raw, _ := json.Marshal(estEnrollResponseJSON{DeviceID: "dev_abc123", DeviceCert: certPEM, CertFingerprint: fp})
	res, err := parseEstEnrollResponse(raw)
	if err != nil {
		t.Fatalf("valid reply must parse: %v", err)
	}
	if res.CertFingerprint != fp || res.DeviceCert != certPEM {
		t.Fatal("reply fields must survive parsing")
	}
	for name, b := range map[string]string{
		"garbage":      "not json",
		"missing cert": `{"deviceId":"d","certFingerprint":"ab"}`,
		"missing pin":  `{"deviceId":"d","deviceCert":"x"}`,
		"bad pem":      `{"deviceId":"d","deviceCert":"nope","certFingerprint":"ab"}`,
	} {
		if _, err := parseEstEnrollResponse([]byte(b)); err == nil {
			t.Fatalf("%s reply must be rejected (never persist a half-reply)", name)
		}
	}
}

// captureRoundTripper records the request that passed through it.
type captureRoundTripper struct {
	last *http.Request
	code int
	body string
}

func (c *captureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c.last = req
	return &http.Response{
		StatusCode: c.code,
		Body:       io.NopCloser(strings.NewReader(c.body)),
		Header:     make(http.Header),
	}, nil
}

func TestEstFallbackHeaderPreserved(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "device_fingerprint"), []byte("pinned-fp-123"), 0600); err != nil {
		t.Fatalf("stage pin: %v", err)
	}
	cfg := Config{DataDir: dir}
	inner := &captureRoundTripper{code: 200, body: "{}"}
	rt := &fingerprintRoundTripper{base: inner, cfg: cfg}
	req, _ := http.NewRequest(http.MethodPost, "https://vmr.local:3001/api/v1/agents/d/heartbeat", nil)
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if got := inner.last.Header.Get("X-VMR-Cert-Fingerprint"); got != "pinned-fp-123" {
		t.Fatalf("fingerprint fallback header must survive migration (got %q)", got)
	}
}

// estIssued records what the fake server issued for the presented CSR.
type estIssued struct {
	certPEM string
	fp      string
}

// estTestServer mimics the real simpleenroll contract: token + device + CSR
// with CN==device id, plus the CURRENT pin header for binding. Like the real
// server it ISSUES for the presented CSR public key (a canned cert would not
// match the agent's key and the dial pair would never load).
func estTestServer(t *testing.T, wantToken string, wantPin *string, status int, out *estIssued) *httptest.Server {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("fake CA key: %v", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/est/simpleenroll" {
			t.Errorf("unexpected EST call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var in estEnrollRequestJSON
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("EST body must be JSON: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Auth/binding/CSR mismatches answer their status SILENTLY (a real
		// server does not explain itself); the success path below only runs
		// when every check passes, so green proves the agent sent them all.
		if in.EnrollToken != wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if got := r.Header.Get("X-VMR-Cert-Fingerprint"); got != *wantPin {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := validateCSRForDevice(in.CSR, in.DeviceID); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusOK {
			return
		}
		block, _ := pem.Decode([]byte(in.CSR))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Errorf("reparse CSR: %v", err)
			return
		}
		now := time.Now()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: in.DeviceID, Organization: []string{"VMR"}, OrganizationalUnit: []string{"device"}},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
		if err != nil {
			t.Errorf("issue: %v", err)
			return
		}
		certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		sum := sha256.Sum256(der)
		out.certPEM, out.fp = certPEM, hex.EncodeToString(sum[:])
		_ = json.NewEncoder(w).Encode(estEnrollResponseJSON{
			DeviceID: in.DeviceID, DeviceCert: certPEM, CertFingerprint: out.fp,
		})
	}))
}

func TestDoEstEnrollAgainstTestServer(t *testing.T) {
	var issued estIssued
	wantPin := "old-pin"
	srv := estTestServer(t, "test-token", &wantPin, http.StatusOK, &issued)
	defer srv.Close()
	t.Setenv("VMR_EST_URL", srv.URL)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "device_fingerprint"), []byte("old-pin"), 0600); err != nil {
		t.Fatalf("stage pin: %v", err)
	}
	got, err := doEstEnroll(Config{DataDir: dir}, "dev_fresh", "test-token")
	if err != nil {
		t.Fatalf("EST enroll must succeed: %v", err)
	}
	if got != issued.fp || got == "" {
		t.Fatalf("must return the issued pin, got %q want %q", got, issued.fp)
	}
	// Cert persisted next to the identity; fresh key minted alongside it.
	for _, f := range []string{"device.crt", "device.key", "device_fingerprint"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s must exist after enroll: %v", f, err)
		}
	}
	if pin, _ := os.ReadFile(filepath.Join(dir, "device_fingerprint")); strings.TrimSpace(string(pin)) != issued.fp {
		t.Fatalf("pin file must rotate to the new fingerprint, got %q", pin)
	}
	// Follow-up dials load the pair (mTLS) — the loader from the skeleton.
	pair, err := loadDeviceCertPair(dir)
	if err != nil {
		t.Fatalf("dial pair must load after enroll: %v", err)
	}
	if len(pair.Certificate) == 0 {
		t.Fatal("dial pair carries no leaf")
	}
	// Reuse path: a second enroll keeps the existing key. The fake server
	// rebinds like the real one (its expected pin follows the rotation).
	wantPin = issued.fp
	keyBefore, _ := os.ReadFile(filepath.Join(dir, "device.key"))
	if _, err := doEstEnroll(Config{DataDir: dir}, "dev_fresh", "test-token"); err != nil {
		t.Fatalf("re-enroll must succeed: %v", err)
	}
	if keyAfter, _ := os.ReadFile(filepath.Join(dir, "device.key")); string(keyBefore) != string(keyAfter) {
		t.Fatal("re-enroll must reuse the enrolled key, not mint a new one")
	}
}

func TestDoEstEnrollDisabledIsInert(t *testing.T) {
	t.Setenv("VMR_EST_URL", "")
	dir := t.TempDir()
	if _, err := doEstEnroll(Config{DataDir: dir}, "dev_x", "tok"); err == nil {
		t.Fatal("EST must be inert when VMR_EST_URL is unset (existing enroll path unchanged)")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("inert enroll must touch nothing, found %v", entries)
	}
}

func TestDoEstEnrollRefusalPersistsNothing(t *testing.T) {
	var issued estIssued
	wantPin := "old-pin"
	srv := estTestServer(t, "good-token", &wantPin, http.StatusUnauthorized, &issued)
	defer srv.Close()
	t.Setenv("VMR_EST_URL", srv.URL)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "device_fingerprint"), []byte("old-pin"), 0600); err != nil {
		t.Fatalf("stage pin: %v", err)
	}
	// Wrong token -> the server refuses; no key/cert may be left behind.
	if _, err := doEstEnroll(Config{DataDir: dir}, "dev_refused", "bad-token"); err == nil {
		t.Fatal("refused enroll must error")
	}
	for _, f := range []string{"device.crt", "device.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("refused enroll must persist no %s", f)
		}
	}
}

// --- Task 6: renewal automation (heartbeat cadence, no new timers/threads).
// Hermetic except the httptest roundtrips below; env scoped per-test. ---

// makeTestCertPEMWithLifetime mints a leaf cert PEM (+ key PEM) whose validity
// window is [now-age, now-age+life], so tests can place a cert at an exact
// consumed-lifetime fraction (age/life). Stdlib only, no fixture files.
func makeTestCertPEMWithLifetime(t *testing.T, cn string, age, life time.Duration) (certPEM, keyPEM string) {
	t.Helper()
	key := mustRSAKey(t, 2048)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-age),
		NotAfter:              now.Add(-age).Add(life),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test cert: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	return certPEM, keyPEM
}

// stageRenewDir writes an EST-enrolled identity (cert+key+pin) into dir.
func stageRenewDir(t *testing.T, dir, certPEM, keyPEM, pin string) {
	t.Helper()
	for f, c := range map[string]string{"device.crt": certPEM, "device.key": keyPEM, "device_fingerprint": pin} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(c), 0600); err != nil {
			t.Fatalf("stage %s: %v", f, err)
		}
	}
}

// snapshotRenewDir records the identity-file bytes for persists-nothing
// assertions.
func snapshotRenewDir(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	snap := map[string][]byte{}
	for _, f := range []string{"device.crt", "device.key", "device_fingerprint"} {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			snap[f] = b
		}
	}
	return snap
}

func assertRenewDirUnchanged(t *testing.T, dir string, snap map[string][]byte) {
	t.Helper()
	for _, f := range []string{"device.crt", "device.key", "device_fingerprint"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			if _, ok := snap[f]; ok {
				t.Fatalf("%s vanished during a failed renewal", f)
			}
			continue
		}
		if want, ok := snap[f]; !ok || string(b) != string(want) {
			t.Fatalf("%s changed during a failed renewal (refusal must persist nothing)", f)
		}
	}
}

// renewIssued records what the fake simplereenroll server issued + hit count.
type renewIssued struct {
	certPEM string
	fp      string
	hits    int
}

// renewTestServer mimics the real simplereenroll cert-credential contract:
// POST + JSON {deviceId, csr, clientCert} where clientCert must equal the
// staged current cert; issues for the presented CSR key on 200 like the real
// server (a canned cert would not match the agent's key and the dial pair
// would never load). Mismatches answer their status SILENTLY.
func renewTestServer(t *testing.T, wantCert string, status int, out *renewIssued) *httptest.Server {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("fake CA key: %v", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.hits++
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/est/simplereenroll" {
			t.Errorf("unexpected renew call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var in estRenewRequestJSON
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("renew body must be JSON: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(in.ClientCert) != strings.TrimSpace(wantCert) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := validateCSRForDevice(in.CSR, in.DeviceID); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusOK {
			return
		}
		block, _ := pem.Decode([]byte(in.CSR))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			t.Errorf("reparse CSR: %v", err)
			return
		}
		now := time.Now()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(now.UnixNano()),
			Subject:               pkix.Name{CommonName: in.DeviceID, Organization: []string{"VMR"}, OrganizationalUnit: []string{"device"}},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, caKey)
		if err != nil {
			t.Errorf("issue: %v", err)
			return
		}
		certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		sum := sha256.Sum256(der)
		out.certPEM, out.fp = certPEM, hex.EncodeToString(sum[:])
		_ = json.NewEncoder(w).Encode(estEnrollResponseJSON{
			DeviceID: in.DeviceID, DeviceCert: certPEM, CertFingerprint: out.fp,
		})
	}))
}

func TestCertRenewalStateThresholds(t *testing.T) {
	const life = 100 * 24 * time.Hour
	day := 24 * time.Hour
	cases := []struct {
		name    string
		age     time.Duration
		renew   bool
		overdue bool
	}{
		{"half life inert", 50 * day, false, false},
		{"79% inert", 79 * day, false, false},
		{"80% triggers", 80 * day, true, false},
		{"89% renews quietly", 89 * day, true, false},
		{"90% warns", 90 * day, true, true},
		{"99% overdue", 99 * day, true, true},
	}
	for _, c := range cases {
		certPEM, _ := makeTestCertPEMWithLifetime(t, "dev_renew", c.age, life)
		// Fresh clock: certs minted microseconds ago read a hair ABOVE
		// age/life, so the 80%/90% boundaries hold without flake while 79%
		// keeps a full day of margin below the threshold.
		consumed, renewDue, overdue, err := certRenewalState(certPEM, time.Now())
		if err != nil {
			t.Fatalf("%s: state must compute: %v", c.name, err)
		}
		if renewDue != c.renew || overdue != c.overdue {
			t.Fatalf("%s: consumed=%.4f renewDue=%v overdue=%v, want %v %v",
				c.name, consumed, renewDue, overdue, c.renew, c.overdue)
		}
	}
	for name, bad := range map[string]string{"empty": "", "garbage": "not-a-pem-block"} {
		if _, _, _, err := certRenewalState(bad, time.Now()); err == nil {
			t.Fatalf("%s cert must error (caller stays inert)", name)
		}
	}
}

func TestBuildEstSimpleRenewJSONShape(t *testing.T) {
	key := mustRSAKey(t, 2048)
	csrPEM, err := buildDeviceCSRPEM(key, "dev_abc123")
	if err != nil {
		t.Fatalf("build CSR: %v", err)
	}
	certPEM, _, _ := makeTestCertPEM(t, "dev_abc123")
	req, err := buildEstSimpleRenewJSON("https://vmr.local:3001/", "dev_abc123", csrPEM, certPEM, "")
	if err != nil {
		t.Fatalf("valid renew must build: %v", err)
	}
	if req.Method != http.MethodPost {
		t.Fatalf("simplereenroll must POST, got %s", req.Method)
	}
	if !strings.HasSuffix(req.URL.String(), "/api/v1/agent/est/simplereenroll") {
		t.Fatalf("unexpected renew target %s", req.URL.String())
	}
	var body map[string]string
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		t.Fatalf("body must be JSON: %v", err)
	}
	if body["deviceId"] != "dev_abc123" || body["csr"] != csrPEM || body["clientCert"] != certPEM {
		t.Fatal("renew envelope must carry device+csr+clientCert")
	}
	if _, ok := body["enrollToken"]; ok {
		t.Fatal("renew envelope must NOT carry an enroll token (the device cert is the credential)")
	}
	for name, args := range map[string][4]string{
		"empty base": {"  ", "dev_abc123", csrPEM, certPEM},
		"empty dev":  {"https://vmr.local:3001", "", csrPEM, certPEM},
		"bad csr":    {"https://vmr.local:3001", "dev_abc123", "garbage", certPEM},
		"bad cert":   {"https://vmr.local:3001", "dev_abc123", csrPEM, "not-a-cert"},
	} {
		if _, err := buildEstSimpleRenewJSON(args[0], args[1], args[2], args[3], ""); err == nil {
			t.Fatalf("%s must be rejected before any request is built", name)
		}
	}
}

func TestMaybeRenewBelowThresholdIsInert(t *testing.T) {
	var out renewIssued
	srv := renewTestServer(t, "unused-want", http.StatusOK, &out)
	defer srv.Close()
	t.Setenv("VMR_EST_URL", srv.URL)
	dir := t.TempDir()
	certPEM, keyPEM := makeTestCertPEMWithLifetime(t, "dev_calm", 50*24*time.Hour, 100*24*time.Hour)
	stageRenewDir(t, dir, certPEM, keyPEM, "pin-calm")
	snap := snapshotRenewDir(t, dir)
	if err := maybeRenewDeviceCert(Config{DataDir: dir}, "dev_calm"); err != nil {
		t.Fatalf("inert check must not error: %v", err)
	}
	if out.hits != 0 {
		t.Fatalf("below 80%% the agent must make no renewal calls (hits=%d)", out.hits)
	}
	assertRenewDirUnchanged(t, dir, snap)
	if _, ok := readCertRenewalOverdue(dir); ok {
		t.Fatal("inert check must not leave an overdue marker")
	}
}

func TestMaybeRenewTriggersAt80AndRotates(t *testing.T) {
	certPEM, keyPEM := makeTestCertPEMWithLifetime(t, "dev_due", 85*24*time.Hour, 100*24*time.Hour)
	var out renewIssued
	srv := renewTestServer(t, certPEM, http.StatusOK, &out)
	defer srv.Close()
	t.Setenv("VMR_EST_URL", srv.URL)
	dir := t.TempDir()
	stageRenewDir(t, dir, certPEM, keyPEM, "old-pin")
	// A stale overdue marker from an earlier outage must clear on success.
	if err := os.WriteFile(filepath.Join(dir, certRenewalOverdueMarker), []byte("stale\n"), 0600); err != nil {
		t.Fatalf("stage stale marker: %v", err)
	}
	keyBefore, _ := os.ReadFile(filepath.Join(dir, "device.key"))
	if err := maybeRenewDeviceCert(Config{DataDir: dir}, "dev_due"); err != nil {
		t.Fatalf("renewal at 85%% must succeed: %v", err)
	}
	if out.hits != 1 {
		t.Fatalf("exactly one renewal call expected, got %d", out.hits)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "device.crt")); string(got) != out.certPEM || out.certPEM == "" {
		t.Fatal("device.crt must rotate to the issued cert")
	}
	if pin, _ := os.ReadFile(filepath.Join(dir, "device_fingerprint")); strings.TrimSpace(string(pin)) != out.fp {
		t.Fatalf("pin must rotate to the new fingerprint, got %q", pin)
	}
	if keyAfter, _ := os.ReadFile(filepath.Join(dir, "device.key")); string(keyBefore) != string(keyAfter) {
		t.Fatal("renew must reuse the enrolled key, not mint a new one")
	}
	if _, ok := readCertRenewalOverdue(dir); ok {
		t.Fatal("successful renewal must clear the overdue marker")
	}
	if _, err := loadDeviceCertPair(dir); err != nil {
		t.Fatalf("dial pair must load after renew: %v", err)
	}
}

func TestMaybeRenewOverdueWarnsAndPersistsNothing(t *testing.T) {
	certPEM, keyPEM := makeTestCertPEMWithLifetime(t, "dev_late", 95*24*time.Hour, 100*24*time.Hour)
	var out renewIssued
	srv := renewTestServer(t, certPEM, http.StatusUnauthorized, &out)
	defer srv.Close()
	t.Setenv("VMR_EST_URL", srv.URL)
	dir := t.TempDir()
	stageRenewDir(t, dir, certPEM, keyPEM, "pin-late")
	snap := snapshotRenewDir(t, dir)
	// The error surfaces to the caller (which ignores it); the heartbeat
	// loop itself never breaks — proven by files/marker, not by a panic.
	if err := maybeRenewDeviceCert(Config{DataDir: dir}, "dev_late"); err == nil {
		t.Fatal("refused renewal must surface an error")
	}
	if out.hits != 1 {
		t.Fatalf("one renewal attempt expected, got %d", out.hits)
	}
	assertRenewDirUnchanged(t, dir, snap)
	m, ok := readCertRenewalOverdue(dir)
	if !ok || m == "" {
		t.Fatal(">=90% with failed renewal must leave a cert_renewal_overdue marker")
	}
	if !strings.Contains(m, "consumed=") {
		t.Fatalf("marker must carry the consumed fraction, got %q", m)
	}
}

func TestMaybeRenewFailureBelow90LeavesNoMarker(t *testing.T) {
	certPEM, keyPEM := makeTestCertPEMWithLifetime(t, "dev_retry", 85*24*time.Hour, 100*24*time.Hour)
	var out renewIssued
	srv := renewTestServer(t, certPEM, http.StatusInternalServerError, &out)
	defer srv.Close()
	t.Setenv("VMR_EST_URL", srv.URL)
	dir := t.TempDir()
	stageRenewDir(t, dir, certPEM, keyPEM, "pin-retry")
	snap := snapshotRenewDir(t, dir)
	if err := maybeRenewDeviceCert(Config{DataDir: dir}, "dev_retry"); err == nil {
		t.Fatal("failed renewal must surface an error")
	}
	assertRenewDirUnchanged(t, dir, snap)
	if _, ok := readCertRenewalOverdue(dir); ok {
		t.Fatal("below 90% a failed renewal must NOT set the overdue marker (quiet retry)")
	}
}

func TestMaybeRenewDisabledIsInert(t *testing.T) {
	t.Setenv("VMR_EST_URL", "")
	dir := t.TempDir()
	certPEM, keyPEM := makeTestCertPEMWithLifetime(t, "dev_off", 95*24*time.Hour, 100*24*time.Hour)
	stageRenewDir(t, dir, certPEM, keyPEM, "pin-off")
	snap := snapshotRenewDir(t, dir)
	// No server exists at all — any network attempt would error loudly, so a
	// nil return with untouched files proves full inertia even when overdue.
	if err := maybeRenewDeviceCert(Config{DataDir: dir}, "dev_off"); err != nil {
		t.Fatalf("disabled renewal must be silent nil: %v", err)
	}
	assertRenewDirUnchanged(t, dir, snap)
	if _, ok := readCertRenewalOverdue(dir); ok {
		t.Fatal("disabled renewal must not leave a marker")
	}
}

func TestDoEstRenewRefusalPersistsNothing(t *testing.T) {
	certPEM, keyPEM := makeTestCertPEMWithLifetime(t, "dev_nope", 85*24*time.Hour, 100*24*time.Hour)
	var out renewIssued
	srv := renewTestServer(t, certPEM, http.StatusUnauthorized, &out)
	defer srv.Close()
	t.Setenv("VMR_EST_URL", srv.URL)
	dir := t.TempDir()
	stageRenewDir(t, dir, certPEM, keyPEM, "pin-nope")
	snap := snapshotRenewDir(t, dir)
	if _, err := doEstRenew(Config{DataDir: dir}, "dev_nope"); err == nil {
		t.Fatal("refused renew must error")
	}
	assertRenewDirUnchanged(t, dir, snap)
	if _, ok := readCertRenewalOverdue(dir); ok {
		t.Fatal("doEstRenew itself never writes markers (only the cadence hook does)")
	}
	// Disabled renew touches nothing, not even an empty dir.
	t.Setenv("VMR_EST_URL", "")
	empty := t.TempDir()
	if _, err := doEstRenew(Config{DataDir: empty}, "dev_x"); err == nil {
		t.Fatal("disabled renew must error")
	}
	if entries, _ := os.ReadDir(empty); len(entries) != 0 {
		t.Fatalf("disabled renew must touch nothing, found %v", entries)
	}
}

// R2-04 (QA-03): EST rotations sign the declared-reclaim proof with a
// PRE-EXISTING result key (challenge = token jti on simpleenroll, pinned
// cert fingerprint on simplereenroll); without a stored key there is no
// proof to give and the server's keyless path applies.
func TestEstDeclaredProofSignsWithPreexistingResultKey(t *testing.T) {
	dir := t.TempDir()
	pub, _ := seedPreexistingResultKey(t, dir)
	key, _, err := loadOrGenerateDeviceKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := buildDeviceCSRPEM(key, "dev-est-proof")
	if err != nil {
		t.Fatal(err)
	}
	proof := estDeclaredProof(dir, "jti-est-1", "dev-est-proof", csrPEM)
	if proof == "" {
		t.Fatal("pre-existing result key must produce a proof")
	}
	sig, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil {
		t.Fatalf("proof must be raw base64url: %v", err)
	}
	block, _ := pem.Decode([]byte(csrPEM))
	fp, err := csrKeyFingerprint(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte("declared-reclaim-v1|jti-est-1|dev-est-proof|"+fp), sig) {
		t.Fatal("proof must verify over declared-reclaim-v1|challenge|deviceId|csrKeyFingerprint")
	}
	if got := estDeclaredProof(t.TempDir(), "jti-est-1", "dev-est-proof", csrPEM); got != "" {
		t.Fatalf("no stored result key must yield no proof, got %q", got)
	}
	if got := estDeclaredProof(dir, "", "dev-est-proof", csrPEM); got != "" {
		t.Fatalf("empty challenge must yield no proof, got %q", got)
	}
}
