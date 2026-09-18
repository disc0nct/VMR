// Task 6 Phase B — EST enroll skeleton tests (stdlib only, no network).
//
// Hermetic: CSR fixtures are generated in-test with crypto/rsa + x509 (no
// fixture files, no server). Env is scoped per-test with t.Setenv.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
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
	req, err := buildEstSimpleEnrollJSON("https://vmr.local:3001/", "tok123", "dev_abc123", csrPEM)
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
		if _, err := buildEstSimpleEnrollJSON(args[0], args[1], args[2], args[3]); err == nil {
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
