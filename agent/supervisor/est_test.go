// Task 6 Phase B — EST enroll skeleton tests (stdlib only, no network).
//
// Hermetic: CSR fixtures are generated in-test with crypto/rsa + x509 (no
// fixture files, no server). Env is scoped per-test with t.Setenv.

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"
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
