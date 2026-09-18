// Task 6 Phase B — EST enroll skeleton (env-gated, Go stdlib only).
//
// Spec L82: first run generates a keypair, sends a CSR, and the server issues
// the device cert (EST-over-HTTPS). Repo reality: enrollment today is the
// OTK-JWT + CSR JSON enroll endpoint, and mTLS on the agent side already
// works through buildTransport (stdlib crypto/tls loading device.crt /
// device.key with the pinned server SPKI).
//
// This file adds the EST half WITHOUT touching the current path:
//   - VMR_EST_URL unset (default) → everything here is inert; enroll,
//     heartbeat and device-cert dial behave byte-identically to before.
//   - VMR_EST_URL set → buildEstEnrollRequest assembles the RFC 7030
//     simpleenroll POST (application/pkcs10); the caller (a future enroll
//     step, not wired yet) performs it with the pinned client from
//     buildTransport. CSR validation is strict: garbage never hits the wire.
//
// Zero-dep rule: crypto/tls, crypto/x509, encoding/pem, net/http only.

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// estSimpleEnrollPath is the RFC 7030 simpleenroll endpoint path.
const estSimpleEnrollPath = "/.well-known/est/simpleenroll"

// estEnrollURL returns the trimmed VMR_EST_URL, or "" when EST is off (default).
func estEnrollURL() string {
	return strings.TrimSpace(os.Getenv("VMR_EST_URL"))
}

// isEstEnabled reports whether the EST enroll path is configured.
func isEstEnabled() bool {
	return estEnrollURL() != ""
}

// validateCSRPEM parses and strictly validates a PEM-encoded PKCS#10 CSR.
// It mirrors the server-side expectation (pki.go issueDeviceCert verifies the
// CSR self-signature before signing) so a bad CSR fails locally, fast.
func validateCSRPEM(csrPEM string) error {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return fmt.Errorf("est: no PEM block in CSR")
	}
	if block.Type != "CERTIFICATE REQUEST" {
		return fmt.Errorf("est: expected CERTIFICATE REQUEST PEM block, got %q", block.Type)
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return fmt.Errorf("est: unparseable CSR: %w", err)
	}
	if err := req.CheckSignature(); err != nil {
		return fmt.Errorf("est: CSR signature invalid: %w", err)
	}
	return nil
}

// buildEstEnrollRequest assembles the RFC 7030 simpleenroll POST for csrPEM
// against baseURL (VMR_EST_URL when set). The caller sends it with the pinned
// transport; auth (HTTP basic with the enrollment OTK) is attached by the
// caller once the EST step is wired into enroll.
func buildEstEnrollRequest(baseURL, csrPEM string) (*http.Request, error) {
	if strings.TrimSpace(baseURL) == "" {
		return nil, fmt.Errorf("est: no server URL (set VMR_EST_URL to enable EST enroll)")
	}
	if err := validateCSRPEM(csrPEM); err != nil {
		return nil, err
	}
	target := strings.TrimRight(strings.TrimSpace(baseURL), "/") + estSimpleEnrollPath
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewBufferString(csrPEM))
	if err != nil {
		return nil, fmt.Errorf("est: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Accept", "application/pkcs7-mime")
	return req, nil
}

// deviceCertPaths resolves the device-cert dial pair: explicit config paths
// win, otherwise the enrolled DataDir/device.crt + device.key defaults. This
// mirrors the selection inside buildTransport — the two must never drift
// (a cert buildTransport would load but EST would not present, or vice versa).
func deviceCertPaths(cfg Config) (certPath, keyPath string) {
	if cfg.DeviceCertPath != "" && cfg.DeviceKeyPath != "" {
		return cfg.DeviceCertPath, cfg.DeviceKeyPath
	}
	return filepath.Join(cfg.DataDir, "device.crt"), filepath.Join(cfg.DataDir, "device.key")
}

// loadDeviceCertPair loads the device-cert dial pair with Go stdlib only
// (the mTLS client-identity primitive). Missing/unreadable files are an
// error — callers fall back to the fingerprint-header identity, exactly as
// buildTransport does today when no pair exists.
func loadDeviceCertPair(dataDir string) (tls.Certificate, error) {
	certPath := filepath.Join(dataDir, "device.crt")
	keyPath := filepath.Join(dataDir, "device.key")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("est: no device cert pair in %s: %w", dataDir, err)
	}
	return cert, nil
}
