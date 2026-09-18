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
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// estSimpleEnrollPath is the RFC 7030 simpleenroll endpoint path.
const estSimpleEnrollPath = "/.well-known/est/simpleenroll"

// estAgentSimpleEnrollPath is the VMR server's EST endpoint (Task 2 wiring:
// PKCS#10 in, device cert PEM out, enroll-token authenticated). The RFC path
// above stays for gateway-compat; the agent dials THIS path.
const estAgentSimpleEnrollPath = "/api/v1/agent/est/simpleenroll"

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

// --- Task 2 wiring: key -> CSR (device-id subject) -> simpleenroll -> persist.
// Zero-dep (stdlib only); the fingerprint header stays on every request via
// fingerprintRoundTripper, so migration-mode dials keep working before AND
// after the cert lands (Task-1 gate contract 403/404/401/503 untouched).
// Numeric build-family routing, kernel refusal and Ed25519 paths are untouched.

// generateDeviceKey mints the RSA-2048 device key (same strength as enroll()).
func generateDeviceKey() (*rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("est: keygen failed: %w", err)
	}
	return key, nil
}

// buildDeviceCSRPEM builds a PKCS#10 CSR whose subject binds the device id
// (CN=deviceID, O=VMR, OU=device — the same subject enroll() stamps).
// Empty and wildcard ids are rejected locally so garbage never hits the wire.
func buildDeviceCSRPEM(key *rsa.PrivateKey, deviceID string) (string, error) {
	id := strings.TrimSpace(deviceID)
	if id == "" {
		return "", fmt.Errorf("est: refusing CSR with empty subject (device id required)")
	}
	if strings.Contains(id, "*") {
		return "", fmt.Errorf("est: refusing CSR with wildcard subject %q", id)
	}
	if key == nil {
		return "", fmt.Errorf("est: nil device key")
	}
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:         id,
			Organization:       []string{"VMR"},
			OrganizationalUnit: []string{"device"},
		},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return "", fmt.Errorf("est: CSR create failed: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// validateCSRForDevice is the agent-side mirror of the server's strict CSR
// validation: parseable PKCS#10, valid self-signature, RSA>=2048 or ECDSA
// P-256+, subject CN exactly deviceID, no wildcards/empty subjects.
func validateCSRForDevice(csrPEM, deviceID string) error {
	id := strings.TrimSpace(deviceID)
	if id == "" {
		return fmt.Errorf("est: device id required for CSR validation")
	}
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
	switch pub := req.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N == nil || pub.N.BitLen() < 2048 {
			return fmt.Errorf("est: RSA key too weak (minimum 2048 bits)")
		}
	case *ecdsa.PublicKey:
		if pub.Curve == nil || pub.Curve.Params().BitSize < 256 {
			return fmt.Errorf("est: ECDSA curve too weak (minimum P-256)")
		}
	default:
		return fmt.Errorf("est: unsupported CSR public key type %T (RSA or ECDSA required)", req.PublicKey)
	}
	cn := strings.TrimSpace(req.Subject.CommonName)
	if cn == "" {
		return fmt.Errorf("est: CSR subject CN is required")
	}
	if strings.Contains(cn, "*") {
		return fmt.Errorf("est: wildcard CSR subjects are not permitted")
	}
	if cn != id {
		return fmt.Errorf("est: CSR subject CN %q must equal device id %q", cn, id)
	}
	return nil
}

// estEnrollRequestJSON is the simpleenroll envelope: token-authenticated CSR.
type estEnrollRequestJSON struct {
	EnrollToken string `json:"enrollToken"`
	DeviceID    string `json:"deviceId"`
	CSR         string `json:"csr"`
}

// estEnrollResponseJSON is the server's issuance reply (PEM fields).
type estEnrollResponseJSON struct {
	DeviceID        string `json:"deviceId"`
	DeviceCert      string `json:"deviceCert"`
	CaChain         string `json:"caChain"`
	CertFingerprint string `json:"certFingerprint"`
	ExpiresAt       string `json:"expiresAt"`
}

// buildEstSimpleEnrollJSON assembles the token-authenticated simpleenroll POST
// against baseURL (VMR_EST_URL when set). The caller sends it with the pinned
// client from buildTransport — fingerprintRoundTripper attaches the CURRENT
// device pin, which the server requires to match the enrolled binding.
func buildEstSimpleEnrollJSON(baseURL, enrollToken, deviceID, csrPEM string) (*http.Request, error) {
	if strings.TrimSpace(baseURL) == "" {
		return nil, fmt.Errorf("est: no server URL (set VMR_EST_URL to enable EST enroll)")
	}
	if strings.TrimSpace(enrollToken) == "" {
		return nil, fmt.Errorf("est: enroll token required (never pre-auth)")
	}
	if strings.TrimSpace(deviceID) == "" {
		return nil, fmt.Errorf("est: device id required")
	}
	if err := validateCSRForDevice(csrPEM, deviceID); err != nil {
		return nil, err
	}
	target := strings.TrimRight(strings.TrimSpace(baseURL), "/") + estAgentSimpleEnrollPath
	body, err := json.Marshal(estEnrollRequestJSON{
		EnrollToken: strings.TrimSpace(enrollToken),
		DeviceID:    strings.TrimSpace(deviceID),
		CSR:         csrPEM,
	})
	if err != nil {
		return nil, fmt.Errorf("est: marshal enroll request: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("est: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// parseEstEnrollResponse decodes the issuance reply; a missing cert or pin is
// an error (never persist a half-reply).
func parseEstEnrollResponse(body []byte) (estEnrollResponseJSON, error) {
	var res estEnrollResponseJSON
	if err := json.Unmarshal(body, &res); err != nil {
		return res, fmt.Errorf("est: bad enroll reply: %w", err)
	}
	if strings.TrimSpace(res.DeviceCert) == "" {
		return res, fmt.Errorf("est: enroll reply carries no device cert")
	}
	if strings.TrimSpace(res.CertFingerprint) == "" {
		return res, fmt.Errorf("est: enroll reply carries no cert fingerprint")
	}
	if block, _ := pem.Decode([]byte(res.DeviceCert)); block == nil || block.Type != "CERTIFICATE" {
		return res, fmt.Errorf("est: enroll reply device cert is not PEM")
	} else if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return res, fmt.Errorf("est: enroll reply device cert unparseable: %w", err)
	}
	return res, nil
}

// persistDeviceCert stores the issued cert next to the identity
// (DataDir/device.crt, 0600; plus DataDir/ca.crt when a chain is supplied).
// Garbage is rejected BEFORE any write so a bad reply can never clobber a
// working pair.
func persistDeviceCert(dataDir, certPEM, caChainPEM string) error {
	if strings.TrimSpace(dataDir) == "" {
		return fmt.Errorf("est: data dir required")
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("est: refusing to persist non-PEM device cert")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return fmt.Errorf("est: refusing to persist unparseable device cert: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("est: data dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "device.crt"), []byte(certPEM), 0600); err != nil {
		return fmt.Errorf("est: persist device.crt: %w", err)
	}
	if strings.TrimSpace(caChainPEM) != "" {
		if err := os.WriteFile(filepath.Join(dataDir, "ca.crt"), []byte(caChainPEM), 0644); err != nil {
			return fmt.Errorf("est: persist ca.crt: %w", err)
		}
	}
	return nil
}

// loadOrGenerateDeviceKey reuses the enrolled DataDir/device.key when it
// parses, otherwise mints a fresh RSA-2048 key (returned unpersisted — the
// caller persists it only after the server issues against its CSR, so a
// failed enroll never clobbers a working key).
func loadOrGenerateDeviceKey(dataDir string) (*rsa.PrivateKey, bool, error) {
	if b, err := os.ReadFile(filepath.Join(dataDir, "device.key")); err == nil {
		if block, _ := pem.Decode(b); block != nil {
			var key *rsa.PrivateKey
			if block.Type == "RSA PRIVATE KEY" {
				key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
			} else if block.Type == "PRIVATE KEY" {
				var anyKey any
				if anyKey, err = x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
					var ok bool
					key, ok = anyKey.(*rsa.PrivateKey)
					if !ok {
						err = fmt.Errorf("non-RSA PKCS#8 key")
					}
				}
			} else {
				err = fmt.Errorf("unexpected PEM type %q", block.Type)
			}
			if err == nil && key != nil {
				return key, true, nil
			}
		}
	}
	key, err := generateDeviceKey()
	if err != nil {
		return nil, false, err
	}
	return key, false, nil
}

// doEstEnroll runs the full enroll flow: key -> CSR (device-id subject) ->
// simpleenroll (enroll-token authenticated) -> persist cert next to the
// identity. Follow-up dials pick the new pair up automatically: buildTransport
// loads DataDir/device.crt+key when present, and the fingerprint header
// (device_fingerprint, rotated here to the new pin) stays attached as the
// migration fallback. Inert unless VMR_EST_URL is set; EST binds to an
// ALREADY-enrolled device id (it rotates the binding, never creates one).
func doEstEnroll(cfg Config, deviceID, enrollToken string) (string, error) {
	if !isEstEnabled() {
		return "", fmt.Errorf("est: disabled (set VMR_EST_URL to enable EST enroll)")
	}
	id := strings.TrimSpace(deviceID)
	if id == "" {
		return "", fmt.Errorf("est: device id required (enroll first)")
	}
	if strings.TrimSpace(enrollToken) == "" {
		return "", fmt.Errorf("est: enroll token required (never pre-auth)")
	}
	key, reused, err := loadOrGenerateDeviceKey(cfg.DataDir)
	if err != nil {
		return "", err
	}
	csrPEM, err := buildDeviceCSRPEM(key, id)
	if err != nil {
		return "", err
	}
	req, err := buildEstSimpleEnrollJSON(estEnrollURL(), enrollToken, id, csrPEM)
	if err != nil {
		return "", err
	}
	resp, err := httpClient(cfg).Do(req)
	if err != nil {
		return "", fmt.Errorf("est: simpleenroll transport failed: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("est: server refused (HTTP %d): %s", resp.StatusCode, truncate(string(b), 200))
	}
	issued, err := parseEstEnrollResponse(b)
	if err != nil {
		return "", err
	}
	if !reused {
		keyDER := x509.MarshalPKCS1PrivateKey(key)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
		if err := os.WriteFile(filepath.Join(cfg.DataDir, "device.key"), keyPEM, 0600); err != nil {
			return "", fmt.Errorf("est: persist device.key: %w", err)
		}
	}
	if err := persistDeviceCert(cfg.DataDir, issued.DeviceCert, issued.CaChain); err != nil {
		return "", err
	}
	// Rotate the fingerprint pin file alongside the cert: the server just
	// rebound the device row to the NEW fingerprint, so follow-up dials must
	// present it (fallback header preserved, value rotated).
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "device_fingerprint"), []byte(strings.TrimSpace(issued.CertFingerprint)), 0600); err != nil {
		return "", fmt.Errorf("est: persist device_fingerprint: %w", err)
	}
	return strings.TrimSpace(issued.CertFingerprint), nil
}
