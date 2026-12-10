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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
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

// estDeclaredProof signs the R2-04 reclaim text with a PRE-EXISTING result
// key when one is held (challenge = token jti on the token path, pinned
// cert fingerprint on the cert path); "" otherwise — loadResultIdentity
// mints (but does not persist) a fresh pair when none exists, and that
// minted key proves nothing about the registered one. Mirror of
// declaredReclaimProofText in backend lib/result-proof.ts.
func estDeclaredProof(dataDir, challenge, deviceID, csrPEM string) string {
	if strings.TrimSpace(challenge) == "" || strings.TrimSpace(deviceID) == "" {
		return ""
	}
	priv, _, existed, err := loadResultIdentity(dataDir)
	if err != nil || !existed {
		return ""
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return ""
	}
	fp, ferr := csrKeyFingerprint(block.Bytes)
	if ferr != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte("declared-reclaim-v1|"+challenge+"|"+deviceID+"|"+fp)))
}

// estEnrollRequestJSON is the simpleenroll envelope: token-authenticated CSR.
type estEnrollRequestJSON struct {
	EnrollToken   string `json:"enrollToken"`
	DeviceID      string `json:"deviceId"`
	CSR           string `json:"csr"`
	DeclaredProof string `json:"declaredProof,omitempty"`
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
// client from buildTransport (httpClient) - the SAME pinned transport every
// other server call uses, so EST cannot become a second, unpinned egress path,
// and fingerprintRoundTripper attaches the CURRENT device pin, which the
// server requires to match the enrolled binding.
func buildEstSimpleEnrollJSON(baseURL, enrollToken, deviceID, csrPEM, declaredProof string) (*http.Request, error) {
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
		EnrollToken:   strings.TrimSpace(enrollToken),
		DeviceID:      strings.TrimSpace(deviceID),
		CSR:           csrPEM,
		DeclaredProof: declaredProof,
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

// estReplyCarriesPrivateMaterial reports whether an enrollment reply contains
// any field that looks like DEVICE-HELD private key material.
//
// AG-001: the server never issues a device result private key. Result proofs
// (Task 4) are signed with a key the DEVICE generates and keeps; the server only
// ever receives the public half. EST is therefore not an alternate key-distribution
// channel: a reply that carries something resembling private material is a
// server-contract violation, and the agent refuses the whole reply rather than
// persisting a value it should never have received.
func estReplyCarriesPrivateMaterial(body []byte) bool {
	var probe map[string]interface{}
	if err := json.Unmarshal(body, &probe); err != nil {
		// Unparseable replies are rejected by the caller anyway; do not mask that
		// with a guess here.
		return false
	}
	for key := range probe {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "privatekey") || strings.Contains(lower, "private_key") || strings.Contains(lower, "secret") {
			return true
		}
	}
	return false
}

// parseEstEnrollResponse decodes the issuance reply; a missing cert or pin is
// an error (never persist a half-reply), and so is any hint of private key
// material in the reply.
func parseEstEnrollResponse(body []byte) (estEnrollResponseJSON, error) {
	var res estEnrollResponseJSON
	if err := json.Unmarshal(body, &res); err != nil {
		return res, fmt.Errorf("est: bad enroll reply: %w", err)
	}
	if estReplyCarriesPrivateMaterial(body) {
		return res, fmt.Errorf("est: enroll reply carries private key material; refusing it")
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
	proof := estDeclaredProof(cfg.DataDir, enrollTokenJTI(enrollToken), id, csrPEM)
	req, err := buildEstSimpleEnrollJSON(estEnrollURL(), enrollToken, id, csrPEM, proof)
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
	// Persist key (if fresh) + cert + rotated pin + result key, as ONE atomic
	// identity set. Garbage was already rejected by
	// parseEstEnrollResponse/persistDeviceCert above, so a bad reply can never
	// clobber a working pair. Shared by enroll (token credential) and renew
	// (cert credential).
	resultPrivate, resultPublic, resultReused, resultErr := loadResultIdentity(cfg.DataDir)
	resultFiles := map[string][]byte{}
	if resultErr == nil && resultReused {
		resultFiles = resultIdentityFiles(resultPrivate, resultPublic)
	}
	if err := persistIssuedPair(cfg.DataDir, key, reused, issued, resultFiles); err != nil {
		return "", err
	}
	// EST is not a second key-distribution channel: the same proof-of-possession
	// handshake a first enrollment uses, against a fresh device-bound challenge.
	ensureResultKeyRegistered(cfg, id)
	return strings.TrimSpace(issued.CertFingerprint), nil
}

// persistIssuedPair stores a freshly issued device identity next to the
// enrolled identity: the device key (ONLY when freshly minted — a reused
// enrolled key is already on disk and must never be rewritten), the device
// cert + CA chain, and the rotated fingerprint pin (the server just rebound the
// device row to the NEW fingerprint, so follow-up dials must present it
// — fallback header preserved, value rotated).
//
// AG-003: the result key and its fingerprint join the SAME atomic set. An EST
// rotation that persisted a cert without them would leave a device that can dial
// but can never prove a result — the fail-closed direction, but a silent one, so
// they are written together or not at all.
func persistIssuedPair(dataDir string, key *rsa.PrivateKey, reused bool, issued estEnrollResponseJSON, resultFiles map[string][]byte) error {
	identity := map[string][]byte{}
	if !reused {
		keyDER := x509.MarshalPKCS1PrivateKey(key)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
		identity["device.key"] = keyPEM
	}
	identity["device.crt"] = []byte(issued.DeviceCert)
	if strings.TrimSpace(issued.CaChain) != "" {
		identity["ca.crt"] = []byte(issued.CaChain)
	}
	identity["device_fingerprint"] = []byte(strings.TrimSpace(issued.CertFingerprint))
	for name, data := range resultFiles {
		identity[name] = data
	}
	if err := persistIdentitySet(dataDir, identity); err != nil {
		return fmt.Errorf("est: persist identity set: %w", err)
	}
	return nil
}

// ensureResultKeyRegistered makes sure the device's result key is registered
// with the server after an EST rotation. It fetches a fresh, device-bound
// challenge and redeems it — the same two-step handshake a first enrollment
// uses, so EST is not a second, weaker key-distribution path. Failure is logged
// and ignored: the device is enrolled, it just cannot claim a successful result
// until this succeeds.
func ensureResultKeyRegistered(cfg Config, deviceID string) {
	privateKey, publicKey, reused, err := loadResultIdentity(cfg.DataDir)
	if err != nil {
		log.Printf("est: result key unavailable: %v", err)
		return
	}
	if !reused {
		return // no stored key: nothing to register (and no private key to leak)
	}
	body, err := json.Marshal(map[string]string{"deviceId": deviceID})
	if err != nil {
		log.Printf("est: marshal challenge request: %v", err)
		return
	}
	resp, err := tryPost(cfg, "/api/v1/agent/result-key/challenge", body)
	if err != nil {
		log.Printf("est: result-key challenge failed: %v", err)
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	if resp.StatusCode >= 300 {
		log.Printf("est: result-key challenge refused (HTTP %d): %s", resp.StatusCode, truncate(string(raw), 200))
		return
	}
	var challenge struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &challenge); err != nil || strings.TrimSpace(challenge.Challenge) == "" {
		log.Printf("est: result-key challenge unreadable: %v", err)
		return
	}
	if err := registerResultKey(cfg, deviceID, challenge.Challenge, privateKey, publicKey); err != nil {
		log.Printf("est: result key not registered: %v", err)
		return
	}
	log.Printf("est: result key registered (fingerprint %s…)", resultKeyFingerprintHex(publicKey)[:16])
}

// --- Task 6: renewal automation (heartbeat cadence, no new timers/threads).
//
// WIRING: the runAgent heartbeat loop (main.go) calls maybeRenewDeviceCert
// once per iteration — same cadence as heartbeat/posture, same goroutine, no
// new timers, no new threads. The error return is advisory and MUST be
// ignored by the caller so renewal can never break the heartbeat loop.
//
//   - VMR_EST_URL unset → fully inert (existing enroll path unchanged).
//   - Stored cert lifetime <80% consumed → fully inert (no calls, no logs).
//   - >=80% consumed → simplereenroll with the CURRENT device cert as the
//     credential (a renewing agent holds no fresh enroll-token); rotate the
//     pair on 200 only — refusal/failure persists nothing.
//   - >=90% consumed with renewal still failing → loud local warning (log +
//     the cert_renewal_overdue DataDir marker, which the next posture
//     heartbeat can carry — no new protocol fields today; see
//     readCertRenewalOverdue for the one-line attach point).

// estAgentSimpleRenewPath is the VMR server's EST renewal endpoint (Task 6:
// cert-credential simpleenroll — same CSR validation + issuance as enroll,
// distinct device.cert_renewed audit server-side).
const estAgentSimpleRenewPath = "/api/v1/agent/est/simplereenroll"

// Renewal thresholds over consumed cert lifetime (fraction in [0,1+]).
const certRenewAtFraction = 0.80
const certOverdueAtFraction = 0.90

// certRenewalOverdueMarker is the DataDir state file written when the stored
// cert is >=90% consumed and renewal has not succeeded (and removed on the
// next successful renewal). Content is a timestamp + consumed fraction.
const certRenewalOverdueMarker = "cert_renewal_overdue"

// estRenewRequestJSON is the simplereenroll envelope: cert-credentialed CSR.
// No enroll token — the currently enrolled device cert IS the credential.
type estRenewRequestJSON struct {
	DeviceID      string `json:"deviceId"`
	CSR           string `json:"csr"`
	ClientCert    string `json:"clientCert"`
	DeclaredProof string `json:"declaredProof,omitempty"`
}

// buildEstSimpleRenewJSON assembles the cert-credentialed simplereenroll POST
// against baseURL (VMR_EST_URL when set). The caller sends it with the pinned
// client from buildTransport (httpClient) - the same pinned transport as
// simpleenroll - and fingerprintRoundTripper attaches the CURRENT device pin
// alongside, which the server accepts on the token path and ignores on the
// cert path.
func buildEstSimpleRenewJSON(baseURL, deviceID, csrPEM, clientCertPEM, declaredProof string) (*http.Request, error) {
	if strings.TrimSpace(baseURL) == "" {
		return nil, fmt.Errorf("est: no server URL (set VMR_EST_URL to enable EST renew)")
	}
	if strings.TrimSpace(deviceID) == "" {
		return nil, fmt.Errorf("est: device id required")
	}
	if err := validateCSRForDevice(csrPEM, deviceID); err != nil {
		return nil, err
	}
	if block, _ := pem.Decode([]byte(clientCertPEM)); block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("est: clientCert credential must be a PEM certificate (renew with the currently enrolled cert)")
	}
	target := strings.TrimRight(strings.TrimSpace(baseURL), "/") + estAgentSimpleRenewPath
	body, err := json.Marshal(estRenewRequestJSON{
		DeviceID:      strings.TrimSpace(deviceID),
		CSR:           csrPEM,
		ClientCert:    clientCertPEM,
		DeclaredProof: declaredProof,
	})
	if err != nil {
		return nil, fmt.Errorf("est: marshal renew request: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("est: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// certLifetimeConsumed returns the fraction of the leaf cert's lifetime
// consumed at now: (now-NotBefore)/(NotAfter-NotBefore). Values >1 mean the
// cert is expired; negative means not-yet-valid (clock skew). Unparseable
// input is an error — callers stay inert rather than guessing.
func certLifetimeConsumed(certPEM string, now time.Time) (float64, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return 0, fmt.Errorf("est: no device certificate PEM to measure")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, fmt.Errorf("est: unparseable device certificate: %w", err)
	}
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	if life <= 0 {
		return 0, fmt.Errorf("est: device certificate has non-positive lifetime")
	}
	return now.Sub(leaf.NotBefore).Seconds() / life.Seconds(), nil
}

// certRenewalState is the pure renewal decision over the stored cert:
// renewDue at >=80% consumed lifetime, overdue at >=90%. Not-yet-valid
// (negative, clock skew) clamps to fresh/inert.
func certRenewalState(certPEM string, now time.Time) (consumed float64, renewDue, overdue bool, err error) {
	consumed, err = certLifetimeConsumed(certPEM, now)
	if err != nil {
		return 0, false, false, err
	}
	if consumed < 0 {
		consumed = 0
	}
	return consumed, consumed >= certRenewAtFraction, consumed >= certOverdueAtFraction, nil
}

// certRenewalOverduePath resolves the overdue marker file in the DataDir.
func certRenewalOverduePath(dataDir string) string {
	return filepath.Join(dataDir, certRenewalOverdueMarker)
}

// markCertRenewalOverdue records the overdue state (timestamp + consumed
// fraction, 0600). Best-effort: a marker write must never fail renewal.
func markCertRenewalOverdue(dataDir string, consumed float64) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	_ = os.MkdirAll(dataDir, 0700)
	_ = os.WriteFile(certRenewalOverduePath(dataDir),
		[]byte(time.Now().UTC().Format(time.RFC3339)+" consumed="+fmt.Sprintf("%.3f", consumed)+"\n"), 0600)
}

// clearCertRenewalOverdue removes the overdue marker after a successful
// renewal (absent file is fine).
func clearCertRenewalOverdue(dataDir string) {
	_ = os.Remove(certRenewalOverduePath(dataDir))
}

// readCertRenewalOverdue reports whether the overdue marker is set and its
// content. Attach point for a future heartbeat/posture field: one line in
// heartbeat() — `if m, ok := readCertRenewalOverdue(cfg); ok { hb["certRenewalOverdue"] = m }`
// — with no other protocol change.
func readCertRenewalOverdue(dataDir string) (string, bool) {
	b, err := os.ReadFile(certRenewalOverduePath(dataDir))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// doEstRenew runs the renewal flow: current device cert (credential) + fresh
// CSR (reused enrolled key when present) -> simplereenroll -> persist the new
// pair next to the identity. Follow-up dials pick the new pair up exactly as
// after enroll. Inert unless VMR_EST_URL is set. Refusal/failure persists
// nothing: key/cert/pin writes happen ONLY after a parsed 200 issuance.
func doEstRenew(cfg Config, deviceID string) (string, error) {
	if !isEstEnabled() {
		return "", fmt.Errorf("est: disabled (set VMR_EST_URL to enable EST renew)")
	}
	id := strings.TrimSpace(deviceID)
	if id == "" {
		return "", fmt.Errorf("est: device id required (enroll first)")
	}
	// The credential is the CURRENT device cert — a renewing agent holds no
	// fresh enroll token. Missing/unreadable cert = nothing to renew with
	// (enrollment is a separate flow); touch nothing.
	credPEM, err := os.ReadFile(filepath.Join(cfg.DataDir, "device.crt"))
	if err != nil || len(bytes.TrimSpace(credPEM)) == 0 {
		return "", fmt.Errorf("est: no device cert to renew with (enroll first)")
	}
	if block, _ := pem.Decode(credPEM); block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("est: stored device cert is not PEM (enroll first)")
	}
	key, reused, err := loadOrGenerateDeviceKey(cfg.DataDir)
	if err != nil {
		return "", err
	}
	csrPEM, err := buildDeviceCSRPEM(key, id)
	if err != nil {
		return "", err
	}
	// R2-04: cert-path challenge is the presented cert's fingerprint (the
	// pin the server verified) — sha256 of its DER, as everywhere else.
	proof := ""
	if block, _ := pem.Decode(credPEM); block != nil {
		sum := sha256.Sum256(block.Bytes)
		proof = estDeclaredProof(cfg.DataDir, hex.EncodeToString(sum[:]), id, csrPEM)
	}
	req, err := buildEstSimpleRenewJSON(estEnrollURL(), id, csrPEM, string(credPEM), proof)
	if err != nil {
		return "", err
	}
	resp, err := httpClient(cfg).Do(req)
	if err != nil {
		return "", fmt.Errorf("est: simplereenroll transport failed: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("est: server refused renew (HTTP %d): %s", resp.StatusCode, truncate(string(b), 200))
	}
	issued, err := parseEstEnrollResponse(b)
	if err != nil {
		return "", err
	}
	if err := persistIssuedPair(cfg.DataDir, key, reused, issued, renewalResultFiles(cfg)); err != nil {
		return "", err
	}
	ensureResultKeyRegistered(cfg, id)
	clearCertRenewalOverdue(cfg.DataDir)
	return strings.TrimSpace(issued.CertFingerprint), nil
}

// renewalResultFiles is the result-key half of a renewal's identity set. A
// device that holds no result key renews exactly as before - it simply cannot
// claim a successful result, which is the fail-closed direction.
func renewalResultFiles(cfg Config) map[string][]byte {
	privateKey, publicKey, reused, err := loadResultIdentity(cfg.DataDir)
	if err != nil || !reused {
		return map[string][]byte{}
	}
	return resultIdentityFiles(privateKey, publicKey)
}

// maybeRenewDeviceCert is the heartbeat-cadence renewal hook: call it once
// per heartbeat-loop iteration. It performs NO waiting and spawns NO
// goroutines — the loop's own cadence is the schedule. Below 80% consumed
// lifetime (or with EST disabled / no stored cert) it is fully inert: no
// network calls, no logs, no disk writes. At >=80% it attempts exactly one
// renewal; at >=90% with renewal still failing it warns loud (log + overdue
// marker). The returned error is advisory — the heartbeat loop MUST ignore
// it so renewal can never break liveness.
func maybeRenewDeviceCert(cfg Config, deviceID string) error {
	if !isEstEnabled() {
		return nil
	}
	if strings.TrimSpace(deviceID) == "" {
		return nil
	}
	credPEM, err := os.ReadFile(filepath.Join(cfg.DataDir, "device.crt"))
	if err != nil {
		return nil // never EST-enrolled: enrollment is a separate flow
	}
	consumed, renewDue, overdue, err := certRenewalState(string(credPEM), time.Now())
	if err != nil {
		return nil // unreadable lifetime: stay silent, stay inert
	}
	if !renewDue {
		return nil // below 80%: fully inert (no calls, no logs)
	}
	if _, err := doEstRenew(cfg, deviceID); err != nil {
		// Refusal/failure persisted nothing (doEstRenew writes only after a
		// parsed 200) — record loudly only when overdue, else one quiet line
		// so a failing server does not spam the log every ~30s per device.
		if overdue {
			log.Printf("est: WARNING device certificate %.0f%% consumed and renewal failed (%v) — renew soon or the agent loses its mTLS identity; marker %s set", consumed*100, err, certRenewalOverdueMarker)
			markCertRenewalOverdue(cfg.DataDir, consumed)
		} else {
			log.Printf("est: cert renewal failed (%v) — will retry on a later heartbeat", err)
		}
		return err
	}
	return nil
}
