package main

// P1 Task 4 / BE-007 — agent half of the one-time enrollment claim.
//
// The server now consumes an enrollment token exactly once, durably: a second
// use of a spent token answers 409 and a failed enrollment transaction answers
// 503 with a bounded retry reference. Both are REFUSALS, and the agent's job on
// a refusal is to end up exactly where it started — no device key, no
// certificate, no pin.
//
// That is the failure this file locks. A device that persisted a certificate it
// received from a refused request, or worse, treated the refusal as success and
// ran with a stub identity, reports results the platform can never verify and
// looks enrolled in the console while being nothing of the sort. The agent
// already refuses to persist on any non-2xx; this makes the new refusal codes
// part of the tested contract instead of an accident of the status check.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// enrollmentRefusalServer answers every enrollment POST with the given status
// and body, and records the requests it saw.
func enrollmentRefusalServer(t *testing.T, status int, body string) (*httptest.Server, *int) {
	t.Helper()
	seen := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen++
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// deviceIdentityFiles are the artifacts that make a device look enrolled.
var deviceIdentityFiles = []string{"device.key", "device.crt", "ca.crt", "device_fingerprint"}

func assertNoDeviceIdentity(t *testing.T, dir string) {
	t.Helper()
	for _, name := range deviceIdentityFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Fatalf("refused enrollment must persist no %s (a half-enrolled device is worse than none)", name)
		}
	}
}

func TestEnrollmentClaimConflictPersistsNothing(t *testing.T) {
	isolateEnroll(t)
	// 409 ENROLLMENT_CLAIM_CONSUMED: this one-time token already enrolled a
	// device, so this request may not create a second identity.
	srv, seen := enrollmentRefusalServer(t, http.StatusConflict,
		`{"error":"enrollment token already consumed","code":"ENROLLMENT_CLAIM_CONSUMED"}`)
	dir := t.TempDir()
	id, _, _, err := enroll(Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: "one-time-token"})
	if err == nil {
		t.Fatal("a consumed enrollment token must fail the enrollment, never return nil error")
	}
	if !strings.Contains(err.Error(), "409") {
		t.Fatalf("the error must carry the refusal status for the operator log, got: %v", err)
	}
	if !isStubIdentity(id) {
		t.Fatalf("a refused enrollment must keep the stub identity marker, got %q", id)
	}
	if *seen != 1 {
		t.Fatalf("exactly one enrollment attempt must reach the server, got %d", *seen)
	}
	assertNoDeviceIdentity(t, dir)
}

func TestEnrollmentClaimRetryReferencePersistsNothing(t *testing.T) {
	isolateEnroll(t)
	// 503 + a bounded retryRef: the server's transaction did not commit, so the
	// device must be left un-enrolled and re-runnable rather than half-written.
	srv, _ := enrollmentRefusalServer(t, http.StatusServiceUnavailable,
		`{"error":"enrollment did not commit","code":"ENROLLMENT_PERSIST_FAILED","retryRef":"a1b2c3d4e5f6"}`)
	dir := t.TempDir()
	id, _, _, err := enroll(Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: "one-time-token"})
	if err == nil {
		t.Fatal("a failed enrollment transaction must fail the enrollment, never return nil error")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("the error must carry the refusal status, got: %v", err)
	}
	if isStubIdentity(id) == false {
		t.Fatalf("a refused enrollment must never return a real-looking device id, got %q", id)
	}
	assertNoDeviceIdentity(t, dir)
}

func TestEnrollmentRefusalLeavesARetryableAgent(t *testing.T) {
	isolateEnroll(t)
	// The device keypair is minted per attempt and never persisted on refusal,
	// so a later attempt with a FRESH token is a clean first enrollment rather
	// than a resume of a state the server never accepted.
	refused, _ := enrollmentRefusalServer(t, http.StatusConflict,
		`{"error":"enrollment token already consumed","code":"ENROLLMENT_CLAIM_CONSUMED"}`)
	dir := t.TempDir()
	if _, _, _, err := enroll(Config{ServerURL: refused.URL, DataDir: dir, EnrollToken: "spent-token"}); err == nil {
		t.Fatal("expected the refused enrollment to fail")
	}
	assertNoDeviceIdentity(t, dir)

	// The failover pool memoizes the first Config it ever sees, so the retry
	// needs a fresh pool to dial the accepting server at all.
	isolateEnroll(t)
	accepted, seen := enrollmentRefusalServer(t, http.StatusOK,
		`{"deviceId":"dev_retry_ok","hostId":"HOST-retry-12345678","serverPublicKey":"key","certFingerprint":"fp"}`)
	id, pub, fp, err := enroll(Config{ServerURL: accepted.URL, DataDir: dir, EnrollToken: "fresh-token"})
	if err != nil {
		t.Fatalf("a fresh token must still enroll after a refusal: %v", err)
	}
	if id != "dev_retry_ok" || pub != "key" || fp != "fp" {
		t.Fatalf("retry enrolled the wrong identity: %q %q %q", id, pub, fp)
	}
	if got := loadConfig(filepath.Join(dir, "config.json")); got.HostID != "HOST-retry-12345678" {
		t.Fatalf("enrollment must persist the server-issued Host ID, got %q", got.HostID)
	}
	if isStubIdentity(id) {
		t.Fatalf("a committed enrollment must not be a stub: %q", id)
	}
	if *seen != 1 {
		t.Fatalf("the retry must reach the server exactly once, got %d", *seen)
	}
	if _, err := os.Stat(filepath.Join(dir, "device.key")); err != nil {
		t.Fatalf("a committed enrollment must persist the device key: %v", err)
	}
}

// Declared re-enrollment: an agent that already holds an issued device id
// (persisted in config.json at enroll time — the one identity artifact the
// 404 wipe spares) declares it on the next enroll so the server rotates the
// cert onto the SAME row instead of minting a duplicate host per wipe /
// reinstall cycle (measured live: two ubuntu-server rows for one VM). The
// declaration binds the CSR subject: CN must equal the device id exactly
// (server-side pki.ts CSR_SUBJECT_MISMATCH otherwise).
func TestEnrollDeclaresPersistedDeviceID(t *testing.T) {
	isolateEnroll(t)
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/enroll" {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
		}
		w.Write([]byte(`{"deviceId":"dev-declared-1","hostId":"HOST-x-1","serverPublicKey":"key","certFingerprint":"fp"}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	cfg := Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: "fresh-token", DeviceID: "dev-declared-1"}
	id, _, _, err := enroll(cfg)
	if err != nil {
		t.Fatalf("declared re-enroll must succeed against a 200 stub: %v", err)
	}
	if id != "dev-declared-1" {
		t.Fatalf("server-issued id must come back, got %q", id)
	}
	if gotBody["deviceId"] != "dev-declared-1" {
		t.Fatalf("enroll body must declare the persisted device id, got %q (body keys: %v)", gotBody["deviceId"], gotBody)
	}
	block, _ := pem.Decode([]byte(gotBody["csr"]))
	if block == nil {
		t.Fatal("enroll body must carry a PEM CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("CSR must parse: %v", err)
	}
	if csr.Subject.CommonName != "dev-declared-1" {
		t.Fatalf("declared enroll must bind CSR CN to the device id, got %q", csr.Subject.CommonName)
	}
	// The declaration source for the NEXT wipe cycle: config.json in the
	// data dir must carry deviceId after a committed enrollment.
	if got := loadConfig(filepath.Join(dir, "config.json")); got.DeviceID != "dev-declared-1" {
		t.Fatalf("enrollment must persist deviceId into config.json, got %q", got.DeviceID)
	}
}

// First enrollment (nothing persisted yet) declares nothing and keeps the
// hostname CN — the pre-existing contract, unchanged.
func TestEnrollFirstTimeDeclaresNothing(t *testing.T) {
	isolateEnroll(t)
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/enroll" {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
		}
		w.Write([]byte(`{"deviceId":"dev-first-1","hostId":"HOST-first-1","serverPublicKey":"key","certFingerprint":"fp"}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	if _, _, _, err := enroll(Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: "fresh-token"}); err != nil {
		t.Fatalf("first enroll must succeed: %v", err)
	}
	if _, declared := gotBody["deviceId"]; declared {
		t.Fatalf("first enrollment must NOT declare a device id, got %q", gotBody["deviceId"])
	}
	block, _ := pem.Decode([]byte(gotBody["csr"]))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("CSR must parse: %v", err)
	}
	hostname, _ := os.Hostname()
	if csr.Subject.CommonName != hostname {
		t.Fatalf("first enrollment CN must stay the hostname, got %q want %q", csr.Subject.CommonName, hostname)
	}
	// But the issued id IS persisted for the next cycle.
	if got := loadConfig(filepath.Join(dir, "config.json")); got.DeviceID != "dev-first-1" {
		t.Fatalf("first enrollment must persist the issued deviceId, got %q", got.DeviceID)
	}
}

// R2-01: the persisted id may live ONLY in <dataDir>/config.json (that is
// where persistConfig writes it) while the caller's cfg came from a
// different -config path — enroll() must adopt it before declaring, or the
// default console layout re-enrolls undeclared after an identity wipe and
// mints a duplicate row. No device_id file either (the wipe removed it).
func TestEnrollAdoptsDeviceIDFromDataDirConfig(t *testing.T) {
	isolateEnroll(t)
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/enroll" {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
		}
		w.Write([]byte(`{"deviceId":"dev-datadir-1","hostId":"HOST-dd-1","serverPublicKey":"key","certFingerprint":"fp"}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	// Pre-seed ONLY the data-dir config with the issued id (cfg stays empty).
	seed, _ := json.Marshal(Config{DeviceID: "dev-datadir-1", HostID: "HOST-dd-1"})
	if err := os.WriteFile(filepath.Join(dir, "config.json"), seed, 0600); err != nil {
		t.Fatal(err)
	}
	id, _, _, err := enroll(Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: "fresh-token"})
	if err != nil {
		t.Fatalf("adopted re-enroll must succeed: %v", err)
	}
	if id != "dev-datadir-1" {
		t.Fatalf("enrolled id = %q, want the adopted dev-datadir-1", id)
	}
	if gotBody["deviceId"] != "dev-datadir-1" {
		t.Fatalf("enroll must declare the adopted data-dir device id, got %q (body keys: %v)", gotBody["deviceId"], gotBody)
	}
}

// testEnrollJWT mints an UNSIGNED-shaped enroll JWT carrying a jti — the
// agent only decodes the payload (the server verifies the signature), so
// the signature segment is filler by construction.
func testEnrollJWT(jti string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc([]byte(`{"scope":"enroll","tenantId":"t_default","jti":"`+jti+`"}`)) + ".sig"
}

func seedPreexistingResultKey(t *testing.T, dir string) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range resultIdentityFiles(priv, pub) {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return pub, priv
}

// R2-04: a declared re-enroll holding a PRE-EXISTING result key signs the
// reclaim text (declared-reclaim-v1|jti|deviceId) — the server verifies it
// against the registered public key before rotating the cert pin.
func TestEnrollDeclaredProofSignedWithExistingResultKey(t *testing.T) {
	isolateEnroll(t)
	dir := t.TempDir()
	pub, _ := seedPreexistingResultKey(t, dir)
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/enroll" {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
		}
		w.Write([]byte(`{"deviceId":"dev-declared-1","hostId":"HOST-x-1","serverPublicKey":"key","certFingerprint":"fp"}`))
	}))
	defer srv.Close()
	cfg := Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: testEnrollJWT("jti-proof-1"), DeviceID: "dev-declared-1"}
	if _, _, _, err := enroll(cfg); err != nil {
		t.Fatalf("declared enroll with existing result key must succeed: %v", err)
	}
	if gotBody["deviceId"] != "dev-declared-1" {
		t.Fatalf("deviceId must be declared, got %q", gotBody["deviceId"])
	}
	sig, err := base64.RawURLEncoding.DecodeString(gotBody["declaredProof"])
	if err != nil {
		t.Fatalf("declaredProof must be base64url: %v (got %q)", err, gotBody["declaredProof"])
	}
	// v2 text binds the CSR key being enrolled (QA-09): recompute its
	// fingerprint from the captured CSR and verify over the full text.
	csrBlock, _ := pem.Decode([]byte(gotBody["csr"]))
	csrParsed, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		t.Fatalf("captured CSR must parse: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(csrParsed.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fpSum := sha256.Sum256(spki)
	wantMsg := "declared-reclaim-v1|jti-proof-1|dev-declared-1|" + hex.EncodeToString(fpSum[:])
	if !ed25519.Verify(pub, []byte(wantMsg), sig) {
		t.Fatal("declaredProof must verify against the pre-existing result public key over declared-reclaim-v1|jti|deviceId|csrKeyFingerprint")
	}
}

// R2-04 fallback: when the server refuses the reclaim (this agent's key is
// NOT the registered one — catastrophic local identity loss), enroll
// retries ONCE undeclared instead of looping stub-exits forever.
func TestEnrollReclaimRefusalFallsBackUndeclared(t *testing.T) {
	isolateEnroll(t)
	dir := t.TempDir()
	seedPreexistingResultKey(t, dir)
	var bodies []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/enroll" {
			var m map[string]string
			_ = json.NewDecoder(r.Body).Decode(&m)
			bodies = append(bodies, m)
			if len(bodies) == 1 {
				w.WriteHeader(401)
				w.Write([]byte(`{"error":"declared re-enroll requires proof of possession of the enrolled result key","code":"ENROLLMENT_RECLAIM_PROOF_REQUIRED"}`))
				return
			}
		}
		w.Write([]byte(`{"deviceId":"dev-fresh-9","hostId":"HOST-fresh-9","serverPublicKey":"key","certFingerprint":"fp"}`))
	}))
	defer srv.Close()
	cfg := Config{ServerURL: srv.URL, DataDir: dir, EnrollToken: testEnrollJWT("jti-proof-2"), DeviceID: "dev-declared-1"}
	id, _, _, err := enroll(cfg)
	if err != nil {
		t.Fatalf("fallback undeclared enroll must succeed: %v", err)
	}
	if id != "dev-fresh-9" {
		t.Fatalf("fallback must return the freshly minted id, got %q", id)
	}
	if len(bodies) != 2 {
		t.Fatalf("want exactly 2 attempts (declared refused, undeclared retry), got %d", len(bodies))
	}
	if bodies[0]["deviceId"] != "dev-declared-1" || bodies[0]["declaredProof"] == "" {
		t.Fatalf("first attempt must be declared WITH proof, got deviceId=%q proof=%q", bodies[0]["deviceId"], bodies[0]["declaredProof"])
	}
	if _, declared := bodies[1]["deviceId"]; declared {
		t.Fatalf("fallback attempt must NOT declare, got %q", bodies[1]["deviceId"])
	}
	if _, proof := bodies[1]["declaredProof"]; proof {
		t.Fatalf("fallback attempt must NOT carry a proof, got %q", bodies[1]["declaredProof"])
	}
	block, _ := pem.Decode([]byte(bodies[1]["csr"]))
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("fallback CSR must parse: %v", err)
	}
	hostname, _ := os.Hostname()
	if csr.Subject.CommonName != hostname {
		t.Fatalf("fallback CSR CN must be the hostname, got %q want %q", csr.Subject.CommonName, hostname)
	}
}

// enrollTokenJTI parity with the server's BARE_TOKEN (QA-06): charset and
// the 256-char bound apply to the RAW claim; padded base64url payload
// segments decode; anything else yields "" (no proof — server falls back
// or refuses per its own derivation, never a signing mismatch).
func TestEnrollTokenJTIParity(t *testing.T) {
	mk := func(payloadJSON string, padded bool) string {
		enc := base64.RawURLEncoding.EncodeToString
		if padded {
			enc = base64.URLEncoding.EncodeToString
		}
		return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(payloadJSON)) + ".sig"
	}
	long257 := strings.Repeat("a", 257)
	for _, tc := range []struct {
		name  string
		token string
		want  string
	}{
		{"plain", mk(`{"jti":"abc-123"}`, false), "abc-123"},
		{"padded-segment", mk(`{"jti":"abc-123"}`, true), "abc-123"},
		{"256-boundary", mk(`{"jti":"` + strings.Repeat("a", 256) + `"}`, false), strings.Repeat("a", 256)},
		{"257-too-long", mk(`{"jti":"` + long257 + `"}`, false), ""},
		{"bad-charset-slash", mk(`{"jti":"a/b+c"}`, false), ""},
		{"pipe-in-jti", mk(`{"jti":"a|b"}`, false), ""},
		{"space-in-jti", mk(`{"jti":"a b"}`, false), ""},
		{"empty-jti", mk(`{"jti":""}`, false), ""},
		{"no-jti-claim", mk(`{"scope":"enroll"}`, false), ""},
		{"not-a-jwt", "garbage", ""},
		{"two-segments", "a.b", ""},
	} {
		if got := enrollTokenJTI(tc.token); got != tc.want {
			t.Errorf("%s: enrollTokenJTI = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDeclaredDeviceIDForEnroll(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", ""},
		{"dev_stub", ""},
		{"cmxhroz7w0t1c9ktvj3nvreq6", "cmxhroz7w0t1c9ktvj3nvreq6"},
		{"  padded-id  ", "padded-id"},
		{"bad id with spaces", ""},
		{"bad/id", ""},
		{"dev:with:colons-and.dots_ok-1", "dev:with:colons-and.dots_ok-1"},
		{strings.Repeat("a", 128), strings.Repeat("a", 128)},
		{strings.Repeat("a", 129), ""},
	} {
		if got := declaredDeviceIDForEnroll(Config{DeviceID: tc.in}); got != tc.want {
			t.Errorf("declaredDeviceIDForEnroll(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
